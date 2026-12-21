"""The one redactor for everything that is stored or shown: audit log, tickets, evidence, UI.

Three layers, because each catches what the others miss:

1. key names (``password``, ``supplier_webhook_key``, ``otp`` ...);
2. value shapes (bearer tokens, JWTs, cookie headers, API keys, PEM blocks);
3. exact values: the gateway calls ``learn`` with every credential it sends or receives, so that value is
   masked wherever it later appears, for example inside a URL path or a free-text message.

Personal and commercial data (passport, date of birth, card, phone, supplier cost, margin) is masked by key
name too, from the one list in ``execution/sensitive_fields.yaml`` that the INV-08 check also reads. Its key
stays and its value becomes ``PRESENT`` (or ``PRESENT_MASKED`` when the source had already masked it with
``*``), so evidence still shows a leak without copying it. An empty or null value is kept: absent stays
provably absent. Card numbers are also caught by shape (15 or 16 digits passing the Luhn check).

Learned values live in memory only. This module avoids ``urllib``; URL parsing belongs to the gateway.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

import yaml

REDACTED = "[REDACTED]"
PRESENT = "[MASKED present: yes]"
PRESENT_MASKED = "[MASKED present: yes, masked at source]"
FIELD_LIST = Path(__file__).resolve().parent.parent / "execution" / "sensitive_fields.yaml"


def _field_patterns() -> list[str]:
    cfg = yaml.safe_load(FIELD_LIST.read_text(encoding="utf-8"))
    return [str(p) for section in cfg.values() for p in section or ()]


_FIELDS = _field_patterns()
_FIELD_KEY = re.compile("|".join(f"(?:{p})" for p in _FIELDS), re.IGNORECASE)
# The same names for free text and URL queries: ``.*`` becomes a bounded run of name characters.
_FIELD_NAMES = "|".join(p.removeprefix(".*").replace(".*", "[a-z0-9_-]{0,40}") for p in _FIELDS)
_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){14,15}(?![\d-])")
MIN_SECRET_LEN = 8  # shorter values would mask ordinary words and numbers
MAX_SCRUB = 65536  # longest string that is scanned; the rest is dropped, never stored unscanned

_SENSITIVE_KEY = re.compile(
    r"password|passwd|passcode|pwd|secret|token|authorization|cookie|cvv|signature|credential|session|"
    r"jwt|bearer|csrf|xsrf|"
    r"(?:api|webhook|private|signing|encryption|access|deploy|client)[_-]?key|card[_-]?number|"
    r"(?:reset|recovery|verification|confirm|auth|login|mfa|backup)[_-]?(?:codes?|links?|url)|"
    r"^(?:otp|totp|sid|pin|refresh)$|[_-](?:otp|totp|sid)$",
    re.IGNORECASE,
)
# Narrower: keys whose value *is* a credential, so it is worth masking everywhere else too.
_CREDENTIAL_KEY = re.compile(
    r"^(?:.*[_-])?(?:password|passwd|token|secret|jwt|otp|sid|cookie|session[_-]?id|csrf|"
    r"(?:api|webhook|private|signing|access|deploy)[_-]?key|(?:reset|recovery|verification)[_-]?code)$|"
    r"^[a-z]+(?:Token|Password|Secret)$|^apiKey$",
    re.IGNORECASE,
)
_NAME = (r"[a-z0-9_-]{0,40}(?:password|passwd|pwd|secret|token|api[_-]?key|webhook[_-]?key|signature|otp|"
         r"csrf|jwt|session(?:[_-]?id)?|(?:reset|recovery|verification)[_-]?code)")
_KV = re.compile(rf"(?i)(\b(?:{_NAME}|(?:{_FIELD_NAMES})(?![a-z0-9_-]))[\"']?\s*[=:]\s*[\"']?)"
                 r"(?!\[MASKED )[^&\s\"',};]+")  # a PRESENT marker is already masked: leave it whole
_URL_QUERY = re.compile(
    r"(?i)([?&](?:[^=&#\s]{0,40}(?:token|key|secret|password|sig|signature|otp|sid|session|jwt)[^=&#\s]{0,40}|"
    rf"(?:(?:reset|recovery|verification|auth|login)[_-]?)?code|(?:{_FIELD_NAMES}))=)[^&#\s]+"
)
_URL_USERINFO = re.compile(r"(?i)^([a-z][a-z0-9+.-]*://)[^/?#@]*@")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_COOKIE = re.compile(r"(?i)\b((?:set-)?cookie\s*[:=]\s*)[^\r\n\"]+")
_SHAPES = re.compile(
    r"eyJ[A-Za-z0-9_-]{5,2000}\.[A-Za-z0-9_-]{5,4000}\.[A-Za-z0-9_-]*"  # JWT
    r"|\bsk-[A-Za-z0-9_-]{16,}"  # provider API keys
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
    re.DOTALL,
)

_lock = threading.Lock()
_known: set[str] = set()
_generation = 0  # goes up whenever a value is learned or forgotten
# Matching every learned value one by one costs more with each login (about 118 values per deploy
# cycle), and redact_json runs it for every key. So older values are matched by one compiled trie
# regex; values learned since it was built wait in _recent and are searched one by one until there are
# RECENT_MAX of them, then the trie is rebuilt with them. Nothing is ever dropped.
RECENT_MAX = 512
_compiled: re.Pattern[str] | None = None
_recent: list[str] = []


def _percent_encoded(value: str) -> str:
    return "".join(c if c.isascii() and (c.isalnum() or c in "-._~") else
                   "".join(f"%{b:02X}" for b in c.encode("utf-8", "replace")) for c in value)


def learn(*values: Any) -> None:
    """Remember credentials so their exact value is masked from now on."""
    global _generation
    with _lock:
        for v in values:
            if isinstance(v, str) and len(v) >= MIN_SECRET_LEN and v != REDACTED:
                for form in (v, json.dumps(v)[1:-1], _percent_encoded(v)):  # as is, in JSON, in a URL
                    if form not in _known:
                        _known.add(form)
                        _recent.append(form)
                        _generation += 1


def learn_json(obj: Any) -> None:
    """Remember every credential-named string in a decoded JSON value."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and _CREDENTIAL_KEY.match(str(k)) and not re.search(r"\s", v):
                learn(v)
            else:
                learn_json(v)
    elif isinstance(obj, list):
        for v in obj:
            learn_json(v)


def forget_all() -> None:
    """Clear learned values (tests only)."""
    global _compiled, _generation
    with _lock:
        _known.clear()
        _recent.clear()
        _compiled = None
        _generation += 1


def _trie_regex(values: list[str]) -> re.Pattern[str]:
    """A regex that, at every position, captures the longest of ``values`` starting there. It is a
    trie of characters, so one attempt costs about the length of a value, not the number of values."""
    trie: dict[str, Any] = {}
    for value in values:
        node = trie
        for ch in value:
            node = node.setdefault(ch, {})
        node[""] = {}

    def emit(node: dict[str, Any]) -> str:
        alts = [re.escape(ch) + emit(sub) for ch, sub in sorted(node.items()) if ch]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return f"(?:{body})?" if "" in node else body  # greedy: the longer value wins

    compiled = re.compile(f"(?=({emit(trie)}))")  # a lookahead, so overlapping occurrences are all found
    re.purge()  # re caches every compiled pattern, which would keep each replaced trie alive
    return compiled


def _matchers() -> tuple[re.Pattern[str] | None, list[str]]:
    global _compiled
    with _lock:
        if len(_recent) > RECENT_MAX:
            _compiled = _trie_regex(sorted(_known))
            _recent.clear()
        return _compiled, list(_recent)


def _mask_known(text: str) -> str:
    """Replace every occurrence of every learned value. Occurrences that overlap are masked as one
    span, so no character of a learned value is left, whatever order the values were learned in."""
    if len(text) < MIN_SECRET_LEN:  # every learned form is at least this long
        return text
    compiled, recent = _matchers()
    spans = [(m.start(), m.start() + len(m.group(1))) for m in compiled.finditer(text)] if compiled else []
    for value in recent:
        i = text.find(value)
        while i != -1:
            spans.append((i, i + len(value)))
            i = text.find(value, i + 1)
    if not spans:
        return text
    spans.sort()
    out, pos, (cur_start, cur_end) = [], 0, spans[0]
    for start, end in [*spans[1:], (len(text) + 1, 0)]:
        if start < cur_end:  # overlaps the current span: one masked span
            cur_end = max(cur_end, end)
            continue
        out += [text[pos:cur_start], REDACTED]
        pos, cur_start, cur_end = cur_end, start, end
    return "".join(out) + text[pos:]


def scrub(text: str) -> str:
    """Redact secrets inside free text."""
    if len(text) > MAX_SCRUB:  # cut at a separator so that no half of a secret is left at the end
        head = text[:MAX_SCRUB]
        text = head[: max(head.rfind(c) for c in " \n,;&\"") + 1] + "...[truncated]"
    text = _COOKIE.sub(lambda m: m.group(1) + REDACTED, _mask_known(text))
    text = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _KV.sub(lambda m: m.group(1) + REDACTED, _SHAPES.sub(REDACTED, text))
    return _CARD.sub(_mask_card, text) if len(text) >= 15 else text


def _mask_card(m: re.Match[str]) -> str:
    digits = [int(c) for c in m.group(0) if c.isdigit()]
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(reversed(digits)))
    return REDACTED if total % 10 == 0 else m.group(0)


def _present(value: Any) -> Any:
    """What is kept of a personal or commercial value: whether it was there, never the value."""
    if value is None or isinstance(value, bool) or value in ("", [], {}, PRESENT, PRESENT_MASKED):
        return value
    return PRESENT_MASKED if isinstance(value, str) and "*" in value else PRESENT


def is_sensitive_key(name: str) -> bool:
    """True for a field or header name whose value must never be stored (password, token ...)."""
    return bool(_SENSITIVE_KEY.search(name))


def is_personal_key(name: str) -> bool:
    """True for a field named in sensitive_fields.yaml (passport, date of birth, phone, margin ...)."""
    return _kind(name) == _FIELD


def redact_headers(headers: dict[str, Any]) -> dict[str, Any]:
    return {k: (REDACTED if _SENSITIVE_KEY.search(k) or k.lower() == "x-api-key" else scrub(str(v)))
            for k, v in headers.items()}


_SECRET, _FIELD, _PLAIN = 1, 2, 0
_kinds: dict[str, int] = {}  # key name -> kind. A response repeats the same few keys in every item.
KIND_CACHE_MAX = 4096  # a hostile response full of distinct keys only empties the cache


def _kind(key: str) -> int:
    kind = _kinds.get(key)
    if kind is None:
        kind = _SECRET if _SENSITIVE_KEY.search(key) else _FIELD if _FIELD_KEY.fullmatch(key) else _PLAIN
        if len(_kinds) >= KIND_CACHE_MAX:
            _kinds.clear()
        _kinds[key] = kind
    return kind


def _redact_value(key: str, value: Any) -> Any:
    kind = _kind(key)
    if kind == _SECRET:
        return REDACTED
    if kind == _FIELD:
        return _present(value)
    return redact_json(value)


class Redacted(str):
    """Text this module produced. ``redact_json`` (and so ``AuditLog.append``) passes it through instead
    of scanning it again, but only while no value has been learned since it was made: a secret learned
    later is still masked in it."""

    generation: int

    @classmethod
    def made(cls, text: str) -> Redacted:
        out = cls(text)
        out.generation = _generation
        return out

    def is_current(self) -> bool:
        return getattr(self, "generation", None) == _generation


def redact_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {_mask_known(str(k)): _redact_value(str(k), v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [redact_json(v) for v in obj]
    if isinstance(obj, Redacted) and obj.is_current():
        return obj
    if isinstance(obj, str):
        return scrub(obj)
    return obj


def _json_len(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":")))


def _redact_head(obj: Any, budget: int) -> tuple[Any, int, bool]:
    """``redact_json`` of ``obj``, stopping once its JSON form passes ``budget`` characters. Returns the
    redacted value (all of it, or a prefix of every list and object on the way), about how long its JSON
    form is, and whether it is all of ``obj``. A log entry keeps only a prefix of a body, so the rest is
    never redacted only to be cut off. Strings are always redacted whole: cutting one first could leave
    half of a secret that is then no longer recognised."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        size, last = 1, len(obj) - 1
        for i, (k, v) in enumerate(obj.items()):
            key, kind = _mask_known(str(k)), _kind(str(k))
            if kind == _PLAIN:
                value, vsize, whole = _redact_head(v, budget - size)
            else:
                value = _redact_value(str(k), v)
                vsize, whole = _json_len(value), True
            out[key] = value
            size += _json_len(key) + vsize + 2  # colon, then a comma or the closing brace
            if not whole or (size > budget and i < last):
                return out, size, False
        return out, max(size, 2), True
    if isinstance(obj, list | tuple):
        items: list[Any] = []
        size, last = 1, len(obj) - 1
        for i, v in enumerate(obj):
            value, vsize, whole = _redact_head(v, budget - size)
            items.append(value)
            size += vsize + 1
            if not whole or (size > budget and i < last):
                return items, size, False
        return items, max(size, 2), True
    value = redact_json(obj)
    return value, _json_len(value), True


def redact_text(text: str, limit: int = 1000) -> str:
    """Redact a body (JSON, form or plain text, or a decoded JSON value), then truncate for the log. Only
    about the first ``limit`` characters of a JSON body are redacted; the rest is cut off unread."""
    try:
        value = json.loads(text) if isinstance(text, str | bytes | bytearray) else text
        head, _, whole = _redact_head(value, limit)
        out = json.dumps(head, separators=(",", ":"))
    except (ValueError, RecursionError, TypeError):
        out, whole = scrub(str(text)), True
    if not whole:
        return Redacted.made(out[:limit] + "...[truncated]")
    return Redacted.made(out if len(out) <= limit else out[:limit] + f"...[+{len(out) - limit} chars]")


def redact_url(url: str) -> str:
    url = _URL_USERINFO.sub(lambda m: f"{m.group(1)}{REDACTED}@", _mask_known(url))
    return _SHAPES.sub(REDACTED, _URL_QUERY.sub(lambda m: m.group(1) + REDACTED, url))
