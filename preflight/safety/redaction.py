"""The one redactor for everything that is stored or shown: audit log, tickets, evidence, UI.

Three layers, because each catches what the others miss:

1. key names (``password``, ``supplier_webhook_key``, ``otp`` ...);
2. value shapes (bearer tokens, JWTs, cookie headers, API keys, PEM blocks);
3. exact values: the gateway calls ``learn`` with every credential it sends or receives, so that value is
   masked wherever it later appears, for example inside a URL path or a free-text message.

Learned values live in memory only. This module avoids ``urllib``; URL parsing belongs to the gateway.
"""

from __future__ import annotations

import json
import re
import threading
from typing import Any

REDACTED = "[REDACTED]"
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
_KV = re.compile(rf"(?i)(\b{_NAME}[\"']?\s*[=:]\s*[\"']?)[^&\s\"',}};]+")
_URL_QUERY = re.compile(
    r"(?i)([?&](?:[^=&#\s]{0,40}(?:token|key|secret|password|sig|signature|otp|sid|session|jwt)[^=&#\s]{0,40}|"
    r"(?:(?:reset|recovery|verification|auth|login)[_-]?)?code)=)[^&#\s]+"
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
    with _lock:
        for v in values:
            if isinstance(v, str) and len(v) >= MIN_SECRET_LEN and v != REDACTED:
                for form in (v, json.dumps(v)[1:-1], _percent_encoded(v)):  # as is, in JSON, in a URL
                    if form not in _known:
                        _known.add(form)
                        _recent.append(form)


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
    global _compiled
    with _lock:
        _known.clear()
        _recent.clear()
        _compiled = None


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
    return _KV.sub(lambda m: m.group(1) + REDACTED, _SHAPES.sub(REDACTED, text))


def is_sensitive_key(name: str) -> bool:
    """True for a field or header name whose value must never be stored (password, token ...)."""
    return bool(_SENSITIVE_KEY.search(name))


def redact_headers(headers: dict[str, Any]) -> dict[str, Any]:
    return {k: (REDACTED if _SENSITIVE_KEY.search(k) or k.lower() == "x-api-key" else scrub(str(v)))
            for k, v in headers.items()}


def redact_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {_mask_known(str(k)): (REDACTED if _SENSITIVE_KEY.search(str(k)) else redact_json(v))
                for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [redact_json(v) for v in obj]
    if isinstance(obj, str):
        return scrub(obj)
    return obj


def redact_text(text: str, limit: int = 1000) -> str:
    """Redact a body (JSON or form/plain text), then truncate for the log."""
    try:
        out = json.dumps(redact_json(json.loads(text)), separators=(",", ":"))
    except (ValueError, RecursionError):
        out = scrub(text)
    return out if len(out) <= limit else out[:limit] + f"...[+{len(out) - limit} chars]"


def redact_url(url: str) -> str:
    url = _URL_USERINFO.sub(lambda m: f"{m.group(1)}{REDACTED}@", _mask_known(url))
    return _SHAPES.sub(REDACTED, _URL_QUERY.sub(lambda m: m.group(1) + REDACTED, url))
