"""Record the requests of a violating trial as safe, replayable steps (rendered as ``repro.sh`` per ticket).

The steps rebuild the prior state the way the check did (book -> pay -> ...) instead of reusing its ids: a
value an earlier response returned (a booking id, a token from a login or from the test mailbox) is captured
from that response when the script runs. Nothing secret is written: a token that was not returned inside the
trial becomes a ``TOKEN_<ACTOR>`` placeholder, a secret field in a body becomes a ``SECRET_<FIELD>_<ACTOR>``
placeholder, and personal data is masked as in the evidence.
"""

from __future__ import annotations

import json
import re
from typing import Any

from preflight.safety.redaction import is_personal_key, is_sensitive_key, redact_json, redact_url

MAX_STEPS = 40
_MIN_LEN = 6  # shorter strings ("paid", "EUR") are values, not ids worth capturing


def _var(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").upper() or "X"


def _leaves(obj: Any, path: tuple = (), depth: int = 0):
    """(json path, string value) of every string leaf, three levels deep at most."""
    if depth > 3:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _leaves(v, (*path, k), depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            yield from _leaves(v, (*path, i), depth + 1)
    elif isinstance(obj, str) and len(obj) >= _MIN_LEN and not obj.isspace():
        yield path, obj


def record_steps(transcript: list[tuple[Any, str | None, dict[str, str]]]) -> list[dict[str, Any]]:
    """``transcript``: (Exchange, bearer token or None, extra request headers) in the order sent. Returns the
    steps with every raw secret replaced; the raw transcript itself is never stored."""
    produced: dict[str, tuple[int, tuple]] = {}  # raw value -> (step, json path) of its first response
    captures: dict[int, dict[str, list]] = {}  # step -> {variable: json path}
    names: dict[str, str] = {}  # raw value -> variable name
    steps: list[dict[str, Any]] = []

    def use(raw: str) -> str | None:
        if raw not in produced:
            return None
        if raw not in names:
            step, path = produced[raw]
            names[raw] = f"S{step + 1}_{_var('_'.join(str(p) for p in path))}"
            captures.setdefault(step, {})[names[raw]] = list(path)
        return "${" + names[raw] + "}"

    def body(obj: Any, actor: str, key: str = "") -> Any:
        if isinstance(obj, dict):
            return {k: body(v, actor, k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [body(v, actor, key) for v in obj]
        if isinstance(obj, str) and (ref := use(obj)):
            return ref
        if key and is_sensitive_key(key):
            return "${SECRET_" + _var(key) + "_" + _var(actor or "anonymous") + "}"
        if key and is_personal_key(key):
            return redact_json({key: obj})[key]
        return obj

    for i, (ex, token, headers) in enumerate(transcript[:MAX_STEPS]):
        path = ex.path
        for raw in sorted(produced, key=len, reverse=True):  # longest first: one id may contain another
            if raw in path:
                path = path.replace(raw, use(raw) or raw)
        auth = None
        if token:
            auth = use(token) or "${TOKEN_" + _var(ex.actor or "anonymous") + "}"
        extra = {k: (use(v) or "${SECRET_" + _var(k) + "_" + _var(ex.actor or "anonymous") + "}")
                 for k, v in (headers or {}).items() if k.lower() != "authorization"}
        steps.append({"label": ex.label, "actor": ex.actor, "method": ex.method, "path": redact_url(path),
                      "auth": auth, "headers": extra,
                      "body": body(ex.request_body, ex.actor) if ex.request_body is not None else None,
                      "status": ex.status})
        try:
            data = json.loads(ex.raw) if ex.raw else None
        except ValueError:
            data = None
        for jpath, value in _leaves(data):
            produced.setdefault(value, (i, jpath))
    for i, caps in captures.items():
        steps[i]["capture"] = caps
    return steps
