"""Parse recorded traffic (HAR) into API-map entries and replayable journey steps."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from preflight.safety.redaction import is_personal_key, is_sensitive_key

from .api_map import ApiMap, json_type, placeholder, templatize

_ROOT_URL = re.compile(r"^[a-z]+://[^/]+")
_CREATED_ID = re.compile(r"^(?:[A-Za-z]{1,5}-\d+|[A-Za-z]{1,3}\d+|[0-9a-f]{12,})$")


@dataclass
class Step:
    idx: int
    method: str
    path: str  # actual path as recorded, no query
    template: str
    query: dict[str, str]
    body: Any
    status: int
    resp: Any
    session: str | None  # login e-mail that owns this step
    role: str | None
    tenant_id: str | None
    has_auth: bool

    @property
    def key(self) -> str:
        return f"{self.method} {self.template}"


def _json(text: str | None) -> Any:
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


class HarError(ValueError):
    """The file is not a HAR this parser can use at all (too big, not JSON, no log.entries)."""


# Loading takes about 5.6x the file size in memory, and it happens twice per cycle: 32 MB peaks near
# 180 MB. The recorded journeys of the demo are 53 KB.
MAX_HAR_BYTES = 32_000_000


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _named(items: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(items, list) or not all(
            isinstance(i, dict) and isinstance(i.get("name"), str) and isinstance(i.get("value"), str)
            for i in items):
        raise ValueError(f"{what} must be a list of name/value strings")
    return items


def load_steps(har_path: Path | str, skipped: list[str] | None = None) -> list[Step]:
    """Read HAR entries in order and attribute each to the session that logged in before it.

    An entry that is not a well-formed request/response pair is left out, and why is added to
    ``skipped``; one bad entry never stops the run. ``Step.idx`` is the step's position in the list."""
    p = Path(har_path)
    try:
        size = p.stat().st_size
        if size > MAX_HAR_BYTES:
            raise HarError(f"{p}: {size:,} bytes is over the {MAX_HAR_BYTES:,}-byte limit for recorded "
                           "journeys; record fewer journeys or leave out response bodies")
        har = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:  # bad UTF-8 and bad JSON are ValueErrors
        if isinstance(exc, HarError):
            raise
        raise HarError(f"{p}: cannot read the HAR: {exc}") from exc
    entries = _obj(_obj(har).get("log")).get("entries")
    if not isinstance(entries, list):
        raise HarError(f"{p}: not a HAR file (no log.entries list)")
    steps: list[Step] = []
    session = role = tenant = None
    for i, entry in enumerate(entries):
        try:
            req, resp = entry["request"], entry["response"]
            method, url, status = req["method"], req["url"], resp["status"]
            if not (isinstance(method, str) and isinstance(url, str) and type(status) is int):
                raise ValueError("method and url must be strings and status an integer")
            query = {q["name"]: q["value"] for q in _named(req.get("queryString", []), "queryString")}
            has_auth = any(h["name"].lower() == "authorization"
                           for h in _named(req.get("headers", []), "headers"))
            body = _json(_obj(req.get("postData")).get("text"))
            rjson = _json(_obj(resp.get("content")).get("text"))
        except (KeyError, TypeError, ValueError) as exc:
            if skipped is not None:
                skipped.append(f"entry {i}: {type(exc).__name__}: {exc}"[:200])
            continue
        path = _ROOT_URL.sub("", url).split("?")[0]
        if path.endswith("/auth/login") and status == 200 and isinstance(body, dict):
            session = body.get("email")
            user = _obj(_obj(rjson).get("user"))
            role, tenant = user.get("role"), user.get("tenant_id")
        steps.append(Step(len(steps), method, path, templatize(path), query, body, status, rjson,
                          session, role, tenant, has_auth))
    return steps


def top_level_fields(obj: Any, depth: int = 0) -> set[str]:
    """Field names of a response, looking into one wrapper list/dict (e.g. {"offers": [...]})."""
    found: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            found.add(k)
            if depth < 2 and isinstance(v, (dict, list)):
                found |= top_level_fields(v, depth + 1)
    elif isinstance(obj, list) and obj:
        found |= top_level_fields(obj[0], depth + 1)
    return found


def created_ids(steps: list[Step]) -> set[str]:
    """Ids that first appear in a POST response: resources the journey created."""
    seen_in_requests: set[str] = set()
    created: set[str] = set()

    def strings(o: Any):
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for v in o.values():
                yield from strings(v)
        elif isinstance(o, list):
            for v in o:
                yield from strings(v)

    for s in steps:
        seen_in_requests |= {x for x in strings([s.body, s.path.split("/")]) if _CREATED_ID.match(x)}
        if s.method == "POST":
            created |= {x for x in strings(s.resp) if _CREATED_ID.match(x) and x not in seen_in_requests}
    return created


def add_to_map(amap: ApiMap, steps: list[Step]) -> None:
    for s in steps:
        ep = amap.endpoint(s.method, s.template)
        ep.sources.add("har")
        ep.statuses.add(s.status)
        ep.auth_seen |= s.has_auth
        if s.role:
            ep.roles_seen.add(s.role)
            ep.response_fields.setdefault(s.role, set()).update(top_level_fields(s.resp))
        if isinstance(s.resp, dict):  # names and JSON types of the top-level fields, for the OpenAPI schema
            types = ep.response_types.setdefault(s.status, {})
            for k, v in list(s.resp.items())[:100]:
                if v is not None:
                    types.setdefault(str(k), json_type(v))
        for k, v in s.query.items():  # a credential or personal value in a query is named, never kept
            values = ep.query_params.setdefault(k, set())
            if not (is_sensitive_key(k) or is_personal_key(k)):
                values.add(v)
        if isinstance(s.body, dict):
            for k, v in s.body.items():
                ep.body_fields.setdefault(k, placeholder(v))
        for tseg, aseg in zip(s.template.split("/"), s.path.split("/"), strict=False):
            if tseg.startswith("{"):
                ep.examples.setdefault(tseg[1:-1], set()).add(aseg)
    # journeys: ordered "METHOD template" per session, for the rule-discovery prompt
    by_session: dict[str, list[str]] = {}
    for s in steps:
        by_session.setdefault(s.session or "anonymous", []).append(f"{s.method} {s.template}")
    # The login e-mail identifies a session here but is personal data: the map names it by position.
    labels = {k: k if k == "anonymous" else f"session-{i}" for i, k in enumerate(by_session, 1)}
    amap.journeys = [{"session": labels[k], "role": next((x.role for x in steps if x.session == k), None),
                      "steps": v} for k, v in by_session.items()]
