"""Hidden-path probing: guess older versions and naming patterns from known routes, and ask whether they
exist, without calling anything that changes state.

Candidates come only from routes already known (``/api/v1/search`` -> ``/api/v0/search``,
``/webhooks/supplier`` -> ``/webhooks/supplier/v1``, ``/api/v1/...`` -> ``/api/internal/...``). They are
ranked (a version already seen elsewhere first, then a version added to an unversioned route, then other
versions, then naming patterns), capped, and sent as ``GET`` with no credentials through the gateway, within
a request budget. A path parameter is filled with an id seen in traffic, or the candidate is skipped.

A route "exists" when its answer differs from the soft-404 baseline: what a path that cannot exist returns
under the same first segment (some apps answer 200 to everything). A 405 for GET means the route exists for
another method. Only the status and the top-level field names are kept.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field

from preflight.execution.client import ApiClient, Inconclusive
from preflight.safety import ceiling

from .api_map import path_params
from .har_parser import top_level_fields

_VERSION = re.compile(r"^v\d+$")


@dataclass(frozen=True)
class Candidate:
    template: str
    path: str  # concrete, ids from traffic
    why: str
    rank: int


@dataclass(frozen=True)
class Hit:
    template: str
    path: str
    status: int
    exists: bool
    why: str
    fields: tuple[str, ...] = ()
    allow: tuple[str, ...] = ()  # methods a 405 names in its Allow header

    def keys(self) -> list[str]:
        """The endpoints this hit shows: the methods a 405 allows, or GET when GET answered."""
        if not self.exists:
            return []
        methods = [m for m in self.allow if m not in ("HEAD", "OPTIONS")] if self.status == 405 else ["GET"]
        return [f"{m} {self.template}" for m in methods]


@dataclass
class ProbeReport:
    hits: list[Hit] = field(default_factory=list)
    baselines: dict[str, tuple] = field(default_factory=dict)  # first segment -> soft-404 signature
    candidates: int = 0
    requests: int = 0
    notes: list[str] = field(default_factory=list)

    def found(self) -> list[Hit]:
        return [h for h in self.hits if h.exists]


def forbidden(path: str) -> bool:
    return any(p.search(path) for p in ceiling.FORBIDDEN_TARGET_PATHS)


def candidates(known: dict[str, set[str]], examples: dict[str, dict[str, list[str]]],
               versions: tuple[str, ...], prefixes: tuple[str, ...], limit: int,
               excluded=lambda p: False) -> list[Candidate]:
    """Ranked, de-duplicated candidates. ``known``: path template -> methods seen; ``examples``: template ->
    parameter -> ids seen in traffic (the sibling's ids are used for a guessed sibling)."""
    paths = set(known)
    seen_versions = {s for p in paths for s in p.split("/") if _VERSION.match(s)}
    out: dict[str, Candidate] = {}

    def add(template: str, source: str, why: str, rank: int) -> None:
        if template in paths or template in out or excluded(template) or forbidden(template):
            return
        concrete = template
        for p, q in zip(path_params(template), path_params(source), strict=False):
            ids = sorted(examples.get(source, {}).get(q, ()))
            if not ids:
                return
            concrete = concrete.replace("{" + p + "}", ids[0], 1)
        out[template] = Candidate(template, concrete, why, rank)

    for path in sorted(paths):
        segs = path.split("/")
        at = [i for i, s in enumerate(segs) if _VERSION.match(s)]
        reads = "GET" in known[path]
        if at and reads:  # a read under a version: the same read under the other versions, and under names
            i = at[0]
            for v in versions:
                if v != segs[i]:
                    rank = 0 if v in seen_versions else 2
                    add("/".join(segs[:i] + [v] + segs[i + 1:]), path, f"{v} version of {path}", rank)
            for name in prefixes:
                add("/".join(segs[:i] + [name] + segs[i + 1:]), path,
                    f"'{name}' in place of {segs[i]} in {path}", 3)
        elif not at:  # an unversioned route: the same route with a version after it
            for v in versions:
                add(f"{path.rstrip('/')}/{v}", path, f"{v} of the unversioned {path}", 1)
    return sorted(out.values(), key=lambda c: (c.rank, c.template))[:max(limit, 0)]


def _signature(status: int, body: object, text: str, token: str) -> tuple:
    if isinstance(body, dict | list):
        return status, tuple(sorted(top_level_fields(body)))
    return status, text.replace(token, "")[:200]


def probe(client: ApiClient, cands: list[Candidate], max_requests: int) -> ProbeReport:
    report = ProbeReport(candidates=len(cands))

    def get(path: str, label: str):
        if report.requests >= max_requests:
            return None
        report.requests += 1
        try:
            return client.call("GET", path, label=label, actor="probe", purpose="discovery")
        except Inconclusive as exc:
            report.notes.append(f"GET {path} refused ({exc})")
            return None

    for c in cands:
        root = c.path.split("/")[1] if c.path.count("/") > 1 else ""
        if root not in report.baselines:
            token = secrets.token_hex(8)
            nowhere = f"/{root}/preflight-probe-{token}" if root else f"/preflight-probe-{token}"
            ex = get(nowhere, "probe: soft-404 baseline")
            if ex is None:
                break
            report.baselines[root] = _signature(ex.status, ex.json(), ex.raw, token)
        ex = get(c.path, f"probe: GET {c.template} ({c.why})")
        if ex is None:
            break
        sig = _signature(ex.status, ex.json(), ex.raw, "")
        exists = sig != report.baselines[root] and ex.status != 404
        fields = tuple(sorted(top_level_fields(ex.json()))) if ex.ok else ()
        allow = tuple(sorted({m.strip().upper() for m in ex.headers.get("allow", "").split(",")
                              if m.strip()}))
        report.hits.append(Hit(c.template, c.path, ex.status, exists, c.why, fields, allow))
    if report.requests >= max_requests and len(report.hits) < len(cands):
        report.notes.append(f"probe budget of {max_requests} requests spent; "
                            f"{len(cands) - len(report.hits)} candidates not sent")
    return report
