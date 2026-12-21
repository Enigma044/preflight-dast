"""Role crawl: walk the UI's read-only calls as each synthetic persona and record what each role sees.

The target's UI is a single-page app whose screens are the calls its bundle exports. A browser
crawler for such an app clicks through screens and lets the page fetch data; this does the same
without a browser. For every configured persona (one per role in each tenant) it:

1. logs in through the gateway;
2. calls each GET the bundle advertises that needs no id (query values come from recorded traffic),
   then the GETs seen only in recorded traffic or the access logs;
3. follows ids found in *its own* responses into GET routes that take an id of the same shape, or
   an id returned under the parameter's own name (``tenant_id`` from ``/me``).

Only GET is used after login, so nothing changes on the target. A persona never uses another
persona's ids, so the crawl does not probe across tenants: that is the checks' job, with a
control and two reproductions. The result is per-role evidence: which reads a role may call,
which it is refused, and which response fields it gets back (names only).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from preflight.execution.client import ApiClient, DeployPending, Inconclusive
from preflight.execution.oracle import Account
from preflight.safety import ceiling

from .api_map import ApiMap, id_shape, looks_like_id, path_params
from .har_parser import top_level_fields


@dataclass(frozen=True)
class Visit:
    persona: str
    role: str
    tenant_id: str
    method: str
    template: str
    path: str  # concrete path; ids only, never a query value
    status: int
    fields: tuple[str, ...]


@dataclass
class CrawlReport:
    visits: list[Visit] = field(default_factory=list)
    personas: dict[str, dict[str, str]] = field(default_factory=dict)  # name -> role, tenant, tenant_id
    notes: list[str] = field(default_factory=list)
    requests: int = 0
    done: list[str] = field(default_factory=list)  # personas whose crawl finished, in order

    def _mark(self) -> tuple[int, int, int, dict[str, dict[str, str]]]:
        return len(self.visits), len(self.notes), self.requests, dict(self.personas)

    def _rewind(self, mark: tuple[int, int, int, dict[str, dict[str, str]]]) -> None:
        """Forget a persona's unfinished crawl, so carrying on later starts that persona afresh."""
        del self.visits[mark[0]:], self.notes[mark[1]:]
        self.requests, self.personas = mark[2], mark[3]


def _strings(obj: Any, key: str = "") -> Iterable[tuple[str, str]]:
    """(field name, value) for every string in a JSON document."""
    if isinstance(obj, str):
        yield key, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v, key)


def _forbidden(path: str) -> bool:
    return any(p.search(path) for p in ceiling.FORBIDDEN_TARGET_PATHS)


def _fill(template: str, ids: dict[str, list[str]], by_key: dict[str, list[str]], shapes: dict[str, set[str]],
          limit: int) -> list[str]:
    """Concrete paths for ``template`` from the persona's own ids: ones whose shape fits the
    parameter's examples, then ones returned under the parameter's own name."""
    paths = [template]
    for param in path_params(template):
        options = [i for shape in sorted(shapes.get(param, ())) for i in ids.get(shape, [])]
        options = list(dict.fromkeys(options + by_key.get(param, [])))[:max(limit, 0)]
        paths = [p.replace("{" + param + "}", i, 1) for p in paths for i in options]
    return paths[:max(limit, 0)] if path_params(template) else paths


def crawl(client: ApiClient, accounts: list[Account], amap: ApiMap, max_requests_per_persona: int,
          max_ids_per_template: int, resume: CrawlReport | None = None) -> CrawlReport:
    """Crawl as each persona. With ``resume`` (the report of a crawl a deploy interrupted, on the same API
    map), the personas it finished are kept and the crawl carries on with the next one. When the client
    raises DeployPending, the unfinished persona is forgotten and the report so far rides on the exception
    as ``partial``."""
    report = resume or CrawlReport()
    login = next((e for e in sorted(amap.endpoints.values(), key=lambda e: e.key)
                  if e.method == "POST" and e.path.endswith("/auth/login")), None)
    if login is None:
        report.notes.append("no login endpoint in the map; role crawl skipped")
        return report
    # the UI's reads first; with the budget left, reads seen only in recorded traffic or the access logs
    # (old versions, internal tools): they exist for someone, so a persona's view of them is evidence too
    reads = sorted((e for e in amap.endpoints.values()
                    if e.method == "GET" and e.sources & {"js", "har", "logs"} and not _forbidden(e.path)),
                   key=lambda e: e.path)
    ui_reads = [e for e in reads if "js" in e.sources]
    groups = (ui_reads, [e for e in reads if "js" not in e.sources])
    shapes = {e.path: {p: {id_shape(x) for x in e.examples.get(p, ())} for p in path_params(e.path)}
              for e in reads}
    for acct in sorted(accounts, key=lambda a: a.name):
        if acct.name in report.done:
            continue
        mark = report._mark()
        try:
            _crawl_one(client, acct, login.path, groups, shapes, report, max_requests_per_persona,
                       max_ids_per_template)
        except DeployPending as stop:
            report._rewind(mark)
            stop.partial = report
            raise
        report.done.append(acct.name)
    return report


def _crawl_one(client: ApiClient, acct: Account, login_path: str, groups: tuple, shapes: dict,
               report: CrawlReport, budget: int, id_limit: int) -> None:
    spent = 1
    try:
        ex = client.call("POST", login_path, json={"email": acct.email, "password": acct.password},
                         label=f"crawl: login {acct.name}", actor=acct.name, purpose="discovery")
    except Inconclusive as exc:
        report.notes.append(f"{acct.name}: login refused by the gateway ({exc})")
        report.requests += spent
        return
    data = ex.json() if ex.ok else None
    if not isinstance(data, dict) or not isinstance(data.get("token"), str):
        report.notes.append(f"{acct.name}: login failed with HTTP {ex.status}")
        report.requests += spent
        return
    token = data["token"]
    tenant_id = str((data.get("user") or {}).get("tenant_id", ""))
    report.personas[acct.name] = {"role": acct.role, "tenant": acct.tenant, "tenant_id": tenant_id}
    ids: dict[str, list[str]] = {}  # shape -> ids seen in this persona's own responses
    by_key: dict[str, list[str]] = {}  # field name -> ids returned under that name
    done: set[str] = set()
    for group in groups:
        spent = _walk(client, acct, token, tenant_id, group, shapes, report, spent, budget, id_limit,
                      ids, by_key, done)
    if spent >= budget:
        report.notes.append(f"{acct.name}: crawl budget of {budget} requests spent")
    report.requests += spent


def _walk(client: ApiClient, acct: Account, token: str, tenant_id: str, reads: list, shapes: dict,
          report: CrawlReport, spent: int, budget: int, id_limit: int, ids: dict[str, list[str]],
          by_key: dict[str, list[str]], done: set[str]) -> int:
    """Call ``reads`` until nothing new is reachable or the budget is spent. Returns the requests spent."""
    progress = True
    while progress and spent < budget:
        progress = False
        for ep in reads:
            params = {q: sorted(v)[0] for q, v in ep.query_params.items() if v}
            if len(params) != len(ep.query_params):
                continue  # a query value we never saw: guessing one is not crawling
            for path in _fill(ep.path, ids, by_key, shapes[ep.path], id_limit):
                if path in done or spent >= budget:
                    continue
                done.add(path)
                spent += 1
                progress = True
                try:
                    ex = client.call("GET", path, token=token, params=params or None,
                                     label=f"crawl: {acct.name} GET {ep.path}", actor=acct.name,
                                     purpose="discovery")
                except Inconclusive as exc:
                    report.notes.append(f"{acct.name}: GET {ep.path} refused ({exc})")
                    continue
                body = ex.json() if ex.ok else None
                report.visits.append(Visit(acct.name, acct.role, tenant_id, "GET", ep.path, path, ex.status,
                                           tuple(sorted(top_level_fields(body))) if body is not None else ()))
                for key, s in _strings(body):
                    if looks_like_id(s):
                        if s not in ids.setdefault(id_shape(s), []):
                            ids[id_shape(s)].append(s)
                        if key and s not in by_key.setdefault(key, []):
                            by_key[key].append(s)
    return spent
