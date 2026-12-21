"""Build the knowledge graph for one deployment from the discovery evidence. Pure code, no I/O.

Evidence and what it contributes:

==================  =================================================================================
front-end bundle    endpoints the UI advertises, body field names            (``js``)
recorded journeys   endpoints, roles, tenants, parameters, workflow order    (``har``)
access logs         endpoints with live traffic, ids, 30/90-day activity     (``logs``)
role crawl          per-role allowed and refused reads, response fields      (``crawl``)
introspection       allowed methods per path, which reads need a login       (``introspection``)
router dump         routes the deployed router declares                      (``router``)
service inventory   service, DNS name and certificate behind each endpoint   (fixture)
==================  =================================================================================

No spec exists, so "documented" here means *advertised to clients*: in the front-end bundle or a
recorded user journey. Everything else is ``undocumented``. Parameter values are kept only for path
and query ids that are not sensitive; body fields keep a type, never a value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from preflight.discovery.invariant_schema import CATALOGUE
from preflight.execution.oracle import Account
from preflight.inventory.classifier import Label
from preflight.recon.api_map import ApiMap, current_versions, looks_like_id, path_params
from preflight.recon.crawler import CrawlReport
from preflight.recon.har_parser import Step
from preflight.recon.introspect import IntrospectionReport
from preflight.recon.router_dump import DeclaredRoute
from preflight.safety import ceiling
from preflight.safety.redaction import is_sensitive_key

from .graph import KnowledgeGraph
from .inventory import ServiceInventory
from .policy import KnowledgePolicy, Selector

CLIENT_SURFACE = frozenset({"js", "har"})
MAX_EXAMPLES = 3


@dataclass
class Evidence:
    amap: ApiMap
    labels: list[Label] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    accounts: list[Account] = field(default_factory=list)
    crawl: CrawlReport | None = None
    introspection: IntrospectionReport | None = None
    routes: list[DeclaredRoute] | None = None
    inventory: ServiceInventory | None = None
    confirmed: list[tuple[str, str, str]] = field(default_factory=list)  # (invariant id, method, path)


def _type(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "number" if re.fullmatch(r"-?\d+(\.\d+)?", value) else "string"
    return "array" if isinstance(value, list) else "object"


def _ep(method: str, path: str) -> str:
    return f"{method} {path}"


class _Builder:
    def __init__(self, ev: Evidence, policy: KnowledgePolicy):
        self.ev, self.policy, self.g = ev, policy, KnowledgeGraph()
        self.sources: dict[str, set[str]] = {}
        self.fields: dict[str, set[str]] = {}
        self.allowed: dict[str, set[str]] = {}
        self.basis: dict[tuple[str, str], set[str]] = {}  # (endpoint, role) -> har | crawl
        self.denied: dict[str, dict[str, int]] = {}
        self.body_types: dict[str, dict[str, set[str]]] = {}  # endpoint -> field -> types seen
        self.ok_steps: dict[str, list[Step]] = {}  # endpoint -> its recorded steps that succeeded, in order
        for s in ev.steps:
            if s.status < 400:
                self.ok_steps.setdefault(_ep(s.method, s.template), []).append(s)

    # -- endpoints ---------------------------------------------------------------------------
    def collect(self) -> None:
        for key, e in self.ev.amap.endpoints.items():
            self.sources.setdefault(key, set()).update(e.sources)
            for names in e.response_fields.values():
                self.fields.setdefault(key, set()).update(names)
        for r in self.ev.routes or ():
            self.sources.setdefault(r.key, set()).add("router")
        intro = self.ev.introspection
        if intro:
            for p in intro.probes:
                for m in p.allow:
                    if m not in ("HEAD", "OPTIONS"):
                        self.sources.setdefault(_ep(m, p.template), set()).add("introspection")
                if p.kind == "anonymous" and p.fields:
                    self.fields.setdefault(_ep("GET", p.template), set()).update(p.fields)
        for v in (self.ev.crawl.visits if self.ev.crawl else ()):
            key = _ep(v.method, v.template)
            self.sources.setdefault(key, set()).add("crawl")
            self.fields.setdefault(key, set()).update(v.fields)
            if 200 <= v.status < 300:
                self.allowed.setdefault(key, set()).add(v.role)
                self.basis.setdefault((key, v.role), set()).add("crawl")
            elif v.status in (401, 403):
                self.denied.setdefault(key, {})[v.role] = v.status
        for s in self.ev.steps:
            if isinstance(s.body, dict):
                fields = self.body_types.setdefault(_ep(s.method, s.template), {})
                for k, v in s.body.items():
                    fields.setdefault(k, set()).add(_type(v))
            if s.role and s.status < 400:
                self.allowed.setdefault(_ep(s.method, s.template), set()).add(s.role)
                self.basis.setdefault((_ep(s.method, s.template), s.role), set()).add("har")

    def endpoints(self) -> None:
        labels = {x.endpoint: x for x in self.ev.labels}
        declared = {r.key: r.name for r in self.ev.routes or ()}
        newer = current_versions(set(self.sources))
        for key in sorted(self.sources):
            method, path = key.split(" ", 1)
            src = self.sources[key]
            e = self.ev.amap.endpoints.get(key)
            lab = labels.get(key)
            denied = {r: s for r, s in self.denied.get(key, {}).items()
                      if r not in self.allowed.get(key, ())}
            needs, basis, anon, anon_status = self._auth(key, method, path)
            intro = self.ev.introspection
            nid = self.g.node(
                "endpoint", key, method=method, path=path, sources=sorted(src),
                undocumented=not (src & CLIENT_SURFACE), declared_only=src <= {"router", "introspection"},
                label=lab.label if lab else None, label_reason=lab.reason if lab else None,
                hits_30d=lab.hits_30d if lab else 0, hits_90d=lab.hits_90d if lab else 0,
                last_seen_in_logs=(lab.last_seen or None) if lab else None,
                statuses=sorted(e.statuses) if e else [], router_name=declared.get(key),
                response_fields=sorted(self.fields.get(key, ())),
                tenant_scoped="tenant_id" in self.fields.get(key, ()),
                roles_allowed=sorted(self.allowed.get(key, ())), roles_denied=sorted(denied),
                needs_auth=needs, auth_basis=basis, anonymous_access=anon, anonymous_status=anon_status,
                allowed_methods=list(intro.allowed_methods(path) or ()) or None if intro else None,
                exists=intro.exists(path) if intro else None,
                agent_forbidden=any(p.search(path) for p in ceiling.FORBIDDEN_TARGET_PATHS),
                newer_version=newer[key], present=True)
            self.g.edge(nid, "requires", self.g.node(
                "auth", {True: "session", False: "none", None: "unknown"}[needs]), basis=basis)
            self._params(nid, path, e)
            for role in self.allowed.get(key, ()):
                self.g.edge(self.g.node("role", role), "can_call", nid,
                            basis=sorted(self.basis.get((key, role), ())))
            for role, status in denied.items():
                self.g.edge(self.g.node("role", role), "denied", nid, status=status, basis=["crawl"])

    def _auth(self, key: str, method: str, path: str
              ) -> tuple[bool | None, str | None, bool | None, int | None]:
        """(needs a login, how we know, answers anyone, status of the anonymous GET probe)."""
        intro = self.ev.introspection
        probe = intro.anonymous(path) if intro and method == "GET" else None
        status = probe.status if probe else None
        if status in (401, 403):
            return True, "anonymous_probe", False, status
        if status is not None and 200 <= status < 300:
            return False, "anonymous_probe", True, status
        ok = self.ok_steps.get(key, [])
        if ok:
            return all(s.has_auth for s in ok), "har", None, status
        return None, None, None, status

    def _params(self, nid: str, path: str, e: Any) -> None:
        def add(location: str, name: str, kind: str, examples: list[str]) -> None:
            sensitive = is_sensitive_key(name)
            keep = ([] if sensitive or location == "body"
                    else [x for x in examples if "@" not in x][:MAX_EXAMPLES])
            pid = self.g.node("parameter", f"{nid[9:]}#{location}.{name}", location=location, param=name,
                              type=kind, sensitive=sensitive, examples=keep)
            self.g.edge(nid, "has_param", pid)

        for p in path_params(path):
            values = sorted(e.examples.get(p, ())) if e else []
            numeric = bool(values) and all(v.isdigit() for v in values)
            add("path", p, "number" if numeric else "string", values)
        if e:
            for q, values in sorted(e.query_params.items()):
                vals = sorted(values)
                add("query", q, _type(vals[0]) if vals else "unknown", vals)
            seen = self.body_types.get(nid.removeprefix("endpoint:"), {})
            for b, example in sorted(e.body_fields.items()):
                types = (seen.get(b, set()) | {_type(example)}) - {"unknown"}
                add("body", b, types.pop() if len(types) == 1 else ("mixed" if types else "unknown"), [])

    # -- who ------------------------------------------------------------------------------------
    def people(self) -> None:
        crawl = self.ev.crawl.personas if self.ev.crawl else {}
        step_tenants = {s.session: s.tenant_id for s in self.ev.steps if s.session and s.tenant_id}
        for a in self.ev.accounts:
            pid = self.g.node("persona", a.name, role=a.role, tenant=a.tenant)
            self.g.edge(pid, "has_role", self.g.node("role", a.role))
            tid = (crawl.get(a.name) or {}).get("tenant_id") or step_tenants.get(a.email)
            if tid:
                self.g.edge(pid, "member_of", self.g.node("tenant", tid, alias=a.tenant))
        uses: dict[tuple[str, str], set[str]] = {}
        for s in self.ev.steps:
            if s.tenant_id and s.status < 400:
                uses.setdefault((s.tenant_id, _ep(s.method, s.template)), set()).add("har")
        for v in (self.ev.crawl.visits if self.ev.crawl else ()):
            if v.tenant_id and 200 <= v.status < 300:
                uses.setdefault((v.tenant_id, _ep(v.method, v.template)), set()).add("crawl")
        for (tid, key), basis in sorted(uses.items()):
            if f"endpoint:{key}" in self.g.nodes:
                self.g.edge(self.g.node("tenant", tid), "uses", f"endpoint:{key}", basis=sorted(basis))

    # -- what it is for --------------------------------------------------------------------------
    def workflows(self) -> None:
        present = {k: v for k, v in self.g.of_kind("endpoint").items() if not v["agent_forbidden"]}
        for wname, wf in self.policy.workflows.items():
            wid = self.g.node("workflow", wname, title=wf.title)
            mapped: list[list[str]] = []
            for order, st in enumerate(wf.steps):
                sid = self.g.node("step", f"{wname}.{st.name}", workflow=wname, order=order,
                                  requires=[f"{wname}.{r}" for r in st.requires])
                self.g.edge(wid, "has_step", sid, order=order)
                hits = sorted(k for k, v in present.items()
                              if v["method"] == st.method and re.search(st.path, v["path"]))
                for k in hits:
                    self.g.edge(sid, "maps_to", k)
                roles = sorted({r for k in hits for r in present[k]["roles_allowed"]})
                self.g.nodes[sid].update(roles=roles, mapped=bool(hits))
                mapped.append(hits)
            observed = True
            for i in range(len(wf.steps) - 1):
                order_seen, links = self._link(mapped[i], mapped[i + 1])
                observed &= order_seen
                here, there = f"step:{wname}.{wf.steps[i].name}", f"step:{wname}.{wf.steps[i + 1].name}"
                self.g.edge(here, "next", there, observed_order=order_seen, data_flow=links)
            missing = [st.name for st, hits in zip(wf.steps, mapped, strict=True) if not hits]
            self.g.nodes[wid].update(complete=not missing, missing_steps=missing,
                                     observed=observed and not missing)

    def _link(self, first: list[str], second: list[str]) -> tuple[bool, list[str]]:
        """Was ``second`` seen after ``first`` in the recorded journeys, and which values flowed?"""
        a = sorted((s for k in first for s in self.ok_steps.get(k.removeprefix("endpoint:"), ())),
                   key=lambda s: s.idx)
        b = sorted((s for k in second for s in self.ok_steps.get(k.removeprefix("endpoint:"), ())),
                   key=lambda s: s.idx)
        seen = any(x.idx < y.idx for x in a for y in b)
        links: set[str] = set()
        for x in a:
            out = set(_pairs(x.resp))
            x_path = _path_values(x)
            for y in (y for y in b if y.idx > x.idx):
                for name, value in _pairs(y.body) + list(_path_values(y).items()):
                    for rname, rvalue in out:
                        same_id = isinstance(value, str) and looks_like_id(value)
                        if rvalue == value and (rname == name or same_id):
                            links.add(f"{rname} -> {name}")
                for name, value in _path_values(y).items():
                    if x_path.get(name) == value:
                        links.add(f"same {name}")
        return seen, sorted(links)

    def invariants(self) -> None:
        eps = {k: v for k, v in self.g.of_kind("endpoint").items() if not v["agent_forbidden"]}
        step_map = {sid[5:]: {d for d, _ in self.g.out(sid, "maps_to")} for sid in self.g.of_kind("step")}
        for inv, (kind, statement) in sorted(CATALOGUE.items()):
            iid = self.g.node("invariant", inv, invariant_kind=kind, statement=statement)
            for idx, sel in enumerate(self.policy.applicability.get(inv, ())):
                for k, v in eps.items():
                    if _matches(sel, k, v, step_map):
                        self.g.edge(iid, "applies_to", k, basis=["rule"], selectors=[idx])
        for inv, method, path in self.ev.confirmed:
            key = f"endpoint:{_ep(method, path)}"
            if f"invariant:{inv}" in self.g.nodes and key in self.g.nodes:
                self.g.edge(f"invariant:{inv}", "applies_to", key, basis=["confirmed"], confirmed=True)

    # -- where it runs ----------------------------------------------------------------------------
    def services(self) -> None:
        inv = self.ev.inventory
        if inv is None:
            return
        for svc in inv.services:
            self.g.node("service", svc.name, owner=svc.owner, environment=svc.environment,
                        path_prefixes=list(svc.path_prefixes))
        for k, v in self.g.of_kind("endpoint").items():
            if svc := inv.service_for(v["path"]):
                self.g.edge(k, "served_by", f"service:{svc.name}")
        for rec in inv.dns:
            did = self.g.node("dns", rec.name, type=rec.type, value=rec.value)
            self.g.edge(did, "points_to", f"service:{rec.service}")
        for cert in inv.certificates:
            cid = self.g.node("certificate", cert.subject, issuer=cert.issuer,
                              not_after=cert.not_after.isoformat(), sans=list(cert.sans))
            for name in cert.sans:
                if f"dns:{name}" in self.g.nodes:
                    self.g.edge(cid, "covers", f"dns:{name}")


def _pairs(obj: Any, out: list | None = None) -> list[tuple[str, Any]]:
    out = [] if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, dict | list):
                _pairs(v, out)
            elif not is_sensitive_key(str(k)) and v is not None and v != "" and not isinstance(v, bool):
                out.append((str(k), v))
    elif isinstance(obj, list):
        for v in obj[:20]:
            _pairs(v, out)
    return out


def _path_values(s: Step) -> dict[str, str]:
    pairs = zip(s.template.split("/"), s.path.split("/"), strict=False)
    return {t[1:-1]: a for t, a in pairs if t.startswith("{")}


def _matches(sel: Selector, key: str, ep: dict[str, Any], step_map: dict[str, set[str]]) -> bool:
    if sel.steps and not any(key in step_map.get(s, ()) for s in sel.steps):
        return False
    if sel.methods and ep["method"] not in sel.methods:
        return False
    if sel.path and not re.search(sel.path, ep["path"]):
        return False
    if sel.path_param is not None and bool(path_params(ep["path"])) != sel.path_param:
        return False
    if sel.response_fields_any and not set(sel.response_fields_any) & set(ep["response_fields"]):
        return False
    if sel.newer_version is not None and bool(ep.get("newer_version")) != sel.newer_version:
        return False
    return sel.role_split is None or bool(ep["roles_allowed"] and ep["roles_denied"]) == sel.role_split


def build_graph(ev: Evidence, policy: KnowledgePolicy) -> KnowledgeGraph:
    b = _Builder(ev, policy)
    b.collect()
    b.endpoints()
    b.people()
    b.workflows()
    b.invariants()
    b.services()
    notes = (ev.crawl.notes if ev.crawl else []) + (ev.introspection.notes if ev.introspection else [])
    b.g.notes.extend(notes)
    return b.g
