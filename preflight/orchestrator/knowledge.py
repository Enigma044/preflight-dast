"""Keep the knowledge graph current: build it for each deployment, merge it into the stored one, save.

The passive sources (bundle, recorded journeys, logs, router dump, inventory fixture) cost no requests
and run on every deploy before any check. The active ones (role crawl, introspection) send read-only
requests through the gateway, so they run after the checks, on the deploys ``knowledge.yaml`` names.
Later deploys carry the last active evidence forward for endpoints whose shape has not changed.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from preflight.execution.client import ApiClient, DeployPending
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.graph import KnowledgeGraph, merge
from preflight.knowledge.inventory import InventoryError, ServiceInventory, load_inventory
from preflight.knowledge.policy import KnowledgePolicy, load_policy
from preflight.recon.crawler import CrawlReport, crawl
from preflight.recon.introspect import IntrospectionReport, introspect
from preflight.recon.router_dump import DeclaredRoute, RouterDumpError, load_router_dump
from preflight.safety.killswitch import KillSwitchEngaged

from .config import Config
from .pipeline import Recon

GRAPH_FILE = "knowledge_graph.json"
T = TypeVar("T")


def _safely(what: str, notes: list[str], fn: Callable[..., T], *args: Any) -> T | None:
    try:
        return fn(*args)
    except (KillSwitchEngaged, DeployPending):
        raise
    except Exception as exc:  # discovery is best effort; it must never end the deploy cycle
        notes.append(f"{what} failed: {type(exc).__name__}: {exc}"[:300])
        return None


class KnowledgeKeeper:
    def __init__(self, cfg: Config, client: ApiClient, policy: KnowledgePolicy | None = None):
        self.cfg, self.client = cfg, client
        self.policy = policy or load_policy()
        self.path = cfg.out_dir / GRAPH_FILE
        self.active_runs = 0
        # What a role crawl and introspection that a deploy interrupted had done, and the API map they did
        # it on: the next active run on the same map carries on from there.
        self._paused: tuple[str, CrawlReport | None, IntrospectionReport | None] | None = None
        # The graph this keeper saved last and the file's identity right after: while the file is unchanged
        # the next update merges into it instead of reading it back (the passive and the active pass of a
        # deploy share one load).
        self._saved: tuple[tuple[int, int, int], KnowledgeGraph] | None = None

    def active_due(self) -> bool:
        when = self.policy.discovery.active_on
        return when == "every_deploy" or (when == "first_deploy" and self.active_runs == 0)

    def active(self, recon: Recon, routes: list[DeclaredRoute], notes: list[str]
               ) -> tuple[CrawlReport | None, IntrospectionReport | None]:
        """Run the role crawl and the introspection. A bug in either is noted and that report is left
        out, so the graph is still built and the deploy cycle goes on; the kill switch still stops it.

        A new deploy (DeployPending from the client) stops both at once: what they finished is kept and
        the next active run on the same API map carries on from there; on a changed map it starts over."""
        d = self.policy.discovery
        sig = _map_signature(recon, routes)
        paused, self._paused = self._paused, None
        crawled, asked = (paused[1], paused[2]) if paused and paused[0] == sig else (None, None)
        if paused:
            notes.append("active discovery carried on from where a deploy interrupted it" if paused[0] == sig
                         else "active discovery started over: the API map changed since it was interrupted")
        try:
            report = _safely("role crawl", notes, crawl, self.client, self.cfg.accounts, recon.amap,
                             d.crawl.max_requests_per_persona, d.crawl.max_ids_per_template, crawled)
        except DeployPending as stop:
            self._paused = (sig, getattr(stop, "partial", None), asked)
            raise
        templates: dict[str, dict[str, list[str]]] = {}
        gets: set[str] = set()
        for e in recon.amap.endpoints.values():
            ex = templates.setdefault(e.path, {})
            for p, values in e.examples.items():
                ex.setdefault(p, sorted(values))
            if e.method == "GET":
                gets.add(e.path)
        for r in routes:
            templates.setdefault(r.template, {})
            if r.method == "GET":
                gets.add(r.template)
        try:
            intro = _safely("introspection", notes, introspect, self.client, templates, gets,
                            d.introspection.max_requests, d.introspection.methods,
                            d.introspection.anonymous_get, asked)
        except DeployPending as stop:
            self._paused = (sig, report, getattr(stop, "partial", None))
            raise
        self.active_runs += 1
        return report, intro

    @property
    def paused(self) -> bool:
        """An active run was interrupted by a deploy and waits to carry on."""
        return self._paused is not None

    def update(self, recon: Recon, version: str, bundle: str, confirmed: list[tuple[str, str, str]],
               active: bool, trigger: str = "") -> KnowledgeGraph:
        notes: list[str] = []
        routes = self._routes(version, notes)
        inventory = self._inventory(notes)
        crawl_report, intro = self.active(recon, routes, notes) if active else (None, None)
        graph = build_graph(Evidence(recon.amap, recon.labels, recon.steps, self.cfg.accounts, crawl_report,
                                     intro, routes or None, inventory, confirmed), self.policy)
        graph.notes.extend(notes)
        merged = merge(self._stored(), graph, version, bundle,
                       datetime.now(UTC).isoformat(timespec="seconds"), active=active, trigger=trigger)
        merged.save(self.path)
        stamp = _stamp(self.path)
        self._saved = (stamp, merged) if stamp else None
        return merged

    def _stored(self) -> KnowledgeGraph | None:
        """The stored graph: the one this keeper saved last while the file is still that save, else read
        from disk (first update of a run, or the file was replaced or removed meanwhile)."""
        if self._saved is not None and _stamp(self.path) == self._saved[0]:
            return self._saved[1]
        return KnowledgeGraph.load(self.path)

    def _routes(self, version: str, notes: list[str]) -> list[DeclaredRoute]:
        path: Path | None = self.cfg.routes
        if path is None:
            return []
        try:
            dump_version, routes = load_router_dump(path)
        except RouterDumpError as exc:
            notes.append(f"router dump not used: {exc}")
            return []
        if dump_version and dump_version != version:
            notes.append(f"router dump is for {dump_version}, the deploy is {version}")
        return routes

    def _inventory(self, notes: list[str]) -> ServiceInventory | None:
        if self.cfg.service_inventory is None:
            return None
        try:
            return load_inventory(self.cfg.service_inventory)
        except InventoryError as exc:
            notes.append(f"service inventory not used: {exc}")
            return None


def _stamp(path: Path) -> tuple[int, int, int] | None:
    """What tells one save of the file from another: each save writes a new file (new inode)."""
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_ino, st.st_mtime_ns, st.st_size


def _map_signature(recon: Recon, routes: list[DeclaredRoute]) -> str:
    """What the crawl and the introspection work from: the endpoints, their example ids and the declared
    routes. Interrupted work carries on only while this is the same."""
    raw = json.dumps([sorted((k, sorted((p, sorted(v)) for p, v in e.examples.items()), sorted(e.sources))
                             for k, e in recon.amap.endpoints.items()),
                      sorted((r.method, r.template) for r in routes)])
    return hashlib.sha256(raw.encode()).hexdigest()
