"""Keep the knowledge graph current: build it for each deployment, merge it into the stored one, save.

The passive sources (bundle, recorded journeys, logs, router dump, inventory fixture) cost no requests
and run on every deploy before any check. The active ones (role crawl, introspection) send read-only
requests through the gateway, so they run after the checks, on the deploys ``knowledge.yaml`` names.
Later deploys carry the last active evidence forward for endpoints whose shape has not changed.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from preflight.execution.client import ApiClient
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
    except KillSwitchEngaged:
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

    def active_due(self) -> bool:
        when = self.policy.discovery.active_on
        return when == "every_deploy" or (when == "first_deploy" and self.active_runs == 0)

    def active(self, recon: Recon, routes: list[DeclaredRoute], notes: list[str]
               ) -> tuple[CrawlReport | None, IntrospectionReport | None]:
        """Run the role crawl and the introspection. A bug in either is noted and that report is left
        out, so the graph is still built and the deploy cycle goes on; the kill switch still stops it."""
        d = self.policy.discovery
        report = _safely("role crawl", notes, crawl, self.client, self.cfg.accounts, recon.amap,
                         d.crawl.max_requests_per_persona, d.crawl.max_ids_per_template)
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
        intro = _safely("introspection", notes, introspect, self.client, templates, gets,
                        d.introspection.max_requests, d.introspection.methods, d.introspection.anonymous_get)
        self.active_runs += 1
        return report, intro

    def update(self, recon: Recon, version: str, bundle: str, confirmed: list[tuple[str, str, str]],
               active: bool, trigger: str = "") -> KnowledgeGraph:
        notes: list[str] = []
        routes = self._routes(version, notes)
        inventory = self._inventory(notes)
        crawl_report, intro = self.active(recon, routes, notes) if active else (None, None)
        graph = build_graph(Evidence(recon.amap, recon.labels, recon.steps, self.cfg.accounts, crawl_report,
                                     intro, routes or None, inventory, confirmed), self.policy)
        graph.notes.extend(notes)
        merged = merge(KnowledgeGraph.load(self.path), graph, version, bundle,
                       datetime.now(UTC).isoformat(timespec="seconds"), active=active, trigger=trigger)
        merged.save(self.path)
        return merged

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
