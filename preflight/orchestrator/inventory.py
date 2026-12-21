"""Keep the API inventory current: label every endpoint on each deploy, run the inventory's own read-only
discovery once, and write ``out/inventory.json``, ``out/inventory.md`` and ``out/openapi.json``.

Passive, every deploy, no requests: the log export and window, the documented spec, the deployed route
manifest, the gateway config, the live bundle (recorded per deploy), the DNS/certificate history and the
archive capture list. Active, on the deploys ``knowledge.yaml`` names (after the checks, like the crawl):
hidden-path probing and fetching the old bundles the archive names from the target, both budgeted and
through the gateway. What they found is kept in ``out/inventory_state.json`` for later deploys.

A missing or invalid fixture is noted and left out; the inventory never ends a deploy cycle.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, TypeVar

from preflight.execution.client import ApiClient, DeployPending
from preflight.inventory import report as inventory_report
from preflight.inventory.bundles import BundleHistory
from preflight.inventory.classifier import Inputs, Label, classify
from preflight.inventory.openapi_emitter import emit_openapi
from preflight.inventory.policy import InventoryPolicy, load_inventory_policy
from preflight.inventory.sources import (
    host_timeline,
    load_archive,
    load_documented_spec,
    load_gateway_routes,
    load_host_history,
    load_log_export,
    url_host,
)
from preflight.inventory.telemetry import assess_window
from preflight.knowledge.graph import KnowledgeGraph
from preflight.knowledge.inventory import load_inventory
from preflight.recon.api_map import ApiMap, templatize
from preflight.recon.logs import read_logs, read_rows
from preflight.recon.probe import candidates, probe
from preflight.recon.router_dump import load_router_dump
from preflight.safety.files import read_file, replace_file
from preflight.safety.killswitch import KillSwitchEngaged

from .config import Config

STATE_FILE = "inventory_state.json"
MAX_REMEMBERED = 2000  # endpoints whose returned field names are remembered across deploys
T = TypeVar("T")


def _safely(what: str, notes: list[str], fn: Callable[..., T], *args: Any) -> T | None:
    try:
        return fn(*args)
    except (KillSwitchEngaged, DeployPending):
        raise
    except Exception as exc:  # inventory inputs are best effort; they must never end the deploy cycle
        notes.append(f"{what} not used: {type(exc).__name__}: {exc}"[:300])
        return None


class InventoryKeeper:
    def __init__(self, cfg: Config, client: ApiClient, policy: InventoryPolicy | None = None):
        self.cfg, self.client = cfg, client
        self.policy = policy or load_inventory_policy()
        self.bundles = BundleHistory(cfg.out_dir / "bundles.json")
        self.state_path = cfg.out_dir / STATE_FILE
        self.state: dict[str, Any] = self._load_state()
        self.notes: list[str] = []
        self.labels: list[Label] = []

    def _load_state(self) -> dict[str, Any]:
        try:
            data = json.loads(read_file(self.state_path))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    # -- passive, every deploy ---------------------------------------------------------------------------
    def record_bundle(self, url: str, js: str, version: str) -> None:
        self.bundles.record(js, url, version, "live")
        self.bundles.save()

    def inputs(self) -> Inputs:
        cfg, notes = self.cfg, self.notes
        export = _safely("log export declaration", notes, load_log_export, cfg.log_export) \
            if cfg.log_export else None
        rows, bad = _safely("access log", notes, read_rows, cfg.logs_90d) or ([], 0)
        window = assess_window(rows, bad, export, self.policy.window)
        spec = _safely("documented spec", notes, load_documented_spec, cfg.documented_spec) \
            if cfg.documented_spec else None
        manifest = None
        if cfg.routes:
            dump = _safely("route manifest", notes, load_router_dump, cfg.routes)
            manifest = {r.key for r in dump[1]} if dump else None
        gateway = _safely("gateway route config", notes, load_gateway_routes, cfg.gateway_routes) \
            if cfg.gateway_routes else None
        return Inputs(window=window, spec=spec or set(), spec_given=spec is not None, manifest=manifest,
                      gateway=gateway, added=self.bundles.added(self.policy.labels.new_within_days),
                      found=self.found(), policy=self.policy)

    def classify(self, amap: ApiMap) -> list[Label]:
        self.notes = []
        self.labels = classify(amap, read_logs(self.cfg.logs_30d), read_logs(self.cfg.logs_90d),
                               self.inputs())
        return self.labels

    def found(self) -> dict[str, set[str]]:
        """Endpoints only the inventory's own discovery found: probes, old bundles, archive captures."""
        out: dict[str, set[str]] = {}
        for key in self.state.get("probe", {}).get("found", []):
            out.setdefault(key, set()).add("probe")
        for key in self.bundles.dropped():
            out.setdefault(key, set()).add("old_bundle")
        for key in self.state.get("archive", {}).get("paths", []):
            out.setdefault(key, set()).add("archive")
        return out

    # -- active, after the checks ------------------------------------------------------------------------
    def active(self, amap: ApiMap, version: str) -> None:
        """Hidden-path probing and the archived bundles: each budgeted, GET only, through the gateway."""
        known: dict[str, set[str]] = {}
        examples: dict[str, dict[str, list[str]]] = {}
        for e in amap.endpoints.values():
            known.setdefault(e.path, set()).add(e.method)
            for p, vals in e.examples.items():
                examples.setdefault(e.path, {}).setdefault(p, sorted(vals))
        p = self.policy.probe
        cands = candidates(known, examples, p.versions, p.prefixes, p.max_candidates, self.policy.excluded)
        rep = _safely("hidden-path probing", self.notes, probe, self.client, cands, p.max_requests)
        if rep is not None:
            self.state["probe"] = {
                "version": version, "candidates": rep.candidates, "requests": rep.requests,
                "budget": p.max_requests, "notes": rep.notes[:10],
                "hits": [{"template": h.template, "path": h.path, "status": h.status, "exists": h.exists,
                          "why": h.why, "allow": list(h.allow)} for h in rep.hits],
                "found": sorted({k for h in rep.found() for k in h.keys()})}
        _safely("archive bundles", self.notes, self._archive, version)
        replace_file(self.state_path, json.dumps(self.state, indent=1) + "\n")

    def _tested_hosts(self) -> set[str]:
        """Host names the fixtures say point at the address the gateway sends to."""
        base = url_host(self.cfg.base_url)
        names = {base}
        if self.cfg.host_history:
            hist = _safely("host history", self.notes, load_host_history, self.cfg.host_history)
            names |= {n for n, h in host_timeline(hist).items() if h["address"] == base} if hist else set()
        return names

    def _archive(self, version: str) -> None:
        """Paths the archive captured on the tested hosts; old bundles among them are fetched from the target
        (``archive.max_bundles``) and their API calls recorded. Captures on other hosts are not touched."""
        if not self.cfg.archive:
            return
        arch = load_archive(self.cfg.archive)
        tested = self._tested_hosts()
        paths, fetched = set(), 0
        for c in sorted(arch.captures, key=lambda c: c.timestamp):
            if c.host not in tested or (self.policy.excluded(c.path) and not c.path.endswith(".js")):
                continue
            if c.path.endswith(".js"):
                if fetched >= self.policy.archive.max_bundles:
                    continue
                fetched += 1
                ex = self.client.call("GET", c.path, label=f"archive: old bundle {c.path}", actor="inventory",
                                      purpose="discovery")
                if ex.ok and ex.raw:
                    self.bundles.record(ex.raw[:2_000_000], c.path, "", "archive", c.when)
            else:
                paths.add(f"GET {templatize(c.path)}")
        self.bundles.save()
        self.state["archive"] = {"paths": sorted(paths), "bundles_fetched": fetched, "version": version}

    # -- the report -----------------------------------------------------------------------------------
    def write(self, amap: ApiMap, graph: KnowledgeGraph | None, checks: list[dict[str, str]], version: str
              ) -> dict[str, Any]:
        nodes = {v["name"]: v for v in graph.of_kind("endpoint").values() if v.get("present", True)} \
            if graph else {}
        # field names a route returned, kept across deploys: active discovery runs on the first deploy only
        seen = self.state.setdefault("fields", {})
        for key, n in nodes.items():
            if n.get("response_fields") and (key in seen or len(seen) < MAX_REMEMBERED):
                seen[key] = {"fields": sorted(n["response_fields"])[:50], "seen_on": version}
        services = _safely("service inventory", self.notes, load_inventory, self.cfg.service_inventory) \
            if self.cfg.service_inventory else None
        hist = _safely("host history", self.notes, load_host_history, self.cfg.host_history) \
            if self.cfg.host_history else None
        hosts = host_timeline(hist) if hist else {}
        if self.cfg.archive and (arch := _safely("archive", self.notes, load_archive, self.cfg.archive)):
            for c in arch.captures:  # hosts the archive saw but no DNS/CT snapshot did
                hosts.setdefault(c.host, {"address": "", "first_seen": c.when, "last_seen": c.when,
                                          "sources": ["archive"], "current": False})
        ctx = inventory_report.Context(
            nodes=nodes, checks=checks, services=services, found_by=self.found(),
            dropped=self.bundles.dropped(),
            hosts=hosts, tested_host=url_host(self.cfg.base_url), bundles=self.bundles.items,
            probe=self.state.get("probe", {}), version=version, fields_seen=seen)
        rep = inventory_report.build(self.labels, ctx)
        replace_file(self.state_path, json.dumps(self.state, indent=1) + "\n")
        rep["notes"] = list(dict.fromkeys(self.notes))
        inventory_report.write(rep, self.cfg.out_dir)
        spec_name = self.cfg.documented_spec.name if self.cfg.documented_spec else None
        replace_file(self.cfg.out_dir / "openapi.json", json.dumps(emit_openapi(
            amap, self.labels, "Inferred API (generated by Preflight)", rep["endpoints"], spec_name, nodes),
            indent=1) + "\n")
        return rep
