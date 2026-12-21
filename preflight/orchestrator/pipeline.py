"""Recon + inventory step: build the API map with no spec and label every endpoint."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from preflight.execution.client import ApiClient
from preflight.inventory.classifier import Label, classify
from preflight.inventory.openapi_emitter import emit_openapi
from preflight.recon.api_map import ApiMap
from preflight.recon.har_parser import Step, add_to_map, load_steps
from preflight.recon.js_parser import add_js_to_map
from preflight.recon.logs import add_logs_to_map, read_logs

from .config import Config
from .inventory import InventoryKeeper

_SCRIPT = re.compile(r'<script[^>]+src="([^"]+)"')


@dataclass
class Recon:
    amap: ApiMap
    labels: list[Label]
    openapi: dict[str, Any]
    steps: list[Step]
    skipped: list[str] = field(default_factory=list)  # HAR entries left out, and why


def build_map(cfg: Config, client: ApiClient, inventory: InventoryKeeper | None = None,
              version: str = "", scripts: tuple[tuple[str, str], ...] = ()) -> Recon:
    """Fetch the front-end bundle through the gateway, read recorded journeys and logs, classify. With an
    ``inventory`` keeper the bundle is recorded for this deploy and the labels use every inventory input.
    ``scripts`` are the (src, text) bundles the watcher already fetched for this deploy: given, nothing is
    fetched again."""
    amap = ApiMap()
    if not scripts:
        page = client.call("GET", "/", label="recon: index")
        scripts = tuple((src, client.call("GET", src, label=f"recon: {src}").raw)
                        for src in _SCRIPT.findall(page.raw))
    for src, js in scripts:
        add_js_to_map(amap, js)
        if inventory is not None:
            inventory.record_bundle(src, js, version)
    skipped: list[str] = []
    steps = load_steps(cfg.har, skipped)
    add_to_map(amap, steps)
    add_logs_to_map(amap, cfg.logs_90d)
    labels = (inventory.classify(amap) if inventory is not None
              else classify(amap, read_logs(cfg.logs_30d), read_logs(cfg.logs_90d)))
    return Recon(amap, labels, emit_openapi(amap, labels, "Inferred API"), steps, skipped)
