"""Change signals besides the version: new routes in the access log, 5xx spikes in the error log, the
API calls in the front-end bundle and new hosts in the DNS/certificate fixture.

All of them are local files or responses the watcher already fetched, so nothing new leaves the
machine. A signal can start a cycle or reorder checks; it never adds anything to scope.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from preflight.knowledge.graph import KnowledgeGraph
from preflight.knowledge.inventory import ServiceInventory
from preflight.recon.api_map import ApiMap, templatize
from preflight.recon.js_parser import add_js_to_map

MAX_READ = 4 * 1024 * 1024  # bytes read per look at a log, so a burst cannot stall the loop
SPIKE = 3  # 5xx responses on one endpoint since the last cycle that count as a spike


class LogTail:
    """Complete JSON lines appended to a log since the last read. A file that shrank was rotated or
    truncated, so reading starts again from the top; a missing file reads as nothing new."""

    def __init__(self, path: Path | None):
        self.path, self.offset = path, 0

    def skip_to_end(self) -> None:
        self.offset = self._size()

    def _size(self) -> int:
        try:
            return self.path.stat().st_size if self.path else 0
        except OSError:
            return 0

    def rows(self) -> list[dict[str, Any]]:
        if self.path is None:
            return []
        size = self._size()
        if size < self.offset:
            self.offset = 0
        if size == self.offset:
            return []
        try:
            with self.path.open("rb") as fh:
                fh.seek(self.offset)
                data = fh.read(MAX_READ)
        except OSError:
            return []
        end = data.rfind(b"\n")
        if end < 0:
            return []  # a line still being written
        self.offset += end + 1
        rows = []
        for line in data[:end + 1].splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue  # one bad line does not hide the rest
            if isinstance(row, dict) and all(isinstance(row.get(k), str) for k in ("method", "path")):
                rows.append(row)
        return rows


def _key(row: dict[str, Any]) -> str:
    return f"{row['method'].upper()} {templatize(row['path'])}"


def known_endpoints(graph: KnowledgeGraph | None) -> set[str] | None:
    """Endpoints of the last accepted inventory ("METHOD /template"), or None before the first map."""
    if graph is None:
        return None
    return {k.removeprefix("endpoint:") for k, v in graph.of_kind("endpoint").items()
            if v.get("present", True)}


def new_routes(rows: list[dict[str, Any]], known: set[str]) -> list[str]:
    """Templated routes in traffic that the last inventory does not have."""
    return sorted({_key(r) for r in rows} - known)


def error_spikes(rows: list[dict[str, Any]], threshold: int = SPIKE) -> list[str]:
    """Endpoints with at least ``threshold`` 5xx responses in ``rows``."""
    counts = Counter(_key(r) for r in rows if isinstance(r.get("status"), int) and r["status"] >= 500)
    return sorted(k for k, n in counts.items() if n >= threshold)


def api_calls(js: str) -> frozenset[str]:
    """The API calls ("METHOD /template") a front-end bundle makes."""
    amap = ApiMap()
    add_js_to_map(amap, js)
    return frozenset(amap.endpoints)


def hosts(inventory: ServiceInventory) -> set[str]:
    """Every host name in the DNS/certificate fixture: DNS names, certificate subjects and SANs."""
    names = {r.name for r in inventory.dns}
    for cert in inventory.certificates:
        names |= {cert.subject, *cert.sans}
    return names
