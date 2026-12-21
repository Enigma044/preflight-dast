"""Read JSONL access logs into per-endpoint traffic statistics (counts, last seen)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .api_map import ApiMap, path_params, templatize


@dataclass
class Traffic:
    count: int = 0
    last_seen: str = ""
    sources: set[str] | None = None
    first_seen: str = ""


OWN_SOURCES = {"preflight"}  # rows our own requests leave in a log; never counted as real traffic
OWN_AGENT = "Preflight-DAST/"


def own_request(row: dict) -> bool:
    """A row written for one of Preflight's own requests (its log source or its User-Agent)."""
    return row.get("source") in OWN_SOURCES or str(row.get("user_agent", "")).startswith(OWN_AGENT)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _rows(path: Path | str) -> list[dict]:
    return read_rows(path)[0]


def read_rows(path: Path | str) -> tuple[list[dict], int]:
    """The usable rows of a JSON-lines access log, and how many lines were not usable. A live log can end
    in a half-written line and a real one has the odd broken line: those are skipped, so one bad line never
    stops the run, but they are counted, because many of them mean the log cannot prove anything."""
    rows, bad = [], 0
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            ok = (isinstance(row, dict) and isinstance(row.get("method"), str)
                  and isinstance(row.get("path"), str) and isinstance(row.get("ts"), str)
                  and isinstance(row.get("status"), int))
            if ok:
                _parse(row["ts"])
        except ValueError:
            ok = False
        if ok:
            rows.append(row)
        else:
            bad += 1
    return rows, bad


def read_logs(path: Path | str) -> dict[str, Traffic]:
    """Map ``"METHOD /templated/path"`` -> Traffic, plus example ids via ``add_logs_to_map``. Rows of our
    own requests are left out: they show that Preflight called a route, not that anyone uses it."""
    stats: dict[str, Traffic] = {}
    for row in _rows(path):
        if own_request(row):
            continue
        key = f"{row['method']} {templatize(row['path'])}"
        t = stats.setdefault(key, Traffic(sources=set()))
        t.count += 1
        t.last_seen = max(t.last_seen, row["ts"])
        t.first_seen = min(t.first_seen or row["ts"], row["ts"])
        t.sources.add(row.get("source", ""))
    return stats


def add_logs_to_map(amap: ApiMap, path: Path | str) -> None:
    """Add endpoints seen only in traffic (zombie / shadow candidates) with example ids. Our own requests are
    left out here too: a path Preflight tried is not evidence that the route exists."""
    for row in _rows(path):
        if own_request(row):
            continue
        tmpl = templatize(row["path"])
        ep = amap.endpoint(row["method"], tmpl)
        ep.sources.add("logs")
        ep.statuses.add(row["status"])
        for tseg, aseg in zip(tmpl.split("/"), row["path"].split("?")[0].split("/"), strict=False):
            if tseg.startswith("{") and tseg[1:-1] in path_params(tmpl) and len(ep.examples.get(
                    tseg[1:-1], ())) < 8:
                ep.examples.setdefault(tseg[1:-1], set()).add(aseg)


def days_between(newer: str, older: str) -> float:
    return (_parse(newer) - _parse(older)).total_seconds() / 86400
