"""Every front-end bundle or mobile build seen, per deploy, and the API calls each one makes.

The live bundle is recorded on every deploy; old bundles and decommissioned mobile builds named in the
archive fixture are fetched once (by the knowledge keeper, through the gateway). A route that an older
bundle called and the current one does not is "no longer called by the front end": a zombie candidate.
Only routes are kept, never the bundle text. Bounded: at most ``MAX_BUNDLES`` entries.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from preflight.recon.api_map import ApiMap
from preflight.recon.js_parser import add_js_to_map, bundle_hash
from preflight.safety.files import read_file, replace_file

MAX_BUNDLES = 50
MAX_ROUTES = 500
MAX_FIRST_LIVE = 2000


def routes_of(js: str) -> list[str]:
    amap = ApiMap()
    add_js_to_map(amap, js)
    return sorted(amap.endpoints)[:MAX_ROUTES]


class BundleHistory:
    def __init__(self, path: Path):
        self.path = path
        self.items: list[dict[str, Any]] = []
        self.live: list[str] = []  # hash of the live bundle per deploy, when it changed
        # route -> the day a live bundle first called it; "" for the routes of the first live bundle seen
        self.first_live: dict[str, str] = {}
        try:
            data = json.loads(read_file(self.path))
        except (OSError, ValueError):
            return
        if isinstance(data, dict):
            self.items = [b for b in data.get("bundles") or [] if isinstance(b, dict)
                          and isinstance(b.get("routes"), list) and isinstance(b.get("hash"), str)]
            known = {b["hash"] for b in self.items}
            self.live = [h for h in data.get("live") or [] if h in known]
            first = data.get("first_live")
            if isinstance(first, dict):
                self.first_live = {k: v for k, v in first.items() if isinstance(v, str)}

    def record(self, js: str, url: str, version: str, source: str, when: str = "") -> dict[str, Any]:
        """Add a bundle (``source``: live | archive), or mark an already known one as seen on ``version``."""
        h = bundle_hash(js)
        entry = next((b for b in self.items if b["hash"] == h), None)
        if entry is None:
            entry = {"hash": h, "url": url, "source": source, "versions": [], "captured": when,
                     "routes": routes_of(js)}
            self.items = (self.items + [entry])[-MAX_BUNDLES:]
        if version and version not in entry["versions"]:
            entry["versions"] = (entry["versions"] + [version])[-20:]
        if source == "live" and (not self.live or self.live[-1] != h):
            day = "" if not self.live else (when or date.today().isoformat())
            for k in entry["routes"]:
                if len(self.first_live) < MAX_FIRST_LIVE:
                    self.first_live.setdefault(k, day)
            self.live = (self.live + [h])[-MAX_BUNDLES:]
        return entry

    def save(self) -> None:
        replace_file(self.path, json.dumps({"bundles": self.items, "live": self.live,
                                            "first_live": self.first_live}, indent=1) + "\n")

    def _get(self, h: str) -> dict[str, Any] | None:
        return next((b for b in self.items if b["hash"] == h), None)

    def current(self) -> dict[str, Any] | None:
        return self._get(self.live[-1]) if self.live else None

    def added(self, within_days: int, today: date | None = None) -> dict[str, str]:
        """Routes the current live bundle calls that the first live bundle seen did not, first called by a
        live bundle in the last ``within_days`` days."""
        cur, today = self.current(), today or date.today()
        out = {}
        for k in cur["routes"] if cur else ():
            day = self.first_live.get(k, "")
            try:
                if day and (today - date.fromisoformat(day)).days <= within_days:
                    out[k] = f"added to the front-end bundle on {day}"
            except ValueError:
                continue
        return out

    def dropped(self) -> dict[str, list[str]]:
        """Route -> the older bundles that called it, for routes the current bundle no longer calls."""
        cur = self.current()
        now = set(cur["routes"]) if cur else set()
        out: dict[str, list[str]] = {}
        for b in self.items:
            if b is cur:
                continue
            for k in b["routes"]:
                if k not in now:
                    out.setdefault(k, [])
                    if b["url"] not in out[k]:
                        out[k].append(b["url"])
        return out
