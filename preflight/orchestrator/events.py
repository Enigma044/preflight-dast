"""Deploy events: every signal that a deploy may have happened, kept in ``out/events.json`` with its
processing state.

Sources: ``poll`` (the watcher saw a new version or bundle) and ``webhook`` (CI/CD called
``POST /api/hooks/deploy``). An event never authorises traffic. It only wakes the loop, which still
reads the live version through the gateway and tests what the scope allows.

States: ``queued`` -> ``processing`` (a cycle for that version started) -> ``processed`` (the cycle
finished). A cycle that is interrupted leaves its events ``processing`` until a later cycle for the same
version finishes. A queued event for an older version than the one now live arrived out of order: it is
``superseded`` and the note says by what. A second delivery of the same ``deploy_id`` is dropped and
counted. The orchestrator, the control-room webhook and the CLI share the file under one lock.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from preflight.safety.files import locked, read_file, replace_file
from preflight.safety.redaction import scrub

MAX_EVENTS = 1000  # oldest settled events are dropped beyond this


def version_key(version: str) -> tuple:
    """Order versions like v1.10.0 > v1.9.2; a version with no numbers sorts first."""
    return tuple(int(n) for n in re.findall(r"\d+", version))


class EventLog:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def add(self, *, deploy_id: str, version: str, source: str, environment: str = "", commit: str = "",
            release_notes: str = "", changed_areas: list[str] | tuple[str, ...] = (),
            ) -> dict[str, Any] | None:
        """Store an event. Returns None when the same ``deploy_id`` was already received."""
        with self._locked():
            d = self._read()
            if any(e["deploy_id"] == deploy_id for e in d["events"]):
                d["duplicates"] += 1
                self._save(d)
                return None
            event = {"id": f"EV-{d['next']:05d}", "deploy_id": deploy_id, "version": version,
                     "source": source, "environment": environment, "commit": commit,
                     # untrusted text from CI: secrets and card numbers are masked before it is stored
                     "release_notes": scrub(release_notes), "changed_areas": list(changed_areas),
                     "received": time.time(), "state": "queued", "note": ""}
            d["next"] += 1
            d["events"].append(event)
            self._save(d)
            return event

    def start(self, version: str) -> list[dict[str, Any]]:
        """A cycle for the live ``version`` begins: its queued events become ``processing``; queued events
        of older versions are superseded. Returns this version's events (for their release notes)."""
        with self._locked():
            d = self._read()
            mine = []
            for e in d["events"]:
                if e["version"] == version and e["state"] in ("queued", "processing"):
                    e["state"] = "processing"
                    mine.append(e)
                elif e["state"] == "queued" and version_key(e["version"]) < version_key(version):
                    e["state"] = "superseded"
                    e["note"] = f"arrived out of order: {version} was already live"
            self._save(d)
            return mine

    def finish(self, version: str) -> None:
        with self._locked():
            d = self._read()
            for e in d["events"]:
                if e["version"] == version and e["state"] == "processing":
                    e["state"] = "processed"
                    e["processed"] = time.time()
            self._save(d)

    def all(self) -> list[dict[str, Any]]:
        with self._locked():
            return self._read()["events"]

    def stats(self) -> dict[str, int]:
        with self._locked():
            d = self._read()
        out = {"duplicates": d["duplicates"]}
        for e in d["events"]:
            out[e["state"]] = out.get(e["state"], 0) + 1
        return out

    def mtime(self) -> float:
        try:
            return self.path.stat().st_mtime
        except OSError:
            return 0.0

    # -- storage ------------------------------------------------------------------------------
    def _locked(self):
        return locked(self.path.with_suffix(".lock"))

    def _read(self) -> dict[str, Any]:
        try:
            d = json.loads(read_file(self.path))
            if isinstance(d, dict) and isinstance(d.get("events"), list):
                return {"next": d.get("next", len(d["events"]) + 1), "duplicates": d.get("duplicates", 0),
                        "events": d["events"]}
        except (FileNotFoundError, ValueError):
            pass
        return {"next": 1, "duplicates": 0, "events": []}

    def _save(self, d: dict[str, Any]) -> None:
        settled = [e for e in d["events"] if e["state"] in ("processed", "superseded")]
        while len(d["events"]) > MAX_EVENTS and settled:
            d["events"].remove(settled.pop(0))
        replace_file(self.path, json.dumps(d, indent=1))
