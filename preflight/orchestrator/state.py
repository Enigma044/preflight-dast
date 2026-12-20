"""Run state shared with the control-room UI: ``out/state.json`` (atomic writes, thread-safe).

The file is rewritten on every change, so it keeps only the newest ``MAX_EVENTS`` events; older ones are
appended to ``events.jsonl`` next to it. Together they hold every event of the run in order. Without the
cap each write grew with the run: 15 ms per event at 10,000 events, against 0.3 ms at 120.

A restart picks up the timeline where it stopped: an existing ``state.json`` is loaded and the archive
kept. Only when there is no readable ``state.json`` does the run start fresh, archive included, so the
two never disagree.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from preflight.safety.files import replace_file

MAX_EVENTS = 500


class RunState:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.archive = self.path.with_name("events.jsonl")
        self._lock = threading.Lock()
        self.data: dict[str, Any] = {
            "state": "IDLE", "version": None, "started": time.time(), "events": [], "inventory": [],
            "llm": {}, "invariants": [], "checks": {}, "tickets": [], "scoreboard": {},
            "safety": {}, "waiting_approval": None,
        }
        try:
            old = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(old, dict) or not isinstance(old.get("events"), list):
                raise ValueError("not a run state")
            self.data.update(old, restarted=time.time())
        except (OSError, ValueError):
            self.archive.unlink(missing_ok=True)  # no timeline to continue, so no archive either
        self.flush()

    def event(self, state: str, msg: str) -> None:
        with self._lock:
            self.data["state"] = state
            events = self.data["events"]
            events.append({"ts": time.time(), "state": state, "msg": msg})
            if len(events) > MAX_EVENTS:
                old, self.data["events"] = events[:-MAX_EVENTS], events[-MAX_EVENTS:]
                with self.archive.open("a", encoding="utf-8") as fh:
                    fh.write("".join(json.dumps(e, default=str) + "\n" for e in old))
        self.flush()

    def set(self, **kv: Any) -> None:
        with self._lock:
            self.data.update(kv)
        self.flush()

    def flush(self) -> None:
        with self._lock:
            replace_file(self.path, json.dumps(self.data, indent=1, default=str))
