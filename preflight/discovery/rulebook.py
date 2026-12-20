"""The rulebook: invariants proposed for this run and which a human has confirmed.

Confirmation is a human action. ``confirm_invariants`` confirms every proposed invariant that is
not low-confidence in one go ("a human confirms the set once"); low-confidence ones sit in a queue
and need ``confirm_low_confidence`` one by one. ``tests/test_no_auto_approve.py`` fails the build
if agent code calls any of these.

The rulebook lasts across deploys. A person's decision on an invariant carries over to the next deploy
when the same invariant is proposed again for the same endpoint with the same parameters and the
endpoint did not change shape; anything new or changed is proposed again and waits for a person.
Invariants not proposed on a deploy (their endpoint is gone) stay on record as inactive and never run.

The orchestrator, the operator UI and the CLI share the file, so every read and every
read-modify-write holds the same lock: no decision is lost and no read sees a half-swapped file.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from preflight.safety.approval import require_human
from preflight.safety.files import locked, read_file, replace_file

from .invariant_schema import InvariantCandidate
from .invariants import Proposal

PROPOSED, CONFIRMED, REJECTED = "proposed", "confirmed", "rejected"


class Rulebook:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    # -- agent side ---------------------------------------------------------------------------
    def propose(self, proposal: Proposal, provenance: dict[str, str] | None = None,
                changed: Iterable[tuple[str, str]] = ()) -> dict[str, int]:
        """Record a deploy's proposals; ``changed`` holds the (method, path) of endpoints whose shape
        changed since the last deploy. Returns how many decisions carried over and why others did not."""
        low, changed = set(proposal.low_confidence_ids), set(changed)
        counts = {"carried": 0, "new": 0, "endpoint changed": 0, "definition changed": 0,
                  "undecided": 0, "inactive": 0}
        with self._locked():
            old = self._read()["items"]
            items: dict[str, Any] = {}
            for c in proposal.accepted:
                inv, prev = c.model_dump(), old.get(c.id)
                moved = (c.method, c.endpoint) in changed
                if prev and prev["status"] != PROPOSED and _same(prev["invariant"], inv) and not moved:
                    items[c.id] = {**prev, "active": True}
                    counts["carried"] += 1
                    continue
                why = ("new" if prev is None else "endpoint changed" if moved
                       else "definition changed" if not _same(prev["invariant"], inv) else "undecided")
                counts[why] += 1
                items[c.id] = {"invariant": inv, "status": PROPOSED, "low_confidence": c.id in low,
                               "decided_by": None, "decided": None, "active": True, "proposed_because": why}
            for inv_id, prev in old.items():
                if inv_id not in items:
                    items[inv_id] = {**prev, "active": False}
                    counts["inactive"] += 1
            self._save({
                "provenance": provenance or {}, "prompt_version": proposal.prompt_version,
                "llm": proposal.llm, "rejected": proposal.rejected, "items": items,
            })
        return counts

    def data(self) -> dict[str, Any]:
        with self._locked():
            return self._read()

    def _read(self) -> dict[str, Any]:
        try:
            return json.loads(read_file(self.path))
        except (FileNotFoundError, ValueError):
            return {"items": {}, "rejected": [], "provenance": {}}

    def awaiting_confirmation(self) -> list[str]:
        return [i for i, v in self.data()["items"].items() if v["status"] == PROPOSED and _active(v)]

    def low_confidence_queue(self) -> list[str]:
        return [i for i, v in self.data()["items"].items()
                if v["status"] == PROPOSED and v["low_confidence"] and _active(v)]

    def confirmed(self) -> list[InvariantCandidate]:
        return [InvariantCandidate.model_validate(v["invariant"])
                for _, v in sorted(self.data()["items"].items()) if v["status"] == CONFIRMED and _active(v)]

    # -- human side ---------------------------------------------------------------------------
    def confirm_invariants(self, by: str) -> list[str]:
        """Confirm every proposed, non-low-confidence invariant. Returns the confirmed ids."""
        require_human(by)
        with self._locked():
            d = self._read()
            done = []
            for inv_id, v in d["items"].items():
                if v["status"] == PROPOSED and not v["low_confidence"] and _active(v):
                    self._decide(v, CONFIRMED, by)
                    done.append(inv_id)
            self._save(d)
        return done

    def confirm_low_confidence(self, inv_id: str, by: str) -> None:
        require_human(by)
        self._set(inv_id, CONFIRMED, by, need_low=True)

    def reject_invariant(self, inv_id: str, by: str) -> None:
        require_human(by)
        self._set(inv_id, REJECTED, by)

    # -- storage ------------------------------------------------------------------------------
    def _set(self, inv_id: str, status: str, by: str, need_low: bool = False) -> None:
        with self._locked():
            d = self._read()
            v = d["items"].get(inv_id)
            if (v is None or v["status"] != PROPOSED or not _active(v)
                    or (need_low and not v["low_confidence"])):
                raise KeyError(f"{inv_id} is not awaiting that decision")
            self._decide(v, status, by)
            self._save(d)

    def _locked(self):
        return locked(self.path.with_suffix(".lock"))

    @staticmethod
    def _decide(v: dict[str, Any], status: str, by: str) -> None:
        v.update(status=status, decided_by=by, decided=time.time())

    def _save(self, data: dict[str, Any]) -> None:
        replace_file(self.path, json.dumps(data, indent=1))


def _active(item: dict[str, Any]) -> bool:
    return item.get("active", True)  # files written before items could go inactive


def _same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """The same rule on the same place: wording, confidence and evidence may differ between runs."""
    keys = ("kind", "method", "endpoint", "params")
    return all(a.get(k) == b.get(k) for k in keys)
