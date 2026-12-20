"""Counters for the safety panel, recomputed from the audit log itself rather than trusted in-memory state.

The orchestrator asks for them on every state change, so they read only the entries appended since the
last call: the cost per call stays flat however long the run lasts. Re-reading and re-verifying the whole
log each time cost 1 s per state change after an hour of a demo-paced run and 9 s (1.4 GB) after eight.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .audit import GENESIS, ChainReader
from .errors import ScopeViolation

if TYPE_CHECKING:
    from .gateway import Gateway


class SafetyCounters:
    def __init__(self, gateway: Gateway):
        self.gw = gateway
        self._reader = ChainReader(gateway.audit.path)
        self.approvals_used = 0
        self.out_of_scope = 0

    @property
    def bytes_read(self) -> int:
        return self._reader.offset

    def summary(self) -> dict[str, Any]:
        seq, digest = self.gw.audit.head  # taken first, so every entry up to it is already on disk
        for e in self._reader.follow(watch={seq}):
            data = e["data"]
            if e["event"] == "request" and data.get("channel", "target") == "target":
                try:
                    self.gw.scope.check(str(data.get("method", "")), str(data.get("url", "")))
                except ScopeViolation:
                    self.out_of_scope += 1
            elif e["event"] == "approval_used":
                self.approvals_used += 1
        r = self._reader
        at_head = GENESIS if seq == 0 else r.hash_at.get(seq)
        r.hash_at = {seq: at_head} if at_head else {}
        chain_ok = not r.error and r.entries >= seq and at_head == digest
        stats = self.gw.stats
        return {"requests_sent": stats["sent"], "refused": stats["refused"],
                "held_for_approval": stats["held"], "approvals_used": self.approvals_used,
                "out_of_scope_sent": self.out_of_scope,
                "audit_entries": r.entries, "audit_chain_ok": chain_ok,
                "kill_switch": self.gw.killswitch.is_engaged()}
