"""The full loop with plan approvals: a person approves each check plan once, never a single request."""

import threading
import time

from preflight.discovery.rulebook import Rulebook
from preflight.safety.approval import PlanApprovals
from preflight.safety.audit import AuditLog
from tests.test_orchestrator_e2e import FIRST_TICKETS, rig, stop_after  # noqa: F401 (rig is a fixture)


def test_plan_approvals_run_the_whole_loop_with_far_fewer_clicks(rig):  # noqa: F811
    orch, deploy, _, stop = rig
    orch.client.plan_approvals = True
    out = orch.cfg.out_dir
    deploy("v1.0.0", "vulnerable", True)

    def human():  # confirms invariants and approves check plans; never a single request
        book, plans = Rulebook(out / "rulebook.json"), PlanApprovals(out / "plan_approvals.json")
        while not stop.is_set():
            if book.awaiting_confirmation():
                book.confirm_invariants("alice")
                for low in book.low_confidence_queue():
                    book.confirm_low_confidence(low, "alice")
            for rec in plans.pending():
                plans.approve(rec["id"], "alice")
            time.sleep(0.02)

    def fix():
        while orch.state != "MONITORING":
            time.sleep(0.05)
        deploy("v1.1.0", "fixed", False)

    threading.Thread(target=human, daemon=True).start()
    threading.Thread(target=fix, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"

    tickets = orch.tickets.all()
    # the S33 race check runs too, but on this fully vulnerable build S09 already pays a repeat one after the
    # other, so it cannot tell a race apart and opens no ticket
    assert sorted(t["invariant_id"] for t in tickets) == FIRST_TICKETS  # INV-08: two causes (Issue 9)
    assert all(t["status"] == "Resolved" for t in tickets)
    saf = orch.safety_summary()
    assert saf["held_for_approval"] == 0 and saf["approvals_used"] == 0  # nothing needed a single click
    assert saf["plan_approvals_used"] == saf["reserved_sent"] > 0
    assert saf["approval_clicks"] == saf["plan_approval_clicks"] < saf["reserved_sent"]
    assert saf["out_of_scope_sent"] == 0 and saf["audit_chain_ok"]

    entries = list(AuditLog.iter_entries(out / "audit.jsonl"))
    granted = {e["data"]["approval_id"]: e["data"] for e in entries
               if e["event"] == "human_decision" and e["data"]["action"] == "approve_plan"}
    uses = [e["data"] for e in entries if e["event"] == "plan_approval_used"]
    versions = {d["approval_id"]: d["version"] for d in granted.values()}
    assert uses and all(u["approval_id"] in granted and u["used"] <= u["budget"] <= 12 for u in uses)
    assert set(versions.values()) == {"v1.0.0", "v1.1.0"}  # the plan id carries the deploy version
    closed = {e["data"]["approval_id"] for e in entries if e["event"] == "plan_approval_closed"}
    assert closed == set(granted)  # every plan approval ends with its check
    assert AuditLog.verify(out / "audit.jsonl").ok
