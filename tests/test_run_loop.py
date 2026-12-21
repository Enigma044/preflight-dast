"""Pieces of the deploy loop: test order, when a check counts as already run, and regressions."""

from __future__ import annotations

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.verifier import Finding
from preflight.orchestrator.machine import _priority, _signature
from preflight.reporting.tickets import TicketStore
from preflight.triage.triage import triage


def plan(inv: str, check: str, method: str = "GET", endpoint: str = "/x/{id}", **params) -> CheckPlan:
    return CheckPlan(invariant_id=inv, check=check, method=method, endpoint=endpoint, params=params)


def test_changed_endpoints_are_tested_riskiest_first():
    plans = [plan("INV-02@GET /a/{id}", "tenant_isolation_read"), plan("INV-03", "role_boundary"),
             plan("INV-08", "no_sensitive_exposure"), plan("INV-07", "ownership_modify", "POST"),
             plan("INV-01", "refund_bound", "POST"), plan("INV-05", "no_double_refund", "POST")]
    order = [p.invariant_id for p in sorted(plans, key=_priority)]
    # money, then exposed personal data, then changes to someone else's data, then other reads
    assert order == ["INV-01", "INV-05", "INV-08", "INV-07", "INV-02@GET /a/{id}", "INV-03"]


def test_a_check_runs_again_when_its_plan_changes():
    a = plan("INV-06", "valid_transitions", "POST", related_endpoints=["/pay"])
    same = plan("INV-06", "valid_transitions", "POST", related_endpoints=["/pay"])
    assert _signature(a) == _signature(same)
    assert _signature(a) != _signature(plan("INV-06", "valid_transitions", "POST",
                                            related_endpoints=["/pay", "/cancel"]))


def _finding(version_note: str = "") -> Finding:
    ev = {"label": "variation", "actor": "a", "method": "POST", "path": "/b/BK-1/refunds",
          "url": "http://127.0.0.1:8000/b/BK-1/refunds", "status": 200, "request_body": {"amount": 2},
          "response": "{}"}
    return Finding("INV-01", "refund_bound", "POST", "/b/{id}/refunds", [ev], [ev], 2,
                   {"money_delta_inr": 1.0, "kind": "money"}, "curl ...")


def test_a_resolved_ticket_found_again_is_reopened_as_a_regression(tmp_path):
    store, p = TicketStore(tmp_path), plan("INV-01", "refund_bound", "POST", "/b/{id}/refunds")
    t = store.file(triage([_finding()])[0], p, "v1.0.0", 1.0)
    store.add_history(t["id"], "resolved", "invariant holds on v1.1.0", status="Resolved")
    again = store.file(triage([_finding()])[0], p, "v1.3.0", 1.0)
    assert again["id"] == t["id"] and again["status"] == "Reopened"
    assert again["history"][-1]["event"] == "reopened" and "v1.3.0" in again["history"][-1]["detail"]
    assert [x["id"] for x in store.open_tickets()] == [t["id"]]  # it is retested on the next deploy
    assert "Reopened" in (tmp_path / "tickets" / f"{t['id']}.md").read_text()


def test_an_open_ticket_found_again_is_only_seen_again(tmp_path):
    store, p = TicketStore(tmp_path), plan("INV-01", "refund_bound", "POST", "/b/{id}/refunds")
    t = store.file(triage([_finding()])[0], p, "v1.0.0", 1.0)
    again = store.file(triage([_finding()])[0], p, "v1.0.1", 1.0)
    # critical: still waiting for a named human's review (Issue 9; was "Open")
    assert again["status"] == "Needs Review" and again["history"][-1]["event"] == "seen again"
    assert len(store.all()) == 1 and t["id"] == again["id"]


def test_the_confirmation_step_shows_even_when_a_person_decided_before_the_loop_got_there():
    from types import SimpleNamespace

    from preflight.orchestrator.machine import Orchestrator

    seen = []
    orch = SimpleNamespace(asked=3, rulebook=SimpleNamespace(awaiting_confirmation=lambda: [],
                                                             confirmed=lambda: ["INV-01"]),
                           _to=lambda state, msg: seen.append(state), cfg=SimpleNamespace(confirm_wait_s=5),
                           gw=SimpleNamespace(killswitch=SimpleNamespace(check=lambda: None)),
                           rs=SimpleNamespace(set=lambda **kv: None), _invariant_rows=lambda: [])
    Orchestrator._await_confirmation(orch, strict=True)
    assert seen == ["AWAITING_CONFIRM"]
    orch.asked, seen[:] = 0, []  # a later deploy that asked nothing new does not stop to ask
    Orchestrator._await_confirmation(orch, strict=False)
    assert seen == []
