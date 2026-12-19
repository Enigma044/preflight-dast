"""Issue 2: no single fault may crash, hang or wedge a run. Each test reproduces one fault."""

import pytest

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution import verifier
from preflight.execution.client import Exchange, Inconclusive
from preflight.execution.flow import Flow
from preflight.execution.oracle import Account, CheckContext, CheckResult
from preflight.execution.verifier import verify
from preflight.recon.har_parser import Step
from preflight.safety.killswitch import KillSwitchEngaged


def _plan():
    return CheckPlan(invariant_id="INV-01", check="refund_bound", method="POST",
                     endpoint="/api/v1/bookings/{booking_id}/refunds")


def _ex(raw="{}", status=200, label="v"):
    return Exchange(label, "a", "POST", "/x", "http://127.0.0.1:8000/x", status, None, raw=raw)


# -- one bad check never ends the cycle -----------------------------------------------------------
def test_an_unexpected_exception_in_a_check_is_an_error_verdict_not_a_crash(monkeypatch):
    def broken(ctx, plan, with_control):
        raise ValueError("bug in the check")

    monkeypatch.setitem(verifier.REGISTRY, "refund_bound", broken)
    v = verify(None, _plan())
    assert v.status == "error" and "ValueError: bug in the check" in v.reason and v.finding is None


def test_the_kill_switch_still_stops_the_run_from_inside_a_check(monkeypatch):
    def killed(ctx, plan, with_control):
        raise KillSwitchEngaged("operator")

    monkeypatch.setitem(verifier.REGISTRY, "refund_bound", killed)
    with pytest.raises(KillSwitchEngaged):
        verify(None, _plan())


def test_a_violation_with_no_recorded_proof_is_inconclusive(monkeypatch):
    results = iter([CheckResult("INV-01", True, True, []), CheckResult("INV-01", True, None, [])])
    monkeypatch.setitem(verifier.REGISTRY, "refund_bound", lambda *a: next(results))
    v = verify(None, _plan())
    assert v.status == "inconclusive" and "no evidence" in v.reason and v.finding is None


def test_an_error_during_retest_is_recorded_and_the_ticket_stays_open(monkeypatch, tmp_path):
    from preflight.reporting import retest
    from preflight.reporting.tickets import TicketStore

    store = TicketStore(tmp_path)
    store.get = lambda tid: {"plan": _plan().model_dump()}
    seen = []
    store.add_history = lambda tid, event, note, status=None: seen.append((event, status))

    def broken(ctx, plan, with_control):
        raise KeyError("user")

    monkeypatch.setitem(retest.REGISTRY, "refund_bound", broken)
    assert retest.retest_ticket(None, store, "FIND-INV-01", "v2") == "error"
    assert seen == [("retest error", None)]


class _Client:
    """Answers every call with one canned response."""

    def __init__(self, raw, status=200):
        self.raw, self.status = raw, status

    def call(self, method, path, **kw):
        return _ex(self.raw, self.status, kw.get("label", ""))


def test_login_without_a_user_object_is_inconclusive_not_a_key_error():
    acct = Account("acme_agent", "acme", "agent", "agent@acme.test", "pw")
    ctx = CheckContext(_Client('{"token": "t"}'), None, [acct], {"endpoints": []})
    with pytest.raises(Inconclusive, match="no user"):
        ctx.login(acct)


def _step(idx, method, path, template, body, resp):
    return Step(idx, method, path, template, {}, body, 200, resp, "agent@acme.test", "agent", "T-1",
                "login" not in path)


def _steps():
    return [_step(0, "POST", "/api/v1/auth/login", "/api/v1/auth/login",
                  {"email": "agent@acme.test"}, {"token": "rec"}),
            _step(1, "POST", "/api/v1/holds", "/api/v1/holds", {}, {"hold_id": "H-1", "price": 100}),
            _step(2, "POST", "/api/v1/bookings/H-1/pay", "/api/v1/bookings/{bid}/pay",
                  {"amount": 100}, {"status": "paid"})]


def test_a_list_response_during_setup_does_not_crash_the_flow():
    flow = Flow(_Client("[1, 2]"), _steps())
    run = flow.prepare(2)  # the login and the hold both answer with a JSON list
    assert run.tokens["agent@acme.test"] == ""
    assert flow.quote_for(run, 2, "amount") is None


def test_a_list_body_or_response_in_the_recording_does_not_crash_quote_for():
    steps = _steps()
    steps[1].resp = [100]
    steps[2].body = [100]
    flow = Flow(_Client('{"price": 100}'), steps)
    assert flow.quote_for(flow.prepare(2), 2, "amount") is None


def test_an_error_in_the_role_crawl_or_introspection_is_noted_not_fatal(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from preflight.orchestrator import knowledge
    from preflight.orchestrator.knowledge import KnowledgeKeeper

    def broken(*a, **k):
        raise TypeError("unexpected response shape")

    keeper = KnowledgeKeeper(SimpleNamespace(out_dir=tmp_path, accounts=[]), client=None)
    recon = SimpleNamespace(amap=SimpleNamespace(endpoints={}))
    monkeypatch.setattr(knowledge, "crawl", broken)
    monkeypatch.setattr(knowledge, "introspect", lambda *a: "introspection report")
    notes: list[str] = []
    assert keeper.active(recon, [], notes) == (None, "introspection report")
    assert notes == ["role crawl failed: TypeError: unexpected response shape"]

    monkeypatch.setattr(knowledge, "introspect", broken)
    notes.clear()
    assert keeper.active(recon, [], notes) == (None, None)
    assert len(notes) == 2 and notes[1].startswith("introspection failed: TypeError")

    def killed(*a, **k):
        raise KillSwitchEngaged("operator")

    monkeypatch.setattr(knowledge, "crawl", killed)
    with pytest.raises(KillSwitchEngaged):
        keeper.active(recon, [], notes)
