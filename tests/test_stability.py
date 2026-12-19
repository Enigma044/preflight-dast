"""Issue 2: no single fault may crash, hang or wedge a run. Each test reproduces one fault."""

from pathlib import Path

import pytest

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution import verifier
from preflight.execution.client import Exchange, Inconclusive
from preflight.execution.flow import Flow
from preflight.execution.oracle import Account, CheckContext, CheckResult
from preflight.execution.verifier import verify
from preflight.recon.har_parser import Step
from preflight.safety.killswitch import KillSwitchEngaged

ROOT = Path(__file__).resolve().parent.parent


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


# -- approval queue lock --------------------------------------------------------------------------
_HOLD_LOCK_THEN_DIE = """
import os, signal, sys
from preflight.safety.approval import ApprovalQueue
q = ApprovalQueue(sys.argv[1])
cm = q._locked()
cm.__enter__()
os.kill(os.getpid(), signal.SIGKILL)  # crash while holding the lock
"""


@pytest.mark.skipif(not hasattr(__import__("signal"), "SIGKILL"), reason="needs SIGKILL (POSIX)")
def test_a_process_that_crashed_holding_the_approval_lock_does_not_block_the_run(tmp_path):
    import subprocess
    import sys
    import time

    from preflight.safety.approval import ApprovalQueue

    path = tmp_path / "approvals.json"
    proc = subprocess.run([sys.executable, "-c", _HOLD_LOCK_THEN_DIE, str(path)], cwd=ROOT)
    assert proc.returncode != 0  # it really died inside the lock
    t0 = time.monotonic()
    rec = ApprovalQueue(path).request("refund", "POST", "http://127.0.0.1:8000/x", "fp", "agent", "test")
    assert rec["status"] == "pending" and time.monotonic() - t0 < 1.0


def test_a_live_holder_slower_than_three_seconds_is_waited_for_not_a_timeout(tmp_path):
    import threading
    import time

    from preflight.safety.approval import ApprovalQueue

    q = ApprovalQueue(tmp_path / "approvals.json")
    held = threading.Event()

    def slow_holder():
        with q._locked():
            held.set()
            time.sleep(3.3)

    threading.Thread(target=slow_holder, daemon=True).start()
    assert held.wait(timeout=5)
    t0 = time.monotonic()
    rec = q.request("refund", "POST", "http://127.0.0.1:8000/x", "fp", "agent", "test")
    assert rec["status"] == "pending" and time.monotonic() - t0 >= 3.0


def test_a_busy_approvals_file_reads_as_not_decided_yet(monkeypatch, tmp_path):
    from preflight.safety import approval

    q = approval.ApprovalQueue(tmp_path / "approvals.json")
    rid = q.request("refund", "POST", "http://127.0.0.1:8000/x", "fp", "agent", "test")["id"]

    def busy(path):
        raise PermissionError("file is being replaced")

    monkeypatch.setattr(approval, "read_file", busy)
    assert q.get(rid) is None and q.pending() == [] and q.is_approved(rid, "fp") is False


_COUNT_UNDER_LOCK = """
import sys
from pathlib import Path
from preflight.safety.files import locked
counter = Path(sys.argv[1])
for _ in range(50):
    with locked(counter.with_suffix(".lock")):
        n = int(counter.read_text())
        counter.write_text(str(n + 1))
"""


def test_the_file_lock_keeps_processes_out_of_each_others_read_modify_write(tmp_path):
    import subprocess
    import sys

    counter = tmp_path / "n.txt"
    counter.write_text("0")
    procs = [subprocess.Popen([sys.executable, "-c", _COUNT_UNDER_LOCK, str(counter)], cwd=ROOT)
             for _ in range(4)]
    assert [p.wait(timeout=60) for p in procs] == [0, 0, 0, 0]
    assert counter.read_text() == "200"  # no lost update


# -- rulebook: two humans deciding at once --------------------------------------------------------
def _low_confidence_rulebook(path):
    from preflight.discovery.invariant_schema import InvariantCandidate
    from preflight.discovery.invariants import Proposal
    from preflight.discovery.rulebook import Rulebook

    cands = [InvariantCandidate(id=f"INV-0{i}", kind="refund_bound", statement="refund never exceeds paid",
                                method="POST", endpoint="/api/v1/bookings/{booking_id}/refunds",
                                confidence=0.4) for i in (1, 2)]
    book = Rulebook(path)
    book.propose(Proposal(accepted=cands, low_confidence_ids=["INV-01", "INV-02"]))
    return book


def test_two_humans_confirming_at_once_both_decisions_are_kept(monkeypatch, tmp_path):
    import threading

    from preflight.discovery import rulebook
    from preflight.discovery.rulebook import Rulebook

    _low_confidence_rulebook(tmp_path / "rulebook.json")
    real_read, both_read = rulebook.read_file, threading.Barrier(2)

    def read_then_wait(path):
        text = real_read(path)
        try:  # make the UI and the CLI read before either writes; a lock lets only one in
            both_read.wait(timeout=0.5)
        except threading.BrokenBarrierError:
            pass
        return text

    monkeypatch.setattr(rulebook, "read_file", read_then_wait)
    workers = [threading.Thread(target=Rulebook(tmp_path / "rulebook.json").confirm_low_confidence,
                                args=(inv, name)) for inv, name in (("INV-01", "alice"), ("INV-02", "bob"))]
    [w.start() for w in workers]
    [w.join() for w in workers]
    monkeypatch.setattr(rulebook, "read_file", real_read)
    items = Rulebook(tmp_path / "rulebook.json").data()["items"]
    assert {i: v["decided_by"] for i, v in items.items()} == {"INV-01": "alice", "INV-02": "bob"}


def test_reading_the_rulebook_waits_for_a_write_in_progress(tmp_path):
    """On Windows a read that overlaps the file swap fails; a read under the same lock never overlaps."""
    import threading
    import time

    from preflight.safety.files import locked

    book = _low_confidence_rulebook(tmp_path / "rulebook.json")
    held = threading.Event()

    def writer():  # another process writing: it holds the rulebook's lock file
        with locked(tmp_path / "rulebook.lock"):
            held.set()
            time.sleep(0.3)

    threading.Thread(target=writer, daemon=True).start()
    assert held.wait(timeout=5)
    t0 = time.monotonic()
    assert book.awaiting_confirmation() == ["INV-01", "INV-02"]
    assert time.monotonic() - t0 >= 0.25
