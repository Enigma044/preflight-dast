"""Issue 2: no single fault may crash, hang or wedge a run. Each test reproduces one fault."""

import functools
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
    store.record_retest = lambda tid, version, outcome, note, deployed_at=None: seen.append((tid, outcome))

    def broken(ctx, plan, with_control):
        raise KeyError("user")

    monkeypatch.setitem(retest.REGISTRY, "refund_bound", broken)
    assert retest.retest_ticket(None, store, "FIND-INV-01", "v2") == "error"
    assert seen == [("FIND-INV-01", "error")]  # recorded as an error; record_retest keeps the status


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


# -- torn audit line ------------------------------------------------------------------------------
def _gateway(policy, out):
    from preflight.safety.gateway import Gateway

    return Gateway(out_dir=out, scope_path=policy / "scope.yaml", limits_path=policy / "limits.yaml",
                   reserved_path=policy / "reserved_actions.yaml")


def _log_with_torn_tail(out):
    """Three good entries, then a crash part-way through writing the fourth."""
    import json

    from preflight.safety.audit import AuditLog

    log = AuditLog(out / "audit.jsonl")
    for i in range(3):
        log.append("request", i=i)
    whole = json.dumps({"seq": 4, "ts": 1.0, "event": "request", "data": {"i": 3}, "prev": "x", "hash": "y"})
    with (out / "audit.jsonl").open("a") as fh:
        fh.write(whole[:25])  # no newline: the process died mid-write
    return whole[:25]


def test_a_torn_last_audit_line_is_set_aside_and_the_gateway_starts(policy, tmp_path):
    import json

    from preflight.safety.audit import AuditLog

    out = tmp_path / "out"
    out.mkdir()
    torn = _log_with_torn_tail(out)
    gw = _gateway(policy, out)
    try:
        assert not gw.killswitch.is_engaged()
        assert (out / "audit.jsonl.torn").read_text() == torn
        events = [json.loads(x) for x in (out / "audit.jsonl").read_text().splitlines()]
        assert [e["event"] for e in events][3:5] == ["recovered_torn_line", "gateway_start"]
        assert events[3]["data"]["bytes"] == len(torn) and AuditLog.verify(out / "audit.jsonl").ok
    finally:
        gw.close()


def test_a_broken_line_in_the_middle_of_the_audit_chain_still_trips_the_kill_switch(policy, tmp_path):
    from preflight.safety.audit import AuditLog
    from preflight.safety.errors import PolicyError

    out = tmp_path / "out"
    log = AuditLog(out / "audit.jsonl")
    for i in range(3):
        log.append("request", i=i)
    lines = (out / "audit.jsonl").read_text().splitlines()
    lines[1] = lines[1][:30]
    (out / "audit.jsonl").write_text("\n".join(lines) + "\n")
    with pytest.raises(PolicyError, match="failed verification"):
        _gateway(policy, out)
    assert not (out / "audit.jsonl.torn").exists()


def test_a_cut_last_entry_that_the_head_file_already_recorded_is_tampering(policy, tmp_path):
    import json

    from preflight.safety.audit import AuditLog
    from preflight.safety.errors import PolicyError

    out = tmp_path / "out"
    log = AuditLog(out / "audit.jsonl")
    for i in range(4):
        log.append("request", i=i)
    text = (out / "audit.jsonl").read_text()
    (out / "audit.jsonl").write_text(text[:-40])  # someone cut the end of entry 4, which was acknowledged
    assert json.loads((out / "audit.jsonl.head").read_text())["seq"] == 4
    with pytest.raises(PolicyError, match="failed verification"):
        _gateway(policy, out)


def test_each_audit_entry_is_one_write_and_is_synced_to_disk(monkeypatch, tmp_path):
    import os

    from preflight.safety import audit

    writes, syncs, real_write = [], [], os.write
    monkeypatch.setattr(audit.os, "write", lambda fd, b: writes.append(b) or real_write(fd, b))
    monkeypatch.setattr(audit.os, "fsync", lambda fd: syncs.append(fd))
    log = audit.AuditLog(tmp_path / "audit.jsonl")
    log.append("request", body="x" * 20_000)  # larger than a buffered writer's chunk
    assert len(writes) == 1 and writes[0].endswith(b"\n") and len(syncs) == 1


# -- a long run: reading the audit log must not grow with its size ---------------------------------
def _write_chain(path, n, start_seq=1, prev=None):
    """A valid audit chain of ``n`` request entries, written fast (no fsync). Returns the head."""
    import json

    from preflight.safety.audit import GENESIS, _digest

    prev = prev or GENESIS
    with path.open("a", encoding="utf-8") as fh:
        for seq in range(start_seq, start_seq + n):
            data = {"method": "GET", "url": f"http://127.0.0.1:8000/api/v1/bookings/BK-{seq}",
                    "channel": "target", "headers": {"accept": "*/*"}, "body": "x" * 300}
            digest = _digest(prev, seq, 1.0, "request", data)
            fh.write(json.dumps({"seq": seq, "ts": 1.0, "event": "request", "data": data,
                                 "prev": prev, "hash": digest}, separators=(",", ":")) + "\n")
            prev = digest
    return start_seq + n - 1, prev


def test_verify_streams_the_log_instead_of_loading_it(tmp_path):
    import tracemalloc

    from preflight.safety.audit import AuditLog

    p = tmp_path / "audit.jsonl"
    head = _write_chain(p, 20_000)
    size_mb = p.stat().st_size / 1e6
    tracemalloc.start()
    v = AuditLog.verify(p, expected_head=head)
    peak_mb = tracemalloc.get_traced_memory()[1] / 1e6
    tracemalloc.stop()
    assert v.ok and v.entries == 20_000
    assert size_mb > 8 and peak_mb < 2, f"{peak_mb:.1f} MB peak to verify a {size_mb:.1f} MB log"


def test_the_gateway_starts_on_a_long_log_without_loading_it(policy, tmp_path):
    import tracemalloc

    out = tmp_path / "out"
    out.mkdir()
    _write_chain(out / "audit.jsonl", 20_000)
    tracemalloc.start()
    gw = _gateway(policy, out)
    peak_mb = tracemalloc.get_traced_memory()[1] / 1e6
    tracemalloc.stop()
    gw.close()
    assert peak_mb < 5, f"{peak_mb:.1f} MB peak to start on a 20,000-entry log"


def test_the_safety_summary_reads_only_entries_added_since_the_last_one(policy, tmp_path):
    from preflight.safety.summary import SafetyCounters

    out = tmp_path / "out"
    out.mkdir()
    seq, prev = _write_chain(out / "audit.jsonl", 5_000)
    gw = _gateway(policy, out)
    try:
        counters = SafetyCounters(gw)
        first = counters.summary()
        assert first["audit_chain_ok"] and first["audit_entries"] == gw.audit.head[0]
        before = counters.bytes_read
        gw.audit.append("approval_used", approval_id="apr-1")
        second = counters.summary()
        line = (out / "audit.jsonl").read_bytes().splitlines(keepends=True)[-1]
        assert counters.bytes_read - before == len(line)  # only the new entry was read
        assert second["approvals_used"] == first["approvals_used"] + 1
        assert second["audit_entries"] == first["audit_entries"] + 1 and second["audit_chain_ok"]
    finally:
        gw.close()


def test_the_safety_summary_still_counts_out_of_scope_requests_found_in_the_log(policy, tmp_path):
    from preflight.safety.summary import SafetyCounters

    out = tmp_path / "out"
    out.mkdir()
    gw = _gateway(policy, out)
    try:
        counters = SafetyCounters(gw)
        assert counters.summary()["out_of_scope_sent"] == 0
        gw.audit.append("request", method="GET", url="http://evil.example/x", channel="target")
        assert counters.summary()["out_of_scope_sent"] == 1
    finally:
        gw.close()


def test_the_safety_summary_notices_an_edited_entry(policy, tmp_path):
    from preflight.safety.summary import SafetyCounters

    out = tmp_path / "out"
    out.mkdir()
    gw = _gateway(policy, out)
    try:
        counters = SafetyCounters(gw)
        assert counters.summary()["audit_chain_ok"]
        gw.audit.append("request", method="GET", url="http://127.0.0.1:8000/a", channel="target")
        with (out / "audit.jsonl").open("a") as fh:  # someone appends a forged line
            fh.write('{"seq": 99, "ts": 1, "event": "request", "data": {}, "prev": "x", "hash": "y"}\n')
        assert counters.summary()["audit_chain_ok"] is False
    finally:
        gw.close()


def test_a_torn_tail_longer_than_one_read_chunk_is_set_aside_whole(tmp_path):
    from preflight.safety.audit import AuditLog

    p = tmp_path / "audit.jsonl"
    _write_chain(p, 3)
    good = p.read_bytes()
    p.write_bytes(good + b'{"seq": 4, "data": "' + b"x" * 150_000)
    torn = AuditLog.set_aside_torn_tail(p)
    assert len(torn) > 150_000 and p.read_bytes() == good and AuditLog.verify(p).ok
    assert AuditLog.set_aside_torn_tail(p) == b""  # a clean log is left alone


# -- state.json stays small on a long run ---------------------------------------------------------
def test_state_json_keeps_the_newest_events_and_archives_the_rest_in_order(tmp_path):
    import json

    from preflight.orchestrator.state import MAX_EVENTS, RunState

    rs = RunState(tmp_path / "state.json")
    for i in range(MAX_EVENTS + 120):
        rs.event("CHECKING", f"event {i}")
    kept = json.loads((tmp_path / "state.json").read_text())["events"]
    archived = [json.loads(x) for x in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert len(kept) == MAX_EVENTS and len(archived) == 120
    assert [e["msg"] for e in archived + kept] == [f"event {i}" for i in range(MAX_EVENTS + 120)]


def test_a_restart_keeps_the_whole_timeline_in_order(tmp_path):
    import json

    from preflight.orchestrator.state import MAX_EVENTS, RunState

    rs = RunState(tmp_path / "state.json")
    for i in range(MAX_EVENTS + 5):
        rs.event("CHECKING", f"event {i}")
    again = RunState(tmp_path / "state.json")  # the process restarted with the same out/
    again.event("MONITORING", "after the restart")
    archived = [json.loads(line)["msg"] for line in (tmp_path / "events.jsonl").read_text().splitlines()]
    msgs = archived + [e["msg"] for e in again.data["events"]]
    assert msgs == [f"event {i}" for i in range(MAX_EVENTS + 5)] + ["after the restart"]
    assert "restarted" in again.data


def test_with_no_readable_state_the_run_starts_fresh_archive_included(tmp_path):
    from preflight.orchestrator.state import MAX_EVENTS, RunState

    rs = RunState(tmp_path / "state.json")
    for i in range(MAX_EVENTS + 5):
        rs.event("CHECKING", f"event {i}")
    (tmp_path / "state.json").write_text("{torn")
    fresh = RunState(tmp_path / "state.json")
    assert not (tmp_path / "events.jsonl").exists() and fresh.data["events"] == []


def test_phase_times_in_metrics_include_archived_events(tmp_path):
    import json

    from bench.metrics import collect

    archived = [{"ts": 0.0, "state": "MAPPING", "msg": ""}, {"ts": 10.0, "state": "CHECKING", "msg": ""}]
    (tmp_path / "events.jsonl").write_text("\n".join(json.dumps(e) for e in archived) + "\n")
    (tmp_path / "state.json").write_text(json.dumps({"events": [{"ts": 25.0, "state": "DONE", "msg": ""}]}))
    m = collect(tmp_path, [], 25.0, "done")
    assert m["phases_s"] == {"MAPPING": 10.0, "CHECKING": 15.0}


# -- approvals.json does not grow forever ---------------------------------------------------------
def test_expired_approvals_are_dropped_when_the_queue_is_next_written(tmp_path):
    import json

    from preflight.safety.approval import ApprovalQueue

    now = [1000.0]
    q = ApprovalQueue(tmp_path / "approvals.json", ttl_s=100, wall_clock=lambda: now[0])
    used = q.request("refund", "POST", "http://127.0.0.1:8000/a", "fp-a", "agent", "t")["id"]
    q.approve(used, "alice")
    assert q.claim(used, "fp-a")
    denied = q.request("refund", "POST", "http://127.0.0.1:8000/b", "fp-b", "agent", "t")["id"]
    q.deny(denied, "alice", "no")
    now[0] += 50
    live = q.request("refund", "POST", "http://127.0.0.1:8000/c", "fp-c", "agent", "t")["id"]
    # the used one left the file when it was claimed; the denied one stays until it expires
    assert set(json.loads((tmp_path / "approvals.json").read_text())) == {denied, live}

    now[0] += 60  # the denied one is past its expiry (plus clock skew), the live one is not
    q.request("refund", "POST", "http://127.0.0.1:8000/d", "fp-d", "agent", "t")
    kept = json.loads((tmp_path / "approvals.json").read_text())
    assert used not in kept and denied not in kept and live in kept and len(kept) == 2
    q.consume(used)  # consuming a record that has already been dropped is not an error


# -- the target's sessions and mailbox do not grow forever ------------------------------------------
@pytest.fixture
def fresh_world():
    from target.store import world

    world.reset()
    yield world
    world.reset()


def test_expired_sessions_are_removed_when_the_next_one_is_created(fresh_world):
    from target import identity

    old = identity.new_session("u2")
    fresh_world.clock_offset += identity.CONFIG.session_ttl + 1  # the first session has expired
    live = identity.new_session("u3")
    assert old.id not in fresh_world.sessions and live.id in fresh_world.sessions


def test_the_mail_sink_keeps_only_the_newest_messages(fresh_world):
    from target import identity

    for i in range(identity.MAIL_KEEP + 50):
        identity.deliver("agent@acme.test", "reset", f"message {i}")
    assert len(fresh_world.mail) == identity.MAIL_KEEP
    assert fresh_world.mail[-1]["subject"] == f"message {identity.MAIL_KEEP + 49}"
    assert fresh_world.mail[0]["subject"] == "message 50"


# -- knowledge_graph.json does not grow forever -----------------------------------------------------
def _graph(*paths, extra=None):
    from preflight.knowledge.graph import KnowledgeGraph

    g = KnowledgeGraph()
    for p in paths:
        g.node("endpoint", f"GET {p}", method="GET", path=p, needs_auth=True, allowed_methods=["GET"],
               statuses=[200], response_fields=["id", "name"], sources=["har", "router"], hits_30d=3,
               router_name=p.strip("/") or "index", **(extra or {}))
    return g


def _deploy(stored, current, version):
    """One deploy cycle as the orchestrator runs it: a passive merge, then the active one."""
    from preflight.knowledge.graph import merge

    return merge(merge(stored, current, version, active=False), current, version, active=True)


def test_only_the_last_two_deployments_keep_their_endpoint_shapes():
    g = None
    for v in ("v1", "v2", "v3", "v4"):
        g = _deploy(g, _graph("/a", "/b"), v)
    assert [("shapes" in d) for d in g.deployments] == [False, False, True, True]
    assert all(set(d) >= {"version", "added", "removed", "changed", "notes"} for d in g.deployments)


def test_the_diff_is_still_right_after_older_shapes_are_dropped():
    g = None
    for v in ("v1", "v2", "v3"):
        g = _deploy(g, _graph("/a", "/b"), v)
    # v4 adds /c and changes /a. The active re-merge of v4 diffs against v3 again, so v3 keeps its shapes.
    changed = _graph("/b", "/c")
    changed.node("endpoint", "GET /a", method="GET", path="/a", needs_auth=False, allowed_methods=["GET"])
    g = _deploy(g, changed, "v4")
    last = g.deployments[-1]
    assert (last["added"], last["removed"], last["changed"]) == (["endpoint:GET /c"], [], ["endpoint:GET /a"])


def test_a_removed_endpoint_keeps_a_summary_only():
    g = _deploy(None, _graph("/a", "/gone"), "v1")
    g = _deploy(g, _graph("/a"), "v2")
    g = _deploy(g, _graph("/a"), "v3")
    gone = g.nodes["endpoint:GET /gone"]
    assert gone == {"kind": "endpoint", "name": "GET /gone", "method": "GET", "path": "/gone",
                    "first_seen": "v1", "last_seen": "v1", "present": False, "removed_in": "v2"}
    g = _deploy(g, _graph("/a", "/gone"), "v4")  # it comes back: a fresh node, first seen kept
    back = g.nodes["endpoint:GET /gone"]
    assert back["present"] is True and back["first_seen"] == "v1" and "removed_in" not in back


# -- a damaged knowledge graph keeps its valid part -------------------------------------------------
def _stored_graph(tmp_path):
    import json

    g = _deploy(None, _graph("/a", "/b"), "v1")
    g = _deploy(g, _graph("/a", "/b", "/c"), "v2")
    path = tmp_path / "knowledge_graph.json"
    g.save(path)
    return path, json.loads(path.read_text())


def _damage(path, data, mutate):
    import json

    original = json.dumps(data)
    mutate(data)
    path.write_text(json.dumps(data))
    return path.read_bytes(), original


def test_one_bad_edge_drops_that_edge_only_and_keeps_the_original_as_bak(tmp_path):
    from preflight.knowledge.graph import KnowledgeGraph

    path, data = _stored_graph(tmp_path)
    edges = len(data["edges"])
    damaged, _ = _damage(path, data, lambda d: d["edges"][0].update(dst="endpoint:GET /nope"))
    g = KnowledgeGraph.load(path)
    assert len(g.edges) == edges - 1 and len(g.nodes) == len(data["nodes"])
    assert [d["version"] for d in g.deployments] == ["v1", "v2"]
    assert path.with_name("knowledge_graph.json.bak").read_bytes() == damaged
    assert len(g.notes) == 1 and "dropped 1 edge" in g.notes[0] and "endpoint:GET /nope" in g.notes[0]


def test_a_bad_node_drops_it_and_its_edges_without_a_crash(tmp_path):
    from preflight.knowledge.graph import KnowledgeGraph

    path, data = _stored_graph(tmp_path)
    _damage(path, data, lambda d: d["nodes"].update({"endpoint:GET /a": ["junk"]}))
    g = KnowledgeGraph.load(path)
    assert "endpoint:GET /a" not in g.nodes and "endpoint:GET /b" in g.nodes
    assert all("endpoint:GET /a" not in (s, d) for s, _, d in g.edges)
    assert "dropped 1 node" in g.notes[0]


@pytest.mark.parametrize("mutate", [lambda d: d.update(nodes=[]), lambda d: d.update(edges={}),
                                    lambda d: d.update(deployments="v1"), lambda d: d.clear()])
def test_a_graph_with_the_wrong_shape_restarts_history_without_a_crash(tmp_path, mutate):
    from preflight.knowledge.graph import KnowledgeGraph

    path, data = _stored_graph(tmp_path)
    damaged, _ = _damage(path, data, mutate)
    g = KnowledgeGraph.load(path)
    assert g is not None and "history restarted" in g.notes[0]
    assert path.with_name("knowledge_graph.json.bak").read_bytes() == damaged


def test_a_cut_off_graph_file_is_kept_as_bak_and_history_restarts(tmp_path):
    from preflight.knowledge.graph import KnowledgeGraph

    path, _ = _stored_graph(tmp_path)
    path.write_bytes(path.read_bytes()[:500])
    g = KnowledgeGraph.load(path)
    assert g.nodes == {} and "history restarted" in g.notes[0]
    assert len(path.with_name("knowledge_graph.json.bak").read_bytes()) == 500


def test_an_intact_graph_loads_with_no_note_and_no_bak(tmp_path):
    from preflight.knowledge.graph import KnowledgeGraph

    path, data = _stored_graph(tmp_path)
    g = KnowledgeGraph.load(path)
    assert g.to_dict() == data and g.notes == [] and not path.with_name("knowledge_graph.json.bak").exists()


# -- generating the HAR leaves a live target in the same process alone ------------------------------
def test_recording_journeys_does_not_touch_a_live_target_in_the_same_process(fresh_world):
    from target import bugs, gen_data, identity

    saved = (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys)
    try:
        bugs.deploy("v1.1.0", "fixed", ["S03"])
        live = identity.new_session("u2")
        identity.deliver("agent@acme.test", "reset", "live message")
        fresh_world.bookings["BK-1001"]["status"] = "cancelled"
        before = (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys)
        digest = fresh_world.digest()

        gen_data.journeys()

        assert (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys) == before
        assert fresh_world.digest() == digest and live.id in fresh_world.sessions
        assert fresh_world.mail[-1]["subject"] == "live message"
    finally:
        bugs.state.version, bugs.state.mode, bugs.state.patched, bugs.state.deploys = saved


# -- the target's login neither blocks other requests nor counts lockout on two clocks --------------
@pytest.fixture
def fixed_build(fresh_world):
    from target import bugs

    saved = (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys)
    bugs.deploy("v1.0.0", "fixed")
    yield fresh_world
    bugs.state.version, bugs.state.mode, bugs.state.patched, bugs.state.deploys = saved


def _logins(passwords):
    """Send the logins at once, on one event loop as uvicorn does. Returns their status codes."""
    import asyncio

    import httpx

    from target.app import app

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            rs = await asyncio.gather(*(c.post("/api/v1/auth/login",
                                               json={"email": "agent@acme.test", "password": pw})
                                        for pw in passwords))
        return [r.status_code for r in rs]

    return asyncio.run(run())


def test_login_hashes_the_password_off_the_event_loop(fixed_build, monkeypatch):
    import asyncio

    import target.app
    from target.identity import check_password

    on_loop = []

    def spy(uid, password):
        try:
            asyncio.get_running_loop()
            on_loop.append(True)
        except RuntimeError:
            on_loop.append(False)
        return check_password(uid, password)

    monkeypatch.setattr(target.app, "check_password", spy)
    assert _logins(["Test-Pass-1!"]) == [200] and on_loop == [False]


def test_parallel_wrong_guesses_cannot_get_past_the_lockout_together(fixed_build, monkeypatch):
    import time

    import target.app
    from target.identity import CONFIG

    checked = []

    def slow_wrong(uid, password):  # a slow hash, so every guess is in flight at the same time
        checked.append(password)
        time.sleep(0.05)
        return False

    monkeypatch.setattr(target.app, "check_password", slow_wrong)
    codes = _logins([f"guess-{i}" for i in range(CONFIG.lockout_after * 3)])
    assert len(checked) == CONFIG.lockout_after
    assert codes.count(401) == CONFIG.lockout_after and codes.count(429) == CONFIG.lockout_after * 2


def test_the_login_lockout_ends_on_the_identity_clock(fixed_build):
    from target.identity import CONFIG

    assert set(_logins(["wrong"] * CONFIG.lockout_after)) == {401}
    assert _logins(["Test-Pass-1!"]) == [429]
    fixed_build.clock_offset += CONFIG.lockout_window + 1  # identity time moves on, as in the other tests
    assert _logins(["Test-Pass-1!"]) == [200]


# -- malformed input gets a 4xx from the target, not a 500 ------------------------------------------
@pytest.fixture(params=["vulnerable", "fixed"])
def target_client(request, fresh_world):
    from fastapi.testclient import TestClient

    from target import bugs
    from target.app import app

    saved = (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys)
    bugs.deploy("v1.0.0", request.param)
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    bugs.state.version, bugs.state.mode, bugs.state.patched, bugs.state.deploys = saved


@pytest.mark.parametrize("payload", [b"[]", b'"x"', b"1", b"null", b'{"booking_id": ["BK-1001"]}',
                                     b'{"booking_id": {"a": 1}}',
                                     b'{"booking_id": "BK-1001", "supplier_status": ["confirmed"]}'])
def test_the_supplier_webhook_answers_400_to_a_payload_that_is_not_a_booking_update(target_client, payload):
    import hashlib
    import hmac

    from target.store import SUPPLIER_SECRET

    sig = hmac.new(SUPPLIER_SECRET, payload, hashlib.sha256).hexdigest()
    r = target_client.post("/webhooks/supplier", content=payload, headers={"x-supplier-signature": sig})
    assert r.status_code == 400 and "trace" not in r.text


@pytest.mark.parametrize("path", ["/api/v1/auth/login", "/api/v1/auth/step-up",
                                  "/api/v1/auth/password-reset/request",
                                  "/api/v1/auth/password-reset/confirm",
                                  "/api/v1/agency/profile/email/confirm"])
def test_a_request_body_that_is_not_utf8_is_a_400_not_a_500(target_client, path):
    # With a JSON content type FastAPI already answers 400; with none it fails decoding the body.
    for body in (b"\xff\xfe", b'{"email": "\xff", "password": "x"}'):
        r = target_client.post(path, content=body)
        assert r.status_code == 400 and "trace" not in r.text


@pytest.mark.parametrize("path,body", [
    ("/api/v1/auth/login", b'{"email": "a", "x": Infinity}'),
    ("/api/v1/auth/password-reset/confirm", b'{"token": "x", "pax": NaN}'),
    ("/api/v1/holds", b'{"offer_id": 1, "nights": 1, "pax": -Infinity}'),
])
def test_infinity_or_nan_in_an_invalid_body_is_a_422_not_a_500(target_client, path, body):
    import json

    from target.store import PASSWORD

    tok = target_client.post("/api/v1/auth/login",
                             json={"email": "agent@acme.test", "password": PASSWORD}).json()["token"]
    r = target_client.post(path, content=body, headers={"content-type": "application/json",
                                                        "authorization": "Bearer " + tok})
    assert r.status_code == 422 and json.loads(r.text)["detail"]  # strict JSON: no bare Infinity or NaN


def test_other_validation_errors_keep_fastapis_body(target_client):
    r = target_client.post("/api/v1/auth/login", json={"email": "a"})
    assert r.status_code == 422
    assert r.json() == {"detail": [{"type": "missing", "loc": ["body", "password"], "msg": "Field required",
                                    "input": {"email": "a"}}]}


# -- an expired login is renewed once, never used to turn a real 401 into a 200 ---------------------
class _Sessions:
    """A target whose logins hand out t1, t2, ... and which accepts only the tokens in ``live``."""

    def __init__(self, refuse_all=False):
        self.issued, self.live, self.calls, self.refuse_all = 0, set(), [], refuse_all

    def call(self, method, path, *, token=None, label="", **kw):
        if path.endswith("/auth/login"):
            self.issued += 1
            tok = f"t{self.issued}"
            self.live.add(tok)
            self.calls.append(("login", tok))
            body = f'{{"token": "{tok}", "user": {{"id": "u2", "tenant_id": "T1", "role": "agent"}}}}'
            return _ex(body, 200, label)
        self.calls.append((path, token))
        ok = token in self.live and not self.refuse_all
        return _ex("{}", 200 if ok else 401, label)


def _ctx(target):
    return CheckContext(target, None, [Account("acme_agent", "acme", "agent", "agent@acme.test", "pw")],
                        {"endpoints": []})


def test_a_401_for_an_expired_cached_login_logs_in_again_and_retries_once():
    target = _Sessions()
    ctx = _ctx(target)
    tok = ctx.login(ctx.accounts[0]).token
    target.live.clear()  # the session expired on the target
    assert ctx.call("GET", "/x", token=tok).status == 200
    assert target.calls == [("login", "t1"), ("/x", "t1"), ("login", "t2"), ("/x", "t2")]


def test_a_401_for_a_token_the_context_did_not_issue_is_the_answer():
    target = _Sessions()
    ctx = _ctx(target)
    ctx.login(ctx.accounts[0])
    assert ctx.call("GET", "/x", token="replayed-by-a-flow").status == 401
    assert ctx.call("GET", "/x").status == 401  # no credentials at all
    assert [c for c in target.calls if c[0] == "login"] == [("login", "t1")]


def test_a_401_that_survives_a_fresh_login_is_returned_and_not_retried_again():
    target = _Sessions(refuse_all=True)  # the endpoint refuses even valid tokens
    ctx = _ctx(target)
    tok = ctx.login(ctx.accounts[0]).token
    assert ctx.call("GET", "/x", token=tok).status == 401
    assert ctx.call("GET", "/x", token=ctx.login(ctx.accounts[0]).token).status == 401
    assert target.calls == [("login", "t1"), ("/x", "t1"), ("login", "t2"), ("/x", "t2"), ("/x", "t2")]


def test_a_stale_token_kept_by_a_check_is_retried_with_the_newer_one_without_another_login():
    target = _Sessions()
    ctx = _ctx(target)
    stale = ctx.login(ctx.accounts[0]).token  # a check keeps the token in a variable
    target.live.clear()
    ctx.call("GET", "/a", token=stale)  # renews the login: t2
    assert ctx.call("GET", "/b", token=stale).status == 200
    assert target.calls[-1] == ("/b", "t2") and target.issued == 2


# -- setups reuse one login per account for the cycle --------------------------------------------------
def test_setups_reuse_one_login_per_account():
    target = _Sessions()
    flow = Flow(target, _steps())
    first, second = flow.prepare(2), flow.prepare(2)
    assert target.calls == [("login", "t1"), ("/api/v1/holds", "t1"), ("/api/v1/holds", "t1")]
    assert first.tokens == second.tokens == {"agent@acme.test": "t1"}
    assert second.live[0] is first.live[0]  # the reused login still feeds id and price lookups


def test_a_reused_login_that_expired_logs_in_again_and_retries_the_step_once():
    target = _Sessions()
    flow = Flow(target, _steps())
    flow.prepare(2)
    target.live.clear()  # the session expired on the target
    run = flow.prepare(2)
    assert target.calls[2:] == [("/api/v1/holds", "t1"), ("login", "t2"), ("/api/v1/holds", "t2")]
    assert run.tokens == {"agent@acme.test": "t2"}
    flow.prepare(2)
    assert target.calls[-1] == ("/api/v1/holds", "t2") and target.issued == 2  # the new login is reused


def test_a_401_in_setup_after_a_fresh_login_is_inconclusive_and_not_retried():
    target = _Sessions(refuse_all=True)
    flow = Flow(target, _steps())
    with pytest.raises(Inconclusive, match="returned 401"):
        flow.prepare(2)
    assert target.calls == [("login", "t1"), ("/api/v1/holds", "t1")]


def test_a_check_request_with_an_expired_setup_login_logs_in_again_and_retries_once():
    target = _Sessions()
    ctx = CheckContext(target, Flow(target, _steps()), [], {"endpoints": []})
    run = ctx.flow.prepare(2)
    stale = run.tokens["agent@acme.test"]
    target.live.clear()  # the session expired on the target
    assert ctx.call("POST", "/api/v1/bookings/H-1/pay", token=stale).status == 200
    before = len(target.calls)
    ctx.flow.prepare(2)  # the next setup reuses the renewed login
    assert ctx.call("GET", "/x", token=stale).status == 200  # a check that kept the old token: no new login
    assert target.calls[before:] == [("/api/v1/holds", "t2"), ("/x", "t1"), ("/x", "t2")]
    assert target.issued == 2


def test_a_401_for_a_renewed_setup_login_is_the_answer_and_remembered():
    target = _Sessions()
    ctx = CheckContext(target, Flow(target, _steps()), [], {"endpoints": []})
    token = ctx.flow.prepare(2).tokens["agent@acme.test"]
    target.refuse_all = True  # from now on the endpoint refuses even valid tokens
    assert ctx.call("GET", "/x", token=token).status == 401  # renewed once, still refused
    before = len(target.calls)
    assert ctx.call("GET", "/x", token=token).status == 401  # remembered: no login, no second try
    assert target.calls[before:] == [("/x", "t1")]
    assert [c for c in target.calls if c[0] == "login"] == [("login", "t1"), ("login", "t2")]


# -- a bad command line or config gives a clear error, not a traceback ------------------------------
def _demo_config():
    import yaml

    return yaml.safe_load((ROOT / "demo" / "config.yaml").read_text(encoding="utf-8"))


def _write_config(tmp_path, data):
    import yaml

    # Credentials are no longer in the config: give the copy the git-ignored file the demo config names,
    # so each test still fails (or passes) on the field it is about.
    creds = tmp_path / "target" / "data" / "test_accounts.yaml"
    creds.parent.mkdir(parents=True, exist_ok=True)
    creds.write_text(yaml.safe_dump({"accounts": {a["name"]: {"email": f"{a['name']}@x.test",
                                                              "password": "Synthetic-Pw-1"}
                                                  for a in _demo_config()["accounts"]}}), encoding="utf-8")
    (tmp_path / "demo").mkdir(exist_ok=True)
    p = tmp_path / "demo" / "config.yaml"
    p.write_text("" if data is None else yaml.safe_dump(data), encoding="utf-8")
    return p


@pytest.mark.parametrize("change,where", [
    (lambda d: None, "empty"),
    (lambda d: {k: v for k, v in d.items() if k != "target"}, "target"),
    # credentials live in the vault, never in the config: a password there is an error
    (lambda d: {**d, "accounts": [{**d["accounts"][0], "password": "Test-Pass-1!"}]}, "accounts.0.password"),
    (lambda d: {**d, "approval_wait_seconds": "two minutes"}, "approval_wait_seconds"),
    (lambda d: {**d, "accounts": "acme_admin"}, "accounts"),
    (lambda d: {**d, "accounts": []}, "accounts"),
    (lambda d: {**d, "aproval_wait_seconds": 5}, "aproval_wait_seconds"),  # a typo is not ignored
    (lambda d: {**d, "poll_seconds": 0}, "poll_seconds"),
])
def test_a_bad_config_is_a_config_error_naming_the_field(tmp_path, change, where):
    from preflight.orchestrator.config import ConfigError, load_config

    p = _write_config(tmp_path, change(_demo_config()))
    with pytest.raises(ConfigError, match=where.replace(".", r"\.")) as err:
        load_config(p)
    assert str(p) in str(err.value)


def test_the_demo_config_still_loads_the_same(tmp_path, monkeypatch):
    from preflight.orchestrator.config import load_config
    from preflight.safety.vault import env_names

    for name in ("acme_admin", "acme_agent", "acme_sub", "beta_admin", "beta_agent", "beta_sub"):
        email_var, password_var = env_names(name)  # as CI or `make demo` would provide them
        monkeypatch.setenv(email_var, f"{name.split('_')[1]}@{name.split('_')[0]}.test")
        monkeypatch.setenv(password_var, "Test-Pass-1!")
    cfg = load_config(ROOT / "demo" / "config.yaml")
    assert cfg.base_url == "http://127.0.0.1:8000" and cfg.har == ROOT / "target" / "data" / "journeys.har"
    assert cfg.routes == ROOT / "target" / "data" / "routes.json" and cfg.out_dir == ROOT / "out"
    assert (cfg.approval_wait_s, cfg.confirm_wait_s, cfg.poll_s, cfg.monitor_timeout_s) == (120, 120, 1, 120)
    assert cfg.post_fix_sweep is True and [a.name for a in cfg.accounts][:2] == ["acme_admin", "acme_agent"]
    assert cfg.accounts[0].password == "Test-Pass-1!"


def _orchestrator_cli(*args):
    import subprocess
    import sys

    return subprocess.run([sys.executable, "-m", "preflight.orchestrator", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=60)


def test_config_flag_with_no_value_is_a_usage_error_not_an_index_error():
    r = _orchestrator_cli("--config")
    assert r.returncode == 2 and "--config" in r.stderr and "Traceback" not in r.stderr


def test_a_bad_config_stops_the_cli_with_one_clear_line(tmp_path):
    p = _write_config(tmp_path, {k: v for k, v in _demo_config().items() if k != "target"})
    r = _orchestrator_cli("--config", str(p))
    assert r.returncode == 2 and "Traceback" not in r.stderr and "target" in r.stderr


# -- malformed recorded journeys are left out, never a crash ---------------------------------------
@functools.cache
def _recorded_login():
    """One recorded login entry. Generated here, like the rest of the suite: target/data/ exists only
    after `make data`, and CI does not run it."""
    from target import gen_data

    entries = gen_data.journeys()["log"]["entries"]
    return next(e for e in entries if e["request"]["url"].endswith("/auth/login"))


def _login_entry():
    import copy

    return copy.deepcopy(_recorded_login())


def _har(tmp_path, *entries):
    import json

    p = tmp_path / "j.har"
    p.write_text(json.dumps({"log": {"entries": list(entries)}}), encoding="utf-8")
    return p


def _edit(entry, value, *path):
    import copy

    e = copy.deepcopy(entry)
    d = e
    for k in path[:-1]:
        d = d[k]
    if value is KeyError:
        del d[path[-1]]
    else:
        d[path[-1]] = value
    return e


@pytest.mark.parametrize("text", ['{"token": "t", "user": null}', "[1, 2]", '{"token": "t", "user": "u2"}'])
def test_a_login_answer_without_a_user_object_still_starts_the_session(tmp_path, text):
    from preflight.recon.har_parser import load_steps

    (step,) = load_steps(_har(tmp_path, _edit(_login_entry(), text, "response", "content", "text")))
    assert step.session == "agent@acme.test" and step.role is None and step.tenant_id is None


@pytest.mark.parametrize("change", [  # applied in the test, so collecting the tests reads no file
    None,
    (KeyError, "response"),
    (5, "request", "url"),
    ("200", "response", "status"),
    ([{"value": "x"}], "request", "headers"),
    ([{"name": "a"}], "request", "queryString"),
], ids=["not-an-object", "no-response", "url-number", "status-string", "header-no-name", "query-no-value"])
def test_a_malformed_entry_is_left_out_with_a_reason_and_the_rest_is_kept(tmp_path, change):
    from preflight.recon.api_map import ApiMap
    from preflight.recon.har_parser import add_to_map, load_steps

    bad = "junk" if change is None else _edit(_login_entry(), *change)

    skipped = []
    steps = load_steps(_har(tmp_path, bad, _login_entry()), skipped)
    assert [(s.idx, s.session, s.role) for s in steps] == [(0, "agent@acme.test", "agent")]
    assert len(skipped) == 1 and skipped[0].startswith("entry 0: ")
    amap = ApiMap()
    add_to_map(amap, steps)
    amap.to_dict()  # a string status used to crash here, when the statuses were sorted


def test_a_list_request_body_is_kept_as_a_list(tmp_path):
    from preflight.recon.api_map import ApiMap
    from preflight.recon.har_parser import add_to_map, load_steps

    listed = _edit(_login_entry(), '[{"email": "a"}]', "request", "postData", "text")
    steps = load_steps(_har(tmp_path, listed))
    assert steps[0].body == [{"email": "a"}] and steps[0].session is None
    add_to_map(ApiMap(), steps)


def test_a_file_that_is_not_a_har_or_is_too_big_is_a_clear_error(tmp_path, monkeypatch):
    from preflight.recon import har_parser
    from preflight.recon.har_parser import HarError, load_steps

    (tmp_path / "x.har").write_text('{"entries": []}', encoding="utf-8")
    with pytest.raises(HarError, match="no log.entries"):
        load_steps(tmp_path / "x.har")
    (tmp_path / "y.har").write_text("{cut", encoding="utf-8")
    with pytest.raises(HarError, match="cannot read"):
        load_steps(tmp_path / "y.har")
    p = _har(tmp_path, _login_entry())
    monkeypatch.setattr(har_parser, "MAX_HAR_BYTES", p.stat().st_size - 1)
    monkeypatch.setattr(type(p), "read_text", lambda *a, **k: pytest.fail("read a file over the limit"))
    with pytest.raises(HarError, match="limit"):
        load_steps(p)


def test_the_run_reports_how_many_har_entries_were_left_out(tmp_path):
    import json
    import random
    from types import SimpleNamespace

    from preflight.orchestrator.pipeline import build_map
    from target import gen_data

    rows = gen_data.access_logs(90, random.Random(20261119))
    (tmp_path / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    (tmp_path / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"),
                                        encoding="utf-8")
    cfg = SimpleNamespace(har=_har(tmp_path, "junk", _login_entry()),
                          logs_30d=tmp_path / "l30.jsonl", logs_90d=tmp_path / "l90.jsonl")
    recon = build_map(cfg, _Client("<html></html>"))
    assert len(recon.steps) == 1 and len(recon.skipped) == 1


def test_an_unusable_har_stops_the_cli_before_any_request(tmp_path):
    cfg = _demo_config()
    (tmp_path / "bad.har").write_text('{"entries": []}', encoding="utf-8")
    cfg["inputs"]["har"] = str(tmp_path / "bad.har")  # absolute, so root-relative resolution keeps it
    r = _orchestrator_cli("--config", str(_write_config(tmp_path, cfg)))
    assert r.returncode == 2 and "Traceback" not in r.stderr and "inputs.har" in r.stderr


# -- the two entry points that had no test -----------------------------------------------------------
def test_gen_data_main_writes_inputs_the_run_can_use(tmp_path, monkeypatch, fresh_world):
    import json
    from datetime import timedelta

    from preflight.recon.har_parser import load_steps
    from target import gen_data
    from target.app import FEATURE_ROUTES

    monkeypatch.setattr(gen_data, "OUT", tmp_path / "data")
    gen_data.main()
    out = tmp_path / "data"
    first = {n: (out / n).read_bytes() for n in ("access_30d.jsonl", "access_90d.jsonl", "routes.json")}
    recent = [json.loads(x) for x in first["access_30d.jsonl"].splitlines()]
    full = [json.loads(x) for x in first["access_90d.jsonl"].splitlines()]
    cutoff = (gen_data.ANCHOR - timedelta(days=30)).isoformat().replace("+00:00", "Z")
    assert recent == [r for r in full if r["ts"] >= cutoff] and len(full) > len(recent) > 0
    skipped = []
    assert len(load_steps(out / "journeys.har", skipped)) > 30 and skipped == []
    routes = json.loads(first["routes.json"])
    assert routes["version"] == "v1.0.0"
    unreleased = set(FEATURE_ROUTES)  # routes of features v1.0.0 does not include
    assert [(r["method"], r["path"], r["name"]) for r in routes["routes"]] == [
        r for r in gen_data.flat_routes() if (r[0], r[1]) not in unreleased]
    gen_data.main()  # same seed, same logs and routes (the HAR's session tokens are random)
    assert {n: (out / n).read_bytes() for n in first} == first


def test_python_m_target_serves_the_app_on_loopback_only(monkeypatch):
    import importlib
    import runpy

    import uvicorn

    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(app=app, **kw))
    runpy.run_module("target", run_name="__main__")
    module, attr = seen.pop("app").split(":")
    from target.app import app

    assert getattr(importlib.import_module(module), attr) is app
    assert seen == {"host": "127.0.0.1", "port": 8000}


# -- installs are reproducible ----------------------------------------------------------------------
def test_every_requirement_is_pinned_to_one_version():
    import re

    lines = [x.strip() for x in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()]
    reqs = [x for x in lines if x and not x.startswith("#")]
    pinned = re.compile(r"[a-z0-9][a-z0-9._-]*==[0-9][0-9A-Za-z.+-]*")
    assert reqs and [x for x in reqs if not pinned.fullmatch(x)] == []


def test_the_test_client_imports_without_a_warning():
    import subprocess
    import sys

    r = subprocess.run([sys.executable, "-W", "error", "-c", "import fastapi.testclient"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-500:]


def test_ci_runs_on_the_oldest_and_newest_python_we_support():
    import yaml

    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8-sig"))
    assert {"3.12", "3.14"} <= set(ci["jobs"]["test"]["strategy"]["matrix"]["python-version"])


# -- masking learned secrets costs the same however many have been learned --------------------------
def _reference_mask(known, text):
    """The masking rule written the slow, obvious way: mark every character of every occurrence of
    every learned value, then replace each run of marked characters that overlap as one span."""
    from preflight.safety.redaction import REDACTED

    spans = sorted((i, i + len(v)) for v in known for i in range(len(text)) if text.startswith(v, i))
    out, pos, merged = [], 0, []
    for start, end in spans:
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    for start, end in merged:
        out += [text[pos:start], REDACTED]
        pos = end
    return "".join(out) + text[pos:]


@pytest.mark.parametrize("recent_max", [512, 3])  # 3: the trie is built and rebuilt many times
def test_masking_learned_secrets_matches_the_plain_rule_exactly(monkeypatch, recent_max):
    import json
    import random
    import string

    from preflight.safety import redaction

    monkeypatch.setattr(redaction, "RECENT_MAX", recent_max)
    rnd = random.Random(7)
    alphabet = string.ascii_letters + string.digits + "-_.~%/+=é漢"
    for trial in range(40):
        redaction.forget_all()
        secrets_ = ["".join(rnd.choice(alphabet) for _ in range(rnd.randint(8, 40))) for _ in range(30)]
        secrets_ += [s[: rnd.randint(8, len(s))] for s in secrets_[:5]]  # prefixes of other secrets
        secrets_ += [s + "tail" for s in secrets_[5:8]]  # secrets that contain other secrets
        rnd.shuffle(secrets_)
        for s in secrets_[: 10 + trial * 3 % 25]:
            redaction.learn(s)
            if rnd.random() < 0.3:
                redaction._mask_known("warm up: " + s)  # builds the trie when RECENT_MAX is passed
        known = set(redaction._known)
        pieces = [rnd.choice(secrets_), json.dumps(rnd.choice(secrets_)), "plain text ", "x", "%2F"]
        text = "".join(rnd.choice(pieces) for _ in range(30))
        assert redaction._mask_known(text) == _reference_mask(known, text), trial
    redaction.forget_all()


def test_no_character_of_a_learned_value_survives_an_overlap_or_a_newer_prefix(monkeypatch):
    from preflight.safety import redaction

    monkeypatch.setattr(redaction, "RECENT_MAX", 0)  # each learned value is folded into the trie
    redaction.forget_all()
    redaction.learn("abcdefgh12345")  # old: in the trie
    redaction._mask_known("build the trie now......")
    redaction.learn("abcdefgh")  # newer, and a prefix of the old one
    assert redaction._mask_known("x abcdefgh12345 y") == "x [REDACTED] y"
    redaction.forget_all()
    redaction.learn("AAAABBBB", "BBBBCCCC")  # partial overlap: the old rule left "CCCC" behind
    assert redaction._mask_known("AAAABBBBCCCC") == "[REDACTED]"
    assert redaction._mask_known("AAAABBBB and BBBBCCCC") == "[REDACTED] and [REDACTED]"
    redaction.forget_all()


def test_masking_cost_does_not_grow_with_the_number_of_learned_secrets():
    import secrets
    import time

    from preflight.safety import redaction

    body = ('{"id": "BK-3001", "tenant_id": "T1", "status": "paid", "customer": {"name": "Meera Shah", '
            '"email": "meera@cust.test"}, "segments": [{"from": "DEL", "to": "JAI"}]}') * 5

    def cost(logins):
        redaction.forget_all()
        for _ in range(logins):  # a login answer carries a token and a CSRF token
            redaction.learn_json({"token": "tok_" + secrets.token_hex(24),
                                  "csrf_token": secrets.token_urlsafe(24)})
        redaction._mask_known(body)  # any one-off preparation is not what is measured
        t = time.perf_counter()
        for _ in range(200):
            redaction._mask_known(body)
            redaction._mask_known("tenant_id")  # redact_json masks every key, so short strings count too
        return time.perf_counter() - t

    small, large = cost(590), cost(5900)  # ten deploy cycles of logins, and a hundred
    redaction.forget_all()
    assert large < small * 4, (small, large)  # matching each value in turn: about 12 times


def test_a_used_approval_leaves_the_queue_file_and_cannot_be_used_again(tmp_path):
    import json

    from preflight.safety.approval import ApprovalQueue

    q = ApprovalQueue(tmp_path / "approvals.json")
    for i in range(50):
        rec = q.request("refund", "POST", f"http://t/x/{i}", f"fp{i}", "agent", "check")
        q.approve(rec["id"], "alice")
        assert q.claim(rec["id"], f"fp{i}")["consumed"] is True
        assert q.claim(rec["id"], f"fp{i}") is None and not q.is_approved(rec["id"], f"fp{i}")
    waiting = q.request("refund", "POST", "http://t/y", "fpy", "agent", "check")
    q.consume(q.request("refund", "POST", "http://t/z", "fpz", "agent", "check")["id"])
    # the audit chain is the record of what was used; the file keeps only what can still be decided
    assert list(json.loads((tmp_path / "approvals.json").read_text())) == [waiting["id"]]


def test_a_rebuilt_trie_frees_the_one_it_replaces(monkeypatch):
    import gc
    import weakref

    from preflight.safety import redaction

    monkeypatch.setattr(redaction, "RECENT_MAX", 10)
    redaction.forget_all()
    tries = []
    for round_ in range(4):
        for i in range(12):
            redaction.learn(f"secret-{round_}-{i:04d}-value")
        redaction._mask_known("rebuild the trie now")
        tries.append(weakref.ref(redaction._compiled))
    gc.collect()
    assert [t() is not None for t in tries] == [False, False, False, True]  # re's own cache kept them all
    redaction.forget_all()
