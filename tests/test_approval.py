import threading

import pytest

from preflight.safety.approval import ApprovalQueue, ReservedActions, require_human


def test_reserved_matching(policy):
    r = ReservedActions.from_file(policy / "reserved_actions.yaml")
    assert r.match("POST", "/api/v1/bookings/BK-1/pay") == "payment"
    assert r.match("POST", "/api/v1/bookings/BK-1/cancel") == "cancellation"
    assert r.match("POST", "/api/v1/bookings/BK-1/refunds") == "refund"
    assert r.match("PATCH", "/api/v1/users/u2") == "role_change"
    assert r.match("POST", "/webhooks/supplier") == "supplier_callback"
    assert r.match("GET", "/api/v1/bookings/BK-1/pay") is None
    assert r.match("GET", "/api/v1/search") is None
    assert r.match("POST", "/api/v1/holds") is None


def _q(tmp_path, now=lambda: 1000.0):
    return ApprovalQueue(tmp_path / "a.json", ttl_s=100, wall_clock=now)


def test_flow_single_use_and_fingerprint_bound(tmp_path):
    q = _q(tmp_path)
    fp = ApprovalQueue.fingerprint("POST", "http://127.0.0.1:8000/x/pay", None, b"{}")
    rec = q.request("payment", "POST", "u", fp, "agent", "t")
    assert not q.is_approved(rec["id"], fp)
    assert q.request("payment", "POST", "u", fp, "agent", "t")["id"] == rec["id"]  # de-duped
    q.approve(rec["id"], "alice")
    assert q.is_approved(rec["id"], fp)
    other = ApprovalQueue.fingerprint("POST", "http://127.0.0.1:8000/x/pay", None, b'{"a":1}')
    assert not q.is_approved(rec["id"], other)
    q.consume(rec["id"])
    assert not q.is_approved(rec["id"], fp)


def test_identical_request_after_use_needs_a_new_approval(tmp_path):
    q = _q(tmp_path)
    fp = ApprovalQueue.fingerprint("POST", "http://127.0.0.1:8000/x/refunds", None, b"{}")
    first = q.request("refund", "POST", "u", fp, "agent", "")
    q.approve(first["id"], "alice")
    q.consume(first["id"])
    second = q.request("refund", "POST", "u", fp, "agent", "")
    assert second["id"] != first["id"] and second["status"] == "pending"


def test_agent_like_names_cannot_approve(tmp_path):
    q = _q(tmp_path)
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    for who in ("", "agent-1", "Preflight", "auto"):
        with pytest.raises(PermissionError):
            q.approve(rec["id"], who)


def test_approval_expires(tmp_path):
    t = [1000.0]
    q = _q(tmp_path, lambda: t[0])
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    q.approve(rec["id"], "alice")
    t[0] += 500
    assert not q.is_approved(rec["id"], "fp")


@pytest.mark.parametrize("name", ["Alice", "Priya Shah", "alice@corp.test", "O'Brien", "demo-operator"])
def test_people_are_accepted(name):
    assert require_human(f"  {name} ") == name


@pytest.mark.parametrize("name", [
    None, 7, "", "  ", "x", "42", "a\nb", "x" * 81, "operator", "Admin", "user", "unknown",
    "claude", "ai-agent", "my bot", "ci.bot", "the-llm", "Preflight", "auto-approver", "system",
])
def test_unnamed_generic_and_agent_like_approvers_are_refused(name):
    with pytest.raises(PermissionError):
        require_human(name)


def test_only_one_of_many_parallel_claims_wins(tmp_path):
    q = _q(tmp_path)
    for _ in range(10):
        rec = q.request("refund", "POST", "u", "fp", "agent", "")
        q.approve(rec["id"], "alice")
        barrier, won = threading.Barrier(8), []

        def worker(rec=rec, barrier=barrier, won=won):
            barrier.wait()
            mine = ApprovalQueue(q.path, 100, lambda: 1000.0)  # as a separate process would
            if mine.claim(rec["id"], "fp"):
                won.append(1)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert len(won) == 1


def test_claim_needs_the_right_request_a_decision_and_time(tmp_path):
    t = [1000.0]
    q = _q(tmp_path, lambda: t[0])
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    assert q.claim(rec["id"], "fp") is None  # still pending
    q.approve(rec["id"], "alice")
    assert q.claim(rec["id"], "other") is None and q.claim("apr-nope", "fp") is None
    t[0] += 101
    assert q.claim(rec["id"], "fp") is None  # expired
    t[0] = 1050.0
    assert q.claim(rec["id"], "fp")["decided_by"] == "alice"
    assert q.claim(rec["id"], "fp") is None  # used


def test_denied_request_cannot_be_claimed_or_approved_later(tmp_path):
    q = _q(tmp_path)
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    q.deny(rec["id"], "alice", "not now")
    assert q.claim(rec["id"], "fp") is None
    with pytest.raises(KeyError):
        q.approve(rec["id"], "alice")


def test_ui_and_cli_respect_the_configured_lifetime(tmp_path):
    """They open the queue without knowing limits from YAML, so the record carries its own expiry."""
    t = [1000.0]
    rec = _q(tmp_path, lambda: t[0]).request("refund", "POST", "u", "fp", "agent", "")  # 100 s lifetime
    t[0] += 101
    ui = ApprovalQueue(tmp_path / "a.json", wall_clock=lambda: t[0])  # default 900 s
    assert ui.pending() == []
    with pytest.raises(KeyError):
        ui.approve(rec["id"], "alice")


def test_approval_dated_in_the_future_is_not_live(tmp_path):
    t = [5000.0]
    q = _q(tmp_path, lambda: t[0])
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    q.approve(rec["id"], "alice")
    t[0] = 1000.0  # clock moved back, or the record was edited to last longer
    assert not q.is_approved(rec["id"], "fp")


def test_fingerprint_covers_every_part_of_the_request():
    base = ("POST", "http://127.0.0.1:8000/x", {"a": 1}, b"{}", {"Authorization": "Bearer one"})
    variants = [("PUT", *base[1:]), (base[0], base[1] + "y", *base[2:]), (*base[:2], {"a": 2}, *base[3:]),
                (*base[:3], b"{ }", base[4]), (*base[:4], {"Authorization": "Bearer two"}), base[:4]]
    prints = {ApprovalQueue.fingerprint(*v) for v in [base, *variants]}
    assert len(prints) == 7
    assert ApprovalQueue.fingerprint(*base[:4], {"authorization": "Bearer one"}) == \
        ApprovalQueue.fingerprint(*base)  # header names are case-insensitive
