"""Plan-level approval: a person approves one check plan once; the gateway covers only what is inside it.

The binding is the plan id and deploy version, the reserved rules, the method + path templates, the personas,
a request budget (at most 12) and a lifetime (at most 15 minutes from the grant). Every use is on the audit
chain with the plan approval id; anything outside the binding is held for a single-request approval.
"""

import threading
import time

import pytest
from fastapi.testclient import TestClient

from preflight.execution.client import ApiClient, Inconclusive
from preflight.safety import ceiling
from preflight.safety.approval import ApprovalQueue, PlanApprovals, PlanUse, binding_digest, template_regex
from preflight.safety.approval import main as approval_cli
from preflight.safety.audit import AuditLog
from preflight.safety.audit_cli import main as audit_cli
from preflight.safety.gateway import ApprovalRequired
from preflight.safety.killswitch import KillSwitchEngaged
from preflight.safety.summary import SafetyCounters
from preflight.ui.server import STATIC, app
from tests.test_gateway_hardening import BASE, Rig, edit

REFUND = {"method": "POST", "template": "/b/{booking_id}/refunds", "example_body": {"amount": 100}}
PAY = {"method": "POST", "template": "/b/{booking_id}/pay"}
READ = {"method": "GET", "template": "/b/{booking_id}"}  # hits no reserved rule: dropped


def ask(rig, **kw):
    req = {"plan": "INV-01", "version": "v1.0.0", "check": "CHK-01 refund_bound",
           "label": "a refund is never greater than the amount paid", "endpoints": [REFUND, PAY, READ],
           "personas": ["acme_admin", "agent@acme.test"], "budget": 3,
           "variations": ["CHK-01.v1: refund twice the amount paid"]}
    req.update(kw)
    return rig.gw.request_plan_approval(**req)


def ui(rig):
    """The plan approvals as the control room or the CLI opens them: their own instance, the rig's clock."""
    path = rig.gw.plan_approvals.path
    return PlanApprovals(path, wall_clock=lambda: rig.wall,
                         audit=AuditLog(path.parent / "audit.jsonl", lambda: rig.wall))


def granted(rig, **kw):
    rec = ask(rig, **kw)
    ui(rig).approve(rec["id"], "Priya Shah")
    return rec["id"]


def send(rig, path="/b/1/refunds", actor="acme_admin", plan="INV-01", pid=None, **kw):
    return rig.gw.send("POST", BASE + path, json_body={"amount": 100}, actor=actor, plan=plan,
                       plan_approval_id=pid, **kw)


@pytest.fixture
def rig(policy, tmp_path):
    return Rig(policy, tmp_path)


# -- what is inside the binding is sent, and every use is audited ------------------------------------------
def test_a_covered_request_needs_no_single_approval_and_every_use_is_audited(rig):
    pid = granted(rig)
    assert send(rig, pid=pid).status == 200
    assert send(rig, "/b/2/pay", actor="agent@acme.test", pid=pid).status == 200
    assert len(rig.sent) == 2 and rig.gw.stats["held"] == 0 and rig.gw.approvals.pending() == []
    uses = rig.events("plan_approval_used")
    assert [(u["data"]["approval_id"], u["data"]["template"], u["data"]["persona"], u["data"]["used"],
             u["data"]["left"]) for u in uses] == [
        (pid, "/b/{booking_id}/refunds", "acme_admin", 1, 2),
        (pid, "/b/{booking_id}/pay", "agent@acme.test", 2, 1)]
    assert all(u["data"]["approved_by"] == "Priya Shah" and u["data"]["plan"] == "INV-01" for u in uses)
    # each use comes before its request on the chain, and the request names the plan
    seqs = {e["event"]: e["seq"] for e in rig.events() if e["event"] in ("plan_approval_used", "request")}
    assert seqs["plan_approval_used"] < seqs["request"]
    assert all(r["data"]["plan"] == "INV-01" for r in rig.events("request"))


def test_the_binding_comes_from_the_gateway_policy_and_is_capped(rig, policy, tmp_path):
    rec = ask(rig, budget=50)
    b = rec["binding"]
    assert [(e["method"], e["template"], e["rule"]) for e in b["endpoints"]] == [
        ("POST", "/b/{booking_id}/pay", "payment"), ("POST", "/b/{booking_id}/refunds", "refund")]
    assert b["rules"] == ["payment", "refund"]  # from reserved_actions.yaml, not from the caller
    assert b["budget"] == ceiling.PLAN_APPROVAL_MAX_BUDGET == 12
    assert b["ttl_s"] <= ceiling.PLAN_APPROVAL_MAX_TTL_S == 900
    assert ask(rig, endpoints=[READ]) is None  # nothing reserved: nothing to approve
    with pytest.raises(ValueError):
        ask(rig, endpoints=[{"method": "POST", "template": "/b/{id}/refunds?amount=1"}])
    # a longer approval_ttl_seconds does not make a plan approval live longer than 15 minutes
    edit(policy / "reserved_actions.yaml", ("approval_ttl_seconds: 900", "approval_ttl_seconds: 1800"))
    long = Rig(policy, tmp_path, out="out2")
    assert ask(long)["binding"]["ttl_s"] == 900


# -- anything outside the binding is held for a single-request approval --------------------------------------
@pytest.mark.parametrize("path,actor,plan,why", [
    ("/b/1/cancel", "acme_admin", "INV-01", "rule cancellation is not in the plan approval"),
    ("/c/1/refunds", "acme_admin", "INV-01", "matches no approved method and path template"),
    ("/b/1/x/refunds", "acme_admin", "INV-01", "matches no approved method and path template"),
    ("/b/1/refunds", "beta_agent", "INV-01", "persona beta_agent is not in the plan approval"),
    ("/b/1/refunds", "acme_admin", "INV-05", "plan approval is for INV-01, not INV-05"),
    ("/b/1/refunds", "acme_admin", None, "plan approval is for INV-01, not no plan"),
])
def test_another_path_persona_or_plan_is_not_covered(rig, path, actor, plan, why):
    pid = granted(rig)
    with pytest.raises(ApprovalRequired):
        send(rig, path, actor=actor, plan=plan, pid=pid)
    assert rig.sent == []
    held = rig.events("held")[-1]["data"]
    assert held["plan_approval_id"] == pid and why in held["outside_plan"]
    assert rig.events("plan_approval_used") == []


def test_a_query_string_or_another_method_is_not_covered(rig):
    pid = granted(rig)
    with pytest.raises(ApprovalRequired):
        rig.gw.send("POST", BASE + "/b/1/refunds?amount=999", actor="acme_admin", plan="INV-01",
                    plan_approval_id=pid)
    with pytest.raises(ApprovalRequired):
        rig.gw.send("PUT", BASE + "/b/1/refunds", actor="acme_admin", plan="INV-01", plan_approval_id=pid)
    assert rig.sent == []


def test_the_budget_is_spent_one_request_at_a_time_and_then_holds(rig):
    pid = granted(rig, budget=3)
    for i in range(3):
        send(rig, f"/b/{i}/refunds", pid=pid)
    with pytest.raises(ApprovalRequired):
        send(rig, "/b/9/refunds", pid=pid)
    assert len(rig.sent) == 3
    assert "budget of 3 reserved requests is spent" in rig.events("held")[-1]["data"]["outside_plan"]


def test_it_expires_15_minutes_after_the_grant(rig):
    rec = ask(rig)
    rig.wall += 600  # a person may take a while to decide; the lifetime starts at the decision
    ui(rig).approve(rec["id"], "Priya Shah")
    rig.wall += 899
    send(rig, pid=rec["id"])
    rig.wall += 2
    with pytest.raises(ApprovalRequired):
        send(rig, "/b/2/refunds", pid=rec["id"])
    assert len(rig.sent) == 1


def test_a_pending_plan_cannot_be_approved_after_its_lifetime(rig):
    rec = ask(rig)
    rig.wall += 901
    with pytest.raises(KeyError):
        ui(rig).approve(rec["id"], "Priya Shah")


@pytest.mark.parametrize("decide", ["none", "deny"])
def test_a_pending_or_denied_plan_covers_nothing(rig, decide):
    rec = ask(rig)
    if decide == "deny":
        ui(rig).deny(rec["id"], "Priya Shah", "not on production data")
    with pytest.raises(ApprovalRequired):
        send(rig, pid=rec["id"])
    assert rig.sent == []


def test_a_closed_plan_covers_nothing_and_the_close_is_audited(rig):
    pid = granted(rig)
    send(rig, pid=pid)
    rig.gw.close_plan_approval(pid, "check finished")
    with pytest.raises(ApprovalRequired):
        send(rig, "/b/2/refunds", pid=pid)
    closed = rig.events("plan_approval_closed")[0]["data"]
    assert closed["approval_id"] == pid and closed["used"] == 1 and closed["budget"] == 3


def test_a_single_approval_still_works_beside_a_plan(rig):
    pid = granted(rig)
    aid = rig.held("POST", BASE + "/b/1/cancel", json_body={}, actor="acme_admin", plan="INV-01",
                   plan_approval_id=pid)
    ApprovalQueue(rig.gw.approvals.path, wall_clock=lambda: rig.wall).approve(aid, "Priya Shah")
    rig.gw.send("POST", BASE + "/b/1/cancel", json_body={}, actor="acme_admin", plan="INV-01",
                approval_id=aid, plan_approval_id=pid)
    assert len(rig.sent) == 1 and [e["data"]["approval_id"] for e in rig.events("approval_used")] == [aid]


def test_the_budget_holds_across_processes_sharing_the_file(policy, tmp_path):
    """Two gateways on one out/ (the agent and a replay CLI): the budget is spent under the file lock."""
    first = Rig(policy, tmp_path)
    pid = granted(first, budget=3)
    second = Rig(policy, tmp_path)  # another process: it reads the request and the grant from the chain
    errors = []

    def go(r, n):
        for i in range(n):
            try:
                send(r, f"/b/{id(r)}{i}/refunds", pid=pid)
            except ApprovalRequired:
                errors.append(1)

    threads = [threading.Thread(target=go, args=(r, 3)) for r in (first, second)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(first.sent) + len(second.sent) == 3 and len(errors) == 3


# -- nothing but a person's grant on the chain makes a plan approval count ---------------------------------
def test_a_person_who_approves_the_moment_the_plan_appears_is_not_lost(rig):
    """The request goes on the chain before the record can be decided. Filed first and chained after, a person
    quick enough to approve in between put the grant on the chain before the request, the gateway skipped
    it, and every request of the plan was held (seen as a flaky e2e test on a loaded machine)."""
    real = rig.gw.plan_approvals.request

    def quick(binding, actor, **kw):
        rec = real(binding, actor, **kw)
        ui(rig).approve(rec["id"], "Priya Shah")  # decided as soon as the record is on disk
        return rec

    rig.gw.plan_approvals.request = quick
    pid = ask(rig)["id"]
    assert send(rig, pid=pid).status == 200 and rig.gw.stats["held"] == 0
    order = [e["event"] for e in rig.events() if e["data"].get("approval_id") == pid]
    assert order[:2] == ["plan_approval_requested", "human_decision"]


def test_a_status_flipped_on_disk_without_a_grant_on_the_chain_is_not_an_approval(rig):
    rec = ask(rig)
    store = rig.gw.plan_approvals
    items = store._load()
    items[rec["id"]].update(status="approved", decided_by="Priya Shah", decided=rig.wall)
    store._save(items)
    with pytest.raises(ApprovalRequired):
        send(rig, pid=rec["id"])
    assert rig.sent == [] and "not on the audit chain" in rig.events("held")[-1]["data"]["outside_plan"]


def test_a_record_the_gateway_never_filed_is_not_an_approval(rig):
    forged = ui(rig)
    rec = forged.request(ask(rig)["binding"] | {"personas": ["beta_agent"]}, "agent")
    forged.approve(rec["id"], "Priya Shah")  # even a real person's grant: the gateway never asked for it
    with pytest.raises(ApprovalRequired):
        send(rig, actor="beta_agent", pid=rec["id"])
    assert rig.sent == []


def test_widening_a_granted_binding_on_disk_trips_the_kill_switch(rig):
    pid = granted(rig, budget=2)
    store = rig.gw.plan_approvals
    items = store._load()
    items[pid]["binding"]["personas"].append("beta_agent")
    items[pid]["binding"]["budget"] = 12
    store._save(items)
    with pytest.raises(KillSwitchEngaged):
        send(rig, actor="beta_agent", pid=pid)
    assert rig.sent == [] and rig.gw.killswitch.is_engaged()


def test_a_person_cannot_approve_a_binding_edited_before_the_decision(rig):
    rec = ask(rig)
    store = rig.gw.plan_approvals
    items = store._load()
    items[rec["id"]]["binding"]["personas"].append("beta_agent")
    store._save(items)
    with pytest.raises(KeyError, match="changed after it was requested"):
        ui(rig).approve(rec["id"], "Priya Shah")
    # even with the digest on disk rewritten to match, the gateway knows which binding it asked for
    items = store._load()
    items[rec["id"]]["binding_sha256"] = binding_digest(items[rec["id"]]["binding"])
    store._save(items)
    ui(rig).approve(rec["id"], "Priya Shah")
    with pytest.raises(KillSwitchEngaged):
        send(rig, actor="beta_agent", pid=rec["id"])
    assert rig.sent == []


def test_putting_back_an_old_file_neither_refills_the_budget_nor_extends_the_lifetime(rig):
    pid = granted(rig, budget=2)
    store = rig.gw.plan_approvals
    saved = store.path.read_text()
    send(rig, pid=pid)
    send(rig, "/b/2/refunds", pid=pid)
    store.path.write_text(saved)  # used: 0 again, on disk only
    with pytest.raises(ApprovalRequired):
        send(rig, "/b/3/refunds", pid=pid)
    items = store._load()
    items[pid].update(decided=rig.wall + 10_000)  # a later "decision" on disk does not move the expiry
    store._save(items)
    rig.wall += 901
    with pytest.raises(ApprovalRequired):
        send(rig, "/b/4/refunds", pid=pid)
    assert len(rig.sent) == 2


def test_a_restarted_gateway_still_knows_the_grant_and_the_spent_budget(policy, tmp_path):
    first = Rig(policy, tmp_path)
    pid = granted(first, budget=2)
    send(first, pid=pid)
    first.gw.close()
    again = Rig(policy, tmp_path)
    again.wall = first.wall
    send(again, "/b/2/refunds", pid=pid)
    with pytest.raises(ApprovalRequired):
        send(again, "/b/3/refunds", pid=pid)
    assert len(again.sent) == 1


def test_the_template_match_is_exact():
    rx = template_regex("/api/v1/bookings/{booking_id}/refunds")
    assert rx.fullmatch("/api/v1/bookings/BK-1/refunds")
    for bad in ("/api/v1/bookings//refunds", "/api/v1/bookings/BK-1/x/refunds",
                "/api/v1/bookings/BK-1/refundsX", "/api/v1/bookingsX/BK-1/refunds",
                "/api/v1/bookings/BK-1/refunds/", "/API/v1/bookings/1/refunds"):
        assert not rx.fullmatch(bad), bad
    assert template_regex("/a.b/{x}").fullmatch("/aXb/1") is None  # literal parts are literal


# -- the agent side: ask, wait, use, close ------------------------------------------------------------------
def _approver(rig, decide, stop):
    def run():
        while not stop.is_set():
            for rec in ui(rig).pending():
                decide(rec["id"])
            stop.wait(0.01)
    threading.Thread(target=run, daemon=True).start()


def test_the_client_waits_for_the_plan_decision_then_closes_it(rig):
    client = ApiClient(rig.gw, BASE, approval_wait_s=5, plan_approvals=True)
    stop = threading.Event()
    _approver(rig, lambda i: ui(rig).approve(i, "Priya Shah"), stop)
    request = {"version": "v1.0.0", "check": "CHK-01 refund_bound", "label": "refund bound",
               "endpoints": [REFUND], "personas": ["acme_admin"], "budget": 2, "variations": []}
    try:
        with client.under_plan("INV-01", request) as pid:
            assert pid and client.call("POST", "/b/1/refunds", json={"amount": 1}, actor="acme_admin").ok
    finally:
        stop.set()
    assert rig.gw.stats["held"] == 0 and rig.events("plan_approval_closed")[0]["data"]["approval_id"] == pid
    assert rig.gw.plan_approvals.get(pid) is None  # closed: gone, never usable again


def test_a_denied_plan_sends_nothing_of_the_plan(rig):
    client = ApiClient(rig.gw, BASE, approval_wait_s=5, plan_approvals=True)
    stop = threading.Event()
    _approver(rig, lambda i: ui(rig).deny(i, "Priya Shah", "not now"), stop)
    request = {"version": "v1.0.0", "check": "CHK-01 refund_bound", "label": "refund bound",
               "endpoints": [REFUND], "personas": ["acme_admin"], "budget": 2, "variations": []}
    try:
        with pytest.raises(Inconclusive, match="denied"), client.under_plan("INV-01", request):
            client.call("POST", "/b/1/refunds", json={"amount": 1}, actor="acme_admin")
    finally:
        stop.set()
    assert rig.sent == [] and rig.events("approval_denied")[0]["data"]["plan"] == "INV-01"


def test_without_plan_approvals_the_client_asks_per_request(rig):
    client = ApiClient(rig.gw, BASE, approval_wait_s=0.2, sleep=lambda s: None)
    with client.under_plan("INV-01", {"version": "v", "check": "c", "label": "l", "endpoints": [REFUND],
                                      "personas": ["acme_admin"], "budget": 2, "variations": []}) as pid:
        assert pid is None
        with pytest.raises(Inconclusive):
            client.call("POST", "/b/1/refunds", json={"amount": 1}, actor="acme_admin")
    assert rig.events("plan_approval_requested") == [] and rig.events("held")[0]["data"]["plan"] == "INV-01"


# -- what the person sees -----------------------------------------------------------------------------------
def test_a_single_approval_card_shows_persona_path_redacted_body_amount_and_check(rig):
    rig.held("POST", BASE + "/b/7/refunds", json_body={"amount": 2500.5, "password": "hunter2-secret",
                                                       "passport_number": "Z1234567"},
             actor="acme_admin", purpose="INV-01: variation: refund greater than amount paid")
    card = rig.gw.approvals.pending()[0]
    assert card["persona"] == "acme_admin" and card["path"] == "/b/7/refunds" and card["amount"] == 2500.5
    assert card["purpose"] == "INV-01: variation: refund greater than amount paid"
    assert "hunter2-secret" not in card["body"] and "Z1234567" not in card["body"]
    assert "2500.5" in card["body"]


def test_the_cli_lists_both_kinds_and_decides_plans(rig, capsys):
    rig.wall = time.time()  # the CLI runs on the real clock
    rec = ask(rig)
    rig.held("POST", BASE + "/b/7/refunds", json_body={"amount": 5}, actor="acme_admin")
    out = str(rig.gw.plan_approvals.path.parent)
    assert approval_cli(["list", "--out", out]) == 0
    text = capsys.readouterr().out
    for shown in ("PLAN INV-01 on v1.0.0", "up to 3 reserved requests",
                  "personas: acme_admin, agent@acme.test",
                  "POST /b/{booking_id}/refunds  [refund]  amount 100.0", "variation: CHK-01.v1",
                  "as acme_admin  amount 5.0"):
        assert shown in text, shown
    assert approval_cli(["approve", rec["id"], "--out", out]) == 2  # no name: nothing decided
    assert approval_cli(["approve", rec["id"], "--by", "Priya Shah", "--out", out]) == 0
    assert PlanApprovals(rig.gw.plan_approvals.path).get(rec["id"])["status"] == "approved"


def test_the_control_room_shows_and_decides_plan_approvals(rig, monkeypatch):
    monkeypatch.setenv("PREFLIGHT_OUT", str(rig.gw.plan_approvals.path.parent))
    rig.wall = time.time()  # the control room runs on the real clock
    rec = ask(rig)
    c = TestClient(app)
    shown = c.get("/api/state").json()["pending_plan_approvals"]
    assert [r["id"] for r in shown] == [rec["id"]] and shown[0]["binding"]["personas"]
    assert c.post(f"/api/plan-approvals/{rec['id']}/approve", json={"by": ""}).status_code == 422
    assert c.post(f"/api/plan-approvals/{rec['id']}/approve", json={"by": "agent"}).status_code == 400
    assert c.post(f"/api/plan-approvals/{rec['id']}/approve", json={"by": "Priya Shah"}).status_code == 200
    html = (STATIC / "index.html").read_text()
    for needle in ("pending_plan_approvals", "/api/plan-approvals/", "personas", "example body", "amount",
                   "a.persona", "a.body", "a.purpose"):
        assert needle in html, needle


# -- the audit chain tells the whole story ------------------------------------------------------------------
def test_grant_uses_and_close_are_on_the_chain_and_replayable(rig, capsys):
    pid = granted(rig)
    send(rig, pid=pid)
    rig.gw.close_plan_approval(pid, "check finished")
    out = str(rig.gw.audit.path.parent)
    grant = [e["data"] for e in rig.events("human_decision") if e["data"]["action"] == "approve_plan"]
    assert grant[0]["approval_id"] == pid and grant[0]["by"] == "Priya Shah" and grant[0]["budget"] == 3
    assert audit_cli(["verify", "--out", out]) == 0
    capsys.readouterr()
    assert audit_cli(["replay", "--dry-run", "--out", out]) == 0
    text = capsys.readouterr().out
    for shown in ("plan_request seq", f"approve_plan {pid} plan=INV-01", "plan_used seq",
                  "as /b/{booking_id}/refunds [refund] 1/3", "plan_closed seq", "channel=target  plan=INV-01",
                  "curl -X POST"):
        assert shown in text, shown
    assert AuditLog.verify(rig.gw.audit.path).ok


def test_the_safety_counters_count_clicks_and_covered_requests(rig):
    pid = granted(rig)
    send(rig, pid=pid)
    send(rig, "/b/2/refunds", pid=pid)
    s = SafetyCounters(rig.gw).summary()
    counts = (s["plan_approvals_used"], s["reserved_sent"], s["approval_clicks"], s["plan_approval_clicks"])
    assert counts == (2, 2, 1, 1)



# -- the store on its own: each check holds even without the gateway's own checks -----------------------
def test_the_store_refuses_past_the_budget_counting_spends_known_from_the_chain(tmp_path):
    clock = [1000.0]
    store = PlanApprovals(tmp_path / "plan_approvals.json", wall_clock=lambda: clock[0],
                          audit=AuditLog(tmp_path / "audit.jsonl", lambda: clock[0]))
    binding = {"plan": "INV-01", "version": "v1", "check": "c", "label": "l", "rules": ["refund"],
               "endpoints": [{"method": "POST", "template": "/b/{id}/refunds", "rule": "refund"}],
               "personas": ["acme_admin"], "budget": 2, "ttl_s": 900, "variations": []}
    rec = store.request(binding, "agent")
    store.approve(rec["id"], "Priya Shah")
    use = PlanUse("INV-01", "refund", "POST", "/b/1/refunds", "acme_admin")
    assert store.use(rec["id"], use, granted_at=1000.0)["used"] == 1
    # the file says 1 used, the chain says 2: the larger count wins, so nothing is left
    assert store.refusal(store.get(rec["id"]), use, 1000.0, used=2).endswith("is spent")
    assert store.use(rec["id"], use, granted_at=1000.0, used=2) is None
    assert store.use(rec["id"], use, granted_at=1000.0)["used"] == 2
    assert store.refusal(store.get(rec["id"]) or {**rec, "status": "approved", "decided_by": "Priya Shah",
                                                  "used": 2}, use, 1000.0).endswith("is spent")
