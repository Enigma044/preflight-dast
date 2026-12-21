"""The 8 property checks against the live target: unsafe in the vulnerable build, clean when fixed."""

import json
import re
import threading
import time
from pathlib import Path

import httpx
import pytest
import yaml

from preflight.discovery.invariant_schema import CheckPlan
from preflight.discovery.invariants import propose_invariants
from preflight.discovery.rulebook import Rulebook
from preflight.execution import verifier
from preflight.execution.client import ApiClient, Blocked, Inconclusive
from preflight.execution.flow import Flow
from preflight.execution.oracle import Account, CheckContext, CheckResult
from preflight.execution.verifier import verify
from preflight.llm import RecordedLLM
from preflight.planning.planner import plan_checks
from preflight.recon.har_parser import load_steps
from preflight.safety.audit import AuditLog
from preflight.safety.gateway import Gateway
from target import gen_data
from target.app import RACE_WINDOW_S, app
from target.store import DEPLOY_TOKEN, PASSWORD
from tests.conftest import SAFETY

REC = Path(__file__).resolve().parent.parent / "demo" / "recordings"

# what each check must conclude on the vulnerable build (spec variations, unmodified). INV-06 on refunds
# leaves out one prerequisite at a time, so "refund without cancel" (S11) is found; leaving out pay is
# still refused ("nothing was paid"), in both builds.
VULNERABLE = {"INV-01": "confirmed", "INV-02": "confirmed", "INV-03": "confirmed", "INV-04": "rejected",
              "INV-05": "confirmed", "INV-06": "confirmed", "INV-07": "rejected", "INV-08": "confirmed"}

# Instances the knowledge.yaml rules add with no LLM (the same plans the rule proposer emits, see
# test_knowledge_graph.py::test_rules_turn_the_new_kinds_into_instances), with the planted switch each finds.
TICKET, USER = "/api/v1/bookings/{booking_id}/ticket", "/api/v1/users/{user_id}"
RULE_PLANS = {
    f"INV-18@PATCH {USER}": ("mass_assignment", "PATCH", USER, {}, "S03"),
    "INV-19@POST /api/v1/bookings": ("client_price_override", "POST", "/api/v1/bookings", {}, "S05"),
    "INV-20@POST /api/v1/bookings": ("client_markup_override", "POST", "/api/v1/bookings", {}, "S06"),
    "INV-21@POST /api/v1/holds": ("quantity_bounds", "POST", "/api/v1/holds", {}, "S07"),
    f"INV-06@POST {TICKET}": ("valid_transitions", "POST", TICKET,
                              {"related_endpoints": ["/api/v1/bookings/{booking_id}/pay"]}, "S10"),
    # the business-logic examples from the brief, planted as S30-S32
    "INV-22@POST /api/v1/bookings/{booking_id}/coupon": (
        "single_use_discount", "POST", "/api/v1/bookings/{booking_id}/coupon", {}, "S30"),
    "INV-23@POST /api/v1/bookings/{booking_id}/rebook": (
        "rebook_consistency", "POST", "/api/v1/bookings/{booking_id}/rebook", {}, "S31"),
    "INV-24@POST /api/v1/wallet/payouts": ("balance_floor", "POST", "/api/v1/wallet/payouts", {}, "S32"),
}
# Issue 8: the old version that still answers a read with no credentials, which the current one refuses (S16)
RULE_PLANS["INV-17@GET /api/v0/bookings/{booking_id}"] = (
    "legacy_version_parity", "GET", "/api/v0/bookings/{booking_id}", {}, "S16")
VULNERABLE.update({inv: "confirmed" for inv in RULE_PLANS})
SWITCH = {inv: spec[4] for inv, spec in RULE_PLANS.items()} | {"INV-06": "S11"}


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    d = tmp_path_factory.mktemp("live")
    from tests.conftest import SAFETY, free_port, start_server

    port = free_port()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        text = (SAFETY / name).read_text()
        text = re.sub(r"- 8000", f"- {port}", text).replace("requests_per_second: 6",
                                                            "requests_per_second: 500")
        text = text.replace("burst: 10", "burst: 500")
        (d / name).write_text(text)
    server, t = start_server(app, port)
    (d / "j.har").write_text(json.dumps(gen_data.journeys()))
    yield d, f"http://127.0.0.1:{port}"
    server.should_exit = True
    t.join(timeout=5)


def deploy(base, mode, patched=()):
    r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                   json={"version": "t", "mode": mode, "reset": True, "patched": list(patched)})
    assert r.status_code == 200


@pytest.fixture
def harness(live, api_map_dict, tmp_path):
    d, base = live
    gw = Gateway(out_dir=tmp_path / "out", scope_path=d / "scope.yaml", limits_path=d / "limits.yaml",
                 reserved_path=d / "reserved_actions.yaml")
    stop = threading.Event()

    def operator():  # stands in for the human who approves reserved actions
        while not stop.is_set():
            for rec in gw.approvals.pending():
                gw.approvals.approve(rec["id"], "test-operator")
            time.sleep(0.02)

    threading.Thread(target=operator, daemon=True).start()
    client = ApiClient(gw, base, approval_wait_s=20)
    accounts = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD)
                for t in ("acme", "beta") for r, e in
                (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]
    ctx = CheckContext(client, Flow(client, load_steps(d / "j.har")), accounts, api_map_dict)
    book = Rulebook(tmp_path / "rb.json")
    llm = RecordedLLM(REC)
    book.propose(propose_invariants(llm, api_map_dict))
    book.confirm_invariants("alice")
    book.confirm_low_confidence("INV-08", "alice")
    plans = {p.invariant_id: p for p in plan_checks(llm, book.confirmed()).plans}
    plans.update({inv: CheckPlan(invariant_id=inv, check=k, method=m, endpoint=e, params=prm)
                  for inv, (k, m, e, prm, _) in RULE_PLANS.items()})
    yield base, ctx, plans, gw
    stop.set()
    gw.close()


@pytest.mark.parametrize("inv", sorted(VULNERABLE))
def test_vulnerable_build(harness, inv):
    base, ctx, plans, gw = harness
    deploy(base, "vulnerable")
    v = verify(ctx, plans[inv])
    assert v.status == VULNERABLE[inv], (inv, v.status, v.reason)
    if v.status == "confirmed":
        f = v.finding
        assert f.reproduced == 2 and f.control and f.proof and f.curl.startswith("curl ")
        assert "Bearer eyJ" not in json.dumps(f.to_dict())  # no secrets in evidence


@pytest.mark.parametrize("inv", sorted(VULNERABLE))
def test_fixed_build_is_clean(harness, inv):
    base, ctx, plans, gw = harness
    deploy(base, "fixed")
    v = verify(ctx, plans[inv])
    assert v.status == "rejected", (inv, v.status, v.reason)


@pytest.mark.parametrize("inv", sorted(SWITCH))
def test_each_check_finds_its_own_switch_and_nothing_else(harness, inv):
    """Only the one planted switch patched: that check goes clean. Proves the finding is the switch, not
    a side effect of another bug on the same endpoint (S05 and S06 share POST /bookings)."""
    base, ctx, plans, gw = harness
    deploy(base, "vulnerable", patched=[SWITCH[inv]])
    v = verify(ctx, plans[inv])
    assert v.status == "rejected", (inv, v.status, v.reason)


def test_a_role_escalation_is_given_back_right_after_the_proof(harness):
    from target.store import world

    base, ctx, plans, gw = harness
    deploy(base, "vulnerable")
    before = {u.id: u.role for u in world.users.values()}
    v = verify(ctx, plans["INV-18@PATCH /api/v1/users/{user_id}"])
    assert v.status == "confirmed" and v.finding.impact["restored"] is True
    assert {u.id: u.role for u in world.users.values()} == before  # no access kept
    labels = [e["label"] for e in v.finding.proof]
    assert all("variation: set your own role" in x for x in labels)


def test_money_checks_record_the_stored_total_not_just_the_status(harness):
    base, ctx, plans, gw = harness
    deploy(base, "vulnerable")
    for inv in ("INV-19@POST /api/v1/bookings", "INV-20@POST /api/v1/bookings"):
        f = verify(ctx, plans[inv]).finding
        assert f.impact["stored"] < f.impact["quoted"] and f.impact["money_delta_inr"] > 0, inv
    f = verify(ctx, plans["INV-21@POST /api/v1/holds"]).finding
    assert f.impact["field"] == "pax" and f.impact["total"] <= 0
    f = verify(ctx, plans["INV-22@POST /api/v1/bookings/{booking_id}/coupon"]).finding
    assert f.impact["total_twice"] < f.impact["total_once"]
    f = verify(ctx, plans["INV-23@POST /api/v1/bookings/{booking_id}/rebook"]).finding
    # the new booking holds the payment AND the old one can still refund all of it
    assert f.impact["credited_new"] == f.impact["paid"] == f.impact["still_refundable_old"] > 0
    f = verify(ctx, plans["INV-24@POST /api/v1/wallet/payouts"]).finding
    assert f.impact["balance_after"] < 0


def test_everything_went_through_the_gateway_and_was_audited(harness):
    base, ctx, plans, gw = harness
    deploy(base, "vulnerable")
    verify(ctx, plans["INV-01"])
    assert AuditLog.verify(gw.audit.path).ok
    assert gw.stats["sent"] > 5 and gw.stats["held"] >= 1  # refunds/pay/cancel were held for approval
    events = [json.loads(line) for line in gw.audit.path.read_text().splitlines()]
    assert any(e["event"] == "approval_used" for e in events)


def test_kill_switch_stops_a_check_midway(harness):
    from preflight.safety.killswitch import KillSwitchEngaged

    base, ctx, plans, gw = harness
    deploy(base, "vulnerable")
    gw.killswitch.engage("test")
    with pytest.raises(KillSwitchEngaged):
        verify(ctx, plans["INV-02"])


# -- verifier logic ---------------------------------------------------------------------------
def _fake(results):
    seq = iter(results)

    def check(ctx, plan, with_control):
        r = next(seq)
        if isinstance(r, Exception):
            raise r
        return r

    return check


def _plan():
    from preflight.discovery.invariant_schema import CheckPlan

    return CheckPlan(invariant_id="INV-01", check="refund_bound", method="POST",
                     endpoint="/api/v1/bookings/{booking_id}/refunds")


def _ex(label="v"):
    from preflight.execution.client import Exchange

    return Exchange(label, "a", "POST", "/x", "http://127.0.0.1:8000/x", 200, {"a": 1}, raw="{}")


@pytest.mark.parametrize(
    "results,status",
    [
        ([CheckResult("INV-01", True, False, [_ex()])], "inconclusive"),  # control failed
        ([CheckResult("INV-01", False, True, [_ex()])], "rejected"),
        ([CheckResult("INV-01", True, True, [_ex()]), CheckResult("INV-01", False, None, [_ex()])],
         "inconclusive"),  # did not reproduce
        ([Inconclusive("setup failed")], "inconclusive"),
        ([Blocked("plan approval apr-1 denied: not today")], "blocked_by_policy"),
        ([CheckResult("INV-01", True, True, [_ex()], control=[_ex("c")]), Blocked("path is out of scope")],
         "blocked_by_policy"),  # stopped by policy before the second trial: never a finding
        ([CheckResult("INV-01", True, True, [_ex()], control=[_ex("c")]),
          CheckResult("INV-01", True, None, [_ex()])], "confirmed"),
    ],
)
def test_verifier_needs_two_violations_and_a_passing_control(monkeypatch, results, status):
    monkeypatch.setitem(verifier.REGISTRY, "refund_bound", _fake(results))
    assert verify(None, _plan()).status == status


@pytest.mark.parametrize("inv", sorted(VULNERABLE))
def test_a_check_still_works_after_the_cached_logins_expire(harness, inv):
    from target.identity import CONFIG
    from target.store import world

    base, ctx, plans, gw = harness
    deploy(base, "vulnerable")
    verify(ctx, plans[inv])  # logs every account in and caches the tokens
    world.clock_offset += CONFIG.session_ttl + 1  # every cached session is now expired on the target
    v = verify(ctx, plans[inv])
    assert v.status == VULNERABLE[inv], (inv, v.status, v.reason)


# -- INV-25: the double-submit race (S33), run the way the demo runs it: one plan approval per check --------
RACE = "INV-25@POST /api/v1/bookings/{booking_id}/refunds"


@pytest.fixture
def plan_approved(harness):
    base, ctx, plans, gw = harness
    ctx.client.plan_approvals = True
    stop = threading.Event()

    def person():  # approves each check plan once; never a single request
        while not stop.is_set():
            for rec in gw.plan_approvals.pending():
                gw.plan_approvals.approve(rec["id"], "test-operator")
            time.sleep(0.02)

    threading.Thread(target=person, daemon=True).start()
    race = CheckPlan(invariant_id=RACE, check="concurrent_refund", method="POST",
                     endpoint="/api/v1/bookings/{booking_id}/refunds")
    yield base, ctx, race, gw
    stop.set()
    ctx.client.plan_approvals = False


def _together(gw):
    entries = [json.loads(x) for x in gw.audit.path.read_text().splitlines()]
    return [e["data"] for e in entries
            if e["event"] == "request" and "sent together" in e["data"].get("purpose", "")]


def test_the_race_is_found_even_when_audit_writes_are_slow(plan_approved, monkeypatch):
    """Each copy's audit entries are forced to disk one at a time. On a slow disk (a CI runner) the second
    copy used to leave long after the first, past the race window, and the race was missed. The gateway now
    checks and records both copies, then releases them onto the wire together."""
    base, ctx, race, gw = plan_approved
    deploy(base, "vulnerable", patched=["S09"])
    real, disk = gw.audit.append, threading.Lock()

    def slow_disk(event, **data):
        if "sent together" in str(data.get("purpose", "")):
            with disk:  # one write at a time, 0.2 s each: wider than the 0.15 s window
                time.sleep(0.2)
        return real(event, **data)

    monkeypatch.setattr(gw.audit, "append", slow_disk)
    v = verify(ctx, race)
    assert v.status == "confirmed", v.reason


def test_the_race_is_found_when_only_the_race_is_planted(plan_approved):
    base, ctx, race, gw = plan_approved
    deploy(base, "vulnerable", patched=["S09"])  # one-after-the-other repeats are refused; the race is live
    held = gw.stats["held"]
    v = verify(ctx, race)
    assert v.status == "confirmed", v.reason
    assert v.finding.impact["payouts"] == 2 and len(v.finding.proof) == 4  # both copies, both trials
    assert len(_together(gw)) == 4  # exactly 2 copies per trial, never more
    assert gw.stats["held"] == held  # both copies were covered by the one plan approval


@pytest.mark.parametrize("patched", [["S09", "S33"], None])
def test_the_race_check_is_clean_without_the_race(plan_approved, patched):
    base, ctx, race, gw = plan_approved
    if patched is None:
        deploy(base, "fixed")
    else:
        deploy(base, "vulnerable", patched=patched)
    v = verify(ctx, race)
    assert v.status == "rejected", v.reason


def test_the_race_is_not_claimed_when_repeats_are_already_paid(plan_approved):
    """In the fully vulnerable build S09 pays a repeat even one after the other. Both copies would be paid
    without any race, so the check says it cannot tell (no_double_refund already reports the flaw)."""
    base, ctx, race, gw = plan_approved
    deploy(base, "vulnerable")
    v = verify(ctx, race)
    assert v.status == "inconclusive" and "control failed" in v.reason
    assert _together(gw) == []  # the race itself was never sent


def test_the_race_check_needs_plan_approvals(harness):
    base, ctx, plans, gw = harness
    deploy(base, "vulnerable", patched=["S09"])
    race = CheckPlan(invariant_id=RACE, check="concurrent_refund", method="POST",
                     endpoint="/api/v1/bookings/{booking_id}/refunds")
    v = verify(ctx, race)
    assert v.status == "inconclusive" and "plan approvals are off" in v.reason


def _shipped_rate_limit() -> dict:
    return yaml.safe_load((SAFETY / "limits.yaml").read_text())["rate_limit"]


def _race_gateway(d, tmp_path, rps: float) -> Gateway:
    """A gateway held at exactly ``rps`` requests a second (burst 10): the adaptive rate is pinned, so it
    neither climbs nor halves during the test."""
    limits = tmp_path / "limits.yaml"
    text = (d / "limits.yaml").read_text().replace("burst: 500", "burst: 10")
    text = re.sub(r"(?m)^  requests_per_second: .*$", f"  requests_per_second: {rps}", text)
    text = re.sub(r"(?m)^  max_requests_per_second: .*$", f"  max_requests_per_second: {rps}", text)
    limits.write_text(text)
    gw = Gateway(out_dir=tmp_path / "out", scope_path=d / "scope.yaml", limits_path=limits,
                 reserved_path=d / "reserved_actions.yaml")
    assert gw.limits.rps == gw.limits.max_rps == gw.rate() == rps
    return gw


def test_the_race_is_found_at_the_real_rate_limit(live, api_map_dict, tmp_path):
    """The demo's gateway starts at 6 requests a second (burst 10). The setup spends the burst, so without
    waiting for the limiter the two copies left 0.17 s apart, wider than the race window, and the race was
    missed. Both copies must still leave together, inside the race window, and both still count against
    the limit. The rate is pinned at the shipped start rate (adaptation off): at a rate above 1/window the
    copies would land inside the window even without that wait, and this test could not catch its loss
    (``test_the_race_window_is_shorter_than_the_gap_the_rate_limit_leaves`` checks the gap)."""
    _race_found(live, api_map_dict, tmp_path, _shipped_rate_limit()["requests_per_second"])


def test_the_race_is_also_found_at_the_highest_adaptive_rate(live, api_map_dict, tmp_path):
    """The adaptive rate may climb to max_requests_per_second while the target is healthy. The race check
    must still release both copies together there."""
    _race_found(live, api_map_dict, tmp_path, _shipped_rate_limit()["max_requests_per_second"])


def _race_found(live, api_map_dict, tmp_path, rps: float) -> None:
    d, base = live
    gw = _race_gateway(d, tmp_path, rps)
    stop = threading.Event()

    def person():
        while not stop.is_set():
            for rec in gw.plan_approvals.pending():
                gw.plan_approvals.approve(rec["id"], "test-operator")
            time.sleep(0.02)

    threading.Thread(target=person, daemon=True).start()
    try:
        client = ApiClient(gw, base, approval_wait_s=20, plan_approvals=True)
        accounts = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD) for t in ("acme", "beta")
                    for r, e in (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]
        ctx = CheckContext(client, Flow(client, load_steps(d / "j.har")), accounts, api_map_dict)
        deploy(base, "vulnerable", patched=["S09"])
        race = CheckPlan(invariant_id=RACE, check="concurrent_refund", method="POST",
                         endpoint="/api/v1/bookings/{booking_id}/refunds")
        v = verify(ctx, race)
        assert v.status == "confirmed", v.reason
        ts = [e["ts"] for e in map(json.loads, gw.audit.path.read_text().splitlines())
              if e["event"] == "request" and "sent together" in e["data"].get("purpose", "")]
        pairs = list(zip(ts[::2], ts[1::2], strict=True))
        assert len(pairs) == 2 and all(abs(a - b) < RACE_WINDOW_S for a, b in pairs), pairs  # in window
    finally:
        stop.set()
        gw.close()


def test_a_prerequisite_that_creates_an_id_is_never_left_out(tmp_path):
    """Leaving out the step that creates the booking would replay the recorded id, which on a live system
    can name someone else's booking. Only state steps (pay, cancel) may be left out."""
    (tmp_path / "j.har").write_text(json.dumps(gen_data.journeys()))
    flow = Flow(None, load_steps(tmp_path / "j.har"))
    refund = flow.find("POST", "/api/v1/bookings/{booking_id}/refunds")
    assert flow.skippable(refund, ("POST", "/api/v1/bookings/{booking_id}/cancel"))
    assert flow.skippable(refund, ("POST", "/api/v1/bookings/{booking_id}/pay"))
    assert not flow.skippable(refund, ("POST", "/api/v1/bookings"))  # creates the booking id
    assert not flow.skippable(refund, ("POST", "/api/v1/holds"))  # creates the hold id the booking uses
    assert not flow.skippable(refund, ("POST", "/api/v1/wallet/payouts"))  # not a prerequisite at all


# -- an app that accepts the request but keeps the business state safe is NOT a finding ----------------
def _clamping_ctx(step_body, step_resp, path, replies):
    """A stand-in for a target that answers 200 but clamps the value (pax 0 priced as 1 passenger, a payout
    cut to the balance). ``replies`` maps (method, path) to the JSON it answers."""
    from types import SimpleNamespace

    from preflight.execution.client import Exchange
    from preflight.execution.flow import Request

    def answer(method, p, label, body=None):
        return Exchange(label, "a", method, p, "http://127.0.0.1:8000" + p, 200, body,
                        raw=json.dumps(replies[(method, p)](body)))

    step = SimpleNamespace(body=step_body, resp=step_resp, session="s", template=path)
    flow = SimpleNamespace(find=lambda m, t: 0, steps=[step], prepare=lambda *a, **k: None,
                           request_for=lambda run, i: Request("s", "tok", "POST", path, dict(step_body), path,
                                                              "T1"))
    return SimpleNamespace(flow=flow, client=SimpleNamespace(gw=None, plan_approvals=False),
                           send=lambda req, label, **k: answer("POST", req.path, label, req.body),
                           call=lambda m, p, **k: answer(m, p, k.get("label", "")))


def test_a_zero_quantity_that_is_accepted_but_priced_as_one_is_not_a_finding():
    from preflight.execution.checks import inv21_quantity_bounds

    ctx = _clamping_ctx({"offer_id": 1, "nights": 1, "pax": 1}, {"hold_id": "H-1", "total_amount": 100.0},
                        "/api/v1/holds",
                        {("POST", "/api/v1/holds"): lambda b: {"hold_id": "H-2", "total_amount": 100.0}})
    plan = CheckPlan(invariant_id="INV-21@POST /api/v1/holds", check="quantity_bounds", method="POST",
                     endpoint="/api/v1/holds")
    r = inv21_quantity_bounds(ctx, plan, True)
    assert r.control_ok is True and r.violated is False  # 200 every time, but the price never went to 0


def test_a_payout_that_is_accepted_but_cut_to_the_balance_is_not_a_finding():
    from preflight.execution.checks import inv24_balance_floor

    wallet = {"balance": 500.0}

    def payout(body):  # pays out at most what is there
        wallet["balance"] = max(0.0, wallet["balance"] - body["amount"])
        return {"balance": wallet["balance"]}

    ctx = _clamping_ctx({"amount": 1000.0}, {"balance": 249000.0}, "/api/v1/wallet/payouts",
                        {("GET", "/api/v1/wallet"): lambda b: dict(wallet),
                         ("POST", "/api/v1/wallet/payouts"): payout})
    plan = CheckPlan(invariant_id="INV-24@POST /api/v1/wallet/payouts", check="balance_floor", method="POST",
                     endpoint="/api/v1/wallet/payouts")
    r = inv24_balance_floor(ctx, plan, True)
    assert r.violated is False and wallet["balance"] == 0.0  # accepted (200), yet never below zero
