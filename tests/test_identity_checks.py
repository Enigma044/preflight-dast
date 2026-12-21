"""Issue 7 checks against the live synthetic target: identity and session (INV-09 to INV-11, INV-26 to
INV-30), injection, server side and API hygiene (INV-12 to INV-16, INV-31 to INV-35).

Every identity variation is proven three ways: with only its own switch live it is a finding, on the fixed
build it is clean, and with its evidence missing it is inconclusive with a reason. Every other check has a
vulnerable and a fixed test. The attempt bounds of the lockout and rate-limit checks are counted at the
gateway.
"""

import dataclasses
import json
import re
import threading
import time

import httpx
import pytest
import uvicorn

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.client import ApiClient
from preflight.execution.flow import Flow
from preflight.execution.identity_checks import LOCKOUT_AFTER, ME, TAKEOVER_STEPS
from preflight.execution.oracle import Account, CheckContext
from preflight.execution.personas import PersonaPool
from preflight.execution.surface_checks import BURST
from preflight.execution.verifier import verify
from preflight.recon.har_parser import load_steps
from preflight.safety.gateway import Gateway
from preflight.safety.vault import load_personas
from target import gen_data
from target.app import app
from target.bugs import BUG_IDS, SCENARIO_BUG_IDS
from target.store import DEPLOY_TOKEN, PASSWORD

ALL_SWITCHES = BUG_IDS + SCENARIO_BUG_IDS
CONFIRM = "/api/v1/auth/password-reset/confirm"
EMAIL = "/api/v1/agency/profile/email"
LOGIN = "/api/v1/auth/login"
NOTICES = "/api/v1/agency/notices"
RESET_REQUEST = "/api/v1/auth/password-reset/request"

# (invariant, kind, method, endpoint, variation, the one switch it must catch, evidence to take away)
IDENTITY = [
    ("INV-09", "recovery_binding", "POST", CONFIRM, "reused_token", "S22", "mailbox"),
    ("INV-09", "recovery_binding", "POST", CONFIRM, "swapped_account", "S21", "mailbox"),
    ("INV-10", "identity_change_proof", "PATCH", EMAIL, "no_fresh_proof", "S23", "mailbox"),
    ("INV-10", "identity_change_proof", "PATCH", EMAIL, "unconfirmed_change", "S24", "account_read"),
    ("INV-11", "session_revocation", "POST", "/api/v1/auth/logout", "after_logout", "S19", "account_read"),
    ("INV-11", "session_revocation", "POST", "/api/v1/me/password", "after_password_change", "S25",
     "account_read"),
    ("INV-11", "session_revocation", "POST", CONFIRM, "after_reset", "S25", "mailbox"),
]

# (invariant, kind, method, endpoint, switch, features the endpoint needs)
OTHER = [
    ("INV-12", "sql_injection", "GET", "/api/v1/search", "S12", ()),
    ("INV-13", "ssrf", "POST", "/api/v1/suppliers/test-connection", "S13", ()),
    ("INV-14", "unsigned_webhook", "POST", "/webhooks/supplier", "S14", ()),
    ("INV-15", "file_access", "POST", "/api/v1/customers/{customer_id}/documents", "S34", ()),
    ("INV-16", "error_leak", "GET", "/api/v1/invoices/{invoice_id}", "S20", ()),
    ("INV-26", "login_hardening", "POST", LOGIN, "S18", ()),
    ("INV-27", "session_rotation", "POST", "/api/v1/auth/step-up", "S28", ()),
    ("INV-28", "reset_token_strength", "POST", RESET_REQUEST, "S27", ()),
    ("INV-30", "account_takeover", "PATCH", EMAIL, "S23", ()),
    ("INV-31", "rate_limit", "POST", LOGIN, "S40", ()),
    ("INV-32", "anonymous_access", "GET", NOTICES, "S41", ("agency_notices",)),
    ("INV-33", "open_redirect", "GET", "/api/v1/auth/continue", "S35", ()),
    ("INV-34", "unsigned_token", "GET", "/api/v1/partner/bookings", "S36", ()),
    ("INV-35", "template_injection", "POST", "/api/v1/agency/templates/preview", "S37", ()),
]


def plan_of(inv, kind, method, endpoint):
    return CheckPlan(invariant_id=f"{inv}@{method} {endpoint}", check=kind, method=method, endpoint=endpoint)


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    from tests.conftest import SAFETY, free_port

    d = tmp_path_factory.mktemp("live7")
    port = free_port()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        text = (SAFETY / name).read_text()
        text = re.sub(r"- 8000", f"- {port}", text).replace("requests_per_second: 6",
                                                            "requests_per_second: 500")
        (d / name).write_text(text.replace("burst: 10", "burst: 500"))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.05)
    (d / "j.har").write_text(json.dumps(gen_data.journeys()))
    (d / "accounts.yaml").write_text(json.dumps({"personas": gen_data.identity_personas()}))
    yield d, f"http://127.0.0.1:{port}"
    server.should_exit = True
    t.join(timeout=5)


def deploy(base, mode, live_only=None, features=()):
    """A fresh build. ``live_only``: every switch patched but that one."""
    patched = [s for s in ALL_SWITCHES if s != live_only] if live_only else []
    r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                   json={"version": "t", "mode": mode, "reset": True, "patched": patched,
                         "features": list(features)})
    assert r.status_code == 200, r.text


@pytest.fixture
def harness(live, api_map_dict, tmp_path):
    d, base = live
    gw = Gateway(out_dir=tmp_path / "out", scope_path=d / "scope.yaml", limits_path=d / "limits.yaml",
                 reserved_path=d / "reserved_actions.yaml")
    stop = threading.Event()

    def operator():  # stands in for the human who approves the reserved supplier callback
        while not stop.is_set():
            for rec in gw.approvals.pending():
                gw.approvals.approve(rec["id"], "test-operator")
            time.sleep(0.02)

    threading.Thread(target=operator, daemon=True).start()
    client = ApiClient(gw, base, approval_wait_s=20)
    accounts = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD)
                for t in ("acme", "beta") for r, e in
                (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]
    personas = load_personas(d / "accounts.yaml")
    ctx = CheckContext(client, Flow(client, load_steps(d / "j.har")), accounts, api_map_dict,
                       personas=PersonaPool(personas))
    yield base, ctx, gw, personas
    stop.set()
    gw.close()


def _labels(finding):
    return [str(e.get("label", "")) for e in finding.proof]


# -- identity variations: vulnerable -> finding, fixed -> clean, missing evidence -> inconclusive ----------
@pytest.mark.parametrize("case", IDENTITY, ids=[c[4] for c in IDENTITY])
def test_each_identity_variation_is_found_with_only_its_own_switch(harness, case):
    inv, kind, method, endpoint, variation, switch, _ = case
    base, ctx, gw, _ = harness
    deploy(base, "vulnerable", live_only=switch)
    v = verify(ctx, plan_of(inv, kind, method, endpoint))
    assert v.status == "confirmed", (variation, v.status, v.reason)
    f = v.finding
    assert f.impact["variations"] == [variation]
    assert any(lb.startswith(f"variation {variation}:") for lb in _labels(f))
    assert f.reproduced == 2 and f.control and f.impact.get("restored", True)
    assert not ctx.personas.set_aside  # every persona it changed was given back


@pytest.mark.parametrize("case", sorted({c[:4] for c in IDENTITY}), ids=lambda c: f"{c[0]}-{c[3]}")
def test_identity_checks_are_clean_on_the_fixed_build(harness, case):
    """The legitimate flows (reset, step-up, e-mail confirmation, logout, a fresh login) still work: the
    control of each check is one of them, and a failed control would be inconclusive, not clean."""
    base, ctx, gw, _ = harness
    deploy(base, "fixed")
    v = verify(ctx, plan_of(*case))
    assert v.status == "rejected", (case, v.status, v.reason)
    assert not ctx.personas.set_aside


@pytest.mark.parametrize("case", IDENTITY, ids=[c[4] for c in IDENTITY])
def test_each_identity_variation_is_inconclusive_without_its_evidence(harness, case):
    inv, kind, method, endpoint, variation, switch, missing = case
    base, ctx, gw, personas = harness
    deploy(base, "vulnerable", live_only=switch)
    if missing == "mailbox":  # the mails the check reads cannot be read
        bad = "unreadable-mailbox-key-0000"
        ctx.personas = PersonaPool([dataclasses.replace(p, mailbox_key=bad, spare_mailbox_key=bad
                                                        if p.spare_mailbox_key else "") for p in personas])
        reason = "mailbox"
    else:  # the account read that shows the session or e-mail is not in the API map
        ctx.amap = {**ctx.amap, "endpoints": [e for e in ctx.amap["endpoints"]
                                              if not (e["method"] == "GET" and re.search(ME, e["path"]))]}
        reason = "GET"
    v = verify(ctx, plan_of(inv, kind, method, endpoint))
    assert v.status == "inconclusive", (variation, v.status, v.reason)
    assert reason in v.reason


def test_without_personas_the_identity_checks_say_so(harness):
    base, ctx, gw, _ = harness
    deploy(base, "vulnerable")
    ctx.personas = PersonaPool()
    v = verify(ctx, plan_of("INV-09", "recovery_binding", "POST", CONFIRM))
    assert v.status == "inconclusive" and "personas" in v.reason


# -- the account-takeover chain ------------------------------------------------------------------------
def test_the_takeover_chain_is_one_finding_with_every_step_proven(harness):
    base, ctx, gw, _ = harness
    deploy(base, "vulnerable")
    v = verify(ctx, plan_of("INV-30", "account_takeover", "PATCH", EMAIL))
    assert v.status == "confirmed", v.reason
    chain = v.finding.impact["chain"]
    assert [c["result"] for c in chain] == ["proven"] * len(TAKEOVER_STEPS)
    assert v.finding.impact["furthest_step"] == len(TAKEOVER_STEPS) and v.finding.impact["restored"]
    assert not ctx.personas.set_aside


@pytest.mark.parametrize("live_only", [None, "S24"])
def test_a_blocked_step_ends_the_chain_and_is_not_a_takeover(harness, live_only):
    """Fixed build, or only S24 (applied before confirmation) live: the change without fresh proof is refused
    at step 2, so the chain stops there and is reported as blocked."""
    base, ctx, gw, _ = harness
    deploy(base, "fixed" if live_only is None else "vulnerable", live_only=live_only)
    plan = plan_of("INV-30", "account_takeover", "PATCH", EMAIL)
    from preflight.execution.checks import REGISTRY

    r = REGISTRY["account_takeover"](ctx, plan, True)
    assert not r.violated and r.control_ok and r.note.startswith("step 2 blocked")
    assert [c["result"] for c in r.impact["chain"]][:3] == ["proven", "blocked", "not reached"]
    assert verify(ctx, plan).status == "rejected"


def test_the_chain_needs_only_the_missing_proof_when_the_new_address_is_the_attackers(harness):
    """S23 alone: the change is pending, but the attacker owns the new mailbox and confirms it."""
    base, ctx, gw, _ = harness
    deploy(base, "vulnerable", live_only="S23")
    v = verify(ctx, plan_of("INV-30", "account_takeover", "PATCH", EMAIL))
    assert v.status == "confirmed", v.reason


# -- every other check: vulnerable -> finding, fixed -> clean ------------------------------------------
@pytest.mark.parametrize("case", OTHER, ids=[c[0] for c in OTHER])
def test_each_other_check_finds_its_switch(harness, case):
    inv, kind, method, endpoint, switch, features = case
    base, ctx, gw, _ = harness
    deploy(base, "vulnerable", live_only=switch, features=features)
    v = verify(ctx, plan_of(inv, kind, method, endpoint))
    assert v.status == "confirmed", (inv, v.status, v.reason)
    assert v.finding.control and v.finding.proof
    assert "Bearer eyJ" not in json.dumps(v.finding.to_dict())
    assert not ctx.personas.set_aside


@pytest.mark.parametrize("case", OTHER, ids=[c[0] for c in OTHER])
def test_each_other_check_is_clean_on_the_fixed_build(harness, case):
    inv, kind, method, endpoint, switch, features = case
    base, ctx, gw, _ = harness
    deploy(base, "fixed", features=features)
    v = verify(ctx, plan_of(inv, kind, method, endpoint))
    assert v.status == "rejected", (inv, v.status, v.reason)


def test_reset_token_expiry_is_reported_as_not_testable_in_one_run(harness):
    base, ctx, gw, _ = harness
    for mode in ("vulnerable", "fixed"):
        deploy(base, mode)
        v = verify(ctx, plan_of("INV-29", "reset_token_expiry", "POST", RESET_REQUEST))
        assert v.status == "inconclusive" and "not black-box testable in one run" in v.reason


def test_the_upload_check_deletes_every_file_it_uploaded(harness):
    from target.store import world

    base, ctx, gw, _ = harness
    deploy(base, "vulnerable")
    before = len(world.uploads)
    v = verify(ctx, plan_of("INV-15", "file_access", "POST", "/api/v1/customers/{customer_id}/documents"))
    assert v.status == "confirmed"
    assert set(v.finding.impact["variations"]) == {"content_type", "path_traversal"}
    assert len(world.uploads) == before


def test_the_webhook_check_only_marks_its_own_new_booking(harness):
    from target.store import world

    base, ctx, gw, _ = harness
    deploy(base, "vulnerable", live_only="S14")
    existing = {bid: b["status"] for bid, b in world.bookings.items()}
    v = verify(ctx, plan_of("INV-14", "unsigned_webhook", "POST", "/webhooks/supplier"))
    assert v.status == "confirmed"
    assert {bid: b["status"] for bid, b in world.bookings.items() if bid in existing} == existing
    made = [b for bid, b in world.bookings.items() if bid not in existing]
    assert len(made) == 2 and all(b["status"] == "paid" for b in made)  # one new booking per trial, ours


# -- bounds: counted at the gateway, where every request is audited --------------------------------------
@pytest.mark.parametrize("mode", ["vulnerable", "fixed"])
def test_the_lockout_check_never_sends_more_than_lockout_plus_one_logins(harness, mode):
    base, ctx, gw, _ = harness
    deploy(base, mode)
    from preflight.execution.checks import REGISTRY

    sent = []
    real = ctx.client.call

    def counting(method, path, **kw):
        if method == "POST" and path == LOGIN:
            sent.append((kw.get("actor"), (kw.get("json") or {}).get("email")))
        return real(method, path, **kw)

    ctx.client.call = counting
    REGISTRY["login_hardening"](ctx, plan_of("INV-26", "login_hardening", "POST", LOGIN), True)
    lockout = ctx.personas._shares["lockout"][0]
    assert sum(1 for _, email in sent if email == lockout.email) <= LOCKOUT_AFTER + 1
    assert len(sent) <= LOCKOUT_AFTER + 1 + 3  # plus the control and the two enumeration attempts


@pytest.mark.parametrize("mode", ["vulnerable", "fixed"])
def test_the_rate_limit_check_never_sends_more_than_its_burst(harness, mode):
    base, ctx, gw, _ = harness
    deploy(base, mode)
    from preflight.execution.checks import REGISTRY

    sent = []
    real = ctx.client.call

    def counting(method, path, **kw):
        sent.append((method, path))
        return real(method, path, **kw)

    ctx.client.call = counting
    REGISTRY["rate_limit"](ctx, plan_of("INV-31", "rate_limit", "POST", LOGIN), True)
    assert 1 <= len(sent) <= BURST and set(sent) == {("POST", LOGIN)}
    if mode == "fixed":
        assert len(sent) == 1  # the first answer already states the limit: it stops at once
