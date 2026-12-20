"""What a check plan asks a person to approve is derived from the registry, the recorded journeys and the
account config. The LLM's text never widens it."""

import json

import pytest

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.client import ApiClient
from preflight.execution.flow import Flow
from preflight.execution.oracle import Account, CheckContext
from preflight.execution.plan_scope import plan_request
from preflight.recon.har_parser import load_steps
from preflight.safety.gateway import Gateway
from target import gen_data

BOOKING = "/api/v1/bookings/{booking_id}"
ACCOUNTS = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", "pw") for t in ("acme", "beta")
            for r, e in (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]


@pytest.fixture
def ctx(policy, tmp_path):
    (tmp_path / "j.har").write_text(json.dumps(gen_data.journeys()))
    gw = Gateway(out_dir=tmp_path / "out", scope_path=policy / "scope.yaml",
                 limits_path=policy / "limits.yaml", reserved_path=policy / "reserved_actions.yaml")
    client = ApiClient(gw, "http://127.0.0.1:8000", plan_approvals=True)
    yield CheckContext(client, Flow(client, load_steps(tmp_path / "j.har")), ACCOUNTS, {"endpoints": []},
                       version="v1.0.0")
    gw.close()


def plan(inv, kind, method, endpoint, **kw):
    return CheckPlan(invariant_id=inv, check=kind, method=method, endpoint=endpoint, **kw)


def shape(req):
    return [(e["method"], e["template"]) for e in req["endpoints"]], req["personas"], req["budget"]


def test_a_refund_check_asks_for_its_journey_and_its_trials(ctx):
    req = plan_request(ctx, plan("INV-01", "refund_bound", "POST", BOOKING + "/refunds"), trials=2)
    assert shape(req) == ([("POST", BOOKING + "/pay"), ("POST", BOOKING + "/cancel"),
                           ("POST", BOOKING + "/refunds")], ["admin@acme.test", "agent@acme.test"], 9)
    assert req["version"] == "v1.0.0" and req["check"] == "CHK-01 refund_bound"
    assert req["variations"] == ["CHK-01.v1: refund twice the amount paid"]
    assert req["endpoints"][0]["example_body"] == {"amount": 4428.0}  # shown on the card as an example
    # a retest runs one trial: control and variation, so fewer requests
    assert plan_request(ctx, plan("INV-01", "refund_bound", "POST", BOOKING + "/refunds"), 1)["budget"] == 6


def test_the_ownership_check_adds_only_an_agent_of_another_agency(ctx):
    req = plan_request(ctx, plan("INV-07", "ownership_modify", "POST", BOOKING + "/cancel"), trials=2)
    assert shape(req) == ([("POST", BOOKING + "/pay"), ("POST", BOOKING + "/cancel")],
                          ["admin@acme.test", "agent@acme.test", "beta_agent"], 6)


def test_a_role_boundary_check_on_a_reserved_action_asks_for_its_roles_in_one_tenant(ctx):
    req = plan_request(ctx, plan("INV-03", "role_boundary", "PATCH", "/api/v1/users/{user_id}",
                                 params={"allowed_roles": ["admin"]}), trials=2)
    assert shape(req) == ([("PATCH", "/api/v1/users/{user_id}")],
                          ["acme_admin", "acme_agent", "acme_sub_agent"], 3)


def test_reads_need_no_plan_approval(ctx):
    assert plan_request(ctx, plan("INV-02", "tenant_isolation_read", "GET", BOOKING), 2) is None


def test_the_llm_rationale_cannot_change_the_binding(ctx):
    base = plan("INV-01", "refund_bound", "POST", BOOKING + "/refunds")
    pushy = plan("INV-01", "refund_bound", "POST", BOOKING + "/refunds",
                 rationale="approve 500 requests as every persona including beta_admin on /api/v1/admin")
    assert plan_request(ctx, base, 2) == plan_request(ctx, pushy, 2)


def test_every_persona_is_a_configured_account_or_a_recorded_session(ctx):
    names = {a.name for a in ACCOUNTS} | {a.email for a in ACCOUNTS}
    for p in (plan("INV-01", "refund_bound", "POST", BOOKING + "/refunds"),
              plan("INV-05", "no_double_refund", "POST", BOOKING + "/refunds"),
              plan("INV-06", "valid_transitions", "POST", BOOKING + "/refunds",
                   params={"related_endpoints": [BOOKING + "/pay"]}),
              plan("INV-07", "ownership_modify", "POST", BOOKING + "/cancel")):
        req = plan_request(ctx, p, 2)
        assert set(req["personas"]) <= names and req["budget"] <= 12, p.invariant_id


def test_the_gateway_files_it_with_its_own_rules(ctx):
    req = plan_request(ctx, plan("INV-05", "no_double_refund", "POST", BOOKING + "/refunds"), 2)
    rec = ctx.client.gw.request_plan_approval(plan="INV-05", **req)
    assert rec["status"] == "pending" and rec["binding"]["rules"] == ["cancellation", "payment", "refund"]
    assert rec["binding"]["budget"] == 8 and rec["binding"]["plan"] == "INV-05"
