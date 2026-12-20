"""The audit log names the persona each request was made as, not just "agent"."""

import httpx
import pytest

from preflight.execution.client import ApiClient, Inconclusive
from tests.test_gateway_hardening import BASE, Rig


def test_each_request_is_audited_under_the_persona_that_made_it(policy, tmp_path):
    rig = Rig(policy, tmp_path, lambda r: httpx.Response(200, json={}))
    client = ApiClient(rig.gw, BASE)
    client.call("GET", "/api/v1/bookings/BK-1", token="tok-for-acme-agent-1", actor="acme_agent")
    client.call("GET", "/api/v1/bookings/BK-1", token="tok-for-beta-admin-1", actor="beta_admin")
    client.call("GET", "/api/v1/health")  # no persona: an anonymous probe
    assert [e["data"]["actor"] for e in rig.events("request")] == ["acme_agent", "beta_admin", "agent"]


def test_a_held_request_names_the_persona_in_the_approval_the_human_sees(policy, tmp_path):
    rig = Rig(policy, tmp_path)
    client = ApiClient(rig.gw, BASE, approval_wait_s=0.01, sleep=lambda s: None)
    with pytest.raises(Inconclusive):
        client.call("POST", "/b/1/refunds", json={"amount": 1}, actor="acme_admin")
    assert rig.gw.approvals.pending()[0]["actor"] == "acme_admin"
    assert rig.events("held")[0]["data"]["actor"] == "acme_admin"
