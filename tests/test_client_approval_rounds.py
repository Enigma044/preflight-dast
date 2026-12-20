"""The client never waits for a human decision that it then throws away."""

import pytest

from preflight.execution.client import ApiClient, Inconclusive
from preflight.safety.errors import ApprovalRequired
from preflight.safety.gateway import GatewayResponse
from tests.test_gateway_hardening import BASE


class _Gateway:
    """Holds every request ``holds`` times (a new approval id each time), then answers."""

    def __init__(self, holds):
        self.holds, self.sent, self.decided = holds, [], set()
        gw = self

        class Approvals:
            def get(self, approval_id):
                gw.decided.add(approval_id)
                return {"status": "approved", "decided_by": "Priya Shah"}

        class Kill:
            def check(self):
                pass

        self.approvals, self.killswitch = Approvals(), Kill()

    def send(self, method, url, **kw):
        self.sent.append(kw.get("approval_id"))
        if len(self.sent) <= self.holds:
            raise ApprovalRequired(f"apr-{len(self.sent):08d}", "refund")
        return GatewayResponse(200, {}, b"{}", 1.0, "req-1", url)


def test_a_refiled_approval_is_used_once_a_human_decides_it():
    gw = _Gateway(holds=2)  # the first approval expired while the request waited for a slot
    ex = ApiClient(gw, BASE, approval_wait_s=5, sleep=lambda s: None).call("POST", "/b/1/refunds", json={})
    assert ex.status == 200 and gw.sent == [None, "apr-00000001", "apr-00000002"]
    assert ex.approval_id == "apr-00000002"


def test_no_human_is_asked_for_a_decision_that_would_be_thrown_away():
    gw = _Gateway(holds=99)
    with pytest.raises(Inconclusive):
        ApiClient(gw, BASE, approval_wait_s=5, sleep=lambda s: None).call("POST", "/b/1/refunds", json={})
    asked = sorted(gw.decided)
    assert len(gw.sent) == len(asked) + 1  # every wait was followed by a send that used its answer
    assert gw.sent[1:] == asked
