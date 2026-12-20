"""The control room and the approval CLI honour the configured approval lifetime, not a 900 s default."""

import pytest

from preflight.safety.approval import ApprovalQueue
from preflight.safety.approval import main as approval_cli
from tests.test_gateway_hardening import BASE, Rig, edit


@pytest.fixture
def long_ttl(policy, tmp_path):
    edit(policy / "reserved_actions.yaml", ("approval_ttl_seconds: 900", "approval_ttl_seconds: 1800"))
    rig = Rig(policy, tmp_path)
    return rig, rig.held("POST", f"{BASE}/b/1/refunds", json_body={"amount": 1})


def _ui(rig):
    return ApprovalQueue(rig.gw.approvals.path, wall_clock=lambda: rig.wall)  # as the UI opens it


def test_the_ui_can_still_approve_after_the_default_lifetime_when_the_policy_allows_longer(long_ttl):
    rig, aid = long_ttl
    rig.wall += 1000  # past the 900 s default, inside the configured 1800 s
    assert [r["id"] for r in _ui(rig).pending()] == [aid]
    _ui(rig).approve(aid, "Priya Shah")
    assert rig.gw.send("POST", f"{BASE}/b/1/refunds", json_body={"amount": 1}, approval_id=aid).status == 200


def test_the_cli_lists_and_approves_within_the_configured_lifetime(long_ttl, capsys):
    rig, aid = long_ttl
    rig.wall += 1000
    out = str(rig.gw.approvals.path.parent)
    import preflight.safety.approval as approval

    real = approval.ApprovalQueue
    approval.ApprovalQueue = lambda path, **kw: real(path, wall_clock=lambda: rig.wall, **kw)
    try:
        assert approval_cli(["list", "--out", out]) == 0 and aid in capsys.readouterr().out
        assert approval_cli(["approve", aid, "--by", "Priya Shah", "--out", out]) == 0
    finally:
        approval.ApprovalQueue = real
    assert rig.gw.approvals.is_approved(aid, rig.gw.approvals.get(aid)["fingerprint"])


def test_the_ui_still_refuses_after_the_configured_lifetime(long_ttl):
    rig, aid = long_ttl
    rig.wall += 1801
    assert _ui(rig).pending() == []
    with pytest.raises(KeyError):
        _ui(rig).approve(aid, "Priya Shah")


def test_a_record_edited_to_last_longer_is_still_capped(tmp_path):
    t = [1000.0]
    queue = ApprovalQueue(tmp_path / "approvals.json", ttl_s=100, wall_clock=lambda: t[0])
    rec = queue.request("refund", "POST", "u", "fp", "agent", "")
    items = queue._load()
    items[rec["id"]]["expires"] = 10**12  # someone edits the file
    queue._save(items)
    t[0] += 3601  # beyond the hard ceiling on any approval lifetime
    assert ApprovalQueue(tmp_path / "approvals.json", wall_clock=lambda: t[0]).pending() == []
    assert not queue.is_approved(rec["id"], "fp")  # and the gateway's own lifetime still applies
