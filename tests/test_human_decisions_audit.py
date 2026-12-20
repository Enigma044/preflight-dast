"""Every human decision reaches the audit chain when it is made: approve, deny, invariant confirm or reject,
kill engage and release. The UI and CLIs run in other processes, so the chain must take their entries
without breaking."""

import pytest
from fastapi.testclient import TestClient

from preflight.discovery.invariants import propose_invariants
from preflight.discovery.rulebook import Rulebook
from preflight.llm import RecordedLLM
from preflight.safety.approval import ApprovalQueue
from preflight.safety.audit import AuditLog
from preflight.safety.killswitch import KillSwitch, KillSwitchEngaged
from preflight.safety.killswitch import main as killswitch_cli
from preflight.ui import decisions
from preflight.ui.server import app
from tests.test_gateway_hardening import BASE, Rig
from tests.test_invariant_proposals import REC


def _decisions(out):
    return [e["data"] for e in AuditLog.iter_entries(out / "audit.jsonl") if e["event"] == "human_decision"]


# -- approvals ---------------------------------------------------------------------------------------
def ui_queue(rig):
    """The queue as the control room opens it: its own instance, on the rig's clock."""
    return ApprovalQueue(rig.gw.approvals.path, wall_clock=lambda: rig.wall)


@pytest.fixture
def held(policy, tmp_path):
    rig = Rig(policy, tmp_path)
    aid = rig.held("POST", f"{BASE}/b/1/refunds", json_body={"amount": 1})
    return rig, aid, tmp_path / "out"


def test_an_approval_is_on_the_chain_when_it_is_given_not_when_it_is_used(held):
    rig, aid, out = held
    ui_queue(rig).approve(aid, "Priya Shah")  # the UI or CLI, another process
    assert _decisions(out) == [{"action": "approve", "approval_id": aid, "by": "Priya Shah",
                                "rule": "refund", "method": "POST", "url": f"{BASE}/b/1/refunds",
                                "reason": ""}]
    assert not rig.events("approval_used")  # recorded before anyone used it
    rig.gw.send("POST", f"{BASE}/b/1/refunds", json_body={"amount": 1}, approval_id=aid)
    names = [e["event"] for e in rig.events()]
    assert names.index("human_decision") < names.index("approval_used")
    assert AuditLog.verify(out / "audit.jsonl").ok


def test_a_denial_is_on_the_chain_with_its_reason(held):
    rig, aid, out = held
    ui_queue(rig).deny(aid, "Priya Shah", "not on a Friday")
    assert _decisions(out)[0] | {"url": None} == {
        "action": "deny", "approval_id": aid, "by": "Priya Shah", "rule": "refund", "method": "POST",
        "url": None, "reason": "not on a Friday"}
    rig.gw.send("GET", f"{BASE}/after")  # the gateway keeps writing to the same chain
    assert AuditLog.verify(out / "audit.jsonl").ok


def test_a_refused_decision_is_not_recorded_as_a_decision(held):
    rig, aid, out = held
    with pytest.raises(PermissionError):
        ui_queue(rig).approve(aid, "agent-7")
    with pytest.raises(KeyError):
        ui_queue(rig).approve("apr-nope", "Priya Shah")
    assert _decisions(out) == []


def test_a_decision_that_cannot_be_recorded_does_not_take_effect(held, monkeypatch):
    rig, aid, out = held
    queue = ui_queue(rig)
    monkeypatch.setattr(AuditLog, "append", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        queue.approve(aid, "Priya Shah")
    assert queue.get(aid)["status"] == "pending"


# -- kill switch --------------------------------------------------------------------------------------
def test_kill_engage_and_release_from_the_cli_are_on_the_chain(policy, tmp_path, capsys):
    rig = Rig(policy, tmp_path)
    out = tmp_path / "out"
    assert killswitch_cli(["engage", "--by", "Priya Shah", "--out", str(out)]) == 0
    assert killswitch_cli(["release", "--out", str(out)]) == 2  # no name: refused, not recorded
    assert killswitch_cli(["release", "--by", "Priya Shah", "--out", str(out)]) == 0
    assert [(d["action"], d["by"]) for d in _decisions(out)] == [("kill_engage", "Priya Shah"),
                                                                ("kill_release", "Priya Shah")]
    rig.gw.send("GET", f"{BASE}/a")
    assert AuditLog.verify(out / "audit.jsonl").ok


def test_a_release_that_cannot_be_recorded_leaves_the_switch_engaged(tmp_path, monkeypatch):
    ks = KillSwitch(tmp_path / "KILL")
    ks.engage("operator stop", by="Priya Shah")
    monkeypatch.setattr(AuditLog, "append", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        ks.human_release("Priya Shah")
    assert KillSwitch(tmp_path / "KILL").is_engaged()


def test_stopping_never_waits_for_the_audit_log(tmp_path, monkeypatch):
    monkeypatch.setattr(AuditLog, "append", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    KillSwitch(tmp_path / "KILL").engage("operator stop", by="Priya Shah")
    assert KillSwitch(tmp_path / "KILL").is_engaged()


def test_the_gateway_tripping_itself_is_recorded_once(policy, tmp_path):
    rig = Rig(policy, tmp_path)
    (tmp_path / "policy" / "scope.yaml").write_text("allowed_hosts: [127.0.0.1]\n")
    with pytest.raises(KillSwitchEngaged):
        rig.gw.send("GET", f"{BASE}/a")
    assert len(rig.events("killswitch")) == 1 and _decisions(tmp_path / "out") == []


# -- invariants and the control room ------------------------------------------------------------------
@pytest.fixture
def ui(tmp_path, monkeypatch, api_map_dict):
    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    Rulebook(tmp_path / "rulebook.json").propose(propose_invariants(RecordedLLM(REC), api_map_dict))
    return TestClient(app), tmp_path


def test_control_room_decisions_are_on_the_chain(ui):
    client, out = ui
    queue = ApprovalQueue(out / "approvals.json")
    rec = queue.request("refund", "POST", f"{BASE}/x/refunds", "fp", "agent", "")
    assert client.post(f"/api/approvals/{rec['id']}/approve", json={"by": "Priya Shah"}).status_code == 200
    assert client.post("/api/invariants/INV-08/reject", json={"by": "agent-7"}).status_code == 400
    assert client.post("/api/invariants/INV-08/reject", json={"by": "Priya Shah"}).status_code == 200
    assert client.post("/api/invariants/INV-08/reject", json={"by": "Priya Shah"}).status_code == 400
    assert client.post("/api/invariants/confirm", json={"by": "Priya Shah"}).status_code == 200
    assert client.post("/api/kill", json={"by": "Priya Shah"}).status_code == 200
    got = [(d["action"], d["by"]) for d in _decisions(out)]
    assert got == [("approve", "Priya Shah"), ("reject_invariant", "Priya Shah"),
                   ("confirm_invariants", "Priya Shah"), ("kill_engage", "Priya Shah")]
    confirmed = _decisions(out)[2]["invariants"]
    assert confirmed == [f"INV-0{i}" for i in range(1, 8)]
    assert Rulebook(out / "rulebook.json").data()["items"]["INV-08"]["status"] == "rejected"
    assert AuditLog.verify(out / "audit.jsonl").ok


def test_confirming_a_low_confidence_invariant_is_on_the_chain(ui):
    client, out = ui
    assert client.post("/api/invariants/INV-08/confirm", json={"by": "Priya Shah"}).status_code == 200
    assert _decisions(out) == [{"action": "confirm_low_confidence", "by": "Priya Shah",
                                "invariants": ["INV-08"]}]


def test_the_invariant_cli_records_each_decision(ui, capsys):
    _, out = ui
    assert decisions.main(["reject", "INV-08", "--out", str(out)]) == 2  # no name
    assert decisions.main(["reject", "INV-08", "--by", "Priya Shah", "--out", str(out)]) == 0
    assert decisions.main(["confirm", "--by", "Priya Shah", "--out", str(out)]) == 0
    assert decisions.main(["list", "--out", str(out)]) == 0
    assert [d["action"] for d in _decisions(out)] == ["reject_invariant", "confirm_invariants"]


def test_the_gateway_keeps_verifying_after_ui_decisions(policy, tmp_path):
    """A restart re-verifies the whole chain, now with entries from three writers."""
    rig = Rig(policy, tmp_path)
    out = tmp_path / "out"
    aid = rig.held("POST", f"{BASE}/b/1/pay", json_body={})
    ui_queue(rig).approve(aid, "Priya Shah")
    KillSwitch(out / "KILL").engage("operator stop", by="Priya Shah")
    KillSwitch(out / "KILL").human_release("Priya Shah")
    rig.gw.send("POST", f"{BASE}/b/1/pay", json_body={}, approval_id=aid)
    again = Rig(policy, tmp_path)
    assert again.gw.send("GET", f"{BASE}/a").status == 200 and AuditLog.verify(out / "audit.jsonl").ok
