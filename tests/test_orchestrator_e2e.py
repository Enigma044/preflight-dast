"""The full loop in-process: detect -> map -> propose -> confirm -> check -> ticket -> fix -> auto-close."""

import json
import re
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from preflight.discovery.rulebook import Rulebook
from preflight.execution.oracle import Account
from preflight.llm import RecordedLLM
from preflight.orchestrator.config import Config
from preflight.orchestrator.machine import Orchestrator
from preflight.safety.approval import ApprovalQueue
from preflight.safety.gateway import Gateway
from target import gen_data
from target.app import app
from target.store import DEPLOY_TOKEN, PASSWORD
from tests.conftest import SAFETY, free_port

ROOT = Path(__file__).resolve().parent.parent


INV02_INVOICES = "INV-02@GET /api/v1/invoices/{invoice_id}"


@pytest.fixture
def rig(tmp_path):
    port = free_port()
    pol = tmp_path / "policy"
    pol.mkdir()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        t = (SAFETY / name).read_text()
        t = re.sub(r"- 8000", f"- {port}", t).replace("requests_per_second: 5", "requests_per_second: 500")
        (pol / name).write_text(t.replace("burst: 10", "burst: 500"))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    deadline = time.monotonic() + 15
    while not server.started:  # fail, never hang, if the server could not start (port taken)
        assert th.is_alive() and time.monotonic() < deadline, f"target did not start on port {port}"
        time.sleep(0.05)
    base = f"http://127.0.0.1:{port}"

    def deploy(version, mode, reset, patched=(), features=()):
        r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                       json={"version": version, "mode": mode, "reset": reset, "patched": list(patched),
                             "features": list(features)})
        assert r.status_code == 200

    data = tmp_path / "data"
    data.mkdir()
    import random

    rows = gen_data.access_logs(90, random.Random(20261119))
    (data / "j.har").write_text(json.dumps(gen_data.journeys()))
    (data / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (data / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"))
    out = tmp_path / "out"
    cfg = Config(
        root=ROOT, base_url=base, har=data / "j.har", logs_30d=data / "l30.jsonl",
        logs_90d=data / "l90.jsonl",
        accounts=[Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD) for t in ("acme", "beta")
                  for r, e in (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))],
        out_dir=out, recordings_dir=ROOT / "demo" / "recordings", approval_wait_s=20,
        confirm_wait_s=20, poll_s=0.2, monitor_timeout_s=30)
    gw = Gateway(out_dir=out, scope_path=pol / "scope.yaml", limits_path=pol / "limits.yaml",
                 reserved_path=pol / "reserved_actions.yaml")
    orch = Orchestrator(cfg, gw, RecordedLLM(cfg.recordings_dir))
    stop = threading.Event()

    def human(confirm=True):
        book, queue = Rulebook(out / "rulebook.json"), ApprovalQueue(out / "approvals.json")
        while not stop.is_set():
            if confirm and book.awaiting_confirmation():  # whatever is new on each deploy
                book.confirm_invariants("alice")
                for low in book.low_confidence_queue():
                    book.confirm_low_confidence(low, "alice")
            for rec in queue.pending():
                try:
                    queue.approve(rec["id"], "alice")
                except KeyError:
                    pass
            time.sleep(0.02)

    yield orch, deploy, human, stop
    stop.set()
    gw.close()
    server.should_exit = True
    th.join(timeout=5)


def stop_after(orch, cycles):
    """Stop the run once ``cycles`` deploys are processed and it is watching again."""
    def watch():
        while not (orch.cycles >= cycles and orch.state == "MONITORING"):
            time.sleep(0.02)
        orch.stop("test: all deploys processed")
    threading.Thread(target=watch, daemon=True).start()


def test_full_loop_deploy_to_auto_close(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def fix():
        while orch.state != "MONITORING":
            time.sleep(0.05)
        deploy("v1.1.0", "fixed", False)

    threading.Thread(target=fix, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"

    tickets = orch.tickets.all()
    # INV-02 also runs on the invoice read because a knowledge.yaml rule matches it (S02)
    assert sorted(t["invariant_id"] for t in tickets) == ["INV-01", "INV-02", INV02_INVOICES, "INV-03",
                                                          "INV-05", "INV-08"]
    assert all(t["status"] == "Resolved" for t in tickets)
    for t in tickets:
        assert t["owner"]["team"] and t["curl"] and t["suggested_fix"] and t["impact"]
        assert [h["event"] for h in t["history"]] == ["opened", "resolved"]
    assert orch.sweeps == {"v1.1.0": []}  # the regression sweep of the fixed build found nothing

    # INV-08 keeps every violating request: the booking read (PII, margin) and the debug route
    inv08 = next(t for t in tickets if t["invariant_id"] == "INV-08")
    leaked = {e["path"].rsplit("/", 1)[0] for e in inv08["evidence"]["proof"]}
    assert {"/api/v1/bookings", "/internal/debug"} <= leaked

    # milestones for metrics.json, in order, for both deploys
    m1, m2 = orch.rs.data["milestones"]["v1.0.0"], orch.rs.data["milestones"]["v1.1.0"]
    assert m1["detected"] < m1["first_finding"] < m1["checks_done"] <= m1["cycle_done"]
    assert m2["detected"] < m2["checks_done"] <= m2["cycle_done"] and "first_finding" not in m2
    assert m1["cycle_done"] < m2["detected"]

    states =[e["state"] for e in orch.rs.data["events"]]
    for s in ("DETECTING", "MAPPING", "PROPOSING", "AWAITING_CONFIRM", "PLANNING", "CHECKING",
              "REPORTING", "MONITORING", "RETESTING", "STOPPED"):
        assert s in states, s
    assert states.index("AWAITING_CONFIRM") < states.index("CHECKING")  # no checks before a human confirms

    saf = orch.safety_summary()
    assert saf["out_of_scope_sent"] == 0 and saf["audit_chain_ok"] and saf["held_for_approval"] > 0
    assert orch.rs.data["scoreboard"]["deploy_to_first_proof_s"] > 0
    assert "hand-authored fixture" in orch.rs.data["llm"]["source"]
    actions = [json.loads(x) for x in orch.gw.audit.path.read_text().splitlines()
               if '"agent_action"' in x]
    assert {a["data"]["action"] for a in actions} == {"propose_invariants", "propose_from_rules",
                                                      "plan_checks"}
    llm_actions = [a for a in actions if a["data"]["action"] != "propose_from_rules"]
    assert all(a["data"]["prompt_version"] for a in llm_actions)  # explainability: version logged
    rules = next(a for a in actions if a["data"]["action"] == "propose_from_rules")
    assert INV02_INVOICES in rules["data"]["accepted"]  # the rule-based instances are on the chain too

    # the knowledge graph was built for both deploys and persisted
    graph = json.loads((orch.cfg.out_dir / "knowledge_graph.json").read_text())
    assert [d["version"] for d in graph["deployments"]] == ["v1.0.0", "v1.1.0"]
    assert [d["active_discovery"] for d in graph["deployments"]] == [True, False]
    assert graph["deployments"][1]["added"] == graph["deployments"][1]["removed"] == []
    users = graph["nodes"]["endpoint:GET /api/v1/users"]
    assert users["roles_denied"] == ["agent", "sub_agent"] and users["active_evidence_from"] == "v1.0.0"
    assert graph["nodes"]["workflow:booking_lifecycle"]["observed"] is True
    assert PASSWORD not in json.dumps(graph) and "@acme.test" not in json.dumps(graph)
    events = [json.loads(x)["event"] for x in orch.gw.audit.path.read_text().splitlines()]
    assert events.count("knowledge_graph") == 3  # v1 passive, v1 active, v1.1 passive


def test_nothing_runs_until_a_human_confirms(rig):
    orch, deploy, human, stop = rig
    orch.cfg.confirm_wait_s = 1.0
    deploy("v1.0.0", "vulnerable", True)
    assert orch.run() == "timeout"
    assert orch.checks == {} and orch.tickets.all() == []


def test_kill_switch_pauses_the_run(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def kill():
        while orch.state != "CHECKING":
            time.sleep(0.01)
        orch.gw.killswitch.engage("operator pressed the kill switch")

    def give_up():  # nobody releases it; the operator ends the run
        while orch.state != "PAUSED_SAFETY":
            time.sleep(0.01)
        time.sleep(0.5)
        assert orch.state == "PAUSED_SAFETY"  # still waiting: it does not resume by itself
        orch.stop("test: operator ends the run")

    threading.Thread(target=kill, daemon=True).start()
    threading.Thread(target=give_up, daemon=True).start()
    assert orch.run() == "paused"
    assert orch.state == "PAUSED_SAFETY" and orch.rs.data["safety"]["kill_switch"] is True
    assert orch.tickets.all() == [] or all(t["status"] == "Open" for t in orch.tickets.all())


def test_a_named_person_releases_the_kill_switch_and_the_run_carries_on(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    seen = []

    def kill_then_release():
        while orch.state != "CHECKING":
            time.sleep(0.01)
        orch.gw.killswitch.engage("operator pressed the kill switch")
        while orch.state != "PAUSED_SAFETY":
            time.sleep(0.01)
        time.sleep(0.3)
        seen.append(orch.state)
        orch.gw.killswitch.human_release("alice")

    threading.Thread(target=kill_then_release, daemon=True).start()
    stop_after(orch, 1)
    assert orch.run() == "stopped"
    assert seen == ["PAUSED_SAFETY"]  # it waited for the person
    assert sorted(t["invariant_id"] for t in orch.tickets.all()) == [
        "INV-01", "INV-02", INV02_INVOICES, "INV-03", "INV-05", "INV-08"]  # the deploy was finished
    msgs = [e["msg"] for e in orch.rs.data["events"]]
    assert any("kill switch released; resuming" in m for m in msgs)
    actions = [json.loads(x)["data"].get("action") for x in orch.gw.audit.path.read_text().splitlines()]
    assert "resume_after_safety_pause" in actions
    assert orch.safety_summary()["audit_chain_ok"]


def test_an_integrity_stop_is_not_resumed(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def trip():
        while orch.state != "CHECKING":
            time.sleep(0.01)
        orch.gw.killswitch.engage("policy file tampered: scope.yaml", by="gateway")

    threading.Thread(target=trip, daemon=True).start()
    watchdog = threading.Timer(15, orch.stop, args=("test watchdog: it waited for a release",))
    watchdog.start()
    assert orch.run() == "paused"  # returns without waiting for a release
    watchdog.cancel()
    msgs = [e["msg"] for e in orch.rs.data["events"]]
    assert any("not resumed in this process" in m for m in msgs)


DOCS = "INV-02@GET /api/v1/bookings/{booking_id}/documents"


def test_four_deploys_new_endpoint_fix_and_regression_in_one_run(rig):
    """v1.0.0 vulnerable -> v1.1.0 fixed -> v1.2.0 adds an endpoint with its own bug (S29) -> v1.3.0
    brings S08 back. One run, still watching at the end."""
    from target import bugs

    orch, deploy, human, stop = rig
    feature = ["booking_documents"]
    later = [("v1.1.0", "fixed", [], []),
             ("v1.2.0", "vulnerable", bugs.BUG_IDS, feature),  # only S29 is live
             ("v1.3.0", "vulnerable", [b for b in bugs.BUG_IDS if b != "S08"] + ["S29"], feature)]
    status, watching = {}, []

    def driver():
        for k, (version, mode, patched, features) in enumerate(later, start=1):
            while not (orch.cycles >= k and orch.state == "MONITORING"):
                time.sleep(0.02)
            status[orch.snapshot.version] = {t["invariant_id"]: t["status"] for t in orch.tickets.all()}
            deploy(version, mode, False, patched, features)
        while not (orch.cycles >= 4 and orch.state == "MONITORING"):
            time.sleep(0.02)
        status["v1.3.0"] = {t["invariant_id"]: t["status"] for t in orch.tickets.all()}
        time.sleep(0.5)
        watching.append(orch.state)
        orch.stop("test: four deploys processed")

    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    threading.Thread(target=driver, daemon=True).start()
    assert orch.run() == "stopped"
    assert watching == ["MONITORING"]  # still monitoring after the last deploy

    first = ["INV-01", "INV-02", INV02_INVOICES, "INV-03", "INV-05", "INV-08"]
    assert sorted(status["v1.0.0"]) == first and set(status["v1.0.0"].values()) == {"Open"}
    assert set(status["v1.1.0"].values()) == {"Resolved"}  # auto-closed by the fix
    assert status["v1.2.0"][DOCS] == "Open"  # the new endpoint was caught on the deploy that added it
    assert status["v1.3.0"]["INV-01"] == "Reopened" and status["v1.3.0"][DOCS] == "Resolved"
    assert all(v == "Resolved" for k, v in status["v1.3.0"].items() if k != "INV-01")
    # regression sweeps: clean on the fixed build and on v1.2.0, only S08's check on v1.3.0
    assert orch.sweeps == {"v1.1.0": [], "v1.2.0": [], "v1.3.0": ["INV-01"]}
    inv01 = next(t for t in orch.tickets.all() if t["invariant_id"] == "INV-01")
    assert [h["event"] for h in inv01["history"]] == ["opened", "resolved", "reopened"]

    # the inventory diff names the new endpoint, and nothing changed on the other deploys
    graph = json.loads((orch.cfg.out_dir / "knowledge_graph.json").read_text())
    diffs = {d["version"]: (d["added"], d["removed"], d["changed"]) for d in graph["deployments"]}
    assert diffs["v1.2.0"] == (["endpoint:GET /api/v1/bookings/{booking_id}/documents"], [], [])
    assert diffs["v1.1.0"] == diffs["v1.3.0"] == ([], [], [])

    # only the new endpoint's proposal needed a person after the first deploy
    book = [json.loads(x)["data"] for x in orch.gw.audit.path.read_text().splitlines()
            if json.loads(x)["event"] == "rulebook"]
    assert [b["new"] for b in book] == [len(first) + 12, 0, 1, 0]
    assert [b["carried"] for b in book[1:]] == [len(first) + 12, len(first) + 12, len(first) + 13]
    docs_ticket = next(t for t in orch.tickets.all() if t["invariant_id"] == DOCS)
    assert docs_ticket["opened_on_version"] == "v1.2.0"
    m = orch.rs.data["milestones"]["v1.2.0"]
    assert m["detected"] < m["first_finding"] < m["checks_done"]
    assert orch.safety_summary()["out_of_scope_sent"] == 0 and orch.safety_summary()["audit_chain_ok"]


def _audit(orch, event):
    return [json.loads(x)["data"] for x in orch.gw.audit.path.read_text().splitlines()
            if json.loads(x)["event"] == event]


def _restarted(orch):
    """A new process on the same out/: a fresh Orchestrator that only has the files to go on."""
    return Orchestrator(orch.cfg, orch.gw, RecordedLLM(orch.cfg.recordings_dir))


def test_a_restart_carries_on_without_redoing_or_reasking(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    stop_after(orch, 1)
    assert orch.run() == "stopped"
    before = {t["id"]: len(t["history"]) for t in orch.tickets.all()}
    assert len(before) == 6 and len(_audit(orch, "rulebook")) == 1

    again = _restarted(orch)
    assert again.cycles == 1 and again.processed == orch.processed and again.checks == orch.checks
    assert any("restarted: resuming after v1.0.0" in e["msg"] for e in again.rs.data["events"])

    def fix_once_watching():
        while again.state != "MONITORING":
            time.sleep(0.02)
        deploy("v1.1.0", "fixed", False)

    threading.Thread(target=fix_once_watching, daemon=True).start()
    stop_after(again, 2)
    assert again.run() == "stopped"
    msgs = [e["msg"] for e in again.rs.data["events"]]
    assert any("v1.0.0 was already processed before the restart" in m for m in msgs)
    # v1.0.0 was not mapped, proposed or checked again: one rulebook update per deploy, and the
    # second carried every decision, so nobody was asked again
    book = _audit(again, "rulebook")
    assert [b["new"] for b in book] == [book[0]["new"], 0] and book[1]["carried"] == book[0]["new"]
    tickets = again.tickets.all()
    assert {t["id"] for t in tickets} == set(before)
    assert all(t["status"] == "Resolved" and [h["event"] for h in t["history"]] == ["opened", "resolved"]
               for t in tickets)
    assert again.sweeps == {"v1.1.0": []} and set(again.rs.data["milestones"]) == {"v1.0.0", "v1.1.0"}
    assert again.events.stats() == {"duplicates": 0, "processed": 2}


def test_a_deploy_interrupted_by_a_crash_is_redone_after_the_restart(rig, monkeypatch):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def crash(skip):
        raise RuntimeError("process died mid-cycle")

    monkeypatch.setattr(orch, "_retest", crash)  # after the new checks, before the cycle finishes
    with pytest.raises(RuntimeError, match="died"):
        orch.run()
    assert not orch.checkpoint.exists() and orch.events.stats() == {"duplicates": 0, "processing": 1}
    first = {t["id"] for t in orch.tickets.all()}
    assert len(first) == 6

    again = _restarted(orch)
    assert again.processed is None and again.cycles == 0
    stop_after(again, 1)
    assert again.run() == "stopped"
    tickets = again.tickets.all()
    assert {t["id"] for t in tickets} == first  # found again, not filed twice
    assert all(t["status"] == "Open" and t["history"][0]["event"] == "opened" for t in tickets)
    assert again.events.stats() == {"duplicates": 1, "processed": 1}  # the redone cycle's poll event
    assert again.checkpoint.exists() and again.processed.version == "v1.0.0"


def test_a_signed_deploy_event_wakes_the_watcher_before_the_next_poll(rig):
    from preflight.orchestrator.events import EventLog

    orch, deploy, human, stop = rig
    orch.cfg.poll_s = 30  # without the event the change would not be seen for 30 s
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    seen = {}

    def ship():
        while orch.state != "MONITORING":
            time.sleep(0.02)
        time.sleep(0.3)  # the watcher is asleep in its 30 s nap
        deploy("v1.1.0", "fixed", False)
        seen["sent"] = time.time()
        EventLog(orch.cfg.out_dir / "events.json").add(
            deploy_id="ci-1101", version="v1.1.0", source="webhook", changed_areas=["invoices"])

    threading.Thread(target=ship, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"
    detected = orch.rs.data["milestones"]["v1.1.0"]["detected"]
    print(f"deploy event -> detected: {detected - seen['sent']:.3f} s")
    assert detected - seen["sent"] < 1.5, f"took {detected - seen['sent']:.2f} s to notice the deploy"
    notes = _audit(orch, "agent_action")
    assert any(n.get("action") == "deploy_event" and n["changed_areas"] == ["invoices"] for n in notes)


def test_a_rollback_to_a_vulnerable_build_reopens_its_tickets(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def ship():
        for n, (version, mode) in enumerate([("v1.1.0", "fixed"), ("v1.0.0", "vulnerable")], start=1):
            while not (orch.cycles >= n and orch.state == "MONITORING"):
                time.sleep(0.02)
            deploy(version, mode, False)

    threading.Thread(target=ship, daemon=True).start()
    stop_after(orch, 3)
    assert orch.run() == "stopped"
    tickets = orch.tickets.all()
    assert tickets and all(t["status"] == "Reopened" for t in tickets)
    # the rollback is its own deploy event, not a duplicate of the first v1.0.0
    assert orch.events.stats() == {"duplicates": 0, "processed": 3}
