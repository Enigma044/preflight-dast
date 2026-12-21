import json

import pytest
from fastapi.testclient import TestClient

from bench.score import score, write_report
from preflight.discovery.invariants import propose_invariants
from preflight.discovery.rulebook import Rulebook
from preflight.llm import RecordedLLM
from preflight.safety.approval import ApprovalQueue
from preflight.ui.server import app
from tests.test_invariant_proposals import REC


@pytest.fixture
def ui(tmp_path, monkeypatch, api_map_dict):
    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    return TestClient(app), tmp_path


def test_state_and_human_actions(ui, api_map_dict):
    client, out = ui
    assert client.get("/").status_code == 200 and b"Preflight control room" in client.get("/").content
    book = Rulebook(out / "rulebook.json")
    book.propose(propose_invariants(RecordedLLM(REC), api_map_dict))
    q = ApprovalQueue(out / "approvals.json")
    rec = q.request("refund", "POST", "http://127.0.0.1:8000/x/refunds", "fp", "agent", "t")

    s = client.get("/api/state").json()
    assert len(s["awaiting_confirmation"]) == 8 and s["low_confidence"] == ["INV-08"]
    assert s["pending_approvals"][0]["id"] == rec["id"]

    assert client.post(f"/api/approvals/{rec['id']}/approve", json={"by": ""}).status_code == 422
    assert client.post(f"/api/approvals/{rec['id']}/approve", json={"by": "agent-7"}).status_code == 400
    assert client.post(f"/api/approvals/{rec['id']}/approve", json={"by": "alice"}).status_code == 200
    assert q.is_approved(rec["id"], "fp")

    assert client.post("/api/invariants/confirm", json={"by": "alice"}).json()["confirmed"][0] == "INV-01"
    assert client.post("/api/invariants/INV-08/confirm", json={"by": "alice"}).status_code == 200
    assert client.get("/api/state").json()["awaiting_confirmation"] == []

    client.post("/api/kill", json={"by": "alice"})
    assert (out / "KILL").exists()


def _ticket(tid, kind, *proof):
    return {"id": tid, "kind": kind,
            "evidence": {"proof": [{"method": m, "path": p} for m, p in proof], "control": []}}


SEEDS_YAML = """seeds:
- {id: S01, class: access_control, title: t, method: GET, endpoint: "/b/{id}", kinds: [tenant_isolation_read]}
- {id: S08, class: business_logic, title: t, method: POST, endpoint: "/b/{id}/refunds", kinds: [refund_bound]}
- {id: S12, class: injection, title: t12, method: GET, endpoint: /search, kinds: []}
- {id: S15, class: data_exposure, title: t, method: GET, endpoint: "/b/{id}", kinds: [no_sensitive_exposure]}
- {id: S17, class: shadow_api, title: t17, method: GET, endpoint: /debug, kinds: [no_sensitive_exposure]}
- {id: S20, class: api_hygiene, title: t20, method: "*", endpoint: "*", kinds: [error_leak]}
"""


def test_scorer_matches_tickets_to_seeds(tmp_path):
    seeds = tmp_path / "seeds.yaml"
    seeds.write_text(SEEDS_YAML)
    (tmp_path / "tickets.json").write_text(json.dumps([
        _ticket("FIND-INV-01", "refund_bound", ("POST", "/b/BK-1/refunds"), ("POST", "/b/BK-2/refunds")),
        _ticket("FIND-INV-08", "no_sensitive_exposure", ("GET", "/b/BK-1"), ("GET", "/debug?x=1")),
        _ticket("FIND-INV-99", "role_boundary", ("GET", "/admin")),
    ]))
    (tmp_path / "state.json").write_text(json.dumps({"scoreboard": {"findings": 3, "resolved": 3,
                                                                      "false_positives_clean_build": 0}}))
    r = score(tmp_path, seeds)
    assert r["found_ids"] == ["S08", "S15", "S17"] and r["found"] == 3 and r["total"] == 6
    assert r["matched"]["FIND-INV-08"] == ["S15", "S17"]  # one ticket, two seeds, both in its evidence
    assert r["unmatched_findings"] == ["FIND-INV-99"] and round(r["precision"], 2) == 0.67
    reasons = {m["id"]: m["reason"] for m in r["misses"]}
    assert reasons["S12"] == "no check exists for this issue yet"
    assert "tenant_isolation_read check exists" in reasons["S01"]
    report = tmp_path / "B.md"
    write_report(r, report)
    text = report.read_text()
    assert "Not blind" in text and "S12" in text and "**3 / 6** (50%)" in text
    assert "20 seeded" not in text and "8 property checks" not in text  # nothing hardcoded


def test_scorer_needs_evidence_not_just_a_claim(tmp_path):
    seeds = tmp_path / "seeds.yaml"
    seeds.write_text(SEEDS_YAML)
    (tmp_path / "tickets.json").write_text(json.dumps([
        _ticket("A", "no_sensitive_exposure", ("GET", "/debug")),  # claims S15 too, but no booking request
        _ticket("B", "refund_bound", ("GET", "/b/BK-1/refunds")),  # right path, wrong method
        _ticket("C", "role_boundary", ("POST", "/b/BK-1/refunds")),  # right request, wrong kind
        _ticket("D", "error_leak", ("PATCH", "/anything/at/all")),  # "*" seed matches any request
    ]))
    r = score(tmp_path, seeds)
    assert r["matched"] == {"A": ["S17"], "B": [], "C": [], "D": ["S20"]}


def test_scorer_handles_empty_and_malformed_seed_files(tmp_path):
    (tmp_path / "tickets.json").write_text(json.dumps([_ticket("A", "refund_bound", ("POST", "/x"))]))
    empty = tmp_path / "empty.yaml"
    empty.write_text("")
    r = score(tmp_path, empty)
    assert r["ground_truth"] is True and r["total"] == 0 and r["found"] == 0
    write_report(r, tmp_path / "B.md")  # no division by zero
    assert "**0 / 0** (n/a)" in (tmp_path / "B.md").read_text()
    bad = tmp_path / "bad.yaml"
    bad.write_text("issues: []\n")
    with pytest.raises(ValueError, match="expected a top-level 'seeds:' list"):
        score(tmp_path, bad)


def test_scorer_degrades_gracefully_without_the_private_ground_truth(tmp_path):
    (tmp_path / "tickets.json").write_text(json.dumps([_ticket("A", "refund_bound", ("POST", "/x"))]))
    r = score(tmp_path, tmp_path / "missing" / "seeds.yaml")
    assert r["ground_truth"] is False and r["total"] is None and r["found_ids"] == []
    assert r["precision"] is None
    with pytest.raises(ValueError):
        write_report(r, tmp_path / "B.md")
    assert not (tmp_path / "B.md").exists()


def test_the_state_api_serves_the_plan_explanation(ui):
    client, out = ui
    assert client.get("/api/state").json()["plan"] == {}
    selected = [{"id": "INV-02@GET /a/{id}", "check": "CHK-02", "why": "rule"}]
    skipped = [{"invariant": "INV-01", "check": "CHK-01", "why": "no rule"}]
    plan = {"version": "v1", "summary": {"endpoints": 1, "selected": 1, "skipped": 1},
            "endpoints": {"GET /a/{id}": {"selected": selected, "skipped": skipped}}}
    (out / "plan.json").write_text(json.dumps(plan))
    assert client.get("/api/state").json()["plan"] == plan
    page = client.get("/").text
    assert 'id="plan"' in page and "Why each check was selected or skipped" in page
    assert "innerHTML" not in page  # discovered names are shown as text, never as markup


def test_event_scenarios_count_for_precision_but_not_for_seed_recall(tmp_path):
    seeds = tmp_path / "seeds.yaml"
    seeds.write_text(SEEDS_YAML)
    (tmp_path / "tickets.json").write_text(json.dumps([
        _ticket("FIND-INV-02.docs", "tenant_isolation_read", ("GET", "/api/v1/bookings/BK-2001/documents")),
        _ticket("FIND-WRONG-KIND", "role_boundary", ("GET", "/api/v1/bookings/BK-2001/documents")),
    ]))
    r = score(tmp_path, seeds)  # the public bench/scenarios.yaml holds S29 and the logic scenarios S30-S33
    assert r["matched"] == {"FIND-INV-02.docs": ["S29"], "FIND-WRONG-KIND": []}
    assert r["found_ids"] == [] and r["found"] == 0 and r["total"] == 6  # recall is on the seeds only
    assert r["scenarios"] == {"total": 11, "found_ids": ["S29"]} and r["precision"] == 0.5
    report = tmp_path / "B.md"
    write_report(r, report)
    assert "Planted scenarios caught (public, `bench/scenarios.yaml`) | 1 / 11 (S29)" in report.read_text()
