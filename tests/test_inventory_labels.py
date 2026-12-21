"""The labelled discovery fixture: its expected labels were written and hashed before the classifier
changed, so the classifier is held to them and not the other way round."""

import hashlib
import json
from datetime import date, datetime, time, timedelta
from pathlib import Path

from preflight.inventory.classifier import Inputs, classify
from preflight.inventory.policy import load_inventory_policy
from preflight.inventory.report import Context, build
from preflight.inventory.sources import GatewayConfig, LogExport
from preflight.inventory.telemetry import assess_window
from preflight.knowledge.inventory import ServiceInventory
from preflight.recon.api_map import ApiMap
from preflight.recon.logs import add_logs_to_map, read_logs
from preflight.recon.router_dump import normalize_route

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "inventory"
# sha256 of expected.json as first committed. Changing an expectation changes this hash, which shows up in
# review as an edit to the ground truth rather than a quiet fix to make a test pass.
EXPECTED_SHA256 = "dbb4fc7c1435aac638b57a069c0495cafe8f16f44524225cd81a649eb323cd81"


def test_expected_labels_are_the_hashed_ones():
    assert hashlib.sha256((FIXTURE / "expected.json").read_bytes()).hexdigest() == EXPECTED_SHA256


def test_fixture_covers_every_label_and_is_synthetic():
    data = json.loads((FIXTURE / "discovery.json").read_text())
    expected = json.loads((FIXTURE / "expected.json").read_text())
    assert data["synthetic"] is True and "not TBO telemetry" in data["note"]
    labels = {e["label"] for e in expected.values()}
    assert labels >= {"active", "new", "shadow", "zombie", "candidate_zombie"}


# -- the classifier and the report against the fixture ------------------------------------------------------
def expand(data: dict) -> list[dict]:
    """Log rows from the fixture's compact traffic list (one row per listed day)."""
    anchor = date.fromisoformat(data["anchor"])
    rows = []
    for t in data["traffic"]:
        first, last, step = t["days_ago"]
        for d in range(first, last + 1, step):
            ts = datetime.combine(anchor - timedelta(days=d), time(10, 0)).isoformat() + "Z"
            rows.append({"ts": ts, "method": t["method"], "path": t["path"], "status": 200,
                         "source": t.get("source", "partner-ip")})
    return sorted(rows, key=lambda r: r["ts"])


def run_fixture(tmp_path, data: dict | None = None, export: dict | None = None):
    data = data or json.loads((FIXTURE / "discovery.json").read_text())
    policy = load_inventory_policy()
    rows = expand(data)
    cutoff = (date.fromisoformat(data["anchor"]) - timedelta(days=policy.labels.active_days - 1)).isoformat()
    (tmp_path / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (tmp_path / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= cutoff))
    amap = ApiMap()
    for key in data["bundle_current"]:
        amap.endpoint(*key.split(" ", 1)).sources.add("js")
    add_logs_to_map(amap, tmp_path / "l90.jsonl")
    window = assess_window(rows, 0, LogExport.model_validate(export or data["log_export"]), policy.window)
    added = {k: "added since the previous front-end bundle" for k in
             set(data["bundle_current"]) - set(data["bundle_previous"])}
    inputs = Inputs(window=window, spec=set(data["documented_spec"]), spec_given=True,
                    manifest={f"{r['method']} {normalize_route(r['path'])}" for r in data["router_dump"]},
                    gateway=GatewayConfig.model_validate({"synthetic": True,
                                                          "routes": data["gateway_routes"]}),
                    added=added, policy=policy)
    labels = classify(amap, read_logs(tmp_path / "l30.jsonl"), read_logs(tmp_path / "l90.jsonl"), inputs)
    nodes = {k: {"anonymous_status": v["status"], "response_fields": v["fields"]}
             for k, v in data["anonymous"].items()}
    services = ServiceInventory.model_validate({"services": data["services"]})
    return labels, build(labels, Context(nodes=nodes, services=services))


def test_fixture_routes_get_the_expected_label_reason_owner_and_recommendation(tmp_path):
    expected = json.loads((FIXTURE / "expected.json").read_text())
    _, report = run_fixture(tmp_path)
    rows = {r["endpoint"]: r for r in report["endpoints"]}
    assert set(rows) == set(expected), "no false endpoints and none missing"
    for key, want in expected.items():
        got = rows[key]
        assert got["label"] == want["label"], (key, got["reason"])
        assert want["reason"] in got["reason"], (key, got["reason"])
        assert got["owner"]["team"] == want["owner"], key
        assert got["recommendation"]["action"] == want["recommendation"], (key, got["recommendation"])
        if "current_version" in want:
            assert got["current_version"] == want["current_version"], key
