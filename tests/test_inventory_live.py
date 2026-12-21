"""Issue 8 end to end against the running target, through the real gateway: the inventory's own discovery
(hidden-path probing, archived bundles), the labels, and every report field for each planted zombie and
shadow route. Also checks the inferred OpenAPI with an OpenAPI 3 validator."""

import json
import random
import re
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
import yaml
from openapi_spec_validator import validate

from preflight.execution.client import ApiClient
from preflight.inventory.report import NOT_TESTED
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.policy import load_policy
from preflight.orchestrator.config import Config
from preflight.orchestrator.inventory import InventoryKeeper
from preflight.recon.introspect import introspect
from preflight.safety import ceiling
from preflight.safety.gateway import Gateway
from target import gen_data
from target.app import app
from target.store import DEPLOY_TOKEN
from tests.conftest import SAFETY, free_port
from tests.test_discovery_live import rebuild, requests_sent, templates_of

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "target" / "fixtures"
V0 = "GET /api/v0/bookings/{booking_id}"
SUPPLIER_V1 = "POST /webhooks/supplier/v1"
DEBUG = "GET /internal/debug/config"
SUPPLIER = "POST /webhooks/supplier"


@pytest.fixture(scope="module")
def inventory(tmp_path_factory, api_map_dict):
    d = tmp_path_factory.mktemp("inv")
    port = free_port()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        text = re.sub(r"- 8000", f"- {port}", (SAFETY / name).read_text())
        text = text.replace("requests_per_second: 6", "requests_per_second: 500")
        (d / name).write_text(text.replace("burst: 10", "burst: 500"))
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    deadline = time.monotonic() + 15
    while not srv.started:
        assert th.is_alive() and time.monotonic() < deadline, f"target did not start on port {port}"
        time.sleep(0.05)
    base = f"http://127.0.0.1:{port}"
    r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                   json={"version": "v1.0.0", "mode": "vulnerable", "reset": True})
    assert r.status_code == 200
    rows = gen_data.access_logs(90, random.Random(20261119))
    (d / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (d / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"))
    (d / "export.json").write_text(json.dumps(gen_data.log_export(90)))
    out = d / "out"
    out.mkdir()
    cfg = Config(root=ROOT, base_url=base, har=d / "j.har", logs_30d=d / "l30.jsonl",
                 logs_90d=d / "l90.jsonl", accounts=[], out_dir=out,
                 recordings_dir=ROOT / "demo" / "recordings",
                 service_inventory=ROOT / "target" / "service_inventory.yaml", log_export=d / "export.json",
                 documented_spec=FIX / "documented_openapi.yaml", gateway_routes=FIX / "gateway_routes.yaml",
                 host_history=FIX / "host_history.yaml", archive=FIX / "archive_captures.json")
    gw = Gateway(out_dir=out, scope_path=d / "scope.yaml", limits_path=d / "limits.yaml",
                 reserved_path=d / "reserved_actions.yaml")
    client = ApiClient(gw, base, approval_wait_s=1)
    amap = rebuild(api_map_dict)
    keeper = InventoryKeeper(cfg, client)
    keeper.record_bundle("/static/app.js", httpx.get(base + "/static/app.js").text, "v1.0.0")
    keeper.active(amap, "v1.0.0")
    labels = keeper.classify(amap)
    templates, gets = templates_of(amap)
    intro = introspect(client, templates, gets, max_requests=200)
    graph = build_graph(Evidence(amap, labels=labels, introspection=intro), load_policy())
    checks = [{"id": "INV-01@GET /api/v1/bookings/{booking_id}", "kind": "tenant_isolation", "method": "GET",
               "endpoint": "/api/v1/bookings/{booking_id}", "status": "rejected"},
              {"id": f"INV-17@{V0}", "kind": "legacy_version_parity", "method": "GET",
               "endpoint": "/api/v0/bookings/{booking_id}", "status": "confirmed"}]
    rep = keeper.write(amap, graph, checks, "v1.0.0")
    sent = requests_sent(gw)
    yield rep, out, sent, keeper
    gw.close()
    srv.should_exit = True
    th.join(timeout=5)


FIELDS = {"endpoint", "label", "reason", "facts", "last_real_traffic", "window", "anonymous",
          "sensitive_fields", "current_version", "differences", "checks", "owner", "recommendation",
          "found_by", "older_bundles"}


def rebuild_map(keeper):
    from preflight.recon.api_map import ApiMap

    amap = ApiMap()
    for lab in keeper.labels:
        amap.endpoint(*lab.endpoint.split(" ", 1))
    return amap


def rows_of(rep):
    return {r["endpoint"]: r for r in rep["endpoints"]}


def test_every_report_field_for_the_planted_zombie_and_shadow_routes(inventory):
    rep, out, sent, keeper = inventory
    rows = rows_of(rep)
    for key in (V0, SUPPLIER_V1, DEBUG, SUPPLIER):
        r = rows[key]
        assert FIELDS <= set(r), key
        assert set(r["facts"]) == {"documented", "deployed", "observed", "active"}
        assert all({"value", "sources", "confidence"} <= set(f) for f in r["facts"].values()), key
        assert r["window"]["complete"] and r["window"]["start"] == "2026-08-22", key
        assert r["window"]["end"] == "2026-11-19" and r["recommendation"]["reason"], key

    v0 = rows[V0]  # S16: the v0 booking read, silent for 30+ days, still answering anyone
    assert (v0["label"], v0["recommendation"]["action"], v0["owner"]["team"]) == (
        "zombie", "decommission", "bookings-team")
    assert "complete log window" in v0["reason"] and v0["last_real_traffic"].startswith("2026-10-")
    assert v0["anonymous"] == {**v0["anonymous"], "probed": True, "status": 200, "reachable": True}
    assert v0["current_version"] == "GET /api/v1/bookings/{booking_id}"
    diffs = " / ".join(v0["differences"])
    assert "refuses an anonymous read (HTTP 401)" in diffs and "checks run on" in diffs and "INV-01" in diffs
    assert f"INV-17@{V0} (legacy_version_parity) found a violation" in diffs
    assert {"archive", "old_bundle"} <= set(v0["found_by"])
    assert "/static/mobile/waypoint-android-1.4.0.js" in v0["older_bundles"]  # the decommissioned build
    assert v0["facts"]["deployed"]["sources"] == ["gateway"]

    hook = rows[SUPPLIER_V1]  # S38: the retired supplier callback, still routed
    assert (hook["label"], hook["recommendation"]["action"], hook["owner"]["team"]) == (
        "zombie", "decommission", "supplier-integrations")
    assert hook["current_version"] == SUPPLIER and hook["last_real_traffic"] < "2026-10-20"
    assert hook["anonymous"]["probed"] is False  # a POST is never sent to find out
    assert hook["facts"]["deployed"]["since"] == "2022-05-01"

    debug = rows[DEBUG]  # S17: the shadow debug route
    assert (debug["label"], debug["recommendation"]["action"], debug["owner"]["team"]) == (
        "shadow", "restrict", "platform-team")
    assert debug["anonymous"]["reachable"] is True
    assert {"jwt_secret", "deploy_token"} <= {f["field"] for f in debug["sensitive_fields"]}
    assert debug["current_version"] is None

    shadow = rows[SUPPLIER]
    assert (shadow["label"], shadow["recommendation"]["action"]) == ("shadow", "bring_up_to_date")
    assert rows["GET /api/v1/bookings/{booking_id}"]["label"] == "active"


def test_what_a_route_returned_is_kept_for_the_deploys_after_active_discovery(inventory, tmp_path):
    """Active discovery runs on the first deploy only: a later report still names the fields and says when
    they were seen, and the anonymous status says which deploy it comes from."""
    import dataclasses
    import shutil

    rep, out, sent, keeper = inventory
    for name in ("inventory_state.json", "bundles.json"):
        shutil.copy(out / name, tmp_path / name)
    later = InventoryKeeper(dataclasses.replace(keeper.cfg, out_dir=tmp_path), keeper.client)
    later.labels = keeper.labels
    nodes_without_fields = build_graph(Evidence(rebuild_map(keeper)), load_policy())
    rows = rows_of(later.write(rebuild_map(keeper), nodes_without_fields, [], "v1.1.0"))
    debug = rows[DEBUG]
    assert {"jwt_secret", "deploy_token"} <= {f["field"] for f in debug["sensitive_fields"]}
    assert debug["fields_seen_on"] == "v1.0.0"
    assert "returned on v1.0.0" in (tmp_path / "inventory.md").read_text()


def test_hosts_and_bundles_are_reported(inventory):
    rep, *_ = inventory
    hosts = {h["host"]: h for h in rep["hosts"]}
    assert hosts["partners-old.waypoint.test"]["status"] == NOT_TESTED
    assert hosts["legacy.waypoint.test"]["status"].startswith("tested")
    bundles = {b["url"]: b for b in rep["bundles"]}
    assert bundles["/static/mobile/waypoint-android-1.4.0.js"]["source"] == "archive"
    assert bundles["/static/app.js"]["versions"] == ["v1.0.0"]
    assert "/static/partner-portal.js" not in bundles  # on a host out of scope: never fetched


def test_the_inventory_discovery_is_read_only_budgeted_and_never_forbidden(inventory):
    rep, out, sent, keeper = inventory
    assert {m for m, _ in sent} <= {"GET", "OPTIONS"}
    paths = [httpx.URL(u).path for _, u in sent]
    assert not [p for p in paths if any(f.search(p) for f in ceiling.FORBIDDEN_TARGET_PATHS)]
    probe = rep["probe"]
    assert 0 < probe["requests"] <= probe["budget"] == keeper.policy.probe.max_requests
    assert probe["candidates"] <= keeper.policy.probe.max_candidates
    archive = [u for _, u in sent if u.endswith(".js")]
    assert len(archive) <= keeper.policy.archive.max_bundles


def test_the_report_holds_no_secret_or_passport_number(inventory):
    rep, out, *_ = inventory
    for name in ("inventory.json", "inventory.md", "openapi.json"):
        text = (out / name).read_text()
        assert not re.search(r"ZX[0-9]{7}", text), name
        assert DEPLOY_TOKEN not in text and "synthetic-jwt-secret" not in text, name


def test_inferred_openapi_validates_and_is_kept_apart_from_the_documented_one(inventory):
    rep, out, *_ = inventory
    spec = json.loads((out / "openapi.json").read_text())
    validate(spec)  # raises on an invalid OpenAPI 3 document
    validate(yaml.safe_load((FIX / "documented_openapi.yaml").read_text()))
    meta = spec["info"]["x-preflight"]
    assert meta["inferred"] is True and meta["documented_input"] == "documented_openapi.yaml"
    assert not [p for p in spec["paths"] if p.startswith(("/_", "/static"))]  # harness and assets left out
    v0 = spec["paths"]["/api/v0/bookings/{booking_id}"]["get"]
    assert v0["security"] == [] and v0["x-preflight"]["label"] == "zombie"
    assert v0["x-preflight"]["recommendation"]["action"] == "decommission"
    assert v0["x-preflight"]["owner"]["team"] == "bookings-team"
    assert set(v0["responses"]["200"]["content"]["application/json"]["schema"]["properties"]) >= {
        "id", "status"}
    v1 = spec["paths"]["/api/v1/bookings/{booking_id}"]["get"]
    assert v1["security"] == [{"bearerAuth": []}] and v1["x-preflight"]["label"] == "active"
    assert "/webhooks/supplier/v1" in spec["paths"]


def test_openapi_with_response_types_from_recorded_traffic_validates(tmp_path):
    """The map straight from the HAR keeps the JSON types of response fields (lists among them)."""
    from preflight.inventory.classifier import classify
    from preflight.inventory.openapi_emitter import emit_openapi
    from preflight.recon.api_map import ApiMap
    from preflight.recon.har_parser import add_to_map, load_steps

    (tmp_path / "j.har").write_text(json.dumps(gen_data.journeys()))
    amap = ApiMap()
    add_to_map(amap, load_steps(tmp_path / "j.har"))
    spec = emit_openapi(amap, classify(amap, {}, {}))
    validate(spec)
    types = [p.get("type") for ops in spec["paths"].values() for op in ops.values()
             for r in op["responses"].values()
             for p in r.get("content", {}).get("application/json", {}).get("schema", {})
             .get("properties", {}).values()]
    assert "array" in types and "string" in types
