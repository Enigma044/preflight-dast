"""Issue 8: the inventory's own discovery and inputs, each rule on its own.

Hidden-path probing (ranked, bounded, budgeted, read-only, soft-404 aware, never a forbidden path), the
log-window rules that decide whether silence is proof, the synthetic-only fixture loaders, the bundle
history diff, hosts "found, not tested", our own requests left out of the traffic, and archive bundles
fetched only from hosts under test.
"""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from preflight.inventory import report
from preflight.inventory.bundles import BundleHistory
from preflight.inventory.policy import load_inventory_policy
from preflight.inventory.sources import (
    LogExport,
    SourceError,
    host_timeline,
    load_archive,
    load_gateway_routes,
    load_host_history,
    load_log_export,
)
from preflight.inventory.telemetry import assess_window
from preflight.orchestrator.inventory import InventoryKeeper
from preflight.recon.api_map import ApiMap
from preflight.recon.logs import add_logs_to_map, read_logs
from preflight.recon.probe import candidates, forbidden, probe

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "target" / "fixtures"
POLICY = load_inventory_policy()


class FakeApp:
    """Answers like a small app with a soft-404: unknown paths under /api get 200 {"ok": true}."""

    def __init__(self, routes: dict[str, tuple[int, object, dict]]):
        self.routes, self.sent = routes, []

    def call(self, method, path, **kw):
        self.sent.append((method, path))
        status, body, headers = self.routes.get(path, (200, {"ok": True}, {}) if path.startswith("/api/")
                                                else (404, {"detail": "Not Found"}, {}))
        return SimpleNamespace(ok=200 <= status < 300, status=status, json=lambda: body, raw=json.dumps(body),
                               headers=headers)


KNOWN = {"/api/v1/search": {"GET"}, "/api/v1/bookings/{booking_id}": {"GET"},
         "/api/v1/bookings": {"POST"}, "/webhooks/supplier": {"POST"}, "/_deploy": {"POST"},
         "/_fixtures/reset": {"POST"}}
EXAMPLES = {"/api/v1/bookings/{booking_id}": {"booking_id": ["BK-1001"]}}


# -- hidden-path probing --------------------------------------------------------------------------------
def test_probe_candidates_are_ranked_bounded_and_never_forbidden():
    cands = candidates(KNOWN, EXAMPLES, POLICY.probe.versions, POLICY.probe.prefixes, 200, POLICY.excluded)
    templates = [c.template for c in cands]
    assert not any(forbidden(c.path) or forbidden(c.template) for c in cands)
    assert not any(t.startswith(("/_deploy", "/_fixtures")) for t in templates)
    assert [c.rank for c in cands] == sorted(c.rank for c in cands)
    # an unversioned route gets a version after it; a versioned read gets its siblings, ids from traffic
    assert "/webhooks/supplier/v1" in templates
    v0 = next(c for c in cands if c.template == "/api/v0/bookings/{booking_id}")
    assert v0.path == "/api/v0/bookings/BK-1001"
    # only reads get versioned siblings: POST /api/v1/bookings has no GET sibling guessed
    assert "/api/v0/bookings" not in templates
    assert len(candidates(KNOWN, EXAMPLES, POLICY.probe.versions, POLICY.probe.prefixes, 3)) == 3


def test_probe_skips_a_candidate_with_no_id_seen_in_traffic():
    cands = candidates(KNOWN, {}, ("v0",), (), 50)
    assert all("{" not in c.path for c in cands)
    assert "/api/v0/bookings/{booking_id}" not in [c.template for c in cands]


def test_probe_stays_within_its_request_budget():
    cands = candidates(KNOWN, EXAMPLES, POLICY.probe.versions, POLICY.probe.prefixes, 200)
    assert len(cands) > 6
    app = FakeApp({})
    rep = probe(app, cands, max_requests=5)
    assert len(app.sent) == rep.requests == 5
    assert any("budget of 5 requests spent" in n for n in rep.notes)
    assert all(m == "GET" for m, _ in app.sent)
    assert probe(FakeApp({}), cands, max_requests=0).requests == 0


def test_probe_compares_with_the_soft_404_baseline_and_reads_405_allow():
    app = FakeApp({"/api/v0/search": (200, {"results": [], "total": 0}, {}),
                   "/webhooks/supplier/v1": (405, {"detail": "Method Not Allowed"}, {"allow": "POST"})})
    cands = candidates(KNOWN, EXAMPLES, ("v0", "v1"), ("internal",), 50)
    rep = probe(app, cands, max_requests=50)
    found = {h.template: h for h in rep.found()}
    # /api/internal/search answers 200 {"ok": true}: the same as the baseline, so not a route
    assert set(found) == {"/api/v0/search", "/webhooks/supplier/v1"}
    assert found["/webhooks/supplier/v1"].keys() == ["POST /webhooks/supplier/v1"]
    assert found["/api/v0/search"].keys() == ["GET /api/v0/search"]
    assert rep.baselines["api"][0] == 200 and rep.baselines["webhooks"][0] == 404
    assert not any(forbidden(p) for _, p in app.sent)


# -- the log window -------------------------------------------------------------------------------------
def _export(**kw) -> LogExport:
    data = {"synthetic": True, "from": "2026-01-01", "to": "2026-01-30", "sampling_rate": 1.0,
            "covers": ["/api/"]} | kw
    return LogExport.model_validate(data)


def _rows(days: list[int]) -> list[dict]:
    return [{"ts": (date(2026, 1, 1) + timedelta(days=d)).isoformat() + "T10:00:00Z"} for d in days]


def test_window_is_complete_only_when_every_rule_holds():
    rules = POLICY.window
    full = _rows(list(range(30)))
    assert assess_window(full, 0, _export(), rules).assess("/api/v1/x")["complete"]
    cases = {
        "coverage": (_rows(list(range(0, 30, 2))), 0, _export()),  # rows on half the days
        "gap": (_rows([d for d in range(30) if not 10 <= d <= 12]), 0, _export()),
        "sampling": (full, 0, _export(sampling_rate=0.5)),
        "unreadable": (full, 5, _export()),
    }
    words = {"coverage": "of the days", "gap": "gap of 3 days", "sampling": "sampled",
             "unreadable": "unreadable"}
    for name, (rows, bad, export) in cases.items():
        w = assess_window(rows, bad, export, rules).assess("/api/v1/x")
        assert not w["complete"], name
        assert any(words[name] in p for p in w["problems"]), (name, w["problems"])
    # a route the export does not cover, and no export at all
    w = assess_window(full, 0, _export(), rules).assess("/partner/v1/rates")
    assert not w["complete"] and "does not cover /partner/v1/rates" in w["problems"][0]
    assert not assess_window(full, 0, None, rules).assess("/api/v1/x")["complete"]


# -- fixtures are synthetic or refused ------------------------------------------------------------------
def test_fixture_loaders_refuse_unmarked_files_real_hosts_and_bad_entries(tmp_path):
    p = tmp_path / "f.yaml"
    for flag in ("", "synthetic: false\n", "synthetic: yes-really\n"):
        p.write_text(flag + "from: 2026-01-01\nto: 2026-01-02\nsampling_rate: 1\ncovers: [/api/]\n")
        with pytest.raises(SourceError, match="does not say it is synthetic"):
            load_log_export(p)
    p.write_text("synthetic: true\nsnapshots:\n  - {taken: 2026-01-01, source: dns, hosts: "
                 "[{name: api.example.com, address: 127.0.0.1}]}\n")
    with pytest.raises(SourceError):
        load_host_history(p)
    p.write_text("synthetic: true\nsnapshots:\n  - {taken: 2026-01-01, source: dns, hosts: "
                 "[{name: api.waypoint.test, address: 8.8.8.8}]}\n")
    with pytest.raises(SourceError):
        load_host_history(p)
    p.write_text('{"synthetic": true, "captures": [{"timestamp": "20240101000000", '
                 '"url": "http://www.example.com/app.js", "status": 200, "mimetype": "text/javascript"}]}')
    with pytest.raises(SourceError):
        load_archive(p)
    p.write_text("synthetic: true\nroutes:\n  - {path: /api/v1/x, upstream: api, since: 2026-01-01}\n")
    with pytest.raises(SourceError, match="names no methods"):
        load_gateway_routes(p)
    p.write_text("synthetic: true\n" + "#" * 1_000_001)
    with pytest.raises(SourceError, match="larger"):
        load_gateway_routes(p)
    for f in FIXTURES.iterdir():  # the committed ones load
        assert {"gateway_routes.yaml": load_gateway_routes, "host_history.yaml": load_host_history,
                "archive_captures.json": load_archive}.get(f.name, lambda _: True)(f)


# -- bundles and hosts ----------------------------------------------------------------------------------
OLD_JS = """const API = "/api/v0";
const call = (m, p) => fetch(API + p, {method: m});
export const login = (body) => fetch("/api/v1/auth/login", {method: "POST"});
export const bookingDetail = (id) => call("GET", `/bookings/${id}`);
"""
NEW_JS = """const API = "/api/v1";
const call = (m, p) => fetch(API + p, {method: m});
export const login = (body) => fetch("/api/v1/auth/login", {method: "POST"});
export const bookingDetail = (id) => call("GET", `/bookings/${id}`);
export const documents = () => call("GET", "/documents");
"""


def test_bundle_history_keeps_each_bundle_and_diffs_its_routes(tmp_path):
    h = BundleHistory(tmp_path / "bundles.json")
    h.record(OLD_JS, "/static/app.js", "v1", "live")
    h.record(OLD_JS, "/static/app.js", "v2", "live")  # the same bundle again: one entry, two deploys
    assert len(h.items) == 1 and h.items[0]["versions"] == ["v1", "v2"] and h.added(30) == {}
    h.record(NEW_JS, "/static/app.js", "v3", "live", "2026-11-10")
    h.record(NEW_JS, "/static/app.js", "v4", "live", "2026-11-12")  # unchanged on the next deploy
    h.save()
    h = BundleHistory(tmp_path / "bundles.json")  # survives a restart
    added = h.added(30, date(2026, 11, 20))
    assert set(added) == {"GET /api/v1/bookings/{booking_id}", "GET /api/v1/documents"}  # still new on v4
    assert "2026-11-10" in added["GET /api/v1/documents"]
    assert h.added(30, date(2026, 12, 20)) == {}  # new for new_within_days only
    assert h.dropped() == {"GET /api/v0/bookings/{booking_id}": ["/static/app.js"]}
    assert "fetch(" not in json.dumps(h.items)  # routes only, never the bundle text
    for i in range(60):
        h.record(f'fetch("/api/v1/n{i}")', f"/static/{i}.js", "", "archive")
    assert len(h.items) == 50


def test_hosts_outside_scope_are_found_not_tested():
    hosts = host_timeline(load_host_history(FIXTURES / "host_history.yaml"))
    built = report.build([], report.Context(hosts=hosts, tested_host="127.0.0.1"))
    rows = {r["host"]: r for r in built["hosts"]}
    assert rows["partners-old.waypoint.test"]["status"] == report.NOT_TESTED
    assert rows["partners-old.waypoint.test"]["first_seen"] == "2024-06-01"
    assert rows["internal.waypoint.test"]["first_seen"] == "2026-11-01"  # new in the latest snapshot
    assert all(r["status"].startswith("tested") for n, r in rows.items() if n != "partners-old.waypoint.test")


# -- our own requests -----------------------------------------------------------------------------------
def test_our_own_requests_are_not_real_traffic(tmp_path):
    log = tmp_path / "access.log"
    rows = [{"ts": "2026-11-01T10:00:00Z", "method": "GET", "path": "/api/v0/bookings/BK-1", "status": 401,
             "source": "preflight"},
            {"ts": "2026-11-02T10:00:00Z", "method": "GET", "path": "/api/v0/bookings/BK-1", "status": 401,
             "source": "gateway", "user_agent": "Preflight-DAST/0.1 (authorized test)"},
            {"ts": "2026-09-01T10:00:00Z", "method": "GET", "path": "/api/v0/bookings/BK-2", "status": 200,
             "source": "web"},
            {"ts": "2026-11-03T10:00:00Z", "method": "GET", "path": "/api/v0/guess", "status": 404,
             "source": "preflight"}]
    log.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    t = read_logs(log)["GET /api/v0/bookings/{booking_id}"]
    assert (t.count, t.last_seen) == (1, "2026-09-01T10:00:00Z")
    amap = ApiMap()
    add_logs_to_map(amap, log)
    assert "GET /api/v0/guess" not in amap.endpoints


# -- archive bundles: tested hosts only, bounded --------------------------------------------------------
def test_archive_fetches_old_bundles_only_from_tested_hosts_within_its_limit(tmp_path):
    cfg = SimpleNamespace(out_dir=tmp_path, base_url="http://127.0.0.1:8000",
                          host_history=FIXTURES / "host_history.yaml",
                          archive=FIXTURES / "archive_captures.json")

    class App:
        sent: list = []

        def call(self, method, path, **kw):
            self.sent.append((method, path))
            return SimpleNamespace(ok=True, status=200, raw=OLD_JS, headers={}, json=lambda: None)

    app = App()
    keeper = InventoryKeeper(cfg, app)
    keeper._archive("v1")
    assert app.sent == [("GET", "/static/app.js"), ("GET", "/static/mobile/waypoint-android-1.4.0.js")]
    assert "GET /api/v0/bookings/{booking_id}" in keeper.state["archive"]["paths"]  # the legacy host
    assert not any("partner-portal" in p for _, p in app.sent)  # partners-old.waypoint.test: not in scope
    keeper.policy = keeper.policy.model_copy(update={"archive": keeper.policy.archive.model_copy(
        update={"max_bundles": 1})})
    app.sent.clear()
    keeper._archive("v2")
    assert len(app.sent) == 1
