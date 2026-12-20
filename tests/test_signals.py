"""Change signals besides the version: access-log routes, 5xx spikes, bundle API calls, new hosts."""

from __future__ import annotations

import json

from preflight.knowledge.graph import KnowledgeGraph
from preflight.knowledge.inventory import load_inventory
from preflight.orchestrator import signals
from preflight.orchestrator.signals import (
    LogTail,
    api_calls,
    error_spikes,
    hosts,
    known_endpoints,
    new_routes,
)
from tests.test_stability import ROOT


def row(path, method="GET", status=200):
    return json.dumps({"ts": "2026-12-20T10:00:00Z", "method": method, "path": path, "status": status}) + "\n"


def test_the_tail_reads_only_complete_new_lines(tmp_path):
    log = tmp_path / "access.jsonl"
    log.write_text(row("/a/1"))
    tail = LogTail(log)
    tail.skip_to_end()
    assert tail.rows() == []
    with log.open("a") as fh:
        fh.write(row("/b/2") + "not json\n" + '{"method": 1}\n' + '{"method": "GET", "path": "/c')
    assert [r["path"] for r in tail.rows()] == ["/b/2"]  # bad lines skipped, the half line waits
    with log.open("a") as fh:
        fh.write('/3", "status": 200}\n')
    assert [r["path"] for r in tail.rows()] == ["/c/3"]
    assert tail.rows() == []


def test_a_rotated_or_missing_log_is_read_from_the_top(tmp_path):
    log = tmp_path / "access.jsonl"
    log.write_text(row("/a/1") + row("/a/2"))
    tail = LogTail(log)
    tail.skip_to_end()
    log.write_text(row("/new/1"))  # rotated: shorter than where we were
    assert [r["path"] for r in tail.rows()] == ["/new/1"]
    log.unlink()
    assert tail.rows() == [] and LogTail(None).rows() == []


def test_one_look_reads_a_bounded_amount(tmp_path, monkeypatch):
    monkeypatch.setattr(signals, "MAX_READ", 200)
    log = tmp_path / "access.jsonl"
    log.write_text("".join(row(f"/a/{i}") for i in range(20)))
    tail = LogTail(log)
    first = tail.rows()
    assert 0 < len(first) < 20
    rest = []
    while batch := tail.rows():
        rest += batch
    assert len(first) + len(rest) == 20


def test_only_routes_the_inventory_lacks_are_new():
    g = KnowledgeGraph()
    g.node("endpoint", "GET /api/v1/bookings/{booking_id}", method="GET", present=True)
    g.node("endpoint", "GET /gone", method="GET", present=False)
    known = known_endpoints(g)
    rows = [json.loads(row(p)) for p in ("/api/v1/bookings/BK-1001", "/api/v1/bookings/BK-1001/documents",
                                         "/gone")]
    assert new_routes(rows, known) == ["GET /api/v1/bookings/{booking_id}/documents", "GET /gone"]
    assert known_endpoints(None) is None


def test_a_spike_is_three_5xx_on_one_endpoint():
    rows = [json.loads(row(f"/api/v1/invoices/INV-{i}", status=500)) for i in range(3)]
    rows += [json.loads(row("/api/v1/wallet", status=503)), json.loads(row("/api/v1/wallet", status=404)),
             {"method": "GET", "path": "/x", "status": "500"}]
    assert error_spikes(rows) == ["GET /api/v1/invoices/{invoice_id}"]


def test_bundle_calls_ignore_text_changes_and_see_new_calls():
    base = 'const API = "/api/v1";\nexport const b = (id) => call("GET", `/bookings/${id}`);\n'
    banner = base + 'export const banner = "Holiday fares are live";\n'
    more = base + 'export const d = (id) => call("GET", `/bookings/${id}/documents`);\n'
    assert api_calls(base) == api_calls(banner) == {"GET /api/v1/bookings/{booking_id}"}
    assert api_calls(more) - api_calls(base) == {"GET /api/v1/bookings/{booking_id}/documents"}


def test_hosts_come_from_dns_names_certificate_subjects_and_sans():
    inv = load_inventory(ROOT / "target" / "service_inventory.yaml")
    assert hosts(inv) == {"api.waypoint.test", "legacy.waypoint.test", "internal.waypoint.test",
                          "hooks.waypoint.test"}
