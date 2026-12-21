"""Regression tests for the recon bugs confirmed in the Issue 8 audit, one test per bug."""

from types import SimpleNamespace

from preflight.execution.oracle import Account
from preflight.knowledge.graph import KnowledgeGraph, merge
from preflight.recon.api_map import ApiMap, looks_like_id, templatize
from preflight.recon.crawler import crawl
from preflight.recon.js_parser import add_js_to_map
from preflight.recon.router_dump import normalize_route


def test_fetch_with_a_variable_url_is_not_an_endpoint():
    """``fetch(url, {method:"POST"})`` used to create ``POST /api/v1url``."""
    amap = ApiMap()
    add_js_to_map(amap, 'const API = "/api/v1";\nfetch(url, {method: "POST"});\n')
    assert amap.endpoints == {}


def test_fetch_keeps_an_absolute_path_without_the_api_prefix():
    """A literal ``/internal/...`` path used to get ``/api/v1`` in front of it."""
    amap = ApiMap()
    js = ('const API = "/api/v1";\n'
          'fetch("/internal/debug/config", {method: "GET"});\n'
          'fetch(API + "/me", {method: "GET"});\n'
          'fetch(`${API}/bookings/${id}`, {method: "DELETE"});\n')
    assert add_js_to_map(amap, js) == 3
    assert set(amap.endpoints) == {"GET /internal/debug/config", "GET /api/v1/me",
                                   "DELETE /api/v1/bookings/{booking_id}"}


def test_helper_call_with_a_full_url_is_not_prefixed():
    amap = ApiMap()
    add_js_to_map(amap, 'const API = "/api/v1";\ncall("GET", "https://cdn.example/x.json");\n')
    assert amap.endpoints == {}


def test_uuids_are_templated():
    assert templatize("/api/v1/files/0b8e4a2c-1d3f-4e5a-9b7c-123456789abc") == "/api/v1/files/{file_id}"
    assert looks_like_id("0B8E4A2C-1D3F-4E5A-9B7C-123456789ABC")


def test_algorithm_names_and_years_are_not_ids():
    assert templatize("/api/v1/hashes/sha256/BK-1") == "/api/v1/hashes/sha256/{sha256_id}"
    assert templatize("/api/v1/reports/2026/summary") == "/api/v1/reports/2026/summary"
    assert not looks_like_id("md5") and not looks_like_id("1999") and looks_like_id("12345")


def test_params_in_a_row_get_different_names():
    """Two or more parameters in a row were all named ``{id_id}``."""
    assert templatize("/api/v1/files/F1/G2/C3") == "/api/v1/files/{file_id}/{file_id_2}/{file_id_3}"
    assert normalize_route("/x/{a}/{b}") == "/x/{x_id}/{x_id_2}"


def test_express_style_params_in_a_router_dump_are_normalised():
    assert normalize_route("/api/v1/bookings/:bid/pay") == "/api/v1/bookings/{booking_id}/pay"
    assert normalize_route("/api/v0/bookings/:id") == "/api/v0/bookings/{booking_id}"


def _graph(*endpoints: str) -> KnowledgeGraph:
    g = KnowledgeGraph()
    for key in endpoints:
        method, path = key.split(" ", 1)
        g.node("endpoint", key, method=method, path=path, present=True)
    return g


def test_an_endpoint_that_returns_keeps_its_history():
    """``removed_in`` used to be dropped when an endpoint came back, so the removal was forgotten."""
    g = merge(None, _graph("GET /a", "GET /b"), "v1")
    g = merge(g, _graph("GET /a"), "v2")
    assert g.nodes["endpoint:GET /b"]["removed_in"] == "v2"
    g = merge(g, _graph("GET /a", "GET /b"), "v3")
    back = g.nodes["endpoint:GET /b"]
    assert back["present"] and back["first_seen"] == "v1"
    assert back["history"] == [{"removed_in": "v2", "returned_in": "v3"}]
    g = merge(g, _graph("GET /a"), "v4")  # removed again: the earlier history stays with the summary
    assert g.nodes["endpoint:GET /b"]["history"] == [{"removed_in": "v2", "returned_in": "v3"}]


class _Client:
    """Answers the crawl's login and reads; records what was sent."""

    def __init__(self):
        self.sent: list[tuple[str, str]] = []

    def call(self, method, path, **kw):
        self.sent.append((method, path))
        if path.endswith("/auth/login"):
            body = {"token": "t", "user": {"tenant_id": "T1"}}
        elif path == "/api/v1/bookings":
            body = {"bookings": [{"id": "BK-1001"}]}
        else:
            body = {"id": "BK-1001", "status": "paid"}
        return SimpleNamespace(ok=True, status=200, json=lambda: body)


def test_logs_only_routes_are_crawled_after_the_ui_reads():
    """Routes seen only in the access logs (an old API version) were never crawled."""
    amap = ApiMap()
    amap.endpoint("POST", "/api/v1/auth/login").sources.add("js")
    amap.endpoint("GET", "/api/v1/bookings").sources.add("js")
    v1 = amap.endpoint("GET", "/api/v1/bookings/{booking_id}")
    v1.sources.add("js")
    v1.examples["booking_id"] = {"BK-1002"}
    v0 = amap.endpoint("GET", "/api/v0/bookings/{booking_id}")
    v0.sources.add("logs")
    v0.examples["booking_id"] = {"BK-1001"}
    client = _Client()
    report = crawl(client, [Account("acme_admin", "acme", "admin", "a@acme.test", "x")], amap, 12, 2)
    assert ("GET", "/api/v0/bookings/BK-1001") in client.sent
    reads = [p for m, p in client.sent if m == "GET"]
    assert reads.index("/api/v0/bookings/BK-1001") > reads.index("/api/v1/bookings")
    assert {v.template for v in report.visits} >= {"/api/v0/bookings/{booking_id}"}
