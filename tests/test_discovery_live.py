"""Active discovery against a running target, through the real gateway: the role crawl, runtime
introspection, and the graph built from them. Nothing here may change the target's state."""

import json
import re
import threading
import time

import httpx
import pytest
import uvicorn

from preflight.execution.client import ApiClient
from preflight.execution.oracle import Account
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.policy import load_policy
from preflight.recon.api_map import ApiMap
from preflight.recon.crawler import crawl
from preflight.recon.introspect import introspect
from preflight.safety.gateway import Gateway
from target.app import app
from target.store import DEPLOY_TOKEN, PASSWORD, world
from tests.conftest import SAFETY, free_port

ACCOUNTS = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD) for t in ("acme", "beta")
            for r, e in (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    d = tmp_path_factory.mktemp("disc")
    port = free_port()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        text = re.sub(r"- 8000", f"- {port}", (SAFETY / name).read_text())
        text = text.replace("requests_per_second: 6", "requests_per_second: 500")
        text = text.replace("burst: 10", "burst: 500")
        (d / name).write_text(text)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    while not srv.started:
        time.sleep(0.05)
    yield d, f"http://127.0.0.1:{port}"
    httpx.post(f"http://127.0.0.1:{port}/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
               json={"version": "v1.0.0", "mode": "vulnerable", "reset": True})
    srv.should_exit = True
    th.join(timeout=5)


@pytest.fixture
def rig(server, api_map_dict, tmp_path):
    d, base = server

    def deploy(mode):
        r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                       json={"version": "t", "mode": mode, "reset": True})
        assert r.status_code == 200

    gw = Gateway(out_dir=tmp_path / "out", scope_path=d / "scope.yaml", limits_path=d / "limits.yaml",
                 reserved_path=d / "reserved_actions.yaml")
    yield ApiClient(gw, base, approval_wait_s=1), gw, deploy, rebuild(api_map_dict)
    gw.close()


def rebuild(data):
    amap = ApiMap()
    for e in data["endpoints"]:
        ep = amap.endpoint(e["method"], e["path"])
        ep.sources = set(e["sources"])
        ep.query_params = {k: set(v) for k, v in e["query_params"].items()}
        ep.examples = {k: set(v) for k, v in e["examples"].items()}
        ep.body_fields = dict(e["body_fields"])
    return amap


def requests_sent(gw):
    rows = [json.loads(x) for x in gw.audit.path.read_text().splitlines()]
    return [(r["data"]["method"], r["data"]["url"]) for r in rows if r["event"] == "request"]


def statuses(report, template):
    return {v.role: v.status for v in report.visits if v.template == template}


# ---------------------------------------------------------------------------------- crawl
def test_role_crawl_shows_what_each_role_may_read(rig):
    client, gw, deploy, amap = rig
    deploy("fixed")
    report = crawl(client, ACCOUNTS, amap, max_requests_per_persona=12, max_ids_per_template=2)
    assert set(report.personas) == {a.name for a in ACCOUNTS}
    assert statuses(report, "/api/v1/users") == {"admin": 200, "agent": 403, "sub_agent": 403}
    assert statuses(report, "/api/v1/wallet") == {"admin": 200, "agent": 200, "sub_agent": 403}
    assert statuses(report, "/api/v1/admin/tenants/{tenant_id}/users") == {
        "admin": 200, "agent": 403, "sub_agent": 403}
    assert statuses(report, "/api/v1/bookings/{booking_id}")["agent"] == 200  # followed from its own list
    assert {v.template for v in report.visits} >= {"/api/v1/me", "/api/v1/search", "/api/v1/bookings",
                                                    "/api/v1/customers/{customer_id}"}


def test_crawl_never_leaves_the_personas_own_tenant(rig):
    client, gw, deploy, amap = rig
    deploy("vulnerable")  # even where cross-tenant reads would succeed, the crawl does not try them
    report = crawl(client, ACCOUNTS, amap, max_requests_per_persona=12, max_ids_per_template=3)
    own = {a.name: a.tenant for a in ACCOUNTS}
    for v in report.visits:
        booking = re.search(r"BK-(\d)", v.path)
        if booking:
            assert {"1": "acme", "2": "beta"}[booking.group(1)] == own[v.persona], v
        tenant = re.search(r"/tenants/(T\d)/", v.path)
        if tenant:
            assert tenant.group(1) == v.tenant_id, v


def test_crawl_is_read_only_and_budgeted(rig):
    client, gw, deploy, amap = rig
    deploy("fixed")
    before = json.dumps(world.bookings, sort_keys=True)
    report = crawl(client, ACCOUNTS, amap, max_requests_per_persona=4, max_ids_per_template=2)
    sent = requests_sent(gw)
    assert {m for m, u in sent if not u.endswith("/auth/login")} == {"GET"}
    assert len(sent) == report.requests <= 4 * len(ACCOUNTS)
    assert any("budget of 4" in n for n in report.notes)
    assert json.dumps(world.bookings, sort_keys=True) == before


def test_crawl_reports_a_persona_that_cannot_log_in(rig):
    client, gw, deploy, amap = rig
    deploy("fixed")
    ghost = Account("ghost", "acme", "agent", "ghost@acme.test", "wrong-password")
    report = crawl(client, [ghost], amap, 5, 1)
    assert report.visits == [] and "login failed with HTTP 401" in report.notes[0]


# -------------------------------------------------------------------------- introspection
def templates_of(amap):
    out, gets = {}, set()
    for e in amap.endpoints.values():
        out.setdefault(e.path, {}).update({k: sorted(v) for k, v in e.examples.items()})
        if e.method == "GET":
            gets.add(e.path)
    return out, gets


def test_introspection_learns_methods_and_login_requirements(rig):
    client, gw, deploy, amap = rig
    deploy("vulnerable")
    templates, gets = templates_of(amap)
    templates["/_fixtures/reset"] = {}
    templates["/_deploy"] = {}
    report = introspect(client, templates, gets, max_requests=200)
    assert report.not_found_status == 404
    assert report.allowed_methods("/api/v1/bookings/{booking_id}/refunds") == ("POST",)
    assert report.allowed_methods("/api/v1/users/{user_id}") == ("PATCH",)
    assert report.exists("/api/v1/holds") is True
    assert report.anonymous("/api/v1/me").status == 401
    zombie = report.anonymous("/api/v0/bookings/{booking_id}")
    assert zombie.status == 200 and "status" in zombie.fields  # the legacy read answers anyone
    sent = requests_sent(gw)
    assert {m for m, _ in sent} <= {"OPTIONS", "GET"}
    assert not [u for _, u in sent if "/_deploy" in u or "/_fixtures" in u]  # never even tried


def test_introspection_budget_is_a_hard_cap(rig):
    client, gw, deploy, amap = rig
    deploy("fixed")
    templates, gets = templates_of(amap)
    report = introspect(client, templates, gets, max_requests=5)
    assert report.requests == len(requests_sent(gw)) == 5 and "budget of 5" in report.notes[-1]


def test_introspection_finds_a_method_no_client_used(rig):
    """With the ticket route missing from every passive source, OPTIONS on its path still finds it."""
    client, gw, deploy, amap = rig
    deploy("fixed")
    del amap.endpoints["POST /api/v1/bookings/{booking_id}/ticket"]
    templates, gets = templates_of(amap)
    templates["/api/v1/bookings/{booking_id}/ticket"] = {"booking_id": ["BK-1001"]}
    report = introspect(client, templates, gets, max_requests=200, anonymous_get=False)
    g = build_graph(Evidence(amap, introspection=report), load_policy())
    ticket = g.nodes["endpoint:POST /api/v1/bookings/{booking_id}/ticket"]
    assert ticket["sources"] == ["introspection"] and ticket["undocumented"] and ticket["declared_only"]


# ------------------------------------------------------------------------- graph, end to end
def test_graph_from_active_evidence_is_role_specific(rig):
    client, gw, deploy, amap = rig
    deploy("fixed")
    report = crawl(client, ACCOUNTS, amap, 12, 2)
    templates, gets = templates_of(amap)
    intro = introspect(client, templates, gets, max_requests=200)
    g = build_graph(Evidence(amap, crawl=report, introspection=intro, accounts=ACCOUNTS), load_policy())
    users = g.nodes["endpoint:GET /api/v1/users"]
    assert users["roles_allowed"] == ["admin"] and users["roles_denied"] == ["agent", "sub_agent"]
    assert users["needs_auth"] is True and users["auth_basis"] == "anonymous_probe"
    assert g.edges[("role:sub_agent", "denied", "endpoint:GET /api/v1/wallet")]["status"] == 403
    assert ("role:agent", "can_call", "endpoint:GET /api/v1/wallet") in g.edges
    inv03 = {d for d, _ in g.out("invariant:INV-03", "applies_to")}
    assert {"endpoint:GET /api/v1/users", "endpoint:GET /api/v1/wallet"} <= inv03  # a role split
    assert g.nodes["endpoint:GET /api/v1/bookings/{booking_id}"]["allowed_methods"] == ["GET"]
    v0 = g.nodes["endpoint:GET /api/v0/bookings/{booking_id}"]
    assert v0["anonymous_status"] == 410 and v0["anonymous_access"] is None  # gone, not "needs a login"
    assert {d for d, _ in g.out("persona:beta_sub_agent", "member_of")} == {"tenant:T2"}
    text = json.dumps(g.to_dict())
    assert PASSWORD not in text and "tok_" not in text and "@acme.test" not in text
