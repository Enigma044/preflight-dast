"""Knowledge graph from passive evidence: workflows, route associations, parameters, undocumented
endpoints, the policy and fixture loaders, persistence, and merging across deployments."""

import json
import random

import pytest
import yaml
from fastapi.testclient import TestClient

from preflight.execution.oracle import Account
from preflight.inventory.classifier import Inputs, classify
from preflight.inventory.policy import load_inventory_policy
from preflight.inventory.sources import LogExport
from preflight.inventory.telemetry import assess_window
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.graph import GraphError, KnowledgeGraph, merge
from preflight.knowledge.inventory import InventoryError, load_inventory
from preflight.knowledge.policy import POLICY_PATH, KnowledgePolicyError, load_policy
from preflight.recon.api_map import ApiMap
from preflight.recon.har_parser import add_to_map, load_steps
from preflight.recon.js_parser import add_js_to_map
from preflight.recon.logs import add_logs_to_map, read_logs
from preflight.recon.router_dump import RouterDumpError, load_router_dump, normalize_route
from target import gen_data
from target.app import FEATURE_ROUTES, app
from target.store import PASSWORD, persona_password, victim_email

ROOT = POLICY_PATH.parent.parent.parent
INVENTORY = ROOT / "target" / "service_inventory.yaml"
ACCOUNTS = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD) for t in ("acme", "beta")
            for r, e in (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]
LIFECYCLE = ["GET /api/v1/search", "POST /api/v1/holds", "POST /api/v1/bookings",
             "POST /api/v1/bookings/{booking_id}/pay", "POST /api/v1/bookings/{booking_id}/ticket",
             "POST /api/v1/bookings/{booking_id}/cancel", "POST /api/v1/bookings/{booking_id}/refunds"]


@pytest.fixture(scope="module")
def evidence(tmp_path_factory):
    d = tmp_path_factory.mktemp("kg")
    (d / "j.har").write_text(json.dumps(gen_data.journeys()))
    rows = gen_data.access_logs(90, random.Random(20261119))
    (d / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (d / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"))
    (d / "routes.json").write_text(json.dumps(gen_data.router_dump()))
    amap = ApiMap()
    with TestClient(app) as c:
        add_js_to_map(amap, c.get("/static/app.js").text)
    steps = load_steps(d / "j.har")
    add_to_map(amap, steps)
    add_logs_to_map(amap, d / "l90.jsonl")
    # Issue 8: a zombie needs a complete log window, so the declared export comes with the logs
    window = assess_window(rows, 0, LogExport.model_validate(gen_data.log_export(90)),
                           load_inventory_policy().window)
    labels = classify(amap, read_logs(d / "l30.jsonl"), read_logs(d / "l90.jsonl"), Inputs(window=window))
    _, routes = load_router_dump(d / "routes.json")
    return Evidence(amap, labels, steps, ACCOUNTS, routes=routes, inventory=load_inventory(INVENTORY),
                    confirmed=[("INV-02", "GET", "/api/v1/bookings/{booking_id}")])


@pytest.fixture(scope="module")
def graph(evidence):
    return build_graph(evidence, load_policy())


def targets(g, src, kind):
    return sorted(d.removeprefix("endpoint:") for d, _ in g.out(src, kind))


# ------------------------------------------------------------------------------- workflows
def test_booking_lifecycle_is_mapped_in_order(graph):
    steps = sorted(graph.out("workflow:booking_lifecycle", "has_step"), key=lambda x: x[1]["order"])
    assert [s.split(".")[-1] for s, _ in steps] == ["search", "hold", "book", "pay", "ticket", "cancel",
                                                    "refund"]
    assert [targets(graph, s, "maps_to") for s, _ in steps] == [[k] for k in LIFECYCLE]
    wf = graph.nodes["workflow:booking_lifecycle"]
    assert wf["title"] == "Search -> Hold -> Book -> Pay -> Ticket -> Cancel -> Refund"
    assert wf["complete"] and wf["observed"] and wf["missing_steps"] == []
    # the prerequisites the team declared reach the graph, so the rules can use them without guessing
    req = {s.split(".")[-1]: graph.nodes[s]["requires"] for s, _ in steps}
    assert req["ticket"] == ["booking_lifecycle.pay"]
    assert req["refund"] == ["booking_lifecycle.pay", "booking_lifecycle.cancel"]
    assert req["pay"] == req["cancel"] == []


def test_rules_turn_the_new_kinds_into_instances(evidence, graph):
    """knowledge.yaml alone (no LLM) puts the business-logic checks on their endpoints, and the
    prerequisites a valid_transitions check leaves out come from the team's ``requires:``, not a guess."""
    from preflight.discovery.rules import propose_from_graph

    out = propose_from_graph(graph, evidence.amap.to_dict(), [])
    got = {c.id: c.params for c in out.accepted}
    pay, cancel = LIFECYCLE[3].split(" ")[1], LIFECYCLE[5].split(" ")[1]
    assert got[f"INV-06@{LIFECYCLE[4]}"] == {"related_endpoints": [pay]}
    assert got[f"INV-06@{LIFECYCLE[6]}"] == {"related_endpoints": [cancel, pay]}
    for inst in ("INV-18@PATCH /api/v1/users/{user_id}", f"INV-19@{LIFECYCLE[2]}",
                 f"INV-20@{LIFECYCLE[2]}", f"INV-21@{LIFECYCLE[1]}"):
        assert got[inst] == {}, inst
    skipped = {(s["invariant"], s["endpoint"]): s["reason"] for s in out.skipped}
    # pay and cancel declare no prerequisite state, so nothing is guessed for them
    for key in (LIFECYCLE[3], LIFECYCLE[5]):
        assert "related_endpoints" in skipped[("INV-06", key.split(" ")[1])]


def test_rules_put_the_issue7_checks_on_their_endpoints(evidence, graph):
    """knowledge.yaml alone places the identity, injection, server-side and hygiene checks; the anonymous-call
    check is never proposed on the first deploy, where every endpoint is new."""
    from preflight.discovery.rules import propose_from_graph

    got = {c.id for c in propose_from_graph(graph, evidence.amap.to_dict(), []).accepted}
    for inst in ("INV-09@POST /api/v1/auth/password-reset/confirm",
                 "INV-10@PATCH /api/v1/agency/profile/email",
                 "INV-11@POST /api/v1/auth/logout", "INV-11@POST /api/v1/me/password",
                 "INV-11@POST /api/v1/auth/password-reset/confirm", "INV-12@GET /api/v1/search",
                 "INV-13@POST /api/v1/suppliers/test-connection", "INV-14@POST /webhooks/supplier",
                 "INV-15@POST /api/v1/customers/{customer_id}/documents",
                 "INV-16@GET /api/v1/invoices/{invoice_id}", "INV-26@POST /api/v1/auth/login",
                 "INV-27@POST /api/v1/auth/step-up", "INV-28@POST /api/v1/auth/password-reset/request",
                 "INV-29@POST /api/v1/auth/password-reset/request",
                 "INV-30@PATCH /api/v1/agency/profile/email",
                 "INV-31@POST /api/v1/auth/login", "INV-33@GET /api/v1/auth/continue",
                 "INV-34@GET /api/v1/partner/bookings", "INV-35@POST /api/v1/agency/templates/preview"):
        assert inst in got, inst
    assert not [i for i in got if i.startswith("INV-32@")]
    assert not [i for i in got if i.startswith("INV-15@") and "/bookings/" in i]  # a GET documents read


def test_the_anonymous_call_is_proposed_for_endpoints_released_after_the_first_deploy(evidence, tmp_path):
    """v2 adds an endpoint: it gets the anonymous-call check, and keeps it on v3 where nothing is new, so a
    later release that drops its login check is still swept. Endpoints of the first deploy never get it."""
    from preflight.discovery.rules import propose_from_graph

    policy = load_policy()
    v1 = merge(None, build_graph(evidence, policy), "v1.0.0", "b1", "t1")
    dump = tmp_path / "routes.json"
    dump.write_text(json.dumps({"version": "v2.0.0", "routes": [
        {"method": r.method, "path": r.template, "name": r.name} for r in evidence.routes]
        + [{"method": "GET", "path": "/api/v1/agency/notices", "name": "agency_notices"}]}))
    _, routes = load_router_dump(dump)
    ev2 = Evidence(evidence.amap, evidence.labels, evidence.steps, evidence.accounts, routes=routes)
    amap = evidence.amap.to_dict()
    amap["endpoints"].append({"method": "GET", "path": "/api/v1/agency/notices"})
    v2 = merge(v1, build_graph(ev2, policy), "v2.0.0", "b2", "t2")
    v3 = merge(v2, build_graph(ev2, policy), "v3.0.0", "b3", "t3")
    for g in (v2, v3):
        anon = sorted(c.id for c in propose_from_graph(g, amap, []).accepted if c.id.startswith("INV-32@"))
        assert anon == ["INV-32@GET /api/v1/agency/notices"], anon


def test_a_step_cannot_require_a_later_or_unknown_step(tmp_path):
    raw = yaml.safe_load(POLICY_PATH.read_text())
    steps = raw["workflows"]["booking_lifecycle"]["steps"]
    steps[3]["requires"] = ["refund"]  # pay requires a later step
    (tmp_path / "k.yaml").write_text(yaml.safe_dump(raw))
    with pytest.raises(KnowledgePolicyError, match="not earlier steps"):
        load_policy(tmp_path / "k.yaml")


def test_lifecycle_links_carry_the_values_that_flow_between_steps(graph):
    links = {s.split(".")[-1]: a for s, _ in graph.out("workflow:booking_lifecycle", "has_step")
             for _, a in graph.out(s, "next")}
    assert links["search"]["data_flow"] == ["offer_id -> offer_id"]
    assert links["hold"]["data_flow"] == ["hold_id -> hold_id"]
    assert links["book"]["data_flow"] == ["id -> booking_id"]
    assert links["pay"]["data_flow"] == ["same booking_id"]
    assert links["cancel"]["data_flow"] == ["same booking_id"]
    assert all(a["observed_order"] for a in links.values())


def test_lifecycle_steps_know_which_roles_perform_them(graph):
    roles = {s.split(".")[-1]: graph.nodes[s]["roles"] for s, _ in graph.out("workflow:booking_lifecycle")}
    assert roles["refund"] == ["admin"] and "sub_agent" in roles["hold"] and "agent" in roles["pay"]


@pytest.mark.parametrize("name", ["password_reset", "email_change"])
def test_identity_workflows_are_complete_and_observed(graph, name):
    wf = graph.nodes[f"workflow:{name}"]
    assert wf["complete"] and wf["observed"]


def test_a_missing_step_makes_a_workflow_incomplete(evidence):
    amap = ApiMap()
    for key, e in evidence.amap.endpoints.items():
        if key != "POST /api/v1/bookings/{booking_id}/cancel":
            amap.endpoints[key] = e
    g = build_graph(Evidence(amap, evidence.labels, evidence.steps), load_policy())
    wf = g.nodes["workflow:booking_lifecycle"]
    assert not wf["complete"] and wf["missing_steps"] == ["cancel"] and not wf["observed"]


# ------------------------------------------------------------------------ route associations
def test_invariants_attach_to_the_right_endpoints(graph):
    assert targets(graph, "invariant:INV-01", "applies_to") == ["POST /api/v1/bookings/{booking_id}/refunds"]
    assert targets(graph, "invariant:INV-04", "applies_to") == [LIFECYCLE[2], LIFECYCLE[3]]
    assert targets(graph, "invariant:INV-05", "applies_to") == [LIFECYCLE[6]]
    assert set(targets(graph, "invariant:INV-07", "applies_to")) >= {LIFECYCLE[3], LIFECYCLE[5], LIFECYCLE[6]}
    assert targets(graph, "invariant:INV-18", "applies_to") == ["PATCH /api/v1/users/{user_id}"]
    assert targets(graph, "invariant:INV-19", "applies_to") == [LIFECYCLE[2]]
    assert targets(graph, "invariant:INV-20", "applies_to") == [LIFECYCLE[2]]
    assert targets(graph, "invariant:INV-21", "applies_to") == [LIFECYCLE[1]]
    assert "GET /api/v1/bookings/{booking_id}" in targets(graph, "invariant:INV-02", "applies_to")
    assert "GET /api/v1/bookings/{booking_id}" in targets(graph, "invariant:INV-08", "applies_to")
    assert "GET /api/v1/admin/tenants/{tenant_id}/users" in targets(graph, "invariant:INV-03", "applies_to")


def test_rule_and_human_confirmed_bindings_are_told_apart(graph):
    edge = graph.edges[("invariant:INV-02", "applies_to", "endpoint:GET /api/v1/bookings/{booking_id}")]
    assert edge["basis"] == ["confirmed", "rule"] and edge["confirmed"] is True
    other = graph.edges[("invariant:INV-02", "applies_to", "endpoint:GET /api/v1/invoices/{invoice_id}")]
    assert other["basis"] == ["rule"] and "confirmed" not in other


def test_no_invariant_ever_points_at_a_path_the_agent_may_not_touch(graph):
    forbidden = {k for k, v in graph.of_kind("endpoint").items() if v["agent_forbidden"]}
    assert forbidden == {"endpoint:POST /_deploy", "endpoint:POST /_fixtures/reset"}
    assert not [e for e in graph.edges if e[1] in ("applies_to", "maps_to") and e[2] in forbidden]


def test_roles_tenants_and_personas_are_connected(graph):
    assert targets(graph, "persona:acme_agent", "has_role") == ["role:agent"]
    assert targets(graph, "persona:beta_admin", "member_of") == ["tenant:T2"]
    assert graph.nodes["tenant:T1"]["alias"] == "acme"
    assert "POST /api/v1/bookings/{booking_id}/refunds" in targets(graph, "role:admin", "can_call")
    assert "POST /api/v1/bookings/{booking_id}/refunds" not in targets(graph, "role:agent", "can_call")
    assert "GET /api/v1/search" in targets(graph, "tenant:T2", "uses")


def test_authentication_requirements(graph):
    ep = graph.nodes
    assert ep["endpoint:GET /api/v1/bookings"]["needs_auth"] is True
    assert ep["endpoint:POST /api/v1/auth/password-reset/request"]["needs_auth"] is False
    assert targets(graph, "endpoint:GET /api/v1/me", "requires") == ["auth:session"]
    assert targets(graph, "endpoint:POST /api/v1/auth/login", "requires") == ["auth:none"]
    assert targets(graph, "endpoint:GET /internal/debug/config", "requires") == ["auth:unknown"]


def test_endpoints_services_dns_and_certificates(graph):
    v0 = "endpoint:GET /api/v0/bookings/{booking_id}"
    assert targets(graph, v0, "served_by") == ["service:waypoint-legacy"]
    assert targets(graph, "endpoint:GET /internal/debug/config", "served_by") == ["service:waypoint-internal"]
    assert targets(graph, "endpoint:POST /webhooks/supplier", "served_by") == ["service:supplier-callbacks"]
    assert targets(graph, "dns:legacy.waypoint.test", "points_to") == ["service:waypoint-legacy"]
    assert targets(graph, "certificate:api.waypoint.test", "covers") == [
        "dns:api.waypoint.test", "dns:hooks.waypoint.test", "dns:legacy.waypoint.test"]


# ------------------------------------------------------------------------ parameter extraction
def params(g, key):
    return {(a["location"], a["param"]): a for d, _ in g.out(f"endpoint:{key}", "has_param")
            if (a := g.nodes[d])}


def test_path_and_body_parameters_of_a_refund(graph):
    p = params(graph, "POST /api/v1/bookings/{booking_id}/refunds")
    assert set(p) == {("path", "booking_id"), ("body", "amount"), ("body", "reason")}
    assert p[("path", "booking_id")]["type"] == "string" and p[("path", "booking_id")]["examples"]
    assert all(x.startswith("BK-") for x in p[("path", "booking_id")]["examples"])
    assert p[("body", "amount")]["type"] == "number" and p[("body", "reason")]["type"] == "string"
    assert p[("body", "amount")]["examples"] == []  # body values are never stored


def test_query_parameters_keep_safe_examples(graph):
    p = params(graph, "GET /api/v1/search")
    assert p[("query", "city")]["type"] == "string" and "Goa" in p[("query", "city")]["examples"]


def test_sensitive_parameters_are_flagged_and_never_hold_values(graph):
    p = params(graph, "POST /api/v1/auth/login")
    assert p[("body", "password")]["sensitive"] is True and p[("body", "email")]["sensitive"] is False
    confirm = params(graph, "POST /api/v1/auth/password-reset/confirm")
    assert confirm[("body", "token")]["sensitive"] and confirm[("body", "new_password")]["sensitive"]
    text = json.dumps(graph.to_dict())
    for secret in (PASSWORD, persona_password(victim_email(60)), "@acme.test", "@beta.test", "tok_"):
        assert secret not in text


def test_numeric_body_fields_and_pnr_ids(graph):
    hold = params(graph, "POST /api/v1/holds")
    assert {hold[("body", f)]["type"] for f in ("offer_id", "nights", "pax")} == {"number"}
    pnr = params(graph, "GET /api/v1/pnr/{pnr_id}")
    assert pnr[("path", "pnr_id")]["examples"][0].startswith("PNR-")


# --------------------------------------------------------------------- undocumented endpoints
def test_undocumented_endpoints_with_their_evidence(graph):
    eps = graph.of_kind("endpoint")
    undocumented = {k.removeprefix("endpoint:") for k, v in eps.items() if v["undocumented"]}
    assert {"GET /internal/debug/config", "POST /webhooks/supplier", "GET /api/v0/bookings/{booking_id}"} \
        <= undocumented
    assert eps["endpoint:GET /internal/debug/config"]["label"] == "shadow"
    assert eps["endpoint:GET /api/v0/bookings/{booking_id}"]["label"] == "zombie"
    assert eps["endpoint:GET /internal/debug/config"]["sources"] == ["logs", "router"]
    assert not eps["endpoint:GET /api/v1/search"]["undocumented"]


def test_routes_only_the_router_declares(graph):
    eps = graph.of_kind("endpoint")
    declared = {k.removeprefix("endpoint:") for k, v in eps.items() if v["declared_only"]}
    assert {"GET /_mail/messages", "POST /_fixtures/reset", "POST /_deploy", "GET /_version"} <= declared
    for k in declared:
        assert eps[f"endpoint:{k}"]["undocumented"] and eps[f"endpoint:{k}"]["label"] is None
    assert eps["endpoint:GET /_mail/messages"]["router_name"] == "read_mailbox"


def test_every_target_route_is_in_the_graph_with_a_router_dump(graph):
    keys = {k.removeprefix("endpoint:") for k in graph.of_kind("endpoint")}
    unreleased = set(FEATURE_ROUTES)  # in the code, but not in the v1.0.0 build the dump describes
    truth = {f"{m} {normalize_route(p)}" for m, p, _ in gen_data.flat_routes() if (m, p) not in unreleased}
    assert len(truth) > 30 and truth <= keys
    assert not {f"{m} {normalize_route(p)}" for m, p in unreleased} & keys


# ------------------------------------------------------------------------------- loaders
def write_policy(tmp_path, change):
    raw = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    change(raw)
    p = tmp_path / "knowledge.yaml"
    p.write_text(yaml.safe_dump(raw))
    return p


@pytest.mark.parametrize("change", [
    lambda r: r.update(surprise=1),
    lambda r: r["discovery"]["introspection"].update(methods=["OPTIONS", "DELETE"]),
    lambda r: r["discovery"]["crawl"].update(max_requests_per_persona=10_000),
    lambda r: r["discovery"].update(active_on="always"),
    lambda r: r["applicability"].update({"INV-99": [{"methods": ["GET"]}]}),
    lambda r: r["applicability"].update({"INV-01": [{"steps": ["booking_lifecycle.teleport"]}]}),
    lambda r: r["applicability"].update({"INV-01": [{}]}),
    lambda r: r["workflows"]["booking_lifecycle"]["steps"][0].update(path="(unclosed"),
    lambda r: r["workflows"]["booking_lifecycle"]["steps"][0].update(method="BREW"),
], ids=["unknown-key", "write-method", "huge-budget", "bad-when", "unknown-invariant", "unknown-step",
        "empty-selector", "bad-regex", "bad-method"])
def test_policy_refuses_anything_unknown_or_unsafe(tmp_path, change):
    with pytest.raises(KnowledgePolicyError):
        load_policy(write_policy(tmp_path, change))


def test_shipped_policy_loads():
    policy = load_policy()
    assert policy.discovery.introspection.methods == ("OPTIONS",)
    assert list(policy.workflows) == ["booking_lifecycle", "password_reset", "email_change"]


def test_router_dump_normalises_parameter_names():
    assert normalize_route("/api/v1/bookings/{bid}/pay") == "/api/v1/bookings/{booking_id}/pay"
    assert normalize_route("/api/v1/admin/tenants/{tid}/users") == "/api/v1/admin/tenants/{tenant_id}/users"


@pytest.mark.parametrize("routes", [
    [{"method": "BREW", "path": "/x"}],
    [{"method": "GET", "path": "x"}],
    [{"method": "GET", "path": "/x y"}],
    [{"method": "GET", "path": "/x", "name": "rm -rf /"}],
    ["GET /x"],
    [{"method": "GET", "path": "/x"}] * 2001,
])
def test_router_dump_refuses_malformed_entries(tmp_path, routes):
    p = tmp_path / "routes.json"
    p.write_text(json.dumps({"version": "v", "routes": routes}))
    with pytest.raises(RouterDumpError):
        load_router_dump(p)


def test_router_dump_drops_framework_added_methods(tmp_path):
    p = tmp_path / "routes.json"
    p.write_text(json.dumps({"version": "v2", "routes": [{"method": "HEAD", "path": "/a"},
                                                         {"method": "GET", "path": "/a"}]}))
    assert [r.key for r in load_router_dump(p)[1]] == ["GET /a"]


def inventory_with(tmp_path, change):
    raw = yaml.safe_load(INVENTORY.read_text(encoding="utf-8"))
    change(raw)
    p = tmp_path / "inv.yaml"
    p.write_text(yaml.safe_dump(raw))
    return p


@pytest.mark.parametrize("change", [
    lambda r: r["dns"].append({"name": "api.tbo.com", "type": "A", "value": "127.0.0.1",
                               "service": "waypoint-api"}),
    lambda r: r["dns"].append({"name": "x.waypoint.test", "type": "A", "value": "8.8.8.8",
                               "service": "waypoint-api"}),
    lambda r: r["dns"].append({"name": "y.waypoint.test", "type": "CNAME", "value": "evil.com",
                               "service": "waypoint-api"}),
    lambda r: r["dns"].append({"name": "z.waypoint.test", "type": "A", "value": "127.0.0.1",
                               "service": "nobody"}),
    lambda r: r["certificates"][0]["sans"].append("www.tbo.com"),
    lambda r: r["services"][0].update(environment="production"),
], ids=["real-domain", "public-ip", "real-cname", "unknown-service", "real-san", "production"])
def test_inventory_fixture_must_stay_synthetic(tmp_path, change):
    with pytest.raises(InventoryError):
        load_inventory(inventory_with(tmp_path, change))


# -------------------------------------------------------------------- persistence and merging
def test_graph_round_trips_through_disk(graph, tmp_path):
    merged = merge(None, graph, "v1.0.0", "b1", "2026-12-15T00:00:00+00:00")
    merged.save(tmp_path / "g.json")
    again = KnowledgeGraph.load(tmp_path / "g.json")
    assert again.to_dict() == merged.to_dict()


def test_rebuilding_the_same_deploy_is_idempotent(evidence, tmp_path):
    path = tmp_path / "g.json"
    saved = []
    for _ in range(2):
        merge(KnowledgeGraph.load(path), build_graph(evidence, load_policy()), "v1.0.0", "b1", "t").save(path)
        saved.append(path.read_bytes())
    first = saved[0]
    assert saved[1] == first
    assert [d["version"] for d in json.loads(first)["deployments"]] == ["v1.0.0"]


def test_router_changes_across_deployments(evidence, tmp_path):
    policy = load_policy()
    v1 = merge(None, build_graph(evidence, policy), "v1.0.0", "b1", "t1")
    routes = [r for r in evidence.routes if r.key != "GET /_version"]
    dump = tmp_path / "routes.json"
    dump.write_text(json.dumps({"version": "v2.0.0", "routes": [
        {"method": r.method, "path": r.template, "name": r.name} for r in routes]
        + [{"method": "GET", "path": "/api/v2/bookings/{bid}", "name": "get_booking_v2"}]}))
    _, new_routes = load_router_dump(dump)
    ev2 = Evidence(evidence.amap, evidence.labels, evidence.steps, evidence.accounts, routes=new_routes)
    v2 = merge(v1, build_graph(ev2, policy), "v2.0.0", "b2", "t2")
    last = v2.deployments[-1]
    assert last["previous"] == "v1.0.0"
    assert last["added"] == ["endpoint:GET /api/v2/bookings/{booking_id}"]
    assert last["removed"] == ["endpoint:GET /_version"]
    gone = v2.nodes["endpoint:GET /_version"]
    assert gone["present"] is False and gone["removed_in"] == "v2.0.0" and gone["first_seen"] == "v1.0.0"
    new = v2.nodes["endpoint:GET /api/v2/bookings/{booking_id}"]
    assert new["first_seen"] == "v2.0.0" and new["undocumented"] and new["declared_only"]
    assert v2.nodes["endpoint:GET /api/v1/search"]["first_seen"] == "v1.0.0"
    assert targets(v2, "endpoint:GET /api/v2/bookings/{booking_id}", "introduced_in") == ["deployment:v2.0.0"]
    assert targets(v2, "endpoint:GET /api/v1/search", "introduced_in") == ["deployment:v1.0.0"]
    assert [d["version"] for d in v2.deployments] == ["v1.0.0", "v2.0.0"]


def test_a_new_parameter_shows_as_a_changed_endpoint(evidence):
    policy = load_policy()
    v1 = merge(None, build_graph(evidence, policy), "v1", "b", "t")
    amap = ApiMap()
    amap.endpoints = dict(evidence.amap.endpoints)
    holds = amap.endpoints["POST /api/v1/holds"]
    amap.endpoints["POST /api/v1/holds"] = type(holds)(**{**vars(holds), "body_fields": {
        **holds.body_fields, "promo_code": "X"}})
    v2 = merge(v1, build_graph(Evidence(amap, evidence.labels, evidence.steps), policy), "v2", "b", "t")
    assert v2.deployments[-1]["changed"] == ["endpoint:POST /api/v1/holds"]


def test_active_evidence_is_carried_only_for_unchanged_endpoints():
    def graph_with(body):
        g = KnowledgeGraph()
        for path in ("/a", "/b"):
            nid = g.node("endpoint", f"GET {path}", method="GET", path=path, needs_auth=None, present=True,
                         roles_allowed=[], roles_denied=[])
            pid = g.node("parameter", f"GET {path}#query.q", location="query", param="q", type=body)
            g.edge(nid, "has_param", pid)
        return g

    active = graph_with("string")
    active.nodes["endpoint:GET /a"]["needs_auth"] = True
    active.edge(active.node("role", "sub_agent"), "denied", "endpoint:GET /a", status=403)
    v1 = merge(None, active, "v1", "b", "t", active=True)
    passive = graph_with("string")
    v2 = merge(v1, passive, "v2", "b", "t", active=False)
    a = v2.nodes["endpoint:GET /a"]
    assert a["needs_auth"] is True and a["roles_denied"] == ["sub_agent"]
    assert a["active_evidence_from"] == "v1"
    assert v2.edges[("role:sub_agent", "denied", "endpoint:GET /a")]["observed_in"] == "v1"
    assert [d for d, _ in v2.out("endpoint:GET /a", "requires")] == ["auth:session"]
    changed = graph_with("number")  # the parameter's type changed: old observations no longer hold
    v3 = merge(v2, changed, "v3", "b", "t", active=False)
    assert v3.nodes["endpoint:GET /a"].get("needs_auth") is None
    assert ("role:sub_agent", "denied", "endpoint:GET /a") not in v3.edges


def test_build_notes_belong_to_their_deployment():
    g = KnowledgeGraph()
    g.node("endpoint", "GET /a", method="GET", path="/a", present=True)
    g.notes.append("router dump is for v1, the deploy is v2")
    merged = merge(None, g, "v2", "b", "t")
    assert merged.deployments[-1]["notes"] == ["router dump is for v1, the deploy is v2"]
    assert merged.notes == []
    assert merge(merged, KnowledgeGraph(), "v3", "b", "t").deployments[-1]["notes"] == []


def test_a_damaged_graph_file_restarts_history_without_stopping(tmp_path):
    p = tmp_path / "g.json"
    p.write_text("{not json")
    fresh = KnowledgeGraph.load(p)
    assert fresh.nodes == {} and "history restarted" in fresh.notes[0]
    p.write_text(json.dumps({"schema": 99, "nodes": {}, "edges": [], "deployments": []}))
    assert "history restarted" in KnowledgeGraph.load(p).notes[0]
    assert KnowledgeGraph.load(tmp_path / "missing.json") is None


def test_graph_refuses_unknown_kinds_and_dangling_edges():
    g = KnowledgeGraph()
    with pytest.raises(GraphError):
        g.node("spaceship", "x")
    a = g.node("role", "admin")
    with pytest.raises(GraphError):
        g.edge(a, "can_call", "endpoint:GET /nowhere")
    b = g.node("endpoint", "GET /x")
    with pytest.raises(GraphError):
        g.edge(a, "teleports_to", b)


def _one(needs_auth=None, basis=None, qtype="string", path="/a"):
    g = KnowledgeGraph()
    nid = g.node("endpoint", f"GET {path}", method="GET", path=path, present=True, roles_allowed=[],
                 roles_denied=[], needs_auth=needs_auth, auth_basis=basis)
    g.edge(nid, "has_param", g.node("parameter", f"GET {path}#query.q", location="query", param="q",
                                    type=qtype))
    return g


def test_a_login_rule_learned_two_ways_is_not_a_change():
    v1 = merge(None, _one(False, "anonymous_probe"), "v1", "b1", "t")  # the server answers anyone
    v2 = merge(v1, _one(True, "har"), "v2", "b2", "t")  # the recorded client sent a token anyway
    assert v2.deployments[-1]["changed"] == []


def test_a_login_rule_that_really_changed_is_a_change():
    v1 = merge(None, _one(False, "anonymous_probe"), "v1", "b1", "t")
    v2 = merge(v1, _one(True, "anonymous_probe"), "v2", "b2", "t")  # the probe is now refused
    assert v2.deployments[-1]["changed"] == ["endpoint:GET /a"]
    v3 = merge(v2, _one(True, "anonymous_probe", qtype="number"), "v3", "b3", "t")
    assert v3.deployments[-1]["changed"] == ["endpoint:GET /a"]  # a changed parameter still counts


def test_a_rollback_is_one_more_deploy_and_keeps_where_the_version_came_from():
    v1 = merge(None, _one(), "v1.0.0", "b1", "t1")
    both = _one()
    both.nodes.update(_one(path="/new").nodes)
    v2 = merge(v1, both, "v1.1.0", "b2", "t2")
    back = merge(v2, _one(), "v1.0.0", "b1", "t3")  # rolled back
    assert [(d["version"], d["rollback"]) for d in back.deployments] == [
        ("v1.0.0", False), ("v1.1.0", False), ("v1.0.0", True)]
    assert back.deployments[-1]["removed"] == ["endpoint:GET /new"] and back.deployments[-1]["added"] == []
    assert back.nodes["deployment:v1.0.0"]["previous"] is None  # not overwritten by the rollback
    assert back.nodes["deployment:v1.0.0"]["detected_at"] == "t1"
    again = merge(back, _one(), "v1.0.0", "b1", "t4")  # the same rollback mapped again: no new entry
    assert [d["version"] for d in again.deployments] == ["v1.0.0", "v1.1.0", "v1.0.0"]
    nxt = merge(again, _one(), "v1.2.0", "b3", "t5")  # the rollback is now part of the history
    first = nxt.nodes["deployment:v1.0.0"]
    assert first["previous"] is None and first["bundle"] == "b1"
    assert nxt.nodes["deployment:v1.2.0"]["previous"] == "v1.0.0"


def test_the_keeper_reads_the_stored_graph_once_and_saves_what_reading_it_every_time_would(evidence, tmp_path,
                                                                                          monkeypatch):
    """Issue 3: the passive and the active pass of a deploy share one load; the keeper merges into the graph
    it saved last while the file is still that save. Each saved file is byte for byte what reading the file
    back before every merge gives, and a file replaced meanwhile is read again."""
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from preflight.orchestrator import knowledge
    from preflight.orchestrator.knowledge import KnowledgeKeeper

    policy = load_policy()
    ev2 = Evidence(evidence.amap, evidence.labels, evidence.steps, evidence.accounts,
                   routes=evidence.routes[:-3], inventory=evidence.inventory)
    plan = [("v1.0.0", evidence, False), ("v1.0.0", evidence, True), ("v2.0.0", ev2, False),
            ("v2.0.0", ev2, True), ("v3.0.0", evidence, False), ("v3.0.0", evidence, True)]
    when = datetime(2026, 12, 21, tzinfo=UTC)
    monkeypatch.setattr(knowledge, "datetime", SimpleNamespace(now=lambda tz: when))
    keeper = KnowledgeKeeper(SimpleNamespace(out_dir=tmp_path / "keeper", accounts=[]), client=None,
                             policy=policy)
    keeper.path.parent.mkdir()
    monkeypatch.setattr(keeper, "_routes", lambda version, notes: [])
    monkeypatch.setattr(keeper, "_inventory", lambda notes: None)
    monkeypatch.setattr(keeper, "active", lambda recon, routes, notes: (None, None))
    real_load, loads = KnowledgeGraph.load, []

    def counting_load(path):
        loads.append(path)
        return real_load(path)

    ref = tmp_path / "ref.json"
    recon = SimpleNamespace(amap=None, labels=None, steps=None)
    for i, (version, ev, active) in enumerate(plan):
        if i == 4:  # someone else replaced the file (a restore, an edit): it is read again
            real_load(keeper.path).save(keeper.path)
        monkeypatch.setattr(knowledge, "build_graph", lambda _ev, _policy, ev=ev: build_graph(ev, policy))
        monkeypatch.setattr(KnowledgeGraph, "load", counting_load)
        keeper.update(recon, version, "b-" + version, [], active)
        monkeypatch.setattr(KnowledgeGraph, "load", real_load)
        merge(real_load(ref), build_graph(ev, policy), version, "b-" + version,
              when.isoformat(timespec="seconds"), active=active).save(ref)
        assert keeper.path.read_bytes() == ref.read_bytes(), (version, active)
    assert len(loads) == 2  # the first update of the run, and the one after the file was replaced
