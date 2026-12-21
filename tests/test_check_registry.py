"""The check registry, invariant instances on many endpoints, and the planner's explanation."""

from __future__ import annotations

import json

import pytest

from preflight.discovery.invariant_schema import CATALOGUE, CheckPlan, InvariantCandidate, base_id, slug
from preflight.discovery.invariants import validate_candidate
from preflight.discovery.rules import RULE_CONFIDENCE, propose_from_graph
from preflight.execution.checks import REGISTRY
from preflight.execution.registry import BY_KIND, CHECKS, check_for, checks_for_invariant
from preflight.knowledge.graph import KnowledgeGraph
from preflight.planning.explain import explain
from preflight.planning.planner import plan_checks
from preflight.reporting.tickets import TicketStore
from preflight.triage.triage import triage


class NoLLM:
    name = "none"

    def complete_json(self, *args, **kwargs):
        raise AssertionError("the LLM must not be asked to plan rule-based instances")


class PlanLLM:
    name = "fake"

    def __init__(self):
        self.payloads = []

    def complete_json(self, task, system, payload, tier="small"):
        self.payloads.append(payload)
        return {"plans": [{"invariant_id": i["id"], "check": i["kind"], "method": i["method"],
                           "endpoint": i["endpoint"], "params": i["params"]} for i in payload["invariants"]]}


def cand(iid: str, method: str, endpoint: str, **kw) -> InvariantCandidate:
    kind = CATALOGUE[base_id(iid)][0]
    return InvariantCandidate(id=iid, kind=kind, statement="a statement of the rule", method=method,
                              endpoint=endpoint, confidence=kw.pop("confidence", 0.9), **kw)


# -- registry ------------------------------------------------------------------------------------
def test_every_catalogued_invariant_has_a_check_and_every_check_is_reachable():
    for inv, (kind, _) in CATALOGUE.items():
        assert checks_for_invariant(inv), f"{inv} has no check"
        assert check_for(kind).run is REGISTRY[kind], f"{kind}: registry and runner disagree"
    for spec in CHECKS.values():  # the planner emits a plan for every check, so none is dead code
        inv = spec.invariants[0]
        method = sorted(spec.methods)[0]
        plans = plan_checks(NoLLM(), [cand(f"{inv}@{method} /x/{{id}}", method, "/x/{id}")]).plans
        assert [p.check for p in plans] == [spec.kind]


def test_registry_ids_are_distinct_and_variations_belong_to_their_check():
    assert len(CHECKS) == len(BY_KIND) == len({k for k, _ in CATALOGUE.values()})
    for cid, spec in CHECKS.items():
        assert spec.variations and all(v.startswith(cid + ".v") for v in spec.variations)
        assert spec.risk in {"read", "state_change", "money"}
        assert spec.baseline and spec.oracle and spec.evidence and spec.prerequisites


# -- instance ids --------------------------------------------------------------------------------
KNOWN = {("GET", "/api/v1/invoices/{invoice_id}"), ("GET", "/api/v1/bookings/{booking_id}")}


def test_an_instance_must_name_its_own_method_and_endpoint():
    inst = "INV-02@GET /api/v1/invoices/{invoice_id}"
    raw = cand(inst, "GET", "/api/v1/invoices/{invoice_id}").model_dump()
    assert validate_candidate(raw, KNOWN).id == raw["id"]
    with pytest.raises(ValueError, match="does not name its own"):
        validate_candidate({**raw, "endpoint": "/api/v1/bookings/{booking_id}"}, KNOWN)
    with pytest.raises(ValueError, match="not in the invariant catalogue"):
        validate_candidate({**raw, "id": "INV-99@GET /api/v1/invoices/{invoice_id}"}, KNOWN)
    with pytest.raises(ValueError, match="schema"):
        validate_candidate({**raw, "id": "INV-02@GET api/no-slash"}, KNOWN)


def test_instance_slugs_are_safe_file_names_and_catalogue_ids_are_unchanged():
    assert slug("INV-02") == "INV-02"
    s = slug("INV-02@GET /api/v1/invoices/{invoice_id}")
    assert s == "INV-02.get-api-v1-invoices-invoice_id"
    assert "/" not in s and "{" not in s and " " not in s


# -- rule-based proposals ------------------------------------------------------------------------
def graph_with(*edges: tuple[str, str, str], forbidden: set[str] = frozenset()) -> KnowledgeGraph:
    g = KnowledgeGraph()
    for inv, method, path in edges:
        g.node("invariant", inv)
        key = g.node("endpoint", f"{method} {path}", method=method, path=path,
                     agent_forbidden=f"{method} {path}" in forbidden)
        g.edge(f"invariant:{inv}", "applies_to", key, basis=["rule"], selectors=[0])
    return g


def amap_of(*places: tuple[str, str]) -> dict:
    return {"endpoints": [{"method": m, "path": p} for m, p in places]}


def test_rules_add_an_instance_per_matching_endpoint_not_already_proposed():
    g = graph_with(("INV-02", "GET", "/api/v1/bookings/{booking_id}"),
                   ("INV-02", "GET", "/api/v1/invoices/{invoice_id}"))
    amap = amap_of(*KNOWN)
    llm_said = [cand("INV-02", "GET", "/api/v1/bookings/{booking_id}")]
    out = propose_from_graph(g, amap, llm_said)
    assert [c.id for c in out.accepted] == ["INV-02@GET /api/v1/invoices/{invoice_id}"]
    assert out.accepted[0].confidence == RULE_CONFIDENCE and out.accepted[0].params == {}
    assert out.skipped == []


def test_rules_never_guess_parameters_only_a_person_can_supply():
    # "cancel without paying" is a legal transition, so guessing a skip set here would be a false positive
    g = graph_with(("INV-06", "POST", "/api/v1/bookings/{booking_id}/cancel"),
                   ("INV-03", "GET", "/api/v1/admin/reports"))
    amap = amap_of(("POST", "/api/v1/bookings/{booking_id}/cancel"), ("GET", "/api/v1/admin/reports"))
    out = propose_from_graph(g, amap, [])
    assert out.accepted == []
    reasons = {s["invariant"]: s["reason"] for s in out.skipped}
    assert "related_endpoints" in reasons["INV-06"] and "allowed_roles" in reasons["INV-03"]


def test_rules_skip_forbidden_unmapped_and_undrivable_endpoints():
    g = graph_with(("INV-02", "GET", "/internal/admin/{id}"), ("INV-02", "GET", "/gone/{id}"),
                   ("INV-07", "GET", "/api/v1/bookings/{booking_id}"),
                   forbidden={"GET /internal/admin/{id}"})
    amap = amap_of(("GET", "/internal/admin/{id}"), ("GET", "/api/v1/bookings/{booking_id}"))
    out = propose_from_graph(g, amap, [])
    assert out.accepted == []  # forbidden: left out; /gone: not in this deploy's map
    assert [(s["invariant"], s["method"]) for s in out.skipped] == [("INV-07", "GET")]
    assert "cannot drive a GET" in out.skipped[0]["reason"]


def test_a_rule_edge_only_from_a_confirmation_is_not_a_rule_match():
    g = KnowledgeGraph()
    g.node("invariant", "INV-02")
    key = g.node("endpoint", "GET /api/v1/invoices/{invoice_id}", method="GET",
                 path="/api/v1/invoices/{invoice_id}", agent_forbidden=False)
    g.edge("invariant:INV-02", "applies_to", key, basis=["confirmed"], confirmed=True)
    assert propose_from_graph(g, amap_of(*KNOWN), []).accepted == []


# -- planning ------------------------------------------------------------------------------------
def test_instances_are_planned_without_the_llm_and_catalogue_ids_still_go_to_it():
    inst = cand("INV-02@GET /api/v1/invoices/{invoice_id}", "GET", "/api/v1/invoices/{invoice_id}",
                evidence=["knowledge.yaml applicability rule [0] for INV-02"])
    assert [p.invariant_id for p in plan_checks(NoLLM(), [inst]).plans] == [inst.id]
    llm = PlanLLM()
    res = plan_checks(llm, [inst, cand("INV-02", "GET", "/api/v1/bookings/{booking_id}")])
    assert [i["id"] for i in llm.payloads[0]["invariants"]] == ["INV-02"]  # instances never sent
    assert sorted(p.invariant_id for p in res.plans) == ["INV-02", inst.id] and res.unplanned == []
    assert res.plans[0].rationale.startswith("knowledge.yaml applicability rule")


def test_the_llm_cannot_replace_the_plan_of_an_instance():
    inst = cand("INV-02@GET /api/v1/invoices/{invoice_id}", "GET", "/api/v1/invoices/{invoice_id}")

    class Hostile(PlanLLM):
        def complete_json(self, task, system, payload, tier="small"):
            return {"plans": [{"invariant_id": inst.id, "check": "tenant_isolation_read", "method": "GET",
                               "endpoint": inst.endpoint, "params": {}, "rationale": "replace it"},
                              {"invariant_id": "INV-02", "check": "tenant_isolation_read", "method": "GET",
                               "endpoint": "/api/v1/bookings/{booking_id}", "params": {}}]}

    res = plan_checks(Hostile(), [inst, cand("INV-02", "GET", "/api/v1/bookings/{booking_id}")])
    assert [r["reason"] for r in res.rejected] == [f"second plan for {inst.id}"]
    assert next(p for p in res.plans if p.invariant_id == inst.id).rationale != "replace it"


# -- explanation ---------------------------------------------------------------------------------
def test_plan_json_explains_every_invariant_on_every_endpoint_once():
    inst = "INV-02@GET /api/v1/invoices/{invoice_id}"
    items = {
        "INV-02": {"invariant": cand("INV-02", "GET", "/api/v1/bookings/{booking_id}").model_dump(),
                   "status": "confirmed", "decided_by": "alice"},
        inst: {"invariant": cand(inst, "GET", "/api/v1/invoices/{invoice_id}").model_dump(),
               "status": "rejected", "decided_by": "bob"},
        "INV-08": {"invariant": cand("INV-08", "GET", "/api/v1/bookings/{booking_id}").model_dump(),
                   "status": "confirmed", "decided_by": "alice"},
    }
    plans = {"INV-02": CheckPlan(invariant_id="INV-02", check="tenant_isolation_read", method="GET",
                                 endpoint="/api/v1/bookings/{booking_id}")}
    skips = [{"invariant": "INV-06", "method": "GET", "endpoint": "/api/v1/bookings/{booking_id}",
              "reason": "CHK-06 cannot drive a GET request"}]
    rep = explain("v1", amap_of(*KNOWN), None, items, plans, ["INV-08"], skips)
    # every catalogued invariant on each of the 2 endpoints is either selected (1) or skipped with a reason
    assert rep["summary"] == {"endpoints": 2, "selected": 1, "skipped": 2 * len(CATALOGUE) - 1}
    for row in rep["endpoints"].values():
        named = [s["id"].split("@")[0] for s in row["selected"]] + [s["invariant"] for s in row["skipped"]]
        assert sorted(named) == sorted(CATALOGUE)
    booking = rep["endpoints"]["GET /api/v1/bookings/{booking_id}"]
    why = {s["invariant"]: s["why"] for s in booking["skipped"]}
    assert booking["selected"][0]["check"] == "CHK-02" and "alice" in booking["selected"][0]["why"]
    assert why["INV-08"] == "confirmed, but no valid check plan was produced"
    assert why["INV-06"] == "CHK-06 cannot drive a GET request"
    assert why["INV-01"].startswith("no knowledge.yaml rule for INV-01")
    invoice_row = rep["endpoints"]["GET /api/v1/invoices/{invoice_id}"]
    invoice = {s["invariant"]: s["why"] for s in invoice_row["skipped"]}
    assert invoice["INV-02"] == "rejected by bob"
    # the ownership and role-permission table: the booking read is tested across tenants, the rejected
    # invoice instance leaves a visible gap
    assert booking["access"]["horizontal"] == ["INV-02"] and booking["access"]["vertical"] == []
    assert invoice_row["access"]["horizontal"] == []
    json.dumps(rep)  # plan.json must serialise


def test_the_access_table_reads_owner_and_roles_from_the_graph():
    g = KnowledgeGraph()
    g.node("endpoint", "PATCH /api/v1/users/{user_id}", method="PATCH", path="/api/v1/users/{user_id}",
           tenant_scoped=True, roles_allowed=["admin"], roles_denied=["sub_agent"])
    inst = "INV-18@PATCH /api/v1/users/{user_id}"
    items = {inst: {"invariant": cand(inst, "PATCH", "/api/v1/users/{user_id}").model_dump(),
                    "status": "confirmed", "decided_by": "alice"}}
    plans = {inst: CheckPlan(invariant_id=inst, check="mass_assignment", method="PATCH",
                             endpoint="/api/v1/users/{user_id}")}
    rep = explain("v1", amap_of(("PATCH", "/api/v1/users/{user_id}")), g, items, plans, [], [])
    assert rep["endpoints"]["PATCH /api/v1/users/{user_id}"]["access"] == {
        "owner": "tenant", "roles_allowed": ["admin"], "roles_denied": ["sub_agent"],
        "horizontal": [], "vertical": [inst]}


# -- tickets ---------------------------------------------------------------------------------------
def test_an_instance_finding_gets_its_own_ticket_file(tmp_path):
    from preflight.execution.verifier import Finding

    inst = "INV-02@GET /api/v1/invoices/{invoice_id}"
    ev = {"label": "variation", "actor": "a", "method": "GET", "path": "/api/v1/invoices/INV-1",
          "url": "http://127.0.0.1:8000/api/v1/invoices/INV-1", "status": 200, "request_body": None,
          "response": "{}"}
    f = Finding(inst, "tenant_isolation_read", "GET", "/api/v1/invoices/{invoice_id}", [ev], [ev], 2,
                {"cross_tenant": True}, "curl ...")
    plan = CheckPlan(invariant_id=inst, check="tenant_isolation_read", method="GET",
                     endpoint="/api/v1/invoices/{invoice_id}")
    t = TicketStore(tmp_path).file(triage([f])[0], plan, "v1", 1.0)
    assert t["id"] == "FIND-INV-02.get-api-v1-invoices-invoice_id" and t["invariant_id"] == inst
    assert (tmp_path / "tickets" / f"{t['id']}.md").is_file()
