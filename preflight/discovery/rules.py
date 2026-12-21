"""Rule-based proposals: a catalogued invariant on every endpoint the knowledge graph says it applies to.

The graph's ``applies_to`` edges come from the team-authored rules in ``knowledge.yaml``. This turns
each rule match that the LLM proposal did not already cover into an instance such as
``INV-02@GET /api/v1/invoices/{invoice_id}``, with no LLM involved, so a new endpoint gets checks on the
deploy it appears. Instances are proposals: a person still confirms them in the rulebook.

A check whose parameters carry meaning the graph cannot supply (``needs_human`` in the registry, e.g.
which prior step is required) is never instantiated here; the match is reported as skipped with that
reason instead of guessing, because a wrong guess is a false positive. The one exception is a parameter
the team wrote down: a workflow step's ``requires:`` in knowledge.yaml names the prior steps it needs.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from preflight.execution.registry import check_for
from preflight.knowledge.graph import KnowledgeGraph

from .invariant_schema import CATALOGUE, InvariantCandidate, base_id, instance_id
from .invariants import validate_candidate

RULE_CONFIDENCE = 0.8
# Kinds proposed only for endpoints released after the first deploy seen (never on the first deploy, where
# every endpoint is new). They stay proposed on later deploys, so a release that drops the login check of
# such an endpoint is caught by the sweep. The anonymous call is issue 5's new-endpoint test.
NEW_ENDPOINTS_ONLY = frozenset({"anonymous_access"})


@dataclass
class RuleProposal:
    accepted: list[InvariantCandidate] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)  # {invariant, method, endpoint, reason}


def propose_from_graph(graph: KnowledgeGraph, amap: dict[str, Any],
                       taken: Iterable[InvariantCandidate]) -> RuleProposal:
    known = {(e["method"], e["path"]) for e in amap["endpoints"]}
    covered = {(base_id(c.id), c.method, c.endpoint) for c in taken}
    out = RuleProposal()
    first = graph.deployments[0]["version"] if graph.deployments else None
    for inv, (kind, statement) in sorted(CATALOGUE.items()):
        spec = check_for(kind)
        for dst, attrs in graph.out(f"invariant:{inv}", "applies_to"):
            node = graph.nodes.get(dst, {})
            method, path = node.get("method"), node.get("path")
            if ("rule" not in attrs.get("basis", []) or (method, path) not in known
                    or node.get("agent_forbidden") or (inv, method, path) in covered):
                continue
            if kind in NEW_ENDPOINTS_ONLY and node.get("first_seen") in (None, first):
                continue  # the new-endpoint test: only endpoints released after the first deploy
            where = {"invariant": inv, "method": str(method), "endpoint": str(path)}
            if method not in spec.methods:
                out.skipped.append({**where, "reason": f"{spec.id} cannot drive a {method} request"})
                continue
            params = supplied(graph, kind, dst, known)
            if missing := [p for p in spec.needs_human if p not in params]:
                out.skipped.append({**where, "reason": (
                    f"{spec.id} needs {', '.join(missing)}, which the knowledge graph cannot "
                    "supply; a person or the LLM has to propose it")})
                continue
            evidence = [f"knowledge.yaml applicability rule {attrs.get('selectors', [])} for {inv}"]
            if params:
                evidence.append(f"parameters from knowledge.yaml workflow prerequisites: {params}")
            raw = {"id": instance_id(inv, method, path), "kind": kind, "statement": statement,
                   "method": method, "endpoint": path, "params": params, "confidence": RULE_CONFIDENCE,
                   "evidence": evidence}
            try:
                out.accepted.append(validate_candidate(raw, known))
            except ValueError as exc:  # a rule match that does not validate is reported, never run
                out.skipped.append({**where, "reason": f"invalid: {exc}"})
    return out


def supplied(graph: KnowledgeGraph, kind: str, endpoint: str, known: set[tuple[str, str]]) -> dict[str, Any]:
    """Parameters the graph CAN supply because the team wrote them down, not because they were inferred.

    valid_transitions: the endpoints of the steps a workflow step ``requires:`` in knowledge.yaml
    (ticket requires pay). Nothing for any other kind."""
    if kind != "valid_transitions":
        return {}
    required: set[str] = set()
    for step, _ in graph.into(endpoint, "maps_to"):
        for req in graph.nodes.get(step, {}).get("requires", []):
            for dst, _ in graph.out(f"step:{req}", "maps_to"):
                node = graph.nodes.get(dst, {})
                if (node.get("method"), node.get("path")) in known and node.get("method") == "POST":
                    required.add(str(node["path"]))
    return {"related_endpoints": sorted(required)} if required else {}
