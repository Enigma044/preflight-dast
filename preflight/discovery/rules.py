"""Rule-based proposals: a catalogued invariant on every endpoint the knowledge graph says it applies to.

The graph's ``applies_to`` edges come from the team-authored rules in ``knowledge.yaml``. This turns
each rule match that the LLM proposal did not already cover into an instance such as
``INV-02@GET /api/v1/invoices/{invoice_id}``, with no LLM involved, so a new endpoint gets checks on the
deploy it appears. Instances are proposals: a person still confirms them in the rulebook.

A check whose parameters carry meaning the graph cannot supply (``needs_human`` in the registry, e.g.
which prior step is required) is never instantiated here; the match is reported as skipped with that
reason instead of guessing, because a wrong guess is a false positive.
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


@dataclass
class RuleProposal:
    accepted: list[InvariantCandidate] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)  # {invariant, method, endpoint, reason}


def propose_from_graph(graph: KnowledgeGraph, amap: dict[str, Any],
                       taken: Iterable[InvariantCandidate]) -> RuleProposal:
    known = {(e["method"], e["path"]) for e in amap["endpoints"]}
    covered = {(base_id(c.id), c.method, c.endpoint) for c in taken}
    out = RuleProposal()
    for inv, (kind, statement) in sorted(CATALOGUE.items()):
        spec = check_for(kind)
        for dst, attrs in graph.out(f"invariant:{inv}", "applies_to"):
            node = graph.nodes.get(dst, {})
            method, path = node.get("method"), node.get("path")
            if ("rule" not in attrs.get("basis", []) or (method, path) not in known
                    or node.get("agent_forbidden") or (inv, method, path) in covered):
                continue
            where = {"invariant": inv, "method": str(method), "endpoint": str(path)}
            if method not in spec.methods:
                out.skipped.append({**where, "reason": f"{spec.id} cannot drive a {method} request"})
                continue
            if spec.needs_human:
                out.skipped.append({**where, "reason": (
                    f"{spec.id} needs {', '.join(spec.needs_human)}, which the knowledge graph cannot "
                    "supply; a person or the LLM has to propose it")})
                continue
            raw = {"id": instance_id(inv, method, path), "kind": kind, "statement": statement,
                   "method": method, "endpoint": path, "params": {}, "confidence": RULE_CONFIDENCE,
                   "evidence": [f"knowledge.yaml applicability rule {attrs.get('selectors', [])} for {inv}"]}
            try:
                out.accepted.append(validate_candidate(raw, known))
            except ValueError as exc:  # a rule match that does not validate is reported, never run
                out.skipped.append({**where, "reason": f"invalid: {exc}"})
    return out
