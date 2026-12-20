"""Why each check runs or not: for every mapped endpoint and every catalogued invariant, one line.

Written to ``out/plan.json`` on each deploy so a reviewer can see what was selected and why, and what
was skipped and why, without reading code.
"""

from __future__ import annotations

from typing import Any

from preflight.discovery.invariant_schema import CATALOGUE, CheckPlan, base_id
from preflight.execution.registry import check_for
from preflight.knowledge.graph import KnowledgeGraph


def explain(version: str, amap: dict[str, Any], graph: KnowledgeGraph | None, items: dict[str, Any],
            plans: dict[str, CheckPlan], unplanned: list[str], rule_skips: list[dict[str, str]],
            ) -> dict[str, Any]:
    """``items`` is the rulebook's ``items``; ``plans`` maps instance id to its accepted plan."""
    by_place: dict[tuple[str, str, str], tuple[str, dict[str, Any]]] = {}
    for iid, item in items.items():
        inv = item["invariant"]
        by_place[(base_id(iid), inv["method"], inv["endpoint"])] = (iid, item)
    skip_reason = {(s["invariant"], s["method"], s["endpoint"]): s["reason"] for s in rule_skips}
    endpoints: dict[str, dict[str, list[dict[str, str]]]] = {}
    selected = skipped = 0
    for ep in sorted(amap["endpoints"], key=lambda e: (e["path"], e["method"])):
        method, path = ep["method"], ep["path"]
        node = graph.nodes.get(f"endpoint:{method} {path}", {}) if graph else {}
        row: dict[str, list[dict[str, str]]] = {"selected": [], "skipped": []}
        for inv, (kind, _) in sorted(CATALOGUE.items()):
            check = check_for(kind).id
            iid, item = by_place.get((inv, method, path), (None, None))
            if iid is not None and item is not None and iid in plans:
                source = ("knowledge.yaml rule" if "@" in iid else "proposal")
                row["selected"].append({"id": iid, "check": check, "why": (
                    f"{source}, confirmed by {item['decided_by']}: {plans[iid].rationale or kind}")})
                continue
            if node.get("agent_forbidden"):
                why = "the endpoint is forbidden to the agent by policy"
            elif item is not None and item["status"] == "rejected":
                why = f"rejected by {item['decided_by']}"
            elif item is not None and item["status"] == "proposed":
                why = "proposed, not confirmed by a person"
            elif iid is not None and iid in unplanned:
                why = "confirmed, but no valid check plan was produced"
            elif (inv, method, path) in skip_reason:
                why = skip_reason[(inv, method, path)]
            else:
                why = (f"no knowledge.yaml rule for {inv} ({kind}) matches this endpoint and no proposal "
                       "named it")
            row["skipped"].append({"invariant": inv, "check": check, "why": why})
        row["access"] = _access(node, row["selected"])
        selected += len(row["selected"])
        skipped += len(row["skipped"])
        endpoints[f"{method} {path}"] = row
    return {"version": version, "summary": {"endpoints": len(endpoints), "selected": selected,
                                            "skipped": skipped}, "endpoints": endpoints}


# Which kinds test which direction of access control.
HORIZONTAL = {"tenant_isolation_read", "ownership_modify"}  # same role, another tenant
VERTICAL = {"role_boundary", "mass_assignment"}  # a lower role, a privileged action


def _access(node: dict[str, Any], selected: list[dict[str, str]]) -> dict[str, Any]:
    """The endpoint's row of the ownership and role-permission table: who owns what it returns, which
    roles were seen allowed or denied (from the journeys, crawl and logs in the knowledge graph), and which
    selected checks test horizontal and vertical access on it. An empty list is a gap, shown as one."""
    kinds = {s["id"]: CATALOGUE[base_id(s["id"])][0] for s in selected}
    return {"owner": "tenant" if node.get("tenant_scoped") else None,
            "roles_allowed": node.get("roles_allowed", []), "roles_denied": node.get("roles_denied", []),
            "horizontal": sorted(i for i, k in kinds.items() if k in HORIZONTAL),
            "vertical": sorted(i for i, k in kinds.items() if k in VERTICAL)}
