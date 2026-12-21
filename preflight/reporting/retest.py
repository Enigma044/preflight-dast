"""Retest: re-run the stored reproduction of open tickets after a deploy and record the outcome.

Tickets that share a check plan (INV-08's two causes) are retested by one run, and each is judged on its
own cause: the run can still show one cause and no longer the other. Outcomes: ``resolved``,
``still_vulnerable``, ``inconclusive``, ``blocked_by_policy`` or ``error``. Only ``resolved`` closes a
ticket; it records the time to fix (first seen to resolved) and the time to retest (deploy to verdict).
"""

from __future__ import annotations

import json
from typing import Any

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.checks import REGISTRY
from preflight.execution.client import Blocked, Inconclusive
from preflight.execution.oracle import CheckContext, CheckResult
from preflight.execution.plan_scope import plan_approval
from preflight.execution.verifier import error_reason
from preflight.safety.killswitch import KillSwitchEngaged

from .tickets import TicketStore


def _run(ctx: CheckContext, plan: CheckPlan, version: str) -> tuple[str, str, CheckResult | None]:
    try:
        with plan_approval(ctx, plan, trials=1):
            return "ran", "", REGISTRY[plan.check](ctx, plan, True)
    except Blocked as exc:
        return "blocked_by_policy", f"{version}: {exc}", None
    except Inconclusive as exc:
        return "inconclusive", f"{version}: {exc}", None
    except KillSwitchEngaged:
        raise
    except Exception as exc:  # a bug in the check must not end the retest of the other tickets
        return "error", f"{version}: {error_reason(exc)}", None


def _judge(t: dict[str, Any], res: CheckResult, version: str) -> tuple[str, str]:
    if res.control_ok is False:
        return "inconclusive", f"{version}: the normal flow failed, so the control did not pass"
    cause = t.get("cause", "")
    if res.violated and (not cause or any(ex.cause == cause for ex in res.proof)):
        return "still_vulnerable", f"still violated on {version}"
    if res.violated:
        return "resolved", f"the {cause} cause no longer shows on {version} (the check still finds another)"
    why = f" ({res.note})" if res.note else ""  # e.g. where a chained check was stopped
    return "resolved", f"invariant holds on {version}; normal flow still passes{why}"


def retest_tickets(ctx: CheckContext, store: TicketStore, ticket_ids: list[str], version: str,
                   deployed_at: float | None = None) -> dict[str, str]:
    """Retest each ticket once per distinct plan; return the outcome per ticket id."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for tid in ticket_ids:
        t = {"id": tid, **store.get(tid)}
        groups.setdefault(json.dumps(t["plan"], sort_keys=True), []).append(t)
    out: dict[str, str] = {}
    for tickets in groups.values():
        kind, detail, res = _run(ctx, CheckPlan.model_validate(tickets[0]["plan"]), version)
        for t in tickets:
            outcome, why = _judge(t, res, version) if res is not None else (kind, detail)
            store.record_retest(t["id"], version, outcome, why, deployed_at)
            out[t["id"]] = outcome
    return out


def retest_ticket(ctx: CheckContext, store: TicketStore, ticket_id: str, version: str) -> str:
    return retest_tickets(ctx, store, [ticket_id], version)[ticket_id]
