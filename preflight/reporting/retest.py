"""Retest: re-run a ticket's stored reproduction after a fix deploy and update its status."""

from __future__ import annotations

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.checks import REGISTRY
from preflight.execution.client import Inconclusive
from preflight.execution.oracle import CheckContext
from preflight.execution.plan_scope import plan_approval
from preflight.execution.verifier import error_reason
from preflight.safety.killswitch import KillSwitchEngaged

from .tickets import TicketStore


def retest_ticket(ctx: CheckContext, store: TicketStore, ticket_id: str, version: str) -> str:
    """Return "resolved", "reopened", "inconclusive" or "error" and record it in the ticket history.
    Only "resolved" closes a ticket: an error or an inconclusive retest leaves it open."""
    plan = CheckPlan.model_validate(store.get(ticket_id)["plan"])
    try:
        with plan_approval(ctx, plan, trials=1):
            res = REGISTRY[plan.check](ctx, plan, True)
    except Inconclusive as exc:
        store.add_history(ticket_id, "retest inconclusive", f"{version}: {exc}")
        return "inconclusive"
    except KillSwitchEngaged:
        raise
    except Exception as exc:  # a bug in the check must not end the retest of the other tickets
        store.add_history(ticket_id, "retest error", f"{version}: {error_reason(exc)}")
        return "error"
    if res.control_ok is False:
        store.add_history(ticket_id, "retest inconclusive",
                          f"{version}: the normal flow failed, so the control did not pass")
        return "inconclusive"
    if res.violated:
        store.add_history(ticket_id, "reopened", f"still violated on {version}", status="Reopened")
        return "reopened"
    why = f" ({res.note})" if res.note else ""  # e.g. where a chained check was stopped
    store.add_history(ticket_id, "resolved",
                      f"invariant holds on {version}; normal flow still passes{why}", status="Resolved")
    return "resolved"
