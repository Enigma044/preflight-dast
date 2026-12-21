"""The verifier: the only place a finding is declared.

Outcomes:

* ``confirmed``: (1) the variation violated the invariant in a first trial, (2) the normal flow in that
  trial behaved correctly (the negative control), and (3) a second, independent trial violated it again.
  Only a confirmed outcome becomes a finding and a ticket.
* ``rejected``: the invariant held. The suspected vulnerability is not there.
* ``inconclusive``: no verdict either way: the control failed, the violation did not reproduce, or the
  check could not run. Never a finding, and never counted as clean.
* ``blocked_by_policy``: a safety rule stopped the check (approval denied or not given, out of scope,
  refused by policy, or the kill switch). Never a finding, and never counted as clean.
* ``error``: a bug inside the check, for that check only: the run moves on to the next one.

Only the kill switch stops the run from inside a check.
"""

from __future__ import annotations

import contextlib
import json
import shlex
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from preflight.discovery.invariant_schema import CheckPlan
from preflight.safety.killswitch import KillSwitchEngaged

from .checks import REGISTRY
from .client import Blocked, Inconclusive
from .oracle import CheckContext, CheckResult
from .plan_scope import plan_approval
from .repro import record_steps

REPRODUCTIONS = 2


@dataclass
class Finding:
    invariant_id: str
    kind: str
    method: str
    endpoint: str
    proof: list[dict[str, Any]]
    control: list[dict[str, Any]]
    reproduced: int
    impact: dict[str, Any]
    curl: str
    detected_at: float = field(default_factory=time.time)
    cause: str = ""  # the independent cause this finding proves ("": the check proves one cause)
    causes: list[str] = field(default_factory=lambda: [""])  # every cause confirmed in both trials
    repro: list[dict[str, Any]] = field(default_factory=list)  # the second trial's requests, secrets replaced

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class Verdict:
    invariant_id: str
    status: str  # confirmed | rejected | inconclusive | blocked_by_policy | error
    reason: str
    finding: Finding | None = None
    trials: int = 0


def curl_repro(ex_evidence: dict[str, Any]) -> str:
    """A curl command for the variation request. Every literal is shell-quoted; the token stays a
    ``$TOKEN`` placeholder inside double quotes so the shell expands it (secrets are never stored)."""
    parts = ["curl", "-s", "-X", ex_evidence["method"], shlex.quote(ex_evidence["url"])]
    if ex_evidence["actor"] and "without credentials" not in ex_evidence["label"]:
        parts += ["-H", '"Authorization: Bearer ${TOKEN}"']
    if ex_evidence["request_body"] is not None:
        parts += ["-H", shlex.quote("Content-Type: application/json"),
                  "-d", shlex.quote(json.dumps(ex_evidence["request_body"]))]
    return " ".join(parts)


@contextlib.contextmanager
def _recorded(ctx: CheckContext | None) -> Iterator[list]:
    """Record the calls made inside for the reproduction script (nothing when there is no live client)."""
    client = getattr(ctx, "client", None)
    if client is None or not hasattr(client, "transcript"):
        yield []
        return
    client.transcript = log = []
    try:
        yield log
    finally:
        client.transcript = None


def error_reason(exc: Exception) -> str:
    return f"check error: {type(exc).__name__}: {exc}"[:300]


def verify(ctx: CheckContext, plan: CheckPlan) -> Verdict:
    check = REGISTRY[plan.check]
    try:
        with plan_approval(ctx, plan, trials=REPRODUCTIONS):
            first = check(ctx, plan, True)
            if first.control_ok is False:
                return Verdict(plan.invariant_id, "inconclusive",
                               "the normal flow did not behave correctly, so the control failed", trials=1)
            if not first.violated:
                return Verdict(plan.invariant_id, "rejected", "the invariant held", trials=1)
            with _recorded(ctx) as log:  # the trial without the control is the shorter one to replay
                again: CheckResult = check(ctx, plan, False)
    except Blocked as exc:
        return Verdict(plan.invariant_id, "blocked_by_policy", str(exc))
    except Inconclusive as exc:
        return Verdict(plan.invariant_id, "inconclusive", str(exc))
    except KillSwitchEngaged:
        raise
    except Exception as exc:  # a bug in one check must not end the deploy cycle
        return Verdict(plan.invariant_id, "error", error_reason(exc))
    if not again.violated:
        return Verdict(plan.invariant_id, "inconclusive",
                       "violated once but did not reproduce on the second trial", trials=2)
    if not first.proof or not again.proof:
        return Verdict(plan.invariant_id, "inconclusive",
                       "the check reported a violation but recorded no evidence of it", trials=2)
    # A check can prove several independent causes at once (INV-08). A cause counts only if both trials
    # showed it, so every cause that becomes a finding was reproduced twice.
    both = {e.cause for e in first.proof} & {e.cause for e in again.proof}
    if not both:
        return Verdict(plan.invariant_id, "inconclusive",
                       "the two trials violated it in different ways: no cause reproduced", trials=2)
    variation = [e for e in first.proof if e.cause in both][-1].evidence()
    finding = Finding(
        plan.invariant_id, plan.check, plan.method, plan.endpoint,
        # every violating request of both trials, for the causes both trials showed
        proof=[e.evidence() for e in first.proof + again.proof if e.cause in both],
        control=[e.evidence() for e in first.control], reproduced=REPRODUCTIONS,
        impact=first.impact, curl=curl_repro(variation), causes=sorted(both), repro=record_steps(log))
    return Verdict(plan.invariant_id, "confirmed", "violated twice; control passed", finding, 2)
