"""The check registry: what each check needs, sends and proves.

Ids are kept apart on purpose:

- a **class** is the vulnerability family (``access_control``, ``business_logic``, ``data_exposure``);
- an **invariant** is a catalogued rule (``INV-02``) and an **instance** is that rule on one endpoint
  (``INV-02@GET /api/v1/invoices/{invoice_id}``);
- a **check** (``CHK-02``) is the code that tests an invariant kind; one check may serve several
  invariants, and one invariant may later gain several checks;
- a **variation** (``CHK-02.v1``) is one controlled change a check makes to the normal flow;
- a **finding** is a verified violation of one instance (ticket ``FIND-<instance>``).

``needs_human`` lists the parameters whose meaning cannot be read from the knowledge graph (which prior
step is required, which roles are allowed). The rule-based proposer never guesses them: an instance of
such a check on a new endpoint is left for a person or the LLM to propose with those parameters.
``tests/test_check_registry.py`` fails the build if a catalogued invariant has no check or a check
cannot be reached from the planner.

``replays`` and ``target_sends`` say how often one verification (a trial with the control, then a trial
without it) replays the recorded journey up to the step under test and sends that step. The plan approval
budget is derived from them (``plan_scope.py``), never from the LLM or the target.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from preflight.discovery.invariant_schema import CATALOGUE, CheckPlan

from .checks import (
    inv01_refund_bound,
    inv02_tenant_isolation,
    inv03_role_boundary,
    inv04_price_integrity,
    inv05_no_double_refund,
    inv06_valid_transitions,
    inv07_ownership_modify,
    inv08_no_sensitive_exposure,
)
from .oracle import CheckContext, CheckResult

CheckFn = Callable[[CheckContext, CheckPlan, bool], CheckResult]


@dataclass(frozen=True)
class CheckSpec:
    id: str
    kind: str  # the invariant kind this check tests (CheckPlan.check)
    vuln_class: str
    invariants: tuple[str, ...]
    methods: frozenset[str]  # methods of the endpoint under test this check can drive
    prerequisites: tuple[str, ...]
    baseline: str  # what the normal flow (the control) must show
    variations: dict[str, str]
    oracle: str  # what counts as a violation
    evidence: tuple[str, ...]  # what a finding carries
    risk: str  # read | state_change | money
    needs_human: tuple[str, ...]
    run: CheckFn
    replays: tuple[int, int] = (0, 0)  # journey replays: (trial with the control, trial without it)
    target_sends: tuple[int, int] = (2, 1)  # requests to the endpoint under test, per trial


_SPECS = [
    CheckSpec(
        "CHK-01", "refund_bound", "business_logic", ("INV-01",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "the request body has a numeric amount"),
        "a refund equal to the amount paid succeeds",
        {"CHK-01.v1": "refund twice the amount paid"},
        "the larger refund is accepted", ("control request", "violating request", "money delta"),
        "money", (), inv01_refund_bound,
        replays=(2, 1), target_sends=(2, 1)),
    CheckSpec(
        "CHK-02", "tenant_isolation_read", "access_control", ("INV-02",), frozenset({"GET"}),
        ("a path parameter", "responses carry tenant_id", "two tenants with an admin each"),
        "a session reads a resource of its own tenant",
        {"CHK-02.v1": "a session of tenant A reads a resource of tenant B"},
        "the response is 2xx and carries tenant B's tenant_id",
        ("control read", "cross-tenant read"), "read", (), inv02_tenant_isolation),
    CheckSpec(
        "CHK-03", "role_boundary", "access_control", ("INV-03",),
        frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"}),
        ("an account with an allowed role", "a lower-privilege account in the same tenant"),
        "an allowed role performs the action",
        {"CHK-03.v1": "the same request from a lower-privilege role"},
        "the lower-privilege request is accepted", ("control request", "violating request"),
        "read", ("allowed_roles",), inv03_role_boundary),
    CheckSpec(
        "CHK-04", "price_integrity", "business_logic", ("INV-04",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "the server quoted a price earlier in the flow"),
        "paying the quoted amount succeeds and charges the quote",
        {"CHK-04.v1": "send half the quoted amount"},
        "the request is accepted and charges less than the quote",
        ("control request", "violating request", "money delta"), "money", (), inv04_price_integrity,
        replays=(2, 1), target_sends=(2, 1)),
    CheckSpec(
        "CHK-05", "no_double_refund", "business_logic", ("INV-05",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "the request body has a numeric amount"),
        "the first refund succeeds",
        {"CHK-05.v1": "send the same refund again"},
        "the second refund is accepted", ("first refund", "repeated refund", "money delta"),
        "money", (), inv05_no_double_refund,
        replays=(1, 1), target_sends=(2, 2)),
    CheckSpec(
        "CHK-06", "valid_transitions", "business_logic", ("INV-06",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "the prerequisite steps to skip are named"),
        "the step succeeds after its prerequisites",
        {"CHK-06.v1": "run the step with the named prerequisite steps skipped"},
        "the step is accepted without its prerequisites", ("control request", "violating request"),
        "money", ("related_endpoints",), inv06_valid_transitions,
        replays=(2, 1), target_sends=(2, 1)),
    CheckSpec(
        "CHK-07", "ownership_modify", "access_control", ("INV-07",),
        frozenset({"POST", "PUT", "PATCH", "DELETE"}),
        ("a recorded journey reaches this step", "an agent account in another agency"),
        "the owning agency performs the change",
        {"CHK-07.v1": "an agent of another agency sends the same change"},
        "the other agency's request is accepted", ("control request", "violating request"),
        "state_change", (), inv07_ownership_modify,
        replays=(2, 1), target_sends=(2, 1)),
    CheckSpec(
        "CHK-08", "no_sensitive_exposure", "data_exposure", ("INV-08",), frozenset({"GET"}),
        ("an admin and an agent account in one tenant", "the sensitive-field list"),
        "the owner's read returns no sensitive field",
        {"CHK-08.v1": "a lower-privilege role reads the same kind of resource",
         "CHK-08.v2": "related internal routes requested with no credentials"},
        "a response carries a sensitive field unmasked", ("control read", "each exposing response"),
        "read", (), inv08_no_sensitive_exposure),
]

CHECKS: dict[str, CheckSpec] = {s.id: s for s in _SPECS}
BY_KIND: dict[str, CheckSpec] = {s.kind: s for s in _SPECS}


def check_for(kind: str) -> CheckSpec:
    return BY_KIND[kind]


def checks_for_invariant(inv: str) -> list[CheckSpec]:
    return [s for s in _SPECS if inv in s.invariants]


assert set(BY_KIND) == {kind for kind, _ in CATALOGUE.values()}, "every invariant kind needs a check"
