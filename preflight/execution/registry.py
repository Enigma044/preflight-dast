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
    inv17_legacy_version_parity,
    inv18_mass_assignment,
    inv19_client_price_override,
    inv20_client_markup_override,
    inv21_quantity_bounds,
    inv22_single_use_discount,
    inv23_rebook_consistency,
    inv24_balance_floor,
    inv25_concurrent_refund,
)
from .identity_checks import (
    inv09_recovery_binding,
    inv10_identity_change_proof,
    inv11_session_revocation,
    inv26_login_hardening,
    inv27_session_rotation,
    inv28_reset_token_strength,
    inv29_reset_token_expiry,
    inv30_account_takeover,
)
from .oracle import CheckContext, CheckResult
from .surface_checks import (
    inv12_sql_injection,
    inv13_ssrf,
    inv14_unsigned_webhook,
    inv15_file_access,
    inv16_error_leak,
    inv31_rate_limit,
    inv32_anonymous_access,
    inv33_open_redirect,
    inv34_unsigned_token,
    inv35_template_injection,
)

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
        {"CHK-06.v1": "run the step with one named prerequisite step left out, each in turn"},
        "the step is accepted without its prerequisites", ("control request", "violating request"),
        "money", ("related_endpoints",), inv06_valid_transitions,
        replays=(2, 1), target_sends=(2, 1)),  # for one prerequisite; plan_scope scales it per plan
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
    CheckSpec(
        "CHK-18", "mass_assignment", "access_control", ("INV-18",), frozenset({"PATCH", "PUT"}),
        ("a user-record path parameter", "a lowest-role account and a top-role account in one tenant"),
        "the user edits a harmless field of their own record and keeps their role",
        {"CHK-18.v1": "the same edit setting their own role to the top role"},
        "the stored role is the top role (it is restored by the top-role account at once)",
        ("control request", "violating request", "restore result"), "state_change", (),
        inv18_mass_assignment, target_sends=(3, 2)),  # control, variation, restore
    CheckSpec(
        "CHK-19", "client_price_override", "business_logic", ("INV-19",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "an earlier step quoted the price"),
        "the stored total equals the server's quote",
        {"CHK-19.v1": "add a client total (half the quote), one candidate field per request"},
        "the stored total is below the quote", ("control request", "violating request", "money delta"),
        "money", (), inv19_client_price_override, replays=(5, 4), target_sends=(5, 4)),
    CheckSpec(
        "CHK-20", "client_markup_override", "business_logic", ("INV-20",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "an earlier step quoted the price"),
        "the stored total equals the server's quote",
        {"CHK-20.v1": "add a client markup of 0, one candidate field per request"},
        "the stored total is below the quote", ("control request", "violating request", "money delta"),
        "money", (), inv20_client_markup_override, replays=(5, 4), target_sends=(5, 4)),
    CheckSpec(
        "CHK-21", "quantity_bounds", "business_logic", ("INV-21",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "an integer quantity in the body",
         "a price in the response"),
        "the recorded quantities give a positive price",
        {"CHK-21.v1": "one quantity set to 0, then to -1"},
        "the request is accepted with a price of zero or less", ("control request", "violating request"),
        "money", (), inv21_quantity_bounds, replays=(5, 4), target_sends=(5, 4)),
    CheckSpec(
        "CHK-22", "single_use_discount", "business_logic", ("INV-22",), frozenset({"POST"}),
        ("a recorded journey applies a discount", "a price in the discount response"),
        "the discount is applied once and lowers the price",
        {"CHK-22.v1": "apply the same discount again to the same booking"},
        "the second request is accepted and lowers the stored price again",
        ("first application", "repeated application", "money delta"), "money", (),
        inv22_single_use_discount, replays=(1, 1), target_sends=(2, 2)),
    CheckSpec(
        "CHK-23", "rebook_consistency", "business_logic", ("INV-23",), frozenset({"POST"}),
        ("a recorded journey moves a paid booking", "the booking read shows what was paid"),
        "the new booking carries exactly what was paid",
        {"CHK-23.v1": "read the old booking after the move"},
        "the two bookings together hold more than was paid (the old one is still refundable)",
        ("move request", "read of the old booking", "money delta"), "money", (), inv23_rebook_consistency,
        replays=(1, 1), target_sends=(1, 1)),
    CheckSpec(
        "CHK-24", "balance_floor", "business_logic", ("INV-24",), frozenset({"POST"}),
        ("a recorded journey makes a payout", "a balance in the payout response",
         "a GET on the wallet the payout draws from"),
        "the wallet balance can be read (no money moves for the control)",
        {"CHK-24.v1": "pay out one more than the balance"},
        "the payout is accepted and the balance is below zero", ("control payout", "violating payout"),
        "money", (), inv24_balance_floor, replays=(1, 1), target_sends=(1, 1)),
    CheckSpec(
        "CHK-25", "concurrent_refund", "business_logic", ("INV-25",), frozenset({"POST"}),
        ("a recorded journey reaches this step", "plan approvals on, so both copies are approved at once",
         "a repeated refund is refused one after the other"),
        "the same refund sent twice, one after the other: the second is refused",
        {"CHK-25.v1": "the same refund sent twice at the same moment (exactly 2 copies)"},
        "both copies are paid", ("sequential control", "both paid responses", "money delta"), "money", (),
        inv25_concurrent_refund, replays=(2, 1), target_sends=(4, 2)),
    # -- identity and session (identity_checks.py): disposable personas, everything given back --------------
    CheckSpec(
        "CHK-09", "recovery_binding", "auth_session", ("INV-09",), frozenset({"POST"}),
        ("identity personas with mailbox keys", "reset request and confirm endpoints in the map"),
        "a reset with the account's own token works",
        {"CHK-09.v1": "reused_token: the same reset token sent again with a new password",
         "CHK-09.v2": "swapped_account: the attacker's own token sent with the victim's e-mail added"},
        "the new password signs in to the account the token was not for, or a second time",
        ("normal reset", "violating confirm", "sign-in with the password it set"), "state_change", (),
        inv09_recovery_binding),
    CheckSpec(
        "CHK-10", "identity_change_proof", "auth_session", ("INV-10",), frozenset({"PATCH"}),
        ("an identity persona with a spare address and its mailbox key",),
        "an e-mail change with the current password is accepted",
        {"CHK-10.v1": "no_fresh_proof: the change without the current password, right after a plain login",
         "CHK-10.v2": "unconfirmed_change: read the account e-mail before the new address confirmed"},
        "the change is accepted without proof, or applied before the new address confirmed it",
        ("change request", "account read"), "state_change", (), inv10_identity_change_proof),
    CheckSpec(
        "CHK-11", "session_revocation", "auth_session", ("INV-11",), frozenset({"POST"}),
        ("an identity persona", "a logout, password-change or password-reset endpoint"),
        "the session works before it is ended",
        {"CHK-11.v1": "after_logout / after_password_change / after_reset (by endpoint): send the old token"},
        "the old session token still works", ("the ending request", "the old token accepted"),
        "state_change", (), inv11_session_revocation),
    CheckSpec(
        "CHK-26", "login_hardening", "auth_session", ("INV-26",), frozenset({"POST"}),
        ("identity personas, one from the lockout share",),
        "the right password signs in",
        {"CHK-26.v1": "enumeration: one wrong password for an unknown and for a real address",
         "CHK-26.v2": "no_lockout: 5 wrong passwords then the right one (at most 6 attempts)"},
        "the two answers differ, or the right password still signs in after the failures",
        ("both login answers", "the sign-in after the failures"), "read", (), inv26_login_hardening),
    CheckSpec(
        "CHK-27", "session_rotation", "auth_session", ("INV-27",), frozenset({"POST"}),
        ("an identity persona",), "step-up with the password works",
        {"CHK-27.v1": "not_rotated: compare the session id before and after step-up"},
        "step-up keeps the same session id", ("step-up response",), "state_change", (),
        inv27_session_rotation),
    CheckSpec(
        "CHK-28", "reset_token_strength", "auth_session", ("INV-28",), frozenset({"POST"}),
        ("an identity persona with a mailbox key",), "two reset requests each send a token",
        {"CHK-28.v1": "sequential: compare two consecutive tokens of our own persona (never guessed)"},
        "the second token is the first plus a small number", ("second reset request",), "state_change", (),
        inv28_reset_token_strength),
    CheckSpec(
        "CHK-29", "reset_token_expiry", "auth_session", ("INV-29",), frozenset({"POST"}),
        ("an identity persona with a mailbox key",), "a reset request sends a token",
        {"CHK-29.v1": "no_expiry: read the lifetime the response or the mail states (else inconclusive)"},
        "the stated lifetime is missing, zero or longer than a day", ("reset request",), "state_change", (),
        inv29_reset_token_expiry),
    CheckSpec(
        "CHK-30", "account_takeover", "auth_session", ("INV-30",), frozenset({"PATCH"}),
        ("an identity persona with a spare address standing for the attacker's mailbox",),
        "the persona signs in (step 1 of the chain)",
        {"CHK-30.v1": "takeover: e-mail change without proof, reset mail to the new address, new password, "
                      "sign in"},
        "every step of the chain succeeds; a blocked step ends the chain and is not a finding",
        ("each step of the chain",), "state_change", (), inv30_account_takeover),
    # -- injection, server side and API hygiene (surface_checks.py) ----------------------------------------
    CheckSpec(
        "CHK-12", "sql_injection", "injection", ("INV-12",), frozenset({"GET"}),
        ("a recorded GET with a text query parameter",), "the recorded query returns rows",
        {"CHK-12.v1": "boolean: the parameter with an always-true, then an always-false condition"},
        "true returns the normal rows and false returns none (no UNION, no extraction)",
        ("normal query", "true and false variants"), "read", (), inv12_sql_injection, replays=(1, 0)),
    CheckSpec(
        "CHK-13", "ssrf", "server_side", ("INV-13",), frozenset({"POST"}),
        ("a URL field in the mapped request", "an admin test account"),
        "the endpoint answers for a public address",
        {"CHK-13.v1": "internal_address: a cloud metadata address instead"},
        "the response carries internal metadata", ("internal-address response",), "read", (), inv13_ssrf),
    CheckSpec(
        "CHK-14", "unsigned_webhook", "server_side", ("INV-14",), frozenset({"POST"}),
        ("a recorded journey creates a booking", "the supplier callback contract (booking id + status)"),
        "our own new booking is waiting for payment",
        {"CHK-14.v1": "unsigned: a callback marking our booking confirmed, with no signature"},
        "our booking is marked paid without a payment", ("forged callback", "booking read after it"),
        "money", (), inv14_unsigned_webhook, replays=(1, 1), target_sends=(1, 1)),
    CheckSpec(
        "CHK-15", "file_access", "server_side", ("INV-15",), frozenset({"POST"}),
        ("file name, content type and content fields in the mapped request", "an own-tenant record id"),
        "a small PNG scan is accepted and stored in the upload folder",
        {"CHK-15.v1": "content_type: an HTML file declared as text/html",
         "CHK-15.v2": "path_traversal: a PNG whose name climbs out of the upload folder"},
        "the HTML is accepted, or the file is stored outside the upload folder (both deleted afterwards)",
        ("violating upload",), "state_change", (), inv15_file_access),
    CheckSpec(
        "CHK-16", "error_leak", "api_hygiene", ("INV-16",), frozenset({"GET"}),
        ("an id in the path",), "a well-formed id gets an ordinary answer",
        {"CHK-16.v1": "malformed_id: an id the server cannot parse"},
        "the error response holds a stack trace", ("error response",), "read", (), inv16_error_leak),
    CheckSpec(
        "CHK-31", "rate_limit", "api_hygiene", ("INV-31",), frozenset({"POST"}),
        ("the attacker persona", "the login endpoint"), "a login works",
        {"CHK-31.v1": "no_rate_limit: a burst of 5 logins (inside our own rate cap); stop at the first sign "
                      "of a limit"},
        "no 429 and no RateLimit or Retry-After header in the burst (low severity)", ("last login",),
        "read", (), inv31_rate_limit),
    CheckSpec(
        "CHK-32", "anonymous_access", "access_control", ("INV-32",), frozenset({"GET"}),
        ("an endpoint new in this deploy", "a signed-in call works"), "a signed-in call works",
        {"CHK-32.v1": "anonymous: the same call without credentials"},
        "the anonymous call gets the data", ("anonymous response",), "read", (), inv32_anonymous_access),
    CheckSpec(
        "CHK-33", "open_redirect", "api_hygiene", ("INV-33",), frozenset({"GET"}),
        ("a redirect parameter in the mapped query",), "a destination on this site is followed",
        {"CHK-33.v1": "off_site: a destination on a reserved .invalid host (never followed)"},
        "the redirect points to the other site", ("redirect response",), "read", (), inv33_open_redirect),
    CheckSpec(
        "CHK-34", "unsigned_token", "auth_session", ("INV-34",), frozenset({"GET"}),
        ("a token endpoint on the same API",), "the signed token is accepted",
        {"CHK-34.v1": "alg_none: the same claims with alg none and no signature"},
        "the unsigned token is accepted", ("unsigned-token response",), "read", (), inv34_unsigned_token),
    CheckSpec(
        "CHK-35", "template_injection", "injection", ("INV-35",), frozenset({"POST"}),
        ("a template text field in the mapped request",), "plain text is rendered as sent",
        {"CHK-35.v1": "expression: an arithmetic canary {{7*191}}"},
        "the response holds the result (1337) instead of the text", ("canary response",), "read", (),
        inv35_template_injection),
]
# Issue 8, API inventory
_SPECS.append(CheckSpec(
    "CHK-17", "legacy_version_parity", "zombie_api", ("INV-17",), frozenset({"GET"}),
    ("a newer version of the endpoint in the map", "an id the owner can read on the newer version"),
    "the newer version refuses the read with no credentials; its owner can read it",
    {"CHK-17.v1": "the same read on the old version with no credentials"},
    "the old version answers the read", ("owner read and refused anonymous read on the current version",
                                         "anonymous read on the old version"),
    "read", (), inv17_legacy_version_parity, target_sends=(1, 1)))

CHECKS: dict[str, CheckSpec] = {s.id: s for s in _SPECS}
BY_KIND: dict[str, CheckSpec] = {s.kind: s for s in _SPECS}


def check_for(kind: str) -> CheckSpec:
    return BY_KIND[kind]


def checks_for_invariant(inv: str) -> list[CheckSpec]:
    return [s for s in _SPECS if inv in s.invariants]


assert set(BY_KIND) == {kind for kind, _ in CATALOGUE.values()}, "every invariant kind needs a check"
