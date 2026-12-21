"""Typed schemas for what the LLM may emit: invariant candidates and check plans.

The catalogue below mirrors ``specs/invariants.md`` (team-authored). The LLM may only say which of
those invariants applies to which endpoint; it cannot add new invariants. Anything that does not
validate is rejected and never executed.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field

InvariantKind = Literal[
    "refund_bound", "tenant_isolation_read", "role_boundary", "price_integrity",
    "no_double_refund", "valid_transitions", "ownership_modify", "no_sensitive_exposure",
    "mass_assignment", "client_price_override", "client_markup_override", "quantity_bounds",
    "single_use_discount", "rebook_consistency", "balance_floor", "concurrent_refund",
    "recovery_binding", "identity_change_proof", "session_revocation", "sql_injection", "ssrf",
    "unsigned_webhook", "file_access", "error_leak", "login_hardening", "session_rotation",
    "reset_token_strength", "reset_token_expiry", "account_takeover", "rate_limit", "anonymous_access",
    "open_redirect", "unsigned_token", "template_injection",
    "legacy_version_parity",  # Issue 8
]

# id -> (kind, one-line statement); keep in step with specs/invariants.md
CATALOGUE: dict[str, tuple[str, str]] = {
    "INV-01": ("refund_bound", "a refund is never greater than the amount paid"),
    "INV-02": ("tenant_isolation_read", "a session reads only its own tenant's bookings"),
    "INV-03": ("role_boundary", "only an admin role may call admin-only actions"),
    "INV-04": ("price_integrity", "the amount charged equals the server-quoted price"),
    "INV-05": ("no_double_refund", "a paid booking is refunded at most once for its total"),
    "INV-06": ("valid_transitions", "an action is allowed only from a valid prior state"),
    "INV-07": ("ownership_modify", "only the owning agency may cancel or modify a booking"),
    "INV-08": ("no_sensitive_exposure", "responses never expose sensitive fields or secrets"),
    "INV-09": ("recovery_binding", "a password-reset token works once, and only for its own account"),
    "INV-10": ("identity_change_proof", "an e-mail change needs fresh proof and the new address's consent"),
    "INV-11": ("session_revocation", "logout, a password change or a reset ends the old sessions"),
    "INV-12": ("sql_injection", "a query parameter is data and never changes the query"),
    "INV-13": ("ssrf", "the server never fetches an internal address for a client"),
    "INV-14": ("unsigned_webhook", "a supplier callback changes a booking only with a valid signature"),
    "INV-15": ("file_access", "an upload keeps an allowed type and stays inside the upload folder"),
    "INV-16": ("error_leak", "an error never returns a stack trace or internals to the client"),
    "INV-17": ("legacy_version_parity", "an old API version refuses what its current version refuses"),
    "INV-18": ("mass_assignment", "a user cannot raise their own role or privileges"),
    "INV-19": ("client_price_override", "the stored price is the server's quote, not a client-sent total"),
    "INV-20": ("client_markup_override", "the markup is the agency's; a client-sent markup is ignored"),
    "INV-21": ("quantity_bounds", "a zero or negative quantity is refused before it is priced"),
    "INV-22": ("single_use_discount", "a discount code applies once to a booking"),
    "INV-23": ("rebook_consistency", "a rebooked payment is held by one booking, not two"),
    "INV-24": ("balance_floor", "a payout never takes the wallet balance below zero"),
    "INV-25": ("concurrent_refund", "a refund is paid once even when sent twice at the same moment"),
    "INV-26": ("login_hardening", "login hides which accounts exist and locks after repeated failures"),
    "INV-27": ("session_rotation", "step-up gives the session a new id"),
    "INV-28": ("reset_token_strength", "a reset token cannot be guessed from another one"),
    "INV-29": ("reset_token_expiry", "a reset token expires"),
    "INV-30": ("account_takeover", "no chain of identity flaws hands an account to someone else"),
    "INV-31": ("rate_limit", "login is rate limited and says so"),
    "INV-32": ("anonymous_access", "an endpoint that needs a session refuses an anonymous call"),
    "INV-33": ("open_redirect", "a redirect goes only to this site"),
    "INV-34": ("unsigned_token", "a token is accepted only with a valid signature"),
    "INV-35": ("template_injection", "a template field is text and is never evaluated"),
}

# kind -> parameter names a proposal or plan may set (anything else is rejected)
ALLOWED_PARAMS: dict[str, set[str]] = {
    "refund_bound": set(),
    "tenant_isolation_read": set(),
    "role_boundary": {"allowed_roles", "tenant_param"},
    "price_integrity": set(),
    "no_double_refund": set(),
    "valid_transitions": {"related_endpoints"},
    "ownership_modify": set(),
    "no_sensitive_exposure": {"related_endpoints"},
    "mass_assignment": set(),
    "client_price_override": set(),
    "client_markup_override": set(),
    "quantity_bounds": set(),
    "single_use_discount": set(),
    "rebook_consistency": set(),
    "balance_floor": set(),
    "concurrent_refund": set(),
    **{k: set() for k in ("recovery_binding", "identity_change_proof", "session_revocation", "sql_injection",
                          "ssrf", "unsigned_webhook", "file_access", "error_leak", "login_hardening",
                          "session_rotation", "reset_token_strength", "reset_token_expiry",
                          "account_takeover", "rate_limit", "anonymous_access", "open_redirect",
                          "unsigned_token", "template_injection")},
    "legacy_version_parity": set(),
}

HTTP_METHOD = r"^(GET|POST|PUT|PATCH|DELETE)$"
ParamValue = str | list[str]
# "INV-02" is the catalogued invariant on the endpoint it was first proposed for. The same invariant on
# another endpoint is the instance "INV-02@GET /api/v1/invoices/{invoice_id}".
INSTANCE_ID = r"^INV-\d{2}(@(GET|POST|PUT|PATCH|DELETE) /[^\s]*)?$"


def base_id(instance: str) -> str:
    """The catalogue id of an instance: "INV-02@GET /x" -> "INV-02"."""
    return instance.split("@", 1)[0]


def instance_id(inv: str, method: str, endpoint: str) -> str:
    return f"{inv}@{method} {endpoint}"


def slug(instance: str) -> str:
    """A file-name-safe form of an instance id: "INV-02@GET /a/{b}" -> "INV-02.get-a-b"."""
    inv, _, where = instance.partition("@")
    rest = re.sub(r"[^a-z0-9_]+", "-", where.lower()).strip("-")
    return f"{inv}.{rest}" if rest else inv


class InvariantCandidate(BaseModel):
    """A business invariant the LLM thinks applies to an endpoint of the inferred map."""

    id: str = Field(pattern=INSTANCE_ID)
    kind: InvariantKind
    statement: str = Field(min_length=8, max_length=300)
    method: str = Field(pattern=HTTP_METHOD)
    endpoint: str = Field(pattern=r"^/[^\s]*$")
    params: dict[str, ParamValue] = {}
    confidence: float = Field(ge=0, le=1)
    evidence: list[str] = []


class CheckPlan(BaseModel):
    """One plan per confirmed invariant. No invariant, no plan."""

    invariant_id: str = Field(pattern=INSTANCE_ID)
    check: InvariantKind
    method: str = Field(pattern=HTTP_METHOD)
    endpoint: str = Field(pattern=r"^/[^\s]*$")
    params: dict[str, ParamValue] = {}
    rationale: str = Field(default="", max_length=300)


def param_problems(kind: str, params: dict) -> list[str]:
    extra = set(params) - ALLOWED_PARAMS[kind]
    return [f"parameter(s) not allowed for {kind}: {sorted(extra)}"] if extra else []
