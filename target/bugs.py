"""Deploy state and the bug switchboard for the synthetic target.

``vulnerable`` mode enables every bug in BUG_IDS; ``fixed`` mode enables none. A deploy can also
patch individual bugs (``patched``) to simulate a partial fix, which is what retest exercises.
A deploy can also turn on ``features``: endpoints that a later release adds (the event scenarios).
The agent never sees this module; it only sees HTTP behaviour.
"""

from __future__ import annotations

from dataclasses import dataclass, field

BUG_IDS = [f"S{i:02d}" for i in range(1, 29)]  # S21-S28: identity, see target/identity.py
# Planted only on endpoints a later deploy adds, for the event scenarios. They are not among the 28 that
# ``make bench`` scores against seeds/seeds.yaml; the deploy-scenario tests prove them instead.
SCENARIO_BUG_IDS = ["S29"]  # S29: cross-tenant read of a booking's documents (feature booking_documents)
# Business-logic examples from the brief, planted after the 28 (public ground truth: bench/scenarios.yaml):
# S30 coupon applied twice to one booking, S31 payment kept refundable after a rebook, S32 wallet payout
# beyond the balance, S33 two identical refunds sent together are both paid (a race between check and write).
LOGIC_BUG_IDS = ["S30", "S31", "S32", "S33"]
SCENARIO_BUG_IDS += LOGIC_BUG_IDS
# Classes from the brief that had no planted example (public ground truth: bench/scenarios.yaml):
# S34 passport-scan upload trusts the client's content type and file name, S35 open redirect after login,
# S36 the partner API accepts unsigned (alg "none") JWTs, S37 a template preview evaluates expressions,
# S40 no rate limit (no 429, no RateLimit headers) on login and password-reset requests.
BRIEF_BUG_IDS = ["S34", "S35", "S36", "S37", "S40"]
SCENARIO_BUG_IDS += BRIEF_BUG_IDS
# S41: the agency notices endpoint released in v1.2.0 (feature agency_notices) answers without a login.
SCENARIO_BUG_IDS += ["S41"]
# Issue 8, API inventory: S38 a retired supplier callback (/webhooks/supplier/v1) the gateway still routes
# and that still accepts unsigned callbacks. The inventory report shows it as a zombie with a current version,
# and INV-14 (unsigned_webhook) proves the unsigned callback with a ticket (public ground truth:
# bench/scenarios.yaml).
INVENTORY_BUG_IDS = ["S38"]
SCENARIO_BUG_IDS += INVENTORY_BUG_IDS
FEATURES = {
    "booking_documents": "GET /api/v1/bookings/{bid}/documents, released in v1.2.0",
    # the same endpoint shipped for the mobile app only: the web bundle does not call it
    "booking_documents_api": "GET /api/v1/bookings/{bid}/documents without the web bundle change",
    "ui_banner": "a front-end text change: the bundle changes, its API calls do not",
    "agency_notices": "GET /api/v1/agency/notices, released in v1.2.0 next to the documents read",
}


@dataclass
class DeployState:
    version: str = "v1.0.0"
    mode: str = "vulnerable"  # "vulnerable" | "fixed"
    patched: set[str] = field(default_factory=set)
    deploys: int = 0
    features: set[str] = field(default_factory=set)


state = DeployState()


def vulnerable(bug_id: str) -> bool:
    """True when ``bug_id`` is live in the currently deployed build."""
    assert bug_id in BUG_IDS or bug_id in SCENARIO_BUG_IDS, bug_id
    return state.mode == "vulnerable" and bug_id not in state.patched


def released(feature: str) -> bool:
    """True when the deployed build includes ``feature``."""
    assert feature in FEATURES, feature
    return feature in state.features


def deploy(version: str, mode: str, patched: list[str] | None = None,
           features: list[str] | None = None) -> None:
    if mode not in ("vulnerable", "fixed"):
        raise ValueError("mode must be 'vulnerable' or 'fixed'")
    unknown = set(patched or []) - set(BUG_IDS) - set(SCENARIO_BUG_IDS)
    if unknown:
        raise ValueError(f"unknown bug ids: {sorted(unknown)}")
    if bad := set(features or []) - set(FEATURES):
        raise ValueError(f"unknown features: {sorted(bad)}")
    state.version, state.mode, state.patched = version, mode, set(patched or [])
    state.features = set(features or [])
    state.deploys += 1
