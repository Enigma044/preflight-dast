"""Why the gateway refused or failed to send a request. Import these from ``preflight.safety.gateway``."""

from __future__ import annotations


class GatewayError(Exception):
    """Base class for gateway refusals and transport failures."""


class PolicyError(GatewayError):
    """A policy file is invalid or asks for more than the hard ceiling allows. The gateway will not start."""


class ScopeViolation(GatewayError):
    """The destination is outside the approved scope or the hard ceiling."""


class RequestRejected(GatewayError):
    """The request itself is malformed, oversized or carries a forbidden header."""


class DuplicateRequest(RequestRejected):
    """This idempotency key was already used, and sending again could repeat an action."""


class RateLimitExceeded(GatewayError):
    """The rate limiter would need to wait longer than allowed."""


class TransportError(GatewayError):
    """The request was allowed but the exchange failed."""


class ApprovalRequired(GatewayError):
    """A human has to approve this exact request first."""

    def __init__(self, approval_id: str, rule: str):
        super().__init__(f"{rule} needs human approval: {approval_id}")
        self.approval_id, self.rule = approval_id, rule
