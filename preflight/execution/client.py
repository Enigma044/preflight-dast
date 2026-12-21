"""ApiClient: how every check talks to the target. A thin wrapper over the safety gateway.

It records each exchange as evidence (secrets redacted) and, when the gateway holds a reserved
action for human approval, waits for a human to decide, then resends with the approval id.

``under_plan`` asks a person once for a plan approval covering the reserved requests of one check plan and
tags every call inside it with the plan; the gateway decides per request whether that approval covers it.
This code only requests, waits for and closes plan approvals. It never grants or widens one.
"""

from __future__ import annotations

import contextlib
import json
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from preflight.safety.gateway import (
    ApprovalRequired,
    Gateway,
    GatewayError,
    PolicyError,
    RequestRejected,
    ScopeViolation,
)
from preflight.safety.redaction import redact_json, redact_text, redact_url

APPROVAL_ROUNDS = 2  # human decisions one call may wait for: the first, and one re-filed approval
# How often a wait for a human decision looks at the approval queue (a small file read). A human decides
# in seconds; at 0.2 s the polling alone added a tenth of a second on average to every approved request.
APPROVAL_POLL_S = 0.05


class Inconclusive(Exception):
    """The check could not run to a verdict (setup failed, the target failed, a request was refused)."""


class Blocked(Inconclusive):
    """A safety rule stopped the check: an approval was denied or not given in time, the destination is out
    of scope, or the policy refused the request. The verifier reports ``blocked_by_policy``, never a verdict
    about the target."""


class DeployPending(Exception):  # noqa: N818 - it is a signal, not an error
    """A new deploy is waiting. Discovery stops before its next request and yields to it."""


@dataclass
class Exchange:
    label: str
    actor: str
    method: str
    path: str
    url: str
    status: int
    request_body: Any
    approval_id: str | None = None
    raw: str = field(default="", repr=False)  # unredacted; never persisted
    headers: dict[str, str] = field(default_factory=dict, repr=False)  # response headers; never persisted
    # Which independent cause this violating request shows, when one check can prove several (INV-08). Each
    # cause becomes its own finding. Empty: the check proves one cause.
    cause: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Any:
        try:
            return json.loads(self.raw)
        except ValueError:
            return None

    def evidence(self) -> dict[str, Any]:
        """Redacted, size-capped record safe to store in a ticket."""
        rec = {"label": self.label, "actor": self.actor, "method": self.method,
               "path": redact_url(self.path), "url": redact_url(self.url), "status": self.status,
               "request_body": redact_json(self.request_body), "approval_id": self.approval_id,
               "response": redact_text(self.raw, 600)}
        return {**rec, "cause": self.cause} if self.cause else rec


class ApiClient:
    def __init__(self, gateway: Gateway, base_url: str, approval_wait_s: float = 300.0,
                 on_wait: Callable[[str, str], None] | None = None,
                 sleep: Callable[[float], None] = time.sleep, plan_approvals: bool = False):
        """``plan_approvals``: ask a person once per check plan (``under_plan``) instead of once per reserved
        request. Either way a person decides; off, every reserved request waits for its own approval."""
        self.gw, self.base = gateway, base_url.rstrip("/")
        self.approval_wait_s, self.on_wait, self._sleep = approval_wait_s, on_wait, sleep
        self.plan_approvals = plan_approvals
        self._plan: str | None = None  # the check plan the calls belong to
        self._plan_approval: str | None = None  # the granted plan approval they may ask to be covered by
        self._pending: Callable[[], str | None] | None = None  # see ``yielding``
        # While a trial is recorded for its reproduction: (exchange, token, extra headers) per call. In memory
        # only; ``preflight.execution.repro`` turns it into steps with every secret replaced.
        self.transcript: list[tuple[Exchange, str | None, dict[str, str]]] | None = None

    def call(self, method: str, path: str, *, token: str | None = None, json: Any = None,
             params: dict[str, Any] | None = None, label: str = "", actor: str = "",
             purpose: str = "", headers: dict[str, str] | None = None) -> Exchange:
        """``headers``: extra request headers (a mailbox key, a partner token); ``token`` wins over them."""
        if self._pending is not None:
            self._yield_if_pending()
        url = self.base + path
        extra = dict(headers or {})
        headers = {**extra, **({"Authorization": f"Bearer {token}"} if token else {})}
        purpose = f"{purpose}: {label}" if purpose and label and purpose != label else purpose or label
        approval_id = None
        key = uuid.uuid4().hex  # one logical call reaches the target at most once
        for attempt in range(APPROVAL_ROUNDS + 1):
            try:
                resp = self.gw.send(method, url, headers=headers, json_body=json, params=params,
                                    actor=actor or "agent", purpose=purpose, approval_id=approval_id,
                                    idempotency_key=key, plan=self._plan,
                                    plan_approval_id=self._plan_approval)
                break
            except ApprovalRequired as held:
                # Ask a human only if a send will follow to use the answer. A re-filed approval (the last
                # one expired or was spent while the request waited) gets one more round, no more.
                if attempt == APPROVAL_ROUNDS:
                    raise Blocked(f"{label}: approval {held.approval_id} was filed again after "
                                       f"{APPROVAL_ROUNDS} human decisions; not asking again") from None
                approval_id = self._wait(held.approval_id, label)
            except (PolicyError, ScopeViolation, RequestRejected) as exc:  # refused by policy; audited
                raise Blocked(str(exc)) from exc
            except GatewayError as exc:  # the rate wait or the exchange failed; the gateway audited why
                raise Inconclusive(str(exc)) from exc
        ex = Exchange(label, actor, method.upper(), path, url, resp.status, json,
                      approval_id, resp.text, {k.lower(): v for k, v in resp.headers.items()})
        if self.transcript is not None:
            self.transcript.append((ex, token, extra))
        return ex

    @contextlib.contextmanager
    def yielding(self, pending: Callable[[], str | None]) -> Iterator[None]:
        """Inside, each call first asks ``pending`` whether a new deploy is waiting; when it names one, the
        call raises DeployPending instead of sending. Discovery runs inside this, so a deploy is never
        blocked by it. ``pending`` may itself call the target (a cheap version poll): those calls are not
        checked again."""
        outer, self._pending = self._pending, pending
        try:
            yield
        finally:
            self._pending = outer

    def _yield_if_pending(self) -> None:
        pending, self._pending = self._pending, None  # the check may send a request of its own
        try:
            why = pending()
        finally:
            self._pending = pending
        if why:
            raise DeployPending(why)

    @contextlib.contextmanager
    def under_plan(self, plan: str, request: dict[str, Any] | None = None,
                   label: str = "") -> Iterator[str | None]:
        """Tag every call inside with ``plan``. With ``request`` (version, check, label, endpoints, personas,
        budget, variations), first ask a person for a plan approval and wait for the decision: a denial or no
        decision in time raises Inconclusive and nothing of the plan is sent. Yields the granted approval id
        (None when nothing in the plan needs one) and closes it on the way out, unused budget and all."""
        filed = None
        if request and self.plan_approvals:
            rec = self.gw.request_plan_approval(plan=plan, actor="agent", **request)
            filed = rec["id"] if rec else None
        outer = self._plan, self._plan_approval
        try:
            approval = self._wait_plan(filed, label or plan) if filed else None
            self._plan, self._plan_approval = plan, approval
            yield approval
        finally:
            self._plan, self._plan_approval = outer
            if filed:  # done, denied, timed out or stopped: never usable again
                self.gw.close_plan_approval(filed, "check finished")

    def _wait_plan(self, approval_id: str, label: str) -> str:
        if self.on_wait:
            self.on_wait(approval_id, f"plan approval for {label}")
        deadline = time.monotonic() + self.approval_wait_s
        while time.monotonic() < deadline:
            self.gw.killswitch.check()
            rec = self.gw.plan_approvals.get(approval_id)
            if rec is None:
                raise Blocked(f"plan approval {approval_id} expired before anyone decided")
            if rec["status"] == "approved":
                return approval_id
            if rec["status"] == "denied":
                self.gw.audit.append("approval_denied", approval_id=approval_id, denied_by=rec["decided_by"],
                                     reason=rec.get("reason", ""), plan=rec["binding"]["plan"])
                raise Blocked(f"plan approval {approval_id} denied: {rec.get('reason', '')}")
            self._sleep(APPROVAL_POLL_S)
        raise Blocked(f"plan approval {approval_id} not decided within {self.approval_wait_s:.0f}s")

    def _wait(self, approval_id: str, label: str) -> str:
        if self.on_wait:
            self.on_wait(approval_id, label)
        deadline = time.monotonic() + self.approval_wait_s
        while time.monotonic() < deadline:
            self.gw.killswitch.check()
            rec = self.gw.approvals.get(approval_id)
            if rec and rec["status"] == "approved":
                return approval_id
            if rec and rec["status"] == "denied":
                self.gw.audit.append("approval_denied", approval_id=approval_id, denied_by=rec["decided_by"],
                                     reason=rec.get("reason", ""))
                raise Blocked(f"approval {approval_id} denied: {rec.get('reason', '')}")
            self._sleep(APPROVAL_POLL_S)
        raise Blocked(f"approval {approval_id} not decided within {self.approval_wait_s:.0f}s")
