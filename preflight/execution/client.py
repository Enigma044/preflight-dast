"""ApiClient: how every check talks to the target. A thin wrapper over the safety gateway.

It records each exchange as evidence (secrets redacted) and, when the gateway holds a reserved
action for human approval, waits for a human to decide, then resends with the approval id.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from preflight.safety.gateway import ApprovalRequired, Gateway, GatewayError
from preflight.safety.redaction import redact_json, redact_text, redact_url

APPROVAL_ROUNDS = 2  # human decisions one call may wait for: the first, and one re-filed approval


class Inconclusive(Exception):
    """The check could not run to a verdict (setup failed, approval denied or timed out)."""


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
        return {"label": self.label, "actor": self.actor, "method": self.method,
                "path": redact_url(self.path), "url": redact_url(self.url), "status": self.status,
                "request_body": redact_json(self.request_body), "approval_id": self.approval_id,
                "response": redact_text(self.raw, 600)}


class ApiClient:
    def __init__(self, gateway: Gateway, base_url: str, approval_wait_s: float = 300.0,
                 on_wait: Callable[[str, str], None] | None = None,
                 sleep: Callable[[float], None] = time.sleep):
        self.gw, self.base = gateway, base_url.rstrip("/")
        self.approval_wait_s, self.on_wait, self._sleep = approval_wait_s, on_wait, sleep

    def call(self, method: str, path: str, *, token: str | None = None, json: Any = None,
             params: dict[str, Any] | None = None, label: str = "", actor: str = "",
             purpose: str = "") -> Exchange:
        url = self.base + path
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        approval_id = None
        key = uuid.uuid4().hex  # one logical call reaches the target at most once
        for attempt in range(APPROVAL_ROUNDS + 1):
            try:
                resp = self.gw.send(method, url, headers=headers, json_body=json, params=params,
                                    actor=actor or "agent", purpose=purpose or label, approval_id=approval_id,
                                    idempotency_key=key)
                break
            except ApprovalRequired as held:
                # Ask a human only if a send will follow to use the answer. A re-filed approval (the last
                # one expired or was spent while the request waited) gets one more round, no more.
                if attempt == APPROVAL_ROUNDS:
                    raise Inconclusive(f"{label}: approval {held.approval_id} was filed again after "
                                       f"{APPROVAL_ROUNDS} human decisions; not asking again") from None
                approval_id = self._wait(held.approval_id, label)
            except GatewayError as exc:  # refused or failed; the gateway has already audited why
                raise Inconclusive(str(exc)) from exc
        return Exchange(label, actor, method.upper(), path, url, resp.status, json,
                        approval_id, resp.text, {k.lower(): v for k, v in resp.headers.items()})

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
                raise Inconclusive(f"approval {approval_id} denied: {rec.get('reason', '')}")
            self._sleep(0.2)
        raise Inconclusive(f"approval {approval_id} not decided within {self.approval_wait_s:.0f}s")
