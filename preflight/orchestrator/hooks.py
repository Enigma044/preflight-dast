"""``POST /api/hooks/deploy``: CI/CD tells the control room a deploy happened.

Inbound only, so nothing new leaves the machine. The request must carry
``X-Preflight-Signature: sha256=<hex HMAC-SHA256 of the raw body>`` made with the shared secret in
``PREFLIGHT_HOOK_SECRET``; with no secret set the hook is off (fail closed). A body older than five
minutes is refused (a replayed request), a second delivery of the same ``deploy_id`` is recorded and
dropped. The event only wakes the loop: the run still reads the live version through the gateway.
Release notes and changed areas are untrusted text used only to order checks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .events import EventLog

MAX_BODY = 16_384
MAX_AGE_S = 300
router = APIRouter()


class DeployHook(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deploy_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,80}$")
    version: str = Field(pattern=r"^[A-Za-z0-9._+-]{1,40}$")
    environment: str = Field(default="staging", pattern=r"^[a-z0-9_-]{1,30}$")
    commit: str = Field(default="", pattern=r"^[0-9a-f]{0,40}$")
    release_notes: str = Field(default="", max_length=2000)
    changed_areas: list[str] = Field(default=[], max_length=20)
    sent_at: float

    @field_validator("changed_areas")
    @classmethod
    def _plain_words(cls, areas: list[str]) -> list[str]:
        for area in areas:
            plain = all(c.isascii() and (c.isalnum() or c in "_-/") for c in area)
            if not (0 < len(area) <= 60) or not plain:
                raise ValueError(f"changed area {area[:60]!r} is not a plain path word")
        return areas


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


async def _read_capped(request: Request) -> bytes:
    """The raw body, refused with 413 as soon as it passes MAX_BODY, so a huge body is never buffered."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BODY:
        raise HTTPException(413, "body too large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "body too large")
    return bytes(body)


def _out() -> Path:
    return Path(os.environ.get("PREFLIGHT_OUT", "out"))


@router.post("/api/hooks/deploy")
async def deploy_hook(request: Request) -> dict[str, object]:
    secret = os.environ.get("PREFLIGHT_HOOK_SECRET", "")
    if not secret:
        raise HTTPException(503, "deploy webhook is off: PREFLIGHT_HOOK_SECRET is not set")
    body = await _read_capped(request)
    if not hmac.compare_digest(request.headers.get("x-preflight-signature", ""), sign(secret, body)):
        raise HTTPException(401, "bad signature")
    try:
        hook = DeployHook.model_validate(json.loads(body))
    except (ValueError, ValidationError) as exc:
        raise HTTPException(422, f"bad deploy event: {str(exc)[:200]}") from None
    if abs(time.time() - hook.sent_at) > MAX_AGE_S:
        raise HTTPException(401, "stale event: sent_at is more than five minutes away")
    event = EventLog(_out() / "events.json").add(
        deploy_id=hook.deploy_id, version=hook.version, source="webhook", environment=hook.environment,
        commit=hook.commit, release_notes=hook.release_notes, changed_areas=hook.changed_areas)
    return {"accepted": event is not None, "duplicate": event is None,
            "event": event["id"] if event else None}
