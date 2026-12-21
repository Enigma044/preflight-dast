"""Identity for the synthetic target: sessions, password reset, step-up, email change, mail sink.

Every weakness is behind its own ``vulnerable("Sxx")`` switch, like the rest of the target:

* S19 logout leaves the session alive (existing; the bearer token and the cookie are one session)
* S21 a reset token is not bound to its account: confirm trusts the email in the request
* S22 a reset token can be used again
* S23 an email change needs no step-up (no fresh proof of the current password)
* S24 an email change applies before the new address confirms it
* S25 sessions survive a password reset or a password change
* S26 a reset token never expires
* S27 reset tokens are sequential six-digit numbers
* S28 step-up does not rotate the session id

Mail goes only to an in-memory sink, and only for ``.test`` addresses. Wallet and PNR are read-only.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

import yaml
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from . import store
from .bugs import vulnerable
from .store import FIXTURE_TOKEN, Session, User, mailbox_key, world


# ---------------------------------------------------------------------------------- config
@dataclass(frozen=True)
class IdentityConfig:
    session_ttl: int
    cookie_name: str
    cookie_secure: bool
    cookie_samesite: str
    csrf_header: str
    password_min: int
    pbkdf2_iterations: int
    reset_ttl: int
    email_ttl: int
    email_suffix: str
    step_up_max_age: int
    step_up_for: frozenset[str]
    lockout_after: int
    lockout_window: int


CONFIG_PATH = Path(__file__).with_name("identity.yaml")
MAIL_KEEP = 500  # newest messages kept in the synthetic sink


def load_config(path: Path = CONFIG_PATH) -> IdentityConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    s, pw, su, lo = raw["session"], raw["password"], raw["step_up"], raw["lockout"]
    return IdentityConfig(
        session_ttl=int(s["ttl_seconds"]), cookie_name=str(s["cookie_name"]),
        cookie_secure=bool(s["cookie_secure"]), cookie_samesite=str(s["cookie_samesite"]),
        csrf_header=str(s["csrf_header"]).lower(), password_min=int(pw["min_length"]),
        pbkdf2_iterations=int(pw["pbkdf2_iterations"]),
        reset_ttl=int(raw["password_reset"]["token_ttl_seconds"]),
        email_ttl=int(raw["email_change"]["token_ttl_seconds"]),
        email_suffix=str(raw["email_change"]["allowed_domain_suffix"]).lower(),
        step_up_max_age=int(su["max_age_seconds"]), step_up_for=frozenset(su["required_for"]),
        lockout_after=int(lo["after_failures"]), lockout_window=int(lo["window_seconds"]),
    )


CONFIG = load_config()
if store.PBKDF2_ITERATIONS != CONFIG.pbkdf2_iterations:
    store.PBKDF2_ITERATIONS = CONFIG.pbkdf2_iterations
    world.reset()  # the world was built at import with the default cost: rebuild its credentials
router = APIRouter()
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
_EMAIL = re.compile(r"^[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9-]+(\.[a-z0-9-]+)+$")


def fail(code: int, msg: str):
    raise HTTPException(code, msg)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def user_by_email(email: str) -> User | None:
    email = email.strip().lower()
    return next((u for u in world.users.values() if u.email == email), None)


def check_password(uid: str, password: str) -> bool:
    want = world.credentials.get(uid)
    return bool(want) and hmac.compare_digest(want, store.credential(uid, password))


# -------------------------------------------------------------------------------- sessions
def new_session(uid: str, auth_at: float | None = None) -> Session:
    now = world.now()
    # Expired sessions are already refused; drop them so a long event does not keep every login forever.
    for sid in [sid for sid, s in world.sessions.items() if s.expires < now]:
        del world.sessions[sid]
    sess = Session(id="tok_" + secrets.token_hex(24), uid=uid, created=now,
                   expires=now + CONFIG.session_ttl, auth_at=auth_at or now,
                   csrf=secrets.token_urlsafe(24))
    world.sessions[sess.id] = sess
    return sess


def revoke_user_sessions(uid: str, keep: str | None = None) -> int:
    gone = [sid for sid, s in world.sessions.items() if s.uid == uid and sid != keep]
    for sid in gone:
        world.sessions.pop(sid, None)
    return len(gone)


def set_session_cookie(response: Response, sess: Session) -> None:
    response.set_cookie(CONFIG.cookie_name, sess.id, max_age=CONFIG.session_ttl, path="/",
                        httponly=True, secure=CONFIG.cookie_secure, samesite=CONFIG.cookie_samesite)


def session_body(sess: Session) -> dict:
    return {"token": sess.id, "csrf_token": sess.csrf, "expires_in": int(sess.expires - world.now())}


def current_session(request: Request) -> Session:
    """Bearer token first; otherwise the session cookie, which needs the CSRF header on writes."""
    header = request.headers.get("authorization", "")
    if header:
        if not header.lower().startswith("bearer "):
            fail(401, "missing bearer token")
        sid, via_cookie = header[7:].strip(), False
    else:
        sid, via_cookie = request.cookies.get(CONFIG.cookie_name, ""), True
        if not sid:
            fail(401, "missing bearer token")
    sess = world.sessions.get(sid)
    if not sess or sess.expires < world.now():
        fail(401, "invalid or expired token")
    if via_cookie and request.method in UNSAFE:
        sent = request.headers.get(CONFIG.csrf_header, "")
        if not hmac.compare_digest(sent.encode(), sess.csrf.encode()):
            fail(403, "missing or bad CSRF token")
    return sess


def current_user(request: Request) -> User:
    return world.users[current_session(request).uid]


def fresh_step_up(sess: Session) -> bool:
    return sess.stepped_up_at is not None and world.now() - sess.stepped_up_at <= CONFIG.step_up_max_age


# ------------------------------------------------------------------------------- mail sink
def deliver(to: str, kind: str, subject: str, token: str | None = None) -> None:
    """Put a message in the synthetic sink. Nothing is ever sent; non-.test addresses are refused."""
    to = to.lower()
    if not to.endswith(".test"):
        raise ValueError("the synthetic mail sink only accepts .test addresses")
    world.mail.append({"id": f"M-{world.next('mail'):05d}", "to": to, "kind": kind,
                       "subject": subject, "token": token, "sent_at": round(world.now(), 3)})
    del world.mail[:-MAIL_KEEP]  # every mailbox read scans the sink, so keep it bounded


@router.get("/_mail/messages")
async def read_mailbox(address: str, request: Request):
    key = request.headers.get("x-mailbox-key", "")
    if not hmac.compare_digest(key.encode(), mailbox_key(address).encode()):
        fail(403, "bad mailbox key")
    address = address.lower()
    return {"address": address, "messages": [m for m in reversed(world.mail) if m["to"] == address]}


# -------------------------------------------------------------------------------- fixtures
@router.post("/_fixtures/reset")
async def fixture_reset(request: Request):
    """Restore the deterministic world for tests and the demo harness. The agent's gateway refuses
    every /_fixtures path, and the token lives only on the harness side."""
    if not hmac.compare_digest(request.headers.get("x-fixture-token", "").encode(), FIXTURE_TOKEN.encode()):
        fail(403, "bad fixture token")
    world.reset()
    return {"ok": True, "digest": world.digest()}


# -------------------------------------------------------------------------- password reset
class ResetRequestIn(BaseModel):
    email: str


class ResetConfirmIn(BaseModel):
    token: str
    new_password: str
    email: str | None = None


class StepUpIn(BaseModel):
    password: str


class EmailChangeIn(BaseModel):
    new_email: str
    current_password: str | None = None


class EmailConfirmIn(BaseModel):
    token: str


def _reset_token() -> str:
    if vulnerable("S27"):  # S27: sequential, guessable six-digit token
        return f"{world.next('reset') % 1_000_000:06d}"
    return secrets.token_urlsafe(32)


@router.post("/api/v1/auth/password-reset/request", status_code=202)
async def password_reset_request(body: ResetRequestIn):
    user = user_by_email(body.email)
    if user is not None:  # same answer either way: the response never says if the account exists
        for rec in world.reset_tokens.values():
            if rec["uid"] == user.id:
                rec["superseded"] = True
        token = _reset_token()
        world.reset_tokens[_hash(token)] = dict(uid=user.id, email=user.email, used=False,
                                                superseded=False, expires=world.now() + CONFIG.reset_ttl)
        deliver(user.email, "password_reset", "Reset your Waypoint password", token)
    return {"status": "if the account exists, a reset message has been sent"}


@router.post("/api/v1/auth/password-reset/confirm")
async def password_reset_confirm(body: ResetConfirmIn):
    if len(body.new_password) < CONFIG.password_min:
        fail(422, f"password must be at least {CONFIG.password_min} characters")
    rec = world.reset_tokens.get(_hash(body.token))
    if rec is None or rec["superseded"]:  # a newer request replaces older tokens, in both modes
        fail(400, "invalid or expired token")
    if rec["used"] and not vulnerable("S22"):  # S22: token reuse
        fail(400, "invalid or expired token")
    if rec["expires"] < world.now() and not vulnerable("S26"):  # S26: token never expires
        fail(400, "invalid or expired token")
    uid = rec["uid"]
    if body.email is not None:
        named = user_by_email(body.email)
        if vulnerable("S21") and named is not None:  # S21: account taken from the request
            uid = named.id
        elif named is None or named.id != rec["uid"]:
            fail(400, "invalid or expired token")
    rec["used"] = True
    world.credentials[uid] = store.credential(uid, body.new_password)
    world.failed_logins.pop(world.users[uid].email, None)
    if not vulnerable("S25"):  # S25: existing sessions survive the reset
        revoke_user_sessions(uid)
    deliver(world.users[uid].email, "password_changed", "Your Waypoint password was changed")
    return {"status": "password_reset"}


# ------------------------------------------------------------------------- password change
class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str


@router.post("/api/v1/me/password")
async def change_password(body: PasswordChangeIn, request: Request):
    """Change the signed-in user's password. The session that made the change stays signed in."""
    sess = current_session(request)
    if len(body.new_password) < CONFIG.password_min:
        fail(422, f"password must be at least {CONFIG.password_min} characters")
    if not check_password(sess.uid, body.current_password):
        fail(401, "invalid credentials")
    world.credentials[sess.uid] = store.credential(sess.uid, body.new_password)
    if not vulnerable("S25"):  # S25: the other sessions survive a password change too
        revoke_user_sessions(sess.uid, keep=sess.id)
    deliver(world.users[sess.uid].email, "password_changed", "Your Waypoint password was changed")
    return {"status": "password_changed"}


# ------------------------------------------------------------------------------- step-up
@router.post("/api/v1/auth/step-up")
async def step_up(body: StepUpIn, request: Request, response: Response):
    sess = current_session(request)
    if not check_password(sess.uid, body.password):
        fail(401, "invalid credentials")
    if vulnerable("S28"):  # S28: the same session id is elevated in place
        sess.stepped_up_at = world.now()
        fresh = sess
    else:
        world.sessions.pop(sess.id, None)
        fresh = new_session(sess.uid, auth_at=sess.auth_at)
        fresh.stepped_up_at = fresh.created
    if request.cookies.get(CONFIG.cookie_name):
        set_session_cookie(response, fresh)
    return session_body(fresh) | {"stepped_up": True, "max_age": CONFIG.step_up_max_age}


# --------------------------------------------------------------------------- email change
@router.patch("/api/v1/agency/profile/email")
async def change_email(body: EmailChangeIn, request: Request, response: Response):
    sess = current_session(request)
    user = world.users[sess.uid]
    new = body.new_email.strip().lower()
    if not _EMAIL.match(new) or not new.endswith(CONFIG.email_suffix):
        fail(422, f"new_email must be a valid {CONFIG.email_suffix} address")
    if new == user.email:
        fail(422, "that is already the account email")
    if user_by_email(new) is not None:
        fail(409, "address already in use")
    if "email_change" in CONFIG.step_up_for and not vulnerable("S23"):  # S23: no fresh proof
        proved = fresh_step_up(sess) or (
            body.current_password is not None and check_password(user.id, body.current_password))
        if not proved:
            fail(403, "step-up required: re-enter your password")
    old = user.email
    if vulnerable("S24"):  # S24: applied before the new address confirms it
        user.email = new
        deliver(old, "email_changed", "Your Waypoint email was changed")
        return {"status": "changed", "email": new}
    token = secrets.token_urlsafe(32)
    world.email_changes[_hash(token)] = dict(uid=user.id, old=old, new=new, used=False,
                                             expires=world.now() + CONFIG.email_ttl)
    deliver(new, "email_confirm", "Confirm your new Waypoint email", token)
    deliver(old, "email_change_requested", "A change of your Waypoint email was requested")
    response.status_code = 202
    return {"status": "pending_confirmation", "email": old}


@router.post("/api/v1/agency/profile/email/confirm")
async def confirm_email(body: EmailConfirmIn):
    rec = world.email_changes.get(_hash(body.token))
    if rec is None or rec["used"] or rec["expires"] < world.now():
        fail(400, "invalid or expired token")
    user = world.users[rec["uid"]]
    if user.email != rec["old"]:
        fail(409, "the account email changed since this request")
    if user_by_email(rec["new"]) is not None:
        fail(409, "address already in use")
    rec["used"] = True
    user.email = rec["new"]
    deliver(rec["old"], "email_changed", "Your Waypoint email was changed")
    return {"status": "changed", "email": user.email}


# ------------------------------------------------------------------------ protected reads
def _need_role(user: User, *roles: str) -> None:
    if user.role not in roles:
        fail(403, "role not permitted")


@router.get("/api/v1/wallet")
async def wallet(request: Request):
    user = current_user(request)
    _need_role(user, "admin", "agent")
    return dict(world.wallets[user.tenant_id])


@router.get("/api/v1/pnr/{pnr}")
async def get_pnr(pnr: str, request: Request):
    user = current_user(request)
    rec = world.pnrs.get(pnr.upper())
    booking = world.bookings.get(rec["booking_id"]) if rec else None
    if not rec or not booking or rec["tenant_id"] != user.tenant_id:
        fail(404, "PNR not found")
    if user.role == "sub_agent" and booking["created_by"] != user.id:
        fail(404, "PNR not found")
    return dict(rec) | {"booking_status": booking["status"]}
