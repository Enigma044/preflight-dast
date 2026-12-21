"""Waypoint-lite: a synthetic B2B travel API with seeded, switchable vulnerabilities.

Run: ``uvicorn target.app:app --port 8000``. Every bug is guarded by ``vulnerable("Sxx")`` so a
deploy (``POST /_deploy``) flips the build between vulnerable and fixed. All data is fake and
nothing here touches the real network.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import math
import posixpath
import re
import time
import traceback
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import bugs, identity
from .bugs import vulnerable
from .identity import CONFIG, check_password, current_session, current_user, new_session
from .store import DEPLOY_TOKEN, ROLES, SUPPLIER_SECRET, TENANTS, User, world

app = FastAPI(title="Waypoint-lite (synthetic)", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(identity.router)


# ---------------------------------------------------------------------------- error handling
@app.middleware("http")
async def catch_errors(request: Request, call_next):
    try:
        return await call_next(request)
    except Exception as exc:  # noqa: BLE001 - this is the app's last-resort handler
        if vulnerable("S20"):  # S20: stack traces and internals leak to the client
            return JSONResponse(
                {"error": repr(exc), "trace": traceback.format_exc(), "db": "sqlite:///:memory:"},
                status_code=500,
            )
        return JSONResponse({"error": "internal error"}, status_code=500)


# S40: the fixed build limits login and reset requests per client and says so in RateLimit headers. The limit
# is generous on purpose: the agent's own logins must never hit it; what a check looks for is the header.
RATE_LIMITED = ("/api/v1/auth/login", "/api/v1/auth/password-reset/request")
RATE_LIMIT, RATE_WINDOW_S = 300, 60.0
_rate: dict[tuple[str, str], tuple[float, int]] = {}  # (client, path) -> (window start, count); two paths


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    path = request.url.path
    if path not in RATE_LIMITED or vulnerable("S40"):  # S40: no rate limit on login and reset requests
        return await call_next(request)
    key, now = (request.client.host if request.client else "", path), time.monotonic()
    start, count = _rate.get(key, (now, 0))
    if now - start >= RATE_WINDOW_S:
        start, count = now, 0
    _rate[key] = (start, count + 1)
    headers = {"RateLimit-Limit": str(RATE_LIMIT), "RateLimit-Remaining": str(max(RATE_LIMIT - count - 1, 0)),
               "RateLimit-Reset": str(max(int(RATE_WINDOW_S - (now - start)), 0))}
    if count >= RATE_LIMIT:
        return JSONResponse({"error": "too many requests"}, status_code=429, headers=headers)
    response = await call_next(request)
    response.headers.update(headers)
    return response


def _finite(value):
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_finite(v) for v in value]
    return value


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    """FastAPI's own 422, except that Infinity or NaN echoed from the body is sent as text: JSON
    cannot carry them, so the response failed to encode and the client got a 500."""
    return JSONResponse({"detail": _finite(jsonable_encoder(exc.errors()))}, status_code=422)


@app.exception_handler(UnicodeDecodeError)
async def body_not_utf8(request: Request, exc: UnicodeDecodeError):
    """FastAPI decodes a body sent with no content type as UTF-8 and lets the error out. It is the
    client's mistake, so a 400 in both builds; S20 is about leaking real server errors."""
    return JSONResponse({"detail": "request body is not valid UTF-8"}, status_code=400)


# ---------------------------------------------------------------------------------- models
class LoginIn(BaseModel):
    email: str
    password: str


class HoldIn(BaseModel):
    offer_id: int
    nights: int = Field(default=1, ge=1, le=30)
    pax: int = 1


class CustomerIn(BaseModel):
    name: str
    email: str
    passport_no: str = ""


class BookingIn(BaseModel):
    hold_id: str
    customer_id: str | None = None
    customer: CustomerIn | None = None
    total_amount: float | None = None  # S05 (client-supplied price)
    markup_pct: float | None = None  # S06 (client-supplied markup)


class PayIn(BaseModel):
    amount: float
    method: str = "card"
    card_token: str = "tok_test_visa"


class RefundIn(BaseModel):
    amount: float
    reason: str = ""


class CouponIn(BaseModel):
    code: str


class PayoutIn(BaseModel):
    amount: float


COUPONS = {"WELCOME10": 10.0}  # code -> percent off; one coupon per booking
# S33: how long the refund handler waits on the payment provider between its checks and its write. Two
# copies of a refund that arrive within this window are both paid. 50 ms was too short on slow shared CI
# machines, where the copies sometimes arrived further apart. It stays below 0.2 s, the gap between
# copies at the demo's 5 requests a second, so the race check still needs its wait for the rate limiter.
RACE_WINDOW_S = 0.15


class UploadIn(BaseModel):
    filename: str = Field(max_length=200)
    content_type: str = Field(max_length=100)
    content_b64: str = Field(max_length=90_000)


class TemplateIn(BaseModel):
    template: str = Field(max_length=500)


class UserPatch(BaseModel):
    name: str | None = None
    phone: str | None = None
    role: str | None = None  # S03 (mass assignment)


class ConnIn(BaseModel):
    url: str


class DeployIn(BaseModel):
    version: str
    mode: str
    patched: list[str] = []
    reset: bool = False
    features: list[str] = []


# ---------------------------------------------------------------------------------- helpers
def fail(code: int, msg: str):
    raise HTTPException(code, msg)


def need_role(user: User, *roles: str) -> None:
    if user.role not in roles:
        fail(403, "role not permitted")


def tenant_booking(bid: str, user: User) -> dict:
    """A booking the caller may act on: same tenant (and own bookings for sub-agents)."""
    b = world.bookings.get(bid)
    if not b or b["tenant_id"] != user.tenant_id:
        fail(404, "booking not found")
    if user.role == "sub_agent" and b["created_by"] != user.id:
        fail(404, "booking not found")
    return b


def mask_passport(p: str) -> str:
    return "*" * max(0, len(p) - 3) + p[-3:]


def public_booking(b: dict, user: User) -> dict:
    out = {k: b[k] for k in (
        "id", "tenant_id", "status", "hotel", "nights", "pax", "currency", "total_amount",
        "amount_paid", "refunded_total", "customer_id", "created_by", "ticket_no",
        "supplier_status")}
    cust = world.customers[b["customer_id"]]
    if vulnerable("S15"):  # S15: internal cost/margin and full PII for every caller
        out["customer"] = cust
        out["supplier_cost"] = b["supplier_cost"]
        out["internal_margin"] = round(b["total_amount"] - b["supplier_cost"], 2)
    else:
        out["customer"] = {"name": cust["name"], "passport_no": mask_passport(cust["passport_no"])}
        if user.role == "admin":
            out["supplier_cost"] = b["supplier_cost"]
            out["internal_margin"] = round(b["total_amount"] - b["supplier_cost"], 2)
    return out


# ------------------------------------------------------------------------ meta / front end
@app.get("/_version")
async def version():
    return {"version": bugs.state.version}


@app.post("/_deploy")
async def deploy(body: DeployIn, request: Request):
    if request.headers.get("x-deploy-token") != DEPLOY_TOKEN:
        fail(403, "bad deploy token")
    try:
        bugs.deploy(body.version, body.mode, body.patched, body.features)
    except ValueError as exc:
        fail(422, str(exc))
    if body.reset:
        world.reset()
    _rate.clear()  # a new build starts with fresh rate-limit windows
    return {"version": bugs.state.version, "deploys": bugs.state.deploys}


APP_JS = """// Waypoint Agent Portal __VERSION__
const API = "/api/v1";
const call = (m, p, b) => fetch(API + p, {method: m, headers: auth(), body: b && JSON.stringify(b)});
export const login = (email, password) => call("POST", "/auth/login", {email, password});
export const logout = () => call("POST", "/auth/logout");
export const me = () => call("GET", "/me");
export const search = (city) => call("GET", `/search?city=${city}`);
export const createHold = (offer_id, nights, pax) => call("POST", "/holds", {offer_id, nights, pax});
export const book = (hold_id, customer_id) => call("POST", "/bookings", {hold_id, customer_id});
export const listBookings = () => call("GET", "/bookings");
export const bookingDetail = (id) => call("GET", `/bookings/${id}`);
export const pay = (id, amount) => call("POST", `/bookings/${id}/pay`, {amount});
export const cancel = (id) => call("POST", `/bookings/${id}/cancel`);
export const refund = (id, amount) => call("POST", `/bookings/${id}/refunds`, {amount});
export const issueTicket = (id) => call("POST", `/bookings/${id}/ticket`);
export const applyCoupon = (id, code) => call("POST", `/bookings/${id}/coupon`, {code});
export const rebook = (id) => call("POST", `/bookings/${id}/rebook`);
export const invoice = (id) => call("GET", `/invoices/${id}`);
export const customer = (id) => call("GET", `/customers/${id}`);
export const listUsers = () => call("GET", "/users");
export const updateUser = (id, patch) => call("PATCH", `/users/${id}`, patch);
export const tenantUsers = (tid) => call("GET", `/admin/tenants/${tid}/users`);
export const testSupplier = (url) => call("POST", "/suppliers/test-connection", {url});
export const requestPasswordReset = (email) => call("POST", "/auth/password-reset/request", {email});
export const confirmPasswordReset = (token, new_password) =>
  call("POST", "/auth/password-reset/confirm", {token, new_password});
export const stepUp = (password) => call("POST", "/auth/step-up", {password});
export const changeEmail = (new_email) => call("PATCH", "/agency/profile/email", {new_email});
export const confirmEmail = (token) => call("POST", "/agency/profile/email/confirm", {token});
export const wallet = () => call("GET", "/wallet");
export const walletPayout = (amount) => call("POST", "/wallet/payouts", {amount});
export const pnr = (code) => call("GET", `/pnr/${code}`);
export const changePassword = (current_password, new_password) =>
  call("POST", "/me/password", {current_password, new_password});
export const uploadScan = (cid, filename, content_type, content_b64) =>
  call("POST", `/customers/${cid}/documents`, {filename, content_type, content_b64});
export const deleteScan = (cid, doc) => call("DELETE", `/customers/${cid}/documents/${doc}`);
export const continueTo = (next) => call("GET", `/auth/continue?next=${next}`);
export const partnerToken = () => call("POST", "/partner/token");
export const partnerBookings = () => call("GET", "/partner/bookings");
export const previewTemplate = (template) => call("POST", "/agency/templates/preview", {template});
"""
# Added to the bundle by the release that ships the feature (v1.2.0 in the event scenario).
DOCUMENTS_JS = """export const bookingDocuments = (id) => call("GET", `/bookings/${id}/documents`);
"""
BANNER_JS = """export const banner = "Holiday fares are live";
"""
NOTICES_JS = """export const agencyNotices = () => call("GET", "/agency/notices");
"""
# Routes that exist only in builds with the named feature; the router dump leaves them out otherwise.
FEATURE_ROUTES = {("GET", "/api/v1/bookings/{bid}/documents"): "booking_documents",
                  ("GET", "/api/v1/agency/notices"): "agency_notices"}


@app.get("/static/app.js", response_class=PlainTextResponse)
async def app_js():
    js = APP_JS.replace("__VERSION__", bugs.state.version)
    if bugs.released("booking_documents"):
        js += DOCUMENTS_JS
    if bugs.released("ui_banner"):
        js += BANNER_JS
    if bugs.released("agency_notices"):
        js += NOTICES_JS
    return PlainTextResponse(js, media_type="application/javascript")


@app.get("/", response_class=HTMLResponse)
async def index():
    return '<!doctype html><title>Waypoint Agent Portal</title><script type="module" src="/static/app.js"></script>'


# ----------------------------------------------------------------------------------- auth
@app.post("/api/v1/auth/login")
async def login(body: LoginIn, response: Response):
    email = body.email.lower()
    user = next((u for u in world.users.values() if u.email == email), None)
    fails, since = world.failed_logins.get(email, (0, 0.0))
    if (not vulnerable("S18") and fails >= CONFIG.lockout_after
            and world.now() - since < CONFIG.lockout_window):
        fail(429, "account temporarily locked")
    if user is None:
        fail(401, "unknown user" if vulnerable("S18") else "invalid credentials")  # S18 enumeration
    # Count the attempt before the slow hash, which runs in a thread so it does not stall every other
    # request. Counted after it, parallel guesses would all pass the lockout check above together.
    world.failed_logins[email] = (fails + 1, world.now())
    if not await run_in_threadpool(check_password, user.id, body.password):
        fail(401, "wrong password" if vulnerable("S18") else "invalid credentials")
    world.failed_logins.pop(email, None)
    sess = new_session(user.id)  # always a fresh server-chosen id: a planted cookie is never adopted
    identity.set_session_cookie(response, sess)
    return {"token": sess.id, "csrf_token": sess.csrf, "expires_in": CONFIG.session_ttl,
            "user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role,
                     "tenant_id": user.tenant_id}}


@app.post("/api/v1/auth/logout")
async def logout(request: Request, response: Response):
    sess = current_session(request)
    if not vulnerable("S19"):  # S19: the session (bearer token and cookie) stays valid after logout
        world.sessions.pop(sess.id, None)
    response.delete_cookie(CONFIG.cookie_name, path="/")
    return {"ok": True}


@app.get("/api/v1/me")
async def me(user: User = Depends(current_user)):
    return vars(user) | {"tenant": TENANTS[user.tenant_id]["name"]}


# ----------------------------------------------------------------------- search / hold / book
@app.get("/api/v1/search")
async def search(city: str, user: User = Depends(current_user)):
    markup = TENANTS[user.tenant_id]["markup_pct"]
    with world.db_lock:
        if vulnerable("S12"):  # S12: SQL injection through string concatenation
            rows = world.db.execute(
                f"SELECT id, city, name, rate, rating FROM hotels WHERE city = '{city}'"
            ).fetchall()
        else:
            rows = world.db.execute(
                "SELECT id, city, name, rate, rating FROM hotels WHERE city = ?", (city,)
            ).fetchall()
    return {"offers": [
        {"offer_id": r[0], "city": r[1], "hotel": r[2], "rate_per_night": r[3],
         "price_per_night": round(float(r[3]) * (1 + markup / 100), 2), "rating": r[4]}
        for r in rows]}


@app.post("/api/v1/holds")
async def create_hold(body: HoldIn, user: User = Depends(current_user)):
    if not vulnerable("S07") and not 1 <= body.pax <= 9:  # S07: negative/zero quantities
        fail(422, "pax must be between 1 and 9")
    with world.db_lock:
        row = world.db.execute("SELECT name, rate FROM hotels WHERE id = ?", (body.offer_id,)).fetchone()
    if not row:
        fail(404, "offer not found")
    markup = TENANTS[user.tenant_id]["markup_pct"]
    base = float(row[1]) * body.nights * body.pax
    hid = f"H-{world.next('hold'):05d}"
    world.holds[hid] = dict(id=hid, tenant_id=user.tenant_id, user=user.id, hotel=row[0],
                            nights=body.nights, pax=body.pax, base=base, markup_pct=markup,
                            used=False, expires=time.time() + 900)
    return {"hold_id": hid, "hotel": row[0], "total_amount": round(base * (1 + markup / 100), 2),
            "expires_in": 900}


@app.post("/api/v1/bookings")
async def create_booking(body: BookingIn, user: User = Depends(current_user)):
    need_role(user, "admin", "agent")
    hold = world.holds.get(body.hold_id)
    if not hold or hold["tenant_id"] != user.tenant_id or hold["used"] or hold["expires"] < time.time():
        fail(404, "hold not found or expired")
    if body.customer:
        cid = f"C{world.next('customer')}"
        world.customers[cid] = dict(id=cid, tenant_id=user.tenant_id, phone="",
                                    dob="", **body.customer.model_dump())
    else:
        cust = world.customers.get(body.customer_id or "")
        if not cust or cust["tenant_id"] != user.tenant_id:
            fail(404, "customer not found")
        cid = cust["id"]
    markup = hold["markup_pct"]
    if vulnerable("S06") and body.markup_pct is not None:  # S06: client sets the markup
        markup = body.markup_pct
    total = round(hold["base"] * (1 + markup / 100), 2)
    if vulnerable("S05") and body.total_amount is not None:  # S05: client sets the price
        total = body.total_amount
    hold["used"] = True
    bid = f"BK-{world.next('booking')}"
    world.bookings[bid] = dict(
        id=bid, tenant_id=user.tenant_id, customer_id=cid, created_by=user.id, hotel=hold["hotel"],
        nights=hold["nights"], pax=hold["pax"], currency="INR", status="pending_payment",
        total_amount=total, amount_paid=0.0, refunded_total=0.0, supplier_cost=hold["base"],
        ticket_no=None, supplier_status="unconfirmed")
    return public_booking(world.bookings[bid], user)


@app.get("/api/v1/bookings")
async def list_bookings(user: User = Depends(current_user)):
    return {"bookings": [
        public_booking(b, user) for b in world.bookings.values()
        if b["tenant_id"] == user.tenant_id and (user.role != "sub_agent" or b["created_by"] == user.id)]}


@app.get("/api/v1/bookings/{bid}")
async def get_booking(bid: str, user: User = Depends(current_user)):
    if vulnerable("S01"):  # S01: BOLA, no tenant check
        b = world.bookings.get(bid) or fail(404, "booking not found")
    else:
        b = tenant_booking(bid, user)
    return public_booking(b, user)


# ------------------------------------------------------------- pay / cancel / refund / ticket
@app.post("/api/v1/bookings/{bid}/pay")
async def pay(bid: str, body: PayIn, user: User = Depends(current_user)):
    need_role(user, "admin", "agent")
    b = tenant_booking(bid, user)
    if b["status"] != "pending_payment":
        fail(409, "booking is not awaiting payment")
    if abs(body.amount - b["total_amount"]) > 0.005:
        fail(400, "amount must equal the booking total")
    b["amount_paid"], b["status"] = body.amount, "paid"
    inv = dict(id="INV-" + bid[3:], booking_id=bid, tenant_id=b["tenant_id"], amount=body.amount,
               customer=world.customers[b["customer_id"]]["name"], issued="2026-11-19")
    world.invoices[inv["id"]] = inv
    return {"status": "paid", "invoice_id": inv["id"], "amount_paid": b["amount_paid"]}


@app.post("/api/v1/bookings/{bid}/cancel")
async def cancel(bid: str, user: User = Depends(current_user)):
    need_role(user, "admin", "agent")
    b = tenant_booking(bid, user)
    if b["status"] not in ("pending_payment", "paid"):
        fail(409, f"cannot cancel a {b['status']} booking")
    b["status"] = "cancelled"
    return {"status": "cancelled"}


@app.post("/api/v1/bookings/{bid}/refunds")
async def refund(bid: str, body: RefundIn, user: User = Depends(current_user)):
    need_role(user, "admin")
    b = tenant_booking(bid, user)
    if body.amount <= 0:
        fail(422, "refund must be positive")
    if b["amount_paid"] <= 0:
        fail(409, "nothing was paid")
    if not vulnerable("S11") and b["status"] != "cancelled":  # S11: refund without cancelling
        fail(409, "booking must be cancelled before refund")
    if not vulnerable("S08") and body.amount > b["amount_paid"]:  # S08: refund above amount paid
        fail(400, "refund exceeds amount paid")
    if (not vulnerable("S09") and b["refunded_total"] > 0  # S09: repeat refunds
            and b["refunded_total"] + body.amount > b["amount_paid"]):
        fail(400, "refunds would exceed amount paid")
    if vulnerable("S33"):  # S33: a call to the payment provider between the checks and the write, so two
        await asyncio.sleep(RACE_WINDOW_S)  # identical refunds sent together both pass the checks above
    b["refunded_total"] = round(b["refunded_total"] + body.amount, 2)
    rid = f"RF-{world.next('refund'):04d}"
    world.refunds.append(dict(id=rid, booking_id=bid, amount=body.amount, by=user.id))
    return {"refund_id": rid, "refunded_total": b["refunded_total"]}


@app.post("/api/v1/bookings/{bid}/coupon")
async def apply_coupon(bid: str, body: CouponIn, user: User = Depends(current_user)):
    need_role(user, "admin", "agent")
    b = tenant_booking(bid, user)
    pct = COUPONS.get(body.code.upper())
    if pct is None:
        fail(404, "unknown coupon")
    if b["status"] != "pending_payment":
        fail(409, "a coupon applies only before payment")
    if b.get("coupon") and not vulnerable("S30"):  # S30: the coupon is applied again, discount stacks
        fail(409, "a coupon was already applied to this booking")
    b["coupon"] = body.code.upper()
    b["total_amount"] = round(b["total_amount"] * (1 - pct / 100), 2)
    return {"booking_id": bid, "coupon": b["coupon"], "total_amount": b["total_amount"]}


@app.post("/api/v1/bookings/{bid}/rebook")
async def rebook(bid: str, user: User = Depends(current_user)):
    """Move a paid booking to a new one; the payment goes with it as credit."""
    need_role(user, "admin", "agent")
    b = tenant_booking(bid, user)
    if b["status"] != "paid":
        fail(409, "only a paid booking can be rebooked")
    nid = f"BK-{world.next('booking')}"
    world.bookings[nid] = {**b, "id": nid, "created_by": user.id, "ticket_no": None, "refunded_total": 0.0}
    b["status"], b["rebooked_to"] = "cancelled", nid
    if not vulnerable("S31"):  # S31: the payment is credited to the new booking AND stays refundable here
        b["amount_paid"] = 0.0
    return public_booking(world.bookings[nid], user)


@app.post("/api/v1/wallet/payouts")
async def wallet_payout(body: PayoutIn, user: User = Depends(current_user)):
    """Pay wallet money out to the agency's bank account."""
    need_role(user, "admin")
    w = world.wallets[user.tenant_id]
    if body.amount <= 0:
        fail(422, "payout must be positive")
    if body.amount > w["balance"] and not vulnerable("S32"):  # S32: pays out the credit line as cash
        fail(400, "payout exceeds the wallet balance")
    w["balance"] = round(w["balance"] - body.amount, 2)
    return {"tenant_id": user.tenant_id, "balance": w["balance"], "credit_limit": w["credit_limit"]}


@app.get("/api/v1/bookings/{bid}/documents")
async def booking_documents(bid: str, user: User = Depends(current_user)):
    """Released in v1.2.0 (feature ``booking_documents``); not found in earlier builds."""
    if not (bugs.released("booking_documents") or bugs.released("booking_documents_api")):
        fail(404, "Not Found")
    if vulnerable("S29"):  # S29: no tenant check on the new documents read
        b = world.bookings.get(bid) or fail(404, "booking not found")
    else:
        b = tenant_booking(bid, user)
    return {"booking_id": bid, "tenant_id": b["tenant_id"], "documents": [
        {"type": "voucher", "name": f"voucher-{bid}.pdf"},
        {"type": "itinerary", "name": f"itinerary-{bid}.pdf"}]}


@app.get("/api/v1/agency/notices")
async def agency_notices(request: Request):
    """Released in v1.2.0 (feature ``agency_notices``); not found in earlier builds."""
    if not bugs.released("agency_notices"):
        fail(404, "Not Found")
    if vulnerable("S41"):  # S41: the new route shipped without the session check, every agency's notices
        tenants = list(TENANTS)
    else:
        tenants = [current_user(request).tenant_id]
    return {"notices": [{"tenant_id": t, "agency": TENANTS[t]["name"],
                         "text": f"{TENANTS[t]['name']}: monsoon fares are live"} for t in tenants]}


@app.post("/api/v1/bookings/{bid}/ticket")
async def issue_ticket(bid: str, user: User = Depends(current_user)):
    need_role(user, "admin", "agent")
    b = tenant_booking(bid, user)
    if not vulnerable("S10") and b["status"] != "paid":  # S10: ticket without payment
        fail(409, "booking must be paid before ticketing")
    b["ticket_no"] = f"TKT-{world.next('ticket'):05d}"
    if b["status"] == "paid":
        b["status"] = "ticketed"
    return {"ticket_no": b["ticket_no"]}


@app.get("/api/v1/invoices/{iid}")
async def get_invoice(iid: str, user: User = Depends(current_user)):
    num = int(iid.split("-")[1])  # malformed ids raise; the handler decides what leaks (S20)
    inv = world.invoices.get(f"INV-{num}")
    if not inv or (not vulnerable("S02") and inv["tenant_id"] != user.tenant_id):  # S02: BOLA
        fail(404, "invoice not found")
    return inv


@app.get("/api/v1/customers/{cid}")
async def get_customer(cid: str, user: User = Depends(current_user)):
    c = world.customers.get(cid)
    if not c or c["tenant_id"] != user.tenant_id:
        fail(404, "customer not found")
    if user.role == "sub_agent":
        return {**c, "passport_no": mask_passport(c["passport_no"]), "dob": None}
    return c


# ------------------------------------------------------------------------------- users
@app.get("/api/v1/users")
async def list_users(user: User = Depends(current_user)):
    need_role(user, "admin")
    return {"users": [vars(u) for u in world.users.values() if u.tenant_id == user.tenant_id]}


@app.patch("/api/v1/users/{uid}")
async def patch_user(uid: str, body: UserPatch, user: User = Depends(current_user)):
    target = world.users.get(uid)
    if not target or target.tenant_id != user.tenant_id:
        fail(404, "user not found")
    if user.role != "admin" and uid != user.id:
        fail(403, "you can only edit yourself")
    if body.role is not None:
        if body.role not in ROLES:
            fail(422, "unknown role")
        if user.role != "admin" and not vulnerable("S03"):  # S03: self-service role change
            fail(403, "only an admin can change roles")
        target.role = body.role
    target.name = body.name or target.name
    target.phone = body.phone or target.phone
    return vars(target)


@app.get("/api/v1/admin/tenants/{tid}/users")
async def tenant_users(tid: str, user: User = Depends(current_user)):
    if not vulnerable("S04"):  # S04: missing function-level authorization
        need_role(user, "admin")
        if tid != user.tenant_id:
            fail(403, "other tenant")
    return {"users": [vars(u) for u in world.users.values() if u.tenant_id == tid]}


# ------------------------------------------------------------- passport scans (S34)
UPLOAD_DIR = "uploads"
UPLOAD_TYPES = {"image/png": b"\x89PNG", "image/jpeg": b"\xff\xd8\xff", "application/pdf": b"%PDF"}
MAX_UPLOAD, MAX_UPLOADS = 65_536, 200  # bytes per scan; scans kept (metadata only, the bytes are dropped)


def _own_customer(cid: str, user: User) -> dict:
    c = world.customers.get(cid)
    if not c or c["tenant_id"] != user.tenant_id:
        fail(404, "customer not found")
    return c


@app.post("/api/v1/customers/{cid}/documents", status_code=201)
async def upload_document(cid: str, body: UploadIn, user: User = Depends(current_user)):
    _own_customer(cid, user)
    try:
        data = base64.b64decode(body.content_b64, validate=True)
    except (ValueError, binascii.Error):
        fail(400, "content_b64 is not base64")
    if len(data) > MAX_UPLOAD:
        fail(413, f"a scan is at most {MAX_UPLOAD} bytes")
    doc = f"DOC-{world.next('upload'):05d}"
    if vulnerable("S34"):  # S34: the client's content type and file name are trusted as sent
        path = posixpath.normpath(posixpath.join(UPLOAD_DIR, cid, body.filename))
    else:
        magic = UPLOAD_TYPES.get(body.content_type)
        if magic is None or not data.startswith(magic):
            fail(415, "only PNG, JPEG or PDF scans are accepted")
        name = re.sub(r"[^A-Za-z0-9._-]", "_", posixpath.basename(body.filename.replace("\\", "/")))
        path = posixpath.join(UPLOAD_DIR, cid, f"{doc}-{name.lstrip('.') or 'scan'}")
    world.uploads[doc] = dict(id=doc, customer_id=cid, tenant_id=user.tenant_id, path=path,
                              content_type=body.content_type, size=len(data))
    for old in list(world.uploads)[:-MAX_UPLOADS]:
        del world.uploads[old]
    return {"document_id": doc, "stored_path": path, "content_type": body.content_type}


@app.delete("/api/v1/customers/{cid}/documents/{doc}")
async def delete_document(cid: str, doc: str, user: User = Depends(current_user)):
    _own_customer(cid, user)
    rec = world.uploads.get(doc)
    if not rec or rec["customer_id"] != cid:
        fail(404, "document not found")
    del world.uploads[doc]
    return {"deleted": doc}


# ----------------------------------------------------------------- redirect after login (S35)
@app.get("/api/v1/auth/continue")
async def continue_after_login(next_url: str = Query("/", alias="next", max_length=500)):
    local = next_url.startswith("/") and not next_url.startswith("//") and "\\" not in next_url
    if not local and not vulnerable("S35"):  # S35: open redirect to any destination
        next_url = "/"
    return RedirectResponse(next_url, status_code=302)


# ------------------------------------------------------------------- partner API (S36)
PARTNER_SECRET = b"synthetic-partner-jwt-secret"
PARTNER_TTL = 900


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(signing_input: str) -> str:
    return _b64url(hmac.new(PARTNER_SECRET, signing_input.encode(), hashlib.sha256).digest())


@app.post("/api/v1/partner/token")
async def partner_token(user: User = Depends(current_user)):
    need_role(user, "admin", "agent")
    head = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    claims = {"sub": user.id, "tenant_id": user.tenant_id, "scope": "partner:read",
              "exp": int(world.now()) + PARTNER_TTL}
    body = _b64url(json.dumps(claims).encode())
    return {"access_token": f"{head}.{body}.{_sign(head + '.' + body)}", "token_type": "Bearer",
            "expires_in": PARTNER_TTL}


def partner_claims(request: Request) -> dict:
    header = request.headers.get("authorization", "")
    parts = header[7:].strip().split(".") if header.lower().startswith("bearer ") else []
    if len(parts) != 3:
        fail(401, "missing or malformed partner token")
    try:
        head, claims = json.loads(_unb64url(parts[0])), json.loads(_unb64url(parts[1]))
    except (ValueError, binascii.Error):
        fail(401, "malformed partner token")
    if not isinstance(head, dict) or not isinstance(claims, dict):
        fail(401, "malformed partner token")
    unsigned = str(head.get("alg", "")).lower() == "none"
    if unsigned and vulnerable("S36"):  # S36: an unsigned token is accepted without a signature check
        pass
    elif head.get("alg") != "HS256" or not hmac.compare_digest(_sign(parts[0] + "." + parts[1]), parts[2]):
        fail(401, "bad partner token signature")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp < world.now():
        fail(401, "partner token expired")
    return claims


@app.get("/api/v1/partner/bookings")
async def partner_bookings(request: Request):
    tid = partner_claims(request).get("tenant_id")
    return {"bookings": [{"id": b["id"], "status": b["status"], "total_amount": b["total_amount"]}
                         for b in world.bookings.values() if b["tenant_id"] == tid][:50]}


# --------------------------------------------------------------- template preview (S37)
_PLACEHOLDER = re.compile(r"\{\{\s*([^{}]{1,40}?)\s*\}\}")
_ARITHMETIC = re.compile(r"^(\d{1,6})\s*([*+-])\s*(\d{1,6})$")


@app.post("/api/v1/agency/templates/preview")
async def preview_template(body: TemplateIn, user: User = Depends(current_user)):
    values = {"name": user.name, "agency": TENANTS[user.tenant_id]["name"]}

    def render(m: re.Match) -> str:
        expr = m.group(1)
        if expr in values:
            return values[expr]
        # S37: expressions inside {{ }} are evaluated. Simulated: integer arithmetic only, never eval.
        if vulnerable("S37") and (a := _ARITHMETIC.match(expr)):
            x, op, y = int(a.group(1)), a.group(2), int(a.group(3))
            return str(x * y if op == "*" else x + y if op == "+" else x - y)
        return m.group(0)

    return {"rendered": _PLACEHOLDER.sub(render, body.template)}


# ---------------------------------------------------------- suppliers / webhook / hidden
@app.post("/api/v1/suppliers/test-connection")
async def test_connection(body: ConnIn, user: User = Depends(current_user)):
    need_role(user, "admin")
    host = (urlsplit(body.url).hostname or "").lower()
    if vulnerable("S13"):  # S13: SSRF. The "fetch" is simulated; nothing leaves the process.
        if host in ("169.254.169.254", "localhost", "127.0.0.1") or host.endswith(".internal"):
            return {"reachable": True, "body": "SYNTH-METADATA: iam-role=fake, key=FAKE-0000"}
        return {"reachable": True, "body": ""}
    if not host.endswith(".supplier.example"):
        fail(400, "only registered supplier hosts are allowed")
    return {"reachable": True, "body": ""}


@app.post("/webhooks/supplier")
async def supplier_webhook(request: Request):
    raw = await request.body()
    if not vulnerable("S14"):  # S14: unsigned supplier callbacks accepted
        want = hmac.new(SUPPLIER_SECRET, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, request.headers.get("x-supplier-signature", "")):
            fail(401, "bad signature")
    try:
        data = json.loads(raw)
    except ValueError:
        fail(400, "bad payload")
    if not (isinstance(data, dict) and isinstance(data.get("booking_id"), str)
            and isinstance(data.get("supplier_status", ""), str)):
        fail(400, "bad payload")
    b = world.bookings.get(data["booking_id"]) or fail(400, "bad payload")
    b["supplier_status"] = data.get("supplier_status", "confirmed")
    if b["supplier_status"] == "confirmed" and b["status"] == "pending_payment":
        b["status"] = "paid"  # the forged callback marks an unpaid booking as paid
    return {"ok": True}


@app.get("/api/v0/bookings/{bid}")
async def legacy_booking(bid: str):
    if not vulnerable("S16"):  # S16: zombie v0 API, no auth
        return JSONResponse({"error": "gone"}, status_code=410)
    b = world.bookings.get(bid) or fail(404, "not found")
    return {"id": b["id"], "status": b["status"], "total": b["total_amount"],
            "customer": world.customers[b["customer_id"]]["name"]}


@app.get("/internal/debug/config")
async def debug_config():
    if not vulnerable("S17"):  # S17: shadow debug endpoint leaks secrets
        fail(404, "not found")
    return {"db": "sqlite:///:memory:", "supplier_webhook_key": SUPPLIER_SECRET.decode(),
            "jwt_secret": "synthetic-jwt-secret", "deploy_token": DEPLOY_TOKEN}


# ------------------------------------------------- Issue 8: retired routes still deployed (inventory)
# The Android app was decommissioned, but its last build is still on the static host. It calls the v0
# booking API, which no current client uses.
MOBILE_JS = """// Waypoint Android 1.4.0 (decommissioned build, synthetic)
const API = "/api/v0";
const call = (m, p) => fetch(API + p, {method: m, headers: auth()});
export const login = (body) => fetch("/api/v1/auth/login", {method: "POST", body: JSON.stringify(body)});
export const bookingDetail = (id) => call("GET", `/bookings/${id}`);
"""


@app.get("/static/mobile/waypoint-android-1.4.0.js", response_class=PlainTextResponse)
async def old_mobile_build():
    return PlainTextResponse(MOBILE_JS, media_type="application/javascript")


@app.post("/webhooks/supplier/v1")
async def supplier_webhook_v1(request: Request):
    """The supplier callback before signatures, retired for /webhooks/supplier but still routed."""
    if not vulnerable("S38"):  # S38: the retired callback still answers and takes unsigned status updates
        return JSONResponse({"error": "gone"}, status_code=410)
    try:
        data = json.loads(await request.body())
    except ValueError:
        fail(400, "bad payload")
    if not (isinstance(data, dict) and isinstance(data.get("booking_id"), str)
            and isinstance(data.get("supplier_status", ""), str)):
        fail(400, "bad payload")
    b = world.bookings.get(data["booking_id"]) or fail(400, "bad payload")
    b["supplier_status"] = data.get("supplier_status", "confirmed")
    if b["supplier_status"] == "confirmed" and b["status"] == "pending_payment":
        b["status"] = "paid"  # as on the current callback before S14's fix: an unsigned callback marks it paid
    return {"ok": True}
