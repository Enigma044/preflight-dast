"""Injection, server-side and API-hygiene checks: INV-12 to INV-16 and INV-31 to INV-35 (specs/invariants.md).

Safe by design. Nothing extracts data: the SQL check compares row counts of an always-true and an
always-false condition (no UNION, and an error string alone is never proof), the SSRF check only reads
what the target answers for an internal address, the template check sends an arithmetic canary, the upload
check sends a tiny synthetic file and deletes it, the redirect check never follows the redirect, and the
rate-limit check sends a small burst inside the gateway's own rate cap. Each variation changes one thing.
"""

from __future__ import annotations

import base64
import binascii
import json
import posixpath
import re
from typing import Any

from preflight.discovery.invariant_schema import CheckPlan

from .client import Exchange, Inconclusive
from .identity_checks import LOGIN, label, route, sign_in
from .oracle import Account, CheckContext, CheckResult, fill, first_param


def _result(plan: CheckPlan, violated: list[str], control_ok: bool | None, proof: list[Exchange],
            control: list[Exchange], note: str = "", **impact: Any) -> CheckResult:
    return CheckResult(plan.invariant_id, bool(violated), control_ok, proof, note,
                       {"variations": violated, **impact} if violated else impact, control)


def _endpoint(ctx: CheckContext, plan: CheckPlan) -> dict[str, Any]:
    for e in ctx.amap.get("endpoints", []):
        if e.get("method") == plan.method and e.get("path") == plan.endpoint:
            return e
    raise Inconclusive(f"{plan.method} {plan.endpoint} is not in the API map")


def _field(names: Any, pattern: str, what: str) -> str:
    found = next((n for n in (names or {}) if re.search(pattern, str(n), re.IGNORECASE)), None)
    if found is None:
        raise Inconclusive(f"no {what} field in the mapped request")
    return str(found)


def _agent(ctx: CheckContext) -> Account:
    return next((a for a in ctx.accounts if a.role == "agent"), None) or ctx.accounts[0]


# -- INV-12 a query parameter cannot change the meaning of the query (SQL injection) -------------------
TRUE_SUFFIX, FALSE_SUFFIX = "' AND '1'='1", "' AND '1'='2"
MAX_PARAMS = 3


def _rows(ex: Exchange) -> int | None:
    data = ex.json()
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        return next((len(v) for v in data.values() if isinstance(v, list)), None)
    return None


def inv12_sql_injection(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx = ctx.flow.find("GET", plan.endpoint)
    params = {k: v for k, v in ctx.flow.steps[idx].query.items() if isinstance(v, str) and v}
    if not params:
        raise Inconclusive("the recorded request has no text query parameter to vary")
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)

    def send(query: dict[str, str], text: str) -> Exchange:
        return ctx.call("GET", req.path, token=req.token, params=query, label=text, actor=req.session or "")

    base = send(params, "normal: the recorded query")
    n = _rows(base)
    if not base.ok or not n:
        return _result(plan, [], False if with_control else None, [], [base])
    for name in sorted(params)[:MAX_PARAMS]:
        yes = send({**params, name: params[name] + TRUE_SUFFIX},
                   label("boolean", f"{name} with an always-true condition added"))
        no = send({**params, name: params[name] + FALSE_SUFFIX},
                  label("boolean", f"{name} with an always-false condition added"))
        # Injected: the true condition gives back exactly the normal rows, the false one gives none. A
        # parameterised query treats both as an unknown value and finds nothing for either.
        if yes.ok and no.ok and _rows(yes) == n and _rows(no) == 0:
            return _result(plan, ["boolean"], True if with_control else None, [yes, no], [base],
                           parameter=name, rows_normal=n, rows_true=n, rows_false=0)
    return _result(plan, [], True if with_control else None, [], [base])


# -- INV-13 the server never fetches an internal address for a client (SSRF) ---------------------------
URL_FIELD = r"^(url|uri|endpoint|host|target|callback_url|webhook_url)$"
INTERNAL_URLS = ("http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/computeMetadata/v1/")
PUBLIC_URL = "https://www.example.com/"
METADATA = re.compile(r"meta-?data|iam[-_ ]?role|instance-id|ami-id|access[-_ ]?key", re.IGNORECASE)


def inv13_ssrf(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    field = _field(_endpoint(ctx, plan).get("body_fields"), URL_FIELD, "URL")
    admin = ctx.account("admin")
    token = ctx.login(admin).token
    normal = ctx.call(plan.method, plan.endpoint, token=token, json={field: PUBLIC_URL}, actor=admin.name,
                      label="normal: a public address")
    # The control is that the endpoint answers this account: a 2xx, or a refusal of the address (4xx other
    # than an auth or not-found answer). An internal address must never be fetched either way.
    control_ok = normal.status < 500 and normal.status not in (401, 403, 404)
    if with_control and not control_ok:
        return _result(plan, [], False, [], [normal])
    for url in INTERNAL_URLS:
        ex = ctx.call(plan.method, plan.endpoint, token=token, json={field: url}, actor=admin.name,
                      label=label("internal_address", f"ask the server to fetch {url}"))
        if ex.ok and METADATA.search(ex.raw):
            return _result(plan, ["internal_address"], control_ok if with_control else None, [ex], [normal],
                           internal_url=url)
    return _result(plan, [], control_ok if with_control else None, [], [normal])


# -- INV-14 a supplier callback is accepted only with a valid signature ---------------------------------
CALLBACK = {"supplier_status": "confirmed"}  # the supplier callback contract: our booking id + its status
WEBHOOK_ACTOR = "unsigned supplier callback"  # who sends it: no persona, so the plan approval names this


def inv14_unsigned_webhook(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    create = route(ctx, "POST", r"/bookings$")
    read = route(ctx, "GET", "^" + re.escape(create) + r"/\{[^}]+\}$")  # the same API version's read
    idx = ctx.flow.find("POST", create)
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    made = ctx.send(req, "setup: create our own booking, not paid")
    data = made.json()
    bid = data.get("id") or data.get("booking_id") if isinstance(data, dict) else None
    if not made.ok or not isinstance(bid, str):
        raise Inconclusive(f"could not create our own unpaid booking: HTTP {made.status}")
    detail = fill(read, **{first_param(read): bid})

    def status(text: str) -> tuple[Exchange, Any]:
        ex = ctx.call("GET", detail, token=req.token, label=text, actor=req.session or "")
        body = ex.json()
        return ex, body.get("status") if isinstance(body, dict) else None

    before, was = status("normal: our booking is waiting for payment")
    control_ok = before.ok and was not in (None, "paid")
    if with_control and not control_ok:
        return _result(plan, [], False, [], [before])
    forged = ctx.call(plan.method, plan.endpoint, json={"booking_id": bid, **CALLBACK},
                      label=label("unsigned", "a supplier callback with no signature"),
                      actor=WEBHOOK_ACTOR)
    after, now = status(label("unsigned", "read our booking after the callback"))
    paid = forged.ok and now == "paid" and was != "paid"
    return _result(plan, ["unsigned"] if paid else [], control_ok if with_control else None,
                   [forged, after] if paid else [], [before], booking_marked_paid_without_payment=paid)


# -- INV-15 an upload keeps its declared type and stays inside the upload folder ------------------------
SCAN = b"\x89PNG\r\n\x1a\n" + b"preflight synthetic scan"
CANARY_HTML = b"<!-- preflight canary: harmless -->"
MAX_TRIES = 4


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _doc(ex: Exchange) -> tuple[str | None, str | None]:
    data = ex.json() if ex.ok else None
    if not isinstance(data, dict):
        return None, None
    doc = data.get("document_id") or data.get("id")
    where = next((v for k, v in data.items() if re.search(r"path|location|key", k, re.IGNORECASE)), None)
    return (doc if isinstance(doc, str) else None), (where if isinstance(where, str) else None)


def inv15_file_access(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    fields = _endpoint(ctx, plan).get("body_fields")
    f_name = _field(fields, r"file_?name|^name$", "file name")
    f_type = _field(fields, r"content_?type|mime", "content type")
    f_data = _field(fields, r"content_b64|base64|b64|^data$|^content$", "file content")
    param = first_param(plan.endpoint)
    acct = _agent(ctx)
    token = ctx.login(acct).token
    made: list[tuple[str, str]] = []  # (path, document id) to delete afterwards

    def upload(path: str, name: str, ctype: str, raw: bytes, text: str) -> Exchange:
        ex = ctx.call("POST", path, token=token, json={f_name: name, f_type: ctype, f_data: _b64(raw)},
                      label=text, actor=acct.name)
        doc, _ = _doc(ex)
        if doc:
            made.append((path, doc))
        return ex

    try:
        normal, folder, path = None, None, ""
        for value in ctx.examples(plan.endpoint)[:MAX_TRIES]:  # a record of this account's own tenant
            path = fill(plan.endpoint, **{param: value})
            normal = upload(path, "preflight-scan.png", "image/png", SCAN, "normal: a small PNG scan")
            if normal.ok:
                break
        if normal is None or not normal.ok:
            return _result(plan, [], False if with_control else None, [], [normal] if normal else [])
        _, stored = _doc(normal)
        folder = posixpath.dirname(stored) if stored else None
        violated, proof = [], []
        typed = upload(path, "preflight-scan.png", "text/html", CANARY_HTML,
                       label("content_type", "an HTML file declared as text/html"))
        if typed.ok:
            violated.append("content_type")
            proof.append(typed)
        escaped = upload(path, "../../preflight-canary.png", "image/png", SCAN,
                         label("path_traversal", "a PNG whose name climbs out of the upload folder"))
        if escaped.ok:
            _, where = _doc(escaped)
            if where is None or folder is None:
                raise Inconclusive("the upload response does not say where the file was stored")
            inside = posixpath.normpath(where).startswith(folder.rstrip("/") + "/")
            if not inside:
                violated.append("path_traversal")
                proof.append(escaped)
        return _result(plan, violated, True if with_control else None, proof, [normal], upload_folder=folder)
    finally:
        _delete(ctx, plan, made, token, acct)


def _delete(ctx: CheckContext, plan: CheckPlan, made: list[tuple[str, str]], token: str,
            acct: Account) -> None:
    try:
        route(ctx, "DELETE", re.escape(plan.endpoint) + r"/\{[^}]+\}$")
    except Inconclusive:
        return  # no delete endpoint mapped; the scans are tiny synthetic files
    for path, doc in made:
        ctx.call("DELETE", f"{path}/{doc}", token=token, label="clean up: delete the uploaded test file",
                 actor=acct.name)


# -- INV-16 errors never leak a stack trace or internals --------------------------------------------
MALFORMED = "pf-x'"
TRACE = re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+|\b[A-Z]\w*Error\(|"
                   r"\bat [\w.$]+\([\w.]+:\d+\)")


def inv16_error_leak(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    param = first_param(plan.endpoint)  # inconclusive when the path has no id to send malformed
    acct = _agent(ctx)
    token = ctx.login(acct).token
    bad = ctx.call("GET", fill(plan.endpoint, **{param: MALFORMED}), token=token, actor=acct.name,
                   label=label("malformed_id", "an id the server cannot parse"))
    leaked = bad.status >= 500 and TRACE.search(bad.raw) is not None
    control: list[Exchange] = []
    control_ok = None
    # The baseline (a well-formed id gets an ordinary answer) runs when it can change the verdict: before a
    # finding, or when the session itself was refused. A generic error needs no baseline to be clean.
    if with_control and (leaked or bad.status in (401, 403)):
        ids = ctx.examples(plan.endpoint)[:1]
        normal = ctx.call("GET", fill(plan.endpoint, **{param: ids[0] if ids else "1"}), token=token,
                          label="normal: a well-formed id", actor=acct.name)
        control, control_ok = [normal], normal.status < 500 and normal.status not in (401, 403)
    return _result(plan, ["malformed_id"] if leaked else [], control_ok, [bad] if leaked else [], control)


# -- INV-31 login is rate limited, and says so ---------------------------------------------------------
BURST = 5  # a small burst, inside the gateway's own rate cap
RATE_HEADERS = ("ratelimit", "ratelimit-limit", "ratelimit-remaining", "ratelimit-policy",
                "x-ratelimit-limit", "x-ratelimit-remaining", "retry-after")


def inv31_rate_limit(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    if not re.search(LOGIN, plan.endpoint):
        raise Inconclusive("the rate-limit check sends logins: it runs on the login endpoint only")
    who = ctx.personas.need_attacker()
    sent: list[Exchange] = []
    for n in range(BURST):
        ex, _ = sign_in(ctx, who.email, who.password, who.name,
                        label("no_rate_limit", f"login {n + 1} of a burst of {BURST}"))
        sent.append(ex)
        if ex.status == 429 or any(h in ex.headers for h in RATE_HEADERS):
            break  # limited, or the server says what its limit is: stop at once
    control_ok = sent[0].ok or sent[0].status == 429
    unlimited = len(sent) == BURST and all(ex.ok and not any(h in ex.headers for h in RATE_HEADERS)
                                           for ex in sent)
    return _result(plan, ["no_rate_limit"] if unlimited else [], control_ok if with_control else None,
                   [sent[-1]] if unlimited else [], sent[:1], burst=len(sent))


# -- INV-32 an endpoint that needs a session refuses an anonymous call --------------------------------
def inv32_anonymous_access(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    param = first_param(plan.endpoint) if "{" in plan.endpoint else ""
    path, normal = plan.endpoint, None
    if param:
        for value in ctx.examples(plan.endpoint)[:MAX_TRIES]:
            for acct in ctx.accounts:
                path = fill(plan.endpoint, **{param: value})
                normal = ctx.call("GET", path, token=ctx.login(acct).token, actor=acct.name,
                                  label="normal: a signed-in call")
                if normal.ok:
                    break
            if normal is not None and normal.ok:
                break
    else:
        acct = _agent(ctx)
        normal = ctx.call("GET", path, token=ctx.login(acct).token, actor=acct.name,
                          label="normal: a signed-in call")
    if normal is None or not normal.ok:
        return _result(plan, [], False if with_control else None, [], [normal] if normal else [])
    anon = ctx.call("GET", path, label=label("anonymous", "the same call without credentials"))
    opened = anon.ok and bool(anon.raw.strip())
    return _result(plan, ["anonymous"] if opened else [], True if with_control else None,
                   [anon] if opened else [], [normal])


# -- INV-33 a redirect goes only to this site -----------------------------------------------------------
REDIRECT_PARAM = r"^(next|redirect(_uri|_url|_to)?|return(_to|_url)?|continue|dest(ination)?|goto|url)$"
CANARY_HOST = "preflight-canary.invalid"  # the reserved .invalid name never resolves; nothing follows it


# The host a browser would go to: an absolute or scheme-relative URL (a backslash counts as a slash, as
# browsers treat it). No network module here: agent code reaches the network only through the gateway.
AUTHORITY = re.compile(r"^\s*(?:[a-z][a-z0-9+.-]*:)?[/\\]{2}([^/\\?#]*)", re.IGNORECASE)


def _host(location: str) -> str:
    m = AUTHORITY.match(location)
    if not m:
        return ""  # a local path
    host = m.group(1).rpartition("@")[2]
    return (host[1:host.index("]")] if host.startswith("[") and "]" in host else host.split(":")[0]).lower()


def inv33_open_redirect(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    name = _field(_endpoint(ctx, plan).get("query_params"), REDIRECT_PARAM, "redirect")
    off = ctx.call("GET", plan.endpoint, params={name: f"//{CANARY_HOST}/"},
                   label=label("off_site", "a destination on another site"))
    away = 300 <= off.status < 400 and _host(off.headers.get("location", "")) == CANARY_HOST
    if 300 <= off.status < 400 and not away and _host(off.headers.get("location", "")) == "":
        return _result(plan, [], None, [], [off])  # sent back to this site: the answer is its own baseline
    normal = ctx.call("GET", plan.endpoint, params={name: "/"}, label="normal: a destination on this site")
    control_ok = 300 <= normal.status < 400 and _host(normal.headers.get("location", "")) == ""
    return _result(plan, ["off_site"] if away else [], control_ok if with_control else None,
                   [off] if away else [], [normal], location_host=CANARY_HOST if away else None)


# -- INV-34 a token is accepted only with a valid signature --------------------------------------------
def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _jwt(obj: Any) -> str | None:
    for v in (obj.values() if isinstance(obj, dict) else ()):
        if isinstance(v, str) and v.count(".") == 2:
            try:
                head = json.loads(_unb64(v.split(".")[0]))
            except (ValueError, binascii.Error):
                continue
            if isinstance(head, dict) and "alg" in head:
                return v
    return None


def inv34_unsigned_token(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    prefix = "/".join(plan.endpoint.split("/")[:4])  # e.g. /api/v1/partner: the token comes from that API
    issuer = route(ctx, "POST", "^" + re.escape(prefix) + r"/.*token$")
    acct = _agent(ctx)
    got = ctx.call("POST", issuer, token=ctx.login(acct).token, label="get a token for this API",
                   actor=acct.name)
    jwt = _jwt(got.json())
    if not got.ok or jwt is None:
        raise Inconclusive(f"no signed token from {issuer}: HTTP {got.status}")

    def call(token: str, text: str) -> Exchange:
        return ctx.call("GET", plan.endpoint, headers={"Authorization": f"Bearer {token}"}, label=text,
                        actor=acct.name)

    normal = call(jwt, "normal: the signed token")
    if with_control and not normal.ok:
        return _result(plan, [], False, [], [normal])
    unsigned = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    forged = call(f"{unsigned}.{jwt.split('.')[1]}.", label("alg_none", "the same claims, alg none, no "
                                                                        "signature"))
    return _result(plan, ["alg_none"] if forged.ok else [], normal.ok if with_control else None,
                   [forged] if forged.ok else [], [normal])


# -- INV-35 a template field is text, never evaluated ------------------------------------------------
CANARY_EXPR, CANARY_VALUE = "{{7*191}}", "1337"


def inv35_template_injection(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    field = _field(_endpoint(ctx, plan).get("body_fields"), r"template|body|message|text|content|subject",
                   "template text")
    acct = _agent(ctx)
    token = ctx.login(acct).token
    canary = ctx.call(plan.method, plan.endpoint, token=token, json={field: f"total {CANARY_EXPR}"},
                      actor=acct.name, label=label("expression", "an arithmetic canary in the template"))
    evaluated = canary.ok and CANARY_VALUE in canary.raw and CANARY_EXPR not in canary.raw
    if canary.ok and not evaluated and CANARY_EXPR in canary.raw:
        return _result(plan, [], None, [], [canary])  # rendered as text: the answer is its own baseline
    plain = "preflight control text"
    normal = ctx.call(plan.method, plan.endpoint, token=token, json={field: plain}, actor=acct.name,
                      label="normal: plain text")
    control_ok = normal.ok and plain in normal.raw
    return _result(plan, ["expression"] if evaluated else [], control_ok if with_control else None,
                   [canary] if evaluated else [], [normal])
