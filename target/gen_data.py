"""Generate synthetic traffic for the target: 30/90-day access logs and a HAR of normal journeys.

Output (git-ignored) goes to ``target/data/``. Deterministic: same seed, same logs and routes (the
HAR differs only in its random session tokens). Fake data only.
Run: ``python -m target.gen_data``.

Shape of the logs (what inventory should later discover):
* active: the /api/v1 routes, steady traffic through the last 30 days;
* zombie: /api/v0/bookings/{id}, traffic only 35-90 days ago, nothing since;
* shadow: /internal/debug/config and the supplier webhook, rare and from internal callers,
  never referenced by the front-end bundle;
* zombie: the retired supplier callback /webhooks/supplier/v1 (S38), nothing in the last 40 days.
* active: Issue 7's routes (password change, documents, redirect, partner API, template preview), a little
  traffic each day.

``access_logs.export.json`` declares the export's window, sampling and covered paths (Issue 8).

Identity traffic comes from its own random stream, so the rows above are the same as before it existed.
The mail sink and the fixture reset are test infrastructure: they appear in neither the logs nor the HAR.
"""

from __future__ import annotations

import json
import os
import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from . import bugs
from .app import FEATURE_ROUTES, app
from .store import (
    ATTACKER_EMAIL,
    DEPLOY_TOKEN,
    PASSWORD,
    VICTIMS,
    mailbox_key,
    persona_password,
    victim_email,
    world,
)

OUT = Path(__file__).resolve().parent / "data"
ANCHOR = datetime(2026, 11, 19, tzinfo=UTC)

# (method, path template, weight, roles that call it)
ACTIVE = [
    ("POST", "/api/v1/auth/login", 10, ("admin", "agent", "sub_agent")),
    ("GET", "/api/v1/me", 8, ("admin", "agent", "sub_agent")),
    ("GET", "/api/v1/search", 30, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/holds", 12, ("agent", "sub_agent")),
    ("POST", "/api/v1/bookings", 8, ("agent", "admin")),
    ("GET", "/api/v1/bookings", 9, ("admin", "agent", "sub_agent")),
    ("GET", "/api/v1/bookings/{booking}", 14, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/bookings/{booking}/pay", 6, ("agent", "admin")),
    ("POST", "/api/v1/bookings/{booking}/cancel", 2, ("agent", "admin")),
    ("POST", "/api/v1/bookings/{booking}/refunds", 1, ("admin",)),
    ("POST", "/api/v1/bookings/{booking}/ticket", 5, ("agent", "admin")),
    ("GET", "/api/v1/invoices/{invoice}", 4, ("agent", "admin")),
    ("GET", "/api/v1/customers/{customer}", 4, ("agent", "admin", "sub_agent")),
    ("GET", "/api/v1/users", 1, ("admin",)),
    ("PATCH", "/api/v1/users/{user}", 1, ("admin",)),
    ("POST", "/api/v1/auth/logout", 5, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/suppliers/test-connection", 0.2, ("admin",)),
]

IDENTITY = [
    ("POST", "/api/v1/auth/password-reset/request", 3, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/auth/password-reset/confirm", 2, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/auth/step-up", 2, ("admin", "agent", "sub_agent")),
    ("PATCH", "/api/v1/agency/profile/email", 1, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/agency/profile/email/confirm", 1, ("admin", "agent", "sub_agent")),
    ("GET", "/api/v1/wallet", 5, ("admin", "agent")),
    ("GET", "/api/v1/pnr/{pnr}", 6, ("admin", "agent", "sub_agent")),
]

# Routes the front end gained later (coupons, rebooking, payouts, the admin view): a little traffic each day.
LATER = [
    ("POST", "/api/v1/bookings/{booking}/coupon", 2, ("agent", "admin")),
    ("POST", "/api/v1/bookings/{booking}/rebook", 1, ("agent", "admin")),
    ("POST", "/api/v1/wallet/payouts", 1, ("admin",)),
    ("GET", "/api/v1/admin/tenants/{tenant}/users", 1, ("admin",)),
]

# Issue 7's routes in daily use: password change, passport scans, the post-login redirect, the partner API
# and template previews. Without traffic the inventory would call these live routes unused.
BRIEF = [
    ("POST", "/api/v1/me/password", 1, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/customers/{customer}/documents", 2, ("agent", "admin")),
    ("DELETE", "/api/v1/customers/{customer}/documents/{document}", 1, ("agent", "admin")),
    ("GET", "/api/v1/auth/continue", 3, ("admin", "agent", "sub_agent")),
    ("POST", "/api/v1/partner/token", 1, ("agent",)),
    ("GET", "/api/v1/partner/bookings", 2, ("agent",)),
    ("POST", "/api/v1/agency/templates/preview", 1, ("admin", "agent")),
]


def _fill(template: str, rnd: random.Random) -> str:
    if "{pnr}" in template:  # drawn only here, so the older templates use the stream as before
        return template.replace("{pnr}", rnd.choice(["PNR-1002", "PNR-2002"]))
    if "{tenant}" in template:
        return template.replace("{tenant}", rnd.choice(["T1", "T2"]))
    return (template.replace("{booking}", f"BK-{rnd.choice([1001, 1002, 2001, 2002, 3001, 3002])}")
            .replace("{invoice}", f"INV-{rnd.choice([1002, 2002, 3001])}")
            .replace("{customer}", f"C{rnd.randint(1, 4)}")
            .replace("{user}", f"u{rnd.randint(1, 6)}"))


def _line(ts: datetime, method: str, path: str, role: str, rnd: random.Random, source: str) -> dict:
    tenant = rnd.choice(["T1", "T2"])
    status = rnd.choices([200, 201, 400, 401, 403, 404, 409], [80, 4, 3, 3, 3, 4, 3])[0]
    return {"ts": ts.isoformat().replace("+00:00", "Z"), "method": method, "path": path,
            "status": status, "latency_ms": round(rnd.lognormvariate(4.2, 0.5), 1),
            "tenant": tenant, "role": role, "user": f"u{rnd.randint(1, 6)}", "source": source}


def access_logs(days: int, rnd: random.Random) -> list[dict]:
    rows: list[dict] = []
    weights = [w for _, _, w, _ in ACTIVE]
    for d in range(days):
        day = ANCHOR - timedelta(days=d)
        for _ in range(rnd.randint(80, 120)):  # ~100 calls/day on active routes
            method, tmpl, _, roles = rnd.choices(ACTIVE, weights)[0]
            ts = day.replace(hour=rnd.randint(4, 17), minute=rnd.randint(0, 59),
                             second=rnd.randint(0, 59))
            rows.append(_line(ts, method, _fill(tmpl, rnd), rnd.choice(roles), rnd, "partner-ip"))
        if 35 <= d < 90 and d % 4 == 0:  # zombie: only in older months
            ts = day.replace(hour=rnd.randint(4, 17), minute=rnd.randint(0, 59), second=0)
            rows.append(_line(ts, "GET", f"/api/v0/bookings/BK-{rnd.choice([1001, 1002])}",
                              "agent", rnd, "legacy-integration"))
        if d % 6 == 0:  # shadow: internal tooling, never in the front-end
            ts = day.replace(hour=rnd.randint(0, 3), minute=rnd.randint(0, 59), second=0)
            rows.append(_line(ts, "GET", "/internal/debug/config", "admin", rnd, "internal-tool"))
        if d % 3 == 0:
            ts = day.replace(hour=rnd.randint(0, 23), minute=rnd.randint(0, 59), second=0)
            rows.append(_line(ts, "POST", "/webhooks/supplier", "agent", rnd, "supplier-ip"))
    idr = random.Random(rnd.getrandbits(64))  # drawn last: the rows above do not change
    id_weights = [w for _, _, w, _ in IDENTITY]
    for d in range(days):
        day = ANCHOR - timedelta(days=d)
        for _ in range(idr.randint(6, 12)):
            method, tmpl, _, roles = idr.choices(IDENTITY, id_weights)[0]
            ts = day.replace(hour=idr.randint(4, 17), minute=idr.randint(0, 59), second=idr.randint(0, 59))
            rows.append(_line(ts, method, _fill(tmpl, idr), idr.choice(roles), idr, "partner-ip"))
    later = random.Random(idr.getrandbits(64))  # Issue 8, drawn after the rows above, which do not change
    later_weights = [w for _, _, w, _ in LATER]
    for d in range(days):
        day = ANCHOR - timedelta(days=d)
        for _ in range(later.randint(1, 3)):
            method, tmpl, _, roles = later.choices(LATER, later_weights)[0]
            ts = day.replace(hour=later.randint(4, 17), minute=later.randint(0, 59),
                             second=later.randint(0, 59))
            rows.append(_line(ts, method, _fill(tmpl, later), later.choice(roles), later, "partner-ip"))
        if 40 <= d < 90 and d % 6 == 0:  # S38: the retired supplier callback, silent for the last 40 days
            ts = day.replace(hour=later.randint(0, 23), minute=later.randint(0, 59), second=0)
            rows.append(_line(ts, "POST", "/webhooks/supplier/v1", "agent", later, "supplier-ip-legacy"))
    brief = random.Random(later.getrandbits(64))  # Issue 7, drawn last: the rows above do not change
    brief_weights = [w for _, _, w, _ in BRIEF]
    for d in range(days):
        day = ANCHOR - timedelta(days=d)
        for _ in range(brief.randint(2, 5)):
            method, tmpl, _, roles = brief.choices(BRIEF, brief_weights)[0]
            ts = day.replace(hour=brief.randint(4, 17), minute=brief.randint(0, 59),
                             second=brief.randint(0, 59))
            path = _fill(tmpl.replace("{document}", f"DOC-{brief.randint(1, 40):04d}"), brief)
            rows.append(_line(ts, method, path, brief.choice(roles), brief, "partner-ip"))
    rows.sort(key=lambda r: r["ts"])
    return rows


def log_export(days: int) -> dict:
    """What the log pipeline declares about its export: the window, the sampling and the paths it covers.
    Inventory calls a route a zombie only when this declaration and the rows show a complete window."""
    return {"synthetic": True, "note": "Synthetic access-log export of the local target; not TBO telemetry.",
            "from": (ANCHOR - timedelta(days=days - 1)).date().isoformat(), "to": ANCHOR.date().isoformat(),
            "sampling_rate": 1.0, "covers": ["/api/", "/internal/", "/webhooks/"]}


class Recorder:
    """Drives the target in-process and records each exchange as a HAR entry."""

    def __init__(self, client: TestClient):
        self.client, self.entries = client, []
        self.t = ANCHOR - timedelta(hours=2)

    def call(self, method: str, path: str, token: str | None = None, recorded: dict | None = None, **kw):
        """``recorded`` replaces the body written to the HAR, to keep one-time secrets out of it."""
        headers = {"authorization": f"Bearer {token}"} if token else {}
        resp = self.client.request(method, path, headers=headers, **kw)
        self.client.cookies.clear()  # one client plays every persona: no cookie may carry over
        body = recorded if recorded is not None else kw.get("json")
        self.entries.append({
            "startedDateTime": self.t.isoformat().replace("+00:00", "Z"),
            "time": 12,
            "request": {
                "method": method, "url": f"http://127.0.0.1:8000{path}", "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Authorization", "value": "Bearer <redacted>"}] if token else [],
                "queryString": [{"name": k, "value": str(v)}
                                for k, v in (kw.get("params") or {}).items()],
                "postData": {"mimeType": "application/json", "text": json.dumps(body)} if body else None,
            },
            "response": {"status": resp.status_code, "headers": [],
                         "content": {"mimeType": "application/json", "text": resp.text}},
        })
        self.t += timedelta(seconds=7)
        return resp


def journeys() -> dict:
    """HAR of normal use by each role in both tenants, recorded against the fixed build.

    Recording redeploys and resets the in-process target, so the target's state is put back
    afterwards: a live target in the same process (a test, the demo) keeps its build and data.
    ``World.reset`` rebinds every attribute, so a shallow copy of the world is a full snapshot."""
    world_before = dict(world.__dict__)
    deploy_before = replace(bugs.state, patched=set(bugs.state.patched))
    try:
        return _record_journeys()
    finally:
        world.__dict__.clear()
        world.__dict__.update(world_before)
        vars(bugs.state).update(vars(deploy_before))  # same object, so no holder sees a stale one


def _record_journeys() -> dict:
    with TestClient(app) as client:
        client.post("/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                    json={"version": "har-baseline", "mode": "fixed", "reset": True})
        rec = Recorder(client)

        def login(email: str, password: str = PASSWORD) -> str:
            return rec.call("POST", "/api/v1/auth/login",
                            json={"email": email, "password": password}).json()["token"]

        def mail_token(address: str, kind: str) -> str:  # read out of band, not recorded
            msgs = client.get("/_mail/messages", params={"address": address},
                              headers={"x-mailbox-key": mailbox_key(address)}).json()["messages"]
            return next(m["token"] for m in msgs if m["kind"] == kind)

        for tenant, cust in (("acme", "C1"), ("beta", "C3")):
            agent = login(f"agent@{tenant}.test")
            rec.call("GET", "/api/v1/me", agent)
            offers = rec.call("GET", "/api/v1/search", agent, params={"city": "Goa"}).json()["offers"]
            hold = rec.call("POST", "/api/v1/holds", agent,
                            json={"offer_id": offers[0]["offer_id"], "nights": 2, "pax": 2}).json()
            booking = rec.call("POST", "/api/v1/bookings", agent,
                               json={"hold_id": hold["hold_id"], "customer_id": cust}).json()
            rec.call("GET", f"/api/v1/bookings/{booking['id']}", agent)
            rec.call("POST", f"/api/v1/bookings/{booking['id']}/pay", agent,
                     json={"amount": booking["total_amount"]})
            rec.call("GET", f"/api/v1/invoices/INV-{booking['id'][3:]}", agent)
            rec.call("GET", f"/api/v1/customers/{cust}", agent)
            rec.call("POST", f"/api/v1/bookings/{booking['id']}/ticket", agent)

            # second booking: paid, then cancelled and refunded by the admin (cancel before refund)
            hold2 = rec.call("POST", "/api/v1/holds", agent,
                             json={"offer_id": offers[1]["offer_id"], "nights": 1, "pax": 1}).json()
            b2 = rec.call("POST", "/api/v1/bookings", agent,
                          json={"hold_id": hold2["hold_id"], "customer_id": cust}).json()
            rec.call("POST", f"/api/v1/bookings/{b2['id']}/pay", agent,
                     json={"amount": b2["total_amount"]})

            admin = login(f"admin@{tenant}.test")
            rec.call("GET", "/api/v1/users", admin)
            rec.call("GET", "/api/v1/bookings", admin)
            rec.call("POST", f"/api/v1/bookings/{b2['id']}/cancel", admin)
            rec.call("POST", f"/api/v1/bookings/{b2['id']}/refunds", admin,
                     json={"amount": b2["total_amount"], "reason": "customer request"})
            rec.call("POST", "/api/v1/auth/logout", admin)

            sub = login(f"sub@{tenant}.test")
            rec.call("GET", "/api/v1/search", sub, params={"city": "Jaipur"})
            sub_hold = rec.call("POST", "/api/v1/holds", sub,
                                json={"offer_id": 4, "nights": 1, "pax": 1})
            rec.call("GET", "/api/v1/bookings", sub)
            assert sub_hold.status_code == 200

        agent = login("agent@acme.test")  # protected reads
        rec.call("GET", "/api/v1/wallet", agent)
        rec.call("GET", "/api/v1/pnr/PNR-1002", agent)

        # identity: a persona that owns nothing changes its email after a step-up, logs out, and
        # resets its password. One-time tokens and the new password are not written to the HAR.
        victim = victim_email(VICTIMS)
        password = persona_password(victim)
        tok = login(victim, password)
        rec.call("GET", "/api/v1/me", tok)
        tok = rec.call("POST", "/api/v1/auth/step-up", tok, json={"password": password}).json()["token"]
        new_email = "new-journey@mail.test"
        assert rec.call("PATCH", "/api/v1/agency/profile/email", tok,
                        json={"new_email": new_email}).status_code == 202
        rec.call("POST", "/api/v1/agency/profile/email/confirm",
                 json={"token": mail_token(new_email, "email_confirm")}, recorded={"token": "<redacted>"})
        rec.call("GET", "/api/v1/me", tok)
        rec.call("POST", "/api/v1/auth/logout", tok)
        rec.call("POST", "/api/v1/auth/password-reset/request", json={"email": new_email})
        done = rec.call("POST", "/api/v1/auth/password-reset/confirm",
                        json={"token": mail_token(new_email, "password_reset"),
                              "new_password": password + "x"},
                        recorded={"token": "<redacted>", "new_password": "<redacted>"})
        assert done.status_code == 200

        # discounts, rebooking and payouts (appended, so the steps above keep their positions)
        agent = login("agent@acme.test")
        hold = rec.call("POST", "/api/v1/holds", agent, json={"offer_id": 3, "nights": 1, "pax": 1}).json()
        b3 = rec.call("POST", "/api/v1/bookings", agent,
                      json={"hold_id": hold["hold_id"], "customer_id": "C1"}).json()
        priced = rec.call("POST", f"/api/v1/bookings/{b3['id']}/coupon", agent, json={"code": "WELCOME10"})
        rec.call("POST", f"/api/v1/bookings/{b3['id']}/pay", agent,
                 json={"amount": priced.json()["total_amount"]})
        assert rec.call("POST", f"/api/v1/bookings/{b3['id']}/rebook", agent).status_code == 200
        admin = login("admin@acme.test")
        assert rec.call("POST", "/api/v1/wallet/payouts", admin, json={"amount": 1000.0}).status_code == 200
        rec.call("POST", "/api/v1/auth/logout", admin)
        entries = rec.entries
    return {"log": {"version": "1.2", "creator": {"name": "synthetic-recorder", "version": "1"},
                    "entries": entries}}


def flat_routes(routes=None, prefix: str = "") -> list[tuple[str, str, str]]:
    """(method, path, name) for every route, including routers added with ``include_router``.

    FastAPI 0.141 keeps an included router as one entry (``original_router`` plus an include
    context), so ``app.routes`` alone misses the identity routes.
    """
    out: list[tuple[str, str, str]] = []
    for r in app.routes if routes is None else routes:
        if hasattr(r, "original_router"):
            ctx = getattr(r, "include_context", None)
            out += flat_routes(r.original_router.routes, prefix + (getattr(ctx, "prefix", "") or ""))
        elif hasattr(r, "methods"):
            out += [(m, prefix + r.path, r.name) for m in r.methods - {"HEAD", "OPTIONS"}]
    return sorted(set(out))


def router_dump(version: str = "v1.0.0", features: tuple[str, ...] = ()) -> dict:
    """The route table the deploy pipeline publishes for a build: what the router declares. Routes of a
    feature the build does not include are not in it."""
    routes = [r for r in flat_routes() if FEATURE_ROUTES.get((r[0], r[1]), None) in (None, *features)]
    return {"version": version, "routes": [{"method": m, "path": p, "name": n} for m, p, n in routes]}


def identity_personas() -> dict[str, dict[str, str]]:
    """The disposable identity-test accounts the identity checks change and give back: the attacker persona
    and every victim, each with the key to its synthetic mailbox and a spare address (with its key) that no
    account uses, for the e-mail change checks."""
    def entry(email: str, n: int | None = None) -> dict[str, str]:
        e = {"email": email, "password": persona_password(email), "mailbox_key": mailbox_key(email)}
        if n is not None:
            spare = f"moved-{n:02d}@spare.test"
            e |= {"spare_email": spare, "spare_mailbox_key": mailbox_key(spare)}
        return e

    # The recorded journeys sign in as the last victim (see journeys()): it stays out of the pool, so a check
    # never changes an account a replayed journey expects as recorded.
    return {"attacker": entry(ATTACKER_EMAIL)} | {f"victim_{n:02d}": entry(victim_email(n), n)
                                                    for n in range(1, VICTIMS)}


def write_test_accounts() -> Path:
    """Hand the tester the credentials of the target's own synthetic accounts, as a test environment would.

    Goes to ``target/data/test_accounts.yaml`` (git-ignored, owner-only), which preflight's vault reads.
    The account name is ``<tenant>_<role>`` from the e-mail: ``admin@acme.test`` -> ``acme_admin``."""
    OUT.mkdir(parents=True, exist_ok=True)
    accounts = {}
    for u in (world.users[f"u{i}"] for i in range(1, 7)):  # the six original accounts, not the personas
        local, domain = u.email.split("@")
        accounts[f"{domain.split('.')[0]}_{local}"] = {"email": u.email, "password": PASSWORD}
    path = OUT / "test_accounts.yaml"
    text = ("# Synthetic accounts of the local target, written by `python -m target.gen_data`. Git-ignored.\n"
            + yaml.safe_dump({"accounts": accounts, "personas": identity_personas()}, sort_keys=True))
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(20261119)
    full = access_logs(90, rnd)
    cutoff = (ANCHOR - timedelta(days=30)).isoformat().replace("+00:00", "Z")
    recent = [r for r in full if r["ts"] >= cutoff]
    for name, rows in (("access_30d.jsonl", recent), ("access_90d.jsonl", full)):
        (OUT / name).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (OUT / "journeys.har").write_text(json.dumps(journeys(), indent=1), encoding="utf-8")
    (OUT / "routes.json").write_text(json.dumps(router_dump(), indent=1), encoding="utf-8")
    (OUT / "access_logs.export.json").write_text(json.dumps(log_export(90), indent=1), encoding="utf-8")
    write_test_accounts()
    print(f"wrote {len(recent)} (30d) and {len(full)} (90d) log lines, journeys.har, routes.json and "
          f"test_accounts.yaml to {OUT}")


if __name__ == "__main__":
    main()
