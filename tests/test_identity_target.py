"""Identity on the synthetic target: the legitimate workflows, the controls of the fixed build, the mail
sink, the protected reads, tenant isolation and deterministic resets.

The planted weaknesses themselves (S21 to S28) are proven in ``test_target_bugs.py``.
"""

import re

import pytest
from fastapi.testclient import TestClient

from target import bugs, identity
from target.app import app
from target.identity import CONFIG
from target.store import (
    ATTACKER_EMAIL,
    DEPLOY_TOKEN,
    FIXTURE_TOKEN,
    PASSWORD,
    TENANTS,
    VICTIMS,
    World,
    mailbox_key,
    persona_password,
    victim_email,
    world,
)

RESET_REQ, RESET_CONFIRM = "/api/v1/auth/password-reset/request", "/api/v1/auth/password-reset/confirm"
EMAIL, EMAIL_CONFIRM = "/api/v1/agency/profile/email", "/api/v1/agency/profile/email/confirm"
STEP_UP, ME, LOGIN, LOGOUT = "/api/v1/auth/step-up", "/api/v1/me", "/api/v1/auth/login", "/api/v1/auth/logout"
COOKIE = CONFIG.cookie_name


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def fixed(client):
    deploy(client, "fixed")
    return client


@pytest.fixture
def vulnerable(client):
    deploy(client, "vulnerable")
    return client


@pytest.fixture(params=["vulnerable", "fixed"])
def either(client, request):
    deploy(client, request.param)
    return client


def deploy(c, mode, patched=()):
    r = c.post("/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
               json={"version": "t", "mode": mode, "patched": list(patched), "reset": True})
    assert r.status_code == 200


def sign_in(c, email, password=None):
    r = c.post(LOGIN, json={"email": email, "password": password or persona_password(email)})
    assert r.status_code == 200, r.text
    return r.json()


def bearer(session):
    return {"authorization": "Bearer " + session["token"]}


def inbox(c, address):
    r = c.get("/_mail/messages", params={"address": address}, headers={"x-mailbox-key": mailbox_key(address)})
    assert r.status_code == 200
    return r.json()["messages"]


def latest(c, address, kind):
    return next(m for m in inbox(c, address) if m["kind"] == kind)


def confirm(c, token, new_password, **extra):
    return c.post(RESET_CONFIRM, json={"token": token, "new_password": new_password, **extra}).status_code


def other_client(cookie=None):
    """A second browser: shares nothing with the first, except a cookie it was handed."""
    c = TestClient(app)
    if cookie:
        c.cookies.set(COOKIE, cookie)
    return c


# ------------------------------------------------------------------------------ fixtures data
def test_two_isolated_agencies_and_disposable_personas():
    assert [t["name"] for t in TENANTS.values()] == ["Agency_Alpha", "Agency_Beta"]
    victims = [u for u in world.users.values() if u.email.startswith("victim-")]
    assert len(victims) == VICTIMS and {u.tenant_id for u in victims} == {"T1"}
    owners = {b["created_by"] for b in world.bookings.values()}
    assert not owners & {u.id for u in victims}  # victims own nothing a test could damage
    attacker = next(u for u in world.users.values() if u.email == ATTACKER_EMAIL)
    assert attacker.tenant_id == "T2"
    assert all(u.email.endswith(".test") for u in world.users.values())


def test_persona_passwords_are_per_account_and_deterministic():
    pw = {persona_password(victim_email(n)) for n in range(1, VICTIMS + 1)}
    assert len(pw) == VICTIMS and persona_password(victim_email(1)) == persona_password("victim-01@acme.test")
    assert PASSWORD not in pw
    assert not any(victim_email(n)[:9] in persona_password(victim_email(n)) for n in (1, 2))


def test_user_records_never_carry_credentials(fixed):
    h = bearer(sign_in(fixed, "admin@acme.test", PASSWORD))
    users = fixed.get("/api/v1/users", headers=h).json()["users"]
    assert users and all(set(u) == {"id", "email", "name", "tenant_id", "role", "phone"} for u in users)
    assert set(fixed.get(ME, headers=h).json()) == {"id", "email", "name", "tenant_id", "role", "phone",
                                                    "tenant"}


def test_stored_credentials_use_the_configured_hash_cost(monkeypatch):
    from target import store

    assert store.PBKDF2_ITERATIONS == CONFIG.pbkdf2_iterations
    assert world.credentials["u1"] == store.password_digest(PASSWORD, "salt:u1", CONFIG.pbkdf2_iterations)
    monkeypatch.setattr(store, "PBKDF2_ITERATIONS", 1000)  # a different cost gives a different hash
    assert store.credential("u1", PASSWORD) != world.credentials["u1"]


def test_identity_policy_comes_from_yaml():
    cfg = identity.load_config()
    assert cfg == CONFIG and "email_change" in cfg.step_up_for
    assert cfg.reset_ttl == 900 and cfg.step_up_max_age == 300 and cfg.email_suffix == ".test"


# ------------------------------------------------------------------------- resets / fixtures
def test_fresh_worlds_are_identical():
    assert World().digest() == World().digest() == world.__class__().digest()


def test_reset_restores_the_same_state_after_identity_changes(fixed):
    before = World().digest()
    s = sign_in(fixed, victim_email(9))
    fixed.post(RESET_REQ, json={"email": victim_email(9)})
    fixed.patch(EMAIL, headers=bearer(s), json={"new_email": "new-09@mail.test",
                                                 "current_password": persona_password(victim_email(9))})
    world.clock_offset = 42
    assert world.digest() != before
    r = fixed.post("/_fixtures/reset", headers={"x-fixture-token": FIXTURE_TOKEN})
    assert r.status_code == 200 and r.json() == {"ok": True, "digest": before}
    assert world.sessions == {} and world.mail == [] and world.clock_offset == 0


@pytest.mark.parametrize("headers", [{}, {"x-fixture-token": "wrong"}, {"x-deploy-token": DEPLOY_TOKEN},
                                     {"x-fixture-token": DEPLOY_TOKEN}])
def test_fixture_reset_needs_its_own_token(either, headers):
    s = sign_in(either, victim_email(10))
    assert either.post("/_fixtures/reset", headers=headers).status_code == 403
    assert either.get(ME, headers=bearer(s)).status_code == 200  # nothing was reset


def test_fixture_routes_are_not_advertised(client):
    assert "_fixtures" not in client.get("/static/app.js").text
    assert "_mail" not in client.get("/static/app.js").text


# ------------------------------------------------------------------------------- sessions
def test_login_sets_a_hardened_session_cookie(either):
    r = either.post(LOGIN, json={"email": victim_email(11), "password": persona_password(victim_email(11))})
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{COOKIE}={r.json()['token']};")
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Path=/" in cookie
    assert f"Max-Age={CONFIG.session_ttl}" in cookie
    assert r.json()["csrf_token"] and r.json()["csrf_token"] != r.json()["token"]


def test_session_ids_are_unguessable_and_fresh(either):
    ids = {sign_in(either, victim_email(12))["token"] for _ in range(5)}
    assert len(ids) == 5 and all(re.fullmatch(r"tok_[0-9a-f]{48}", i) for i in ids)


def test_login_never_adopts_a_planted_cookie(either):
    either.cookies.set(COOKIE, "tok_" + "a" * 48)
    s = sign_in(either, victim_email(13))
    assert s["token"] != "tok_" + "a" * 48 and "tok_" + "a" * 48 not in world.sessions


def test_cookie_session_reads_and_csrf_guards_writes(either):
    s = sign_in(either, victim_email(14))  # the client now holds the cookie
    assert either.get(ME).json()["email"] == victim_email(14)
    assert either.post(LOGOUT).status_code == 403  # cookie but no CSRF header
    assert either.post(LOGOUT, headers={CONFIG.csrf_header: "forged"}).status_code == 403
    assert either.post(LOGOUT, headers={CONFIG.csrf_header: s["csrf_token"]}).status_code == 200


def test_bearer_needs_no_csrf_and_wins_over_the_cookie(either):
    mine = sign_in(either, victim_email(15))
    sign_in(either, victim_email(16))  # the cookie jar now holds victim-16
    assert either.get(ME, headers=bearer(mine)).json()["email"] == victim_email(15)
    assert either.post(LOGOUT, headers=bearer(mine)).status_code == 200


def test_session_expires(fixed):
    s = sign_in(fixed, victim_email(17))
    world.clock_offset = CONFIG.session_ttl + 1
    assert fixed.get(ME, headers=bearer(s)).status_code == 401


def test_logout_revokes_the_session_everywhere_in_the_fixed_build(fixed):
    s = sign_in(fixed, victim_email(18))
    copied = other_client(s["token"])
    assert copied.get(ME).status_code == 200  # a copied cookie works while the session lives
    r = fixed.post(LOGOUT, headers=bearer(s))
    assert r.status_code == 200 and f'{COOKIE}=""' in r.headers["set-cookie"]
    assert fixed.get(ME, headers=bearer(s)).status_code == 401
    assert copied.get(ME).status_code == 401  # stolen cookie replay fails after logout


def test_stolen_cookie_replay_after_logout_works_in_the_vulnerable_build(vulnerable):
    s = sign_in(vulnerable, victim_email(18))
    copied = other_client(s["token"])
    vulnerable.post(LOGOUT, headers=bearer(s))
    assert copied.get(ME).json()["email"] == victim_email(18)  # S19


def test_logout_ends_only_its_own_session(fixed):
    a, b = sign_in(fixed, victim_email(19)), sign_in(fixed, victim_email(19))
    fixed.post(LOGOUT, headers=bearer(a))
    assert fixed.get(ME, headers=bearer(b)).status_code == 200


def test_login_lockout_reads_its_limits_from_yaml(fixed):
    for _ in range(CONFIG.lockout_after):
        fixed.post(LOGIN, json={"email": victim_email(20), "password": "wrong-password"})
    r = fixed.post(LOGIN, json={"email": victim_email(20), "password": persona_password(victim_email(20))})
    assert r.status_code == 429


# ------------------------------------------------------------------------- password reset
def test_password_reset_legitimate_flow(either):
    victim = victim_email(21)
    r = either.post(RESET_REQ, json={"email": victim})
    assert r.status_code == 202
    msg = latest(either, victim, "password_reset")
    r = either.post(RESET_CONFIRM, json={"email": victim, "token": msg["token"],
                                         "new_password": "Brand-new-pass-21"})
    assert r.status_code == 200
    assert either.post(LOGIN, json={"email": victim, "password": "Brand-new-pass-21"}).status_code == 200
    assert either.post(LOGIN, json={"email": victim, "password": persona_password(victim)}).status_code == 401
    assert latest(either, victim, "password_changed")["token"] is None


def test_reset_confirm_without_email_uses_the_tokens_own_account(either):
    victim = victim_email(22)
    either.post(RESET_REQ, json={"email": victim})
    token = latest(either, victim, "password_reset")["token"]
    assert confirm(either, token, "Brand-new-pass-22") == 200
    sign_in(either, victim, "Brand-new-pass-22")


def test_reset_request_does_not_reveal_accounts(either):
    known = either.post(RESET_REQ, json={"email": victim_email(23)})
    unknown = either.post(RESET_REQ, json={"email": "nobody@acme.test"})
    assert (known.status_code, known.json()) == (unknown.status_code, unknown.json())
    assert [m["to"] for m in world.mail] == [victim_email(23)]


def test_fixed_reset_tokens_are_long_and_random(fixed):
    tokens = []
    for n in (24, 25):
        fixed.post(RESET_REQ, json={"email": victim_email(n)})
        tokens.append(latest(fixed, victim_email(n), "password_reset")["token"])
    assert tokens[0] != tokens[1] and all(re.fullmatch(r"[A-Za-z0-9_-]{43}", t) for t in tokens)
    assert not any(t in str(world.reset_tokens) for t in tokens)  # stored only as hashes


def test_fixed_reset_token_is_bound_single_use_and_expires(fixed):
    attacker_token = None
    fixed.post(RESET_REQ, json={"email": ATTACKER_EMAIL})
    attacker_token = latest(fixed, ATTACKER_EMAIL, "password_reset")["token"]
    swap = fixed.post(RESET_CONFIRM, json={"email": victim_email(26), "token": attacker_token,
                                           "new_password": "Owned-by-attacker-1"})
    assert swap.status_code == 400
    sign_in(fixed, victim_email(26))  # the victim's password is unchanged

    victim = victim_email(27)
    fixed.post(RESET_REQ, json={"email": victim})
    token = latest(fixed, victim, "password_reset")["token"]
    assert confirm(fixed, token, "First-new-pass-1") == 200
    assert confirm(fixed, token, "Second-pass-22") == 400

    fixed.post(RESET_REQ, json={"email": victim})
    late = latest(fixed, victim, "password_reset")["token"]
    world.clock_offset = CONFIG.reset_ttl + 1
    assert confirm(fixed, late, "Late-new-pass-1") == 400


def test_a_new_reset_request_replaces_the_old_token(either):
    victim = victim_email(28)
    either.post(RESET_REQ, json={"email": victim})
    old = latest(either, victim, "password_reset")["token"]
    either.post(RESET_REQ, json={"email": victim})
    assert confirm(either, old, "Old-token-pass-1") == 400


@pytest.mark.parametrize("password", ["short", "x" * (CONFIG.password_min - 1)])
def test_reset_enforces_password_length(either, password):
    either.post(RESET_REQ, json={"email": victim_email(29)})
    token = latest(either, victim_email(29), "password_reset")["token"]
    assert either.post(RESET_CONFIRM, json={"token": token, "new_password": password}).status_code == 422


def test_fixed_reset_ends_every_session_of_that_account_only(fixed):
    victim = victim_email(30)
    a, b = sign_in(fixed, victim), sign_in(fixed, victim)
    bystander = sign_in(fixed, victim_email(31))
    copied = other_client(a["token"])
    fixed.post(RESET_REQ, json={"email": victim})
    fixed.post(RESET_CONFIRM, json={"token": latest(fixed, victim, "password_reset")["token"],
                                    "new_password": "After-reset-30!"})
    assert fixed.get(ME, headers=bearer(a)).status_code == 401
    assert fixed.get(ME, headers=bearer(b)).status_code == 401
    assert copied.get(ME).status_code == 401
    assert fixed.get(ME, headers=bearer(bystander)).status_code == 200


def test_unknown_reset_token_is_refused(either):
    r = either.post(RESET_CONFIRM, json={"token": "not-a-token", "new_password": "Whatever-pass-1"})
    assert r.status_code == 400


# ------------------------------------------------------------------------------- step-up
def test_fixed_step_up_rotates_the_session(fixed):
    victim = victim_email(32)
    old = sign_in(fixed, victim)
    up = fixed.post(STEP_UP, headers=bearer(old), json={"password": persona_password(victim)})
    assert up.status_code == 200 and up.json()["stepped_up"] is True
    new = up.json()
    assert new["token"] != old["token"] and new["csrf_token"] != old["csrf_token"]
    assert fixed.get(ME, headers=bearer(old)).status_code == 401
    assert fixed.get(ME, headers=bearer(new)).status_code == 200


def test_cookie_step_up_sends_the_rotated_cookie(fixed):
    victim = victim_email(33)
    s = sign_in(fixed, victim)
    up = fixed.post(STEP_UP, headers={CONFIG.csrf_header: s["csrf_token"]},
                    json={"password": persona_password(victim)})
    assert up.status_code == 200 and up.headers["set-cookie"].startswith(f"{COOKIE}={up.json()['token']};")
    assert fixed.get(ME).status_code == 200  # the client now holds the new cookie


def test_step_up_with_a_wrong_password_fails(either):
    s = sign_in(either, victim_email(34))
    assert either.post(STEP_UP, headers=bearer(s), json={"password": "wrong-password"}).status_code == 401


# --------------------------------------------------------------------------- email change
def test_fixed_email_change_full_flow(fixed):
    victim, new = victim_email(35), "new-35@mail.test"
    up = fixed.post(STEP_UP, headers=bearer(sign_in(fixed, victim)),
                    json={"password": persona_password(victim)}).json()
    r = fixed.patch(EMAIL, headers=bearer(up), json={"new_email": new})
    assert r.status_code == 202 and r.json() == {"status": "pending_confirmation", "email": victim}
    assert fixed.get(ME, headers=bearer(up)).json()["email"] == victim  # not yet
    assert latest(fixed, victim, "email_change_requested")["token"] is None  # old address is told
    token = latest(fixed, new, "email_confirm")["token"]
    done = fixed.post(EMAIL_CONFIRM, json={"token": token})
    assert done.status_code == 200 and done.json()["email"] == new
    assert fixed.get(ME, headers=bearer(up)).json()["email"] == new
    assert fixed.post(EMAIL_CONFIRM, json={"token": token}).status_code == 400  # single use
    sign_in(fixed, new, persona_password(victim))
    assert latest(fixed, victim, "email_changed")


def test_fixed_email_change_accepts_the_current_password_as_step_up(fixed):
    victim = victim_email(36)
    r = fixed.patch(EMAIL, headers=bearer(sign_in(fixed, victim)),
                    json={"new_email": "new-36@mail.test", "current_password": persona_password(victim)})
    assert r.status_code == 202


@pytest.mark.parametrize("proof", [None, "wrong-password"])
def test_fixed_email_change_needs_fresh_proof(fixed, proof):
    s = sign_in(fixed, victim_email(37))
    body = {"new_email": "new-37@mail.test", "current_password": proof}
    r = fixed.patch(EMAIL, headers=bearer(s), json=body)
    assert r.status_code == 403
    assert not [m for m in world.mail if m["to"] == "new-37@mail.test"]


def test_fixed_step_up_goes_stale(fixed):
    victim = victim_email(38)
    up = fixed.post(STEP_UP, headers=bearer(sign_in(fixed, victim)),
                    json={"password": persona_password(victim)}).json()
    world.clock_offset = CONFIG.step_up_max_age + 1
    assert fixed.patch(EMAIL, headers=bearer(up), json={"new_email": "new-38@mail.test"}).status_code == 403


def test_fixed_email_confirmation_expires(fixed):
    victim = victim_email(39)
    fixed.patch(EMAIL, headers=bearer(sign_in(fixed, victim)),
                json={"new_email": "new-39@mail.test", "current_password": persona_password(victim)})
    token = latest(fixed, "new-39@mail.test", "email_confirm")["token"]
    world.clock_offset = CONFIG.email_ttl + 1
    assert fixed.post(EMAIL_CONFIRM, json={"token": token}).status_code == 400
    assert world.users["v39"].email == victim


@pytest.mark.parametrize(("new", "code"), [
    ("someone@gmail.com", 422), ("victim-40@acme.example", 422), ("not-an-email", 422),
    ("admin@acme.test", 409), ("victim-40@acme.test", 422)])
def test_email_change_rejects_bad_or_taken_addresses(either, new, code):
    victim = victim_email(40)
    r = either.patch(EMAIL, headers=bearer(sign_in(either, victim)),
                     json={"new_email": new, "current_password": persona_password(victim)})
    assert r.status_code == code
    assert world.users["v40"].email == victim
    assert all(m["to"].endswith(".test") for m in world.mail)


def test_email_change_over_a_cookie_needs_csrf(either):
    victim = victim_email(41)
    s = sign_in(either, victim)
    body = {"new_email": "new-41@mail.test", "current_password": persona_password(victim)}
    assert either.patch(EMAIL, json=body).status_code == 403
    ok = either.patch(EMAIL, json=body, headers={CONFIG.csrf_header: s["csrf_token"]})
    assert ok.status_code in (200, 202)


# ------------------------------------------------------------------------------- mail sink
def test_mailbox_key_opens_only_its_own_mailbox(either):
    either.post(RESET_REQ, json={"email": victim_email(42)})
    r = either.get("/_mail/messages", params={"address": victim_email(42)},
                   headers={"x-mailbox-key": mailbox_key(ATTACKER_EMAIL)})
    assert r.status_code == 403
    assert either.get("/_mail/messages", params={"address": victim_email(42)}).status_code == 403
    assert inbox(either, ATTACKER_EMAIL) == []


@pytest.mark.parametrize("address", ["someone@gmail.com", "ops@tbo.com", "x@example.org"])
def test_mail_sink_never_delivers_outside_dot_test(fixed, address):
    with pytest.raises(ValueError):
        identity.deliver(address, "password_reset", "nope", "t")
    assert world.mail == []


# ----------------------------------------------------------------------- protected reads
def test_wallet_is_tenant_scoped_and_read_only(either):
    alpha = bearer(sign_in(either, "agent@acme.test", PASSWORD))
    beta = bearer(sign_in(either, "agent@beta.test", PASSWORD))
    assert either.get("/api/v1/wallet", headers=alpha).json()["tenant_id"] == "T1"
    assert either.get("/api/v1/wallet", headers=beta).json()["tenant_id"] == "T2"
    sub = bearer(sign_in(either, "sub@acme.test", PASSWORD))
    assert either.get("/api/v1/wallet", headers=sub).status_code == 403
    assert other_client().get("/api/v1/wallet").status_code == 401
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert either.request(method, "/api/v1/wallet", headers=alpha, json={"amount": 1}).status_code == 405
    assert world.wallets == World().wallets  # nothing moved


def test_pnr_is_tenant_scoped(either):
    alpha = bearer(sign_in(either, "agent@acme.test", PASSWORD))
    r = either.get("/api/v1/pnr/PNR-1002", headers=alpha)
    assert r.status_code == 200
    assert (r.json()["booking_id"], r.json()["booking_status"]) == ("BK-1002", "paid")
    assert either.get("/api/v1/pnr/pnr-1002", headers=alpha).status_code == 200
    assert either.get("/api/v1/pnr/PNR-2002", headers=alpha).status_code == 404  # Agency_Beta's PNR
    assert either.get("/api/v1/pnr/PNR-2002", headers=bearer(sign_in(either, "admin@beta.test", PASSWORD))
                      ).status_code == 200
    assert either.get("/api/v1/pnr/PNR-1002", headers=bearer(sign_in(either, "sub@acme.test", PASSWORD))
                      ).status_code == 404  # a sub-agent sees only their own bookings
    assert either.get("/api/v1/pnr/PNR-9999", headers=alpha).status_code == 404
    assert other_client().get("/api/v1/pnr/PNR-1002").status_code == 401


def test_a_hijacked_victim_session_reaches_no_other_tenant(either):
    s = bearer(sign_in(either, victim_email(43)))
    assert either.get("/api/v1/pnr/PNR-2002", headers=s).status_code == 404
    assert either.get("/api/v1/wallet", headers=s).json()["tenant_id"] == "T1"


def test_bundle_advertises_the_identity_routes(client):
    js = client.get("/static/app.js").text
    for route in ("/auth/password-reset/request", "/auth/password-reset/confirm", "/auth/step-up",
                  "/agency/profile/email", "/agency/profile/email/confirm", "/wallet", "/pnr/"):
        assert route in js


def test_deploy_reset_also_restores_identity_state(client):
    deploy(client, "fixed")
    clean = world.digest()
    sign_in(client, victim_email(44))
    deploy(client, "fixed")
    assert world.digest() == clean and bugs.state.mode == "fixed"
