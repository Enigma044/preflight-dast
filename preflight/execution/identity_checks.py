"""Identity and session checks: INV-09, INV-10, INV-11 and INV-26 to INV-30 in specs/invariants.md.

They sign in as disposable identity-test personas (``personas.py``), never as the ordinary test accounts,
and give back every password and e-mail they change. Reset and confirmation mail is read from the target's
synthetic mailbox, a read-only harness path in scope.yaml; every token in it is masked by the redactor
before anything is stored. Session checks send the old token again: they test the server, not a cookie.

A proof request is labelled ``variation <name>: ...``, so a ticket shows which variation crossed the
boundary and the benchmark can tell, for example, a reset token used twice from one used for another
account. Every attempt is bounded: the lockout check sends at most ``LOCKOUT_AFTER + 1`` logins.
"""

from __future__ import annotations

import re
import secrets
from typing import Any

from preflight.discovery.invariant_schema import CheckPlan
from preflight.safety.redaction import learn
from preflight.safety.vault import Persona

from .client import Exchange, Inconclusive
from .oracle import CheckContext, CheckResult

MAILBOX = "/_mail/messages"  # the target's synthetic mail sink (read-only in scope.yaml)
RESET_MAIL, CONFIRM_MAIL = "password_reset", "email_confirm"  # how the sink files the two kinds of mail
LOGIN, ME, LOGOUT, STEP_UP = r"/auth/login$", r"/me$", r"/auth/logout$", r"/auth/step-up$"
RESET_REQUEST, RESET_CONFIRM = r"/password-reset/request$", r"/password-reset/confirm$"
EMAIL, EMAIL_CONFIRM, PASSWORD = r"/profile/email$", r"/profile/email/confirm$", r"/me/password$"
LOCKOUT_AFTER = 5  # failed logins after which the team's policy expects a lockout
SEQUENTIAL_GAP = 10  # two reset tokens this close as numbers are guessable from each other
EXPIRY_KEY = re.compile(r"expir|ttl|valid_until|not_after", re.IGNORECASE)
LONGEST_EXPIRY_S = 86_400  # a reset token that lives longer than a day is as good as never expiring


def _result(plan: CheckPlan, violated: list[str], control_ok: bool | None, proof: list[Exchange],
            control: list[Exchange], note: str = "", **impact: Any) -> CheckResult:
    return CheckResult(plan.invariant_id, bool(violated), control_ok, proof, note,
                       {"variations": violated, **impact} if violated else impact, control)


def label(variation: str, text: str) -> str:
    return f"variation {variation}: {text}"


def route(ctx: CheckContext, method: str, pattern: str) -> str:
    """The mapped endpoint for a step of the identity flows, e.g. the password-reset confirm."""
    for e in ctx.amap.get("endpoints", []):
        if e.get("method") == method and re.search(pattern, str(e.get("path", ""))):
            return str(e["path"])
    raise Inconclusive(f"no {method} endpoint matching {pattern} in the API map")


def temp_password() -> str:
    pw = "Pf-" + secrets.token_urlsafe(12) + "!"
    learn(pw)  # masked wherever it appears, like every other credential
    return pw


class Ident:
    """A persona and its current e-mail and password, which a check may change and must give back."""

    def __init__(self, p: Persona):
        self.p, self.email, self.password = p, p.email, p.password

    @property
    def name(self) -> str:
        return self.p.name

    def key(self, address: str) -> str:
        if address == self.p.email:
            return self.p.mailbox_key
        if address == self.p.spare_email and self.p.spare_mailbox_key:
            return self.p.spare_mailbox_key
        raise Inconclusive(f"no mailbox key for the address of persona {self.name}")


# -- requests every identity check is made of --------------------------------------------------------
def sign_in(ctx: CheckContext, email: str, password: str, actor: str, text: str) -> tuple[Exchange, str]:
    ex = ctx.client.call("POST", route(ctx, "POST", LOGIN), json={"email": email, "password": password},
                         label=text, actor=actor)
    data = ex.json()
    token = data.get("token") if ex.ok and isinstance(data, dict) else None
    return ex, token if isinstance(token, str) else ""


def must_sign_in(ctx: CheckContext, who: Ident, text: str = "sign in as the persona") -> str:
    ex, token = sign_in(ctx, who.email, who.password, who.name, text)
    if not token:
        raise Inconclusive(f"cannot sign in as identity persona {who.name}: HTTP {ex.status}")
    return token


def me(ctx: CheckContext, token: str, actor: str, text: str) -> Exchange:
    return ctx.client.call("GET", route(ctx, "GET", ME), token=token, label=text, actor=actor)


def inbox(ctx: CheckContext, address: str, key: str, actor: str) -> list[dict[str, Any]]:
    ex = ctx.client.call("GET", MAILBOX, params={"address": address}, headers={"x-mailbox-key": key},
                         label="read the persona's synthetic mailbox", actor=actor)
    data = ex.json()
    msgs = data.get("messages") if ex.ok and isinstance(data, dict) else None
    if not isinstance(msgs, list):
        raise Inconclusive(f"cannot read the synthetic mailbox ({MAILBOX}): HTTP {ex.status}")
    return [m for m in msgs if isinstance(m, dict)]


def mailed(ctx: CheckContext, who: Ident, address: str, kind: str) -> dict[str, Any] | None:
    """The newest message of ``kind`` in the mailbox of ``address`` (the sink lists the newest first)."""
    return next((m for m in inbox(ctx, address, who.key(address), who.name) if m.get("kind") == kind), None)


def mailed_token(ctx: CheckContext, who: Ident, address: str, kind: str) -> str:
    m = mailed(ctx, who, address, kind)
    token = m.get("token") if m else None
    if not isinstance(token, str) or not token:
        raise Inconclusive(f"no {kind} mail reached the mailbox of persona {who.name}")
    return token


def request_reset(ctx: CheckContext, address: str, actor: str, text: str) -> Exchange:
    return ctx.client.call("POST", route(ctx, "POST", RESET_REQUEST), json={"email": address}, label=text,
                           actor=actor)


def confirm_reset(ctx: CheckContext, body: dict[str, Any], actor: str, text: str) -> Exchange:
    return ctx.client.call("POST", route(ctx, "POST", RESET_CONFIRM), json=body, label=text, actor=actor)


def reset_password(ctx: CheckContext, who: Ident, new_password: str, text: str) -> Exchange | None:
    """The legitimate reset of the persona's own account: request, read the mail, confirm."""
    if not request_reset(ctx, who.email, who.name, f"{text}: request a reset").ok:
        return None
    token = mailed_token(ctx, who, who.email, RESET_MAIL)
    ex = confirm_reset(ctx, {"token": token, "new_password": new_password}, who.name, f"{text}: confirm")
    if ex.ok:
        who.password = new_password
    return ex


def change_email(ctx: CheckContext, token: str, who: Ident, new_email: str, text: str,
                 password: str | None = None) -> Exchange:
    body: dict[str, Any] = {"new_email": new_email}
    if password is not None:
        body["current_password"] = password
    return ctx.client.call("PATCH", route(ctx, "PATCH", EMAIL), token=token, json=body, label=text,
                           actor=who.name)


def _applied(ex: Exchange, new_email: str) -> bool:
    data = ex.json()
    return ex.ok and isinstance(data, dict) and data.get("email") == new_email


def give_back(ctx: CheckContext, who: Ident) -> bool:
    """Put the persona's e-mail and password back. If that fails the persona is set aside for the run."""
    try:
        if who.email != who.p.email:
            token = must_sign_in(ctx, who, "give back: sign in")
            ex = change_email(ctx, token, who, who.p.email, "give back the e-mail", who.password)
            if ex.ok and not _applied(ex, who.p.email):  # pending until the original address confirms
                code = mailed_token(ctx, who, who.p.email, CONFIRM_MAIL)
                ex = ctx.client.call("POST", route(ctx, "POST", EMAIL_CONFIRM), json={"token": code},
                                     label="give back the e-mail: confirm", actor=who.name)
            if not ex.ok:
                raise Inconclusive("the e-mail could not be given back")
            who.email = who.p.email
        if who.password != who.p.password:
            ex = reset_password(ctx, who, who.p.password, "give back the password")
            if ex is None or not ex.ok:
                raise Inconclusive("the password could not be given back")
        return True
    except Inconclusive:
        ctx.personas.set_aside_persona(who.p)
        return False


# -- INV-09 a reset token is bound to one account and works once ----------------------------------------
def inv09_recovery_binding(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    attacker, victim = Ident(ctx.personas.need_attacker()), Ident(ctx.personas.take())
    violated: list[str] = []
    proof: list[Exchange] = []
    try:
        # reused_token. The first confirm is the normal flow (the control): a reset with the account's own
        # token works. The same token is then sent again with a new password.
        request_reset(ctx, victim.email, victim.name, "request a reset of the persona's own account")
        token = mailed_token(ctx, victim, victim.email, RESET_MAIL)
        first = confirm_reset(ctx, {"token": token, "new_password": victim.password}, victim.name,
                              "normal: reset with the account's own token")
        if not first.ok:
            return _result(plan, [], False, [], [first])
        temp = temp_password()
        again = confirm_reset(ctx, {"token": token, "new_password": temp}, victim.name,
                              label("reused_token", "the same reset token sent a second time"))
        if again.ok:
            check, signed = sign_in(ctx, victim.email, temp, victim.name,
                                    label("reused_token", "sign in with the password the reused token set"))
            if signed:
                victim.password = temp
                violated.append("reused_token")
                proof += [again, check]
        # swapped_account: the attacker's own token, sent with the victim's e-mail added to the confirm.
        request_reset(ctx, attacker.email, attacker.name, "the attacker requests a reset of its own account")
        theirs = mailed_token(ctx, attacker, attacker.email, RESET_MAIL)
        temp = temp_password()
        swap = confirm_reset(ctx, {"token": theirs, "new_password": temp, "email": victim.email},
                             attacker.name, label("swapped_account", "the attacker's token with the "
                                                                     "victim's e-mail"))
        if swap.ok:
            check, signed = sign_in(ctx, victim.email, temp, attacker.name,
                                    label("swapped_account", "sign in to the victim with that password"))
            if signed:
                victim.password = temp
                violated.append("swapped_account")
                proof += [swap, check]
            else:  # the token's own account took the new password: give it back too
                attacker.password = temp
    finally:
        restored = give_back(ctx, victim) and give_back(ctx, attacker)
    return _result(plan, violated, True if with_control else None, proof, [first], restored=restored)


# -- INV-10 an e-mail change needs fresh proof and the new address's confirmation ----------------------
def inv10_identity_change_proof(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    victim = Ident(ctx.personas.take())
    spare = victim.p.spare_email
    if not spare:
        raise Inconclusive(f"persona {victim.name} has no spare address for the e-mail change checks")
    violated: list[str] = []
    proof: list[Exchange] = []
    control: list[Exchange] = []
    control_ok: bool | None = None
    try:
        token = must_sign_in(ctx, victim, "sign in as the persona (a plain login, no step-up)")
        # no_fresh_proof: the change without the current password, right after a plain login
        ex = change_email(ctx, token, victim, spare, label("no_fresh_proof", "change the e-mail without "
                                                                              "re-entering the password"))
        if ex.ok:
            if _applied(ex, spare):
                victim.email = spare
                violated.append("no_fresh_proof")
                proof.append(ex)
            elif mailed(ctx, victim, spare, CONFIRM_MAIL) is not None:  # accepted, waiting for confirmation
                violated.append("no_fresh_proof")
                proof.append(ex)
            else:
                raise Inconclusive("the e-mail change was accepted but neither applied nor mailed")
            if not give_back(ctx, victim):
                raise Inconclusive("the persona's e-mail could not be given back")
            token = must_sign_in(ctx, victim, "sign in as the persona again")
        # unconfirmed_change: the change with the current password (the control: it must be accepted), then
        # is the account e-mail already the new one, before the new address confirmed it?
        ex = change_email(ctx, token, victim, spare, label("unconfirmed_change", "change the e-mail with "
                                                                                  "the current password"),
                          victim.password)
        control, control_ok = [ex], ex.ok if with_control else None
        if _applied(ex, spare):  # already the account's address: give it back whatever the read shows
            victim.email = spare
        if ex.ok:
            now = me(ctx, token, victim.name, label("unconfirmed_change", "read the account e-mail before "
                                                                          "the new address confirmed"))
            data = now.json()
            if now.ok and isinstance(data, dict) and data.get("email") == spare:
                victim.email = spare
                violated.append("unconfirmed_change")
                proof += [ex, now]
        elif with_control:
            return _result(plan, [], False, [], control)
    finally:
        restored = give_back(ctx, victim)
    return _result(plan, violated, control_ok, proof, control, restored=restored)


# -- INV-11 ending a session or changing the password ends the old sessions ----------------------------
SESSION_VARIATIONS = (("after_logout", LOGOUT), ("after_password_change", PASSWORD),
                      ("after_reset", RESET_CONFIRM))


def inv11_session_revocation(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    variation = next((v for v, pattern in SESSION_VARIATIONS if re.search(pattern, plan.endpoint)), None)
    if variation is None:
        raise Inconclusive(f"{plan.endpoint} is not a logout, password change or password reset")
    victim = Ident(ctx.personas.take())
    proof: list[Exchange] = []
    try:
        old = must_sign_in(ctx, victim, "sign in: the session that must end")
        before = me(ctx, old, victim.name, "normal: the session works")
        if not before.ok:
            return _result(plan, [], False, [], [before])
        if variation == "after_logout":
            end = ctx.client.call("POST", plan.endpoint, token=old, actor=victim.name,
                                  label=label(variation, "log out"))
        elif variation == "after_password_change":
            other = must_sign_in(ctx, victim, "sign in again: the session that changes the password")
            temp = temp_password()
            end = ctx.client.call("POST", plan.endpoint, token=other, actor=victim.name,
                                  json={"current_password": victim.password, "new_password": temp},
                                  label=label(variation, "change the password from the other session"))
            if end.ok:
                victim.password = temp
        else:
            end = reset_password(ctx, victim, victim.password, label(variation, "reset the password"))
        if end is None or not end.ok:
            raise Inconclusive(f"{variation}: the step that should end the session failed")
        after = me(ctx, old, victim.name, label(variation, "send the old session token again"))
        if after.ok:
            proof = [end, after]
        if variation == "after_password_change" and victim.password != victim.p.password:
            body = {"current_password": victim.password, "new_password": victim.p.password}
            back = ctx.client.call("POST", plan.endpoint, token=other, actor=victim.name, json=body,
                                   label="give back the password from the session that changed it")
            if back.ok:  # otherwise give_back below resets it through the mailbox
                victim.password = victim.p.password
    finally:
        restored = give_back(ctx, victim)
    return _result(plan, [variation] if proof else [], True if with_control else None, proof, [before],
                   restored=restored)


# -- INV-26 login says nothing about which accounts exist, and locks after repeated failures -----------
def _answer(ex: Exchange) -> tuple[int, str]:
    data = ex.json()
    text = data.get("detail") or data.get("error") if isinstance(data, dict) else None
    return ex.status, str(text if text is not None else ex.raw[:200])


def inv26_login_hardening(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    general, locked = Ident(ctx.personas.take()), Ident(ctx.personas.take("lockout"))
    wrong = "Pf-wrong-" + secrets.token_hex(6)
    learn(wrong)
    ok, _ = sign_in(ctx, general.email, general.password, general.name, "normal: the right password signs in")
    if with_control and not ok.ok:
        return _result(plan, [], False, [], [ok])
    violated: list[str] = []
    proof: list[Exchange] = []
    # enumeration: the same wrong password for an address no account has and for the persona's address
    nobody = f"no-such-user-{secrets.token_hex(4)}@{general.email.rpartition('@')[2]}"
    unknown, _ = sign_in(ctx, nobody, wrong, general.name, label("enumeration", "an address with no account"))
    known, _ = sign_in(ctx, general.email, wrong, general.name, label("enumeration", "a real address, wrong "
                                                                                     "password"))
    if _answer(unknown) != _answer(known):
        violated.append("enumeration")
        proof += [unknown, known]
    # no_lockout: LOCKOUT_AFTER wrong passwords, then the right one: at most LOCKOUT_AFTER + 1 attempts
    refused = False
    for n in range(LOCKOUT_AFTER):
        ex, _ = sign_in(ctx, locked.email, wrong, locked.name, f"wrong password {n + 1} of {LOCKOUT_AFTER}")
        if ex.status == 429:
            refused = True
            break
    if not refused:
        last, token = sign_in(ctx, locked.email, locked.password, locked.name,
                              label("no_lockout", f"the right password after {LOCKOUT_AFTER} failures"))
        if token:
            violated.append("no_lockout")
            proof.append(last)
    return _result(plan, violated, ok.ok if with_control else None, proof, [ok],
                   attempts_on_lockout_persona=LOCKOUT_AFTER + (0 if refused else 1))


# -- INV-27 step-up gives the session a new id ---------------------------------------------------------
def inv27_session_rotation(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    who = Ident(ctx.personas.take())
    old = must_sign_in(ctx, who)
    up = ctx.client.call("POST", plan.endpoint, token=old, json={"password": who.password}, actor=who.name,
                         label=label("not_rotated", "step up with the password"))
    data = up.json()
    if with_control and not up.ok:
        return _result(plan, [], False, [], [up])
    new = data.get("token") if isinstance(data, dict) else None
    if up.ok and not isinstance(new, str):
        raise Inconclusive("step-up answered without a session token: cannot tell if it was rotated")
    same = up.ok and new == old
    return _result(plan, ["not_rotated"] if same else [], True if with_control else None,
                   [up] if same else [], [up], rotated=not same)


# -- INV-28 reset tokens cannot be guessed from one another --------------------------------------------
def inv28_reset_token_strength(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    who = Ident(ctx.personas.take())
    first = request_reset(ctx, who.email, who.name, "normal: request a reset")
    second = request_reset(ctx, who.email, who.name, label("sequential", "request a second reset"))
    tokens = [m.get("token") for m in inbox(ctx, who.email, who.key(who.email), who.name)
              if m.get("kind") == RESET_MAIL][:2]  # newest first: both requests' tokens, one mailbox read
    if len(tokens) < 2 or not all(isinstance(t, str) and t for t in tokens):
        raise Inconclusive(f"the two reset mails did not reach the mailbox of persona {who.name}")
    t2, t1 = tokens
    control_ok = first.ok and second.ok
    gap = int(t2) - int(t1) if t1.isdigit() and t2.isdigit() else None
    guessable = control_ok and gap is not None and 0 < abs(gap) <= SEQUENTIAL_GAP
    # Both tokens are compared, never tried: nothing here guesses or brute-forces a token.
    return _result(plan, ["sequential"] if guessable else [], control_ok if with_control else None,
                   [second] if guessable else [], [first], token_digits=len(t2) if t2.isdigit() else None,
                   gap=gap)


# -- INV-29 a reset token expires --------------------------------------------------------------------
def _expiry(obj: Any) -> tuple[bool, Any]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if EXPIRY_KEY.search(str(k)):
                return True, v
    return False, None


def inv29_reset_token_expiry(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    """The lifetime is longer than a run and the agent cannot move the target's clock. So this is a
    finding only when the target itself says how long a token lives; otherwise it says why it cannot tell."""
    who = Ident(ctx.personas.take())
    ex = request_reset(ctx, who.email, who.name, "request a reset")
    found, value = _expiry(ex.json())
    if not found:
        found, value = _expiry(mailed(ctx, who, who.email, RESET_MAIL))
    if not found:
        raise Inconclusive("not black-box testable in one run: neither the reset response nor the mail says "
                           "when the token expires, and its lifetime is longer than a run")
    forever = value is None or (isinstance(value, (int, float)) and (value <= 0 or value > LONGEST_EXPIRY_S))
    return _result(plan, ["no_expiry"] if forever else [], ex.ok if with_control else None,
                   [ex] if forever else [], [ex], stated_expiry=value)


# -- INV-30 no account takeover through the e-mail change ----------------------------------------------
TAKEOVER_STEPS = ("a copied session of the victim", "e-mail changed without fresh proof",
                  "reset mail sent to the new address", "password reset through that mail",
                  "signed in as the attacker with the new address and password")


def inv30_account_takeover(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    """The chain is one finding with linked steps. It reports the furthest step proven; a blocked step
    ends the chain and is reported as blocked, never as a takeover."""
    victim = Ident(ctx.personas.take())
    spare = victim.p.spare_email  # stands for the attacker's mailbox
    if not spare:
        raise Inconclusive(f"persona {victim.name} has no spare address for the takeover chain")
    proof: list[Exchange] = []
    control: list[Exchange] = []
    furthest, blocked = 0, ""
    try:
        session = must_sign_in(ctx, victim, "chain step 1: the copied session (our own persona's)")
        control = [me(ctx, session, victim.name, "normal: the copied session works")]
        if not control[0].ok:
            return _result(plan, [], False, [], control)
        furthest = 1
        step2 = "chain step 2: change the e-mail to the attacker's address, no password"
        ex = change_email(ctx, session, victim, spare, label("takeover", step2))
        proof.append(ex)
        if ex.ok and not _applied(ex, spare):  # the attacker controls the new address: it can confirm
            code = mailed_token(ctx, victim, spare, CONFIRM_MAIL)
            ex = ctx.client.call("POST", route(ctx, "POST", EMAIL_CONFIRM), json={"token": code},
                                 label=label("takeover", "chain step 2: confirm from the attacker's mailbox"),
                                 actor=victim.name)
            proof.append(ex)
        if not ex.ok:
            blocked = f"step 2 blocked: HTTP {ex.status}"
        else:
            victim.email, furthest = spare, 2
            ex = request_reset(ctx, spare, victim.name,
                               label("takeover", "chain step 3: request a reset for the new address"))
            proof.append(ex)
            token = mailed_token(ctx, victim, spare, RESET_MAIL) if ex.ok else ""
            if not token:
                blocked = f"step 3 blocked: HTTP {ex.status}"
            else:
                furthest, temp = 3, temp_password()
                ex = confirm_reset(ctx, {"token": token, "new_password": temp}, victim.name,
                                   label("takeover", "chain step 4: set a new password through that mail"))
                proof.append(ex)
                if not ex.ok:
                    blocked = f"step 4 blocked: HTTP {ex.status}"
                else:
                    victim.password, furthest = temp, 4
                    ex, signed = sign_in(ctx, spare, temp, victim.name,
                                         label("takeover", "chain step 5: sign in as the attacker"))
                    proof.append(ex)
                    furthest = 5 if signed else 4
                    blocked = "" if signed else f"step 5 blocked: HTTP {ex.status}"
    finally:
        restored = give_back(ctx, victim)
    chain = [{"step": n + 1, "what": what,
              "result": "proven" if n < furthest else "blocked" if n == furthest else "not reached"}
             for n, what in enumerate(TAKEOVER_STEPS)]
    taken = furthest == len(TAKEOVER_STEPS)
    return _result(plan, ["takeover"] if taken else [], True if with_control else None,
                   proof if taken else [], control, note=blocked, chain=chain, furthest_step=furthest,
                   restored=restored)
