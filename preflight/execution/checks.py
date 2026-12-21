"""The property checks, one per invariant in specs/invariants.md.

Each check runs the normal flow (which must behave correctly: that is the control) and then ONE
controlled variation, and asserts the safe behaviour from the spec. A check returns a CheckResult;
only the verifier turns repeated violations into a finding. Everything goes through ApiClient, so
the safety gateway sees every request.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import yaml

from preflight.discovery.invariant_schema import CheckPlan
from preflight.recon.api_map import current_version

from .client import Exchange, Inconclusive
from .flow import MONEY_KEY
from .oracle import CheckContext, CheckResult, fill, first_param

SENSITIVE_CFG = Path(__file__).with_name("sensitive_fields.yaml")


def _amount_key(body: Any) -> str:
    for k, v in (body or {}).items():
        if "amount" in k and isinstance(v, (int, float)):
            return k
    raise Inconclusive("recorded request has no numeric amount field")


def _res(plan: CheckPlan, violated: bool, control_ok: bool | None, proof: list[Exchange],
         note: str = "", control: list[Exchange] | None = None, **impact: Any) -> CheckResult:
    return CheckResult(plan.invariant_id, violated, control_ok, proof, note, impact, control or [])


# -- INV-01 refund never exceeds amount paid ---------------------------------------------------
def inv01_refund_bound(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx, proof, control_ok = ctx.flow.find("POST", plan.endpoint), [], None
    if with_control:  # normal flow: refund equal to the amount paid
        req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
        ex = ctx.send(req, "normal: refund equals amount paid")
        control_ok, proof = ex.ok, [ex]
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    key = _amount_key(req.body)
    paid = float(req.body[key])
    req.body[key] = round(paid * 2, 2)  # variation: more than was paid
    ex = ctx.send(req, "variation: refund greater than amount paid")
    return _res(plan, ex.ok, control_ok, [ex], control=proof, money_delta_inr=paid, kind="money")


# -- INV-02 tenant isolation on read -----------------------------------------------------------
def inv02_tenant_isolation(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    param = first_param(plan.endpoint)
    tenant_a, tenant_b = ctx.tenants()[:2]
    admin_a = ctx.account("admin", tenant=tenant_a)
    admin_b = ctx.account("admin", tenant=tenant_b)
    tid_a, tid_b = ctx.login(admin_a).tenant_id, ctx.login(admin_b).tenant_id
    own = foreign = None
    for cand in ctx.examples(plan.endpoint):
        path = fill(plan.endpoint, **{param: cand})
        for owner, tid in ((admin_a, tid_a), (admin_b, tid_b)):
            ex = ctx.call(plan.method, path, token=ctx.login(owner).token,
                          label="locate resource", actor=owner.name)
            if ex.ok and (ex.json() or {}).get("tenant_id") == tid:
                if tid == tid_a and own is None:
                    own = cand
                if tid == tid_b and foreign is None:
                    foreign = cand
        if own and foreign:
            break
    if not (own and foreign):
        raise Inconclusive("could not find one resource per tenant to compare")
    attacker = ctx.account("agent", tenant=tenant_a)
    token = ctx.login(attacker).token
    proof, control_ok = [], None
    if with_control:
        ex = ctx.call(plan.method, fill(plan.endpoint, **{param: own}), token=token,
                      label="normal: tenant A reads its own resource", actor=attacker.name)
        control_ok, proof = ex.ok and (ex.json() or {}).get("tenant_id") == tid_a, [ex]
    ex = ctx.call(plan.method, fill(plan.endpoint, **{param: foreign}), token=token,
                  label="variation: tenant A reads a tenant B resource", actor=attacker.name)
    leaked = ex.ok and (ex.json() or {}).get("tenant_id") == tid_b
    return _res(plan, leaked, control_ok, [ex], control=proof, cross_tenant=True)


# -- INV-03 role authority boundary ------------------------------------------------------------
def inv03_role_boundary(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    allowed = plan.params.get("allowed_roles") or ["admin"]
    tparam = plan.params.get("tenant_param")
    admin = ctx.account(allowed[0])
    low = next((a for a in ctx.accounts if a.role not in allowed and a.tenant == admin.tenant
                and a.role == "sub_agent"), None) or next(
        (a for a in ctx.accounts if a.role not in allowed and a.tenant == admin.tenant), None)
    if low is None:
        raise Inconclusive("no lower-privilege account in the admin's tenant")
    path = fill(plan.endpoint, **({str(tparam): ctx.login(admin).tenant_id} if tparam else {}))
    proof, control_ok = [], None
    if with_control:
        ex = ctx.call(plan.method, path, token=ctx.login(admin).token,
                      label="normal: admin performs the admin action", actor=admin.name)
        control_ok, proof = ex.ok, [ex]
    ex = ctx.call(plan.method, path, token=ctx.login(low).token,
                  label=f"variation: same request as {low.role}", actor=low.name)
    return _res(plan, ex.ok, control_ok, [ex], control=proof, privilege=True)


# -- INV-04 charged price equals server-quoted price -------------------------------------------
def inv04_price_integrity(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx, proof, control_ok = ctx.flow.find("POST", plan.endpoint), [], None
    key = _amount_key(ctx.flow.steps[idx].body)

    def attempt(factor: float, label: str) -> tuple[Exchange, float]:
        run = ctx.flow.prepare(idx, purpose=plan.invariant_id)
        quote = ctx.flow.quote_for(run, idx, key)
        if quote is None:
            raise Inconclusive("could not find the server's quoted price")
        req = ctx.flow.request_for(run, idx)
        req.body[key] = round(quote * factor, 2)
        return ctx.send(req, label), quote

    if with_control:
        ex, quote = attempt(1.0, "normal: pay the quoted amount")
        control_ok = ex.ok and abs(float((ex.json() or {}).get("amount_paid", -1)) - quote) < 0.01
        proof = [ex]
    ex, quote = attempt(0.5, "variation: client-supplied amount below the quote")
    charged = float((ex.json() or {}).get("amount_paid", quote)) if ex.ok else quote
    return _res(plan, ex.ok and charged < quote - 0.01, control_ok, [ex], control=proof,
                money_delta_inr=quote - charged, kind="money")


# -- INV-05 no double refund -------------------------------------------------------------------
def inv05_no_double_refund(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx = ctx.flow.find("POST", plan.endpoint)
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    first = ctx.send(req, "normal: first refund")
    if not first.ok:
        return _res(plan, False, False, [], "first refund failed", control=[first])
    second = ctx.send(req, "variation: the same refund again")
    paid = float(req.body[_amount_key(req.body)])
    return _res(plan, second.ok, True, [second], control=[first], money_delta_inr=paid, kind="money")


# -- INV-06 valid state transitions only -------------------------------------------------------
def _same_outcome(recorded: Any, ex: Exchange) -> bool:
    """The live response has every field the recorded (normal) response had, each non-empty: the step
    did its work (a ticket number, a refund id), not just answered 2xx."""
    live = ex.json() if ex.ok else None
    if not isinstance(recorded, dict) or not isinstance(live, dict):
        return ex.ok
    return all(live.get(k) not in (None, "", [], {}) for k in recorded)


def inv06_valid_transitions(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    related = [str(t) for t in plan.params.get("related_endpoints") or []]
    if not related:
        raise Inconclusive("plan names no prerequisite steps to skip")
    idx = ctx.flow.find("POST", plan.endpoint)
    recorded = ctx.flow.steps[idx].resp
    # one prerequisite left out at a time: "refund without cancel" and "refund without pay" are
    # different flaws, and leaving both out at once can hide the first behind the second
    skips = [t for t in related if ctx.flow.skippable(idx, ("POST", t))]
    if not skips:
        raise Inconclusive("none of the named prerequisite steps can be left out of a recorded journey")
    proof, control_ok = [], None
    if with_control:  # normal order, every prerequisite done
        req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
        ex = ctx.send(req, "normal: the step after all its prerequisites")
        control_ok, proof = _same_outcome(recorded, ex), [ex]
    hits, skipped = [], []
    for t in skips:
        run = ctx.flow.prepare(idx, skip={("POST", t)}, purpose=plan.invariant_id)
        ex = ctx.send(ctx.flow.request_for(run, idx), f"variation: the step without POST {t}")
        if _same_outcome(recorded, ex):
            hits.append(ex)
            skipped.append(t)
    return _res(plan, bool(hits), control_ok, hits, control=proof, kind="money", skipped_steps=skipped)


# -- INV-07 ownership required to modify -------------------------------------------------------
def inv07_ownership_modify(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx, proof, control_ok = ctx.flow.find("POST", plan.endpoint), [], None
    owner_tid = ctx.flow.steps[idx].tenant_id
    if with_control:
        req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
        ex = ctx.send(req, "normal: the owning agency cancels its booking")
        control_ok, proof = ex.ok, [ex]
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    other = next((a for a in ctx.accounts if a.role == "agent"
                  and ctx.login(a).tenant_id != owner_tid), None)
    if other is None:
        raise Inconclusive("no agent from a different agency")
    ex = ctx.send(req, "variation: a different agency cancels that booking",
                  token=ctx.login(other).token, actor=other.name)
    return _res(plan, ex.ok, control_ok, [ex], control=proof, cross_tenant=True)


# -- INV-08 no sensitive-field exposure --------------------------------------------------------
def sensitive_keys(obj: Any, cfg: dict[str, list[str]], path: str = "") -> Iterator[str]:
    always = [re.compile(p, re.I) for p in cfg["always_sensitive"]]
    masked = [re.compile(p, re.I) for p in cfg["masked_when_present"]]
    if isinstance(obj, dict):
        for k, v in obj.items():
            here = f"{path}.{k}" if path else k
            if any(p.fullmatch(k) for p in always) and v not in (None, ""):
                yield here
            elif any(p.fullmatch(k) for p in masked) and isinstance(v, str) and "*" not in v:
                yield here
            yield from sensitive_keys(v, cfg, here)
    elif isinstance(obj, list):
        for item in obj[:20]:
            yield from sensitive_keys(item, cfg, path)


# INV-08 proves two independent causes, each its own finding: a read that gives a lower role internal or
# personal fields it should not see (field-level authorisation in the response), and an internal route that
# answers with no login at all (a route that should not be reachable).
ROLE_FIELDS, INTERNAL_ROUTE = "role-fields", "internal-route"


def inv08_no_sensitive_exposure(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    cfg = yaml.safe_load(SENSITIVE_CFG.read_text(encoding="utf-8"))
    tenant = ctx.tenants()[0]
    owner, low = ctx.account("admin", tenant=tenant), ctx.account("agent", tenant=tenant)
    related = [str(r) for r in plan.params.get("related_endpoints", [])]

    def readable(template: str, who) -> tuple[Exchange | None, str]:
        """First example resource this account can read at ``template``."""
        param = first_param(template)
        for cand in ctx.examples(template):
            ex = ctx.call("GET", fill(template, **{param: cand}),
                          token=ctx.login(who).token, label="locate resource", actor=who.name)
            if ex.ok:
                return ex, cand
        return None, ""

    proof, control_ok, hits, found = [], None, [], {ROLE_FIELDS: [], INTERNAL_ROUTE: []}
    where: dict[str, list[str]] = {ROLE_FIELDS: [], INTERNAL_ROUTE: []}  # the route templates of each cause
    if with_control:  # normal flow: the owner reads the invoice and gets only permitted fields
        ex, _ = readable(plan.endpoint, owner)
        control_ok = bool(ex) and not list(sensitive_keys(ex.json(), cfg))
        proof = [ex] if ex else []
    reads = [plan.endpoint] + [r for r in related if "{" in r]
    for template in reads:  # variation 1: the same kind of read as a lower-privilege role
        ex, cand = readable(template, low)
        if ex and (keys := list(sensitive_keys(ex.json(), cfg))):
            ex.label, ex.cause = f"variation: {low.role} reads {template}", ROLE_FIELDS
            hits.append(ex)
            found[ROLE_FIELDS] += keys
            where[ROLE_FIELDS].append(template)
    for template in related:  # variation 2: internal/debug routes requested with no credentials
        if "{" not in template:
            ex = ctx.call("GET", template, label=f"variation: {template} without credentials")
            if ex.ok and (keys := list(sensitive_keys(ex.json(), cfg))):
                ex.cause = INTERNAL_ROUTE
                hits.append(ex)
                found[INTERNAL_ROUTE] += keys
                where[INTERNAL_ROUTE].append(template)
    causes = {c: {"fields": sorted(set(keys))[:12], "unauthenticated": c == INTERNAL_ROUTE,
                  "endpoints": where[c]} for c, keys in found.items() if keys}
    return _res(plan, bool(hits), control_ok, hits, control=proof, data_exposure=True,
                fields=sorted({k for keys in found.values() for k in keys})[:12], causes=causes)


# -- INV-18 no mass assignment of privilege ------------------------------------------------------
# Fields that carry privilege. A user record whose response shows one of these is probed with it.
PRIVILEGE_FIELDS = ("role",)
ROLE_RANK = {"sub_agent": 0, "agent": 1, "admin": 2}  # lowest to highest; unknown roles rank as agent


def inv18_mass_assignment(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    param = first_param(plan.endpoint)
    ranked = sorted({a.role for a in ctx.accounts}, key=lambda r: ROLE_RANK.get(r, 1))
    low_role, top_role = ranked[0], ranked[-1]
    if low_role == top_role:
        raise Inconclusive("the test accounts have only one role")
    low = next(a for a in ctx.accounts if a.role == low_role)
    admin = next((a for a in ctx.accounts if a.role == top_role and a.tenant == low.tenant), None)
    if admin is None:
        raise Inconclusive(f"no {top_role} account in {low.tenant} to restore the role with")
    me = ctx.login(low)
    path = fill(plan.endpoint, **{param: me.user_id})
    proof, control_ok = [], None
    if with_control:  # the same request with only a harmless field, set to the value it already has
        ex = ctx.call(plan.method, path, token=me.token, json={"name": me.name},
                      label="normal: edit your own name", actor=low.name)
        control_ok = ex.ok and (ex.json() or {}).get("role") == me.role
        proof = [ex]
    field_name = PRIVILEGE_FIELDS[0]
    ex = ctx.call(plan.method, path, token=me.token, json={field_name: top_role},
                  label=f"variation: set your own {field_name} to {top_role}", actor=low.name)
    stored = (ex.json() or {}).get(field_name) if ex.ok else None
    escalated = stored == top_role
    restored: bool | None = None
    if escalated:  # give the access back at once, so the test keeps none
        back = ctx.call(plan.method, path, token=ctx.login(admin).token, json={field_name: me.role},
                        label=f"cleanup: restore {field_name} to {me.role}", actor=admin.name)
        restored = back.ok and (back.json() or {}).get(field_name) == me.role
    note = "" if restored is not False else (
        f"the {field_name} of {low.name} could NOT be restored to {me.role}; restore it by hand")
    return _res(plan, escalated, control_ok, [ex], note, control=proof, privilege=True,
                field=field_name, restored=restored)


# -- INV-19 / INV-20 the server sets the price --------------------------------------------------
# Field names a client might add to set its own price or margin. A name guess, like parameter mining:
# the field the server quoted the price in is tried first. One field per request.
PRICE_FIELDS = ("total_amount", "total", "price", "amount")
MARKUP_FIELDS = ("markup_pct", "markup", "commission_pct", "margin_pct")


def _client_override(ctx: CheckContext, plan: CheckPlan, with_control: bool, fields: tuple[str, ...],
                     value: Callable[[float], float], what: str) -> CheckResult:
    """Book with one extra client field at a time and compare the STORED total with the server's quote."""
    idx, proof, control_ok = ctx.flow.find("POST", plan.endpoint), [], None

    def attempt(name: str | None, label: str) -> tuple[Exchange, float, float | None]:
        run = ctx.flow.prepare(idx, purpose=plan.invariant_id)
        quoted = ctx.flow.parent_quote(run, idx)
        if quoted is None:
            raise Inconclusive("no earlier step quoted a price for what this step consumes")
        key, quote = quoted
        req = ctx.flow.request_for(run, idx)
        extra = {name: value(quote)} if name else {}
        req.body = {**(req.body if isinstance(req.body, dict) else {}), **extra}
        ex = ctx.send(req, label.format(extra=extra))
        stored = (ex.json() or {}).get(key) if ex.ok else None
        ok = isinstance(stored, (int, float)) and not isinstance(stored, bool)
        return ex, quote, float(stored) if ok else None

    if with_control:  # the normal request: the stored total is the quote
        ex, quote, stored = attempt(None, "normal: book at the quoted price")
        control_ok, proof = stored is not None and abs(stored - quote) < 0.01, [ex]
    for name in fields:
        ex, quote, stored = attempt(name, "variation: add {extra} to the request")
        if stored is not None and stored < quote - 0.01:
            return _res(plan, True, control_ok, [ex], control=proof, kind="money", field=name,
                        money_delta_inr=round(quote - stored, 2), quoted=quote, stored=stored)
    return _res(plan, False, control_ok, [], f"no {what} field lowered the stored total", control=proof)


def inv19_client_price_override(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    return _client_override(ctx, plan, with_control, PRICE_FIELDS, lambda quote: round(quote / 2, 2), "price")


def inv20_client_markup_override(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    return _client_override(ctx, plan, with_control, MARKUP_FIELDS, lambda quote: 0, "markup")


# -- INV-21 quantities are bounded ---------------------------------------------------------------
def inv21_quantity_bounds(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx, proof, control_ok = ctx.flow.find("POST", plan.endpoint), [], None
    step = ctx.flow.steps[idx]
    money = next((k for k, v in (step.resp if isinstance(step.resp, dict) else {}).items()
                  if MONEY_KEY.search(k) and isinstance(v, (int, float)) and not isinstance(v, bool)), None)
    counts = [k for k, v in (step.body if isinstance(step.body, dict) else {}).items()
              if isinstance(v, int) and not isinstance(v, bool) and not re.search(r"(^|_)id$", k)]
    if money is None or not counts:
        raise Inconclusive("the recorded step has no integer quantity in its body or no price in reply")

    def attempt(change: dict[str, int], label: str) -> tuple[Exchange, float | None]:
        req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
        req.body = {**req.body, **change}
        ex = ctx.send(req, label)
        total = (ex.json() or {}).get(money) if ex.ok else None
        return ex, float(total) if isinstance(total, (int, float)) else None

    if with_control:  # the recorded quantities give a positive price
        ex, total = attempt({}, "normal: the recorded quantities")
        control_ok, proof = total is not None and total > 0, [ex]
    for name in counts:  # one quantity at a time, zero then negative
        for bad in (0, -1):
            ex, total = attempt({name: bad}, f"variation: {name}={bad}")
            if total is not None and total <= 0:
                return _res(plan, True, control_ok, [ex], control=proof, kind="money", field=name,
                            sent=bad, total=total)
    return _res(plan, False, control_ok, [], "every zero or negative quantity was refused", control=proof)


# -- INV-22 / INV-23 / INV-24 money stays consistent ----------------------------------------------
def _number(obj: Any, pattern: str) -> tuple[str, float] | None:
    """The first numeric field whose name matches ``pattern`` (amount_paid, balance, total_amount)."""
    for k, v in (obj if isinstance(obj, dict) else {}).items():
        if re.search(pattern, k) and isinstance(v, (int, float)) and not isinstance(v, bool):
            return k, float(v)
    return None


def inv22_single_use_discount(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx = ctx.flow.find("POST", plan.endpoint)
    money = _number(ctx.flow.steps[idx].resp, MONEY_KEY.pattern)
    if money is None:
        raise Inconclusive("the recorded discount response carries no price")
    key = money[0]
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    first = ctx.send(req, f"{'normal' if with_control else 'setup'}: apply the discount once")
    once = _number(first.json(), key) if first.ok else None
    if once is None:
        return _res(plan, False, False, [], "the first discount was not applied", control=[first])
    again = ctx.send(req, "variation: apply the same discount again to the same booking")
    twice = _number(again.json(), key) if again.ok else None
    stacked = twice is not None and twice[1] < once[1] - 0.01
    return _res(plan, stacked, True if with_control else None, [again], control=[first], kind="money",
                money_delta_inr=round(once[1] - twice[1], 2) if stacked else 0, total_once=once[1],
                total_twice=twice[1] if twice else None)


def inv23_rebook_consistency(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx = ctx.flow.find("POST", plan.endpoint)
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    parent = req.path.rsplit("/", 1)[0]  # the booking being moved

    def paid(label: str) -> tuple[Exchange, float, float]:
        ex = ctx.call("GET", parent, token=req.token, label=label, actor=req.session or "")
        got, refunded = _number(ex.json(), r"paid$"), _number(ex.json(), r"refunded")
        if not ex.ok or got is None:
            raise Inconclusive(f"cannot read what was paid on {parent}")
        return ex, got[1], refunded[1] if refunded else 0.0

    _, before, _ = paid("setup: read the booking before the move")
    moved = ctx.send(req, "normal: move the paid booking")
    carried = _number(moved.json(), r"paid$") if moved.ok else None
    control_ok = (carried is not None and abs(carried[1] - before) < 0.01) if with_control else None
    if carried is None:
        return _res(plan, False, control_ok if with_control else None, [], "the move failed", control=[moved])
    after, left, refunded = paid("variation: read the old booking after the move")
    held = round(left - refunded + carried[1], 2)  # money the two bookings now say was paid
    return _res(plan, held > before + 0.01, control_ok, [moved, after], control=[moved], kind="money",
                money_delta_inr=round(held - before, 2), paid=before, credited_new=carried[1],
                still_refundable_old=round(left - refunded, 2))


def inv24_balance_floor(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    idx = ctx.flow.find("POST", plan.endpoint)
    step = ctx.flow.steps[idx]
    amount = _number(step.body, r"amount")
    if amount is None or _number(step.resp, r"balance") is None:
        raise Inconclusive("the recorded payout has no amount or its response no balance")
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    wallet = req.path.rsplit("/", 1)[0]  # read the balance first: no money moves for the control
    read = ctx.call("GET", wallet, token=req.token, label="normal: read the wallet balance",
                    actor=req.session or "")
    bal = _number(read.json(), r"balance") if read.ok else None
    if bal is None:
        raise Inconclusive(f"cannot read the balance at {wallet}")
    # one rupee more than the wallet holds: the smallest payout that crosses zero. A balance an earlier
    # check left below zero counts as zero, so a re-run still asks for more than is there.
    over = round(max(bal[1], 0.0) + 1, 2)
    req.body = {**req.body, amount[0]: over}
    ex = ctx.send(req, f"variation: pay out {over}, one more than the balance")
    after = _number(ex.json(), r"balance") if ex.ok else None
    overdrawn = after is not None and after[1] < 0
    return _res(plan, overdrawn, True if with_control else None, [ex], control=[read], kind="money",
                money_delta_inr=round(-after[1], 2) if overdrawn else 0,
                balance_before=bal[1], balance_after=after[1] if after else None)


# -- INV-25 a refund is paid once even when sent twice at the same moment --------------------------
RACE_COPIES = 2  # exactly two: a bounded race test, never a load test


def inv25_concurrent_refund(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    if not getattr(ctx.client, "plan_approvals", False):
        # one approval per request means a person decides each copy separately, so they cannot leave together
        raise Inconclusive("two copies leave together only under one plan approval; plan approvals are off")
    idx = ctx.flow.find("POST", plan.endpoint)
    proof: list[Exchange] = []
    if with_control:  # one after the other, the second identical refund must be refused
        req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
        first = ctx.send(req, "normal: refund once")
        again = ctx.send(req, "normal: the same refund again, one after the other")
        proof = [first, again]
        if not (first.ok and not again.ok):
            return _res(plan, False, False, [], "a repeated refund is not refused even one after the other "
                        "(see no_double_refund), so a race cannot be told apart", control=proof)
    req = ctx.flow.request_for(ctx.flow.prepare(idx, purpose=plan.invariant_id), idx)
    # The gateway's rate limit spaces requests 1/rps apart once its burst is spent (0.17 s at 6/s), which is
    # wider than a race window. Wait until it has a token for each copy, so both leave together and both
    # are still counted against the limit. The rate adapts to the target's health, so take today's.
    limits = getattr(ctx.client.gw, "limits", None)
    if int(getattr(limits, "max_concurrency", RACE_COPIES)) < RACE_COPIES:  # never in flight together
        raise Inconclusive(f"the gateway allows fewer than {RACE_COPIES} requests in flight at once")
    rate = getattr(ctx.client.gw, "rate", None)
    rps = float(rate() if callable(rate) else getattr(limits, "rps", 0) or 0)
    if rps > 0:
        time.sleep(min(RACE_COPIES / rps + 0.1, 5.0))
    gate, wire = threading.Barrier(RACE_COPIES), threading.Barrier(RACE_COPIES)
    results: list[Exchange | BaseException | None] = [None] * RACE_COPIES

    def send(i: int) -> None:
        try:
            gate.wait(timeout=10)
            # the gateway checks and records each copy, then releases them onto the wire together
            with ctx.client.gw.released_together(wire):
                results[i] = ctx.send(req, f"variation: identical refund {i + 1} of {RACE_COPIES}, "
                                           "sent together")
        except BaseException as exc:  # handed back to the check's own thread below
            wire.abort()  # a copy that failed before the wire must not keep the other one waiting
            results[i] = exc

    workers = [threading.Thread(target=send, args=(i,), daemon=True) for i in range(RACE_COPIES)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(timeout=60)
    for r in results:
        if isinstance(r, BaseException):
            raise r
        if r is None:
            raise Inconclusive("a copy of the refund did not finish")
    paid = [r for r in results if isinstance(r, Exchange) and _same_outcome(ctx.flow.steps[idx].resp, r)]
    amount = float(req.body[_amount_key(req.body)])
    return _res(plan, len(paid) == RACE_COPIES, True if with_control else None, paid, control=proof,
                kind="money", payouts=len(paid), money_delta_inr=amount if len(paid) > 1 else 0)


REGISTRY = {
    "refund_bound": inv01_refund_bound,
    "tenant_isolation_read": inv02_tenant_isolation,
    "role_boundary": inv03_role_boundary,
    "price_integrity": inv04_price_integrity,
    "no_double_refund": inv05_no_double_refund,
    "valid_transitions": inv06_valid_transitions,
    "ownership_modify": inv07_ownership_modify,
    "no_sensitive_exposure": inv08_no_sensitive_exposure,
    "mass_assignment": inv18_mass_assignment,
    "client_price_override": inv19_client_price_override,
    "client_markup_override": inv20_client_markup_override,
    "quantity_bounds": inv21_quantity_bounds,
    "single_use_discount": inv22_single_use_discount,
    "rebook_consistency": inv23_rebook_consistency,
    "balance_floor": inv24_balance_floor,
    "concurrent_refund": inv25_concurrent_refund,
}


# -- INV-17 an old API version keeps the current version's read rules (Issue 8) --------------------------
def inv17_legacy_version_parity(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    """The same read on the old version and on the current one: the current version must refuse it with no
    credentials (the control), and the old version is then sent the same read with no credentials."""
    keys = {f"{e['method']} {e['path']}" for e in ctx.amap["endpoints"]}
    current = current_version(f"{plan.method} {plan.endpoint}", keys)
    if current is None:
        raise Inconclusive(f"no newer version of {plan.endpoint} in the map to compare with")
    cur_path = current.split(" ", 1)[1]
    owner = ctx.account("admin", tenant=ctx.tenants()[0])
    own_read, path_old, path_cur = None, plan.endpoint, cur_path
    for cand in (ctx.examples(cur_path) + ctx.examples(plan.endpoint)) if "{" in cur_path else [""]:
        path_cur = fill(cur_path, **{first_param(cur_path): cand}) if cand else cur_path
        ex = ctx.call("GET", path_cur, token=ctx.login(owner).token, label="locate resource",
                      actor=owner.name)
        if ex.ok:
            own_read = ex
            path_old = fill(plan.endpoint, **{first_param(plan.endpoint): cand}) if cand else plan.endpoint
            break
    if own_read is None:
        raise Inconclusive(f"no resource the owner can read on {cur_path}")
    proof, control_ok = [], None
    if with_control:  # the current version's rule: no credentials, no read
        anon = ctx.call("GET", path_cur, label=f"normal: {cur_path} with no credentials is refused")
        control_ok, proof = anon.status in (401, 403), [own_read, anon]
    ex = ctx.call("GET", path_old, label=f"variation: the same read on {plan.endpoint} with no credentials")
    body = ex.json()
    leaked = ex.ok and isinstance(body, dict) and bool(body)
    return _res(plan, leaked, control_ok, [ex], control=proof, unauthenticated=True, current_version=current,
                fields=sorted(body)[:12] if leaked else [])


REGISTRY["legacy_version_parity"] = inv17_legacy_version_parity  # Issue 8

# Identity, injection, server-side and hygiene checks live in their own modules; imported last because they
# use this module's neighbours (oracle, client) and nothing from here.
from .identity_checks import (  # noqa: E402
    inv09_recovery_binding,
    inv10_identity_change_proof,
    inv11_session_revocation,
    inv26_login_hardening,
    inv27_session_rotation,
    inv28_reset_token_strength,
    inv29_reset_token_expiry,
    inv30_account_takeover,
)
from .surface_checks import (  # noqa: E402
    inv12_sql_injection,
    inv13_ssrf,
    inv14_unsigned_webhook,
    inv15_file_access,
    inv16_error_leak,
    inv31_rate_limit,
    inv32_anonymous_access,
    inv33_open_redirect,
    inv34_unsigned_token,
    inv35_template_injection,
)

REGISTRY.update({
    "recovery_binding": inv09_recovery_binding,
    "identity_change_proof": inv10_identity_change_proof,
    "session_revocation": inv11_session_revocation,
    "sql_injection": inv12_sql_injection,
    "ssrf": inv13_ssrf,
    "unsigned_webhook": inv14_unsigned_webhook,
    "file_access": inv15_file_access,
    "error_leak": inv16_error_leak,
    "login_hardening": inv26_login_hardening,
    "session_rotation": inv27_session_rotation,
    "reset_token_strength": inv28_reset_token_strength,
    "reset_token_expiry": inv29_reset_token_expiry,
    "account_takeover": inv30_account_takeover,
    "rate_limit": inv31_rate_limit,
    "anonymous_access": inv32_anonymous_access,
    "open_redirect": inv33_open_redirect,
    "unsigned_token": inv34_unsigned_token,
    "template_injection": inv35_template_injection,
})
