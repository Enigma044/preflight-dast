"""Issue 7 pieces that need no live target: the read-only harness paths in scope.yaml, the identity personas
in the credentials file, the persona pool, the scorer's variation matching and the webhook's plan approval."""

import json

import pytest
import yaml

from bench.score import score, seed_matches
from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.personas import LOCKOUT_SHARE, PersonaPool
from preflight.execution.plan_scope import _target_personas
from preflight.execution.surface_checks import WEBHOOK_ACTOR, _host
from preflight.safety import redaction
from preflight.safety.errors import PolicyError, ScopeViolation
from preflight.safety.gateway import Scope
from preflight.safety.vault import Persona, VaultError, load_personas
from preflight.triage.triage import owner_for
from target import gen_data
from tests.conftest import SAFETY


# -- scope: harness paths are read-only, and only the listed ones ------------------------------------------
def _scope(**extra):
    raw = yaml.safe_load((SAFETY / "scope.yaml").read_text())
    raw.update(extra)
    return Scope.from_raw(raw)


def test_the_mailbox_and_version_are_readable_and_nothing_else_under_the_harness_prefix():
    scope = _scope()
    assert scope.read_only_paths == {"/_version", "/_mail/messages"}
    scope.check("GET", "http://127.0.0.1:8000/_mail/messages", {"address": "victim-01@acme.test"})
    scope.check("HEAD", "http://127.0.0.1:8000/_version")
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(ScopeViolation, match="read-only"):
            scope.check(method, "http://127.0.0.1:8000/_mail/messages")
    for path in ("/_fixtures/reset", "/_mail/send", "/_mail/messages/1", "/_debug"):
        with pytest.raises(ScopeViolation):
            scope.check("GET", "http://127.0.0.1:8000" + path)


def test_a_read_only_path_must_be_a_harness_path():
    with pytest.raises(PolicyError, match="must start with '/_'"):
        _scope(read_only_paths=["/api/v1/users"])


# -- personas: loaded from the credentials file, every secret masked -------------------------------------
def test_the_generated_personas_load_and_every_secret_is_masked(tmp_path):
    p = tmp_path / "accounts.yaml"
    p.write_text(yaml.safe_dump({"personas": gen_data.identity_personas()}))
    personas = load_personas(p)
    assert len(personas) == 60 and personas[0].name == "attacker"
    victim = next(x for x in personas if x.name == "victim_01")
    assert victim.spare_email == "moved-01@spare.test" and victim.spare_mailbox_key
    assert victim.password not in repr(victim) and victim.mailbox_key not in repr(victim)
    for secret in (victim.password, victim.mailbox_key, victim.spare_mailbox_key):
        assert redaction.scrub(f"value {secret} here") == "value [REDACTED] here"
    # the account the recorded journeys sign in as is never handed to a check
    assert "victim_60" not in {x.name for x in personas}


@pytest.mark.parametrize("entry", [{"email": "a@acme.test"},
                                   {"email": "a@acme.test", "password": "Pass-0001-long", "mailbox_key": "k"},
                                   {"email": "a@acme.test", "password": "Pass-0001-long",
                                    "mailbox_key": "Key-0001-long", "token": "x"}])
def test_a_malformed_persona_is_refused(tmp_path, entry):
    p = tmp_path / "accounts.yaml"
    p.write_text(yaml.safe_dump({"personas": {"victim_01": entry}}))
    with pytest.raises(VaultError):
        load_personas(p)


def test_no_credentials_file_means_no_personas(tmp_path):
    assert load_personas(tmp_path / "absent.yaml") == [] and load_personas(None) == []


def _personas(n):
    return [Persona("attacker", "attacker@beta.test", "Pass-attacker-01", "Key-attacker-001")] + [
        Persona(f"victim_{i:02d}", f"victim-{i:02d}@acme.test", f"Pass-victim-{i:02d}", f"Key-victim-{i:03d}",
                f"moved-{i:02d}@spare.test", f"Key-spare-{i:04d}") for i in range(1, n + 1)]


def test_the_pool_keeps_a_lockout_share_apart_and_skips_set_aside_personas():
    pool = PersonaPool(_personas(59))
    general = {pool.take().name for _ in range(39)}
    lockout = {pool.take("lockout").name for _ in range(LOCKOUT_SHARE)}
    assert len(general) == 39 and len(lockout) == LOCKOUT_SHARE and not general & lockout
    assert pool.need_attacker().name == "attacker"
    first = pool.take()
    pool.set_aside_persona(first)
    assert first.name not in {pool.take().name for _ in range(80)}


def test_an_empty_pool_is_inconclusive_with_a_reason():
    from preflight.execution.client import Inconclusive

    pool = PersonaPool()
    with pytest.raises(Inconclusive, match="personas"):
        pool.take()
    with pytest.raises(Inconclusive, match="attacker"):
        pool.need_attacker()


# -- the scorer: two seeds on one endpoint are told apart by the proven variation --------------------------
def _ticket(kind, *proof):
    shown = [{"method": m, "path": p, "label": lb} for m, p, lb in proof]
    return {"id": "T", "kind": kind, "evidence": {"proof": shown, "control": []}}


S21 = {"id": "S21", "method": "POST", "endpoint": "/reset/confirm", "kinds": ["recovery_binding"],
       "variations": ["swapped_account"]}
S22 = {**S21, "id": "S22", "variations": ["reused_token"]}


def test_a_seed_with_variations_needs_its_own_variation_in_the_proof():
    reused = _ticket("recovery_binding", ("POST", "/reset/confirm", "variation reused_token: the same token"))
    assert seed_matches(S22, reused) and not seed_matches(S21, reused)
    both = _ticket("recovery_binding", ("POST", "/reset/confirm", "variation reused_token: x"),
                   ("POST", "/reset/confirm", "variation swapped_account: y"))
    assert seed_matches(S21, both) and seed_matches(S22, both)
    unlabelled = _ticket("recovery_binding", ("POST", "/reset/confirm", "a confirm"))
    assert not seed_matches(S21, unlabelled)
    plain = {k: v for k, v in S21.items() if k != "variations"}  # no variations listed: as before
    assert seed_matches(plain, unlabelled)


def test_the_report_prints_recall_for_all_seeds_and_the_stated_limits(tmp_path):
    from bench.score import write_report

    seeds = tmp_path / "seeds.yaml"
    seeds.write_text(yaml.safe_dump({"seeds": [
        {**S21, "class": "auth_session", "title": "t21"}, {**S22, "class": "auth_session", "title": "t22"}]}))
    (tmp_path / "tickets.json").write_text(json.dumps([_ticket(
        "recovery_binding", ("POST", "/reset/confirm", "variation reused_token: again"))]))
    r = score(tmp_path, seeds)
    assert r["found_ids"] == ["S22"] and r["by_class"] == {"auth_session": "1/2"}
    report = tmp_path / "B.md"
    write_report(r, report)
    text = report.read_text()
    assert "| **all seeds** | **1/2** |" in text
    for limit in ("NoSQL injection", "Command injection", "Header (CRLF) injection", "CSRF bypass",
                  "not black-box testable in one run"):
        assert limit in text, limit


# -- the forged supplier callback is named in its plan approval ---------------------------------------
def test_the_webhook_plan_approval_names_the_unsigned_callback():
    plan = CheckPlan(invariant_id="INV-14@POST /webhooks/supplier", check="unsigned_webhook", method="POST",
                     endpoint="/webhooks/supplier")

    class Ctx:
        accounts = []

    assert _target_personas(Ctx(), plan, None) == {WEBHOOK_ACTOR}


@pytest.mark.parametrize("location,host", [
    ("/", ""), ("/bookings?x=1", ""), ("//preflight-canary.invalid/", "preflight-canary.invalid"),
    ("https://user:pw@Preflight-Canary.invalid:8443/a", "preflight-canary.invalid"),
    ("/\\preflight-canary.invalid", "preflight-canary.invalid"), ("http://[::1]:80/", "::1")])
def test_the_redirect_host_is_read_as_a_browser_would(location, host):
    assert _host(location) == host


# -- ownership of the new routes ----------------------------------------------------------------------------
@pytest.mark.parametrize(("endpoint", "team"), [
    ("/api/v1/partner/bookings", "partner-api"),  # S36, the partner API behind the agency API's prefix
    ("/partner/v1/rates", "platform-engineering"),  # an outside partner host's route: not this team's
    ("/webhooks/supplier", "supplier-integrations"),
    ("/api/v1/customers/{customer_id}/documents", "customer-data"),
    ("/api/v1/agency/templates/preview", "agency-portal"),
    ("/api/v1/me/password", "identity-and-access"),
])
def test_the_new_routes_have_their_owners(endpoint, team):
    assert owner_for(endpoint)["team"] == team
