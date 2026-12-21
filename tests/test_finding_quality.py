"""Issue 9: finding quality. Verifier outcomes, finding identity, severity, lifecycle and the review gate."""

from __future__ import annotations

import pytest

from preflight.execution.client import ApiClient, Blocked, Inconclusive
from preflight.safety.gateway import (
    PolicyError,
    RateLimitExceeded,
    RequestRejected,
    ScopeViolation,
    TransportError,
)


class _Refusing:
    """A gateway stand-in that refuses every send with one error."""

    def __init__(self, exc: Exception):
        self.exc = exc

    def send(self, *a, **kw):
        raise self.exc


@pytest.mark.parametrize("exc", [ScopeViolation("path /x is outside the approved scope"),
                                 PolicyError("limits.yaml is invalid"),
                                 RequestRejected("a forbidden header")])
def test_a_request_refused_by_policy_blocks_the_check(exc):
    with pytest.raises(Blocked):
        ApiClient(_Refusing(exc), "http://127.0.0.1:8000").call("GET", "/x")


@pytest.mark.parametrize("exc", [RateLimitExceeded("waited too long"), TransportError("connection reset")])
def test_a_failed_exchange_is_inconclusive_not_blocked(exc):
    with pytest.raises(Inconclusive) as info:
        ApiClient(_Refusing(exc), "http://127.0.0.1:8000").call("GET", "/x")
    assert not isinstance(info.value, Blocked)


# -- shared helpers ----------------------------------------------------------------------------------------
def _ev(path, actor="acme_sub", method="GET", status=200, label="variation", cause="", body=None):
    e = {"label": label, "actor": actor, "method": method, "path": path, "url": f"http://127.0.0.1:8000{path}",
         "status": status, "request_body": body, "approval_id": None, "response": "{}"}
    return {**e, "cause": cause} if cause else e


REFUNDS = "/api/v1/bookings/{booking_id}/refunds"


def _finding(kind="refund_bound", inv="INV-01", method="POST", endpoint=REFUNDS, proof=None, causes=None,
             t=1.0, **impact):
    from preflight.execution.verifier import Finding

    proof = proof or [_ev("/api/v1/bookings/BK-1/refunds", method=method, body={"amount": 2})]
    control = [_ev(proof[0]["path"], label="control")]
    f = Finding(inv, kind, method, endpoint, proof, control, 2, impact, "curl -sS -X POST 'u'", detected_at=t)
    if causes:
        f.causes = causes
    return f


def _plan(f):
    from preflight.discovery.invariant_schema import CheckPlan

    return CheckPlan(invariant_id=f.invariant_id, check=f.kind, method=f.method, endpoint=f.endpoint)


def _file(store, f, version="v1.0.0"):
    from preflight.triage.triage import triage

    return [store.file(tri, _plan(f), version, 1.0) for tri in triage([f])]


# -- review gate -------------------------------------------------------------------------------------------
def test_a_critical_finding_is_not_escalated_without_a_named_human(tmp_path):
    import json

    from preflight.reporting.tickets import TicketStore
    from preflight.ui import decisions

    store = TicketStore(tmp_path, environment="http://127.0.0.1:8000")
    t = _file(store, _finding(money_delta_inr=20000))[0]
    assert t["severity"] == "critical" and t["status"] == "Needs Review"
    assert t["review"]["status"] == "pending"
    assert [h["event"] for h in t["history"]] == ["new", "needs review"]
    assert not (tmp_path / "exports").exists()  # nothing goes to a tracker before a person confirms it
    for who, why in [("", "real"), ("agent", "real"), ("preflight-bot", "real"), ("Priya Shah", "  ")]:
        with pytest.raises(PermissionError):
            decisions.review_finding(store, t["id"], "confirm", who, why)
    assert store.get(t["id"])["status"] == "Needs Review" and not (tmp_path / "exports").exists()

    done = decisions.review_finding(store, t["id"], "confirm", "Priya Shah", "refund above the paid amount")
    assert done["status"] == "Ticketed" and done["review"]["by"] == "Priya Shah"
    assert [h["event"] for h in done["history"]][-2:] == ["confirmed", "ticketed"]
    assert sorted(p.name for p in (tmp_path / "exports").iterdir()) == [
        f"{t['id']}.{k}.json" for k in ("jira", "slack", "teams")]
    audit = [json.loads(x)["data"] for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert audit[-1]["action"] == "confirm_finding" and audit[-1]["by"] == "Priya Shah"
    with pytest.raises(ValueError):  # decided once: it is no longer waiting for review
        decisions.review_finding(store, t["id"], "reject", "Priya Shah", "changed my mind")


def test_a_finding_below_the_review_threshold_is_ticketed_on_its_own(tmp_path):
    from preflight.reporting.tickets import TicketStore

    store = TicketStore(tmp_path)
    t = _file(store, _finding("no_sensitive_exposure", "INV-08", "GET", "/api/v1/bookings/{booking_id}",
                              proof=[_ev("/api/v1/bookings/BK-1")], data_exposure=True,
                              fields=["customer.dob"]))[0]
    assert t["severity"] == "medium" and t["status"] == "Ticketed" and t["review"]["status"] == "not required"
    assert [h["event"] for h in t["history"]] == ["new", "confirmed", "ticketed"]
    assert (tmp_path / "exports" / f"{t['id']}.jira.json").is_file()


def test_a_rejection_needs_a_reason_and_counts_against_precision(tmp_path):
    from bench.score import score
    from preflight.reporting.tickets import TicketStore
    from preflight.ui import decisions

    store = TicketStore(tmp_path)
    a = _file(store, _finding(money_delta_inr=20000))[0]
    b = _file(store, _finding("no_double_refund", "INV-05", money_delta_inr=20000))[0]
    decisions.review_finding(store, a["id"], "confirm", "Priya Shah", "reproduced by hand")
    rej = decisions.review_finding(store, b["id"], "reject", "Priya Shah", "the second refund was a reversal")
    assert rej["status"] == "Rejected" and rej["review"]["reason"] == "the second refund was a reversal"
    assert store.open_tickets() == [store.get(a["id"])]  # a rejected finding is not retested
    seeds = tmp_path / "seeds.yaml"  # ground truth in which both tickets match a seeded bug
    seeds.write_text("seeds:\n"
                     f"  - {{id: S08, class: b, title: t, method: POST, endpoint: '{REFUNDS}', "
                     "kinds: [refund_bound]}\n"
                     f"  - {{id: S09, class: b, title: t, method: POST, endpoint: '{REFUNDS}', "
                     "kinds: [no_double_refund]}\n")
    r = score(tmp_path, seeds, tmp_path / "none.yaml")
    assert r["unmatched_findings"] == [] and r["rejected_in_review"] == [b["id"]]
    assert r["precision"] == 0.5 and r["review_precision"] == 0.5  # the person's rejection is what counts


def test_accepted_risk_needs_a_named_human_and_ends_the_retests(tmp_path):
    from preflight.reporting.tickets import TicketStore
    from preflight.ui import decisions

    store = TicketStore(tmp_path)
    t = _file(store, _finding(money_delta_inr=20000))[0]
    with pytest.raises(PermissionError):
        decisions.accept_risk(store, t["id"], "automation", "fine")
    done = decisions.accept_risk(store, t["id"], "Priya Shah", "compensating control in the payment gateway")
    assert done["status"] == "Accepted Risk" and store.open_tickets() == []
    again = _file(store, _finding(money_delta_inr=20000), "v1.1.0")[0]  # seen again: the decision stands
    assert again["status"] == "Accepted Risk" and again["history"][-1]["event"] == "seen again"


# -- identity ----------------------------------------------------------------------------------------------
def test_root_cause_grouping_merges_one_cause_on_three_endpoints_and_keeps_causes_apart():
    from preflight.triage.triage import triage

    reads = ["/api/v1/bookings/{booking_id}", "/api/v1/bookings/{booking_id}/documents",
             "/api/v1/bookings/{booking_id}/ticket"]
    role = [_finding("no_sensitive_exposure", "INV-08", "GET", ep,
                     proof=[_ev(ep.replace("{booking_id}", "BK-1"), cause="role-fields")],
                     causes=["role-fields"], t=n, data_exposure=True, fields=["internal_cost"])
            for n, ep in enumerate(reads, start=1)]
    route = _finding("no_sensitive_exposure", "INV-08", "GET", "/internal/debug/config",
                     proof=[_ev("/internal/debug/config", actor="", cause="internal-route")],
                     causes=["internal-route"], t=4, data_exposure=True, fields=["jwt_secret"])
    refund = _finding(t=5, money_delta_inr=20000)
    out = triage([refund, *reversed(role), route])
    assert len(out) == 3
    merged = next(x for x in out if x.finding.cause == "role-fields")
    assert merged.finding.endpoint == "/api/v1/bookings/{booking_id}"  # the earliest is the ticket
    assert [f.endpoint for f in merged.also] == ["/api/v1/bookings/{booking_id}/documents",
                                                  "/api/v1/bookings/{booking_id}/ticket"]
    assert len(merged.scope["endpoints"]) == 3
    assert merged.dedupe_key == "no_sensitive_exposure|bookings-team|role-fields"
    assert {x.dedupe_key for x in out} == {"no_sensitive_exposure|bookings-team|role-fields",
                                           "no_sensitive_exposure|platform-sre|internal-route",
                                           f"refund_bound|payments-team|POST {REFUNDS}"}
    # the key holds no deploy, label or id: the same cause found on a later deploy is the same ticket
    assert triage([role[2]], labels={"GET /api/v1/bookings/{booking_id}/ticket": "zombie"})[0].dedupe_key == \
        merged.dedupe_key


def test_inv08_gives_two_findings_with_separate_evidence(tmp_path):
    from preflight.reporting.tickets import TicketStore
    from preflight.triage.triage import split_causes

    f = _finding("no_sensitive_exposure", "INV-08", "GET", "/api/v1/bookings/{booking_id}",
                 proof=[_ev("/api/v1/bookings/BK-1", cause="role-fields"),
                        _ev("/internal/debug/config", actor="", label="variation: without credentials",
                            cause="internal-route")],
                 causes=["role-fields", "internal-route"], data_exposure=True,
                 fields=["customer.passport_no", "jwt_secret"],
                 )
    f.impact["causes"] = {"role-fields": {"fields": ["customer.passport_no"], "unauthenticated": False},
                          "internal-route": {"fields": ["jwt_secret"], "unauthenticated": True}}
    role, route = split_causes(f)
    assert [e["path"] for e in role.proof] == ["/api/v1/bookings/BK-1"]
    assert [e["path"] for e in route.proof] == ["/internal/debug/config"]
    assert route.endpoint == "/internal/debug/config" and route.impact["unauthenticated"] is True
    assert role.impact["fields"] == ["customer.passport_no"] and route.impact["fields"] == ["jwt_secret"]
    tickets = _file(TicketStore(tmp_path), f)
    assert [t["id"] for t in tickets] == ["FIND-INV-08-role-fields", "FIND-INV-08-internal-route"]
    assert {t["owner"]["team"] for t in tickets} == {"bookings-team", "platform-sre"}
    sev = {t["cause"]: t["severity"] for t in tickets}
    assert sev == {"role-fields": "high", "internal-route": "critical"}  # PII; secrets with no login


# -- inconclusive ------------------------------------------------------------------------------------------
def test_an_inconclusive_result_never_opens_a_ticket_and_never_counts_as_clean(monkeypatch, tmp_path):
    from preflight.execution import verifier
    from preflight.execution.oracle import CheckResult
    from preflight.reporting import retest
    from preflight.reporting.tickets import TicketStore

    f = _finding(money_delta_inr=20000)
    failed_control = CheckResult(f.invariant_id, violated=True, control_ok=False)
    monkeypatch.setitem(verifier.REGISTRY, "refund_bound", lambda *a: failed_control)
    v = verifier.verify(None, _plan(f))
    assert v.status == "inconclusive" and v.finding is None  # no finding, so the loop files nothing

    store = TicketStore(tmp_path)
    t = _file(store, f)[0]

    def unreachable(ctx, plan, with_control):
        raise Inconclusive("the booking flow could not be replayed")

    monkeypatch.setitem(retest.REGISTRY, "refund_bound", unreachable)
    assert retest.retest_ticket(None, store, t["id"], "v1.1.0") == "inconclusive"
    monkeypatch.setitem(retest.REGISTRY, "refund_bound", lambda *a: failed_control)
    assert retest.retest_ticket(None, store, t["id"], "v1.1.0") == "inconclusive"
    after = store.get(t["id"])
    assert after["status"] == "Needs Review" and "resolved" not in [h["event"] for h in after["history"]]
    assert store.open_tickets() == [after]  # still retested on the next deploy


def test_a_retest_judges_each_cause_of_a_shared_plan_once(monkeypatch, tmp_path):
    from preflight.execution.client import Exchange
    from preflight.execution.oracle import CheckResult
    from preflight.reporting import retest
    from preflight.reporting.tickets import TicketStore

    f = _finding("no_sensitive_exposure", "INV-08", "GET", "/api/v1/bookings/{booking_id}",
                 proof=[_ev("/api/v1/bookings/BK-1", cause="role-fields"),
                        _ev("/internal/debug/config", actor="", cause="internal-route")],
                 causes=["role-fields", "internal-route"], data_exposure=True, fields=["jwt_secret"])
    store = TicketStore(tmp_path)
    ids = [t["id"] for t in _file(store, f)]
    still = Exchange("variation", "acme_sub", "GET", "/api/v1/bookings/BK-1", "u", 200, None, raw="{}")
    still.cause = "role-fields"
    runs = []

    def only_role_fields(ctx, plan, with_control):
        runs.append(plan.invariant_id)
        return CheckResult("INV-08", violated=True, control_ok=True, proof=[still])

    monkeypatch.setitem(retest.REGISTRY, "no_sensitive_exposure", only_role_fields)
    out = retest.retest_tickets(None, store, ids, "v1.1.0", deployed_at=0.0)
    assert runs == ["INV-08"]  # one run for both tickets
    assert out == {"FIND-INV-08-role-fields": "still_vulnerable", "FIND-INV-08-internal-route": "resolved"}
    route = store.get("FIND-INV-08-internal-route")
    assert route["status"] == "Resolved" and route["time_to_fix_s"] >= 0 and route["time_to_retest_s"] > 0
    role = store.get("FIND-INV-08-role-fields")
    assert role["status"] == "Needs Review" and role["last_seen_version"] == "v1.1.0"
    assert [h["event"] for h in role["history"]][-2:] == ["retesting", "still vulnerable"]


# -- exports and reproduction ------------------------------------------------------------------------------
def test_exports_validate_against_their_json_schemas(tmp_path):
    import json

    from jsonschema import Draft202012Validator

    from preflight.reporting import exports
    from preflight.reporting.tickets import TicketStore
    from preflight.ui import decisions

    store = TicketStore(tmp_path)
    t = _file(store, _finding(money_delta_inr=20000))[0]
    decisions.review_finding(store, t["id"], "confirm", "Priya Shah", "reproduced by hand")
    for kind in exports.KINDS:
        schema = exports.schema(kind)
        Draft202012Validator.check_schema(schema)
        doc = json.loads((tmp_path / "exports" / f"{t['id']}.{kind}.json").read_text())
        errors = [e.message for e in Draft202012Validator(schema).iter_errors(doc)]
        assert errors == [], (kind, errors)
    jira = json.loads((tmp_path / "exports" / f"{t['id']}.jira.json").read_text())
    assert jira["fields"]["priority"]["name"] == "Highest" and "payments-team" in json.dumps(jira)
    broken = Draft202012Validator(exports.schema("jira")).iter_errors({"fields": {}})
    assert list(broken)  # a payload missing its fields fails


TRICKY = {"note": "it's \"quoted\" $HOME `id` $(id) \\ back", "amount": 2}


def test_curl_and_repro_sh_are_valid_shell_and_quote_every_value(tmp_path):
    import os
    import shutil
    import subprocess

    from preflight.execution.client import Exchange
    from preflight.execution.repro import record_steps
    from preflight.execution.verifier import curl_repro
    from preflight.reporting.repro_script import dq, render

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    login = Exchange("journey", "acme_agent", "POST", "/api/v1/bookings", "u", 201,
                     {"hotel_id": "H-1", "password": "hunter2-secret"}, raw='{"booking_id": "BK-123456"}')
    pay = Exchange("variation", "acme_agent", "POST", "/api/v1/bookings/BK-123456/refunds", "u", 200, TRICKY,
                   raw="{}")
    steps = record_steps([(login, "tok-abcdef-123", {}), (pay, "tok-abcdef-123", {})])
    assert steps[1]["path"] == "/api/v1/bookings/${S1_BOOKING_ID}/refunds"  # captured, not reused
    assert steps[0]["body"]["password"] == "${SECRET_PASSWORD_ACME_AGENT}"
    assert steps[0]["auth"] == "${TOKEN_ACME_AGENT}"
    script = render(steps, "INV-01: it's a test")
    assert "hunter2" not in script and "tok-abcdef" not in script
    (tmp_path / "repro.sh").write_text(script)
    assert subprocess.run([bash, "-n", str(tmp_path / "repro.sh")], capture_output=True).returncode == 0
    curl = curl_repro(pay.evidence())
    assert subprocess.run([bash, "-n", "-c", curl], capture_output=True).returncode == 0
    # the quoting round-trips: every character arrives as written, and only ${NAME} placeholders expand
    word = dq('{"a":"it\'s \\"q\\" $HOME `id` $(id) \\\\ !x","b":"${S1_ID}"}')
    env = {**os.environ, "S1_ID": "BK-9"}
    out = subprocess.run([bash, "-c", f"printf %s {word}"], capture_output=True, text=True, env=env).stdout
    assert out == '{"a":"it\'s \\"q\\" $HOME `id` $(id) \\\\ !x","b":"BK-9"}'


def test_the_control_room_reviews_a_finding_only_with_a_name_and_a_reason(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from preflight.reporting.tickets import TicketStore
    from preflight.ui.server import app

    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    store = TicketStore(tmp_path)
    t = _file(store, _finding(money_delta_inr=20000))[0]
    ui, url = TestClient(app), f"/api/findings/{t['id']}"
    assert ui.post(f"{url}/confirm", json={"by": "", "reason": "x"}).status_code == 422
    assert ui.post(f"{url}/confirm", json={"by": "Priya Shah", "reason": " "}).status_code == 422
    assert ui.post(f"{url}/confirm", json={"by": "agent", "reason": "x"}).status_code == 400
    named = {"by": "Priya Shah", "reason": "x"}
    assert ui.post("/api/findings/FIND-NOPE/confirm", json=named).status_code == 404
    assert store.get(t["id"])["status"] == "Needs Review"
    r = ui.post(f"{url}/reject", json={"by": "Priya Shah", "reason": "a reversal, not a refund"})
    assert r.status_code == 200 and r.json() == {"id": t["id"], "status": "Rejected"}
    assert ui.post(f"{url}/accept-risk", json=named).status_code == 400  # rejected: nothing left to accept
    assert ui.get("/api/state").json()["tickets"][0]["review"]["by"] == "Priya Shah"
