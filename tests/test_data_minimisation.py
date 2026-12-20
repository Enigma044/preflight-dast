"""Data minimisation before anything leaves the process: the API map, the OpenAPI spec, the knowledge
graph and every LLM payload keep the shape of requests, never a credential or personal value."""

import json
import random

import pytest

from preflight.discovery.invariants import propose_invariants
from preflight.inventory.classifier import classify
from preflight.inventory.openapi_emitter import emit_openapi
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.policy import load_policy
from preflight.llm import RecordedLLM
from preflight.planning.planner import plan_checks
from preflight.recon.api_map import ApiMap, placeholder
from preflight.recon.har_parser import Step, add_to_map, load_steps
from preflight.recon.logs import read_logs
from preflight.safety.redaction import _CREDENTIAL_KEY
from target import gen_data
from target.store import ATTACKER_EMAIL, DEPLOY_TOKEN, PASSWORD, VICTIMS, persona_password, victim_email
from tests.test_knowledge_graph import ACCOUNTS, ROOT


def _step(method, path, body=None, query=None):
    return Step(0, method, path, path, query or {}, body, 200, {}, None, None, None, False)


def test_a_recorded_password_never_reaches_the_map():
    amap = ApiMap()
    login = {"email": "agent@acme.test", "password": PASSWORD}
    add_to_map(amap, [_step("POST", "/api/v1/auth/login", login)])
    fields = amap.get("POST", "/api/v1/auth/login").body_fields
    assert fields == {"email": "<string>", "password": "<string>"}


def test_placeholders_keep_the_json_type():
    body = {"amount": 26784.0, "nights": 2, "promo": None, "refundable": True, "hold_id": "H-00001",
            "offer_id": "17", "pax": [{"name": "x"}], "meta": {"a": 1}}
    assert {k: placeholder(v) for k, v in body.items()} == {
        "amount": 0.0, "nights": 0, "promo": None, "refundable": True, "hold_id": "<string>",
        "offer_id": "0", "pax": [], "meta": {}}
    assert [type(placeholder(v)) for v in body.values()] == [type(v) for v in body.values()]


def test_query_values_are_kept_only_for_ordinary_names():
    amap = ApiMap()
    add_to_map(amap, [_step("GET", "/api/v1/search", query={"city": "GOI", "reset_token": "tok-SECRET-123",
                                                            "phone": "9876543210"})])
    q = amap.get("GET", "/api/v1/search").query_params
    assert q == {"city": {"GOI"}, "reset_token": set(), "phone": set()}  # named, value dropped


# -- the whole pipeline on the synthetic target's recorded traffic ----------------------------------
def _credentials_in(har):
    found = set()

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, str) and _CREDENTIAL_KEY.match(str(k)) and not v.startswith("<"):
                    found.add(v)
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    for e in har["log"]["entries"]:
        for h in e["request"].get("headers") or []:
            if h["name"].lower() in ("authorization", "cookie"):
                found.add(h["value"].split(" ", 1)[-1])
        for text in ((e["request"].get("postData") or {}).get("text"),
                     (e["response"].get("content") or {}).get("text")):
            try:
                walk(json.loads(text or "null"))
            except ValueError:
                pass
    return found


@pytest.fixture(scope="module")
def recon(tmp_path_factory):
    d = tmp_path_factory.mktemp("minimise")
    har = gen_data.journeys()
    (d / "j.har").write_text(json.dumps(har))
    rows = gen_data.access_logs(90, random.Random(20261119))
    (d / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    steps = load_steps(d / "j.har")
    amap = ApiMap()
    add_to_map(amap, steps)
    secrets = _credentials_in(har) | {PASSWORD, DEPLOY_TOKEN, persona_password(ATTACKER_EMAIL)}
    secrets |= {persona_password(victim_email(n)) for n in range(1, VICTIMS + 1)}
    assert PASSWORD in _credentials_in(har) and len(secrets) > 60  # the recording really holds credentials
    return amap, steps, read_logs(d / "l90.jsonl"), secrets


def _leaks(text, secrets):
    return sorted(s[:6] + "..." for s in secrets if s in text)


def test_the_saved_map_and_the_openapi_spec_hold_no_secret(recon):
    amap, _, logs, secrets = recon
    assert _leaks(json.dumps(amap.to_dict()), secrets) == []
    spec = emit_openapi(amap, classify(amap, logs, logs))
    assert _leaks(json.dumps(spec), secrets) == []
    login = spec["paths"]["/api/v1/auth/login"]["post"]["requestBody"]["content"]["application/json"]
    assert login["schema"]["properties"]["password"] == {"type": "string"}  # the shape is still there


def test_the_knowledge_graph_holds_no_secret(recon, tmp_path):
    amap, steps, logs, secrets = recon
    graph = build_graph(Evidence(amap, classify(amap, logs, logs), steps, ACCOUNTS), load_policy())
    graph.save(tmp_path / "knowledge_graph.json")
    assert _leaks((tmp_path / "knowledge_graph.json").read_text(), secrets) == []


class SpyLLM(RecordedLLM):
    """Serves the recorded replies and keeps every payload it was asked to send."""

    def __init__(self):
        super().__init__(ROOT / "demo" / "recordings")
        self.payloads = []

    def complete_json(self, task, system, payload, tier="small"):
        self.payloads.append(json.dumps({"task": task, "system": system, "payload": payload}))
        return super().complete_json(task, system, payload, tier)


def test_no_llm_payload_holds_a_secret(recon):
    amap, _, _, secrets = recon
    llm = SpyLLM()
    proposal = propose_invariants(llm, amap.to_dict(), 0.7)
    plan_checks(llm, proposal.accepted)
    assert len(llm.payloads) == 2 and '"api_map"' in llm.payloads[0]
    assert [_leaks(p, secrets) for p in llm.payloads] == [[], []]
    assert "agent@acme.test" not in llm.payloads[0]  # personal data is not sent either
    assert {j["session"] for j in amap.to_dict()["journeys"]} >= {"session-1", "session-2"}
