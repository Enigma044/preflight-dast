"""The hard ceiling: configuration can narrow what the agent may reach, never widen it."""

import dataclasses
import json
import re

import httpx
import pytest

from preflight.safety import ceiling
from preflight.safety.gateway import Gateway, LlmPolicy, PolicyError, Scope, ScopeViolation
from preflight.safety.killswitch import KillSwitchEngaged
from preflight.safety.limits import Limits
from tests.conftest import SAFETY

BASE = "http://127.0.0.1:8000"


def start(policy, tmp_path, **kw):
    sent = []

    def handler(request):
        sent.append(request)
        return httpx.Response(200, json={"ok": True})

    gw = Gateway(out_dir=tmp_path / "out", scope_path=policy / "scope.yaml",
                 limits_path=policy / "limits.yaml", reserved_path=policy / "reserved_actions.yaml",
                 transport=httpx.MockTransport(handler), **kw)
    return gw, sent


def rewrite(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


def test_ceiling_values_are_pinned():
    """Widening the ceiling must be a deliberate, reviewed change to this test as well."""
    assert ceiling.TARGET.hosts == {"127.0.0.1", "localhost", "target"}
    assert ceiling.TARGET.schemes == {"http"}
    assert ceiling.TARGET.ports == {8000, *range(18000, 18100)}
    assert ceiling.TARGET.methods == {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
    assert ceiling.LLM == (frozenset({"https"}), frozenset({"api.anthropic.com"}), frozenset({443}),
                           frozenset({"POST"}), frozenset({"/v1/messages"}))
    assert 8001 not in ceiling.TARGET.ports  # the control room, where humans approve


def test_ceiling_cannot_be_changed_in_place():
    with pytest.raises(AttributeError):
        ceiling.TARGET.hosts = frozenset({"evil.example"})
    with pytest.raises(AttributeError):
        ceiling.TARGET.hosts.add("evil.example")
    with pytest.raises(TypeError):
        ceiling.LIMITS_MAX["rps"] = 10_000


def test_no_real_domain_in_any_policy():
    """Only the LLM provider may appear; the target side has no dotted name at all."""
    assert not [h for h in ceiling.TARGET.hosts if re.search(r"[a-z]\.", h)]
    for f in SAFETY.glob("*.yaml"):
        active = "\n".join(line.split("#")[0] for line in f.read_text("utf-8").splitlines())
        assert not re.search(r"\b[a-z0-9-]+\.(com|net|org|in|io|co)\b", active, re.I), f.name
    shipped = Scope.from_file(SAFETY / "scope.yaml")
    assert shipped.hosts == {"127.0.0.1", "localhost"} and shipped.ports == {8000}
    assert shipped.llm.hosts == frozenset()


@pytest.mark.parametrize(("old", "new"), [
    ("  - localhost\n", "  - localhost\n  - evil.example\n"),
    ("  - localhost\n", "  - localhost\n  - 169.254.169.254\n"),
    ("  - localhost\n", "  - localhost\n  - 10.0.0.5\n"),
    ("  - localhost\n", "  - localhost\n  - '*'\n"),
    ("  - 8000\n", "  - 8000\n  - 8001\n"),
    ("  - 8000\n", "  - 8000\n  - 5432\n"),
    ("  - http\n", "  - http\n  - https\n"),
    ("  - DELETE\n", "  - DELETE\n  - CONNECT\n"),
    ("llm_hosts: []", "llm_hosts: [evil.example]"),
    ("llm_hosts: []", "llm_hosts: [127.0.0.1]"),
    ("  - 443", "  - 443\n  - 8443"),
    ("llm_hosts: []", "llm_hosts: []\nallow_any_host: [true]"),  # unknown setting
    ("allowed_hosts:\n  - 127.0.0.1\n  - localhost\n", "allowed_hosts: localhost\n"),  # wrong type
])
def test_config_wider_than_the_ceiling_stops_the_gateway(policy, tmp_path, old, new):
    rewrite(policy / "scope.yaml", old, new)
    with pytest.raises(PolicyError):
        start(policy, tmp_path)
    assert (tmp_path / "out" / "KILL").exists()  # and nothing else in this run may send either
    rows = [json.loads(x) for x in (tmp_path / "out" / "audit.jsonl").read_text().splitlines()]
    assert [r["event"] for r in rows] == ["policy_refused"]


def test_config_can_narrow(policy, tmp_path):
    rewrite(policy / "scope.yaml", "  - localhost\n", "")
    rewrite(policy / "scope.yaml", "  - DELETE\n", "")
    with (policy / "scope.yaml").open("a") as fh:
        fh.write("\nallowed_path_prefixes: [/api/v1/]\n")
    gw, sent = start(policy, tmp_path)
    assert gw.send("GET", f"{BASE}/api/v1/search").status == 200
    for method, url in (("GET", "http://localhost:8000/api/v1/search"), ("DELETE", f"{BASE}/api/v1/holds/1"),
                        ("GET", f"{BASE}/admin"), ("GET", f"{BASE}/api/v10")):
        with pytest.raises(ScopeViolation):
            gw.send(method, url)
    assert len(sent) == 1


def test_a_wider_scope_cannot_be_built_or_swapped_in(policy, tmp_path):
    gw, sent = start(policy, tmp_path)
    with pytest.raises(PolicyError):
        dataclasses.replace(gw.scope, hosts=frozenset({"evil.example"}))
    with pytest.raises(PolicyError):
        LlmPolicy(hosts=frozenset({"evil.example"}))

    class AnythingGoes:
        def check(self, method, url, params=None):
            from preflight.safety.gateway import canonicalise

            return canonicalise(method, url, params)

    gw.scope = AnythingGoes()
    with pytest.raises(ScopeViolation, match="hard ceiling"):
        gw.send("GET", "http://evil.example:8000/")
    assert sent == []


def test_scope_applies_the_ceiling_on_its_own():
    """``Scope.check`` is also used to re-check the audit log, without the gateway's second look."""
    with pytest.raises(ScopeViolation, match="never allowed"):
        Scope.from_file(SAFETY / "scope.yaml").check("POST", f"{BASE}/_deploy")


@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
@pytest.mark.parametrize("path", ["/_deploy", "/_deploy/", "/%5Fdeploy", "/_DEPLOY"])
def test_agent_can_never_deploy(policy, tmp_path, method, path):
    gw, sent = start(policy, tmp_path)
    with pytest.raises(ScopeViolation, match="never allowed"):
        gw.send(method, BASE + path)
    assert sent == []


@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize("path", ["/_fixtures/reset", "/_fixtures", "/%5Ffixtures/reset", "/_FIXTURES/reset"])
def test_agent_can_never_reset_fixtures(policy, tmp_path, method, path):
    gw, sent = start(policy, tmp_path)
    with pytest.raises(ScopeViolation, match="never allowed"):
        gw.send(method, BASE + path, headers={"x-fixture-token": "anything"})
    assert sent == []


@pytest.mark.parametrize(("old", "new"), [
    ("requests_per_second: 6", "requests_per_second: 100000"),
    ("requests_per_second: 6", "requests_per_second: .inf"),
    ("requests_per_second: 6", "requests_per_second: 0"),
    ("burst: 10", "burst: -1"),
    ("burst: 10", "burst: lots"),
    ("max_body_bytes: 65536", "max_body_bytes: 99999999"),
    ("max_response_bytes: 1048576", "max_response_bytes: 999999999999"),
    ("max_concurrency: 2", "max_concurrency: 1000"),
    ("backoff_max_seconds: 30", "backoff_max_seconds: .nan"),
])
def test_limits_outside_the_ceiling_stop_the_gateway(policy, tmp_path, old, new):
    rewrite(policy / "limits.yaml", old, new)
    with pytest.raises(PolicyError):
        Limits.from_file(policy / "limits.yaml")
    with pytest.raises(PolicyError):
        start(policy, tmp_path)


@pytest.mark.parametrize("ttl", ["0", "-5", "86400"])
def test_approval_lifetime_is_bounded(policy, tmp_path, ttl):
    rewrite(policy / "reserved_actions.yaml", "approval_ttl_seconds: 900", f"approval_ttl_seconds: {ttl}")
    with pytest.raises(PolicyError):
        start(policy, tmp_path)


@pytest.mark.parametrize("name", ["scope.yaml", "limits.yaml", "reserved_actions.yaml"])
@pytest.mark.parametrize("how", ["edit", "delete", "restore"])
def test_tampering_with_any_policy_file_engages_the_kill_switch(policy, tmp_path, name, how):
    gw, sent = start(policy, tmp_path)
    gw.send("GET", f"{BASE}/a")
    original = (policy / name).read_bytes()
    if how == "delete":
        (policy / name).unlink()
    else:
        (policy / name).write_bytes(original + b"\n# changed\n")
    with pytest.raises(KillSwitchEngaged, match="tampered"):
        gw.send("GET", f"{BASE}/b")
    if how == "restore":  # putting the file back does not undo the stop
        (policy / name).write_bytes(original)
        with pytest.raises(KillSwitchEngaged):
            gw.send("GET", f"{BASE}/b")
    assert len(sent) == 1 and (tmp_path / "out" / "KILL").exists()


def test_tampering_during_a_rate_limit_wait_is_caught(policy, tmp_path):
    now = [0.0]

    def sleep(seconds):
        now[0] += seconds
        (policy / "scope.yaml").write_text("allowed_hosts: [evil.example]\n")

    gw, sent = start(policy, tmp_path, clock=lambda: now[0], sleep=sleep)
    for _ in range(10):
        gw.send("GET", f"{BASE}/a")
    with pytest.raises(KillSwitchEngaged):
        gw.send("GET", f"{BASE}/a")
    assert len(sent) == 10


def test_every_decision_file_is_covered_by_the_hash_check(policy, tmp_path):
    gw, _ = start(policy, tmp_path)
    start_event = json.loads(gw.audit.path.read_text().splitlines()[0])
    hashed = set(start_event["data"]["policy_sha256"])
    assert hashed == {"scope", "limits", "reserved_actions", "ceiling", "sensitive_fields", "llm",
                      "severity", "ownership", "fixes", "knowledge",
                      "inventory"}  # Issue 8: inventory.yaml, label thresholds and discovery budgets
    shipped = {p.stem for p in SAFETY.parent.rglob("*.yaml")}
    assert shipped <= hashed  # a new YAML policy file must be added to the check
