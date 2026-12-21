"""Issue 3: the gateway's request rate adapts to the target's health (additive increase, multiplicative
decrease), stays inside limits.yaml and ceiling.py, audits every change, and slows down by itself when the
target struggles: shown against a real target made slow (or failing) on demand through a test-only route
that the agent can never reach."""

import asyncio
import json
import re

import httpx
import pytest
from starlette.requests import Request
from starlette.responses import JSONResponse

from preflight.safety import ceiling
from preflight.safety.errors import PolicyError, ScopeViolation
from preflight.safety.gateway import Gateway
from preflight.safety.limits import RATE_STEP, AdaptiveRate, Limits, TokenBucket
from target.app import app as target_app
from target.store import FIXTURE_TOKEN
from tests.conftest import free_port, start_server
from tests.test_gateway import BASE, make


def events(gw, name):
    return [e["data"] for e in map(json.loads, gw.audit.path.read_text().splitlines()) if e["event"] == name]


def limits_with(policy, **rate):
    path = policy / "limits.yaml"
    text = path.read_text()
    for key, value in rate.items():
        text = re.sub(rf"(?m)^  {key}: .*$", f"  {key}: {value}", text)
    path.write_text(text)


# -- the rule ---------------------------------------------------------------------------------------
def test_the_rate_climbs_one_step_per_healthy_window_up_to_the_maximum_and_each_change_is_audited(policy,
                                                                                                tmp_path):
    gw, _, _ = make(policy, tmp_path)  # instant 200s: a healthy target
    assert gw.rate() == gw.limits.rps == 6 and gw.limits.max_rps == 20
    for _ in range(gw.limits.min_samples + gw.limits.window - 2):
        gw.send("GET", f"{BASE}/a")
    assert gw.rate() == 6  # not one whole healthy window yet
    gw.send("GET", f"{BASE}/a")
    assert gw.rate() == 6 + RATE_STEP
    for _ in range(40 * gw.limits.window):
        gw.send("GET", f"{BASE}/a")
    assert gw.rate() == 20  # never above max_requests_per_second
    changes = events(gw, "rate_change")
    assert [(c["from"], c["to"]) for c in changes] == [(r, r + 1) for r in range(6, 20)]
    assert all(c["channel"] == "target" and c["max"] == 20 and "healthy" in c["reason"] for c in changes)


def test_strain_halves_the_rate_at_once_and_never_below_the_floor(policy, tmp_path):
    gw, _, _ = make(policy, tmp_path, lambda request: httpx.Response(503))
    for _ in range(gw.limits.min_samples):
        gw.send("GET", f"{BASE}/a")
    assert gw.rate() == 3  # 6 halved when the health monitor tripped
    for _ in range(8 * gw.limits.min_samples):
        gw.send("GET", f"{BASE}/a")
    assert gw.rate() == 1.0  # the floor: one request a second
    drops = events(gw, "rate_change")
    assert [(d["from"], d["to"]) for d in drops] == [(6, 3), (3, 1.5), (1.5, 1.0)]
    assert all(d["reason"].startswith("strained") for d in drops)
    assert len(events(gw, "backoff")) >= 3  # the backoff wait still applies on top


def test_slow_answers_halve_the_rate_too(policy, tmp_path):
    clock = None

    def slow(request):
        clock.t += 2.0  # 2000 ms, over the 1500 ms p90 threshold
        return httpx.Response(200)

    gw, _, clock = make(policy, tmp_path, slow)
    for _ in range(gw.limits.min_samples):
        gw.send("GET", f"{BASE}/a")
    assert gw.rate() == 3 and events(gw, "rate_change")[0]["reason"] == "strained: halved"


def test_without_a_maximum_or_with_one_below_the_start_the_rate_never_rises(policy, tmp_path):
    text = (policy / "limits.yaml").read_text()
    (policy / "limits.yaml").write_text(re.sub(r"(?m)^  max_requests_per_second: .*\n", "", text))
    gw, _, _ = make(policy, tmp_path)
    for _ in range(5 * gw.limits.window):
        gw.send("GET", f"{BASE}/a")
    assert gw.rate() == 6 and not events(gw, "rate_change")
    gw.close()
    limits_with(policy, max_requests_per_second=2)
    assert Limits.from_file(policy / "limits.yaml").max_rps == 6


def test_the_maximum_is_held_to_the_ceilings_rate_bound(policy):
    limits_with(policy, max_requests_per_second=ceiling.LIMITS_MAX["rps"] + 1)
    with pytest.raises(PolicyError, match="max_rps"):
        Limits.from_file(policy / "limits.yaml")
    limits_with(policy, max_requests_per_second=ceiling.LIMITS_MAX["rps"])
    assert Limits.from_file(policy / "limits.yaml").max_rps == ceiling.LIMITS_MAX["rps"]


def test_the_llm_channel_keeps_its_own_fixed_rate():
    llm = Limits.from_raw({"rate_limit": {"requests_per_second": 1, "burst": 4}})
    rate = AdaptiveRate(TokenBucket(llm.rps, llm.burst, lambda: 0.0), llm)
    assert all(rate.update("healthy") is None for _ in range(10 * llm.window)) and rate.current == 1


def test_a_rate_change_keeps_the_tokens_already_earned():
    now = [0.0]
    bucket = TokenBucket(2.0, 10, lambda: now[0])
    for _ in range(10):
        assert bucket.reserve(30) == 0
    now[0] = 1.0  # two tokens earned at 2 a second
    bucket.set_rate(10.0)
    assert bucket.available() == pytest.approx(2.0)
    now[0] = 1.5  # five more at 10 a second
    assert bucket.available() == pytest.approx(7.0)


# -- against a real target that is made slow on demand ------------------------------------------------
class StrainedTarget:
    """The synthetic target behind a test-only switch: ``POST /_fixtures/strain`` (fixture token) makes every
    other request slow, or answer 503. The agent's gateway refuses every /_fixtures path (ceiling.py), and the
    route lives only in this test, so neither the agent nor the target's route table ever sees it."""

    def __init__(self, inner):
        self.inner, self.latency_s, self.failing = inner, 0.0, False

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/_fixtures/strain":
            request = Request(scope, receive)
            if request.headers.get("x-fixture-token") != FIXTURE_TOKEN:
                return await JSONResponse({"detail": "bad fixture token"}, 403)(scope, receive, send)
            body = await request.json()
            self.latency_s, self.failing = float(body.get("latency_s", 0)), bool(body.get("failing", False))
            return await JSONResponse({"ok": True})(scope, receive, send)
        if scope["type"] == "http":
            if self.latency_s:
                await asyncio.sleep(self.latency_s)
            if self.failing:
                return await JSONResponse({"detail": "strained"}, 503)(scope, receive, send)
        return await self.inner(scope, receive, send)


@pytest.fixture
def strained(policy, tmp_path):
    port = free_port()
    scope = policy / "scope.yaml"
    scope.write_text(re.sub(r"- 8000", f"- {port}", scope.read_text()))
    # a small health window and quick backoff, so the test takes seconds; the rule is the shipped one
    limits_with(policy, requests_per_second=10, max_requests_per_second=14, burst=5, window=10, min_samples=5,
                p90_latency_ms=150, backoff_initial_seconds=0.2, backoff_max_seconds=0.5)
    target = StrainedTarget(target_app)
    server, thread = start_server(target, port)
    base = f"http://127.0.0.1:{port}"

    def strain(**settings):
        r = httpx.post(base + "/_fixtures/strain", headers={"x-fixture-token": FIXTURE_TOKEN}, json=settings)
        assert r.status_code == 200

    gw = Gateway(out_dir=tmp_path / "out", scope_path=scope, limits_path=policy / "limits.yaml",
                 reserved_path=policy / "reserved_actions.yaml")
    yield gw, base, strain
    gw.close()
    server.should_exit = True
    thread.join(timeout=5)


def _until(gw, base, done, most=400):
    for _ in range(most):
        gw.send("GET", f"{base}/_version")
        if done():
            return
    pytest.fail(f"condition not reached in {most} requests; rate {gw.rate()}")


@pytest.mark.parametrize("trouble", [{"latency_s": 0.3}, {"failing": True}], ids=["slow", "5xx"])
def test_the_rate_drops_when_the_target_struggles_and_recovers_afterwards(strained, trouble):
    gw, base, strain = strained
    _until(gw, base, lambda: gw.rate() >= 12)  # healthy: it climbs
    before = gw.rate()
    strain(**trouble)
    _until(gw, base, lambda: gw.rate() <= before / 2, most=40)
    low = gw.rate()
    strain(latency_s=0, failing=False)
    _until(gw, base, lambda: gw.rate() > low)  # healthy again: it climbs back
    changes = events(gw, "rate_change")
    assert any(c["reason"].startswith("strained") for c in changes)
    assert all(1.0 <= c["to"] <= 14 for c in changes)  # inside the floor and limits.yaml's maximum


def test_the_agent_cannot_reach_the_strain_switch(strained):
    gw, base, _ = strained
    with pytest.raises(ScopeViolation, match="never allowed"):
        gw.send("POST", f"{base}/_fixtures/strain", json_body={"latency_s": 5})
