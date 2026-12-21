"""Ways around the gateway that must stay closed: URL tricks, DNS, cookies, replays, races, oversized data."""

import json
import threading

import httpx
import pytest

from preflight.discovery.invariant_schema import CheckPlan
from preflight.discovery.invariants import propose_invariants
from preflight.execution.client import ApiClient, Inconclusive
from preflight.safety.audit import AuditLog
from preflight.safety.gateway import (
    ApprovalRequired,
    DuplicateRequest,
    Gateway,
    PolicyError,
    RateLimitExceeded,
    RequestRejected,
    ScopeViolation,
    TransportError,
    canonicalise,
)
from preflight.safety.killswitch import KillSwitchEngaged

BASE = "http://127.0.0.1:8000"
LLM_URL = "https://api.anthropic.com/v1/messages"
PUBLIC_IP = "160.79.104.10"


class Rig:
    """A gateway on a mock transport with a fake clock. Records DNS lookups and transmitted requests."""

    def __init__(self, policy, tmp_path, handler=None, dns=None, out="out"):
        self.t, self.wall, self.sent, self.lookups = 0.0, 1_000_000.0, [], []
        self.handler = handler or (lambda r: httpx.Response(200, json={"ok": True}))
        self.dns, self.on_sleep = dns or {}, None

        def transport(request):
            self.sent.append(request)
            return self.handler(request)

        def resolver(host, port):
            self.lookups.append(host)
            if host not in self.dns:
                raise OSError("no such host")
            return self.dns[host]

        def sleep(seconds):
            self.t += seconds
            if self.on_sleep:
                self.on_sleep()

        self.gw = Gateway(
            out_dir=tmp_path / out, scope_path=policy / "scope.yaml", limits_path=policy / "limits.yaml",
            reserved_path=policy / "reserved_actions.yaml", transport=httpx.MockTransport(transport),
            clock=lambda: self.t, sleep=sleep, wall_clock=lambda: self.wall, resolver=resolver)

    def events(self, name=None):
        rows = self.gw.audit.entries()
        return [r for r in rows if name is None or r["event"] == name]

    def held(self, method, url, **kw):
        with pytest.raises(ApprovalRequired) as exc:
            self.gw.send(method, url, **kw)
        return exc.value.approval_id


@pytest.fixture
def rig(policy, tmp_path):
    return Rig(policy, tmp_path)


def edit(path, *pairs):
    text = path.read_text()
    for old, new in pairs:
        assert old in text
        text = text.replace(old, new, 1)
    path.write_text(text)


# -- proposals from the LLM ------------------------------------------------------------------
class HostileLLM:
    name = "hostile"

    def __init__(self, endpoint, extra=None):
        self.item = {
            "id": "INV-02", "kind": "tenant_isolation_read", "method": "GET", "endpoint": endpoint,
            "statement": "a session reads only its own bookings", "confidence": 0.99, **(extra or {})}

    def complete_json(self, task, system, payload, tier="small"):
        return {"invariants": [self.item]}


HOSTILE_ENDPOINTS = ["http://evil.example/", "//evil.example/x", "/../../evil", "@evil.example/x",
                     ".evil.example/x", "/api/v1/unknown", "/_deploy"]


@pytest.mark.parametrize("endpoint", HOSTILE_ENDPOINTS)
def test_out_of_scope_llm_proposal_is_rejected_before_network_use(rig, api_map_dict, endpoint):
    """First layer: validation drops it. Second layer: a plan that got past validation dies in the gateway."""
    proposal = propose_invariants(HostileLLM(endpoint), api_map_dict)
    assert proposal.accepted == [] and len(proposal.rejected) == 1

    if endpoint == "/api/v1/unknown":  # in scope, so only the first layer applies
        return
    plan = CheckPlan.model_construct(invariant_id="INV-02", check="tenant_isolation_read", method="GET",
                                     endpoint=endpoint, params={})
    client = ApiClient(rig.gw, BASE)
    with pytest.raises(Inconclusive):
        client.call(plan.method, plan.endpoint, label="variation")
    if endpoint == "http://evil.example/":
        with pytest.raises(ScopeViolation):
            rig.gw.send("GET", endpoint)
    assert rig.sent == [] and rig.lookups == [] and rig.gw.stats["sent"] == 0
    assert rig.events("refused") and not rig.events("request")


def test_llm_cannot_add_hosts_through_related_endpoints(api_map_dict):
    invoice = next(e["path"] for e in api_map_dict["endpoints"] if "invoice" in e["path"])
    llm = HostileLLM(invoice, {"id": "INV-08", "kind": "no_sensitive_exposure",
                               "params": {"related_endpoints": ["http://evil.example/"]}})
    assert propose_invariants(llm, api_map_dict).accepted == []


# -- URL normalisation -----------------------------------------------------------------------
@pytest.mark.parametrize("path", [
    "/a/../_version", "/a/%2e%2e/b", "/./a", "//evil.example/x", "/a//b", "/a%2fb", "/a%5cb", "/%2570ay",
    "/a%00b", "/a%0d%0ab", "/a%zz", "/a%", "/pay;x=1", "/a#frag", "/%ff", "/b/1/%EF%BD%90ay", "/pa\u0443",
])
def test_ambiguous_paths_are_refused(rig, path):
    with pytest.raises(ScopeViolation):
        rig.gw.send("GET", BASE + path)
    assert rig.sent == []


@pytest.mark.parametrize("url", [
    "http://127.0.0.1", "http://127.1:8000/", "http://0x7f000001:8000/", "http://0177.0.0.1:8000/",
    "http://127.0.0.1.:8000/", "http://0.0.0.0:8000/", "http://[::ffff:127.0.0.1]:8000/",
    "http://169.254.169.254/latest/meta-data", "http://\u0661\u0662\u0667.0.0.1:8000/",
    "http://@127.0.0.1:8000/",
    "http://127.0.0.1:8000%2f@evil.example/", "http:///x", "http://127.0.0.1:99999/",
    "javascript:alert(1)", "",
])
def test_unusual_hosts_are_refused_without_dns(rig, url):
    with pytest.raises(ScopeViolation):
        rig.gw.send("GET", url)
    assert rig.sent == [] and rig.lookups == []


def test_what_was_checked_is_what_is_sent(rig):
    rig.gw.send("GET", "HTTP://LOCALHOST:08000/api/%76%31/caf%C3%A9?q=a%20b", params={"city": "Goa & co"})
    request = rig.sent[0]
    assert request.url.raw_path == b"/api/v1/caf%C3%A9?q=a+b&city=Goa+%26+co"
    assert request.headers["host"] == "localhost:8000"
    assert request.url.host == "127.0.0.1" and rig.lookups == []  # localhost never goes to DNS
    assert rig.events("request")[0]["data"]["url"].startswith("http://localhost:8000/api/v1/caf%C3%A9")


def test_every_allowed_path_character_survives_unchanged(rig):
    for code in range(0x20, 0x7F):
        ch = chr(code)
        if ch in "/\\;%":
            continue
        dest = canonicalise("GET", f"{BASE}/a%{code:02X}b")
        assert dest.path == f"/a{ch}b"
        rig.t += 1
        rig.gw.send("GET", f"{BASE}/a%{code:02X}b")  # raises if the HTTP library rewrites it
        assert rig.sent[-1].url.raw_path.decode() == dest.target


@pytest.mark.parametrize("path", ["/b/1/%70ay", "/b/1/PAY", "/b/1/pay/", "/b/1/pay?x=1", "/b/1/%63ancel"])
def test_encoding_tricks_do_not_skip_approval(rig, path):
    rig.held("POST", BASE + path, json_body={})
    assert rig.sent == []


# -- headers and methods ---------------------------------------------------------------------
@pytest.mark.parametrize("headers", [
    {"host": "evil.example"}, {"X-HTTP-Method-Override": "DELETE"}, {"X-Original-URL": "/b/1/pay"},
    {"Transfer-Encoding": "chunked"}, {"Content-Length": "0"}, {"Connection": "upgrade"},
    {"Accept-Encoding": "gzip"}, {"X-A": "1\r\nX-B: 2"}, {"X-A\n": "1"}, {"Cookie": "a=1", "cookie": "b=2"},
    {"X-Big": "x" * 20000},
])
def test_dangerous_headers_are_refused(rig, headers):
    with pytest.raises(RequestRejected):
        rig.gw.send("GET", f"{BASE}/x", headers=headers)
    assert rig.sent == []


@pytest.mark.parametrize("method", ["TRACE", "CONNECT", "PROPFIND", "GET /x HTTP/1.1\r\nHost: evil", ""])
def test_unknown_methods_are_refused(rig, method):
    with pytest.raises(ScopeViolation):
        rig.gw.send(method, f"{BASE}/x")
    assert rig.sent == []


# -- DNS -------------------------------------------------------------------------------------
@pytest.mark.parametrize(("addresses", "ok"), [
    (["172.18.0.3"], True),
    (["93.184.216.34"], False),  # public
    (["169.254.169.254"], False),  # cloud metadata
    (["127.0.0.1"], False),
    (["172.18.0.3", "93.184.216.34"], False),  # one bad answer spoils the set
    (["not-an-ip"], False),
    ([], False),
])
def test_docker_service_name_must_resolve_to_a_private_address(policy, tmp_path, addresses, ok):
    edit(policy / "scope.yaml", ("  - localhost\n", "  - target\n"))
    rig = Rig(policy, tmp_path, dns={"target": addresses})
    if ok:
        rig.gw.send("GET", "http://target:8000/x")
        assert rig.sent[0].url.host == "172.18.0.3"  # pinned: the name is not looked up a second time
        assert rig.sent[0].headers["host"] == "target:8000" and rig.lookups == ["target"]
    else:
        with pytest.raises(ScopeViolation):
            rig.gw.send("GET", "http://target:8000/x")
        assert rig.sent == []


def test_dns_failure_is_a_transport_error_and_sends_nothing(policy, tmp_path):
    edit(policy / "scope.yaml", ("  - localhost\n", "  - target\n"))
    rig = Rig(policy, tmp_path)
    with pytest.raises(TransportError):
        rig.gw.send("GET", "http://target:8000/x")
    assert rig.sent == []


# -- LLM channel -----------------------------------------------------------------------------
@pytest.fixture
def live_llm(policy, tmp_path):
    edit(policy / "scope.yaml", ("llm_hosts: []", "llm_hosts: [api.anthropic.com]"))
    return Rig(policy, tmp_path, dns={"api.anthropic.com": [PUBLIC_IP]})


def test_llm_channel_is_closed_by_default(rig):
    with pytest.raises(ScopeViolation, match="allowlist"):
        rig.gw.send("POST", LLM_URL, channel="llm", json_body={})
    assert rig.sent == [] and rig.lookups == []


@pytest.mark.parametrize(("method", "url"), [
    ("GET", LLM_URL),
    ("POST", "http://api.anthropic.com/v1/messages"),
    ("POST", "https://api.anthropic.com:8443/v1/messages"),
    ("POST", "https://api.anthropic.com/v1/files"),
    ("POST", "https://api.anthropic.com.evil.example/v1/messages"),
    ("POST", "https://user:pw@api.anthropic.com/v1/messages"),
    ("POST", "https://evil.example/v1/messages"),
    ("POST", f"{BASE}/v1/messages"),
])
def test_llm_channel_reaches_one_endpoint_only(live_llm, method, url):
    with pytest.raises(ScopeViolation):
        live_llm.gw.send(method, url, channel="llm", json_body={})
    assert live_llm.sent == [] and live_llm.lookups == []


def test_llm_call_is_pinned_and_channels_do_not_mix(live_llm):
    live_llm.gw.send("POST", LLM_URL, channel="llm", json_body={},
                     headers={"x-api-key": "sk-ant-secretsecretsecret"})
    request = live_llm.sent[0]
    assert request.url.host == PUBLIC_IP and request.headers["host"] == "api.anthropic.com"
    assert request.extensions["sni_hostname"] == "api.anthropic.com"  # TLS still checks the real name
    assert "sk-ant-secretsecretsecret" not in live_llm.gw.audit.path.read_text()
    for channel in ("target", "other"):
        with pytest.raises(ScopeViolation):
            live_llm.gw.send("POST", LLM_URL, channel=channel, json_body={})
    assert len(live_llm.sent) == 1


def test_llm_host_must_not_resolve_to_a_local_address(live_llm):
    live_llm.dns["api.anthropic.com"] = ["127.0.0.1"]
    with pytest.raises(ScopeViolation):
        live_llm.gw.send("POST", LLM_URL, channel="llm", json_body={})
    assert live_llm.sent == []


def test_llm_traffic_does_not_use_the_target_budget(live_llm):
    for _ in range(4):
        live_llm.gw.send("POST", LLM_URL, channel="llm", json_body={})
    for _ in range(10):
        live_llm.gw.send("GET", f"{BASE}/a")
    assert live_llm.t == 0  # both bursts were free, so the buckets are separate
    live_llm.gw.send("POST", LLM_URL, channel="llm", json_body={})
    assert live_llm.t == pytest.approx(1.0, abs=0.05)


# -- redirects, cookies, size and time ---------------------------------------------------------
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_is_returned_not_followed(rig, status):
    rig.handler = lambda r: httpx.Response(status, headers={"location": f"{BASE}/b/1/pay"})
    assert rig.gw.send("GET", f"{BASE}/x").status == status
    assert len(rig.sent) == 1


def test_cookies_are_never_carried_to_the_next_request(rig):
    rig.handler = lambda r: httpx.Response(200, headers={"set-cookie": "sid=VICTIM-SESSION-1; Path=/"})
    rig.gw.send("POST", f"{BASE}/login", json_body={})
    rig.gw.send("GET", f"{BASE}/me")
    assert "cookie" not in rig.sent[1].headers
    rig.gw.send("GET", f"{BASE}/me", headers={"Cookie": "sid=ATTACKER-OWN-1"})  # an explicit one still works
    assert rig.sent[2].headers["cookie"] == "sid=ATTACKER-OWN-1"
    log = rig.gw.audit.path.read_text()
    assert "VICTIM-SESSION-1" not in log and "ATTACKER-OWN-1" not in log


def test_response_is_capped_and_marked(rig):
    rig.handler = lambda r: httpx.Response(200, content=b"x" * 1_500_000)
    r = rig.gw.send("GET", f"{BASE}/big")
    assert len(r.body) == 1_048_576 and r.truncated
    assert rig.events("response")[0]["data"]["truncated"] is True


def test_reading_stops_at_the_cap(rig):
    read = []

    class Endless(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(1000):
                read.append(1)
                yield b"x" * 65536

    rig.handler = lambda r: httpx.Response(200, stream=Endless())
    assert rig.gw.send("GET", f"{BASE}/endless").truncated
    assert len(read) == 17  # 1 MiB in 64 KiB chunks, plus the one that went over


def test_compressed_response_is_refused(rig):
    import gzip

    rig.handler = lambda r: httpx.Response(200, headers={"content-encoding": "gzip"},
                                           stream=httpx.ByteStream(gzip.compress(b"0" * 10_000_000)))
    with pytest.raises(TransportError, match="content encoding"):
        rig.gw.send("GET", f"{BASE}/bomb")
    assert rig.sent[0].headers["accept-encoding"] == "identity"


class Drip(httpx.SyncByteStream):
    def __init__(self, before_chunk, n=100):
        self.before_chunk, self.n = before_chunk, n

    def __iter__(self):
        for _ in range(self.n):
            self.before_chunk()
            yield b"x"


def test_slow_drip_response_is_cut_off(rig):
    rig.handler = lambda r: httpx.Response(200, stream=Drip(lambda: setattr(rig, "t", rig.t + 1)))
    with pytest.raises(TransportError, match="too long"):
        rig.gw.send("GET", f"{BASE}/drip")
    assert rig.t <= 12  # the limit is 10 seconds


def test_kill_switch_aborts_a_response_in_progress(rig):
    rig.handler = lambda r: httpx.Response(200, stream=Drip(lambda: rig.gw.killswitch.engage("operator")))
    with pytest.raises(KillSwitchEngaged):
        rig.gw.send("GET", f"{BASE}/long")
    assert rig.events("response")[0]["data"]["error"] == "KillSwitchEngaged"


@pytest.mark.parametrize("kw", [{"content": b"x" * 65537}, {"json_body": {"a": "x" * 65536}},
                                {"json_body": {}, "content": b"x"}, {"params": {"q": "x" * 3000}}])
def test_oversized_or_ambiguous_requests_are_refused(rig, kw):
    with pytest.raises(RequestRejected):
        rig.gw.send("POST", f"{BASE}/x", **kw)
    assert rig.sent == []


# -- kill switch while waiting -----------------------------------------------------------------
def test_kill_during_health_backoff_stops_the_send(rig):
    rig.handler = lambda r: httpx.Response(503)
    for _ in range(8):
        rig.gw.send("GET", f"{BASE}/a")
    rig.on_sleep = lambda: rig.gw.killswitch.engage("mid-backoff")
    before = rig.t
    with pytest.raises(KillSwitchEngaged):
        rig.gw.send("GET", f"{BASE}/a")
    assert len(rig.sent) == 8
    assert rig.t - before <= 0.25  # the 1 s backoff was cut short, not waited out


def test_kill_while_waiting_for_a_slot_stops_the_send(rig):
    slots = rig.gw._channels["target"].slots
    assert slots.acquire() and slots.acquire()  # both slots are busy
    threading.Timer(0.3, lambda: rig.gw.killswitch.engage("operator")).start()
    outcome = []

    def attempt():
        try:
            rig.gw.send("GET", f"{BASE}/a")
        except KillSwitchEngaged as exc:
            outcome.append(exc)

    waiter = threading.Thread(target=attempt, daemon=True)  # a regression must fail here, not hang
    waiter.start()
    waiter.join(timeout=5)
    assert not waiter.is_alive() and len(outcome) == 1
    assert rig.sent == []


def test_kill_stops_every_later_send_on_both_channels(live_llm):
    live_llm.gw.killswitch.engage("operator")
    for _ in range(3):
        with pytest.raises(KillSwitchEngaged):
            live_llm.gw.send("GET", f"{BASE}/a")
        with pytest.raises(KillSwitchEngaged):
            live_llm.gw.send("POST", LLM_URL, channel="llm", json_body={})
    assert live_llm.sent == [] and live_llm.lookups == []


def test_kill_after_approval_is_spent_still_stops_the_send(rig, monkeypatch):
    aid = rig.held("POST", f"{BASE}/b/1/pay", json_body={})
    rig.gw.approvals.approve(aid, "alice")
    claim = rig.gw.approvals.claim

    def claim_then_kill(*a):
        rec = claim(*a)
        rig.gw.killswitch.engage("operator")
        return rec

    monkeypatch.setattr(rig.gw.approvals, "claim", claim_then_kill)
    with pytest.raises(KillSwitchEngaged):
        rig.gw.send("POST", f"{BASE}/b/1/pay", json_body={}, approval_id=aid)
    assert rig.sent == []


# -- rate limit --------------------------------------------------------------------------------
def test_rate_limit_holds_under_parallel_callers(policy, tmp_path):
    edit(policy / "limits.yaml", ("requests_per_second: 6", "requests_per_second: 0.001"),
         ("max_wait_seconds: 30", "max_wait_seconds: 1"), ("max_concurrency: 2", "max_concurrency: 8"))
    rig, refused = Rig(policy, tmp_path), []

    def worker():
        for _ in range(5):
            try:
                rig.gw.send("GET", f"{BASE}/a")
            except RateLimitExceeded:
                refused.append(1)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(rig.sent) == 10 and len(refused) == 30  # exactly the burst, never more
    assert AuditLog.verify(rig.gw.audit.path).ok


# -- idempotency keys --------------------------------------------------------------------------
KEY = "call-0001-refund"


def test_same_key_is_sent_once_and_answered_from_memory(rig):
    first = rig.gw.send("POST", f"{BASE}/holds", json_body={"a": 1}, idempotency_key=KEY)
    again = rig.gw.send("POST", f"{BASE}/holds", json_body={"a": 1}, idempotency_key=KEY)
    assert len(rig.sent) == 1 and again.replayed and not first.replayed
    assert (again.status, again.body, again.request_id) == (first.status, first.body, first.request_id)
    assert not any("idempotency" in h.lower() for h in rig.sent[0].headers)  # never changes the request
    assert rig.events("request")[0]["data"]["idempotency_key"] == KEY
    assert len(rig.events("idempotent_replay")) == 1


def test_without_a_key_repeats_are_really_sent(rig):
    """The double-refund check depends on this."""
    rig.gw.send("POST", f"{BASE}/holds", json_body={})
    rig.gw.send("POST", f"{BASE}/holds", json_body={})
    assert len(rig.sent) == 2


@pytest.mark.parametrize("change", [{"json_body": {"a": 2}}, {"params": {"x": 1}},
                                    {"headers": {"Authorization": "Bearer other-caller"}}])
def test_a_key_cannot_be_reused_for_another_request(rig, change):
    rig.gw.send("POST", f"{BASE}/holds", json_body={"a": 1}, idempotency_key=KEY)
    with pytest.raises(DuplicateRequest):
        rig.gw.send("POST", f"{BASE}/holds", **{"json_body": {"a": 1}, **change}, idempotency_key=KEY)
    assert len(rig.sent) == 1


@pytest.mark.parametrize(("method", "error", "may_retry"), [
    ("POST", httpx.ReadTimeout, False),  # it may have been processed
    ("POST", httpx.ConnectError, True),  # it never arrived
    ("GET", httpx.ReadTimeout, True),  # repeating a read is harmless
])
def test_retry_after_a_failure_never_risks_a_double_action(rig, method, error, may_retry):
    def fail(request):
        raise error("x")

    ok, rig.handler = rig.handler, fail
    with pytest.raises(TransportError):
        rig.gw.send(method, f"{BASE}/holds", idempotency_key=KEY)
    rig.handler = ok
    if may_retry:
        assert rig.gw.send(method, f"{BASE}/holds", idempotency_key=KEY).status == 200
    else:
        with pytest.raises(DuplicateRequest):
            rig.gw.send(method, f"{BASE}/holds", idempotency_key=KEY)
    assert len(rig.sent) == (2 if may_retry else 1)


def test_a_held_request_does_not_use_up_its_key(rig):
    kw = {"json_body": {}, "idempotency_key": KEY}
    aid = rig.held("POST", f"{BASE}/b/1/pay", **kw)
    rig.gw.approvals.approve(aid, "alice")
    assert rig.gw.send("POST", f"{BASE}/b/1/pay", approval_id=aid, **kw).status == 200
    assert rig.gw.send("POST", f"{BASE}/b/1/pay", approval_id=aid, **kw).replayed
    assert len(rig.sent) == 1


def test_parallel_sends_with_one_key_transmit_once(rig):
    barrier, results = threading.Barrier(8), []

    def worker():
        barrier.wait()
        try:
            results.append(rig.gw.send("POST", f"{BASE}/holds", json_body={}, idempotency_key=KEY).status)
        except DuplicateRequest:
            results.append("duplicate")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(rig.sent) == 1 and len(results) == 8


@pytest.mark.parametrize("key", ["", "short", "has space in it", "x" * 129, "newline-key\n"])
def test_malformed_keys_are_refused(rig, key):
    with pytest.raises(RequestRejected):
        rig.gw.send("GET", f"{BASE}/a", idempotency_key=key)


# -- approvals ---------------------------------------------------------------------------------
PAY = f"{BASE}/b/1/pay"
ASKED = {"json_body": {"amount": 5}, "params": {"v": 1},
         "headers": {"Authorization": "Bearer token-of-alice"}}


@pytest.mark.parametrize(("method", "url", "change"), [
    ("PUT", PAY, {}),
    ("POST", f"{BASE}/b/2/pay", {}),
    ("POST", "http://localhost:8000/b/1/pay", {}),
    ("POST", PAY, {"json_body": {"amount": 5.01}}),
    ("POST", PAY, {"params": {"v": 2}}),
    ("POST", PAY, {"headers": {"Authorization": "Bearer token-of-mallory"}}),
    ("POST", PAY, {"headers": {}}),
])
def test_approval_covers_only_the_exact_request(rig, method, url, change):
    aid = rig.held("POST", PAY, **ASKED)
    rig.gw.approvals.approve(aid, "alice")
    assert rig.held(method, url, **{**ASKED, **change}, approval_id=aid) != aid
    assert rig.sent == []
    assert rig.gw.send("POST", PAY, **ASKED, approval_id=aid).status == 200  # still good for its own request


def test_replayed_approval_fails_even_if_the_queue_file_is_rolled_back(policy, tmp_path):
    rig = Rig(policy, tmp_path)
    aid = rig.held("POST", PAY, **ASKED)
    rig.gw.approvals.approve(aid, "alice")
    unused = rig.gw.approvals.path.read_bytes()
    assert rig.gw.send("POST", PAY, **ASKED, approval_id=aid).status == 200
    assert rig.held("POST", PAY, **ASKED, approval_id=aid) != aid  # plain replay

    rig.gw.approvals.path.write_bytes(unused)  # someone restores the file from before it was used
    restarted = Rig(policy, tmp_path)
    for r in (restarted, rig):  # a new process knows it from the audit log
        with pytest.raises(KillSwitchEngaged):
            r.gw.send("POST", PAY, **ASKED, approval_id=aid)
    assert "already used" in restarted.gw.killswitch.reason()
    assert len(rig.sent) == 1 and restarted.sent == []


def test_approval_expires_even_while_waiting_to_send(rig):
    aid = rig.held("POST", PAY, **ASKED)
    rig.gw.approvals.approve(aid, "alice")
    for _ in range(10):
        rig.gw.send("GET", f"{BASE}/a")
    rig.on_sleep = lambda: setattr(rig, "wall", rig.wall + 1000)  # the 900 s lifetime passes during the wait
    assert rig.held("POST", PAY, **ASKED, approval_id=aid) != aid
    assert len(rig.sent) == 10


def test_a_rate_limited_request_keeps_its_approval(policy, tmp_path):
    edit(policy / "limits.yaml", ("max_wait_seconds: 30", "max_wait_seconds: 0.1"))
    rig = Rig(policy, tmp_path)
    aid = rig.held("POST", PAY, **ASKED)
    rig.gw.approvals.approve(aid, "alice")
    for _ in range(10):
        rig.gw.send("GET", f"{BASE}/a")
    with pytest.raises(RateLimitExceeded):
        rig.gw.send("POST", PAY, **ASKED, approval_id=aid)
    rig.t += 5
    assert rig.gw.send("POST", PAY, **ASKED, approval_id=aid).status == 200


def test_audit_names_the_person_who_approved(rig):
    aid = rig.held("POST", PAY, **ASKED)
    rig.gw.approvals.approve(aid, "  Priya Shah ")
    rig.gw.send("POST", PAY, **ASKED, approval_id=aid)
    used = rig.events("approval_used")[0]["data"]
    assert used["approved_by"] == "Priya Shah" and used["approval_id"] == aid
    assert len(used["fingerprint"]) == 64
    names = [e["event"] for e in rig.events()]
    assert names.index("held") < names.index("approval_used") < names.index("request")


# -- audit chain at start-up --------------------------------------------------------------------
@pytest.mark.parametrize("how", ["edit", "cut", "delete"])
def test_gateway_refuses_to_continue_a_tampered_audit_log(policy, tmp_path, how):
    rig = Rig(policy, tmp_path)
    rig.gw.send("GET", f"{BASE}/a")
    path = rig.gw.audit.path
    lines = path.read_text().splitlines(keepends=True)
    if how == "edit":
        path.write_text("".join(lines).replace('"status":200', '"status":403'))
    elif how == "cut":
        path.write_text("".join(lines[:-1]))
    else:
        path.unlink()
    with pytest.raises(PolicyError, match="audit log"):
        Rig(policy, tmp_path)
    with pytest.raises(KillSwitchEngaged):  # and the gateway that is still running stops too
        rig.gw.send("GET", f"{BASE}/b")


# -- everything written to disk is redacted -------------------------------------------------------
def test_canaries_never_reach_disk(rig, tmp_path):
    canaries = {
        "password": "Canary-Pass-1!", "reset_token": "canaryresettoken01", "otp": "canaryotp9921",
        "supplier_webhook_key": "whk_canary_778812", "refresh_token": "canaryrefresh5512"}
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.c2lnbmF0dXJlY2FuYXJ5"
    rig.handler = lambda r: httpx.Response(
        200, headers=[("set-cookie", "sid=canarysession0001; Path=/; HttpOnly"),
                      ("set-cookie", "csrf=canarycsrf000002; Path=/")],
        json={**canaries, "access": jwt, "note": "mail sent with canaryresettoken01"})
    rig.gw.send("POST", f"{BASE}/login", json_body={"password": canaries["password"]},
                headers={"Authorization": "Bearer canarybearer0001", "Cookie": "a=canarycookie0001"})
    # A learned secret stays hidden in places no key name gives away: the path, a free-text field, a header.
    token = canaries["reset_token"]
    rig.gw.send("GET", f"{BASE}/reset/{token}", purpose=f"open link {token}", headers={"X-Trace": token})
    rig.held("POST", f"{BASE}/b/1/pay", params={"t": token}, json_body={})
    with pytest.raises(ScopeViolation):
        rig.gw.send("GET", f"http://user:canaryuserinfo1@evil.example/{token}")

    everything = "".join(p.read_text("utf-8") for p in (tmp_path / "out").rglob("*") if p.is_file())
    in_headers = ("canarysession0001", "canarycsrf000002", "canarybearer0001", "canarycookie0001")
    leaked = [c for c in (*canaries.values(), jwt, *in_headers, "canaryuserinfo1") if c in everything]
    assert leaked == []
    assert json.loads(rig.events("response")[0]["data"]["body"])["password"] == "[REDACTED]"
    assert AuditLog.verify(rig.gw.audit.path).ok
