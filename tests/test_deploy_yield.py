"""Issue 3: a deploy is never kept waiting by discovery. Between requests the role crawl, the introspection
and the inventory probes ask whether a new deploy arrived (a cheap version poll) and yield to it; the next
active run carries on from where they stopped."""

import json
import re
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from preflight.execution.client import ApiClient, DeployPending
from preflight.execution.oracle import Account
from preflight.llm import RecordedLLM
from preflight.orchestrator.config import Config
from preflight.orchestrator.machine import Orchestrator
from preflight.recon import crawler
from preflight.recon.api_map import ApiMap
from preflight.recon.crawler import crawl
from preflight.recon.introspect import introspect
from preflight.safety.approval import ApprovalQueue
from preflight.safety.gateway import Gateway
from preflight.safety.vault import load_personas
from target import gen_data
from target.app import app
from target.store import DEPLOY_TOKEN, PASSWORD
from tests.conftest import SAFETY, free_port, start_server
from tests.test_adaptive_rate import StrainedTarget
from tests.test_orchestrator_e2e import ROOT

ACCOUNTS = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD) for t in ("acme", "beta")
            for r, e in (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]


# -- the client hook ------------------------------------------------------------------------------------
class FakeGateway:
    def __init__(self):
        self.sent = []

    def send(self, method, url, **kw):
        self.sent.append((method, url))
        body = b'{"version": "v2"}' if url.endswith("/_version") else b"{}"
        return SimpleNamespace(status=200, text=body.decode(), headers={})


def test_inside_yielding_a_call_raises_instead_of_sending_once_a_deploy_is_pending():
    gw = FakeGateway()
    client = ApiClient(gw, "http://t")
    answers = iter([None, "deploy v2 detected"])
    with client.yielding(lambda: next(answers)):
        client.call("GET", "/a")
        with pytest.raises(DeployPending, match="v2"):
            client.call("GET", "/b")
    client.call("GET", "/c")  # outside: no question asked
    assert [u for _, u in gw.sent] == ["http://t/a", "http://t/c"]


def test_the_question_may_poll_the_target_without_asking_itself_again():
    gw = FakeGateway()
    client = ApiClient(gw, "http://t")

    def pending():
        return "changed" if client.call("GET", "/_version").json()["version"] != "v1" else None

    with client.yielding(pending), pytest.raises(DeployPending):
        client.call("GET", "/a")
    assert [u for _, u in gw.sent] == ["http://t/_version"]


# -- carrying on where it stopped -----------------------------------------------------------------------
class ScriptedClient:
    """Answers like the target; raises DeployPending once ``stop_after`` calls were made."""

    def __init__(self, stop_after=None):
        self.calls, self.stop_after = [], stop_after

    def call(self, method, path, **kw):
        if self.stop_after is not None and len(self.calls) >= self.stop_after:
            self.stop_after = None
            raise DeployPending("deploy v2 detected")
        self.calls.append((method, path, kw.get("actor")))
        if path.endswith("/auth/login"):
            body = {"token": f"tok-{kw['json']['email']}", "user": {"tenant_id": "T1"}}
        else:
            body = {"items": [{"id": "BK-1001"}]}
        return SimpleNamespace(ok=True, status=200, json=lambda: body, headers={"allow": "GET, OPTIONS"})


def _amap():
    amap = ApiMap()
    amap.endpoint("POST", "/api/v1/auth/login").sources.add("js")
    for p in ("/api/v1/bookings", "/api/v1/me", "/api/v1/bookings/{booking_id}"):
        amap.endpoint("GET", p).sources.add("js")
    amap.endpoint("GET", "/api/v1/bookings/{booking_id}").examples["booking_id"] = {"BK-1001"}
    return amap


def test_an_interrupted_crawl_keeps_the_finished_personas_and_redoes_only_the_unfinished_one():
    amap = _amap()
    whole = crawl(ScriptedClient(), ACCOUNTS, amap, 12, 2)
    per_persona = len(whole.visits) // len(ACCOUNTS)
    first = ScriptedClient(stop_after=2 * (per_persona + 1) + 2)  # two personas and a bit of the third
    with pytest.raises(DeployPending) as stopped:
        crawl(first, ACCOUNTS, amap, 12, 2)
    partial = stopped.value.partial
    assert len(partial.done) == 2 and len(partial.visits) == 2 * per_persona  # the third one is forgotten
    assert set(partial.personas) == set(partial.done)
    rest = ScriptedClient()
    resumed = crawl(rest, ACCOUNTS, amap, 12, 2, resume=partial)
    assert {a for _, _, a in rest.calls} == {a.name for a in sorted(ACCOUNTS, key=lambda a: a.name)[2:]}
    assert sorted(resumed.visits, key=repr) == sorted(whole.visits, key=repr)
    assert resumed.requests == whole.requests and resumed.done == sorted(a.name for a in ACCOUNTS)


def test_an_interrupted_introspection_asks_nothing_twice_and_keeps_its_budget():
    templates = {f"/api/v1/r{i}": {} for i in range(10)}
    gets = set(templates)
    whole = introspect(ScriptedClient(), templates, gets, 15)
    first = ScriptedClient(stop_after=6)
    with pytest.raises(DeployPending) as stopped:
        introspect(first, templates, gets, 15)
    rest = ScriptedClient()
    resumed = introspect(rest, templates, gets, 15, resume=stopped.value.partial)
    asked = [(m, p) for m, p, _ in first.calls + rest.calls]
    assert len(asked) == len(set(asked)) == whole.requests == resumed.requests == 15  # the budget held
    probes = [(p.kind, p.template) for p in resumed.probes]
    assert probes[1:] == [(p.kind, p.template) for p in whole.probes][1:]  # [0]: a random not-found path


# -- the whole loop: a deploy during the role crawl -------------------------------------------------------
@pytest.fixture
def slow_rig(tmp_path):
    port = free_port()
    pol = tmp_path / "policy"
    pol.mkdir()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        t = (SAFETY / name).read_text()
        t = re.sub(r"- 8000", f"- {port}", t).replace("requests_per_second: 6", "requests_per_second: 500")
        (pol / name).write_text(t.replace("burst: 10", "burst: 500"))
    target = StrainedTarget(app)
    server, th = start_server(target, port)
    base = f"http://127.0.0.1:{port}"

    def deploy(version, mode, reset):
        r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                       json={"version": version, "mode": mode, "reset": reset})
        assert r.status_code == 200

    data = tmp_path / "data"
    data.mkdir()
    import random

    rows = gen_data.access_logs(90, random.Random(20261119))
    (data / "j.har").write_text(json.dumps(gen_data.journeys()))
    (data / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (data / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"))
    (data / "accounts.yaml").write_text(json.dumps({"personas": gen_data.identity_personas()}))
    out = tmp_path / "out"
    cfg = Config(root=ROOT, base_url=base, har=data / "j.har", logs_30d=data / "l30.jsonl",
                 logs_90d=data / "l90.jsonl", accounts=ACCOUNTS, out_dir=out,
                 recordings_dir=ROOT / "demo" / "recordings", approval_wait_s=20, confirm_wait_s=20, poll_s=1,
                 monitor_timeout_s=30, personas=load_personas(data / "accounts.yaml"))
    gw = Gateway(out_dir=out, scope_path=pol / "scope.yaml", limits_path=pol / "limits.yaml",
                 reserved_path=pol / "reserved_actions.yaml")
    orch = Orchestrator(cfg, gw, RecordedLLM(cfg.recordings_dir))
    stop = threading.Event()

    def human():
        from preflight.discovery.rulebook import Rulebook

        book, queue = Rulebook(out / "rulebook.json"), ApprovalQueue(out / "approvals.json")
        while not stop.is_set():
            if book.awaiting_confirmation():
                book.confirm_invariants("alice")
                for low in book.low_confidence_queue():
                    book.confirm_low_confidence(low, "alice")
            for rec in queue.pending():
                try:
                    queue.approve(rec["id"], "alice")
                except KeyError:
                    pass
            time.sleep(0.02)

    threading.Thread(target=human, daemon=True).start()
    yield orch, deploy, target, gw
    stop.set()
    gw.close()
    server.should_exit = True
    th.join(timeout=5)


def test_a_deploy_during_the_role_crawl_is_detected_within_two_seconds_and_the_crawl_carries_on(slow_rig,
                                                                                               monkeypatch):
    orch, deploy, target, gw = slow_rig
    deploy("v1.0.0", "vulnerable", True)
    deployed = {}
    real = crawler._crawl_one

    def crawl_one(client, acct, *args):
        if acct.name == "acme_agent" and not deployed:  # the second persona: the crawl is under way
            target.latency_s = 0.05  # every request now takes a while, as on a busy target
            deployed["at"] = time.time()
            deploy("v1.1.0", "fixed", False)
        return real(client, acct, *args)

    monkeypatch.setattr(crawler, "_crawl_one", crawl_one)

    def stop_when_done():
        while "v1.1.0" not in orch.milestones:
            time.sleep(0.02)
        target.latency_s = 0  # detected: the rest of the test need not be slow
        while not (orch.cycles >= 2 and orch.state == "MONITORING"):
            time.sleep(0.02)
        orch.stop("test: done")
    threading.Thread(target=stop_when_done, daemon=True).start()
    assert orch.run() == "stopped"

    detected = orch.milestones["v1.1.0"]["detected"] - deployed["at"]
    assert detected <= 2.0, f"deploy detected {detected:.2f} s after it landed, while discovery was running"
    entries = [json.loads(x) for x in gw.audit.path.read_text().splitlines()]
    paused = [e for e in entries if e["data"].get("action") == "discovery_paused"]
    assert len(paused) == 1 and "v1.1.0" in paused[0]["data"]["reason"]
    logins = [(e["seq"] < paused[0]["seq"], e["data"]["actor"]) for e in entries if e["event"] == "request"
              and e["data"].get("purpose", "").startswith("discovery: crawl: login")]
    before = [actor for early, actor in logins if early]
    after = [actor for early, actor in logins if not early]
    # acme_admin finished before the deploy and is not crawled again; acme_agent was cut short and redone in
    # full. Where it was cut depends on when the next version poll falls due (at most every 0.5 s): before
    # its login (1 login in all) or after it (2 logins). Both are right; the test must not depend on which.
    assert before.count("acme_admin") == 1 and "acme_admin" not in after
    assert before.count("acme_agent") <= 1 and after.count("acme_agent") == 1
    assert orch.knowledge.active_runs == 1 and not orch.knowledge.paused
    graph = orch.graph
    assert "carried on from where a deploy interrupted it" in " ".join(graph.deployments[-1]["notes"])
