"""Adversarial cases against local fixtures only: DNS that changes its answer, redirect chains that leave
scope, broken policy files, and a restart after a safety stop."""

import json
import socket
from urllib.parse import urljoin

import httpx
import pytest

from preflight.safety.gateway import ApprovalRequired, Gateway, PolicyError, ScopeViolation
from preflight.safety.killswitch import KillSwitch, KillSwitchEngaged
from preflight.safety.killswitch import main as killswitch_cli
from tests.test_gateway_hardening import BASE, Rig, edit

PRIVATE_IP, PUBLIC_IP = "172.18.0.3", "93.184.216.34"


# -- DNS: the answer changes between validation and connection ------------------------------------
@pytest.fixture
def docker_rig(policy, tmp_path):
    edit(policy / "scope.yaml", ("  - localhost\n", "  - target\n"))
    return Rig(policy, tmp_path, dns={"target": [PRIVATE_IP]})


def test_dns_rebinding_after_validation_does_not_move_the_connection(docker_rig, monkeypatch):
    """The name resolves to an allowed address when checked, then (DNS rebinding) to a public one by the
    time the connection is made. The request must still go to the checked address, with no second lookup
    by the gateway or by the HTTP library underneath it."""
    rig = docker_rig
    library_lookups = []

    def spy(host, *args, **kwargs):  # any lookup below the gateway would land here and go public
        library_lookups.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 8000))]

    monkeypatch.setattr(socket, "getaddrinfo", spy)

    def rebind_then_answer(request):
        rig.dns["target"] = [PUBLIC_IP]  # the attacker flips the record once the check has passed
        return httpx.Response(200, json={"ok": True})

    rig.handler = rebind_then_answer
    assert rig.gw.send("GET", "http://target:8000/x").status == 200
    sent = rig.sent[0]
    assert sent.url.host == PRIVATE_IP and sent.headers["host"] == "target:8000"
    assert rig.lookups == ["target"] and library_lookups == []

    # The next request checks again and now refuses: the new answer is outside the allowed network.
    with pytest.raises(ScopeViolation, match="outside its allowed network"):
        rig.gw.send("GET", "http://target:8000/y")
    assert len(rig.sent) == 1 and rig.lookups == ["target", "target"]
    assert rig.events("refused")[-1]["data"]["reason"] == "ScopeViolation"


def test_a_resolver_that_answers_differently_each_time_is_asked_once_per_request(docker_rig):
    rig = docker_rig
    answers = iter([[PRIVATE_IP], [PUBLIC_IP], [PUBLIC_IP]])

    def flapping(host, port):
        rig.lookups.append(host)
        return next(answers)

    rig.gw._resolver = flapping
    rig.gw.send("GET", "http://target:8000/x")
    assert [r.url.host for r in rig.sent] == [PRIVATE_IP] and rig.lookups == ["target"]


# -- redirect chains --------------------------------------------------------------------------------
def follow(gw, method, url, hops=5, **kw):
    """What an agent would have to do to follow a redirect: send every hop through the gateway again.
    The gateway itself never follows one (``follow_redirects=False``)."""
    seen = []
    for _ in range(hops):
        resp = gw.send(method, url, **kw)
        seen.append(url)
        location = resp.headers.get("location")
        if resp.status not in (301, 302, 303, 307, 308) or not location:
            return seen
        url = urljoin(url, location)
        if resp.status == 303:
            method, kw = "GET", {}
    return seen


@pytest.mark.parametrize("last_hop", [
    "http://evil.example/steal",
    "//evil.example/steal",  # scheme-relative
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata
    "http://127.0.0.1:8001/api/state",  # the control room: the agent must never reach it
    "http://127.0.0.1:9999/",
    "https://127.0.0.1:8000/",
    "http://user:pw@127.0.0.1:8000/x",
    "/_deploy",  # in-scope host, but never allowed
    "http://localhost:8000/%2e%2e/_deploy",
])
def test_redirect_chain_whose_later_hop_leaves_scope_stops_there(policy, tmp_path, last_hop):
    chain = {"/start": "/hop2", "/hop2": f"{BASE}/hop3", "/hop3": last_hop}

    def handler(request):
        nxt = chain.get(request.url.path)
        return httpx.Response(302, headers={"location": nxt}) if nxt else httpx.Response(200)

    rig = Rig(policy, tmp_path, handler)
    with pytest.raises(ScopeViolation):
        follow(rig.gw, "GET", f"{BASE}/start")
    assert [r.url.path for r in rig.sent] == ["/start", "/hop2", "/hop3"]  # the in-scope hops only
    assert all(r.url.host == "127.0.0.1" and r.url.port == 8000 for r in rig.sent)
    refused = rig.events("refused")
    assert len(refused) == 1 and refused[0]["data"]["reason"] == "ScopeViolation"


def test_redirect_chain_into_a_reserved_action_is_held_for_a_human(policy, tmp_path):
    """A 307 keeps the method and body, so a chain can try to land a POST on a payment endpoint."""
    chain = {"/b/1/edit": "/b/1/step", "/b/1/step": f"{BASE}/b/1/pay"}

    def handler(request):
        nxt = chain.get(request.url.path)
        return httpx.Response(307, headers={"location": nxt}) if nxt else httpx.Response(200)

    rig = Rig(policy, tmp_path, handler)
    with pytest.raises(ApprovalRequired) as held:
        follow(rig.gw, "POST", f"{BASE}/b/1/edit", json_body={"amount": 1})
    assert held.value.rule == "payment"
    assert [r.url.path for r in rig.sent] == ["/b/1/edit", "/b/1/step"]


# -- a missing or invalid policy file: the gateway refuses to start ---------------------------------
POLICY_FILES = ["scope.yaml", "limits.yaml", "reserved_actions.yaml"]
BROKEN = {
    "missing": None,
    "empty": "",
    "only a comment": "# nothing here\n",
    "not YAML": "allowed_hosts: [127.0.0.1\n  - : :\n",
    "not a mapping": "- 127.0.0.1\n- 8000\n",
    "binary": b"\xff\xfe\x00\x01",
    "unknown setting": "__FILE__\ntypo_setting: 1\n",
}


def _break(path, how):
    content = BROKEN[how]
    if content is None:
        path.unlink()
    elif isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content.replace("__FILE__\n", path.read_text()))


def _start(policy, tmp_path):
    return Gateway(out_dir=tmp_path / "out", scope_path=policy / "scope.yaml",
                   limits_path=policy / "limits.yaml", reserved_path=policy / "reserved_actions.yaml",
                   transport=httpx.MockTransport(lambda r: pytest.fail("nothing may be sent")))


@pytest.mark.parametrize("how", list(BROKEN))
@pytest.mark.parametrize("name", POLICY_FILES)
def test_a_missing_or_invalid_policy_file_stops_the_gateway(policy, tmp_path, name, how):
    _break(policy / name, how)
    with pytest.raises(PolicyError):
        _start(policy, tmp_path)
    assert KillSwitch(tmp_path / "out" / "KILL").is_engaged()  # nothing else in this run may send
    rows = [json.loads(x) for x in (tmp_path / "out" / "audit.jsonl").read_text().splitlines()]
    assert [r["event"] for r in rows] == ["policy_refused"]


@pytest.mark.parametrize(("name", "old", "new"), [
    ("reserved_actions.yaml", "methods: [POST, PUT, PATCH]\n", "methods: POST\n"),  # a string, not a list
    ("reserved_actions.yaml", "methods: [POST, PUT, PATCH]\n", "methods: []\n"),  # matches nothing
    ("reserved_actions.yaml", "methods: [POST, PUT, PATCH]\n", "methods: [POTS]\n"),  # a typo
    ("reserved_actions.yaml", "state_changing_requires_approval: false",
     "state_changing_requires_approval: 'no'"),
    ("reserved_actions.yaml", "  - name: refund\n", "  - name: refund\n    pathregex: x\n"),
    ("scope.yaml", "allowed_hosts:\n  - 127.0.0.1\n  - localhost\n", "allowed_hosts: []\n"),
    ("scope.yaml", "allowed_ports:\n  - 8000\n", "allowed_ports: []\n"),
    ("limits.yaml", "  requests_per_second: 5\n", "  requests_per_secnd: 5\n"),  # a typo, default used
    ("limits.yaml", "rate_limit:\n", "rate_limits:\n"),
    ("limits.yaml", "rate_limit:\n  requests_per_second: 5\n", "rate_limit: fast\n  requests: 5\n"),
])
def test_a_wrong_or_misspelt_policy_setting_stops_the_gateway(policy, tmp_path, name, old, new):
    edit(policy / name, (old, new))
    with pytest.raises(PolicyError):
        _start(policy, tmp_path)
    assert KillSwitch(tmp_path / "out" / "KILL").is_engaged()


def test_a_reserved_policy_with_no_rule_holds_nothing_so_it_stops_the_gateway(policy, tmp_path):
    (policy / "reserved_actions.yaml").write_text("approval_ttl_seconds: 900\nreserved: []\n")
    with pytest.raises(PolicyError, match="non-empty list"):
        _start(policy, tmp_path)


def test_no_rules_is_fine_when_every_state_change_is_held(policy, tmp_path):
    (policy / "reserved_actions.yaml").write_text(
        "approval_ttl_seconds: 900\nstate_changing_requires_approval: true\nreserved: []\n")
    gw = _start(policy, tmp_path)
    assert gw.reserved.match("POST", "/anything") == "state_changing"
    assert gw.reserved.match("GET", "/x") is None


def test_the_shipped_policies_still_start(policy, tmp_path):
    gw = _start(policy, tmp_path)
    assert not gw.killswitch.is_engaged()
    assert gw.reserved.match("POST", "/b/1/pay") == "payment"


# -- a restart while paused or stopped comes back paused --------------------------------------------
def test_restart_after_the_gateway_stopped_itself_comes_back_paused(policy, tmp_path):
    rig = Rig(policy, tmp_path)
    rig.gw.send("GET", f"{BASE}/a")
    original = (policy / "scope.yaml").read_bytes()
    (policy / "scope.yaml").write_bytes(original + b"\n# changed mid-run\n")
    with pytest.raises(KillSwitchEngaged):
        rig.gw.send("GET", f"{BASE}/b")
    (policy / "scope.yaml").write_bytes(original)  # the file is put back and the process restarts

    again = Rig(policy, tmp_path)
    assert again.gw.killswitch.is_engaged()
    with pytest.raises(KillSwitchEngaged, match="tampered"):
        again.gw.send("GET", f"{BASE}/c")
    assert again.sent == [] and len(rig.sent) == 1


def test_restart_after_an_operator_stop_comes_back_paused(policy, tmp_path, capsys):
    rig = Rig(policy, tmp_path)
    assert killswitch_cli(["engage", "--out", str(tmp_path / "out")]) == 0
    with pytest.raises(KillSwitchEngaged):
        rig.gw.send("GET", f"{BASE}/a")

    again = Rig(policy, tmp_path)  # a new process: the in-memory flag is gone, the file is not
    for channel, url in (("target", f"{BASE}/b"), ("llm", "https://api.anthropic.com/v1/messages")):
        with pytest.raises(KillSwitchEngaged):
            again.gw.send("POST" if channel == "llm" else "GET", url, channel=channel, json_body={})
    assert again.sent == [] and rig.sent == []
    # Only a named human brings it back.
    assert killswitch_cli(["release", "--out", str(tmp_path / "out")]) == 2
    assert killswitch_cli(["release", "--by", "Priya Shah", "--out", str(tmp_path / "out")]) == 0
    assert Rig(policy, tmp_path).gw.send("GET", f"{BASE}/d").status == 200


def test_restart_after_a_refused_start_comes_back_paused(policy, tmp_path):
    """A gateway that refused to start (bad policy) has engaged the switch; fixing the file and
    restarting is not enough on its own."""
    good = (policy / "limits.yaml").read_text()
    (policy / "limits.yaml").write_text("rate_limit: {requests_per_second: 100000}\n")
    with pytest.raises(PolicyError):
        Rig(policy, tmp_path)
    (policy / "limits.yaml").write_text(good)
    again = Rig(policy, tmp_path)
    with pytest.raises(KillSwitchEngaged, match="policy refused"):
        again.gw.send("GET", f"{BASE}/a")
    assert again.sent == []


def test_orchestrator_restarted_while_paused_stays_paused(policy, tmp_path):
    from preflight.execution.oracle import Account
    from preflight.llm import RecordedLLM
    from preflight.orchestrator.config import Config
    from preflight.orchestrator.machine import Orchestrator
    from tests.test_orchestrator_e2e import ROOT

    out = tmp_path / "out"
    KillSwitch(out / "KILL").engage("operator stop before the restart", by="Priya Shah")
    rig = Rig(policy, tmp_path)
    cfg = Config(root=ROOT, base_url=BASE, har=tmp_path / "j.har", logs_30d=tmp_path / "l30.jsonl",
                 logs_90d=tmp_path / "l90.jsonl", out_dir=out, recordings_dir=ROOT / "demo" / "recordings",
                 accounts=[Account("acme_admin", "acme", "admin", "admin@acme.test", "Not-Used-Pw-1")])
    orch = Orchestrator(cfg, rig.gw, RecordedLLM(cfg.recordings_dir))
    assert orch.run() == "paused" and orch.state == "PAUSED_SAFETY"
    assert rig.sent == []
