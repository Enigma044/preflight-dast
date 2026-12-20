"""``python -m preflight.safety.audit``: verify the chain, read it as a timeline, rebuild every request as a
curl command with secrets as placeholders, and re-send one request, always through the gateway."""

import json
import re
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI, Request

from preflight.safety import audit_cli
from preflight.safety.approval import ApprovalQueue
from preflight.safety.audit import AuditLog, _digest
from preflight.safety.gateway import ApprovalRequired, Gateway
from tests.conftest import SAFETY, free_port

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "Bearer live-session-token-0001"


# -- a throwaway local target and a gateway that talks to it ------------------------------------------
@pytest.fixture
def live(tmp_path):
    port = free_port()
    pol = tmp_path / "policy"
    pol.mkdir()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        (pol / name).write_text((SAFETY / name).read_text().replace("- 8000", f"- {port}"))
    seen = []
    app = FastAPI()

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def echo(path: str, request: Request):
        seen.append((request.method, "/" + path, request.headers.get("authorization"), await request.body()))
        return {"ok": True, "path": "/" + path, "echo": request.headers.get("x-session")}  # a careless target

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}", pol, tmp_path / "out", seen
    server.should_exit = True


def _record_a_run(base, pol, out):
    gw = Gateway(out_dir=out, scope_path=pol / "scope.yaml", limits_path=pol / "limits.yaml",
                 reserved_path=pol / "reserved_actions.yaml")
    gw.send("GET", f"{base}/api/v1/bookings/BK-1001", headers={"Authorization": TOKEN}, actor="acme_agent",
            purpose="INV-02 read")
    gw.send("POST", f"{base}/api/v1/search", json_body={"city": "GOI", "nights": 2}, actor="acme_agent")
    login = {"email": "a@acme.test", "password": "Pw-123456789"}
    gw.send("POST", f"{base}/api/v1/auth/login", json_body=login, actor="acme_agent")
    with pytest.raises(ApprovalRequired) as held:
        gw.send("POST", f"{base}/api/v1/bookings/BK-1/refunds", json_body={"amount": 1}, actor="acme_admin")
    ApprovalQueue(out / "approvals.json").approve(held.value.approval_id, "Priya Shah")
    gw.send("POST", f"{base}/api/v1/bookings/BK-1/refunds", json_body={"amount": 1}, actor="acme_admin",
            approval_id=held.value.approval_id)
    gw.close()
    return held.value.approval_id


def _cli(*args):
    return subprocess.run([sys.executable, "-m", "preflight.safety.audit", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=60)


def _seq_of(out, event, **match):
    return next(e["seq"] for e in AuditLog.iter_entries(out / "audit.jsonl")
                if e["event"] == event and all(e["data"].get(k) == v for k, v in match.items()))


# -- verify -----------------------------------------------------------------------------------------
def test_verify_reports_ok_on_an_intact_log(live):
    base, pol, out, _ = live
    _record_a_run(base, pol, out)
    r = _cli("verify", "--out", str(out))
    assert r.returncode == 0 and r.stdout.startswith("OK: audit chain intact") and "Traceback" not in r.stderr


@pytest.mark.parametrize("how", ["edit", "delete line", "missing"])
def test_verify_fails_on_a_tampered_or_missing_log(live, how):
    base, pol, out, _ = live
    _record_a_run(base, pol, out)
    path = out / "audit.jsonl"
    lines = path.read_text().splitlines(keepends=True)
    if how == "edit":
        path.write_text("".join(lines).replace('"status":200', '"status":403', 1))
    elif how == "delete line":
        path.write_text("".join(lines[:2] + lines[3:]))
    else:
        path.unlink()
    r = _cli("verify", "--out", str(out))
    assert r.returncode == 1 and r.stdout.startswith("FAILED") and "Traceback" not in r.stderr


# -- timeline ---------------------------------------------------------------------------------------
def test_timeline_lists_requests_and_decisions_in_order(live):
    base, pol, out, _ = live
    aid = _record_a_run(base, pol, out)
    r = _cli("timeline", "--out", str(out))
    assert r.returncode == 0
    text = r.stdout
    assert re.search(r"request .*acme_agent .*GET http://127\.0\.0\.1:\d+/api/v1/bookings/BK-1001", text)
    assert re.search(r"response .*200", text)
    assert re.search(rf"held .*{aid} .*refund", text)
    assert re.search(rf"DECISION .*approve .*{aid} .*by Priya Shah", text)
    assert re.search(rf"approval_used .*{aid} .*Priya Shah", text)
    order = [line.split()[2] for line in text.splitlines() if line.startswith("#")]
    assert order.index("held") < order.index("DECISION") < order.index("approval_used")
    assert "live-session-token" not in text and "Pw-123456789" not in text


# -- replay --dry-run -------------------------------------------------------------------------------
def test_dry_run_rebuilds_every_request_and_decision_with_secrets_as_placeholders(live):
    base, pol, out, _ = live
    _record_a_run(base, pol, out)
    r = _cli("replay", "--dry-run", "--out", str(out))
    assert r.returncode == 0
    entries = list(AuditLog.iter_entries(out / "audit.jsonl"))
    curls = [line for line in r.stdout.splitlines() if line.startswith("curl ")]
    decisions = [line for line in r.stdout.splitlines() if line.startswith("# DECISION")]
    assert len(curls) == sum(e["event"] == "request" for e in entries) == 4  # the held refund was not sent
    assert len(decisions) == sum(e["event"] == "human_decision" for e in entries) == 1
    assert "live-session-token" not in r.stdout and "Pw-123456789" not in r.stdout
    first = shlex.split(curls[0])
    assert first[:3] == ["curl", "-X", "GET"] and first[3].endswith("/api/v1/bookings/BK-1001")
    assert "Authorization: <REDACTED>" in first
    search = shlex.split(curls[1])
    assert json.loads(search[search.index("--data-raw") + 1]) == {"city": "GOI", "nights": 2}
    login = shlex.split(curls[2])
    assert json.loads(login[login.index("--data-raw") + 1])["password"] == "<REDACTED>"


def test_dry_run_sends_nothing(live):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    before = len(seen)
    assert _cli("replay", "--dry-run", "--out", str(out)).returncode == 0
    assert len(seen) == before


# -- replay --send ----------------------------------------------------------------------------------
def _send(out, pol, seq, *extra):
    return audit_cli.main(["replay", "--send", str(seq), "--out", str(out), "--policy", str(pol), *extra])


def test_send_replays_one_request_through_the_gateway(live, capsys):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    seq = _seq_of(out, "request", url=f"{base}/api/v1/search")
    before = len(seen)
    assert _send(out, pol, seq, "--by", "Priya Shah") == 0
    assert seen[before:] == [("POST", "/api/v1/search", None, b'{"city":"GOI","nights":2}')]
    last_request = [e for e in AuditLog.iter_entries(out / "audit.jsonl") if e["event"] == "request"][-1]
    assert last_request["data"]["actor"] == "replay by Priya Shah"
    assert f"seq {seq}" in last_request["data"]["purpose"]
    assert AuditLog.verify(out / "audit.jsonl").ok
    assert "200" in capsys.readouterr().out


def test_send_needs_a_named_human(live, capsys):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    before = len(seen)
    assert _send(out, pol, _seq_of(out, "request", url=f"{base}/api/v1/search")) == 2
    assert _send(out, pol, _seq_of(out, "request", url=f"{base}/api/v1/search"), "--by", "agent") == 2
    assert len(seen) == before


def test_send_drops_a_redacted_header_unless_it_is_supplied(live, capsys, monkeypatch):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    seq = _seq_of(out, "request", url=f"{base}/api/v1/bookings/BK-1001")
    before = len(seen)
    assert _send(out, pol, seq, "--by", "Priya Shah") == 0
    assert seen[-1][2] is None and "Authorization" in capsys.readouterr().out  # said it was left out
    monkeypatch.setenv("PREFLIGHT_REPLAY_AUTHORIZATION", "Bearer fresh-token-000002")
    assert _send(out, pol, seq, "--by", "Priya Shah") == 0
    assert seen[-1][2] == "Bearer fresh-token-000002" and len(seen) == before + 2
    assert "fresh-token-000002" not in (out / "audit.jsonl").read_text()


def test_a_supplied_secret_is_masked_even_where_the_target_echoes_it(live, capsys, monkeypatch):
    base, pol, out, seen = live
    gw = Gateway(out_dir=out, scope_path=pol / "scope.yaml", limits_path=pol / "limits.yaml",
                 reserved_path=pol / "reserved_actions.yaml")
    gw.send("GET", f"{base}/api/v1/me", headers={"X-Session": "[REDACTED]"}, actor="acme_agent")
    gw.close()
    seq = _seq_of(out, "request", url=f"{base}/api/v1/me")
    monkeypatch.setenv("PREFLIGHT_REPLAY_X_SESSION", "x-session-fresh-000003")
    assert _send(out, pol, seq, "--by", "Priya Shah") == 0
    assert "x-session-fresh-000003" not in (out / "audit.jsonl").read_text()


def test_send_refuses_a_request_whose_body_was_redacted(live, capsys):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    before = len(seen)
    login = _seq_of(out, "request", url=f"{base}/api/v1/auth/login")
    assert _send(out, pol, login, "--by", "Priya Shah") == 2
    assert "redacted" in capsys.readouterr().out and len(seen) == before


def test_send_still_needs_approval_for_a_reserved_action(live, capsys):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    seq = _seq_of(out, "request", url=f"{base}/api/v1/bookings/BK-1/refunds")
    before = len(seen)
    assert _send(out, pol, seq, "--by", "Priya Shah") == 3  # held: the earlier approval was single-use
    held = capsys.readouterr().out
    aid = re.search(r"apr-[0-9a-f]{8}", held).group(0)
    assert len(seen) == before
    ApprovalQueue(out / "approvals.json").approve(aid, "Priya Shah")
    assert _send(out, pol, seq, "--by", "Priya Shah", "--approval", aid) == 0
    assert len(seen) == before + 1 and seen[-1][1] == "/api/v1/bookings/BK-1/refunds"
    assert _send(out, pol, seq, "--by", "Priya Shah", "--approval", aid) == 3  # spent


def _forged_entry(out, url, method="GET"):
    """Append a request entry to a valid chain, as someone who edits the log and recomputes hashes."""
    path = out / "audit.jsonl"
    last = list(AuditLog.iter_entries(path))[-1]
    data = {"id": "req-999999", "actor": "agent", "purpose": "", "method": method, "url": url,
            "channel": "target", "headers": {}, "body": ""}
    seq, prev = last["seq"] + 1, last["hash"]
    digest = _digest(prev, seq, 1.0, "request", data)
    with path.open("a") as fh:
        fh.write(json.dumps({"seq": seq, "ts": 1.0, "event": "request", "data": data, "prev": prev,
                             "hash": digest}, separators=(",", ":")) + "\n")
    (out / "audit.jsonl.head").write_text(json.dumps({"seq": seq, "hash": digest}))
    return seq


@pytest.mark.parametrize("url", ["http://evil.example/steal", "http://127.0.0.1:8001/api/state",
                                 "http://169.254.169.254/latest/meta-data/"])
def test_send_cannot_be_used_to_leave_scope(live, capsys, url):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    seq = _forged_entry(out, url)
    before = len(seen)
    assert _send(out, pol, seq, "--by", "Priya Shah") == 2
    assert len(seen) == before and "ScopeViolation" in capsys.readouterr().out
    refused = [e for e in AuditLog.iter_entries(out / "audit.jsonl") if e["event"] == "refused"]
    assert refused and refused[-1]["data"]["reason"] == "ScopeViolation"


def test_send_refuses_while_the_kill_switch_is_engaged(live, capsys):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    (out / "KILL").write_text("{}")
    before = len(seen)
    assert _send(out, pol, _seq_of(out, "request", url=f"{base}/api/v1/search"), "--by", "Priya Shah") == 2
    assert len(seen) == before


def test_send_refuses_a_tampered_log(live, capsys):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    path = out / "audit.jsonl"
    path.write_text(path.read_text().replace("GOI", "GOX", 1))
    before = len(seen)
    assert _send(out, pol, 2, "--by", "Priya Shah") == 2
    assert len(seen) == before


def test_send_refuses_what_is_not_a_target_request(live, capsys):
    base, pol, out, seen = live
    _record_a_run(base, pol, out)
    assert _send(out, pol, 1, "--by", "Priya Shah") == 2  # gateway_start
    assert _send(out, pol, 99999, "--by", "Priya Shah") == 2


def test_replay_never_bypasses_the_gateway():
    """The CLI may not import an HTTP library or open a socket; only Gateway.send reaches the network."""
    source = (ROOT / "preflight" / "safety" / "audit_cli.py").read_text()
    network = r"^\s*(import|from)\s+(httpx|requests|urllib|socket|http\.client|aiohttp)"
    assert not re.search(network, source, re.M)
    assert ".send(" in source and "Gateway(" in source
