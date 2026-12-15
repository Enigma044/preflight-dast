"""End-to-end: gateway -> real HTTP -> running synthetic target, with the safety rules biting."""

import re
import threading
import time

import pytest
import uvicorn

from preflight.safety.audit import AuditLog
from preflight.safety.gateway import ApprovalRequired, Gateway, ScopeViolation
from preflight.safety.killswitch import KillSwitchEngaged
from target import bugs
from target.app import app
from target.identity import CONFIG
from target.store import PASSWORD, persona_password, victim_email, world
from tests.conftest import free_port


@pytest.fixture
def live(policy, tmp_path):
    port = free_port()
    scope = policy / "scope.yaml"
    scope.write_text(re.sub(r"- 8000", f"- {port}", scope.read_text()))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    gw = Gateway(
        out_dir=tmp_path / "out",
        scope_path=scope,
        limits_path=policy / "limits.yaml",
        reserved_path=policy / "reserved_actions.yaml",
    )
    yield gw, f"http://127.0.0.1:{port}"
    gw.close()
    server.should_exit = True
    thread.join(timeout=5)


def test_safety_rules_hold_against_a_live_target(live, tmp_path):
    gw, base = live
    r = gw.send("POST", f"{base}/api/v1/auth/login",
                json_body={"email": "admin@acme.test", "password": PASSWORD})
    assert r.status == 200
    auth = {"Authorization": "Bearer " + r.json()["token"]}
    assert gw.send("GET", f"{base}/api/v1/bookings/BK-1001", headers=auth).status == 200

    with pytest.raises(ScopeViolation):  # a different host is refused, nothing is sent
        gw.send("GET", "http://example.com/")
    with pytest.raises(ApprovalRequired):  # a refund is held for a human
        gw.send("POST", f"{base}/api/v1/bookings/BK-1002/refunds", headers=auth,
                json_body={"amount": 1})
    assert gw.stats == {"sent": 2, "refused": 1, "held": 1}

    (tmp_path / "out" / "KILL").write_text("operator")  # the kill file halts the run
    with pytest.raises(KillSwitchEngaged):
        gw.send("GET", f"{base}/api/v1/me", headers=auth)
    assert gw.stats["sent"] == 2

    raw = gw.audit.path.read_text()
    assert PASSWORD not in raw and auth["Authorization"].split()[1] not in raw
    assert AuditLog.verify(gw.audit.path).ok


@pytest.fixture
def fixed_build():
    """The fixed build for one test; the deploy state and the world are put back afterwards."""
    saved = (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys)
    bugs.deploy("live-identity", "fixed")
    world.reset()
    yield
    bugs.state.version, bugs.state.mode, bugs.state.patched, bugs.state.deploys = saved
    world.reset()


def test_identity_cookies_through_the_gateway(live, fixed_build, tmp_path):
    gw, base = live
    victim = victim_email(50)
    r = gw.send("POST", f"{base}/api/v1/auth/login",
                json_body={"email": victim, "password": persona_password(victim)})
    assert r.status == 200
    sid, csrf = r.json()["token"], r.json()["csrf_token"]
    assert r.headers["set-cookie"].startswith(f"{CONFIG.cookie_name}=")

    # the gateway keeps no cookie jar: the next anonymous request is anonymous
    assert gw.send("GET", f"{base}/api/v1/me").status == 401
    stolen = {"Cookie": f"{CONFIG.cookie_name}={sid}"}
    assert gw.send("GET", f"{base}/api/v1/me", headers=stolen).json()["email"] == victim
    assert gw.send("POST", f"{base}/api/v1/auth/logout", headers=stolen).status == 403  # no CSRF
    out = gw.send("POST", f"{base}/api/v1/auth/logout", headers=stolen | {CONFIG.csrf_header: csrf})
    assert out.status == 200
    assert gw.send("GET", f"{base}/api/v1/me", headers=stolen).status == 401  # replay fails after logout

    gw.close()
    written = "".join(p.read_text(encoding="utf-8", errors="replace")
                      for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert written and sid not in written and csrf not in written
    assert persona_password(victim) not in written
