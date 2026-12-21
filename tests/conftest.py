import contextlib
import random
import shutil
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from preflight.safety import ceiling, redaction

SAFETY = Path(__file__).resolve().parent.parent / "preflight" / "safety"


def free_port() -> int:
    """A free port from the block the hard ceiling reserves for throwaway test targets. Tried in random
    order: two suites on one machine would otherwise both pick the lowest free port before either binds."""
    for port in random.sample(ceiling.TEST_PORTS, len(ceiling.TEST_PORTS)):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("no free port in the reserved test block")


def start_server(app, port: int, timeout: float = 15.0) -> tuple[uvicorn.Server, threading.Thread]:
    """Serve ``app`` on ``port`` from a thread; return once it accepts requests. Fails at once, saying why,
    when the server stops before it started (the port was taken meanwhile), and never waits longer than
    ``timeout`` seconds: a live fixture must fail, never hang."""
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))

    def run() -> None:
        with contextlib.suppress(SystemExit):  # uvicorn exits when it cannot bind; reported below
            server.run()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout
    while not server.started:
        if not thread.is_alive():
            raise RuntimeError(f"test server on port {port} stopped before it started (port taken?)")
        if time.monotonic() > deadline:
            server.should_exit = True
            raise RuntimeError(f"test server on port {port} did not start within {timeout:.0f} s")
        time.sleep(0.02)
    return server, thread


@pytest.fixture(autouse=True)
def forget_learned_secrets():
    """The redactor remembers credentials for the whole process; keep tests independent."""
    redaction.forget_all()
    yield


@pytest.fixture
def policy(tmp_path):
    """Writable copies of the policy files, so tests can tamper without touching the repo."""
    d = tmp_path / "policy"
    d.mkdir()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        shutil.copy(SAFETY / name, d / name)
    return d


@pytest.fixture(scope="session")
def api_map_dict(tmp_path_factory):
    """The API map rebuilt with no spec: HAR + JS bundle + 90-day logs of the synthetic target."""
    import json
    import random

    from fastapi.testclient import TestClient

    from preflight.recon.api_map import ApiMap
    from preflight.recon.har_parser import add_to_map, load_steps
    from preflight.recon.js_parser import add_js_to_map
    from preflight.recon.logs import add_logs_to_map
    from target import gen_data
    from target.app import app

    d = tmp_path_factory.mktemp("map")
    (d / "j.har").write_text(json.dumps(gen_data.journeys()))
    rows = gen_data.access_logs(90, random.Random(20261119))
    (d / "l.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    amap = ApiMap()
    with TestClient(app) as c:
        add_js_to_map(amap, c.get("/static/app.js").text)
    add_to_map(amap, load_steps(d / "j.har"))
    add_logs_to_map(amap, d / "l.jsonl")
    return amap.to_dict()
