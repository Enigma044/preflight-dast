"""The orchestrator acts on a deploy only when the snapshot it saw is consistent."""

import threading
import time
from types import SimpleNamespace

import pytest

from preflight.orchestrator import machine
from preflight.orchestrator.machine import Orchestrator
from preflight.orchestrator.watcher import Snapshot

OLD = Snapshot("v1.0.0", "bundle-vulnerable")
TORN = Snapshot("v1.0.0", "bundle-fixed")  # version read before the deploy, bundle after it
NEW = Snapshot("v1.1.0", "bundle-fixed")


def _waiter(polls):
    seen = iter(polls)
    calls = []

    def poll(client):
        calls.append(1)
        return next(seen)

    killswitch = SimpleNamespace(check=lambda: None)
    orch = SimpleNamespace(snapshot=OLD, client=None, gw=SimpleNamespace(killswitch=killswitch),
                           cfg=SimpleNamespace(monitor_timeout_s=5, poll_s=0), _stop=threading.Event(),
                           events=SimpleNamespace(mtime=lambda: 0.0))
    orch._nap = lambda: Orchestrator._nap(orch)  # the real nap; no webhook event ever arrives here
    orch._signals = lambda: False  # no access-log route here: only the version and bundle count
    return orch, poll, calls


def test_a_torn_snapshot_is_not_taken_for_the_new_deploy(monkeypatch):
    orch, poll, calls = _waiter([OLD, TORN, NEW, NEW, NEW])
    monkeypatch.setattr(machine.watcher, "poll", poll)
    assert Orchestrator._wait_for_deploy(orch) == NEW
    assert len(calls) == 5  # OLD; TORN rejected by the next poll; NEW confirmed by the next poll


def test_a_stable_change_is_accepted_after_one_confirming_poll(monkeypatch):
    orch, poll, calls = _waiter([OLD, NEW, NEW])
    monkeypatch.setattr(machine.watcher, "poll", poll)
    assert Orchestrator._wait_for_deploy(orch) == NEW
    assert len(calls) == 3


def test_no_change_times_out_when_a_limit_is_set(monkeypatch):
    orch, _, _ = _waiter([])
    orch.cfg.monitor_timeout_s = 0.05
    monkeypatch.setattr(machine.watcher, "poll", lambda client: OLD)
    with pytest.raises(TimeoutError, match="no new deploy within"):
        Orchestrator._wait_for_deploy(orch)


def test_with_no_limit_it_watches_until_stopped(monkeypatch):
    orch, _, _ = _waiter([])
    orch.cfg.monitor_timeout_s, orch.cfg.poll_s = 0, 0.01
    t0 = time.monotonic()

    def poll(client):  # watchdog: fail instead of hanging if stop() were ignored
        assert time.monotonic() - t0 < 5, "still watching 5 s after stop()"
        return OLD

    monkeypatch.setattr(machine.watcher, "poll", poll)
    threading.Timer(0.3, orch._stop.set).start()
    assert Orchestrator._wait_for_deploy(orch) is None
    assert time.monotonic() - t0 >= 0.25  # it kept watching until stop, not a timeout


def test_recon_maps_a_deploy_from_the_bundles_the_watcher_fetched(tmp_path):
    """Issue 3: the watcher has just fetched the index and the bundle for this deploy; recon builds the same
    map from them instead of fetching both again (two requests a deploy). A snapshot without them (restored
    from a checkpoint) still fetches."""
    import json
    import random

    from fastapi.testclient import TestClient

    from preflight.orchestrator import watcher
    from preflight.orchestrator.pipeline import build_map
    from target import gen_data
    from target.app import app

    class Client:
        def __init__(self, http):
            self.http, self.labels = http, []

        def call(self, method, path, label=""):
            self.labels.append(label)
            r = self.http.request(method, path)
            return SimpleNamespace(raw=r.text, ok=r.is_success, status=r.status_code, json=r.json)

    rows = gen_data.access_logs(90, random.Random(20261119))
    (tmp_path / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (tmp_path / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"))
    (tmp_path / "j.har").write_text(json.dumps(gen_data.journeys()))
    cfg = SimpleNamespace(har=tmp_path / "j.har", logs_30d=tmp_path / "l30.jsonl",
                          logs_90d=tmp_path / "l90.jsonl")
    with TestClient(app) as http:
        client = Client(http)
        snap = watcher.poll(client)
        assert snap.scripts and Snapshot(snap.version, snap.bundle) == snap  # not part of the comparison
        polled = len(client.labels)
        reused = build_map(cfg, client, version=snap.version, scripts=snap.scripts)
        assert len(client.labels) == polled  # nothing fetched again
        fetched = build_map(cfg, client, version=snap.version)
        assert [x for x in client.labels[polled:] if x.startswith("recon:")] == client.labels[polled:]
        assert len(client.labels) - polled == 1 + len(snap.scripts)
    assert reused.amap.to_dict() == fetched.amap.to_dict() and reused.openapi == fetched.openapi
