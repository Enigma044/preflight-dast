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
