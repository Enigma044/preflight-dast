"""Soak: 20 deploy cycles back to back in one process, alternating the vulnerable and the fixed build.

Run with ``make soak`` (or ``pytest -m slow -s tests/test_soak.py``); the normal test run skips it.
Each ``Orchestrator.run()`` is one deploy cycle on the vulnerable build and one retest cycle on the
fix, so 10 runs on one orchestrator, one gateway and one live target make 20 cycles. The target is
not reset between runs, so its sessions and mail build up as they would at a long event.

Asserts: every run finishes, the same findings each time with 0 false positives, RSS grows under 20%
from cycle 2 to cycle 20, the gateway's own overhead per request (p95) stays flat, and the audit
chain is valid at the end. Prints one row per cycle.
"""

import os
import statistics
import threading
import time
from pathlib import Path

import pytest

from preflight.discovery.rulebook import Rulebook
from preflight.safety.approval import ApprovalQueue
from preflight.safety.audit import AuditLog
from tests.test_orchestrator_e2e import FIRST_DEPLOY, rig  # noqa: F401 - the same live rig as the e2e test

RUNS = int(os.environ.get("SOAK_RUNS", "10"))  # two cycles each
FINDINGS = FIRST_DEPLOY  # every finding the vulnerable build gives on this rig, kept in one place


def _rss_mb() -> float:
    status = Path("/proc/self/status")
    if not status.exists():
        pytest.skip("RSS is read from /proc (Linux)")
    kb = next(line for line in status.read_text().splitlines() if line.startswith("VmRSS:")).split()[1]
    return int(kb) / 1024


def _p95(xs: list[float]) -> float:
    return statistics.quantiles(xs, n=20)[-1] if len(xs) >= 20 else max(xs)


@pytest.mark.slow
def test_twenty_deploy_cycles_stay_bounded(rig):  # noqa: F811
    orch, deploy, _, stop = rig
    gw = orch.gw
    out = orch.cfg.out_dir

    # gateway overhead = time in Gateway.send minus the time spent on the network exchange
    cycle = {"n": 0}
    overhead: dict[int, list[float]] = {}
    in_exchange = threading.local()
    send, exchange = gw.send, gw._exchange

    def timed_exchange(*a, **kw):
        t = time.perf_counter()
        try:
            return exchange(*a, **kw)
        finally:
            in_exchange.s = getattr(in_exchange, "s", 0.0) + time.perf_counter() - t

    def timed_send(*a, **kw):
        in_exchange.s = 0.0
        t = time.perf_counter()
        resp = send(*a, **kw)
        overhead.setdefault(cycle["n"], []).append((time.perf_counter() - t - in_exchange.s) * 1000)
        return resp

    gw._exchange, gw.send = timed_exchange, timed_send

    def human():  # confirms every proposal and approves every reserved action, as a person would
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
    rows: list[dict] = []

    def end_cycle(kind: str, version: str) -> None:
        samples = overhead.get(cycle["n"], [0.0])
        rows.append({"cycle": cycle["n"] + 1, "kind": kind, "version": version, "rss_mb": round(_rss_mb(), 1),
                     "requests": len(samples), "gw_p50_ms": round(statistics.median(samples), 2),
                     "gw_p95_ms": round(_p95(samples), 2)})
        cycle["n"] += 1

    # One run processes every deploy: v1 vulnerable, v2 fixed, v3 vulnerable again (no reset: the target
    # keeps what earlier cycles left), ... The driver deploys the next build each time a cycle ends.
    versions = [(f"v{n}", "vulnerable" if n % 2 else "fixed") for n in range(1, 2 * RUNS + 1)]

    def driver():
        for k, (version, mode) in enumerate(versions):
            while not (orch.cycles > k and orch.state == "MONITORING"):
                time.sleep(0.05)
            end_cycle(f"deploy ({mode})", version)
            if k + 1 < len(versions):
                deploy(versions[k + 1][0], versions[k + 1][1], False)
        orch.stop("soak: every deploy processed")

    deploy("v1", "vulnerable", True)
    threading.Thread(target=driver, daemon=True).start()
    assert orch.run() == "stopped", orch.state
    tickets = orch.tickets.all()
    assert sorted({t["invariant_id"] for t in tickets}) == FINDINGS
    assert all(t["status"] == "Resolved" for t in tickets)  # the last deploy is a fixed build
    for version, mode in versions[1:]:
        found = sorted(orch.sweeps[version])
        # a fixed build sweeps clean; each vulnerable build after the first brings every bug back
        assert found == ([] if mode == "fixed" else FINDINGS), (version, found)
    assert all(len([h for h in t["history"] if h["event"] == "reopened"]) == RUNS - 1 for t in tickets)

    print("\ncycle | kind                | version | RSS MB | requests | gateway p50 ms | p95 ms")
    for r in rows:
        print(f"{r['cycle']:5} | {r['kind']:19} | {r['version']:7} | {r['rss_mb']:6} | {r['requests']:8} | "
              f"{r['gw_p50_ms']:14} | {r['gw_p95_ms']}")

    assert len(rows) == 2 * RUNS
    assert rows[-1]["rss_mb"] < rows[1]["rss_mb"] * 1.20, "RSS grew 20% or more from cycle 2"
    # flat: the late cycles' p95 is no worse than the early cycles' by more than half (fsync noise)
    early = statistics.median(r["gw_p95_ms"] for r in rows[1:5])
    late = statistics.median(r["gw_p95_ms"] for r in rows[-4:])
    assert late < early * 1.5 + 2, (early, late)
    assert AuditLog.verify(gw.audit.path).ok
    summary = orch.safety_summary()
    assert summary["audit_chain_ok"] and summary["out_of_scope_sent"] == 0
