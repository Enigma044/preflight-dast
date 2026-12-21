"""metrics.json and the speed benchmark: the numbers every speed claim is checked against."""

import json
import os
import sys
import textwrap
import time

import pytest

from bench import perf
from bench.metrics import collect, deploy_rows, max_rss_mb, phase_seconds

EVENTS = [
    {"ts": 100.0, "state": "DETECTING", "msg": "deploy detected"},
    {"ts": 100.5, "state": "MAPPING", "msg": "map"},
    {"ts": 101.0, "state": "CHECKING", "msg": "INV-01"},
    {"ts": 104.0, "state": "MAPPING", "msg": "crawl"},
    {"ts": 110.0, "state": "DONE", "msg": "done"},
]


def test_phase_seconds_attribute_time_to_the_state_until_the_next_event():
    assert phase_seconds(EVENTS) == {"DETECTING": 0.5, "MAPPING": 6.5, "CHECKING": 3.0}
    assert phase_seconds([]) == {} and phase_seconds(EVENTS[:1]) == {}


def test_deploy_rows_measure_from_the_moment_of_the_deploy():
    deploys = [{"version": "v1", "ts": 99.0}, {"version": "v2", "ts": 200.0}]
    marks = {"v1": {"detected": 100.0, "first_finding": 102.25, "checks_done": 104.0, "cycle_done": 109.0},
             "v2": {"detected": 201.0}}
    rows = deploy_rows(deploys, marks)
    assert rows[0] == {"version": "v1", "deployed_at": 99.0, "detect_s": 1.0, "first_finding_s": 3.25,
                       "checks_done_s": 5.0, "cycle_done_s": 10.0, "changed_endpoint_finding_s": None,
                       "event_to_inventory_s": None, "event_to_checks_selected_s": None,
                       "event_to_first_check_s": None, "event_to_finding_s": None, "queue_delay_s": None}
    assert rows[1]["detect_s"] == 1.0 and rows[1]["first_finding_s"] is None  # a fix deploy finds nothing


def test_deploy_rows_measure_each_stage_from_the_first_signal_of_the_deploy():
    marks = {"v2": {"event": 199.5, "detected": 200.25, "inventory_ready": 203.0, "checks_selected": 204.0,
                    "first_check": 204.5, "first_finding": 206.0, "first_finding_changed_endpoint": 206.0}}
    row = deploy_rows([{"version": "v2", "ts": 199.0}], marks)[0]
    assert row["queue_delay_s"] == 0.75  # the webhook came in before the watcher started the cycle
    assert (row["event_to_inventory_s"], row["event_to_checks_selected_s"], row["event_to_first_check_s"],
            row["event_to_finding_s"]) == (3.5, 4.5, 5.0, 6.5)
    assert row["changed_endpoint_finding_s"] == 7.0


def test_latency_spread_is_median_and_nearest_rank_p95():
    from bench.metrics import spread

    assert spread([]) == spread([None]) == {"n": 0, "median": None, "p95": None}
    assert spread([3.0, None, 1.0]) == {"n": 2, "median": 2.0, "p95": 3.0}
    assert spread([float(i) for i in range(1, 21)]) == {"n": 20, "median": 10.5, "p95": 19.0}
    assert spread([float(i) for i in range(1, 101)])["p95"] == 95.0


def test_collect_writes_metrics_json(tmp_path):
    state = {"events": EVENTS, "milestones": {"v1": {"detected": 100.0, "first_finding": 102.0}},
             "safety": {"requests_sent": 335, "held_for_approval": 57, "approvals_used": 57,
                        "out_of_scope_sent": 0, "audit_entries": 790, "refused": 0},
             "scoreboard": {"findings": 5, "resolved": 5, "false_positives_clean_build": 0,
                            "deploy_to_first_proof_s": 2.0}}
    (tmp_path / "state.json").write_text(json.dumps(state))
    m = collect(tmp_path, [{"version": "v1", "ts": 99.0}], 67.04, "done")
    on_disk = json.loads((tmp_path / "metrics.json").read_text())
    assert on_disk == m
    assert m["schema"] == 1 and m["wall_s"] == 67.0 and m["result"] == "done"
    assert m["requests_sent"] == 335 and m["requests_held"] == 57 and m["findings"] == 5
    assert m["deploy_to_first_finding_s"] == 3.0 and m["detect_to_first_finding_s"] == 2.0
    assert m["phases_s"]["CHECKING"] == 3.0


def test_collect_survives_a_missing_state_file(tmp_path):
    m = collect(tmp_path, [], 1.0, "paused")
    assert m["requests_sent"] is None and m["deploys"] == [] and m["deploy_to_first_finding_s"] is None


def test_max_rss_is_a_plausible_number_of_megabytes():
    rss = max_rss_mb()
    assert rss is None or 5 < rss < 10_000


def test_perf_aggregates_medians_and_compares_before_after():
    runs = [{"wall_s": w, "requests_sent": 335, "result": "done", "phases_s": {"CHECKING": c},
             "deploys": [{"version": "v1", "deployed_at": 1.0, "detect_s": d}]}
            for w, c, d in ((60.0, 18.0, 1.0), (70.0, 20.0, 3.0), (65.0, 19.0, 2.0))]
    agg = perf.aggregate(runs)
    assert agg["wall_s"] == {"median": 65.0, "p95": 70.0, "min": 60.0, "max": 70.0, "n": 3}
    assert agg["phase.CHECKING"]["median"] == 19.0 and agg["deploy0.detect_s"]["median"] == 2.0
    assert "deploy0.deployed_at" not in agg and "result" not in agg
    table = perf.table(agg)
    assert table.splitlines()[2] == "| wall_s | 65.0 | 70.0 | 60.0 | 70.0 | 3 |"  # headline metric first
    faster = perf.aggregate([{"wall_s": 26.0, "requests_sent": 335}])
    cmp = perf.compare(agg, faster)
    assert "| wall_s | 65.0 | 26.0 | -60% |" in cmp and "| requests_sent | 335.0 | 335.0 | +0% |" in cmp
    assert "| wall_s | 65.0 | 26.0 | -60% | 70.0 | 26.0 | -63% |" in cmp  # p95 next to the median


def test_perf_p95_is_a_measured_value_by_nearest_rank():
    assert perf.p95([5.0]) == 5.0
    assert perf.p95([float(x) for x in range(1, 21)]) == 19.0  # 95% of 20 runs: the 19th
    assert perf.p95([float(x) for x in range(1, 22)]) == 20.0  # rounds up: never better than measured


def test_perf_compare_does_not_divide_by_zero():
    zero = {"false_positives_clean_build": {"median": 0.0, "min": 0.0, "max": 0.0, "n": 1}}
    assert "| false_positives_clean_build | 0.0 | 0.0 | n/a |" in perf.compare(zero, zero)


def test_perf_compare_against_a_baseline_recorded_before_p95():
    old = {"wall_s": {"median": 66.5, "min": 66.5, "max": 66.5, "n": 3}}  # no p95 in it
    new = perf.aggregate([{"wall_s": 30.0}])
    assert "| wall_s | 66.5 | 30.0 | -55% | n/a | 30.0 | n/a |" in perf.compare(old, new)


@pytest.mark.skipif(sys.platform == "win32", reason="--lock uses POSIX flock")
def test_run_once_holds_the_lock_file_around_each_run(fake_root, tmp_path):
    import fcntl

    root, use = fake_root
    use("ok")
    lock = tmp_path / "demo.lock"
    held = []
    real = perf._run_once

    def probe(i, timeout_s):
        with lock.open("a") as fh:  # another process trying the lock while the run is going
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(False)
                fcntl.flock(fh, fcntl.LOCK_UN)
            except BlockingIOError:
                held.append(True)
        return real(i, timeout_s)

    perf._run_once = probe
    try:
        ok, _ = perf.run_once(1, timeout_s=30, lock=lock)
    finally:
        perf._run_once = real
    assert ok and held == [True]


FAKE_DEMO = {
    "ok": """
        import json, pathlib
        pathlib.Path("out").mkdir(exist_ok=True)
        pathlib.Path("out/metrics.json").write_text(json.dumps({"wall_s": 1.5, "requests_sent": 3}))
    """,
    "dies_early": "raise SystemExit(1)",
    "hangs": """
        import pathlib, subprocess, sys, time
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        pathlib.Path("child.pid").write_text(str(child.pid))
        time.sleep(60)
    """,
}


@pytest.fixture
def fake_root(tmp_path, monkeypatch):
    """A throwaway repo root whose ``demo.run_demo`` is a tiny script, so run_once runs real processes."""
    (tmp_path / "demo").mkdir()
    (tmp_path / "demo" / "__init__.py").write_text("")
    monkeypatch.setattr(perf, "ROOT", tmp_path)
    monkeypatch.setattr(perf, "PERF_DIR", tmp_path / "out-perf")
    (tmp_path / "out-perf").mkdir()

    def use(kind):
        (tmp_path / "demo" / "run_demo.py").write_text(textwrap.dedent(FAKE_DEMO[kind]))
    return tmp_path, use


def test_run_once_copies_the_metrics_of_a_passing_run(fake_root):
    root, use = fake_root
    use("ok")
    ok, m = perf.run_once(1, timeout_s=30)
    assert ok and m == {"wall_s": 1.5, "requests_sent": 3}
    assert json.loads((root / "out-perf" / "metrics-1.json").read_text()) == m


def test_run_once_never_reuses_the_previous_runs_metrics(fake_root):
    root, use = fake_root
    (root / "out").mkdir()
    (root / "out" / "metrics.json").write_text(json.dumps({"wall_s": 999}))  # left by an earlier run
    use("dies_early")
    assert perf.run_once(1, timeout_s=30) == (False, None)


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")
def test_run_once_kills_a_hung_demo_and_the_servers_it_started(fake_root):
    root, use = fake_root
    use("hangs")
    t0 = time.time()
    assert perf.run_once(1, timeout_s=2) == (False, None)
    assert time.time() - t0 < 15
    pid = int((root / "child.pid").read_text())
    for _ in range(50):  # the orphaned child is reaped by init shortly after the kill
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail(f"child {pid} of the hung demo is still running")
    assert "killed after 2s" in (root / "out-perf" / "run-1.log").read_text()


def test_main_keeps_failed_runs_out_of_the_medians(tmp_path, monkeypatch):
    monkeypatch.setattr(perf, "PERF_DIR", tmp_path)
    results = iter([(True, {"wall_s": 60.0}), (False, {"wall_s": 5.0}), (True, {"wall_s": 70.0})])
    monkeypatch.setattr(perf, "run_once", lambda i, t: next(results))
    out = tmp_path / "perf.json"
    assert perf.main(["--runs", "3", "--out", str(out)]) == 1  # one run failed
    report = json.loads(out.read_text())
    assert report["passed"] == 2 and report["metrics"]["wall_s"]["median"] == 65.0


def test_false_positives_count_only_the_sweeps_of_builds_the_driver_marked_clean():
    from bench.metrics import clean_build_findings

    sweeps = {"v1.1.0": [], "v1.3.0": ["INV-01"]}  # v1.3.0 brings S08 back on purpose: a regression
    deploys = [{"version": "v1.0.0"}, {"version": "v1.1.0", "clean": True}, {"version": "v1.3.0"}]
    assert clean_build_findings(sweeps, deploys) == 0
    assert clean_build_findings({"v1.1.0": ["INV-02"]}, deploys) == 1
    assert clean_build_findings(sweeps, [{"version": "v1.0.0"}]) is None  # no clean build was swept
    assert clean_build_findings({}, deploys) is None
