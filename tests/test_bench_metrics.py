"""metrics.json and the speed benchmark: the numbers every speed claim is checked against."""

import json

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
    assert rows[0] == {"version": "v1", "deployed_at": 99.0, "detect_s": 1.0, "first_finding_s": 3.2,
                       "checks_done_s": 5.0, "cycle_done_s": 10.0}
    assert rows[1]["detect_s"] == 1.0 and rows[1]["first_finding_s"] is None  # a fix deploy finds nothing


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
    assert agg["wall_s"] == {"median": 65.0, "min": 60.0, "max": 70.0, "n": 3}
    assert agg["phase.CHECKING"]["median"] == 19.0 and agg["deploy0.detect_s"]["median"] == 2.0
    assert "deploy0.deployed_at" not in agg and "result" not in agg
    table = perf.table(agg)
    assert table.splitlines()[2].startswith("| wall_s | 65.0 | 60.0 | 70.0 |")  # headline metric first
    faster = perf.aggregate([{"wall_s": 26.0, "requests_sent": 335}])
    cmp = perf.compare(agg, faster)
    assert "| wall_s | 65.0 | 26.0 | -60% |" in cmp and "| requests_sent | 335.0 | 335.0 | +0% |" in cmp


def test_perf_compare_does_not_divide_by_zero():
    zero = {"false_positives_clean_build": {"median": 0.0, "min": 0.0, "max": 0.0, "n": 1}}
    assert "| false_positives_clean_build | 0.0 | 0.0 | n/a |" in perf.compare(zero, zero)
