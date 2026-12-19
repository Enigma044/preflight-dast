"""Speed benchmark: run the demo N times and report the median and spread of every metric.

    python -m bench.perf                                 # 3 runs -> out-perf/perf.json
    python -m bench.perf --runs 5 --compare bench/baseline.json
    python -m bench.perf --out bench/baseline.json       # record a new baseline

Each run is a fresh ``python -m demo.run_demo`` process (the demo wipes ``out/``), so its
``out/metrics.json`` is copied to ``out-perf/`` before the next run starts.
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from bench.metrics import _commit

ROOT = Path(__file__).resolve().parent.parent
PERF_DIR = ROOT / "out-perf"
FIRST = ("wall_s", "deploy_to_first_finding_s", "detect_to_first_finding_s", "deploy0.detect_s",
         "deploy0.first_finding_s", "deploy0.checks_done_s", "deploy0.cycle_done_s", "deploy1.detect_s",
         "deploy1.checks_done_s", "requests_sent", "requests_held", "max_rss_mb", "findings",
         "false_positives_clean_build", "out_of_scope_sent")


def flatten(m: dict[str, Any]) -> dict[str, float]:
    """Numeric metrics as flat keys: ``wall_s``, ``phase.CHECKING``, ``deploy1.detect_s`` ..."""
    flat: dict[str, float] = {}
    for k, v in m.items():
        if isinstance(v, bool):
            continue
        if isinstance(v, int | float):
            flat[k] = float(v)
    for k, v in (m.get("phases_s") or {}).items():
        flat[f"phase.{k}"] = float(v)
    for i, d in enumerate(m.get("deploys") or []):
        for k, v in d.items():
            if k != "deployed_at" and isinstance(v, int | float):
                flat[f"deploy{i}.{k}"] = float(v)
    flat.pop("schema", None)
    return flat


def aggregate(runs: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    flats = [flatten(r) for r in runs]
    keys = sorted({k for f in flats for k in f})
    out = {}
    for k in keys:
        vals = [f[k] for f in flats if k in f]
        out[k] = {"median": round(statistics.median(vals), 2), "min": min(vals), "max": max(vals),
                  "n": len(vals)}
    return out


def _order(keys: set[str]) -> list[str]:
    return [k for k in FIRST if k in keys] + sorted(keys - set(FIRST))


def table(agg: dict[str, dict[str, float]]) -> str:
    lines = ["| Metric | Median | Min | Max |", "|---|---|---|---|"]
    lines += [f"| {k} | {agg[k]['median']} | {agg[k]['min']} | {agg[k]['max']} |" for k in _order(set(agg))]
    return "\n".join(lines)


def compare(old: dict[str, dict[str, float]], new: dict[str, dict[str, float]]) -> str:
    """Before/after table on the medians. Change is (new - old) / old."""
    lines = ["| Metric | Before (median) | After (median) | Change |", "|---|---|---|---|"]
    for k in _order(set(old) & set(new)):
        a, b = old[k]["median"], new[k]["median"]
        change = "n/a" if a == 0 else f"{(b - a) / a:+.0%}"
        lines.append(f"| {k} | {a} | {b} | {change} |")
    return "\n".join(lines)


def run_once(i: int, timeout_s: int) -> tuple[bool, dict[str, Any] | None]:
    log = PERF_DIR / f"run-{i}.log"
    with log.open("w", encoding="utf-8") as fh:
        proc = subprocess.run([sys.executable, "-m", "demo.run_demo"], cwd=ROOT, stdout=fh,
                              stderr=subprocess.STDOUT, timeout=timeout_s, check=False)
    metrics_file = ROOT / "out" / "metrics.json"
    if not metrics_file.exists():
        return False, None
    shutil.copy(metrics_file, PERF_DIR / f"metrics-{i}.json")
    return proc.returncode == 0, json.loads(metrics_file.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", type=Path, default=PERF_DIR / "perf.json")
    ap.add_argument("--compare", type=Path, help="an earlier perf.json (for example bench/baseline.json)")
    ap.add_argument("--timeout", type=int, default=600, help="seconds allowed per demo run")
    args = ap.parse_args(argv)
    if args.runs < 1:
        ap.error("--runs must be at least 1")
    PERF_DIR.mkdir(exist_ok=True)

    runs, passed = [], 0
    for i in range(1, args.runs + 1):
        t0 = time.time()
        ok, metrics = run_once(i, args.timeout)
        print(f"run {i}/{args.runs}: {'PASSED' if ok else 'FAILED'} in {time.time() - t0:.0f}s "
              f"(log: out-perf/run-{i}.log)", flush=True)
        passed += ok
        if metrics:
            runs.append(metrics)
    if not runs:
        print("no run produced out/metrics.json; nothing to report")
        return 1
    agg = aggregate(runs)
    report = {"schema": 1, "commit": _commit(), "date": time.strftime("%Y-%m-%d %H:%M"),
              "runs": len(runs), "passed": passed, "metrics": agg}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"\n{len(runs)} runs, {passed} passed, commit {report['commit']} -> {args.out}\n")
    print(table(agg))
    if args.compare:
        old = json.loads(args.compare.read_text(encoding="utf-8"))
        text = compare(old["metrics"], agg)
        print(f"\nBefore: {args.compare} (commit {old.get('commit')}, {old.get('runs')} runs)\n")
        print(text)
        (PERF_DIR / "compare.md").write_text(text + "\n", encoding="utf-8")
    return 0 if passed == len(runs) == args.runs else 1


if __name__ == "__main__":
    raise SystemExit(main())
