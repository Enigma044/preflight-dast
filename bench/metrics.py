"""Run metrics: ``out/metrics.json``, the numbers every speed claim is checked against.

Built after a run from ``out/state.json`` (events and milestones written by the orchestrator) and
the deploy times the runner recorded. Lives outside ``preflight/``: it measures the agent, it is not
part of it.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA = 1
ROOT = Path(__file__).resolve().parent.parent


def max_rss_mb() -> float | None:
    """Peak resident memory of this process in MB, or None where the platform cannot say."""
    try:
        import resource
    except ImportError:  # Windows
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(peak / (1024 * 1024 if sys.platform == "darwin" else 1024), 1)  # macOS: bytes


def commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def phase_seconds(events: list[dict[str, Any]]) -> dict[str, float]:
    """Time spent in each orchestrator state: an event's state lasts until the next event."""
    out: dict[str, float] = {}
    for cur, nxt in zip(events, events[1:], strict=False):
        out[cur["state"]] = out.get(cur["state"], 0.0) + (nxt["ts"] - cur["ts"])
    return {k: round(v, 2) for k, v in out.items()}


def deploy_rows(deploys: list[dict[str, Any]], milestones: dict[str, dict[str, float]]
                ) -> list[dict[str, Any]]:
    """Per deploy: seconds from the moment it was made to each milestone the orchestrator reached.

    ``deploys[i]["ts"]`` is taken just before the deploy request is sent, so every figure is an upper
    bound and never negative."""
    names = {"detected": "detect_s", "first_finding": "first_finding_s", "checks_done": "checks_done_s",
             "cycle_done": "cycle_done_s", "first_finding_changed_endpoint": "changed_endpoint_finding_s"}
    # measured from the first signal of the deploy (webhook or poll), all on the agent's own clock
    since_event = {"inventory_ready": "event_to_inventory_s", "checks_selected": "event_to_checks_selected_s",
                   "first_check": "event_to_first_check_s", "first_finding": "event_to_finding_s",
                   "detected": "queue_delay_s"}
    rows = []
    for d in deploys:
        marks = milestones.get(d["version"], {})
        row: dict[str, Any] = {"version": d["version"], "deployed_at": d["ts"]}
        for name, key in names.items():
            row[key] = round(marks[name] - d["ts"], 2) if name in marks else None
        for name, key in since_event.items():
            row[key] = round(marks[name] - marks["event"], 2) if name in marks and "event" in marks else None
        rows.append(row)
    return rows


def spread(values: list[float | None]) -> dict[str, float | int | None]:
    """Median and p95 (nearest rank) of the values that exist."""
    xs = sorted(v for v in values if v is not None)
    if not xs:
        return {"n": 0, "median": None, "p95": None}
    mid = len(xs) // 2
    median = xs[mid] if len(xs) % 2 else (xs[mid - 1] + xs[mid]) / 2
    return {"n": len(xs), "median": round(median, 2), "p95": xs[max(0, -(-95 * len(xs) // 100) - 1)]}


def archived_events(out_dir: Path) -> list[dict[str, Any]]:
    """Events the run moved out of state.json to keep it small (oldest first)."""
    try:
        lines = (out_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return [json.loads(x) for x in lines if x.strip()]


def clean_build_findings(sweeps: dict[str, list[str]], deploys: list[dict[str, Any]]) -> int | None:
    """Findings in the regression sweep of the deploys the driver marked ``clean`` (every bug fixed).
    Only the driver knows which builds are clean; the agent records what each sweep found. None when
    no clean build was swept."""
    clean = [d["version"] for d in deploys if d.get("clean") and d["version"] in sweeps]
    return sum(len(sweeps[v]) for v in clean) if clean else None


def collect(out_dir: Path, deploys: list[dict[str, Any]], wall_s: float, result: str) -> dict[str, Any]:
    """Assemble the metrics of the run in ``out_dir`` and write ``metrics.json`` there."""
    try:
        state = json.loads((out_dir / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    saf, sb = state.get("safety", {}), state.get("scoreboard", {})
    rows = deploy_rows(deploys, state.get("milestones", {}))
    metrics = {
        "schema": SCHEMA, "commit": commit(), "result": result, "wall_s": round(wall_s, 1),
        "max_rss_mb": max_rss_mb(),
        "requests_sent": saf.get("requests_sent"), "requests_held": saf.get("held_for_approval"),
        "approvals_used": saf.get("approvals_used"), "refused": saf.get("refused"),
        "out_of_scope_sent": saf.get("out_of_scope_sent"), "audit_entries": saf.get("audit_entries"),
        "findings": sb.get("findings"), "resolved": sb.get("resolved"),
        "false_positives_clean_build": clean_build_findings(sb.get("sweep_findings", {}), deploys),
        "sweep_findings": sb.get("sweep_findings", {}),
        # from the orchestrator noticing the first deploy / from the deploy itself (includes start-up)
        "detect_to_first_finding_s": sb.get("deploy_to_first_proof_s"),
        "deploy_to_first_finding_s": rows[0]["first_finding_s"] if rows else None,
        "phases_s": phase_seconds(archived_events(out_dir) + state.get("events", [])),
        "deploys": rows,
        "latency": {"deploy_to_detect_s": spread([r["detect_s"] for r in rows]),
                    "deploy_to_changed_endpoint_finding_s": spread([r["changed_endpoint_finding_s"]
                                                                    for r in rows]),
                    "queue_delay_s": spread([r["queue_delay_s"] for r in rows])},
    }
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=1), encoding="utf-8")
    return metrics
