"""Defender-side scorer: compares tickets with the ground-truth issue list and writes the report.

Lives outside ``preflight/`` on purpose: the agent never sees the ground truth. Run after a demo:
``python -m bench.score``.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
SEEDS = ROOT / "seeds" / "seeds.yaml"
SCENARIOS = ROOT / "bench" / "scenarios.yaml"  # public: scenarios planted in target code after the 28


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def load_seeds(path: Path) -> list[dict[str, Any]] | None:
    """The ground-truth list, or None when the private file is absent (a fresh clone)."""
    if not path.exists():
        return None
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("seeds"), list):
        raise ValueError(f"{path}: expected a top-level 'seeds:' list")
    return data["seeds"]


def _template_regex(endpoint: str) -> re.Pattern[str]:
    if endpoint == "*":
        return re.compile(r".*")
    return re.compile("".join("[^/]+" if part.startswith("{") else re.escape(part)
                              for part in re.split(r"(\{[^}]+\})", endpoint)))


def seed_matches(seed: dict[str, Any], ticket: dict[str, Any]) -> bool:
    """True when the ticket's evidence holds a violating request of a listed kind on the seed's
    endpoint. A claim without a matching request in the evidence does not count. A seed that lists
    ``variations`` (two seeds on one endpoint, told apart by how they are broken) also needs a proof
    request labelled with one of them: checks label each request ``variation <name>: ...``."""
    if ticket.get("kind") not in (seed.get("kinds") or []):
        return False
    proof = ticket.get("evidence", {}).get("proof", [])
    if wanted := seed.get("variations"):
        labels = [str(ex.get("label", "")) for ex in proof]
        if not any(lb.startswith(f"variation {v}:") for v in wanted for lb in labels):
            return False
    pattern = _template_regex(str(seed.get("endpoint", "")))
    for ex in proof:
        method_ok = seed.get("method") in ("*", ex.get("method"))
        if method_ok and pattern.fullmatch(str(ex.get("path", "")).split("?")[0]):
            return True
    return False


def _miss_reason(seed: dict[str, Any]) -> str:
    kinds = seed.get("kinds") or []
    if not kinds:
        return "no check exists for this issue yet"
    return f"a {' / '.join(kinds)} check exists, but no proven violation reached this endpoint"


def score(out_dir: Path = ROOT / "out", seeds_path: Path = SEEDS,
          scenarios_path: Path = SCENARIOS) -> dict[str, Any]:
    seeds = load_seeds(seeds_path)
    have_truth = seeds is not None  # seeds/ is private and git-ignored: absent in a fresh clone
    seeds = seeds or []
    scenarios = load_seeds(scenarios_path) or []
    tickets = _load(out_dir / "tickets.json", [])
    state = _load(out_dir / "state.json", {})
    matched = {t["id"]: sorted(s["id"] for s in seeds + scenarios if seed_matches(s, t)) for t in tickets}
    seed_ids, scenario_ids = {s["id"] for s in seeds}, {s["id"] for s in scenarios}
    found_ids = sorted({sid for ids in matched.values() for sid in ids if sid in seed_ids})
    scenarios_found = sorted({sid for ids in matched.values() for sid in ids if sid in scenario_ids})
    unmatched = [tid for tid, ids in matched.items() if not ids]
    # a finding a named person rejected in review is a false positive, whatever it matched (Issue 9)
    rejected = [t["id"] for t in tickets if (t.get("review") or {}).get("status") == "rejected"]
    reviewed = [t for t in tickets if (t.get("review") or {}).get("status") in ("confirmed", "rejected")]
    false_pos = set(unmatched) | set(rejected)
    misses = [{"id": s["id"], "class": s["class"], "title": s["title"], "reason": _miss_reason(s)}
              for s in seeds if s["id"] not in found_ids]
    by_class: dict[str, list[int]] = {}
    for s in seeds:
        c = by_class.setdefault(s["class"], [0, 0])
        c[1] += 1
        c[0] += 1 if s["id"] in found_ids else 0
    sb = state.get("scoreboard", {})
    metrics = _load(out_dir / "metrics.json", None)
    result = {
        "ground_truth": have_truth, "total": len(seeds) if have_truth else None,
        "found": len(found_ids), "found_ids": found_ids, "misses": misses, "matched": matched,
        "by_class": {k: f"{v[0]}/{v[1]}" for k, v in by_class.items()},
        "scenarios": {"total": len(scenarios), "found_ids": scenarios_found},
        "findings": len(tickets), "unmatched_findings": unmatched, "rejected_in_review": rejected,
        "precision": (1 - len(false_pos) / len(tickets)) if tickets and have_truth else None,
        "review_precision": (1 - len(rejected) / len(reviewed)) if reviewed else None,
        "false_positives_clean_build": (metrics or {}).get("false_positives_clean_build"),
        "deploy_to_first_proof_s": sb.get("deploy_to_first_proof_s"),
        "tickets_resolved": f"{sb.get('resolved', 0)}/{sb.get('findings', 0)}",
        "checks": {k: {"vulnerable_build": v["status"], "after_fix": v.get("after_fix")}
                   for k, v in state.get("checks", {}).items()},
        "safety": state.get("safety", {}), "llm": state.get("llm", {}),
        "metrics": metrics,
    }
    (out_dir / "score.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    return result


def _commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _fmt(v: Any, unit: str = "") -> str:
    return "n/a" if v is None else f"{v}{unit}"


def _speed_section(m: dict[str, Any] | None) -> str:
    if not m:
        return "No `out/metrics.json` for this run, so no speed figures."
    rows = [f"| Demo wall time | {_fmt(m.get('wall_s'), ' s')} |",
            f"| Detect to first proof | {_fmt(m.get('detect_to_first_finding_s'), ' s')} |",
            f"| Requests sent / held for approval | {_fmt(m.get('requests_sent'))} / "
            f"{_fmt(m.get('requests_held'))} |",
            f"| Peak memory of the agent process | {_fmt(m.get('max_rss_mb'), ' MB')} |"]
    for d in m.get("deploys", []):
        rows.append(f"| Deploy {d['version']}: detected / first proof / checks done | "
                    f"{_fmt(d.get('detect_s'), ' s')} / {_fmt(d.get('first_finding_s'), ' s')} / "
                    f"{_fmt(d.get('checks_done_s'), ' s')} |")
    phases = ", ".join(f"{k} {v} s" for k, v in sorted(m.get("phases_s", {}).items(), key=lambda x: -x[1]))
    return ("| Metric | Value |\n|---|---|\n" + "\n".join(rows) +
            f"\n\nTime per orchestrator state: {phases}.\n\nDeploy times are measured from the moment the"
            " deploy was made. Run `make bench-perf` for the median of several runs.")


def write_report(r: dict[str, Any], path: Path = ROOT / "docs" / "BENCHMARKS.md") -> None:
    if not r["ground_truth"]:
        raise ValueError("cannot write the benchmark report without the ground-truth issue list")
    saf = r["safety"]
    rows = "\n".join(f"| {k} | {v['vulnerable_build']} | {v['after_fix']} |" for k, v in sorted(r["checks"].items()))
    cls = "\n".join(f"| {k} | {v} |" for k, v in sorted(r["by_class"].items()))
    cls += f"\n| **all seeds** | **{r['found']}/{r['total']}** |"
    miss = "\n".join(f"- **{m['id']}** ({m['class']}): {m['title']}: {m['reason']}" for m in r["misses"])
    prec = "n/a" if r["precision"] is None else f"{r['precision']:.0%}"
    recall = f"{r['found'] / r['total']:.0%}" if r["total"] else "n/a"
    clean = sorted(k for k, v in r["checks"].items() if v["vulnerable_build"] == "rejected")
    clean_note = (f"{', '.join(clean)} report *rejected* (the invariant held) on the vulnerable build. "
                  "Either the target already enforces that rule, or the check's variation did not reach a "
                  "planted issue; the misses below say which planted issues no check reached." if clean else
                  "Every check found a violation on the vulnerable build.")
    no_check = sum(1 for m in r["misses"] if m["reason"].startswith("no check"))
    text = f"""# Benchmarks

Generated by `python -m bench.score` after `make demo`. Commit `{_commit()}`, {time.strftime('%Y-%m-%d')}.

## Result ({len(r['checks'])} property checks)

| Metric | Value |
|---|---|
| Recall on the seeded target | **{r['found']} / {r['total']}** ({recall}) |
| Precision (findings whose evidence matches a seeded issue or planted scenario) | {prec} ({r['findings']} findings, {len(r['unmatched_findings'])} unmatched) |
| Planted scenarios caught (public, `bench/scenarios.yaml`) | {len(r.get('scenarios', {}).get('found_ids', []))} / {r.get('scenarios', {}).get('total', 0)} ({', '.join(r.get('scenarios', {}).get('found_ids', [])) or 'none'}) |
| False positives on the fixed build (regression sweep) | {r['false_positives_clean_build']} |
| Deploy to first proof | {r['deploy_to_first_proof_s']} s |
| Tickets resolved by the retest after the fix | {r['tickets_resolved']} |
| Out-of-scope requests sent | {saf.get('out_of_scope_sent')} |
| Requests sent / held for approval | {saf.get('requests_sent')} / {saf.get('held_for_approval')} |
| Audit chain valid | {saf.get('audit_chain_ok')} |

Seeded issues found: {', '.join(r['found_ids']) or 'none'}. A seeded issue counts as found only when a
ticket's evidence holds a violating request of a matching check kind on that issue's endpoint.

## Speed

{_speed_section(r.get('metrics'))}

## Per check

| Invariant | Vulnerable build | After the fix deploy (regression sweep) |
|---|---|---|
{rows}

{clean_note}

## Recall by class

| Class | Found / seeded |
|---|---|
{cls}

## Misses (listed honestly)

{miss or 'None.'}

{no_check} of the {len(r['misses'])} misses have no check yet; they are planned work.

## Stated limits

These classes from the brief have no planted example and no check, to keep the target small. They are
listed here rather than silently skipped:

- **NoSQL injection**: the target has no document store.
- **Command injection**: the target runs no shell commands.
- **Header (CRLF) injection**: no response header carries client input.
- **CSRF bypass**: no check sends a cross-site request; the target's CSRF header on cookie sessions is untested.
- **Reset token expiry** (INV-29) is checked only when the target states a lifetime. The agent cannot move
  the target's clock, so otherwise the check reports *inconclusive: not black-box testable in one run*.

## What this is not (read before quoting the numbers)

- **Not blind.** The seeded issue list and the target were written by the same team that built the
  agent, so recall here is a regression score, not a generalisation claim. The planned blind
  benchmarks (OWASP crAPI, VAmPI, a teammate-seeded app) have **not been run**.
- **The LLM step is a replay.** Invariants and plans come from `demo/recordings/` which are
  *{r['llm'].get('source', 'unknown')}*. Until a live model produces the recording, the demo shows the
  pipeline around the model (validation, human confirmation, deterministic verification), not
  model quality.
- Severity amounts in tickets are assumptions for the synthetic app, not TBO figures.
- Reserved actions (pay, cancel, refund) need a human approval each; `make demo` uses a scripted
  operator named `demo-operator` for that, shown on screen.
"""
    path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    res = score()
    if not res["ground_truth"]:
        print("seeds/seeds.yaml not found: the ground truth is private, so no report was written.")
        raise SystemExit(0)
    write_report(res)
    print(f"recall {res['found']}/{res['total']}; findings {res['findings']}; report written", file=sys.stdout)
