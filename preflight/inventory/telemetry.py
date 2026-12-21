"""Can the access logs prove that a route was not called? Only a complete observation window can.

A window is complete when the export declares what it covers, rows exist on enough of its days, no gap is
too long, nothing was sampled away and few lines were unreadable (thresholds: ``inventory.yaml``). Each
route is then checked against the paths the export says it covers. A missing row is never proof by itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from .policy import WindowRules
from .sources import LogExport


@dataclass
class Window:
    export: LogExport | None
    start: str = ""
    end: str = ""
    days: int = 0
    day_coverage: float = 0.0
    max_gap_days: int = 0
    rows: int = 0
    bad_rows: int = 0
    problems: list[str] = field(default_factory=list)  # why the whole window cannot prove silence

    def assess(self, path: str) -> dict[str, Any]:
        """The window as it applies to one route: complete, or the reasons it is not."""
        problems = list(self.problems)
        if self.export is not None and not self.export.covered(path):
            problems.append(f"the log export does not cover {path}")
        return {"complete": not problems, "problems": problems, "start": self.start, "end": self.end,
                "day_coverage": round(self.day_coverage, 3), "max_gap_days": self.max_gap_days,
                "sampling_rate": self.export.sampling_rate if self.export else None,
                "bad_row_rate": round(self.bad_rows / max(1, self.rows + self.bad_rows), 4)}


def assess_window(rows: list[dict], bad_rows: int, export: LogExport | None, rules: WindowRules) -> Window:
    if export is None:
        days = sorted({r["ts"][:10] for r in rows})
        return Window(None, days[0] if days else "", days[-1] if days else "", rows=len(rows),
                      bad_rows=bad_rows, problems=["no declared log export (coverage, window and sampling "
                                                   "unknown)"])
    span = (export.end - export.start).days + 1
    seen = _dates({r["ts"][:10] for r in rows})
    present = [export.start + timedelta(days=i) in seen for i in range(span)]
    gap = run = 0
    for has in present:
        run = 0 if has else run + 1
        gap = max(gap, run)
    w = Window(export, export.start.isoformat(), export.end.isoformat(), span, sum(present) / span, gap,
               len(rows), bad_rows)
    if w.day_coverage < rules.min_day_coverage:
        w.problems.append(f"rows on {w.day_coverage:.0%} of the days, below {rules.min_day_coverage:.0%}")
    if gap > rules.max_gap_days:
        w.problems.append(f"a gap of {gap} days with no rows (limit {rules.max_gap_days})")
    if rules.require_full_sampling and export.sampling_rate < 1:
        w.problems.append(f"the export is sampled (rate {export.sampling_rate})")
    rate = bad_rows / max(1, len(rows) + bad_rows)
    if rate > rules.max_bad_row_rate:
        w.problems.append(f"{rate:.1%} of the lines are unreadable (limit {rules.max_bad_row_rate:.1%})")
    return w


def _dates(seen: set[str]) -> set[date]:
    out = set()
    for d in seen:
        try:
            out.add(date.fromisoformat(d))
        except ValueError:
            continue
    return out
