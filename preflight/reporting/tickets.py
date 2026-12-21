"""Tickets: one per root cause, with owner, evidence, impact, fix, reproduction and a lifecycle history.

Lifecycle::

    New -> Needs Review (high and critical) -> Confirmed -> Ticketed -> Fix Deployed -> Retesting -> Resolved
    plus Rejected (a named human), Accepted Risk (a named human) and Reopened (a resolved finding came back).

Only a ``confirmed`` verdict files a ticket, so an inconclusive or blocked check never opens one. Findings
below the review threshold are confirmed and ticketed on their own; the rest wait in Needs Review for a
named human (``preflight.ui.decisions``), and the loop never waits for that. Every change is a history entry
with the deploy version and the time. Exports (Jira, Slack, Teams) are written once a ticket is Ticketed.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import yaml

from preflight.discovery.invariant_schema import CheckPlan, slug
from preflight.reporting import exports, repro_script
from preflight.safety.files import locked, read_file, replace_file
from preflight.triage.triage import CAUSE_TEXT, Triaged

FIXES = Path(__file__).with_name("fixes.yaml")
SEVERITY = Path(__file__).parent.parent / "triage" / "severity.yaml"
# Still a live finding: retested on every deploy until it is resolved, rejected or accepted.
OPEN_STATES = ("Needs Review", "Confirmed", "Ticketed", "Fix Deployed", "Retesting", "Reopened")
CLOSED_STATES = ("Resolved", "Rejected", "Accepted Risk")
STATUSES = ("New", *OPEN_STATES, *CLOSED_STATES)


def _now() -> float:
    return time.time()


def needs_review(severity: str, cfg: dict[str, Any] | None = None) -> bool:
    cfg = cfg or yaml.safe_load(SEVERITY.read_text(encoding="utf-8"))
    levels = cfg["levels"]
    return levels.index(severity) >= levels.index(cfg.get("review_from", "high"))


class TicketStore:
    def __init__(self, out_dir: Path | str, environment: str = ""):
        """``environment``: where the findings were made (the target's base URL), shown on every ticket."""
        self.out = Path(out_dir)
        self.environment = environment
        self.path = self.out / "tickets.json"
        self.md_dir = self.out / "tickets"
        self.md_dir.mkdir(parents=True, exist_ok=True)
        self.lock = self.out / "tickets.lock"  # the loop and the control room both change tickets

    def all(self) -> list[dict[str, Any]]:
        try:
            return json.loads(read_file(self.path))
        except (FileNotFoundError, ValueError):
            return []

    def get(self, ticket_id: str) -> dict[str, Any]:
        for t in self.all():
            if t["id"] == ticket_id:
                return t
        raise KeyError(ticket_id)

    def open_tickets(self) -> list[dict[str, Any]]:
        return [t for t in self.all() if t["status"] in OPEN_STATES]

    def find_by_key(self, key: str) -> dict[str, Any] | None:
        return next((t for t in self.all() if t["dedupe_key"] == key), None)

    # -- filing -----------------------------------------------------------------------------------------
    def file(self, tri: Triaged, plan: CheckPlan, version: str, seconds_to_proof: float) -> dict:
        """Create a ticket, or record a repeat sighting on the existing one of the same root cause."""
        with locked(self.lock):
            return self._file(tri, plan, version, seconds_to_proof)

    def _file(self, tri: Triaged, plan: CheckPlan, version: str, seconds_to_proof: float) -> dict:
        if existing := self.find_by_key(tri.dedupe_key):
            return self._update(existing["id"], lambda t: self._seen_again(t, tri, version))
        f = tri.finding
        fixes = yaml.safe_load(FIXES.read_text(encoding="utf-8"))
        spec = _spec(f.kind)
        taken = {t["id"] for t in self.all()}
        tid = f"FIND-{slug(f.invariant_id)}" + (f"-{f.cause}" if f.cause else "")
        n = 2
        while tid in taken:  # two root causes of one invariant that name no cause: keep both
            tid, n = f"FIND-{slug(f.invariant_id)}-{n}", n + 1
        what = CAUSE_TEXT.get(f.cause, f"violates '{f.kind}'")
        now, review = _now(), needs_review(tri.severity)
        ticket = {
            "id": tid, "invariant_id": f.invariant_id, "kind": f.kind, "cause": f.cause,
            "root_cause_key": tri.dedupe_key, "dedupe_key": tri.dedupe_key, "status": "New",
            "severity": tri.severity, "severity_reasons": tri.severity_reasons, "cvss_vector": tri.cvss,
            "confidence": tri.confidence, "confidence_reasons": tri.confidence_reasons,
            "scope": tri.scope, "owner": tri.owner,
            "title": f"{f.invariant_id}: {f.method} {f.endpoint}: {what}",
            "method": f.method, "endpoint": f.endpoint, "impact": tri.impact,
            "preconditions": list(spec.prerequisites) if spec else [],
            "expected": spec.baseline if spec else "the invariant holds",
            "actual": (f"{spec.oracle}: " if spec else "") + _actual(f.proof),
            "evidence": {"control": f.control, "proof": f.proof}, "reproduced": f.reproduced,
            "curl": f.curl, "repro": f.repro, "repro_sh": f"{tid}.repro.sh" if f.repro else "",
            "suggested_fix": fixes[f.kind], "plan": plan.model_dump(),
            "environment": self.environment, "opened_on_version": version, "opened_at": now,
            "first_seen": now, "first_seen_version": version, "last_seen": now, "last_seen_version": version,
            "also_affects": [_where(x) for x in tri.also],
            "known": _known(tri.known),
            "review": {"required": review, "status": "pending" if review else "not required"},
            "seconds_deploy_to_proof": round(seconds_to_proof, 1),
            "history": [],
        }
        first = "new"
        if ticket["known"]:
            first = "regression" if ticket["known"]["as"] == "regression" else "known issue"
        _event(ticket, first, version, f"reproduced {f.reproduced}x with a passing control on {version}"
               + (f"; {ticket['known']['note']}" if ticket["known"] else ""))
        for x in ticket["also_affects"]:
            _event(ticket, "also affects", version, f"{x['method']} {x['endpoint']}: the same root cause")
        if review:
            _event(ticket, "needs review", version, f"{tri.severity} severity: waits for a named human to "
                   "confirm or reject it before it is ticketed", status="Needs Review")
        else:
            _event(ticket, "confirmed", version, f"{tri.severity} severity is below the review threshold: "
                   "confirmed by the two independent trials", status="Confirmed")
            _event(ticket, "ticketed", version, f"routed to {tri.owner.get('team', '?')}", status="Ticketed")
        self._write(self.all() + [ticket])
        self._render(ticket)
        return ticket

    @staticmethod
    def _seen_again(t: dict[str, Any], tri: Triaged, version: str) -> None:
        t["last_seen"], t["last_seen_version"] = _now(), version
        for x in [tri.finding, *tri.also]:
            where = _where(x)
            if (where["method"], where["endpoint"]) != (t["method"], t["endpoint"]) and where not in t.get(
                    "also_affects", []):
                t.setdefault("also_affects", []).append(where)
                _event(t, "also affects", version,
                       f"{where['method']} {where['endpoint']}: the same root cause")
        if t["status"] == "Resolved":  # it was fixed and is back: a regression
            _event(t, "reopened", version, f"violated again on {version} after it was resolved: a regression",
                   status="Reopened")
        elif t["status"] in ("Rejected", "Accepted Risk"):
            _event(t, "seen again", version, f"re-detected on {version}; stays {t['status']} (a person's "
                   "decision)")
        else:
            _event(t, "seen again", version, f"re-detected on {version}")

    # -- changes ----------------------------------------------------------------------------------------
    def _update(self, ticket_id: str, change: Any) -> dict[str, Any]:
        """Apply ``change(ticket)`` and save. The caller holds the lock."""
        tickets = self.all()
        t = next((x for x in tickets if x["id"] == ticket_id), None)
        if t is None:
            raise KeyError(ticket_id)
        change(t)
        self._write(tickets)
        self._render(t)
        return t

    def add_history(self, ticket_id: str, event: str, detail: str, status: str | None = None,
                    version: str = "", **fields: Any) -> None:
        """Append a history entry (and optionally change the status or set fields) on one ticket."""
        def change(t: dict[str, Any]) -> None:
            _event(t, event, version, detail, status)
            t.update(fields)

        with locked(self.lock):
            self._update(ticket_id, change)

    def record_retest(self, ticket_id: str, version: str, outcome: str, detail: str,
                      deployed_at: float | None = None) -> None:
        """One retest, as history: Fix Deployed (a new build after a ticketed finding was last seen), then
        Retesting, then the outcome. Anything but ``resolved`` leaves the ticket in the status it had."""
        with locked(self.lock):
            self._update(ticket_id, lambda t: _retest(t, version, outcome, detail, deployed_at))

    def record_review(self, ticket_id: str, decision: str, by: str, reason: str, version: str = "") -> dict:
        """A named human confirms or rejects a finding waiting in Needs Review. Called only from
        ``preflight.ui.decisions``, which checks the name and writes the audit record."""
        if decision not in ("confirm", "reject"):
            raise ValueError("decision is confirm or reject")
        if not by.strip() or not reason.strip():
            raise PermissionError("a review needs the reviewer's name and a reason")

        def change(t: dict[str, Any]) -> None:
            if t["status"] != "Needs Review":
                raise ValueError(f"{ticket_id} is {t['status']}, not waiting for review")
            v = version or t["last_seen_version"]
            t["review"] = {"required": True, "status": "confirmed" if decision == "confirm" else "rejected",
                           "by": by, "reason": reason, "ts": _now()}
            if decision == "reject":
                _event(t, "rejected", v, f"rejected by {by}: {reason}", status="Rejected")
            else:
                _event(t, "confirmed", v, f"confirmed by {by}: {reason}", status="Confirmed")
                _event(t, "ticketed", v, f"routed to {t['owner'].get('team', '?')}", status="Ticketed")

        with locked(self.lock):
            return self._update(ticket_id, change)

    def record_accepted_risk(self, ticket_id: str, by: str, reason: str, version: str = "") -> dict:
        """A named human accepts the risk of an open finding. Called only from ``preflight.ui.decisions``."""
        if not by.strip() or not reason.strip():
            raise PermissionError("accepting a risk needs the person's name and a reason")

        def change(t: dict[str, Any]) -> None:
            if t["status"] not in OPEN_STATES:
                raise ValueError(f"{ticket_id} is {t['status']}: only an open finding can be accepted")
            t["accepted_risk"] = {"by": by, "reason": reason, "ts": _now()}
            _event(t, "accepted risk", version or t["last_seen_version"], f"accepted by {by}: {reason}",
                   status="Accepted Risk")

        with locked(self.lock):
            return self._update(ticket_id, change)

    # -- files ------------------------------------------------------------------------------------------
    def _write(self, tickets: list[dict[str, Any]]) -> None:
        replace_file(self.path, json.dumps(tickets, indent=1))

    def _render(self, t: dict[str, Any]) -> None:
        if t.get("repro"):
            path = self.md_dir / t["repro_sh"]
            path.write_text(repro_script.render(t["repro"], t["title"]), encoding="utf-8")
            path.chmod(0o755)
        if t["status"] in OPEN_STATES and any(h["event"] == "ticketed" for h in t["history"]):
            exports.write(self.out, t)  # once ticketed: kept current while it stays open

        def ex(e: dict) -> str:
            return (f"- **{e['label']}** as `{e['actor'] or 'anonymous'}`: `{e['method']} {e['path']}` "
                    f"-> HTTP {e['status']}\n  - request: `{json.dumps(e['request_body'])}`\n"
                    f"  - response: `{e['response'][:300]}`")

        sc, rev, own = t.get("scope") or {}, t["review"], t["owner"]
        known = t.get("known")
        lines = [
            f"# {t['title']}", "",
            f"**Status:** {t['status']} · **Severity:** {t['severity']} · "
            f"**Confidence:** {t['confidence']} · "
            f"**Owner:** {own.get('team', '')} ({own.get('contact') or 'no contact'}; "
            f"{own.get('source', 'ownership rule')}, confidence {own.get('confidence', 'n/a')})", "",
            f"- **Root cause:** `{t['root_cause_key']}`",
            f"- **Environment:** {t['environment'] or 'not recorded'}; "
            f"first seen on {t['first_seen_version']}, "
            f"last seen on {t['last_seen_version']}",
            f"- **Review:** {rev['status']}" + (f" by {rev['by']}: {rev['reason']}" if rev.get("by") else ""),
            f"- **Affected:** tenants {', '.join(sc.get('tenants', [])) or '-'}; roles "
            f"{', '.join(sc.get('roles', [])) or '-'}; resources {', '.join(sc.get('resources', [])) or '-'}",
            *(["- **Also affects:** " + ", ".join(f"{x['method']} {x['endpoint']}"
                                                   for x in t["also_affects"])]
              if t.get("also_affects") else []),
            *([f"- **Known before:** {known['note']}"] if known else []), "",
            "## Business impact", t["impact"], "",
            "## Why this severity", *[f"- {r}" for r in t["severity_reasons"]],
            f"- vector (indicative only): `{t['cvss_vector']}`", "",
            "## Confidence", *[f"- {r}" for r in t["confidence_reasons"]], "",
            "## Preconditions", *[f"- {p}" for p in t["preconditions"]], "",
            "## Expected vs actual", f"- **Expected:** {t['expected']}", f"- **Actual:** {t['actual']}", "",
            "## Evidence", f"Reproduced {t['reproduced']}x; the normal flow (control) passed.", "",
            "**Normal flow (control)**", *[ex(e) for e in t["evidence"]["control"]], "",
            "**Violation**", *[ex(e) for e in t["evidence"]["proof"]], "",
            "## Reproduce", "```bash", t["curl"], "```",
            (f"`{t['repro_sh']}` rebuilds the prior state and runs the violation; set the placeholder "
             "tokens first (none is stored)." if t.get("repro_sh") else
             "_The request needs the prior state described by the normal flow; the token is a placeholder._"),
            "", "## Suggested fix", t["suggested_fix"], "",
            "## History", *[f"- {time.strftime('%H:%M:%S', time.localtime(h['ts']))} · "
                            f"{h.get('version', '')} · "
                            f"**{h['event']}**: {h['detail']}" for h in t["history"]],
        ]
        (self.md_dir / f"{t['id']}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _retest(t: dict[str, Any], version: str, outcome: str, detail: str, deployed_at: float | None) -> None:
    prior, now = t["status"], _now()
    if prior in ("Ticketed", "Reopened") and version != t.get("last_seen_version"):
        _event(t, "fix deployed", version, f"{version} was deployed after the finding was last seen on "
               f"{t.get('last_seen_version')}", status="Fix Deployed")
    _event(t, "retesting", version, f"re-running the stored reproduction on {version}", status="Retesting")
    if outcome == "resolved":
        t["resolved_on_version"] = version
        t["time_to_fix_s"] = round(now - t.get("first_seen", t.get("opened_at", now)), 1)
        if deployed_at is not None:
            t["time_to_retest_s"] = round(now - deployed_at, 1)
        _event(t, "resolved", version, detail, status="Resolved")
    else:
        if outcome == "still_vulnerable":
            t["last_seen"], t["last_seen_version"] = now, version
        name = {"still_vulnerable": "still vulnerable", "blocked_by_policy": "retest blocked by policy"}
        _event(t, name.get(outcome, f"retest {outcome}"), version, detail, status=prior)


def _event(t: dict[str, Any], event: str, version: str, detail: str, status: str | None = None) -> None:
    t["history"].append({"ts": _now(), "version": version, "event": event, "detail": detail})
    if status:
        t["status"] = status


def _spec(kind: str) -> Any:
    from preflight.execution.registry import check_for

    try:
        return check_for(kind)
    except KeyError:
        return None


def _actual(proof: list[dict[str, Any]]) -> str:
    last = proof[-1] if proof else {}
    return (f"{last.get('method', '')} {last.get('path', '')} as {last.get('actor') or 'anonymous'} "
            f"returned HTTP {last.get('status', '?')}") if last else "see the evidence"


def _where(f: Any) -> dict[str, str]:
    return {"invariant_id": f.invariant_id, "method": f.method, "endpoint": f.endpoint}


def _known(p: dict[str, Any] | None) -> dict[str, Any] | None:
    if not p:
        return None
    fixed = str(p.get("status", "")).lower() in ("resolved", "fixed", "closed", "done")
    ref = p.get("id", "a past finding")
    return {"id": ref, "status": p.get("status", ""), "as": "regression" if fixed else "known",
            "note": f"{ref} was marked {p.get('status', 'open')} before: this is a regression" if fixed
            else f"already known as {ref} ({p.get('status', 'open')})"}
