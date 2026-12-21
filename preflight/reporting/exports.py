"""Exports of a ticketed finding: a Jira create-issue payload and Slack and Microsoft Teams message cards.

They are files in ``out/exports/`` only. Sending them needs a tracker or chat host in scope, which is a
separate decision (Issue 13), so nothing leaves the machine. Each payload validates against its schema in
``schemas/``. Evidence is already masked; the reproduction is referred to by file, never inlined with values.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from preflight.safety.files import replace_file

SCHEMAS = Path(__file__).with_name("schemas")
KINDS = {"jira": "jira_issue", "slack": "slack_message", "teams": "teams_message"}
PRIORITY = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}
COLOR = {"critical": "B3261E", "high": "E8710A", "medium": "F2C200", "low": "4A90D9"}
PROJECT = "SEC"  # placeholder project key; set it when a tracker is put in scope


def schema(kind: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / f"{KINDS[kind]}.schema.json").read_text(encoding="utf-8"))


def _facts(t: dict[str, Any]) -> list[tuple[str, str]]:
    sc = t.get("scope") or {}
    return [("Severity", t["severity"]), ("Confidence", t.get("confidence", "")),
            ("Owner", f"{t['owner'].get('team', '')} (ownership {t['owner'].get('confidence', 'n/a')})"),
            ("Endpoint", f"{t['method']} {t['endpoint']}"),
            ("Environment", f"{t.get('environment', '')} {t.get('last_seen_version', '')}".strip()),
            ("Tenants", ", ".join(sc.get("tenants", [])) or "-"),
            ("Roles", ", ".join(sc.get("roles", [])) or "-"),
            ("Root cause", t["root_cause_key"])]


def jira(t: dict[str, Any]) -> dict[str, Any]:
    desc = "\n".join([
        f"h3. Business impact\n{t['impact']}",
        "h3. Why this severity\n" + "\n".join(f"* {r}" for r in t["severity_reasons"]),
        f"h3. Expected\n{t.get('expected', '')}\nh3. Actual\n{t.get('actual', '')}",
        "h3. Preconditions\n" + "\n".join(f"* {p}" for p in t.get("preconditions", [])),
        "h3. Reproduce\n{code:bash}\n" + t["curl"] + "\n{code}\n"
        f"Full state rebuild: attached {t.get('repro_sh', 'repro.sh')} (placeholder credentials).",
        f"h3. Suggested fix\n{t['suggested_fix']}",
        "h3. Facts\n" + "\n".join(f"* {k}: {v}" for k, v in _facts(t)),
    ])
    return {"fields": {
        "project": {"key": PROJECT}, "summary": t["title"][:255], "description": desc,
        "issuetype": {"name": "Bug"}, "priority": {"name": PRIORITY.get(t["severity"], "Medium")},
        "labels": ["preflight", f"severity-{t['severity']}", t["kind"], t["invariant_id"].split("@")[0]],
        "components": [{"name": t["owner"].get("team", "unassigned")}]}}


def slack(t: dict[str, Any]) -> dict[str, Any]:
    fields = [{"type": "mrkdwn", "text": f"*{k}*\n{v}"[:2000]} for k, v in _facts(t)[:10]]
    return {"text": f"[{t['severity']}] {t['title']}"[:3000], "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": t["title"][:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Impact:* {t['impact']}"[:3000]}},
        {"type": "section", "fields": fields},
        {"type": "context", "elements": [{"type": "mrkdwn", "text": f"{t['id']} · {t['status']}"}]}]}


def teams(t: dict[str, Any]) -> dict[str, Any]:
    return {"@type": "MessageCard", "@context": "http://schema.org/extensions",
            "summary": t["title"], "themeColor": COLOR.get(t["severity"], "777777"), "title": t["title"],
            "text": t["impact"],
            "sections": [{"activityTitle": f"{t['id']} · {t['status']}",
                          "facts": [{"name": k, "value": v} for k, v in _facts(t)]},
                         {"text": "Suggested fix: " + t["suggested_fix"]}]}


def write(out_dir: Path, t: dict[str, Any]) -> list[Path]:
    folder = Path(out_dir) / "exports"
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for kind, build in (("jira", jira), ("slack", slack), ("teams", teams)):
        path = folder / f"{t['id']}.{kind}.json"
        replace_file(path, json.dumps(build(t), indent=1))
        written.append(path)
    return written
