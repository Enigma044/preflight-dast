"""The per-endpoint API inventory: ``out/inventory.json`` and ``out/inventory.md``.

For each endpoint: its label and why, the four facts, the last real traffic, the observation window and
whether it is complete, anonymous reachability (from GET and OPTIONS probes only), the sensitive fields it
returns (classified with the shared list in ``execution/sensitive_fields.yaml``), the current version it
belongs to and what differs between the two, the owner, and a rule-based recommendation with its reason.
Hosts from the DNS/certificate history and old front-end bundles are listed too.

Pure code: it reads what discovery already collected and sends nothing. It holds names, paths, statuses and
dates, never a response value or a credential.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from preflight.knowledge.inventory import ServiceInventory
from preflight.recon.api_map import current_versions
from preflight.safety.files import read_file, replace_file
from preflight.triage.triage import owner_for

from .classifier import Label

SENSITIVE_LIST = Path(__file__).resolve().parent.parent / "execution" / "sensitive_fields.yaml"
_CLASSES = (("always_sensitive", "sensitive"), ("masked_when_present", "must be masked"),
            ("personal_data", "personal"))
NOT_TESTED = "found, not tested: needs a human to add to scope"


@dataclass
class Context:
    """Everything the report reads besides the labels. All optional."""

    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)  # "METHOD /path" -> graph endpoint attrs
    checks: list[dict[str, str]] = field(default_factory=list)  # {id, kind, method, endpoint, status}
    services: ServiceInventory | None = None
    found_by: dict[str, set[str]] = field(default_factory=dict)  # key -> probe | old_bundle | archive
    dropped: dict[str, list[str]] = field(default_factory=dict)  # key -> old bundles that called it
    hosts: dict[str, dict[str, Any]] = field(default_factory=dict)  # name -> host_timeline row
    tested_host: str = ""  # the host (or address) the gateway sends requests to
    bundles: list[dict[str, Any]] = field(default_factory=list)
    probe: dict[str, Any] = field(default_factory=dict)
    version: str = ""
    fields_seen: dict[str, dict[str, Any]] = field(default_factory=dict)  # key -> {fields, seen_on}


def field_classes(names: set[str] | list[str]) -> list[dict[str, str]]:
    """Each field name that the shared sensitive-field list names, with its class."""
    cfg = yaml.safe_load(read_file(SENSITIVE_LIST))
    out = []
    for name in sorted(set(names)):
        for section, cls in _CLASSES:
            if any(re.fullmatch(p, name, re.IGNORECASE) for p in cfg.get(section, ())):
                out.append({"field": name, "class": cls})
                break
    return out


def _anonymous(key: str, node: dict[str, Any], probe_hits: dict[str, dict[str, Any]]) -> dict[str, Any]:
    method, path = key.split(" ", 1)
    status = node.get("anonymous_status")
    if status is None and (hit := probe_hits.get(path)) and method == "GET":
        status = hit["status"]
    if method != "GET":
        allow = node.get("allowed_methods")
        return {"probed": False, "status": None, "reachable": None, "allowed_methods": allow,
                "note": "only GET and OPTIONS are sent: not probed"}
    reachable = True if status and 200 <= status < 300 else (False if status in (401, 403) else None)
    since = node.get("active_evidence_from")
    return {"probed": status is not None, "status": status, "reachable": reachable,
            "allowed_methods": node.get("allowed_methods"), "evidence_from": since,
            "note": ("GET with no credentials" + (f", on {since}" if since else "")) if status is not None
            else "no id seen in traffic: not probed"}


def _owner(path: str, services: ServiceInventory | None) -> dict[str, str]:
    if services and (svc := services.service_for(path)):
        return {"team": svc.owner, "source": f"service inventory ({svc.name})"}
    o = owner_for(path)
    return {"team": o.get("team", ""), "contact": o.get("contact", ""), "source": "ownership rules"}


def recommend(label: str, anon: dict[str, Any], sensitive: list[dict[str, str]], current: str | None
              ) -> dict[str, str]:
    """Rule-based: decommission, restrict, bring up to date, confirm with the owner, or keep."""
    exposed = []
    if anon.get("reachable"):
        exposed.append(f"answers without a login (HTTP {anon['status']})")
    if sensitive:
        exposed.append("returns " + ", ".join(f"{s['field']} ({s['class']})" for s in sensitive[:6]))
    risk = "; ".join(exposed)
    meanwhile = f"; meanwhile it {risk}" if risk else ""
    if label == "zombie":
        move = (f"move any remaining caller to {current}" if current
                else "remove the route and its gateway entry")
        return _rec("decommission", f"silent through a complete log window; {move}{meanwhile}")
    if label == "shadow":
        if risk:
            return _rec("restrict", f"in use but undocumented, and it {risk}: require a login or take it off "
                                    "the public routes, then document it")
        return _rec("bring_up_to_date", "in use but undocumented: add it to the spec, give it an owner and "
                                        "the same checks as documented routes")
    if label in ("candidate_zombie", "unknown"):
        return _rec("confirm_with_owner", "no traffic, but the evidence cannot prove it is unused: ask its "
                                          f"owner before decommissioning{meanwhile}")
    if label == "new":
        return _rec("keep", "new route with no traffic yet; its checks run on this deploy")
    return _rec("keep", "documented and in use" + (f"; note that it {risk}" if risk else ""))


def _rec(action: str, reason: str) -> dict[str, str]:
    return {"action": action, "reason": reason}


def build(labels: list[Label], ctx: Context) -> dict[str, Any]:
    keys = {lab.endpoint for lab in labels}
    versions = current_versions(keys)
    probe_hits = {h["template"]: h for h in ctx.probe.get("hits", [])}
    rows = []
    for lab in labels:
        method, path = lab.endpoint.split(" ", 1)
        node = ctx.nodes.get(lab.endpoint, {})
        anon = _anonymous(lab.endpoint, node, probe_hits)
        seen = ctx.fields_seen.get(lab.endpoint, {})
        sensitive = field_classes(_fields(lab.endpoint, ctx))
        current = versions[lab.endpoint]
        checks = [c for c in ctx.checks if c["method"] == method and c["endpoint"] == path]
        diffs = _differences(lab.endpoint, current, ctx, probe_hits) if current else []
        rows.append({
            "endpoint": lab.endpoint, "method": method, "path": path, "label": lab.label,
            "reason": lab.reason,
            "facts": lab.facts, "last_real_traffic": lab.facts.get("observed", {}).get("last_seen"),
            "window": lab.window, "anonymous": anon, "sensitive_fields": sensitive,
            "fields_seen_on": None if node.get("response_fields") else seen.get("seen_on"),
            "current_version": current, "differences": diffs,
            "checks": [{"id": c["id"], "kind": c["kind"], "status": c["status"]} for c in checks],
            "owner": _owner(path, ctx.services),
            "recommendation": recommend(lab.label, anon, sensitive, current),
            "found_by": sorted(ctx.found_by.get(lab.endpoint, ())),
            "older_bundles": ctx.dropped.get(lab.endpoint, []),
            "history": node.get("history", []),
        })
    summary: dict[str, int] = {}
    for r in rows:
        summary[r["label"]] = summary.get(r["label"], 0) + 1
    return {"synthetic_target": True, "version": ctx.version,
            "note": "Inventory of a synthetic target from synthetic fixtures; not TBO telemetry.",
            "summary": dict(sorted(summary.items())), "endpoints": rows, "hosts": _hosts(ctx),
            "bundles": [{k: b.get(k) for k in ("url", "source", "versions", "captured", "routes")}
                        for b in ctx.bundles],
            "probe": ctx.probe}


def _fields(key: str, ctx: Context) -> set[str]:
    """Field names the route returns: from this deploy's graph, or as last seen on an earlier deploy."""
    node, seen = ctx.nodes.get(key, {}), ctx.fields_seen.get(key, {})
    return set(node.get("response_fields") or seen.get("fields") or ())


def _differences(key: str, current: str, ctx: Context, probe_hits: dict[str, dict[str, Any]]) -> list[str]:
    here, there = ctx.nodes.get(key, {}), ctx.nodes.get(current, {})
    a, b = _anonymous(key, here, probe_hits), _anonymous(current, there, probe_hits)
    out = []
    if a["reachable"] and b["reachable"] is False:
        out.append(f"login: {current} refuses an anonymous read (HTTP {b['status']}); this one answers it "
                   f"(HTTP {a['status']})")
    if extra := sorted(_fields(key, ctx) - _fields(current, ctx)):
        out.append(f"fields this version returns and {current} does not: {', '.join(extra[:12])}")
    m, p = current.split(" ", 1)
    on_current = {c["id"].split("@")[0] for c in ctx.checks if (c["method"], c["endpoint"]) == (m, p)}
    km, kp = key.split(" ", 1)
    on_here = {c["id"].split("@")[0] for c in ctx.checks if (c["method"], c["endpoint"]) == (km, kp)}
    if missing := sorted(on_current - on_here):
        out.append(f"checks run on {current} but not on this version: {', '.join(missing)}")
    for c in ctx.checks:
        if (c["method"], c["endpoint"]) == (km, kp) and c["status"] == "confirmed":
            out.append(f"{c['id']} ({c['kind']}) found a violation on this version")
    return out


def _hosts(ctx: Context) -> list[dict[str, Any]]:
    rows = []
    for name, h in ctx.hosts.items():
        tested = ctx.tested_host in (name, h.get("address"))
        rows.append({"host": name, **h, "status": f"tested through {ctx.tested_host} (same address)"
                     if tested else NOT_TESTED})
    return rows


# -- writing --------------------------------------------------------------------------------------------
def write(report: dict[str, Any], out_dir: Path) -> None:
    replace_file(out_dir / "inventory.json", json.dumps(report, indent=1, default=str) + "\n")
    replace_file(out_dir / "inventory.md", markdown(report))


def _cell(v: Any) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def markdown(r: dict[str, Any]) -> str:
    lines = [f"# API inventory{' for ' + r['version'] if r.get('version') else ''}", "",
             f"{r['note']} Labels: " + ", ".join(f"{k} {v}" for k, v in r["summary"].items()) + ".", "",
             "| Endpoint | Label | Last real traffic | Anonymous GET | Sensitive fields | Owner "
             "| Recommendation |",
             "|---|---|---|---|---|---|---|"]
    for e in r["endpoints"]:
        anon = e["anonymous"]
        a = ("not probed" if not anon["probed"] else f"{anon['status']}"
             + (" (answers)" if anon["reachable"] else ""))
        lines.append("| " + " | ".join(_cell(x) for x in (
            f"`{e['endpoint']}`", e["label"], (e["last_real_traffic"] or "none")[:10], a,
            ", ".join(s["field"] for s in e["sensitive_fields"]) or "none", e["owner"]["team"],
            e["recommendation"]["action"])) + " |")
    lines += ["", "## Zombie, shadow and unproven endpoints", ""]
    for e in r["endpoints"]:
        if e["label"] in ("active", "new"):
            continue
        w = e["window"]
        lines += [f"### `{e['endpoint']}`: {e['label']}", "",
                  f"- Why: {e['reason']}",
                  f"- Last real traffic (our own requests left out): {e['last_real_traffic'] or 'none seen'}",
                  f"- Observation window: {w.get('start') or '?'} to {w.get('end') or '?'}, "
                  + ("complete" if w.get("complete")
                     else "not complete: " + "; ".join(w.get("problems", []))),
                  "- Facts: " + "; ".join(f"{k} {v['value']} ({', '.join(v['sources']) or 'no source'}, "
                                         f"{v['confidence']} confidence)" for k, v in e["facts"].items()),
                  f"- Anonymous reachability: {e['anonymous']['note']}"
                  + (f", HTTP {e['anonymous']['status']}" if e["anonymous"]["probed"] else ""),
                  "- Sensitive fields: " + (", ".join(f"{s['field']} ({s['class']})"
                                                      for s in e["sensitive_fields"]) or "none seen")
                  + (f" (returned on {e['fields_seen_on']})" if e.get("fields_seen_on") else ""),
                  f"- Current version: {e['current_version'] or 'none found'}"
                  + ("; differences: " + "; ".join(e["differences"]) if e["differences"] else ""),
                  f"- Owner: {e['owner']['team']} ({e['owner']['source']})",
                  f"- Recommendation: **{e['recommendation']['action']}**: {e['recommendation']['reason']}"]
        if e["found_by"]:
            lines.append(f"- Also found by: {', '.join(e['found_by'])}")
        if e["older_bundles"]:
            lines.append(f"- Called by older bundles only: {', '.join(e['older_bundles'])}")
        lines.append("")
    if r["hosts"]:
        lines += ["## Hosts (DNS and certificate history)", "",
                  "| Host | Address | First seen | Last seen | Status |", "|---|---|---|---|---|"]
        lines += [f"| {h['host']} | {h.get('address', '')} | {h.get('first_seen', '')} | "
                  f"{h.get('last_seen', '')} | {h['status']} |" for h in r["hosts"]]
        lines.append("")
    if r["bundles"]:
        lines += ["## Front-end bundles and mobile builds seen", ""]
        lines += [f"- {b['url']} ({b['source']}{', captured ' + b['captured'] if b.get('captured') else ''}"
                  f"{', deploys ' + ', '.join(b['versions']) if b.get('versions') else ''}): "
                  f"{len(b['routes'])} API calls" for b in r["bundles"]]
        lines.append("")
    if p := r.get("probe"):
        found = [h for h in p.get("hits", []) if h.get("exists")]
        lines += ["## Hidden-path probing", "",
                  f"{p.get('candidates', 0)} ranked candidates, {p.get('requests', 0)} GET requests (budget "
                  f"{p.get('budget', '?')}); {len(found)} answered differently from the soft-404 baseline: "
                  + (", ".join(f"`{h['template']}` (HTTP {h['status']})" for h in found) or "none"), ""]
    return "\n".join(lines) + "\n"
