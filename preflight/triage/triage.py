"""Triage: split a finding into its independent causes, give each a stable root-cause identity, and keep
severity, confidence and scope apart. Then route it to an owner and match it against past findings.

* Identity: ``kind|owner team|cause``. The cause is what the check names (INV-08 proves two) or, when a check
  proves one cause, the endpoint it was found on. Neither the label nor the deploy is part of it, so the
  same cause found again on a later deploy, or on another endpoint, lands on the same ticket.
* Severity: business impact and exploitability. A base level per kind, then modifiers with their reasons,
  plus a CVSS-style vector for readers who expect one (never the score on its own).
* Confidence: how strong and reproducible the evidence is.
* Scope: the tenants, roles, resources and endpoints affected (synthetic ids only).
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from preflight.execution.verifier import Finding, curl_repro

HERE = Path(__file__).parent
CAUSE_TEXT = {  # what each named cause means, for titles and the root-cause line
    "role-fields": "a read gives a lower role internal or personal fields (field-level authorisation)",
    "internal-route": "an internal route answers with no login",
}


@dataclass
class Triaged:
    finding: Finding
    dedupe_key: str  # the root-cause key
    severity: str
    severity_reasons: list[str]
    impact: str
    owner: dict[str, str]
    cvss: str = ""
    confidence: str = "high"
    confidence_reasons: list[str] = field(default_factory=list)
    scope: dict[str, list[str]] = field(default_factory=dict)
    known: dict[str, Any] | None = None  # the matching past finding, if any
    also: list[Finding] = field(default_factory=list)  # other findings of the same cause in this batch


def _load(name: str) -> dict[str, Any]:
    return yaml.safe_load((HERE / name).read_text(encoding="utf-8"))


def _template(endpoint: str) -> re.Pattern[str]:
    return re.compile("".join("[^/]+" if p.startswith("{") else re.escape(p)
                              for p in re.split(r"(\{[^}]+\})", endpoint)) + r"(\?.*)?")


# -- identity ------------------------------------------------------------------------------------------------
def split_causes(f: Finding) -> list[Finding]:
    """One finding per independent cause. A cause found only off the plan's endpoint (INV-08's internal route)
    is reported on the route it was found on."""
    if f.causes == [""] or not f.causes:
        return [f]
    base = {k: v for k, v in f.impact.items() if k != "causes"}
    out = []
    for cause in f.causes:
        part = copy.copy(f)
        part.cause, part.causes = cause, [cause]
        part.proof = [e for e in f.proof if e.get("cause", "") == cause]
        part.impact = {**base, **(f.impact.get("causes") or {}).get(cause, {})}
        part.curl = curl_repro(part.proof[0]) if part.proof else f.curl
        routes = part.impact.pop("endpoints", None) or []  # the route templates the check saw it on
        on_plan = _template(f.endpoint)
        if part.proof and not any(on_plan.fullmatch(e["path"].split("?")[0]) for e in part.proof):
            seen = part.proof[0]["path"].split("?")[0]
            part.method = part.proof[0]["method"]
            part.endpoint = next((r for r in routes if _template(r).fullmatch(seen)), seen)
        out.append(part)
    return out


def root_cause_key(f: Finding, owner: dict[str, str]) -> str:
    return f"{f.kind}|{owner.get('team', '')}|{f.cause or f'{f.method} {f.endpoint}'}"


def dedupe_key(f: Finding) -> str:
    """The root-cause key, owner from the ownership rules (for callers without a service inventory)."""
    return root_cause_key(f, owner_for(f.endpoint))


def dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per root cause; the earliest wins (the others are listed as also affected by triage)."""
    seen: dict[str, Finding] = {}
    for f in sorted(findings, key=lambda x: x.detected_at):
        seen.setdefault(dedupe_key(f), f)
    return list(seen.values())


# -- owner ---------------------------------------------------------------------------------------------------
def owner_for(endpoint: str) -> dict[str, str]:
    cfg = _load("ownership.yaml")
    for rule in cfg["rules"]:
        if re.search(rule["path_regex"], endpoint):
            return {"team": rule["team"], "contact": rule["contact"]}
    return dict(cfg["default"])


def ticket_owner(endpoint: str, services: Any = None) -> dict[str, str]:
    """The owning team and how sure we are. A path rule names the team that owns that part of the API (high);
    otherwise the service inventory names the service's owner (medium); otherwise the default team (low).
    The service a route belongs to is named either way."""
    cfg = _load("ownership.yaml")
    svc = services.service_for(endpoint) if services is not None else None
    extra = {"service": svc.name} if svc else {}
    for rule in cfg["rules"]:
        if re.search(rule["path_regex"], endpoint):
            return {"team": rule["team"], "contact": rule["contact"], "source": "ownership rule",
                    "confidence": "high", **extra}
    if svc:
        return {"team": svc.owner, "contact": "", "source": f"service inventory ({svc.name})",
                "confidence": "medium", **extra}
    return {**cfg["default"], "source": "default owner", "confidence": "low"}


# -- severity ------------------------------------------------------------------------------------------------
def _anonymous(f: Finding) -> bool:
    return bool(f.proof) and all(not e.get("actor") or "without credentials" in e.get("label", "")
                                 for e in f.proof)


def severity(f: Finding, cfg: dict[str, Any] | None = None, label: str = "") -> tuple[str, list[str]]:
    """Base level by kind, then each modifier that applies raises it one level (at most two, never above
    critical). Modifiers a kind already implies (an anonymous-access finding is anonymous) only add a
    reason."""
    cfg = cfg or _load("severity.yaml")
    levels, top = cfg["levels"], len(cfg["levels"]) - 1
    lvl = base = levels.index(cfg["base"][f.kind])
    why = [f"base severity for {f.kind}: {levels[base]}"]

    def up(reason: str) -> None:
        nonlocal lvl
        if lvl < top and lvl < base + 2:
            lvl += 1
            why.append(f"{reason} (+1)")
        else:
            why.append(reason)

    money = float(f.impact.get("money_delta_inr", 0) or 0)
    if money >= cfg["money_over_inr"]:
        up(f"money at risk per attempt is INR {money:,.0f} (>= {cfg['money_over_inr']:,})")
    fields = [str(x) for x in f.impact.get("fields", [])]
    if any(re.search(cfg["secret_field_regex"], x, re.I) for x in fields):
        up("secrets or credentials are exposed")
    elif any(re.search(cfg["pii_field_regex"], x, re.I) for x in fields):
        up("personal data is exposed (passport, card or contact details)")
    if _anonymous(f):
        if f.kind in cfg["anonymous_kinds"]:
            why.append("reachable with no login")
        else:
            up("reachable with no login")
    if label in ("zombie", "shadow"):
        up(f"on a {label} route in the API inventory, which nobody watches")
    if f.impact.get("cross_tenant"):
        why.append("crosses tenant boundaries")
    if f.impact.get("privilege"):
        why.append("a lower role gains a privileged action")
    if re.search(r"^/webhooks?/|/suppliers/", f.endpoint):
        why.append("touches the supplier integration")
    if re.search(r"/wallet|/payouts?", f.endpoint):
        why.append("touches the agency's credit line (wallet)")
    return levels[lvl], why


def cvss_vector(f: Finding, roles: list[str]) -> str:
    """A CVSS 3.1-style vector, for readers who expect one. Indicative only: the severity and its reasons
    are what count."""
    from preflight.execution.registry import check_for

    try:
        spec = check_for(f.kind)
        risk, vclass = spec.risk, spec.vuln_class
    except KeyError:
        risk, vclass = "read", ""
    pr = "N" if _anonymous(f) else ("H" if roles and all(r == "admin" for r in roles) else "L")
    conf = "H" if risk == "read" or vclass in ("data_exposure", "auth_session") else "N"
    integ = "H" if risk in ("money", "state_change") or vclass == "auth_session" else "N"
    scope = "C" if f.impact.get("cross_tenant") or f.kind == "ssrf" else "U"
    return (f"CVSS:3.1/AV:N/AC:{'H' if f.kind == 'concurrent_refund' else 'L'}/PR:{pr}/"
            f"UI:{'R' if f.kind == 'open_redirect' else 'N'}/S:{scope}/C:{conf}/I:{integ}/A:N")


# -- confidence and scope ------------------------------------------------------------------------------------
def confidence(f: Finding, cfg: dict[str, Any] | None = None) -> tuple[str, list[str]]:
    """How strong the evidence is. High: reproduced twice with a passing control and seen directly. Medium:
    reproduced, but inferred from responses (a missing header, token arithmetic) or without a control."""
    cfg = cfg or _load("severity.yaml")
    why = [f"reproduced {f.reproduced}x in independent trials"]
    level = "high"
    if f.control:
        why.append("the normal flow (control) behaved correctly first")
    else:
        level = "medium"
        why.append("no separate control request was recorded")
    if f.kind in cfg["inferred_kinds"]:
        level = "medium"
        why.append("inferred from what the responses show, not from stored state")
    else:
        why.append("the violation is visible in the response or in stored state")
    return level, why


def scope_of(f: Finding, actors: dict[str, dict[str, str]] | None = None) -> dict[str, list[str]]:
    actors = actors or {}
    names = sorted({e.get("actor", "") for e in f.proof} - {""})
    known = [actors[n] for n in names if n in actors]
    return {"endpoints": [f"{f.method} {f.endpoint}"],
            "tenants": sorted({a["tenant"] for a in known if a.get("tenant")}),
            "roles": sorted({a["role"] for a in known if a.get("role")}) or (["anonymous"] if _anonymous(f)
                                                                           else []),
            "actors": names,
            "resources": sorted({e["path"].split("?")[0] for e in f.proof})[:10]}


def impact_text(f: Finding, cfg: dict[str, Any] | None = None) -> str:
    cfg = cfg or _load("severity.yaml")
    parts = []
    money = float(f.impact.get("money_delta_inr", 0) or 0)
    if money:
        n = cfg["assumed_exploits_per_day"]
        parts.append(f"INR {money:,.0f} per attempt; about INR {money * n:,.0f}/day at an assumed "
                     f"{n} attempts/day (assumption, not TBO data)")
    if f.impact.get("cross_tenant"):
        parts.append("one agency can reach another agency's data or bookings")
    if f.impact.get("privilege"):
        parts.append("a low-privilege role can perform admin-only actions")
    if f.impact.get("data_exposure"):
        who = "anyone, with no login," if f.impact.get("unauthenticated") else "a lower role"
        parts.append(f"{who} sees sensitive fields: " + ", ".join(f.impact.get("fields", [])[:6]))
    elif f.impact.get("unauthenticated"):  # INV-17
        parts.append(f"an old API version answers with no login what {f.impact.get('current_version')} "
                     "refuses (fields: " + ", ".join(f.impact.get("fields", [])[:6]) + ")")
    return "; ".join(parts) or "business rule violated"


# -- past findings -------------------------------------------------------------------------------------------
def load_past(path: Path | str) -> list[dict[str, Any]]:
    """``inputs.past_findings``: a YAML or JSON list of earlier findings, each with an ``id``, a ``status``
    and either a ``root_cause_key`` or a ``kind`` and ``endpoint`` (plus an optional ``method``)."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"{Path(path).name}: cannot read: {exc}") from exc
    items = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(items, list) or not all(isinstance(p, dict) and p.get("id") and (
            p.get("root_cause_key") or (p.get("kind") and p.get("endpoint"))) for p in items):
        raise ValueError(f"{Path(path).name}: expected a list of findings with id and root_cause_key, or id, "
                         "kind and endpoint")
    return [{k: str(v) for k, v in p.items()} for p in items]


def match_past(key: str, f: Finding, past: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    """The past finding this one repeats: the same root-cause key, or the same kind on the same endpoint."""
    for p in past or []:
        if p.get("root_cause_key") == key or (
                p.get("kind") == f.kind and p.get("method", f.method) == f.method
                and p.get("endpoint") == f.endpoint):
            return p
    return None


def triage(findings: list[Finding], *, services: Any = None, actors: dict[str, dict[str, str]] | None = None,
           labels: dict[str, str] | None = None, past: list[dict[str, Any]] | None = None) -> list[Triaged]:
    """``labels``: the API inventory label per "METHOD /path" (zombie, shadow, ...). ``past``: earlier
    findings from ``inputs.past_findings``. Findings of one root cause are merged: the earliest is the
    ticket and the rest are listed as also affected."""
    cfg = _load("severity.yaml")
    out: dict[str, Triaged] = {}
    parts = [p for f in sorted(findings, key=lambda x: x.detected_at) for p in split_causes(f)]
    for f in parts:
        owner = ticket_owner(f.endpoint, services)
        key = root_cause_key(f, owner)
        if key in out:  # the same root cause elsewhere: one ticket that lists every place it affects
            first = out[key]
            first.also.append(f)
            more = scope_of(f, actors)
            for k, v in more.items():
                first.scope[k] = sorted(set(first.scope.get(k, [])) | set(v))
            continue
        sev, why = severity(f, cfg, (labels or {}).get(f"{f.method} {f.endpoint}", ""))
        conf, conf_why = confidence(f, cfg)
        scope = scope_of(f, actors)
        out[key] = Triaged(f, key, sev, why, impact_text(f, cfg), owner, cvss_vector(f, scope["roles"]),
                           conf, conf_why, scope, match_past(key, f, past))
    return list(out.values())
