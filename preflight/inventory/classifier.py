"""Label every endpoint from four separate facts, each with its sources, timestamps and confidence:

* documented: in an OpenAPI document given as input (high), or advertised to clients by the front-end
  bundle or the recorded journeys (medium);
* deployed: in the deployed route manifest (router dump) or the gateway route config;
* observed: seen in the access logs or recorded journeys, our own requests left out;
* active: legitimate traffic in the last ``active_days`` (inventory.yaml).

Labels are conservative:

* active / shadow: legitimate recent traffic, documented / not documented;
* new: added since the previous front-end bundle or recently to the gateway, and no traffic yet;
* zombie: undocumented, seen before, and silent through a *complete* log window (``telemetry``);
* candidate_zombie: silent, but the logs cannot prove it (incomplete window, route not exported), or still
  documented: a person confirms with the owner. Never "zombie" on missing rows alone;
* unknown: not deployed any more, or never seen and the logs cannot tell.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from preflight.recon.api_map import ApiMap
from preflight.recon.logs import Traffic

from .policy import InventoryPolicy, load_inventory_policy
from .sources import GatewayConfig
from .telemetry import Window

LABELS = ("active", "new", "shadow", "zombie", "candidate_zombie", "unknown")


@dataclass(frozen=True)
class Label:
    endpoint: str
    label: str  # one of LABELS
    reason: str
    hits_30d: int
    hits_90d: int
    last_seen: str
    facts: dict[str, Any] = field(default_factory=dict, compare=False)
    window: dict[str, Any] = field(default_factory=dict, compare=False)


@dataclass
class Inputs:
    """What the classifier may use besides the map and the logs. Everything is optional."""

    window: Window | None = None
    spec: set[str] = field(default_factory=set)  # "METHOD /template" in a supplied OpenAPI document
    spec_given: bool = False
    manifest: set[str] | None = None  # the deployed route manifest; None when none was given
    gateway: GatewayConfig | None = None
    added: dict[str, str] = field(default_factory=dict)  # key -> why it counts as recently added
    found: dict[str, set[str]] = field(default_factory=dict)  # key -> probe | old_bundle | archive
    policy: InventoryPolicy | None = None


def _gateway(inputs: Inputs, key: str) -> list[tuple[str, str]]:
    """(source, since) for each gateway route that sends ``key`` to a service."""
    if inputs.gateway is None:
        return []
    method, path = key.split(" ", 1)
    return [("gateway" if not r.prefix else "gateway_prefix", r.since.isoformat())
            for r in inputs.gateway.routes
            if r.routes(path) and (r.prefix or method in r.methods)]


def universe(amap: ApiMap, inputs: Inputs, policy: InventoryPolicy) -> list[str]:
    keys = set(amap.endpoints) | inputs.spec | (inputs.manifest or set()) | set(inputs.found)
    if inputs.gateway:
        keys |= {k for r in inputs.gateway.routes for k in r.keys()}
    return sorted(k for k in keys if not policy.excluded(k.split(" ", 1)[1]))


def classify(amap: ApiMap, logs_30d: dict[str, Traffic], logs_90d: dict[str, Traffic],
             inputs: Inputs | None = None) -> list[Label]:
    inputs = inputs or Inputs()
    policy = inputs.policy or load_inventory_policy()
    days = policy.labels.active_days
    end = _end(inputs.window, logs_90d)
    out = []
    for key in universe(amap, inputs, policy):
        path = key.split(" ", 1)[1]
        ep = amap.endpoints.get(key)
        src = ep.sources if ep else set()
        h30, t90 = logs_30d.get(key, Traffic()).count, logs_90d.get(key, Traffic())
        win = (inputs.window.assess(path) if inputs.window
               else {"complete": False, "problems": ["no access-log window was given"]})
        complete = win["complete"]
        added = dict(inputs.added)
        gw = _gateway(inputs, key)
        for source, since in gw:
            if source == "gateway" and end and date.fromisoformat(since) >= end - timedelta(
                    days=policy.labels.new_within_days):
                added.setdefault(key, f"added to the gateway on {since}")

        doc = sorted(({"spec"} if key in inputs.spec else set())
                     | {s for s, m in (("bundle", "js"), ("journeys", "har")) if m in src})
        dep = sorted(({"manifest"} if inputs.manifest and key in inputs.manifest else set())
                     | {s for s, _ in gw} | ({"probe"} & inputs.found.get(key, set())))
        obs = sorted({s for s, ok in (("logs", t90.count > 0), ("journeys", "har" in src)) if ok})
        deployed = True if dep else (False if inputs.manifest is not None else None)
        facts = {
            "documented": {"value": bool(doc), "sources": doc,
                           "confidence": "high" if "spec" in doc or (not doc and inputs.spec_given)
                           else "medium"},
            "deployed": {"value": deployed, "sources": dep, "since": min((s for _, s in gw), default=None),
                         "confidence": "high" if set(dep) - {"gateway_prefix"}
                         else ("medium" if dep else "low")},
            "observed": {"value": bool(obs), "sources": obs, "first_seen": t90.first_seen or None,
                         "last_seen": t90.last_seen or None,
                         "confidence": "high" if obs or complete else "low"},
            "active": {"value": h30 > 0, "sources": ["logs"] if h30 else [], "hits": h30, "days": days,
                       "last_seen": t90.last_seen or None,
                       "confidence": "high" if h30 or complete else "low"},
        }
        label, why = _label(key, facts, win, added, days)
        out.append(Label(key, label, why, h30, t90.count, t90.last_seen, facts, win))
    return out


def _label(key: str, f: dict[str, Any], win: dict[str, Any], added: dict[str, str], days: int
           ) -> tuple[str, str]:
    documented, observed = f["documented"]["value"], f["observed"]["value"]
    last = f["observed"]["last_seen"]
    seen = f"last seen {last[:10]}" if last else "never seen in traffic"
    if f["active"]["value"]:
        if documented:
            return "active", (f"legitimate traffic in the last {days} days and documented "
                              f"({', '.join(f['documented']['sources'])})")
        return "shadow", f"legitimate traffic in the last {days} days but not documented"
    if key in added and documented:
        return "new", f"{added[key]}; no traffic yet"
    if f["deployed"]["value"] is False:
        return "unknown", (f"not in the deployed route manifest or the gateway config and no traffic in the "
                           f"last {days} days ({seen}): probably retired, check it no longer answers")
    if not win["complete"]:
        why = "; ".join(win["problems"])
        if observed:
            return "candidate_zombie", (f"no legitimate traffic in the last {days} days ({seen}), but the "
                                        f"logs cannot prove it is unused: {why}")
        return "unknown", f"never seen in traffic, and the logs cannot prove it is unused: {why}"
    if documented:
        return "candidate_zombie", (f"documented but no traffic in a complete log window ({seen}): confirm "
                                    "with its owner before calling it unused")
    if observed:
        return "zombie", (f"no legitimate traffic in the last {days} days of a complete log window ({seen}); "
                          "not documented")
    return "candidate_zombie", ("deployed and not documented, never seen in a complete log window: confirm "
                                "with its owner")


def _end(window: Window | None, logs: dict[str, Traffic]) -> date | None:
    if window and window.end:
        return date.fromisoformat(window.end)
    last = max((t.last_seen for t in logs.values() if t.last_seen), default="")
    return date.fromisoformat(last[:10]) if last else None
