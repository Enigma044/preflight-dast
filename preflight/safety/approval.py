"""Human approval queue for reserved (state-changing / risky) actions.

The gateway holds a reserved request and files a pending approval bound to the exact request
fingerprint (method, canonical URL, params, headers including the caller's credential, body hash). Only a
named human can approve it, via the CLI (``python -m preflight.safety.approval approve ID --by NAME``) or
the operator UI. An approval is single-use, expires, and is useless for any other request. ``claim`` checks
and spends it in one locked step, so two callers can never both use it.

"An agent may never auto-approve" is enforced statically: ``tests/test_no_auto_approve.py``
fails the build if ``approve`` or ``human_release`` is called from agent code.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import ceiling
from .audit import AuditLog
from .files import locked, read_file, replace_file

_AGENT_LIKE = re.compile(r"^(agent|bot|preflight|system|auto|llm|orchestrator)", re.IGNORECASE)
_AGENT_WORDS = frozenset({"agent", "ai", "assistant", "auto", "automation", "bot", "claude", "cron",
                          "gateway", "gpt", "llm", "model", "orchestrator", "preflight", "robot", "script",
                          "system"})
# Roles, not people. Alone they do not say who decided.
_GENERIC_NAMES = frozenset({"admin", "anonymous", "approver", "human", "me", "n/a", "na", "nobody", "none",
                            "null", "operator", "root", "somebody", "test", "unknown", "user"})
_CLOCK_SKEW_S = 5
DEFAULT_TTL_S = 900
STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def require_human(name: str) -> str:
    """Return the cleaned name, or raise unless it names a person (not empty, agent-like or a bare role).

    This catches mistakes and lazy automation. It does not prove identity: that rests on the static guard
    test and on the agent having no route to the approval UI or CLI.
    """
    clean = name.strip() if isinstance(name, str) else ""
    words = set(re.split(r"[^a-z0-9]+", clean.lower()))
    if (not 2 <= len(clean) <= 80 or not clean.isprintable() or not any(c.isalpha() for c in clean)
            or clean.lower() in _GENERIC_NAMES or _AGENT_LIKE.match(clean) or words & _AGENT_WORDS):
        raise PermissionError("this action must come from a named human")
    return clean


@dataclass(frozen=True)
class ReservedRule:
    name: str
    methods: frozenset[str]
    path_re: re.Pattern[str]


_RESERVED_KEYS = frozenset({"approval_ttl_seconds", "state_changing_requires_approval", "reserved"})
_RULE_KEYS = frozenset({"name", "methods", "path_regex"})
_METHODS = frozenset({"GET", "HEAD", "OPTIONS", *STATE_CHANGING})


def _rule(r: Any) -> ReservedRule:
    if not isinstance(r, dict) or set(r) - _RULE_KEYS:
        raise ValueError(f"a reserved rule may only have {sorted(_RULE_KEYS)}: {r!r}"[:200])
    name, pattern, methods = r.get("name"), r.get("path_regex"), r.get("methods", sorted(STATE_CHANGING))
    if not isinstance(name, str) or not name.strip():
        raise ValueError("every reserved rule needs a name")
    if not isinstance(pattern, str) or not pattern:
        raise ValueError(f"rule {name}: path_regex must be a non-empty string")
    if (not isinstance(methods, list) or not methods
            or not all(isinstance(m, str) and m.upper() in _METHODS for m in methods)):
        raise ValueError(f"rule {name}: methods must be a non-empty list of HTTP methods")
    return ReservedRule(name, frozenset(m.upper() for m in methods), re.compile(pattern, re.IGNORECASE))


class ReservedActions:
    """Reserved-action policy loaded from YAML."""

    def __init__(self, rules: list[ReservedRule], ttl_s: int, hold_all_state_changing: bool):
        self.rules, self.ttl_s = rules, ttl_s
        self.hold_all_state_changing = hold_all_state_changing

    @classmethod
    def from_file(cls, path: Path | str) -> ReservedActions:
        return cls.from_raw(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})

    @classmethod
    def from_raw(cls, raw: dict[str, Any]) -> ReservedActions:
        """Build the policy, or raise ValueError. Anything that could make it hold less than it says
        (no rules, a method list that is a string, a misspelt key) is refused, never guessed at."""
        if not isinstance(raw, dict):
            raise ValueError("must be a mapping")
        if unknown := set(raw) - _RESERVED_KEYS:
            raise ValueError(f"unknown settings: {sorted(map(str, unknown))}")
        hold_all = raw.get("state_changing_requires_approval", False)
        ttl = raw.get("approval_ttl_seconds", DEFAULT_TTL_S)
        if not isinstance(hold_all, bool):
            raise ValueError("state_changing_requires_approval must be true or false")
        if not isinstance(ttl, int) or isinstance(ttl, bool):
            raise ValueError("approval_ttl_seconds must be a whole number of seconds")
        reserved = raw.get("reserved")
        if not isinstance(reserved, list) or not (reserved or hold_all):
            raise ValueError("reserved must be a non-empty list of rules")
        return cls([_rule(r) for r in reserved], ttl, hold_all)

    def match(self, method: str, path: str) -> str | None:
        """Return the reserved-action name that applies, or None."""
        method = method.upper()
        for rule in self.rules:
            if method in rule.methods and rule.path_re.search(path):
                return rule.name
        if self.hold_all_state_changing and method in STATE_CHANGING:
            return "state_changing"
        return None


class ApprovalQueue:
    """File-backed queue so a human in another process can decide.

    Each decision goes onto the audit chain (``audit.jsonl`` next to the queue, unless ``audit`` is given)
    the moment it is made, before it takes effect: a decision that cannot be recorded is not made."""

    def __init__(self, path: Path | str, ttl_s: int | None = None, wall_clock=time.time,
                 audit: AuditLog | None = None):
        """``ttl_s`` is the configured lifetime (the gateway knows it). The UI and CLI leave it out and go by
        the expiry each record carries, never longer than the hard ceiling allows any approval to live."""
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.ttl_s, self._clock = ttl_s, wall_clock
        self._most_s = ttl_s if ttl_s is not None else ceiling.LIMITS_MAX["approval_ttl_s"]
        self._audit = audit

    @staticmethod
    def fingerprint(method: str, url: str, params: Any, body: bytes,
                    headers: dict[str, str] | None = None) -> str:
        """Identify one exact request. Headers count too: the same URL and body sent with another caller's
        token or cookie is a different request."""
        parts = [method.upper(), url, json.dumps(params or {}, sort_keys=True, default=str),
                 hashlib.sha256(body).hexdigest(),
                 json.dumps(sorted((k.lower(), str(v)) for k, v in (headers or {}).items()))]
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()

    # -- agent-side (read / request / consume) ---------------------------------------------
    def request(self, rule: str, method: str, url: str, fp: str, actor: str, purpose: str,
                details: dict[str, Any] | None = None) -> dict:
        """File a pending approval, or return the live one for the same fingerprint. ``details`` is what the
        person sees on the card besides method and URL (persona, path, redacted body, amount)."""
        with self._locked():
            items = self._load()
            for rec in items.values():
                if rec["fingerprint"] == fp and self._live(rec) and not rec["consumed"]:
                    return dict(rec)
            rec = {
                "id": "apr-" + uuid.uuid4().hex[:8], "status": "pending", "rule": rule,
                "method": method.upper(), "url": url, "fingerprint": fp, "actor": actor,
                "purpose": purpose, "created": self._clock(),
                "expires": self._clock() + (self.ttl_s or DEFAULT_TTL_S), "decided_by": None,
                "decided": None, "reason": "", "consumed": False, **(details or {}),
            }
            items[rec["id"]] = rec
            self._save(items)
            return dict(rec)

    def get(self, approval_id: str) -> dict | None:
        rec = self._peek().get(approval_id)
        return dict(rec) if rec else None

    def pending(self) -> list[dict]:
        return [r for r in self._peek().values() if r["status"] == "pending" and self._live(r)]

    def is_approved(self, approval_id: str, fp: str) -> bool:
        return self._usable(self._peek().get(approval_id), fp)

    def claim(self, approval_id: str, fp: str) -> dict | None:
        """Check and spend an approval in one step. Returns the record, or None if it cannot be used."""
        with self._locked():
            items = self._load()
            rec = items.get(approval_id)
            if not self._usable(rec, fp):
                return None
            rec.update(consumed=True, consumed_at=self._clock())
            self._save(items)
            return dict(rec)

    def consume(self, approval_id: str) -> None:
        with self._locked():
            items = self._load()
            if approval_id in items:  # an expired record is already gone, which is as good as consumed
                items[approval_id]["consumed"] = True
            self._save(items)

    # -- human-side (approve / deny): never called from agent code -------------------------
    def approve(self, approval_id: str, approver: str) -> dict:
        return self._decide(approval_id, approver, "approved", "")

    def deny(self, approval_id: str, approver: str, reason: str = "") -> dict:
        return self._decide(approval_id, approver, "denied", reason)

    def _decide(self, approval_id: str, approver: str, status: str, reason: str) -> dict:
        approver = require_human(approver)
        with self._locked():
            items = self._load()
            rec = items.get(approval_id)
            if rec is None or rec["status"] != "pending" or not self._live(rec):
                raise KeyError(f"no live pending approval {approval_id}")
            rec.update(status=status, decided_by=approver, decided=self._clock(), reason=reason)
            (self._audit or AuditLog(self.path.parent / "audit.jsonl")).append(
                "human_decision", action="approve" if status == "approved" else "deny",
                approval_id=approval_id, by=approver, rule=rec["rule"], method=rec["method"], url=rec["url"],
                reason=reason)
            self._save(items)
            return dict(rec)

    # -- storage ------------------------------------------------------------------------------
    def _live(self, rec: dict) -> bool:
        # The UI and CLI do not know the configured lifetime, so the record carries its own expiry.
        now = self._clock()
        expires = min(rec.get("expires", math.inf), rec["created"] + self._most_s)
        return rec["created"] - _CLOCK_SKEW_S <= now <= expires

    def _usable(self, rec: dict | None, fp: str) -> bool:
        if not rec or rec["status"] != "approved" or rec["consumed"] or rec["fingerprint"] != fp:
            return False
        try:
            require_human(rec["decided_by"])  # an approval nobody signed is not an approval
        except PermissionError:
            return False
        return self._live(rec)

    def _load(self) -> dict[str, dict]:
        try:
            return json.loads(read_file(self.path))
        except (FileNotFoundError, ValueError):
            return {}  # missing or corrupt: nothing is approved

    def _peek(self) -> dict[str, dict]:
        """An unlocked read for pollers. A file still busy after read_file's retries reads as "nothing
        decided yet", so the caller polls again. Writers use _load under the lock and never see this."""
        try:
            return self._load()
        except PermissionError:
            return {}

    def _save(self, items: dict) -> None:
        # Keep only records that can still be decided or used. Expired and used ones can never be used again
        # (a used approval is on the audit chain, which the gateway reads, so putting it back in this file
        # does not revive it), and keeping them made every approved request reread and rewrite them all.
        now = self._clock()
        items = {k: r for k, r in items.items() if not r.get("consumed")
                 and now <= min(r.get("expires", math.inf), r["created"] + self._most_s) + _CLOCK_SKEW_S}
        replace_file(self.path, json.dumps(items, indent=1))

    def _locked(self):
        return locked(self.path.with_suffix(".lock"))


# -- plan approvals ---------------------------------------------------------------------------------
_PARAM = re.compile(r"\{[^{}/]+\}")
_BINDING_KEYS = frozenset({"plan", "version", "check", "label", "endpoints", "rules", "personas", "budget",
                           "ttl_s", "variations"})


def template_regex(template: str) -> re.Pattern[str]:
    """``/a/{id}/pay`` matches ``/a/BK-1/pay`` and nothing else: each ``{param}`` is exactly one non-empty
    path segment, every other character is literal, and the whole path must match."""
    parts = _PARAM.split(template)
    return re.compile("[^/]+".join(re.escape(p) for p in parts))


def amount_of(data: Any) -> float | None:
    """The money amount a request body carries: the first numeric field named ``*amount*`` (top level, then
    one level down), for the approval card. None when there is none."""
    if not isinstance(data, dict):
        return None
    nested = [v for v in data.values() if isinstance(v, dict)]
    for obj in (data, *nested):
        for k, v in obj.items():
            if "amount" in str(k).lower() and isinstance(v, int | float) and not isinstance(v, bool):
                return float(v)
    return None


def binding_digest(binding: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":"),
                                     default=str).encode()).hexdigest()


@dataclass(frozen=True)
class PlanUse:
    """One reserved request that asks to be covered by a plan approval."""

    plan: str
    rule: str
    method: str
    path: str
    persona: str
    has_query: bool = False


class PlanApprovals:
    """One human decision for the reserved requests of one check plan (``plan_approvals.json``).

    The binding is fixed when the gateway files the request: plan id and deploy version, the reserved rules,
    the method + path templates (each tied to its rule), the personas, a request budget and a lifetime.
    A person approves or denies it as a whole and cannot change it; nothing here can widen it afterwards
    (``approve`` takes no binding at all). ``use`` checks one request against the binding and spends one
    unit of the budget under the file lock, so processes sharing the file can never overspend it.
    The gateway adds what the file alone cannot prove (see ``Gateway._plan_facts``): the binding is the one
    it asked for, and the grant is on the audit chain.
    """

    def __init__(self, path: Path | str, wall_clock=time.time, audit: AuditLog | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock, self._audit = wall_clock, audit

    # -- agent-side (request / read / use / close) ----------------------------------------------
    def request(self, binding: dict[str, Any], actor: str,
                on_new: Callable[[dict], None] | None = None) -> dict:
        """File a pending plan approval, or return the live one with exactly this binding. ``on_new`` runs
        for a new record under the file lock, before the record is saved: nobody can decide on it until it
        has returned (the gateway puts the request on the audit chain there)."""
        if set(binding) != _BINDING_KEYS:
            raise ValueError(f"a plan binding has exactly {sorted(_BINDING_KEYS)}")
        digest = binding_digest(binding)
        with self._locked():
            items = self._load()
            for rec in items.values():
                if (rec["binding_sha256"] == digest and rec["status"] in ("pending", "approved")
                        and self._live(rec)):
                    return dict(rec)
            now = self._clock()
            rec = {"id": "pln-" + uuid.uuid4().hex[:8], "kind": "plan", "status": "pending",
                   "binding": binding, "binding_sha256": digest, "requested_by": actor, "created": now,
                   "expires": now + self._ttl(binding), "decided_by": None, "decided": None, "reason": "",
                   "used": 0}
            if on_new is not None:
                on_new(dict(rec))
            items[rec["id"]] = rec
            self._save(items)
            return dict(rec)

    def get(self, approval_id: str) -> dict | None:
        rec = self._peek().get(approval_id)
        return dict(rec) if rec else None

    def pending(self) -> list[dict]:
        return [r for r in self._peek().values() if r["status"] == "pending" and self._live(r)]

    def refusal(self, rec: dict | None, use: PlanUse, granted_at: float | None, used: int = 0) -> str:
        """Why ``rec`` does not cover ``use`` ("" when it does). ``granted_at`` is when the grant was made
        (the gateway reads it from the audit chain); ``used`` is a spend count known from elsewhere."""
        if rec is None:
            return "no such plan approval"
        b = rec["binding"]
        if rec["status"] != "approved":
            return f"plan approval is {rec['status']}"
        if granted_at is None:
            return "the grant of this plan approval is not on the audit chain"
        try:
            require_human(rec["decided_by"])
        except PermissionError:
            return "plan approval was not signed by a named human"
        now = self._clock()
        if not granted_at - _CLOCK_SKEW_S <= now <= granted_at + self._ttl(b):
            return "plan approval expired"
        if use.plan != b["plan"]:
            return f"plan approval is for {b['plan']}, not {use.plan or 'no plan'}"
        if use.has_query:
            return "a request with a query string is not covered by a plan approval"
        if use.rule not in b["rules"]:
            return f"rule {use.rule} is not in the plan approval"
        if not any(e["method"] == use.method and e["rule"] == use.rule
                   and template_regex(e["template"]).fullmatch(use.path) for e in b["endpoints"]):
            return f"{use.method} {use.path} matches no approved method and path template"
        if use.persona not in b["personas"]:
            return f"persona {use.persona or 'none'} is not in the plan approval"
        if max(rec["used"], used) >= b["budget"]:
            return f"plan approval budget of {b['budget']} reserved requests is spent"
        return ""

    def use(self, approval_id: str, use: PlanUse, granted_at: float | None, used: int = 0,
            digest: str | None = None) -> dict | None:
        """Check ``use`` and spend one unit of the budget in one locked step. Returns the updated record,
        or None when it is not covered (then a single-request approval is needed)."""
        with self._locked():
            items = self._load()
            rec = items.get(approval_id)
            if rec is None or (digest is not None and binding_digest(rec["binding"]) != digest):
                return None
            if self.refusal(rec, use, granted_at, used):
                return None
            rec["used"] = max(rec["used"], used) + 1
            self._save(items)
            return dict(rec)

    def close(self, approval_id: str) -> dict | None:
        """End a plan approval early (its check finished). This only ever narrows: a closed approval is
        never usable again, and nothing reopens it."""
        with self._locked():
            items = self._load()
            rec = items.pop(approval_id, None)
            if rec is not None:
                self._save(items)
            return rec

    # -- human-side (approve / deny): never called from agent code -------------------------------
    def approve(self, approval_id: str, approver: str) -> dict:
        return self._decide(approval_id, approver, "approved", "")

    def deny(self, approval_id: str, approver: str, reason: str = "") -> dict:
        return self._decide(approval_id, approver, "denied", reason)

    def _decide(self, approval_id: str, approver: str, status: str, reason: str) -> dict:
        approver = require_human(approver)
        with self._locked():
            items = self._load()
            rec = items.get(approval_id)
            if rec is None or rec["status"] != "pending" or not self._live(rec):
                raise KeyError(f"no live pending plan approval {approval_id}")
            if binding_digest(rec["binding"]) != rec["binding_sha256"]:
                raise KeyError(f"plan approval {approval_id} was changed after it was requested")
            rec.update(status=status, decided_by=approver, decided=self._clock(), reason=reason)
            b = rec["binding"]
            (self._audit or AuditLog(self.path.parent / "audit.jsonl")).append(
                "human_decision", action="approve_plan" if status == "approved" else "deny_plan",
                approval_id=approval_id, by=approver, plan=b["plan"], version=b["version"],
                binding_sha256=rec["binding_sha256"], rules=b["rules"],
                endpoints=[f"{e['method']} {e['template']}" for e in b["endpoints"]],
                personas=b["personas"], budget=b["budget"], ttl_s=self._ttl(b), reason=reason)
            self._save(items)
            return dict(rec)

    # -- storage ---------------------------------------------------------------------------------
    @staticmethod
    def _ttl(binding: dict) -> float:
        try:
            ttl = float(binding.get("ttl_s", 0))
        except (TypeError, ValueError):
            return 0.0
        return max(0.0, min(ttl, ceiling.PLAN_APPROVAL_MAX_TTL_S))

    def _live(self, rec: dict) -> bool:
        """Pending: can still be decided. Approved: inside its lifetime, counted from the decision."""
        start = rec["decided"] if rec["status"] == "approved" and rec.get("decided") else rec["created"]
        return start - _CLOCK_SKEW_S <= self._clock() <= start + self._ttl(rec["binding"])

    def _load(self) -> dict[str, dict]:
        try:
            return json.loads(read_file(self.path))
        except (FileNotFoundError, ValueError):
            return {}

    def _peek(self) -> dict[str, dict]:
        try:
            return self._load()
        except PermissionError:
            return {}

    def _save(self, items: dict) -> None:
        # Keep what can still be decided, read (a denial) or used. Spent and expired records go; their
        # history is on the audit chain, which the gateway reads, so putting them back revives nothing.
        now = self._clock()
        keep = {}
        for k, r in items.items():
            start = r["decided"] if r["status"] == "approved" and r.get("decided") else r["created"]
            if now <= start + self._ttl(r["binding"]) + _CLOCK_SKEW_S and not (
                    r["status"] == "approved" and r["used"] >= r["binding"].get("budget", 0)):
                keep[k] = r
        replace_file(self.path, json.dumps(keep, indent=1))

    def _locked(self):
        return locked(self.path.with_suffix(".lock"))


def describe(rec: dict) -> list[str]:
    """What a person approves, one line each: shared by the CLI and the control room's API."""
    if rec.get("kind") == "plan":
        b = rec["binding"]
        lines = [f"{rec['id']}  PLAN {b['plan']} on {b['version']}  ({b['check']}: {b['label']})",
                 f"    up to {b['budget']} reserved requests within {int(PlanApprovals._ttl(b) // 60)} min "
                 f"of approval; rules {', '.join(b['rules'])}",
                 f"    personas: {', '.join(b['personas'])}"]
        for e in b["endpoints"]:
            amount = f"  amount {e['amount']}" if e.get("amount") is not None else ""
            lines.append(f"    {e['method']} {e['template']}  [{e['rule']}]{amount}  "
                         f"example body {json.dumps(e.get('example_body'))[:160]}")
        lines += [f"    variation: {v}" for v in b.get("variations", [])]
        return lines
    amount = f"  amount {rec['amount']}" if rec.get("amount") is not None else ""
    return [f"{rec['id']}  {rec['rule']:<18} {rec['method']} {rec.get('path') or rec['url']}  "
            f"as {rec.get('persona') or rec.get('actor')}{amount}  ({rec['purpose']})",
            f"    body: {rec.get('body') or '(none)'}"]


def main(argv: list[str] | None = None) -> int:
    """CLI for the human operator: list | approve ID --by NAME | deny ID --by NAME [--out DIR].
    IDs starting ``pln-`` are plan approvals (one decision for one check plan), ``apr-`` single requests."""
    args = list(sys.argv[1:] if argv is None else argv)
    out = Path(args[args.index("--out") + 1]) if "--out" in args else Path("out")
    by = args[args.index("--by") + 1] if "--by" in args else ""
    queue, plans = ApprovalQueue(out / "approvals.json"), PlanApprovals(out / "plan_approvals.json")
    cmd = args[0] if args else "list"
    if cmd == "list":
        for r in plans.pending() + queue.pending():
            print("\n".join(describe(r)))
    elif cmd in ("approve", "deny") and len(args) > 1:
        store = plans if args[1].startswith("pln-") else queue
        try:
            rec = (store.approve(args[1], by) if cmd == "approve" else store.deny(args[1], by))
        except (KeyError, PermissionError) as exc:
            print(f"not done: {exc}")
            return 2
        print(f"{rec['id']}: {rec['status']} by {rec['decided_by']}")
    else:
        print(main.__doc__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
