"""The orchestrator: a deterministic state machine that drives one release-safety run.

IDLE -> DETECTING -> MAPPING -> PROPOSING -> AWAITING_CONFIRM -> PLANNING -> CHECKING
     -> REPORTING -> MONITORING -> (new deploy) DETECTING -> MAPPING -> RETESTING -> DONE
PAUSED_SAFETY is entered from anywhere when the kill switch is engaged or a policy file is
tampered with; the run stops until a human releases the switch and restarts it.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from preflight.discovery.invariant_schema import CheckPlan, base_id
from preflight.discovery.invariants import propose_invariants
from preflight.discovery.rulebook import Rulebook
from preflight.discovery.rules import propose_from_graph
from preflight.execution.client import APPROVAL_POLL_S, ApiClient, DeployPending, Inconclusive
from preflight.execution.flow import Flow
from preflight.execution.oracle import CheckContext
from preflight.execution.personas import PersonaPool
from preflight.execution.registry import check_for
from preflight.execution.verifier import verify
from preflight.knowledge.graph import KnowledgeGraph
from preflight.knowledge.inventory import InventoryError, load_inventory
from preflight.llm import LLMClient, load_llm_config
from preflight.planning.explain import explain
from preflight.planning.planner import plan_checks
from preflight.recon.har_parser import load_steps
from preflight.reporting.retest import retest_tickets
from preflight.reporting.tickets import TicketStore
from preflight.safety.files import replace_file
from preflight.safety.gateway import Gateway
from preflight.safety.killswitch import KillSwitchEngaged
from preflight.safety.summary import SafetyCounters
from preflight.triage.triage import load_past, triage

from . import watcher
from .config import Config
from .events import EventLog
from .inventory import InventoryKeeper
from .knowledge import KnowledgeKeeper
from .pipeline import Recon, build_map
from .signals import LogTail, error_spikes, hosts, known_endpoints, new_routes
from .state import RunState


class Orchestrator:
    def __init__(self, cfg: Config, gateway: Gateway, llm: LLMClient):
        self.cfg, self.gw, self.llm = cfg, gateway, llm
        self.rs = RunState(cfg.out_dir / "state.json")
        self.client = ApiClient(gateway, cfg.base_url, cfg.approval_wait_s, on_wait=self._on_wait,
                                plan_approvals=cfg.plan_approvals)
        self.rulebook = Rulebook(cfg.out_dir / "rulebook.json")
        self.tickets = TicketStore(cfg.out_dir, environment=cfg.base_url)
        self.knowledge = KnowledgeKeeper(cfg, self.client)
        self.inventory = InventoryKeeper(cfg, self.client)
        self.safety = SafetyCounters(gateway)
        self.plans: dict[str, CheckPlan] = {}
        self.recon: Recon | None = None
        self.graph: KnowledgeGraph | None = None
        self.rule_skips: list[dict[str, str]] = []  # rule matches not turned into checks, and why
        self.unplanned: list[str] = []
        self.ctx: CheckContext | None = None
        self.personas = PersonaPool(cfg.personas)  # one pool for the run: a set-aside persona stays aside
        self.snapshot: watcher.Snapshot | None = None
        self.t_detect = time.time()
        self.first_proof_s: float | None = None  # seconds from deploy detection to first proof
        self.sweeps: dict[str, list[str]] = {}  # version -> checks with a finding in its regression sweep
        self.ran: set[str] = set()  # signatures of plans already verified once
        self.cycles = 0
        self._stop = threading.Event()
        self._stop_reason = "stopped by the operator"
        self.events = EventLog(cfg.out_dir / "events.json")
        self.processed: watcher.Snapshot | None = None  # the last deploy whose cycle finished
        self.hints: list[str] = []  # changed areas named by this deploy's events (release notes)
        self.asked = 0  # proposals of this deploy that a person has to decide
        # the 90-day log is the one whose routes the map turns into endpoints
        self.access, self.errors = LogTail(cfg.logs_90d), LogTail(cfg.error_log)
        self._trigger = ""  # why the current cycle runs, when no new version started it
        self._moved: set[tuple[str, str]] = set()  # (method, endpoint) added or changed by this deploy
        self.triggers: list[str] = []  # signals besides the version that start the next cycle
        self.hot: list[str] = []  # endpoints with a 5xx spike since the last cycle: checked first
        self.known_hosts: set[str] | None = None  # hosts in the DNS/certificate fixture
        self._inv_mtime: float | None = None
        self._services: Any = None  # the service inventory last read: names a finding's owning service
        self.past = self._past_findings()
        self.checkpoint = cfg.out_dir / "orchestrator.json"
        self.checks: dict[str, Any] = {}
        self.milestones: dict[str, dict[str, float]] = {}  # version -> milestone -> wall-clock time
        self._yield_check: tuple[float | None, float] = (None, 0.0)  # events mtime, last version poll
        self.state = "IDLE"
        self._restore()

    # -- bookkeeping ----------------------------------------------------------------------------
    def _to(self, state: str, msg: str) -> None:
        self.state = state
        self.rs.event(state, msg)
        self._publish()

    def _mark(self, name: str, ts: float | None = None) -> None:
        """Record the first time a milestone is reached for the current deploy (for metrics.json)."""
        assert self.snapshot is not None
        self.milestones.setdefault(self.snapshot.version, {}).setdefault(name, ts or time.time())
        self.rs.set(milestones=self.milestones)

    def _on_wait(self, approval_id: str, label: str) -> None:
        self.rs.set(waiting_approval={"id": approval_id, "label": label})
        self.rs.event(self.state, f"waiting for a human to approve {approval_id}: {label}")

    def safety_summary(self) -> dict[str, Any]:
        """Counters for the safety panel, recomputed from the audit log (not trusted state)."""
        return self.safety.summary()

    def _publish(self) -> None:
        tickets = self.tickets.all()
        first = self.first_proof_s
        self.rs.set(
            version=self.snapshot.version if self.snapshot else None,
            inventory=[vars(x) for x in self.recon.labels] if self.recon else [],
            checks=self.checks, safety=self.safety_summary(),
            tickets=[{k: t.get(k) for k in ("id", "invariant_id", "title", "status", "severity", "owner",
                                            "impact", "endpoint", "method", "seconds_deploy_to_proof",
                                            "confidence", "review", "cause", "known")}
                     for t in tickets],
            scoreboard={"findings": len(tickets),
                        "resolved": sum(1 for t in tickets if t["status"] == "Resolved"),
                        "checks_run": len(self.checks), "sweep_findings": self.sweeps,
                        "deploy_to_first_proof_s": first},
        )

    # -- the run ----------------------------------------------------------------------------------
    def stop(self, reason: str = "stopped by the operator") -> None:
        """End the run at the next safe point: while waiting for a deploy, or after the current cycle."""
        self._stop_reason = reason
        self._stop.set()

    def run(self) -> str:
        """Process every deploy until stopped. Returns "stopped" (``stop()`` or Ctrl-C), "timeout" (no
        person confirmed the first deploy's invariants in time, or no deploy came within
        ``monitor_timeout_s`` when that is set) or "paused" (a safety stop that was not released)."""
        snap: watcher.Snapshot | None = None
        if self.gw.killswitch.is_engaged():
            # A stop made before this process started belongs to an earlier run: nothing is sent, and the
            # run starts again only after a named person has released it. (A stop during this run waits
            # here for the release instead: see _await_release.)
            self._to("PAUSED_SAFETY", f"the kill switch was already engaged at start "
                                      f"({self.gw.killswitch.reason() or 'no reason given'}); release it "
                                      "and start again")
            return "paused"
        try:
            while True:
                try:
                    live = snap or watcher.poll(self.client)
                    if (self.processed is not None and not live.changed_from(self.processed)
                            and not self.triggers):
                        self._to("MONITORING", f"{live.version} was already processed before the restart "
                                               "or pause; watching for the next deploy")
                    elif self._same_api(live):
                        self._skip_cosmetic(live)
                    else:
                        self._cycle(live)
                    self._to("MONITORING", "watching for the next deploy")
                    snap = self._wait_for_deploy()
                    if snap is None:
                        self._to("STOPPED", f"{self._stop_reason}; {self._ticket_summary()}")
                        return "stopped"
                except KillSwitchEngaged as exc:
                    if not self._await_release(str(exc)):
                        return "paused"
                    snap = None  # resume: look at what is deployed now and redo that deploy's cycle
        except TimeoutError as exc:
            self._to("STOPPED", f"stopped: {exc}; {self._ticket_summary()}")
            return "timeout"
        except KeyboardInterrupt:
            self._to("STOPPED", f"stopped with Ctrl-C; {self._ticket_summary()}")
            return "stopped"

    def _same_api(self, live: watcher.Snapshot) -> bool:
        """Only the bundle hash changed and the bundle calls exactly the same API: nothing to test."""
        old = self.processed
        return (old is not None and not self.triggers and live.version == old.version
                and live.bundle != old.bundle and bool(live.calls) and live.calls == old.calls)

    def _skip_cosmetic(self, live: watcher.Snapshot) -> None:
        self.events.add(deploy_id=f"bundle:{self.cycles}:{live.bundle}", version=live.version,
                        source="bundle")
        self.events.start(live.version)
        self.events.finish(live.version)
        self.processed = self.snapshot = live
        self._save_checkpoint()
        self._to("MONITORING", f"{live.version}: the bundle changed but makes the same {len(live.calls)} API "
                               "calls; nothing new to test")

    def _ticket_summary(self) -> str:
        left, total = len(self.tickets.open_tickets()), len(self.tickets.all())
        return f"{total - left} of {total} tickets resolved, {left} open"

    def _await_release(self, reason: str) -> bool:
        """Safety stop: wait for a named person to release the kill switch, then resume. A stop caused
        by tampering or a refused policy is not resumed: the gateway would trip again, so it needs a
        restart after a person has looked at it."""
        self._to("PAUSED_SAFETY", f"stopped by the safety layer: {reason}")
        self._publish()
        if "tampered" in reason or "policy refused" in reason:
            self._to("PAUSED_SAFETY", "an integrity stop is not resumed in this process; restart after "
                                      "review")
            return False
        self._to("PAUSED_SAFETY", "waiting for a named person to release the kill switch")
        while self.gw.killswitch.is_engaged():
            if self._stop.wait(0.2):
                return False
        self.gw.audit.append("agent_action", action="resume_after_safety_pause", reason=reason)
        self._to("DETECTING", "kill switch released; resuming with the deploy that is live now")
        return True

    def _context(self) -> CheckContext:
        assert self.recon is not None
        return CheckContext(self.client, Flow(self.client, load_steps(self.cfg.har)),
                            self.cfg.accounts, self.recon.amap.to_dict(),
                            version=self.snapshot.version if self.snapshot else "", personas=self.personas)

    def _cycle(self, snap: watcher.Snapshot) -> None:
        """One deploy: map and diff, propose, confirm, then test in priority order:
        1. checks that are new or whose endpoint was added or changed, riskiest first;
        2. retests of open tickets;
        3. a regression sweep of every other confirmed check."""
        old, first = self.snapshot, self.cycles == 0
        self.snapshot, self.t_detect = snap, time.time()
        self._mark("detected", self.t_detect)
        same = old is not None and old.version == snap.version
        triggers, self.triggers = self.triggers, []
        self._trigger = "; ".join(triggers)
        what = "; ".join(triggers) or f"deploy {'resumed' if same else 'detected'}"
        self._to("DETECTING", f"{what}: {old.version if old else 'none'} -> {snap.version} "
                              f"(bundle {'changed' if old and old.bundle != snap.bundle else snap.bundle})")
        if old and old.calls and snap.calls and old.calls != snap.calls:
            self._to("DETECTING", "the bundle's API calls changed: "
                                  f"added {sorted(snap.calls - old.calls) or 'none'}, "
                                  f"removed {sorted(old.calls - snap.calls) or 'none'}")
        # One event per cycle: a rollback to a version seen before is a new event, a cycle redone after a
        # restart is the same one.
        self.events.add(deploy_id=f"poll:{self.cycles + 1}:{snap.version}:{snap.bundle}",
                        version=snap.version, source="access_log" if triggers else "poll")
        mine = self.events.start(snap.version)
        # the first signal of this deploy (a webhook can come before the watcher sees it): queue delay
        self._mark("event", min([e["received"] for e in mine] + [self.t_detect]))
        self.hints = sorted({a for e in mine for a in e["changed_areas"]})
        if notes := [e for e in mine if e["source"] == "webhook"]:
            self._to("DETECTING", f"deploy event from CI/CD for {snap.version}: changed areas "
                                  f"{', '.join(self.hints) or 'not given'}")
            self.gw.audit.append("agent_action", action="deploy_event", version=snap.version,
                                 events=[e["id"] for e in notes], changed_areas=self.hints)
        self._check_hosts()
        self._map()
        self._mark("inventory_ready")
        self.hot = error_spikes(self.errors.rows())
        if self.hot:
            self._to("MAPPING", f"5xx spike since the last deploy on {', '.join(self.hot)}: checked first")
        self._propose()
        self._await_confirmation(strict=first)
        self._plan()
        last = self.graph.deployments[-1] if self.graph else {"added": [], "changed": []}
        moved = {tuple(n.removeprefix("endpoint:").split(" ", 1)) for n in last["added"] + last["changed"]}
        self._moved = moved
        fresh = sorted((p for p in self.plans.values()
                        if _signature(p) not in self.ran or (p.method, p.endpoint) in moved),
                       key=lambda p: _fresh_order(p, self.hints, self.hot))
        self._mark("checks_selected")
        done = self._run_checks(fresh, "new")
        done |= self._retest(skip=done)
        if self.cfg.post_fix_sweep and not first:
            rest = sorted((p for i, p in self.plans.items() if i not in done),
                          key=lambda p: (f"{p.method} {p.endpoint}" not in self.hot, p.invariant_id))
            self._run_checks(rest, "sweep")
        self._mark("checks_done")
        self._active_discovery()
        self._mark("cycle_done")
        self.cycles += 1
        self.events.finish(snap.version)
        self.processed = snap
        self._save_checkpoint()
        self._publish()

    # -- restart ------------------------------------------------------------------------------------
    def _save_checkpoint(self) -> None:
        """Written only when a cycle finishes, so a deploy interrupted part-way is never marked done."""
        assert self.processed is not None
        replace_file(self.checkpoint, json.dumps({
            "processed": {"version": self.processed.version, "bundle": self.processed.bundle,
                          "calls": sorted(self.processed.calls)},
            "hosts": sorted(self.known_hosts) if self.known_hosts is not None else None,
            "cycles": self.cycles, "ran": sorted(self.ran), "checks": self.checks, "sweeps": self.sweeps,
            "first_proof_s": self.first_proof_s, "milestones": self.milestones,
            "active_runs": self.knowledge.active_runs}, indent=1, default=str))

    def _restore(self) -> None:
        """Continue after a restart: tickets, rulebook and graph already live in out/; this brings back
        which deploy was processed last and what has run, so nothing is redone or asked again."""
        try:
            d = json.loads(self.checkpoint.read_text(encoding="utf-8"))
            p = d["processed"]
            self.processed = self.snapshot = watcher.Snapshot(str(p["version"]), str(p["bundle"]),
                                                              frozenset(p.get("calls", ())))
            self.known_hosts = set(d["hosts"]) if d.get("hosts") is not None else None
            self.graph = KnowledgeGraph.load(self.knowledge.path)  # the last accepted inventory
            self.cycles, self.ran = int(d["cycles"]), set(d["ran"])
            self.checks, self.sweeps = dict(d["checks"]), dict(d["sweeps"])
            self.first_proof_s, self.milestones = d.get("first_proof_s"), dict(d.get("milestones", {}))
            self.knowledge.active_runs = int(d.get("active_runs", 0))
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError) as exc:  # unreadable: start over, say so
            self.processed = self.snapshot = None
            self.rs.event("IDLE", f"could not resume from {self.checkpoint.name} ({exc}); starting over")
            return
        left = len(self.tickets.open_tickets())
        self.rs.event("IDLE", f"restarted: resuming after {self.processed.version} "
                              f"({self.cycles} deploys processed, {left} open tickets)")

    def _map(self) -> None:
        self._to("MAPPING", "building the API map from the bundle, recorded journeys and logs (no spec)")
        self.access.skip_to_end()  # the map reads the log up to here; the tail watches what comes after
        self.recon = build_map(self.cfg, self.client, self.inventory,
                               self.snapshot.version if self.snapshot else "",
                               self.snapshot.scripts if self.snapshot else ())
        counts: dict[str, int] = {}
        for lab in self.recon.labels:
            counts[lab.label] = counts.get(lab.label, 0) + 1
        self._to("MAPPING", f"mapped {len(self.recon.labels)} endpoints: {counts}")
        if self.recon.skipped:
            self._to("MAPPING", f"left out {len(self.recon.skipped)} malformed HAR entries, first: "
                                f"{self.recon.skipped[0]}")
        self._update_knowledge(active=False)
        self.ctx = self._context()

    def _propose(self) -> None:
        assert self.recon is not None
        self._to("PROPOSING", f"asking {self.llm.name} which catalogued invariants apply where")
        threshold = load_llm_config()["escalate_below_confidence"]
        amap = self.recon.amap.to_dict()
        proposal = propose_invariants(self.llm, amap, threshold)
        prov = self.llm.provenance("propose_invariants") if hasattr(self.llm, "provenance") else {}
        self.gw.audit.append("agent_action", action="propose_invariants", llm=self.llm.name,
                             prompt_version=proposal.prompt_version, provenance=prov,
                             accepted=[c.id for c in proposal.accepted],
                             rejected=len(proposal.rejected), low_confidence=proposal.low_confidence_ids)
        rules = propose_from_graph(self.graph, amap, proposal.accepted) if self.graph else None
        if rules is not None:
            proposal.accepted.extend(rules.accepted)
            self.rule_skips = rules.skipped
            self.gw.audit.append("agent_action", action="propose_from_rules",
                                 accepted=[c.id for c in rules.accepted], skipped=len(rules.skipped))
            self._to("PROPOSING", f"knowledge.yaml rules add {len(rules.accepted)} checks on other "
                                  f"endpoints; {len(rules.skipped)} rule matches left out (reasons in "
                                  "out/plan.json)")
        changed = [tuple(n.removeprefix("endpoint:").split(" ", 1))
                   for n in (self.graph.deployments[-1]["changed"] if self.graph else [])]
        carried = self.rulebook.propose(proposal, prov, changed)
        self.gw.audit.append("rulebook", **carried)
        # Counted from the proposal itself, not read back later: a quick person may already have
        # decided by the time the loop gets to the confirmation step, and that step must still show.
        self.asked = sum(carried[k] for k in ("new", "endpoint changed", "definition changed", "undecided"))
        if carried["carried"]:
            self._to("PROPOSING", f"{carried['carried']} earlier decisions carry over; "
                                  f"{len(self.rulebook.awaiting_confirmation())} proposals need a person")
        self.rs.set(llm={"client": self.llm.name, **prov}, invariants=self._invariant_rows())

    def _plan(self) -> None:
        confirmed = self.rulebook.confirmed()
        self._to("PLANNING", f"{len(confirmed)} confirmed invariants; one check plan each")
        planned = plan_checks(self.llm, confirmed)
        self.plans = {p.invariant_id: p for p in planned.plans}
        self.gw.audit.append("agent_action", action="plan_checks", llm=self.llm.name,
                             prompt_version=planned.prompt_version, plans=sorted(self.plans),
                             rejected=len(planned.rejected), unplanned=planned.unplanned)
        self.unplanned = planned.unplanned
        self._write_plan()

    def _invariant_rows(self) -> list[dict[str, Any]]:
        return [{**v["invariant"], "status": v["status"], "low_confidence": v["low_confidence"],
                 "decided_by": v["decided_by"], "active": v.get("active", True)}
                for v in self.rulebook.data()["items"].values()]

    def _update_knowledge(self, active: bool) -> None:
        assert self.recon is not None and self.snapshot is not None
        confirmed = [(base_id(c.id), c.method, c.endpoint) for c in self.rulebook.confirmed()]
        # The passive pass of a signal-started cycle is a new entry; the active pass then refines it.
        graph = self.knowledge.update(self.recon, self.snapshot.version, self.snapshot.bundle, confirmed,
                                      active, "" if active else self._trigger)
        last = graph.deployments[-1]
        self.gw.audit.append("knowledge_graph", version=last["version"],
                             active=active, nodes=len(graph.nodes), edges=len(graph.edges),
                             added=len(last["added"]), removed=len(last["removed"]),
                             changed=len(last["changed"]))
        self.graph = graph
        self.rs.set(knowledge=graph.summary())
        self._write_inventory()
        self._to("MAPPING", f"knowledge graph {'with role crawl and introspection ' if active else ''}"
                            f"for {last['version']}: {len(graph.nodes)} nodes, {len(graph.edges)} edges; "
                            f"{len(last['added'])} added, {len(last['removed'])} removed, "
                            f"{len(last['changed'])} changed since the last deploy")

    def _write_plan(self) -> None:
        """out/plan.json: every check selected or skipped on every endpoint, and why."""
        assert self.recon is not None and self.snapshot is not None
        report = explain(self.snapshot.version, self.recon.amap.to_dict(), self.graph,
                         self.rulebook.data()["items"], self.plans, self.unplanned, self.rule_skips)
        (self.cfg.out_dir / "plan.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
        self.rs.set(plan=report["summary"])

    def _active_discovery(self) -> None:
        """Read-only role crawl and route introspection, after the checks so proofs are not delayed. A new
        deploy is never kept waiting by it: between requests it checks for one and yields (see
        ``_deploy_pending``); the next deploy's discovery carries on from where it stopped."""
        if self.knowledge.active_due():
            self._to("MAPPING", "discovering per role: crawling as each persona and introspecting routes "
                                "(GET and OPTIONS only)")
            assert self.recon is not None and self.snapshot is not None
            self._to("MAPPING", "inventory discovery: probing guessed older versions and fetching the old "
                                "bundles the archive names (GET only, budgeted)")
            self._yield_check = (self.events.mtime(), 0.0)
            try:
                with self.client.yielding(self._deploy_pending):
                    self.inventory.active(self.recon.amap, self.snapshot.version)
                    self.recon.labels = self.inventory.classify(self.recon.amap)  # with what the probe found
                    self._update_knowledge(active=True)
            except DeployPending as stop:
                self.gw.audit.append("agent_action", action="discovery_paused", reason=str(stop))
                self._to("MAPPING", f"active discovery paused: {stop}; it carries on after that deploy's "
                                    "checks")
                self._write_inventory()
        else:
            self._write_inventory()  # the check verdicts of this deploy go into the report

    def _deploy_pending(self) -> str | None:
        """Asked before each discovery request: has a new deploy arrived? A deploy event (the webhook) says
        so for free; otherwise the version is polled, at most every half poll interval (one cheap GET)."""
        seen, polled = self._yield_check
        if self.events.mtime() != seen:
            return "a deploy event arrived"
        if time.monotonic() - polled < min(0.5, self.cfg.poll_s):
            return None
        self._yield_check = (seen, time.monotonic())
        try:
            live = watcher.version(self.client)
        except Inconclusive:
            return None  # cannot tell now: carry on and ask again later
        return f"deploy {live} detected" if self.snapshot and live != self.snapshot.version else None

    def _write_inventory(self) -> None:
        """out/inventory.json, out/inventory.md and out/openapi.json. Best effort: never ends the cycle."""
        if self.recon is None:
            return
        checks = []
        for iid, c in self.checks.items():
            plan = self.plans.get(iid)
            method = plan.method if plan else (iid.split("@", 1)[1].split(" ", 1)[0] if "@" in iid else "")
            checks.append({"id": iid, "kind": c["check"], "method": method, "endpoint": c["endpoint"],
                           "status": (c.get("latest") or c)["status"]})
        try:
            rep = self.inventory.write(self.recon.amap, self.graph, checks,
                                       self.snapshot.version if self.snapshot else "")
        except KillSwitchEngaged:
            raise
        except Exception as exc:  # noqa: BLE001 - the report is best effort
            self.rs.event(self.state, f"inventory report not written: {type(exc).__name__}: {exc}"[:300])
            return
        hosts = [h["host"] for h in rep["hosts"] if h["status"].startswith("found, not tested")]
        self.rs.set(inventory_summary={"labels": rep["summary"], "hosts_not_tested": hosts})

    def _await_confirmation(self, strict: bool) -> None:
        """Wait for a person to decide on the open proposals. On the first deploy nothing can run
        without them, so running out of time ends the run; later, the confirmed checks go ahead and the
        open proposals wait for the next deploy."""
        if not self.asked:
            return
        self._to("AWAITING_CONFIRM", "waiting for a human to confirm the proposed invariants")
        deadline = time.monotonic() + self.cfg.confirm_wait_s
        while self.rulebook.awaiting_confirmation():
            self.gw.killswitch.check()
            if time.monotonic() > deadline:
                if strict or not self.rulebook.confirmed():
                    raise TimeoutError("no human confirmed the invariants in time")
                self._to("AWAITING_CONFIRM", f"{len(self.rulebook.awaiting_confirmation())} proposals still "
                                             "wait for a person; going ahead with the confirmed checks")
                break
            time.sleep(APPROVAL_POLL_S)
        self.rs.set(invariants=self._invariant_rows())

    def _run_checks(self, plans: list[CheckPlan], phase: str) -> set[str]:
        """Verify each plan; file or update a ticket for each finding. ``phase`` is "new" (first run, or
        the endpoint changed) or "sweep" (regression sweep). Returns the instance ids that ran."""
        assert self.ctx is not None and self.snapshot is not None
        version = self.snapshot.version
        if phase == "sweep" and plans:
            self._to("RETESTING", f"regression sweep: {len(plans)} confirmed checks on {version}")
        found: list[str] = []
        for plan in plans:
            inv = plan.invariant_id
            if phase == "new":
                self._to("CHECKING", f"{inv} {plan.check}: normal flow + one controlled variation")
            self._mark("first_check")
            t0 = time.time()
            try:
                verdict = verify(self.ctx, plan)
            except KillSwitchEngaged as exc:  # shown as blocked until the cycle is redone after the release
                blocked = {"status": "blocked_by_policy", "reason": f"kill switch: {exc}"[:300], "trials": 0,
                           "seconds": round(time.time() - t0, 1), "version": version, "interrupted": True}
                if inv in self.checks:
                    self.checks[inv]["latest"] = blocked
                else:
                    self.checks[inv] = {"check": plan.check, "endpoint": plan.endpoint, **blocked}
                raise
            result = {"status": verdict.status, "reason": verdict.reason, "trials": verdict.trials,
                      "seconds": round(time.time() - t0, 1), "version": version}
            if inv in self.checks and not self.checks[inv].get("interrupted"):
                self.checks[inv].update(after_fix=verdict.status, latest=result)
            else:  # first run, or the first run was cut short by the kill switch
                self.checks[inv] = {"check": plan.check, "endpoint": plan.endpoint, **result}
            self.ran.add(_signature(plan))
            self.rs.set(waiting_approval=None)
            if verdict.finding:
                found.append(inv)
                if self.first_proof_s is None:
                    self.first_proof_s = round(time.time() - self.t_detect, 1)
                self._mark("first_finding")
                if (plan.method, plan.endpoint) in self._moved:
                    self._mark("first_finding_changed_endpoint")
                self._to("REPORTING", f"{inv}: violated twice with a passing control; filing a ticket")
                for tri in triage([verdict.finding], services=self._services, actors=self._actors(),
                                  labels=self._labels(), past=self.past):
                    self.tickets.file(tri, plan, version, time.time() - self.t_detect)
            if verdict.status in ("confirmed", "rejected"):
                self._settle(inv, verdict.finding.causes if verdict.finding else [], version)
        if phase == "sweep":
            self.sweeps[version] = found
            what = f"{len(found)} findings: {', '.join(found)}" if found else "nothing found"
            self._to("RETESTING", f"regression sweep on {version}: {what}")
        self._publish()
        return {p.invariant_id for p in plans}

    def _retest(self, skip: set[str]) -> set[str]:
        """Re-run the stored reproduction of every open ticket not already re-verified this cycle."""
        assert self.ctx is not None and self.snapshot is not None
        todo = [t for t in self.tickets.open_tickets() if t["invariant_id"] not in skip]
        if not todo:
            return set()
        self._to("RETESTING", f"re-running the stored reproduction for {len(todo)} open tickets")
        results = retest_tickets(self.ctx, self.tickets, [t["id"] for t in todo], self.snapshot.version,
                                 deployed_at=self.t_detect)
        for tid, result in results.items():
            self._to("RETESTING", f"{tid}: {result}")
        self._publish()
        return {t["invariant_id"] for t in todo}

    def _settle(self, inv: str, causes: list[str], version: str) -> None:
        """A check that ran in full this cycle settles the open tickets of its invariant: a ticket whose
        cause it no longer shows is resolved now (otherwise the retest would skip it, as the check ran)."""
        for t in self.tickets.open_tickets():
            if t["invariant_id"] == inv and t.get("cause", "") not in causes:
                self.tickets.record_retest(t["id"], version, "resolved", f"the check ran again on {version} "
                                           "and no longer shows this cause", self.t_detect)

    def _actors(self) -> dict[str, dict[str, str]]:
        return {a.name: {"tenant": a.tenant, "role": a.role} for a in self.cfg.accounts}

    def _labels(self) -> dict[str, str]:
        return {lab.endpoint: lab.label for lab in self.recon.labels} if self.recon else {}

    def _past_findings(self) -> list[dict[str, Any]]:
        if not self.cfg.past_findings:
            return []
        try:
            return load_past(self.cfg.past_findings)
        except ValueError as exc:  # a broken input is reported, not fatal: findings are then all new
            self.rs.event("IDLE", f"past findings not read: {exc}")
            return []

    def _wait_for_deploy(self) -> watcher.Snapshot | None:
        """The next deploy, or None once ``stop()`` is called. With ``monitor_timeout_s`` set, raises
        TimeoutError when no deploy comes in that time; 0 waits for ever."""
        limit = self.cfg.monitor_timeout_s
        deadline = time.monotonic() + limit if limit else None
        while not self._stop.is_set():
            self.gw.killswitch.check()
            snap = watcher.poll(self.client)
            # A poll reads the version and the bundle separately, so a deploy landing in between gives a
            # torn snapshot (old version, new bundle). Accept a change only when a second poll agrees.
            if snap.changed_from(self.snapshot) and watcher.poll(self.client) == snap:
                return snap
            if self.snapshot is not None and self._signals():
                return self.snapshot
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError(f"no new deploy within {limit:.0f} s")
            self._nap()
        return None

    def _signals(self) -> bool:
        """Local signals between polls. True when the access log shows a route the last accepted
        inventory does not have: something was deployed that the version and bundle did not show."""
        self._check_hosts()
        rows, known = self.access.rows(), known_endpoints(self.graph)
        if rows and known is not None and (new := new_routes(rows, known)):
            self.triggers.append(f"access log: new route {', '.join(new[:5])}")
            return True
        return False

    def _check_hosts(self) -> None:
        """A new host in the DNS/certificate fixture is flagged for a person, never tested: scope is the
        policy file, and only a person changes it."""
        path = self.cfg.service_inventory
        try:
            mtime = path.stat().st_mtime if path else None
        except OSError:
            return
        if mtime is None or mtime == self._inv_mtime:
            return
        self._inv_mtime = mtime
        try:
            self._services = load_inventory(path)
            names = hosts(self._services)
        except InventoryError as exc:
            self.rs.event(self.state, f"service inventory not read: {exc}")
            return
        if self.known_hosts is not None and (new := sorted(names - self.known_hosts)):
            self.gw.audit.append("agent_action", action="new_host_flagged", hosts=new, tested=False)
            self.rs.event(self.state, f"new host in the DNS/certificate inventory: {', '.join(new)}; "
                                      "flagged for a person, not in scope, not tested")
            self.rs.set(flagged_hosts=sorted(set(self.rs.data.get("flagged_hosts", [])) | set(new)))
        self.known_hosts = names

    def _nap(self) -> None:
        """Wait one poll interval, but wake at once when a deploy event (the webhook) arrives."""
        seen, until = self.events.mtime(), time.monotonic() + self.cfg.poll_s
        while time.monotonic() < until and not self._stop.is_set():
            if self.events.mtime() != seen:
                return
            self._stop.wait(min(0.05, self.cfg.poll_s))


_RISK_ORDER = {"money": 0, "state_change": 2, "read": 3}


def _priority(plan: CheckPlan) -> tuple[int, str]:
    """Business risk first: money, then exposed personal data, then privilege, then other reads."""
    spec = check_for(plan.check)
    rank = 1 if spec.vuln_class == "data_exposure" else _RISK_ORDER.get(spec.risk, 3)
    return rank, plan.invariant_id


def _fresh_order(plan: CheckPlan, areas: list[str], hot: list[str] = ()) -> tuple:
    """Order of a deploy's new checks: what its release notes named or what is failing with 5xx first,
    then by business risk."""
    return (not (_hinted(plan, areas) or f"{plan.method} {plan.endpoint}" in hot), *_priority(plan))


def _hinted(plan: CheckPlan, areas: list[str]) -> bool:
    """The release notes named a part of the API this check touches: every word of the area (``bookings``
    or ``bookings/documents``) is a whole word of the endpoint path; ``book`` does not hint ``/bookings``."""
    words = set(plan.endpoint.strip("/").split("/"))
    return any(parts and parts <= words for parts in ({w for w in a.split("/") if w} for a in areas))


def _signature(plan: CheckPlan) -> str:
    """A check counts as already run only with exactly this plan: changed parameters run it again."""
    return json.dumps(plan.model_dump(), sort_keys=True)
