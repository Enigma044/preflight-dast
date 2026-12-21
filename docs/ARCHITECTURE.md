# Architecture

See the diagrams in the README. Components and where they live:

| Component | Module | Status |
|---|---|---|
| Target app (2 tenants, 3 roles, vulnerable/fixed deploys) | `target/` | done |
| Ground truth (20 issues, 9 classes) | `seeds/` (defender-only) | done |
| Safety gateway, approvals, kill switch, audit | `preflight/safety/` | done |
| Change watcher and signals | `preflight/orchestrator/watcher.py`, `signals.py`, `hooks.py`, `events.py` | done: version, bundle API calls, signed CI webhook, access-log routes, 5xx spikes, new hosts |
| Recon + inventory + OpenAPI | `preflight/recon/`, `preflight/inventory/` | done: bundle (regex), HAR, logs |
| Knowledge graph (roles, tenants, params, workflows, invariants, deploys) | `preflight/knowledge/`, `preflight/recon/crawler.py`, `introspect.py`, `router_dump.py` | done: see `KNOWLEDGE_GRAPH.md` |
| Invariant proposal + validation + rulebook | `preflight/discovery/`, `preflight/llm/` | done: recorded replay |
| Planner (one plan per confirmed invariant) | `preflight/planning/` | done |
| Flow replay, 8 property checks, verifier | `preflight/execution/` | done |
| Triage, tickets, retest | `preflight/triage/`, `preflight/reporting/` | done |
| Orchestrator state machine | `preflight/orchestrator/machine.py` | done |
| Control room | `preflight/ui/` | done (minimal) |
| Demo runner, benchmark scorer | `demo/`, `bench/` | done |

## Data flow

`ApiMap` (recon) -> LLM proposes `InvariantCandidate`s -> validated against `CATALOGUE` and the map ->
`Rulebook` (human confirms) -> `CheckPlan`s -> `Flow` replays the recorded journey to the needed state ->
a check runs the normal flow + one variation via `ApiClient` -> `verify()` needs 2 violations and a
passing control -> `triage()` -> `TicketStore` -> after the next deploy `retest_tickets()`.

## Findings: outcomes, identity and lifecycle

- **Verifier outcomes** (`preflight/execution/verifier.py`): `confirmed` (violated in both trials, the same
  way, with a passing control), `rejected` (the invariant held), `inconclusive` (a failed control, a trial
  that did not repeat, a failed exchange), `blocked_by_policy` (approval denied or not decided, out of
  scope, policy refused, kill switch) and `error` (a bug in the check). Only `confirmed` files a ticket.
- **Identity** (`preflight/triage/triage.py`): one finding per independent cause (INV-08 proves two:
  `role-fields`, S15, and `internal-route`, S17). The root-cause key is `kind|owner team|cause`, where the
  cause is the one the check names, or `METHOD endpoint`. Deploys, labels and ids are not part of it, so a
  repeat is the same ticket and one cause on several endpoints is one ticket that lists "also affects".
- **Owner**: an ownership rule first (confidence high), then the service inventory (medium), then the
  default team (low). The rules come first because the fixture's API service owns all of `/api/v1`.
- **Severity, confidence, scope** are separate fields. Severity is a base level per kind plus modifiers
  (money per attempt, secrets or PII, anonymous reach, zombie or shadow route), each with its reason.
- **Lifecycle** (`preflight/reporting/tickets.py`): New -> Needs Review (high, critical) -> Confirmed ->
  Ticketed -> Fix Deployed -> Retesting -> Resolved, plus Rejected and Accepted Risk (a named human, through
  `preflight/ui/decisions.py`, on the audit chain) and Reopened (a regression). The loop never waits for a
  review. A retest runs each plan once for all its tickets and judges each cause on its own; it records
  time to fix and time to retest.
- **Past findings** (`inputs.past_findings`): a repeat of an earlier finding is marked as a regression (it
  was fixed) or as already known.

## Continuous run

The orchestrator watches until stopped (Ctrl-C, SIGTERM or `stop()`). Each change starts one cycle:
map and diff against the last accepted inventory, propose, confirm what is new, then test in this
order: checks on added or changed endpoints (money, then personal data, then privilege, with
release-note hints and 5xx spikes first), retests of open tickets, then a regression sweep. A finding
on a Resolved ticket reopens it.

| Signal | Source (all local or already fetched) | Effect |
|---|---|---|
| New version | `GET /_version` through the gateway | cycle |
| Bundle | API calls parsed from the bundle | cycle when calls are added or removed; a text-only change is recorded, not tested |
| CI/CD webhook | `POST /api/hooks/deploy`, HMAC-SHA256 with `PREFLIGHT_HOOK_SECRET` (off without it), 16 KiB, 5-minute replay window | wakes the watcher at once; `changed_areas` order the checks |
| Access log | new lines of `inputs.logs_90d` | a templated route the inventory lacks starts a cycle |
| Error log | `inputs.error_log` (optional, JSON lines) | 3+ 5xx on an endpoint move its checks first |
| DNS / certificates | `inputs.service_inventory` | a new host is flagged for a person, never tested: scope stays the policy file |

Every signal is stored in `out/events.json` as queued, processing, processed or superseded (an older
version that arrived after a newer one went live). A repeat delivery of a `deploy_id` is dropped and
counted. An event never authorises traffic.

**Restart.** `out/orchestrator.json` is written when a cycle finishes. Started again on the same
`out/`, the run reloads tickets, rulebook, graph, timeline and events: a finished deploy is not checked
or asked about again, and one cut off part-way is redone.

**Metrics.** `metrics.json` has, per deploy, seconds from the deploy to detection, to the first finding,
and to the first finding on a changed endpoint, and from the first signal to inventory ready, checks
selected, first check and verified finding, plus the queue delay. `latency` gives median and p95.

## Target app

`POST /_deploy` (header `X-Deploy-Token`) switches the build: `{"version", "mode": "vulnerable" |
"fixed", "patched": ["S01"], "reset": false, "features": ["booking_documents"]}`. Features:
`booking_documents` (new endpoint with bug S29, in the bundle), `booking_documents_api` (the same
endpoint for the mobile app only: just traffic shows it), `ui_banner` (bundle text, no API change). `GET /_version` returns only the version, never the mode.

## Config over code

Scope, limits and reserved actions (`preflight/safety/*.yaml`), severity and owners
(`preflight/triage/*.yaml`), sensitive-field rules (`preflight/execution/sensitive_fields.yaml`),
fixes (`preflight/reporting/fixes.yaml`), LLM routing (`preflight/llm/llm.yaml`).

Owners: _(fill in per module before the finals: each member must be able to explain theirs)_
