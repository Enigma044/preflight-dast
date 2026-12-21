# API inventory: zombie, shadow and unproven endpoints

On every deploy Preflight writes `out/inventory.json` and `out/inventory.md`, one row per endpoint, and
`out/openapi.json`, the OpenAPI document it infers. The code is in `preflight/inventory/` and
`preflight/orchestrator/inventory.py`; the thresholds and budgets are in `preflight/inventory/inventory.yaml`
(hash-checked like the other decision files). Every input is a synthetic fixture of the local target, never
real telemetry.

## Four facts, then a label

Each route gets four separate facts, each with its sources, dates and a confidence:

| Fact | Sources |
|---|---|
| documented | a supplied OpenAPI document (`inputs.documented_spec`, high), or the current front-end bundle or recorded journeys (medium) |
| deployed | the deployed route manifest (`inputs.routes`), the gateway route config (`inputs.gateway_routes`), a probe that got an answer |
| observed | access logs and recorded journeys, with Preflight's own requests left out (log source `preflight` or its User-Agent) |
| active | legitimate traffic in the last `active_days` (30) |

Labels are conservative. **A missing log row is never proof on its own**:

- `active` / `shadow`: recent legitimate traffic, documented or not;
- `new`: added since the previous front-end bundle or recently to the gateway, no traffic yet;
- `zombie`: not documented, seen before, and silent through a **complete** log window;
- `candidate_zombie`: silent, but the logs cannot prove it (window incomplete, route not in the export), or
  still documented. A person confirms with the owner;
- `unknown`: no longer deployed, or never seen and the logs cannot tell.

A window is complete when the log export declares what it covers (`inputs.log_export`: dates, sampling rate,
path prefixes), rows exist on at least 95% of its days, no gap is over 2 days, nothing was sampled away and
at most 1% of lines are unreadable. The report shows this assessment for every route.

## Each row

label and reason; the four facts; last real traffic; the observation window and whether it is complete;
anonymous reachability (from the OPTIONS and anonymous GET introspection already sends, or the probe; a POST
is never sent to find out); the sensitive fields it returns, classified with the shared
`execution/sensitive_fields.yaml`; the current version it belongs to (`/api/v0/bookings/{id}` and
`/api/v1/bookings/{id}`) and what differs (login, extra fields, checks run on one version and not the other,
findings); the owner, from the service inventory or the ownership rules; and a rule-based recommendation
(decommission, restrict, bring up to date, confirm with the owner, keep) with its reason.

INV-17 runs the current version's anonymous-read rule on the old version (see `specs/invariants.md`).

## Discovery the inventory adds

- **Hidden-path probing** (`recon/probe.py`): candidates come only from known routes: other versions
  (`v0 v1 v2`) of a versioned read, a version after an unversioned route, and naming patterns (`old internal
  test beta debug admin`) in place of the version. Ranked (a version already seen elsewhere first), capped at
  40 candidates and 24 GET requests with no credentials, through the gateway, never on a forbidden path. A
  route exists when its answer differs from the soft-404 baseline of the same first segment; a 405 names the
  methods it allows. Runs on the deploys `knowledge.yaml` names for active discovery, after the checks.
- **Old bundles and mobile builds** (`inventory/bundles.py`, `out/bundles.json`): every bundle seen is kept
  with its routes (never its text). Routes an older bundle calls and the current one does not are reported.
  The target serves a decommissioned Android build at `/static/mobile/waypoint-android-1.4.0.js`.
- **Gateway route config and route manifest**: routes nobody calls still count as deployed.
- **DNS and certificate history** (`inputs.host_history`): snapshots diffed over time. A host that does not
  point at the address under test is reported as "found, not tested: needs a human to add to scope"
  (`partners-old.waypoint.test` in the fixture). Scope stays the policy file.
- **Public archives**: see below.

The target's Python source is never read for discovery: it holds the `vulnerable()` switches, so reading it
would hand the agent the answers.

## Decisions

**Wayback and other public archives are an offline fixture** (`inputs.archive`, a capture list in the
Wayback CDX shape). Preflight's single-egress rule lets only `safety/gateway.py` open connections, and the
gateway's ceiling allows the local target only, so calling `web.archive.org` is impossible by design. A
person exports the capture list and Preflight reads the file. Old bundles the list names on a host under test
are then fetched from the target itself (at most 3), through the gateway; captures on other hosts are listed
and never touched.

**Browser crawl per role**: Preflight keeps its JS-bundle and HAR crawl, and does not drive a browser,
because a browser opens its own connections and would bypass the gateway. `tools/record_har.py`, outside
`preflight/`, is an optional script a person runs before a test: it drives a headless browser per role
against a loopback target only, runs the bundle's own read-only calls, and writes one HAR per account to use
as `inputs.har`. Playwright is not a dependency; the egress guard fails the build if `preflight/` imports a
browser library.

**The supplied OpenAPI stays apart from the inferred one.** A document given as input only feeds the
"documented" fact. `out/openapi.json` is marked `info.x-preflight.inferred: true`, names the input it was
compared with, and carries per operation: parameters, request body, response fields with their JSON types,
`security` (`[]` when an anonymous GET was answered, bearer when a login is needed) and `x-preflight` (label,
reason, facts, owner, recommendation, current version, sources). Harness routes and static assets are left
out. Tests validate it with `openapi-spec-validator`.
