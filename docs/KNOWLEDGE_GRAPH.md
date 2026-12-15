# Application knowledge graph

Preflight builds a graph of the application from evidence, with no specification, and keeps it across
deployments in `out/knowledge_graph.json`. It answers "who can call what, with which parameters, as
part of which business workflow, and which invariants apply there", and "what did this deploy change".

The graph is information, not a verdict. Findings still need a passing control and two reproductions
(see the README). Invariant links in the graph are candidates for people to confirm.

## Sources

| Source | Module | Requests | What it adds |
|---|---|---|---|
| Front-end bundle | `recon/js_parser.py` | 2 GETs | endpoints the UI advertises, body field names |
| Recorded journeys (HAR) | `recon/har_parser.py` | none | endpoints, roles, tenants, parameter values, workflow order |
| Access logs, 30 and 90 days | `recon/logs.py` | none | live traffic, ids, active / zombie / shadow labels |
| Role crawl | `recon/crawler.py` | GET only | per role: reads allowed (2xx) and refused (401/403), response field names |
| Runtime introspection | `recon/introspect.py` | OPTIONS, anonymous GET | allowed methods from `Allow`, which reads need a login, a soft-404 baseline |
| Router dump of the deploy | `recon/router_dump.py` | none | routes the deployed router declares, including ones nobody calls |
| DNS, certificate and service fixture | `knowledge/inventory.py` | none | service, owner, DNS name and certificate behind each endpoint |

The role crawl logs in as each configured persona (one per role in each tenant) and walks the reads
the bundle exports. It fills an id only with ids from that persona's own responses, so it never
tries another tenant's data; that is the checks' job. The target is a single-page app, so this is a
crawl of its screens' calls, not a headless browser.

Introspection skips every path the gateway's ceiling forbids (`/_deploy`, `/_fixtures`), and sends
an anonymous GET only with an id already seen in traffic.

The router dump and the inventory are optional inputs (`inputs.routes`, `inputs.service_inventory` in
the run config). Both are untrusted files: size-capped and strictly validated. Every inventory name
must sit under a reserved test domain and every address must be loopback or private. Nothing is
resolved or fetched.

## Model

Nodes: `endpoint`, `parameter`, `role`, `tenant`, `persona`, `auth`, `workflow`, `step`, `invariant`,
`deployment`, `service`, `dns`, `certificate`.

Edges:

| Edge | Meaning |
|---|---|
| endpoint `has_param` parameter | path, query or body parameter, with type and a `sensitive` flag |
| endpoint `requires` auth | `session`, `none` or `unknown`, with how it was learned |
| role `can_call` / `denied` endpoint | from the recorded journeys and the role crawl |
| persona `has_role` role, persona `member_of` tenant, tenant `uses` endpoint | who is who |
| workflow `has_step` step, step `maps_to` endpoint, step `next` step | business workflows in order |
| invariant `applies_to` endpoint | `basis: rule` from `knowledge.yaml`, `confirmed` when a person confirmed it |
| endpoint `introduced_in` deployment | the deploy where it first appeared |
| endpoint `served_by` service, dns `points_to` service, certificate `covers` dns | where it runs |

"Undocumented" means not advertised to clients: absent from the bundle and the recorded journeys.
No spec exists, so that is the closest honest definition. `declared_only` marks routes known only from
the router dump or introspection.

## Workflows

`preflight/knowledge/knowledge.yaml` lists the workflows and maps each step to endpoints by method and
templated path. For each consecutive pair, the graph records whether the recorded journeys show that
order, and which values flowed between them:

```
search --offer_id--> hold --hold_id--> book --id -> booking_id--> pay --same booking_id--> cancel
       --same booking_id--> refund
```

Password reset (request, confirm) and email change (step-up, change, confirm) are mapped the same way.
Their tokens travel by mail, so no data flow is recorded between those steps.

## Across deployments

Each deploy builds a fresh graph and merges it into the stored one:

- an endpoint keeps the version it first appeared in, and records the current one as last seen;
- an endpoint that disappears stays, with `present: false` and `removed_in`;
- each deployment entry lists the endpoints added, removed and changed (parameters, allowed methods,
  login requirement), plus a shape hash per endpoint;
- re-running the same version replaces its entry, so a rerun is idempotent;
- role-crawl and introspection evidence from an earlier deploy is carried forward for an endpoint whose
  parameters did not change, and is marked `active_evidence_from`.

The passive sources run on every deploy before proposals. The active ones run after the checks so that
time-to-first-proof is unchanged, on the deploys `discovery.active_on` names (default: the first).
A damaged graph file starts a fresh history, with a note, and never stops the run.

## Safety

- Every request goes through `Gateway.send`; the crawl uses GET after login, introspection uses
  OPTIONS and GET. Budgets in `knowledge.yaml` are hard caps, and their upper bounds are in code.
- `knowledge.yaml` is integrity-hashed with the other decision files.
- The graph holds names, types, statuses and non-sensitive ids. Body values, passwords, tokens,
  cookies and persona emails never enter it; tests check the saved file for them.

## Limits

- Introspection relies on the framework answering `OPTIONS` with `Allow`. Many do, not all.
- The crawl walks what the bundle exports; a screen reached only by client-side logic the regex parser
  misses is not crawled.
- Workflow steps are matched by path patterns that a person writes; an unusual route name needs a new
  pattern.
- Invariant links are rule-based candidates. They are not yet passed to the proposer.
