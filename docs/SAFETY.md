# Safety

Everything the agent sends passes `Gateway.send` in `preflight/safety/gateway.py`.

## Order of checks (per request)

1. Kill switch (memory flag or `out/KILL`). A flag that cannot be read counts as engaged.
2. SHA-256 of every file that steers a decision (all YAML policies and `ceiling.py`) against the hash
   taken at start-up. A mismatch engages the kill switch; it stays engaged even if the file is restored.
3. Canonical URL. The URL is parsed once, strictly, and that one form is checked, approved, logged and
   sent. Anything two parsers could read differently is refused: credentials, non-ASCII characters,
   backslashes, encoded slashes, double encoding, dot or empty segments, `;` and fragments.
4. Destination: scheme, host, port, path and method must be inside the hard ceiling *and* `scope.yaml`.
   Hosts are matched as written, so `2130706433` or `localhost.evil.example` do not pass. `/_deploy` and
   `/_fixtures` are never allowed, even with an approval.
5. Header rules (no `Host`, method-override or request-smuggling headers) and size caps for URL, headers
   and body.
6. Idempotency key, if given: a key is transmitted at most once. See below.
7. Reserved actions (payment, cancellation, refund, role change, supplier callback): held until a human
   approves that exact request, or a plan approval a human granted covers it (see "Plan approvals").
   Matched on the decoded path, so `/%70ay` is held like `/pay`.
8. Concurrency slot, token bucket (default 5 rps, burst 10; waits above `max_wait_seconds` are refused)
   and health backoff (exponential on p90 latency or 5xx rate; 4xx never counts, because security tests
   expect them). All waits are sliced, so a kill during a wait stops the send.
9. Kill switch and policy hashes again, then the DNS check, then the approval is spent (or one unit of the
   plan approval's budget, under the same file lock every process uses).
10. Kill switch a last time, immediately before the bytes leave.
11. Send: no redirects, no proxies, no stored cookies, response capped in size and total time. The kill
    switch also aborts a response that is still arriving.
12. Audit the request and response; refusals are audited too.

## Hard ceiling

`preflight/safety/ceiling.py` fixes the most the agent can ever reach. `scope.yaml` can only select a
subset. A wider value, an unknown setting or a limit above its maximum stops the gateway from starting and
engages the kill switch.

| | Target | LLM channel |
|---|---|---|
| Host | `127.0.0.1`, `localhost`, Compose service `target` | `api.anthropic.com` |
| Scheme, port | http, 8000 (18000 to 18099 for test suites) | https, 443 |
| Methods, path | the usual seven, any path but `/_deploy` and `/_fixtures` | POST `/v1/messages` |
| Default in `scope.yaml` | loopback, port 8000 | nothing allowed |

Port 8001, the control room, is outside the ceiling on purpose: the agent cannot reach the page where a
human approves its requests.

DNS: loopback names never use it. `target` must resolve to a private address (10/8, 172.16/12, 192.168/16)
and the LLM host to a public one. The connection goes to the address that was checked, so a second lookup
cannot redirect it.

## Idempotency keys

`Gateway.send(..., idempotency_key=...)` makes retries safe. Repeating the same request returns the first
response from memory, a different request under the same key is refused, and after a failure with an unknown
outcome a state-changing request is not sent again. `ApiClient` uses one key per logical call. The key is
never put on the wire, because that could change how the target behaves in a double-submit test. Keys live in
memory for one run.

## Guards that fail the build

| Test | Fails when |
|---|---|
| `test_egress_guard.py` | any file in `preflight/` except `gateway.py` imports an HTTP, socket, process or LLM SDK library, starts a process, uses `eval`, `exec` or a dynamic import, or reaches around `send` into the gateway's internals or policy; or if the gateway sends from more than one place |
| `test_seed_isolation.py` | `preflight/` imports `seeds`, `target`, `bench`, `blind`, `demo` or `tests`, or code or policy names a path into the ground truth |
| `test_no_auto_approve.py` | agent code uses `approve`, `deny`, `human_release`, `confirm_invariants`, `confirm_low_confidence` or `reject_invariant` (only `approval.py`, `killswitch.py`, `rulebook.py` and `ui/` may), an auto-approve switch appears, a UI decision does not take a person's name, agent code writes a human decision or a plan approval event to the audit chain or names an approval file, or a plan approval can be widened (another persona, a bigger budget, a longer life, an edited binding) |
| `test_ceiling.py` | the ceiling values change, or a config can widen them |

Consequence of the strict egress rule: URL parsing helpers (`urllib.parse`) are also gateway-only.
Other modules that need URL parts should get them from the gateway or use plain string handling.

## Human operations

```
python -m preflight.safety.approval list                              # plan approvals and single requests
python -m preflight.safety.approval approve apr-xxxx --by <your name>  # one reserved request
python -m preflight.safety.approval approve pln-xxxx --by <your name>  # one check plan
python -m preflight.safety.killswitch engage | release --by <your name> | status
```

A decision needs a person's name. Empty names, bare roles (`operator`, `admin`) and agent-like names
(`agent*`, `bot*`, `auto*`, `claude`, `ai-*`, ...) are rejected. The name goes into the audit chain when
the approval is used.

## Harness paths and test personas

A path that starts with `/_` belongs to the test harness, not the application. `scope.yaml` lists the ones the
agent may read in `read_only_paths` (today only `/_mail/messages`, the synthetic mailbox the identity
checks read reset and confirmation mails from). Any other `/_` path, or a listed one with a method other
than GET or HEAD, is refused before a connection.

Identity checks (INV-09 to INV-11, INV-26 to INV-30) use disposable personas from `test_accounts.yaml`
(`personas:`), never the accounts the journeys use. Every persona password and mailbox key is learned by
the redactor when it is loaded, and so is every temporary password a check sets. A check gives back what it
changed (e-mail and password) before it ends; a persona that cannot be restored is set aside for the rest
of the run. The lockout check uses its own share of personas and sends at most lockout + 1 logins; the
rate-limit check sends a burst of 5, inside the gateway's own rate cap.

## External scanners (ZAP, Nuclei, sqlmap)

The brief suggests wrapping such tools "where useful". We do not run them inside the agent. Each opens its
own connections, so its traffic would bypass the single-egress gateway: no scope check, no reserved-action
approval, no rate limit, no audit entry and no kill switch. The checks that cover their ground here
(SQL injection, SSRF, open redirect, template injection) send a few fixed requests through the gateway
instead. ZAP is run separately, against the same synthetic target, only as a comparison for the report.

## Known limits

- The approval file is plain JSON on disk. The no-auto-approve guarantee is the static test plus
  process separation, not cryptography. A name check catches mistakes; it does not prove identity.
- The ceiling is Python code. It stops configuration and in-memory changes, not someone who can edit the
  source before a run. The same is true of policy files edited between runs: their hashes are recorded at
  start-up, but there is no list of approved hashes to compare with.
- The ceiling covers destinations and limits, not the approval rules. Removing a rule from
  `reserved_actions.yaml` before a run removes that approval. `test_no_auto_approve.py` checks the shipped file.
- Someone who can rewrite both `audit.jsonl` and `audit.jsonl.head` while no run is active can forge the
  log. Detecting that needs a signing key or a remote copy.
- A plan approval binds personas by the actor name the client declares for each request (the persona whose
  credential it sends), not by inspecting the credential.

## Redaction

`redaction.py` is the single redactor for the audit log, tickets and evidence. It masks by key name, by shape
(bearer tokens, JWTs, cookies, API keys, private keys) and by exact value: every credential the gateway
sends or receives is remembered in memory and masked wherever it later appears, including URL paths.
`AuditLog.append` applies it to every entry, so a caller cannot forget.

## LLM channel

LLM calls use `channel="llm"` on the same gateway: https POST to a host in `llm_hosts` only. That list
is **empty by default**, so the demo (recorded replay) never touches it. It shares the kill switch and
audit chain but has its own destination policy, rate limit and health state (`llm:` in `limits.yaml`); prompt bodies are logged as short redacted previews. Prompt version,
model and provenance are logged for every LLM action (`agent_action` events).

## Approvals

An approval is bound to the exact request fingerprint (method, canonical URL, headers including the caller's
credential, body), single use, and expires after 15 minutes. It is checked and spent in one locked step just
before sending, so parallel callers cannot share it and a rate-limited request does not waste it. A used
approval stays used even if an old `approvals.json` is put back: the gateway compares it with the audit
chain and engages the kill switch. A consumed approval is never re-offered for an identical request (this was
a real bug found by the double-refund check).

Each approval card (control room and `approval list`) shows what is approved: method, path, persona, the
redacted body, the amount and the check label, besides the rule.

## Plan approvals

With `plan_approvals: true` in the run config (the demo sets it), a person approves one check plan once
instead of each of its reserved requests. Before a check runs, the agent asks for a plan approval and waits
for the decision; a denial or no decision in time makes the check `blocked_by_policy` and nothing of it is
sent. It opens no ticket and does not count as clean.

The binding is fixed when the gateway files the request and shown on the card:

- the plan id: the invariant instance (`INV-01`, `INV-02@GET /api/v1/invoices/{invoice_id}`) and the deploy
  version;
- the method + path templates the plan may send, each tied to the reserved rule it hits. The gateway takes
  the rule from `reserved_actions.yaml`; a template that hits no rule is dropped;
- the personas;
- a request budget, at most 12 (`PLAN_APPROVAL_MAX_BUDGET` in `ceiling.py`);
- a lifetime, at most 15 minutes from the grant (`PLAN_APPROVAL_MAX_TTL_S`), even if
  `approval_ttl_seconds` is longer.

The agent's request is derived from the check registry (`replays`, `target_sends`, variations), the recorded
journey of the step under test and the account config (`execution/plan_scope.py`), never from LLM output or
target responses. The gateway covers a reserved request only when the plan approval is granted, the request
names the same plan, has no query string, its method and path match an approved template exactly (each
`{param}` is one path segment), its rule is that template's rule, its persona is approved, budget is left and
the lifetime has not run out. Anything else is held for a single-request approval, and the `held` entry says
why the plan did not cover it.

What makes the binding hold:

- `approve` and `deny` take an id and a name, never a binding. Asking for more files a new request that a
  person has to decide; the granted one does not change.
- The gateway puts every request on the chain (`plan_approval_requested`, with the binding's SHA-256) and
  accepts a plan approval only with a `human_decision` `approve_plan` entry for the same id and digest. The
  lifetime runs from that entry. A status flipped on disk, a forged record, a later decision time or a
  refilled budget in `plan_approvals.json` change nothing; an edited binding engages the kill switch.
- Every use is a `plan_approval_used` entry (approval id, template, rule, persona, used/budget) written
  before the request. The budget counts both the file (spent under its lock, so processes sharing it never
  overspend) and the chain (so an old file cannot refill it).
- When its check ends, the agent closes the plan approval (`plan_approval_closed`). Closing only narrows.

`audit timeline` and `audit replay --dry-run` show the request, the grant or denial, each use and the close.
The demo prints the approval clicks before (one per reserved request sent) and after (plan approvals plus
single approvals).
