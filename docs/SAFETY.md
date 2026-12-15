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
   approves that exact request. Matched on the decoded path, so `/%70ay` is held like `/pay`.
8. Concurrency slot, token bucket (default 5 rps, burst 10; waits above `max_wait_seconds` are refused)
   and health backoff (exponential on p90 latency or 5xx rate; 4xx never counts, because security tests
   expect them). All waits are sliced, so a kill during a wait stops the send.
9. Kill switch and policy hashes again, then the DNS check, then the approval is spent.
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
| `test_no_auto_approve.py` | agent code uses `approve`, `deny`, `human_release`, `confirm_invariants`, `confirm_low_confidence` or `reject_invariant` (only `approval.py`, `killswitch.py`, `rulebook.py` and `ui/` may), an auto-approve switch appears, or a UI decision does not take a person's name |
| `test_ceiling.py` | the ceiling values change, or a config can widen them |

Consequence of the strict egress rule: URL parsing helpers (`urllib.parse`) are also gateway-only.
Other modules that need URL parts should get them from the gateway or use plain string handling.

## Human operations

```
python -m preflight.safety.approval list
python -m preflight.safety.approval approve apr-xxxx --by <your name>
python -m preflight.safety.killswitch engage | release --by <your name> | status
```

A decision needs a person's name. Empty names, bare roles (`operator`, `admin`) and agent-like names
(`agent*`, `bot*`, `auto*`, `claude`, `ai-*`, ...) are rejected. The name goes into the audit chain when
the approval is used.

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
- Denials are logged when the agent is waiting for them. Invariant confirmations and kill switch releases
  are not in the audit chain yet.
- PII such as passport numbers is not masked yet; only credentials are.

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
