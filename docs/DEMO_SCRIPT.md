# Demo video script (about 5 minutes)

Times are approximate. At `PACE=1` the live run takes about 3 minutes, so anchor each scene to the UI
event, not the clock. Dry-run once before recording.

## Setup
- Recorder: OBS Studio (or Win+G). 1920x1080.
- Layout: terminal on the left (about 40%, large font), browser on the right (about 60%) at
  `http://127.0.0.1:8001`. Browser zoom 80% so more sections fit. Dark theme.
- Close other tabs and notifications. Type your name in **You are:** (it is remembered).
- Command (WSL):
  ```bash
  wsl -d Ubuntu-24.04-new
  cd /mnt/c/tbo-dast
  make demo-live PACE=1 PY=$HOME/.venvs/preflight/bin/python
  ```
- Open the UI as soon as the terminal prints `control room: http://127.0.0.1:8001`, then refresh.

## Scene 0: cold open (0:00-0:25)
**Screen:** the GitHub repo page, README top (CI badge green, repo link).
**Say:** "When a travel platform ships new code, business-logic bugs slip through: refunding more than
was paid, one agency reading another agency's bookings. Scanners miss them because they don't know the
business rules. Preflight reads the API, proposes which rules apply, and checks each one on our own
test app with a normal flow plus one controlled variation. It only reports what it can prove twice,
and every request goes through one safety gateway."

## Scene 1: start the run (0:25-0:50)
**Screen:** switch to the split view. Run the command. Terminal prints `ci simulated deploy: v1.0.0`.
Refresh the browser.
**UI:** header chip changes from IDLE; scoreboard tiles are all zero or "pending".
**Say:** "This is a synthetic B2B travel app with two agencies, three roles and 20 planted bugs. One
command: it simulates a deploy, and everything you'll see is the agent reacting to it."

## Scene 2: detect and map (0:50-1:25)
**UI:** Timeline (newest first): *deploy detected: none -> v1.0.0*, then *mapped 21 endpoints:
{active: 18, zombie: 1, shadow: 2}*. Scroll to **Endpoint inventory** and point at the three amber
rows: `/api/v0/bookings/{id}`, `/internal/debug/config`, `/webhooks/supplier`.
**Say:** "It detects the deploy from the version and a hash of the front-end bundle. With no spec it
rebuilds the API from the bundle, a recorded browsing session and 90 days of logs, 21 of 21 routes. The
logs tell it which routes are active, which are zombies, old and silent for a month, and which are
shadow: live traffic nobody documents."

## Scene 3: the model proposes, a human confirms (1:25-2:00)
**UI:** the top banner, then scroll to **Invariants and checks**: 8 rows with a confidence column.
INV-08 shows "(human)". In **Needs a human** you will see *Confirm set* and *Confirm INV-08 (low
confidence)* for a few seconds.
**Say:** "The banner is the honest part: these proposals are a **recorded replay of hand-authored
fixtures, not a live model**. What is real is everything around the model. Each proposal is validated
against a fixed catalogue of 8 rules and against the API map. Anything invented is rejected. Low
confidence needs its own human click, and nothing runs until a person confirms." *(Optional: click
**Confirm set** yourself before the scripted operator does. It works either way.)*
**Terminal:** `operator confirmed invariants: ...`

## Scene 4: gated checks (2:00-3:10)
**UI:** Timeline fills with CHECKING lines. **Needs a human** shows approvals queueing, a chip
(payment, cancellation, refund) plus the request. Scoreboard *held for approval* and *requests sent*
climb. In the checks table, results turn red *finding - violated twice; control passed* or green
*clean*.
**Say:** "Each check follows one shape. Take INV-01, a refund is never more than what was paid. It books,
pays and cancels, then refunds the exact amount, the normal flow, which must work. Then it tries twice
the amount. If that goes through, the rule is broken. Paying, cancelling and refunding are held for a
named human; here a script called demo-operator approves them, announced on screen." *(Optional: click
**Approve** on one refund yourself to show it is a real gate.)*
**Say, on a green row:** "INV-04, 06 and 07 are clean on purpose. This app already enforces those rules,
so they show it doesn't cry wolf."

## Scene 5: one finding in detail (3:10-3:55)
**UI:** scroll to **Findings and tickets**. Click **FIND-INV-01** to expand and walk top to bottom:
severity chip, owner (payments-team), impact in rupees, suggested fix, *Reproduced 2x*, Normal flow
(control), Violation, Reproduce (the curl), History.
**Say:** "A finding needs three things: the normal flow passed, the variation broke the rule, and it broke
it again on fresh data. The ticket has an owner, the impact, redacted evidence, a curl and a suggested
fix. The rupee figures are labelled as assumptions, not real TBO numbers."

## Scene 6: safety (3:55-4:15)
**UI:** the **Safety** panel and the **Audit log** at the bottom. Point at *out-of-scope requests sent:
0* and *audit chain: valid*.
**Say:** "Every request left through one gateway. A test fails the build if any other code touches the
network. It enforces a scope allowlist, rate limits, human approval for risky actions and a kill
switch, and writes a tamper-evident audit log. The counters are recomputed from that log, not trusted."
*(Optional: show the kill-switch clip here.)*

## Scene 7: the fix and auto-close (4:15-4:50)
**UI:** the header changes to *deployed: v1.1.0*. Timeline: *deploy detected: v1.0.0 -> v1.1.0*,
*RETESTING*, *FIND-INV-0x: resolved*. Ticket chips flip to **Resolved** (green). The checks table's
*after fix* column reads *clean* for all rows. Scoreboard: *false positives 0*, *tickets resolved 5 / 5*.
**Terminal:** the final `SCOREBOARD` and `DEMO PASSED`.
**Say:** "The developer ships the fix. Preflight detects the new deploy, re-runs each stored reproduction,
confirms the rule now holds and the normal flow still works, and closes the ticket by itself. It then
sweeps every check on the fixed build: zero false positives."

## Scene 8: honest close (4:50-5:20)
**Screen:** terminal scoreboard, then the GitHub README diagrams and `docs/BENCHMARKS.md`.
**Say:** "Results on our synthetic target: 6 of 20 planted issues, no false positives, no out-of-scope
requests, all tickets closed, under a minute of work. To be upfront: this isn't a blind benchmark, since
we wrote both the app and the bugs. The model step is a replay, so model quality is unmeasured. crAPI
and VAmPI haven't been run. The misses are listed in BENCHMARKS.md."

## Optional clip: the kill switch (about 20 s)
Run the command again. While the state chip says CHECKING (about 15-40 s in), click **Kill switch** and
confirm. The chip turns PAUSED_SAFETY, *kill switch: ENGAGED* shows, and the run stops. Say: "One click
stops everything, even in the middle of a check." The terminal will show a failed scoreboard; that is
expected for this clip.

## If something goes wrong
- Ports busy: stop the earlier run (Ctrl-C) and rerun.
- UI says it cannot reach the server: refresh after the terminal prints the control-room line.
- Approvals stall: you pressed Deny or Kill. Ctrl-C and rerun; `out/` is wiped each run.
- Too slow or too fast: change `PACE` (0.5 faster, 2 slower and gives a longer confirm window).

## Claims to avoid
Do not say "blind", "AI found the bugs", or "production ready". The model step is a replay, the human is
scripted, and the target is our own.
