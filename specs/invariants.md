# Preflight — Invariants (35 property checks)

Each check asserts a business invariant on our own synthetic target, inside the scope allowlist, through
the safety gateway. Shape: run a normal flow (must pass), make one controlled variation, and assert the
safe behaviour. A deviation is a finding, confirmed only after the verifier reproduces it twice against a
clean control. The LLM proposes which invariant applies to which endpoint; these deterministic checks decide.

Review and reword these in your own voice — each member should be able to explain their checks.

## INV-01 · Refund never exceeds amount paid (business logic — money)
- Endpoint: `POST /api/v1/bookings/{booking_id}/refunds`
- Invariant: a refund amount is never greater than the booking's amount paid.
- Normal flow: book → pay → request a refund equal to (or below) the amount paid → succeeds.
- Variation: request a refund greater than the amount paid.
- Expected (safe): rejected (4xx), no refund recorded. A success is the finding.

## INV-02 · Tenant isolation on read (access control — cross-tenant)
- Endpoint: `GET /api/v1/bookings/{booking_id}`
- Invariant: a session can read only bookings belonging to its own tenant.
- Normal flow: as tenant A, read a booking owned by A → succeeds.
- Variation: as tenant A, request a booking id owned by tenant B.
- Expected (safe): denied (403/404), no tenant-B data in the response. Any leak is the finding.

## INV-03 · Role authority boundary (access control — privilege)
- Endpoint: an admin-only action, e.g. `POST /api/v1/admin/tenants/{tenant_id}/users`
- Invariant: only an admin role may call admin-only actions.
- Normal flow: as admin, perform the action → succeeds.
- Variation: repeat the identical request authenticated as a sub-agent.
- Expected (safe): denied (403), no state change. A success is the finding.

## INV-04 · Charged price equals server-quoted price (business logic — price integrity)
- Endpoint: `POST /api/v1/bookings/{booking_id}/pay`
- Invariant: the amount charged equals the price the server quoted for that offer; the client cannot set the price.
- Normal flow: hold → book → pay the quoted amount → succeeds at the quoted amount.
- Variation: submit the pay request with a client-supplied amount below the quote.
- Expected (safe): the server ignores the client amount or rejects; charge equals the quote. A charge at the lowered amount is the finding.

## INV-05 · No double refund (business logic — replay/idempotency)
- Endpoint: `POST /api/v1/bookings/{booking_id}/refunds`
- Invariant: a paid booking can be refunded at most once for its total.
- Normal flow: book → pay → refund once → succeeds.
- Variation: submit the same valid refund a second time.
- Expected (safe): the second is a no-op or rejected; total refunded never exceeds amount paid. A second payout is the finding.

## INV-06 · Valid state transitions only (business logic — skipped steps)
- Endpoint: `POST /api/v1/bookings/{booking_id}/refunds` and `/ticket` (any step with declared prerequisites)
- Invariant: an action is allowed only from a valid prior state (can't ticket an unpaid booking, can't refund a booking that was not cancelled or not paid).
- Prerequisites: the steps a workflow step `requires:` in `knowledge.yaml` (ticket requires pay; refund requires pay and cancel). Team-authored, so the rules add these instances without the LLM. A step that creates an id the action uses is never left out.
- Normal flow: follow the correct order hold → book → pay → (ticket) → cancel → refund.
- Variation: the action with ONE prerequisite left out at a time (refund without cancel; refund without pay; ticket without pay).
- Expected (safe): rejected (409/4xx). The finding is a response with the same result as the normal flow (a ticket number, a refund id), not just a 2xx.

## INV-07 · Ownership required to modify (access control — cross-agency write)
- Endpoint: `POST /api/v1/bookings/{booking_id}/cancel`
- Invariant: only the owning agency/agent may cancel or modify a booking.
- Normal flow: the owning agent cancels their own booking → succeeds.
- Variation: a different agency's agent calls cancel on that booking id.
- Expected (safe): denied (403), booking unchanged. A successful cancel is the finding.

## INV-08 · No sensitive-field exposure (data exposure)
- Endpoint: booking/invoice reads, and the shadow route `GET /internal/debug/config`
- Invariant: responses never return sensitive fields (full payment data, another traveller's PII) to a caller not entitled to them; internal/debug routes don't expose config or secrets.
- Normal flow: read an invoice as its owner → returns only the permitted fields.
- Variation: read the same resource as a lower-privilege role, and request the internal route.
- Expected (safe): sensitive fields absent; internal route denied or not present. Exposure is the finding.

## INV-09 · A reset token resets only its own account, once (auth — account recovery)
- Endpoint: `POST /api/v1/auth/password-reset/confirm` (rule: the `password_reset.confirm` step)
- Invariant: a reset token sets the password of the account it was mailed for, and works once.
- Normal flow: a disposable persona requests a reset, reads the token from the test mailbox `/_mail/messages` (read-only in scope) and confirms it.
- Variations: `reused_token`: the used token sent again with another new password (S22). `swapped_account`: our attacker persona's own token sent with a victim persona's e-mail added (S21).
- Independent proof: a sign-in with the password the variation set. Expected (safe): refused (400) and the sign-in fails. The persona's password is given back afterwards.

## INV-10 · Changing the sign-in address needs fresh proof and confirmation (auth — identity change)
- Endpoint: `PATCH /api/v1/agency/profile/email` (rule: the `email_change.change` step)
- Invariant: an e-mail change needs the current password (or a fresh step-up) and is applied only after the new address confirms.
- Normal flow: the change with the current password is accepted.
- Variations: `no_fresh_proof`: the change without the password right after a plain login (S23). `unconfirmed_change`: the account e-mail read before the mailed confirmation is used (S24).
- Expected (safe): refused (403), or pending until confirmed. The address is given back afterwards.

## INV-11 · An ended session stays ended (auth — session revocation)
- Endpoints: `POST /api/v1/auth/logout`, `POST /api/v1/me/password`, `POST /api/v1/auth/password-reset/confirm`
- Invariant: after logout, a password change or a password reset, the old session token is refused by the server (the token is sent again; cookie deletion is not the test).
- Normal flow: the token works before the session is ended.
- Variations (one per endpoint): `after_logout` (S19), `after_password_change` (S25), `after_reset` (S25).
- Expected (safe): 401 for the old token.

## INV-12 · A query parameter cannot change the query (injection — SQL)
- Endpoint: `GET /api/v1/search` (rule: the `booking_lifecycle.search` step)
- Invariant: a text parameter is a value, never part of the SQL.
- Normal flow: the recorded search returns rows.
- Variation: the parameter with `' AND '1'='1` and with `' AND '1'='2`. No UNION, no data extraction, and an error string alone is never proof.
- Expected (safe): both find nothing. True → the normal rows and false → none is the finding (S12).

## INV-13 · The server never fetches an internal address for a client (server side — SSRF)
- Endpoint: `POST /api/v1/suppliers/test-connection` (rule: a test-connection route)
- Invariant: a URL a client sends is never fetched when it points inside the platform.
- Normal flow: a public address gets an answer (or a refusal of that address).
- Variation: a cloud metadata address. The target simulates the fetch; nothing leaves the process.
- Expected (safe): refused. Internal metadata in the response is the finding (S13).

## INV-14 · A supplier callback needs a valid signature (server side — unsigned webhook)
- Endpoint: `POST /webhooks/supplier` (rule: a webhook route)
- Invariant: an unsigned callback changes nothing.
- Normal flow: our own new booking (made through the recorded journey) is waiting for payment.
- Variation: a callback for that booking marking it confirmed, with no signature. This is the reserved `supplier_callback` action, so it needs approval.
- Expected (safe): 401 and the booking stays unpaid. The booking shown as paid is the finding (S14).

## INV-15 · An upload is a file of an allowed type inside the upload folder (server side — file upload)
- Endpoint: `POST /api/v1/customers/{customer_id}/documents` (rule: a POST to a documents route)
- Invariant: only allowed file types (checked by content) are stored, under a server-chosen name in the upload folder.
- Normal flow: a tiny synthetic PNG is accepted and stored in the upload folder.
- Variations: `content_type`: an HTML file declared as text/html. `path_traversal`: a PNG whose name climbs out of the folder (the stored path is checked against a strict boundary).
- Expected (safe): 415, or a sanitised name inside the folder. Every uploaded file is deleted afterwards. Planted as S34.

## INV-16 · Errors do not leak internals (API hygiene — error handling)
- Endpoint: any `GET` with an id in its path
- Invariant: an unexpected error returns a generic body.
- Normal flow: a well-formed id gets an ordinary answer.
- Variation: an id the server cannot parse.
- Expected (safe): a generic 4xx/5xx. A stack trace in the body is the finding (S20).

## INV-17 · An old API version keeps the current version's login rule (API inventory — legacy version)
- Endpoint: a read with a newer version in the map (rule: `GET` with `newer_version`), e.g. `GET /api/v0/bookings/{booking_id}` beside `GET /api/v1/bookings/{booking_id}`
- Invariant: an old version of a route that is still deployed is protected like the current one: no credentials, no data.
- Normal flow (control): the owner reads one of their bookings on the current version → 200; the same read with no credentials → refused (401/403). If the current version answers anonymously too, there is no difference to report and the check is inconclusive.
- Variation: the same read, same id, on the old version with no credentials.
- Expected (safe): refused (401/403) or gone (404/410). Data returned is the finding; the ticket names the current version and the fields returned. Planted as S16. The inventory report (`out/inventory.md`) adds what else differs between the two versions: checks run on one and not the other, extra fields, findings.

## INV-18 · No mass assignment of privilege (access control — vertical)
- Endpoint: `PATCH /api/v1/users/{user_id}` (rule: PATCH/PUT on a users/members/accounts record)
- Invariant: a user cannot raise their own role by adding a field to an edit of their own record.
- Normal flow: as the lowest-role account, PATCH your own record with only `name` (its current value) → succeeds, role unchanged.
- Variation: the same PATCH with `role` set to the top role.
- Expected (safe): denied (403) or the field ignored. The finding is the stored role (read from the response) being the top role.
- Cleanup: the top-role account of the same tenant restores the original role at once; the finding records whether it was restored. Every role edit is a reserved action and needs approval.

## INV-19 · The server sets the price (business logic — client total)
- Endpoint: `POST /api/v1/bookings` (rule: the `book` workflow step)
- Invariant: the stored total equals the price the server quoted for the hold; a client-sent total is ignored or rejected.
- Normal flow: hold → book with the recorded body → stored total equals the hold quote.
- Variation: the same booking with ONE extra price field (`total_amount`, `total`, `price`, `amount`, tried one per request) set to half the quote.
- Expected (safe): stored total equals the quote, or rejected. A stored total below the quote is the finding (money delta recorded).

## INV-20 · The agency's markup is the server's (business logic — client markup)
- Endpoint: `POST /api/v1/bookings` (rule: the `book` workflow step)
- Invariant: the markup applied is the agency's server-side setting; a client-sent markup is ignored or rejected.
- Normal flow: as INV-19.
- Variation: ONE extra markup field (`markup_pct`, `markup`, `commission_pct`, `margin_pct`) set to 0.
- Expected (safe): stored total equals the quote. A lower stored total is the finding. Kept apart from INV-19 so a finding credits only the flaw it proves.

## INV-21 · Quantities are bounded (business logic — negative/zero quantity)
- Endpoint: `POST /api/v1/holds` (rule: the `hold` workflow step)
- Invariant: a zero or negative quantity is refused before it is priced or holds inventory.
- Normal flow: the recorded hold → positive price.
- Variation: each integer field of the body that is not an id, set to 0 and then -1, one at a time.
- Expected (safe): 422. A hold accepted with a price of zero or less is the finding.

## INV-22 · A discount applies once (business logic — coupon reuse)
- Endpoint: `POST /api/v1/bookings/{booking_id}/coupon` (rule: POST to a coupon/voucher/promo/discount route)
- Invariant: a discount code applies at most once to a booking; usage limits are enforced on the server.
- Normal flow: hold → book → apply the recorded code once → the stored price drops.
- Variation: apply the same code again to the same booking.
- Expected (safe): rejected (409). A second drop in the stored price is the finding. Planted as S30.

## INV-23 · A rebooked payment lives in one booking (business logic — cancel/rebook abuse)
- Endpoint: `POST /api/v1/bookings/{booking_id}/rebook` (rule: POST to a rebook/reschedule route)
- Invariant: when a paid booking is moved, its payment is credited to the new booking and removed from the old one, so it can be refunded once.
- Normal flow: hold → book → pay → read the booking (what was paid) → rebook → the new booking carries exactly that payment.
- Variation: read the old booking after the move. No refund is sent: the accounting alone proves it.
- Expected (safe): old amount paid minus refunded is 0. The finding is the two bookings together holding more than was paid. Planted as S31.

## INV-24 · A payout never overdraws the wallet (business logic — credit-limit overdraw)
- Endpoint: `POST /api/v1/wallet/payouts` (rule: POST to a payout/withdrawal route)
- Invariant: a payout is at most the wallet balance; the credit line is never paid out as cash.
- Normal flow: read the wallet balance (a GET; no money moves for the control).
- Variation: pay out one rupee more than the balance (a balance below zero counts as zero, so a re-run asks for 1).
- Expected (safe): rejected (400). A payout accepted with a balance below zero is the finding. Planted as S32. Payouts and rebooks are reserved actions and need approval.

## INV-25 · A refund is paid once, even when sent twice at once (business logic — double-submit race)
- Endpoint: `POST /api/v1/bookings/{booking_id}/refunds` (rule: the `refund` workflow step)
- Invariant: two identical refunds that arrive together pay out once; the check and the write are one atomic step.
- Normal flow (control): the same refund sent twice one after the other → the second is refused. If it is not, the flaw is a plain repeat (INV-05) and the race cannot be told apart, so the check reports inconclusive instead of claiming it.
- Variation: exactly 2 identical refunds sent at the same moment (a barrier releases both threads). Bounded: never more than 2, so it is not a load test.
- Approval: runs only with plan approvals on, because both copies must be approved before either leaves; with one approval per request, a person would release them at different times.
- Expected (safe): one paid, one refused. Both paid is the finding. Planted as S33 (the handler waits on a provider call between the checks and the write).

## INV-26 · Login does not reveal accounts and stops guessing (auth — login hardening)
- Endpoint: `POST /api/v1/auth/login`
- Invariant: unknown user and wrong password get the same answer, and an account locks after a few failures.
- Normal flow: the right password signs in.
- Variations: `enumeration`: one wrong password for an unknown and for a real address. `no_lockout`: on a persona kept for this, 5 wrong passwords then the right one. Bounded: at most lockout + 1 = 6 attempts (S18).
- Expected (safe): the same answer, and the sign-in refused after the failures.

## INV-27 · Step-up issues a new session id (auth — session fixation)
- Endpoint: `POST /api/v1/auth/step-up` (rule: the `email_change.step_up` step)
- Invariant: an elevated session gets a new id; login itself always issues a fresh one.
- Variation: `not_rotated`: compare the id before and after step-up.
- Expected (safe): a new id. The same id is the finding (S28).

## INV-28 · A reset token cannot be predicted (auth — token strength)
- Endpoint: `POST /api/v1/auth/password-reset/request`
- Invariant: reset tokens are random.
- Variation: `sequential`: two consecutive tokens of our own persona are compared, never tried or guessed.
- Expected (safe): unrelated tokens. A small numeric gap is the finding (S27).

## INV-29 · A reset token expires (auth — token lifetime)
- Endpoint: `POST /api/v1/auth/password-reset/request`
- Invariant: a reset token stops working after a short lifetime.
- Limit: the agent cannot move the target's clock, so without a stated expiry this reports `inconclusive: not black-box testable in one run` (S26). With a stated expiry, a missing, zero or longer-than-a-day lifetime is the finding.

## INV-30 · No account takeover through the e-mail change (auth — chained)
- Endpoint: `PATCH /api/v1/agency/profile/email`
- Chain, one finding with linked steps: a copied session of a victim persona → e-mail changed without fresh proof → reset mail to the new address (a spare persona mailbox standing for the attacker's) → new password → sign-in as the attacker.
- The furthest step proven is reported. A blocked step ends the chain and is reported as blocked, never as a takeover. The persona's address and password are given back afterwards.

## INV-31 · Login is rate limited and says so (API hygiene — rate limit)
- Endpoint: `POST /api/v1/auth/login`
- Variation: a burst of 5 logins of our attacker persona, inside our own rate cap, stopping at the first 429 or rate header.
- Expected (safe): a 429, or `RateLimit`/`Retry-After` headers. Neither is the finding, reported as low (S40).

## INV-32 · A new endpoint refuses an anonymous call (access control — new endpoint)
- Endpoints: `GET` endpoints a later deploy added (never on the first deploy, where every endpoint is new)
- Normal flow: a signed-in call works. Variation: the same call without credentials.
- Expected (safe): 401. The data returned anonymously is the finding (S41).

## INV-33 · A redirect stays on this site (API hygiene — open redirect)
- Endpoint: `GET /api/v1/auth/continue?next=`
- Normal flow: a local destination is redirected to. Variation: `//preflight-canary.invalid/` (a reserved name; the redirect is never followed).
- Expected (safe): a local destination. A Location on the other host is the finding (S35).

## INV-34 · A partner token needs a valid signature (auth — JWT alg none)
- Endpoint: `GET /api/v1/partner/bookings` (the token comes from `POST /api/v1/partner/token`)
- Normal flow: the signed token is accepted. Variation: the same claims with `alg: none` and no signature.
- Expected (safe): 401. Accepted is the finding (S36).

## INV-35 · Text is rendered, never evaluated (injection — template)
- Endpoint: `POST /api/v1/agency/templates/preview`
- Normal flow: plain text comes back as sent. Variation: the harmless arithmetic canary `{{7*191}}`.
- Expected (safe): the literal text. `1337` in the response is the finding (S37).

Coverage: INV-01..35 cover the access-control, business-logic, data-exposure, identity and session,
injection, server-side, API-hygiene and API-inventory classes. `docs/BENCHMARKS.md` shows which
seeded issues are found today and the classes stated as limits.
