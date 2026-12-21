# Preflight — Invariants (17 property checks; INV-09..16 reserved)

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

Coverage: INV-01..08, INV-17 and INV-18..25 cover the access-control, business-logic, data-exposure and
API-inventory classes. INV-09..16 (identity, session, injection, server-side) are reserved for the next
checks; `docs/BENCHMARKS.md` shows which seeded issues are found today.
