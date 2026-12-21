"""Decisions made by a person (invariants, and the review of high-severity findings), recorded on the audit
chain at the moment they are made.

The control room and this CLI call these instead of the rulebook directly, so every confirmation or
rejection is on the chain with the name of who made it. (Approvals and the kill switch record their own
decisions in ``preflight.safety``.) Like the rest of ``preflight/ui/``, this is human-side code:
``tests/test_no_auto_approve.py`` forbids agent code from calling these names.

CLI: ``python -m preflight.ui.decisions list | confirm | confirm-low INV | reject INV --by NAME [--out DIR]``
and ``findings | confirm-finding ID | reject-finding ID | accept-risk ID --by NAME --reason TEXT``.
"""

from __future__ import annotations

import sys
from pathlib import Path

from preflight.discovery.rulebook import Rulebook
from preflight.reporting.tickets import TicketStore
from preflight.safety.approval import require_human
from preflight.safety.audit import AuditLog


def _record(book: Rulebook, action: str, by: str, ids: list[str]) -> None:
    AuditLog(book.path.parent / "audit.jsonl").append("human_decision", action=action, by=by, invariants=ids)


def confirm_invariants(book: Rulebook, by: str) -> list[str]:
    by = require_human(by)
    ids = book.confirm_invariants(by)
    _record(book, "confirm_invariants", by, ids)
    return ids


def confirm_low_confidence(book: Rulebook, inv_id: str, by: str) -> None:
    by = require_human(by)
    book.confirm_low_confidence(inv_id, by)
    _record(book, "confirm_low_confidence", by, [inv_id])


def reject_invariant(book: Rulebook, inv_id: str, by: str) -> None:
    by = require_human(by)
    book.reject_invariant(inv_id, by)
    _record(book, "reject_invariant", by, [inv_id])


def review_finding(store: TicketStore, ticket_id: str, decision: str, by: str, reason: str) -> dict:
    """Confirm or reject a finding waiting in Needs Review. A rejection's reason counts against precision."""
    by = require_human(by)
    t = store.record_review(ticket_id, decision, by, reason)
    AuditLog(store.out / "audit.jsonl").append("human_decision", action=f"{decision}_finding", by=by,
                                               ticket=ticket_id, severity=t["severity"], reason=reason)
    return t


def accept_risk(store: TicketStore, ticket_id: str, by: str, reason: str) -> dict:
    by = require_human(by)
    t = store.record_accepted_risk(ticket_id, by, reason)
    AuditLog(store.out / "audit.jsonl").append("human_decision", action="accept_risk", by=by,
                                               ticket=ticket_id, severity=t["severity"], reason=reason)
    return t


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    out = Path(args[args.index("--out") + 1]) if "--out" in args else Path("out")
    by = args[args.index("--by") + 1] if "--by" in args else ""
    reason = args[args.index("--reason") + 1] if "--reason" in args else ""
    book = Rulebook(out / "rulebook.json")
    cmd = args[0] if args else "list"
    try:
        if cmd == "list":
            low = set(book.low_confidence_queue())
            for inv_id in book.awaiting_confirmation():
                print(f"{inv_id}{'  (low confidence: confirm one by one)' if inv_id in low else ''}")
        elif cmd == "confirm":
            print("confirmed: " + ", ".join(confirm_invariants(book, by)))
        elif cmd == "findings":
            for t in TicketStore(out).all():
                print(f"{t['id']}  {t['status']}  {t['severity']}  {t['title']}")
        elif cmd in ("confirm-finding", "reject-finding") and len(args) > 1 and not args[1].startswith("--"):
            t = review_finding(TicketStore(out), args[1], cmd.split("-")[0], by, reason)
            print(f"{args[1]}: {t['status']} by {by}")
        elif cmd == "accept-risk" and len(args) > 1 and not args[1].startswith("--"):
            print(f"{args[1]}: {accept_risk(TicketStore(out), args[1], by, reason)['status']} by {by}")
        elif cmd in ("confirm-low", "reject") and len(args) > 1 and not args[1].startswith("--"):
            (confirm_low_confidence if cmd == "confirm-low" else reject_invariant)(book, args[1], by)
            print(f"{args[1]}: {'confirmed' if cmd == 'confirm-low' else 'rejected'} by {by}")
        else:
            print(__doc__)
            return 2
    except (PermissionError, KeyError, ValueError) as exc:
        hint = (". Use --by <your name> (and --reason for a finding)" if isinstance(exc, PermissionError)
                else "")
        print(f"not done: {exc}{hint}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
