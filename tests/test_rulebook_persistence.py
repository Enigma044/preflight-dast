"""The rulebook lasts across deploys: decisions carry over unless what was decided on changed."""

from __future__ import annotations

import json

import pytest

from preflight.discovery.invariant_schema import InvariantCandidate
from preflight.discovery.invariants import Proposal
from preflight.discovery.rulebook import Rulebook

INVOICE = ("GET", "/api/v1/invoices/{invoice_id}")
BOOKING = ("GET", "/api/v1/bookings/{booking_id}")
INV02_INVOICE = "INV-02@GET /api/v1/invoices/{invoice_id}"


def c(iid: str, place: tuple[str, str], **kw) -> InvariantCandidate:
    return InvariantCandidate(id=iid, kind=kw.pop("kind", "tenant_isolation_read"),
                              statement=kw.pop("statement", "a session reads only its own tenant"),
                              method=place[0], endpoint=place[1], confidence=kw.pop("confidence", 0.9), **kw)


def first_deploy(tmp_path) -> Rulebook:
    book = Rulebook(tmp_path / "rulebook.json")
    book.propose(Proposal(accepted=[c("INV-02", BOOKING), c(INV02_INVOICE, INVOICE)]))
    assert book.confirm_invariants("alice") == ["INV-02", INV02_INVOICE]
    return book


def test_a_confirmed_invariant_is_not_asked_again_on_the_next_deploy(tmp_path):
    book = first_deploy(tmp_path)
    counts = book.propose(Proposal(accepted=[
        c("INV-02", BOOKING, statement="reworded by the model on this run", confidence=0.7),
        c(INV02_INVOICE, INVOICE)]))
    assert counts["carried"] == 2 and book.awaiting_confirmation() == []
    assert [x.id for x in book.confirmed()] == ["INV-02", INV02_INVOICE]
    assert book.data()["items"]["INV-02"]["decided_by"] == "alice"  # the decision, not a new one


def test_a_new_endpoint_waits_for_a_person_while_old_decisions_still_apply(tmp_path):
    book = first_deploy(tmp_path)
    docs = ("GET", "/api/v1/bookings/{booking_id}/documents")
    counts = book.propose(Proposal(accepted=[
        c("INV-02", BOOKING), c(INV02_INVOICE, INVOICE),
        c("INV-02@GET /api/v1/bookings/{booking_id}/documents", docs)]))
    assert counts["carried"] == 2 and counts["new"] == 1
    assert book.awaiting_confirmation() == ["INV-02@GET /api/v1/bookings/{booking_id}/documents"]
    assert len(book.confirmed()) == 2  # the earlier ones can run while the new one waits


def test_an_endpoint_that_changed_shape_is_proposed_again(tmp_path):
    book = first_deploy(tmp_path)
    counts = book.propose(Proposal(accepted=[c("INV-02", BOOKING),
                                             c(INV02_INVOICE, INVOICE)]),
                          changed=[INVOICE])
    assert counts == {"carried": 1, "new": 0, "endpoint changed": 1, "definition changed": 0,
                      "undecided": 0, "inactive": 0}
    item = book.data()["items"][INV02_INVOICE]
    assert item["status"] == "proposed" and item["proposed_because"] == "endpoint changed"
    assert [x.id for x in book.confirmed()] == ["INV-02"]


def test_changed_parameters_are_a_new_definition(tmp_path):
    book = Rulebook(tmp_path / "rulebook.json")
    admin = ("GET", "/api/v1/admin/tenants/{tenant_id}/users")
    book.propose(Proposal(accepted=[c("INV-03", admin, kind="role_boundary",
                                      params={"allowed_roles": ["admin"]})]))
    book.confirm_invariants("alice")
    counts = book.propose(Proposal(accepted=[c("INV-03", admin, kind="role_boundary",
                                               params={"allowed_roles": ["admin", "agent"]})]))
    assert counts["definition changed"] == 1 and book.awaiting_confirmation() == ["INV-03"]
    assert book.confirmed() == []  # a widened rule never runs on an old approval


def test_a_rejection_carries_over_too(tmp_path):
    book = Rulebook(tmp_path / "rulebook.json")
    book.propose(Proposal(accepted=[c("INV-02", BOOKING)]))
    book.reject_invariant("INV-02", "bob")
    assert book.propose(Proposal(accepted=[c("INV-02", BOOKING)]))["carried"] == 1
    assert book.awaiting_confirmation() == [] and book.confirmed() == []
    assert book.data()["items"]["INV-02"]["status"] == "rejected"


def test_an_invariant_no_longer_proposed_stays_on_record_but_never_runs(tmp_path):
    book = first_deploy(tmp_path)
    counts = book.propose(Proposal(accepted=[c("INV-02", BOOKING)]))  # the invoice route is gone
    assert counts["inactive"] == 1
    gone = book.data()["items"][INV02_INVOICE]
    assert gone["status"] == "confirmed" and gone["active"] is False
    assert [x.id for x in book.confirmed()] == ["INV-02"]
    # it comes back on a later deploy: the old decision applies again
    book.propose(Proposal(accepted=[c("INV-02", BOOKING), c(INV02_INVOICE, INVOICE)]))
    assert len(book.confirmed()) == 2


def test_an_inactive_proposal_cannot_be_confirmed(tmp_path):
    book = Rulebook(tmp_path / "rulebook.json")
    book.propose(Proposal(accepted=[c("INV-02", BOOKING), c(INV02_INVOICE, INVOICE)]))
    book.propose(Proposal(accepted=[c("INV-02", BOOKING)]))
    assert book.awaiting_confirmation() == ["INV-02"]
    with pytest.raises(KeyError):
        book.reject_invariant(INV02_INVOICE, "bob")
    assert book.confirm_invariants("alice") == ["INV-02"]


def test_a_rulebook_written_before_items_could_go_inactive_still_reads(tmp_path):
    path = tmp_path / "rulebook.json"
    path.write_text(json.dumps({"items": {"INV-02": {
        "invariant": c("INV-02", BOOKING).model_dump(), "status": "confirmed", "low_confidence": False,
        "decided_by": "alice", "decided": 1.0}}, "rejected": [], "provenance": {}}))
    book = Rulebook(path)
    assert [x.id for x in book.confirmed()] == ["INV-02"]
    assert book.propose(Proposal(accepted=[c("INV-02", BOOKING)]))["carried"] == 1
