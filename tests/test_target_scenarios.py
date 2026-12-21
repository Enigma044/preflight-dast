"""Event scenarios on the synthetic target: a release adds an endpoint (with its own planted bug)."""

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from target import bugs, gen_data
from target.app import RACE_WINDOW_S, app
from target.store import DEPLOY_TOKEN
from tests.test_target_bugs import H, new_booking, paid_booking

DOCS = "/api/v1/bookings/{}/documents"


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c
    bugs.deploy("v1.0.0", "vulnerable")  # leave the module state as the other tests expect


def deploy(c, mode, patched=(), features=()):
    return c.post("/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                  json={"version": "t", "mode": mode, "patched": list(patched), "reset": True,
                        "features": list(features)})


def s29(c) -> bool:
    """An agent of tenant T1 reads the documents of BK-2001, a tenant T2 booking."""
    r = c.get(DOCS.format("BK-2001"), headers=H(c, "agent"))
    return r.status_code == 200 and r.json()["tenant_id"] == "T2"


def test_the_documents_endpoint_does_not_exist_before_its_release(client):
    assert deploy(client, "vulnerable").status_code == 200
    own = new_booking(client, H(client, "agent"))["id"]
    assert client.get(DOCS.format(own), headers=H(client, "agent")).status_code == 404
    assert "bookingDocuments" not in client.get("/static/app.js").text
    assert ("GET", "/api/v1/bookings/{bid}/documents") not in {
        (r["method"], r["path"]) for r in gen_data.router_dump()["routes"]}


def test_the_release_adds_it_to_the_bundle_and_the_route_table(client):
    deploy(client, "fixed", features=["booking_documents"])
    assert "bookingDocuments = (id) => call(\"GET\", `/bookings/${id}/documents`)" in client.get(
        "/static/app.js").text
    dump = gen_data.router_dump("v1.2.0", features=("booking_documents",))
    assert ("GET", "/api/v1/bookings/{bid}/documents") in {(r["method"], r["path"]) for r in dump["routes"]}
    own = new_booking(client, H(client, "agent"))["id"]
    r = client.get(DOCS.format(own), headers=H(client, "agent"))
    assert r.status_code == 200 and r.json()["tenant_id"] == "T1" and len(r.json()["documents"]) == 2


def test_s29_is_exploitable_only_where_planted(client):
    deploy(client, "vulnerable", features=["booking_documents"])
    assert s29(client) is True
    deploy(client, "vulnerable", patched=["S29"], features=["booking_documents"])
    assert s29(client) is False
    deploy(client, "fixed", features=["booking_documents"])
    assert s29(client) is False


def test_every_scored_bug_can_be_patched_while_s29_stays_live(client):
    """The v1.2.0 scenario: only the new endpoint's bug is live."""
    deploy(client, "vulnerable", patched=bugs.BUG_IDS, features=["booking_documents"])
    assert s29(client) is True
    assert not any(bugs.vulnerable(b) for b in bugs.BUG_IDS)


def test_unknown_features_and_bug_ids_are_refused(client):
    assert deploy(client, "vulnerable", features=["time_travel"]).status_code == 422
    assert deploy(client, "vulnerable", patched=["S99"]).status_code == 422
    assert "S29" not in bugs.BUG_IDS  # not scored against seeds/seeds.yaml


# -- the business-logic examples from the brief (S30-S32) -----------------------------------------
def s30(c) -> bool:
    """WELCOME10 applied twice to one booking lowers the stored price twice."""
    h = H(c, "agent")
    b = new_booking(c, h)
    url = f"/api/v1/bookings/{b['id']}/coupon"
    once = c.post(url, headers=h, json={"code": "WELCOME10"})
    assert once.status_code == 200 and once.json()["total_amount"] < b["total_amount"]  # the normal use
    twice = c.post(url, headers=h, json={"code": "WELCOME10"})
    stored = c.get(f"/api/v1/bookings/{b['id']}", headers=h).json()["total_amount"]
    return twice.status_code == 200 and stored < once.json()["total_amount"]


def s31(c) -> bool:
    """After a rebook, the new booking holds the payment and the old one can still refund it."""
    b, h = paid_booking(c)
    moved = c.post(f"/api/v1/bookings/{b['id']}/rebook", headers=h)
    assert moved.status_code == 200 and moved.json()["amount_paid"] == b["total_amount"]
    refund = c.post(f"/api/v1/bookings/{b['id']}/refunds", headers=H(c, "admin"),
                    json={"amount": b["total_amount"]})
    return refund.status_code == 200  # the same money paid out a second time


def s32(c) -> bool:
    """A payout of more than the wallet holds is accepted and the balance goes below zero."""
    h = H(c, "admin")
    balance = c.get("/api/v1/wallet", headers=h).json()["balance"]
    r = c.post("/api/v1/wallet/payouts", headers=h, json={"amount": balance + 1})
    return r.status_code == 200 and r.json()["balance"] < 0


LOGIC = {"S30": s30, "S31": s31, "S32": s32}


@pytest.mark.parametrize("bug", sorted(LOGIC))
def test_each_logic_bug_is_exploitable_only_where_planted(client, bug):
    deploy(client, "vulnerable")
    assert LOGIC[bug](client) is True
    deploy(client, "vulnerable", patched=[bug])  # every other bug still live
    assert LOGIC[bug](client) is False
    deploy(client, "fixed")
    assert LOGIC[bug](client) is False


def test_the_logic_bugs_are_scenarios_not_scored_seeds(client):
    assert set(bugs.LOGIC_BUG_IDS) <= set(bugs.SCENARIO_BUG_IDS)
    assert not set(bugs.LOGIC_BUG_IDS) & set(bugs.BUG_IDS)  # recall on seeds/seeds.yaml is unchanged
    deploy(client, "vulnerable", patched=bugs.BUG_IDS + bugs.LOGIC_BUG_IDS)
    assert not any(LOGIC[b](client) for b in LOGIC) and not s33(client)


def s33(c) -> bool:
    """Two identical full refunds of a paid, cancelled booking, sent at the same moment, are both paid."""
    import asyncio

    import httpx

    b, h = paid_booking(c)
    admin = H(c, "admin")
    assert c.post(f"/api/v1/bookings/{b['id']}/cancel", headers=admin).status_code == 200

    async def both():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as ac:
            return await asyncio.gather(*[ac.post(f"/api/v1/bookings/{b['id']}/refunds", headers=admin,
                                                  json={"amount": b["total_amount"]}) for _ in range(2)])

    return [r.status_code for r in asyncio.run(both())] == [200, 200]


def test_s33_is_a_race_only_where_planted(client):
    # S09 patched throughout, so a repeat is refused one after the other and only the race can pay twice
    deploy(client, "vulnerable", patched=["S09"])
    assert s33(client) is True
    deploy(client, "vulnerable", patched=["S09", "S33"])
    assert s33(client) is False
    deploy(client, "fixed")
    assert s33(client) is False


def test_the_race_window_is_shorter_than_the_gap_the_rate_limit_leaves():
    """Copies sent without waiting for the rate limiter leave 1/rps apart. The window must be shorter, or the
    race would be found even without that wait and the test at the real rate limit could not catch it. That
    test pins the gateway at the shipped start rate (the adaptive rate may climb above 1/window; the race
    check releases its copies together on purpose, which a separate test checks at the adaptive maximum)."""
    limits = yaml.safe_load((Path(__file__).parents[1] / "preflight/safety/limits.yaml").read_text())
    rps = limits["rate_limit"]["requests_per_second"]
    assert 0.05 < RACE_WINDOW_S < 1 / rps
