"""Event scenarios on the synthetic target: a release adds an endpoint (with its own planted bug)."""

import pytest
from fastapi.testclient import TestClient

from target import bugs, gen_data
from target.app import app
from target.store import DEPLOY_TOKEN
from tests.test_target_bugs import H, new_booking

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
    assert deploy(client, "vulnerable", patched=["S30"]).status_code == 422
    assert "S29" not in bugs.BUG_IDS  # not scored against seeds/seeds.yaml
