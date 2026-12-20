"""Personal and commercial data (passport, date of birth, card, phone, supplier cost, margin) is masked in
everything stored or shown, while the field name and the fact that it was present stay readable."""

import json

import httpx
import pytest
import yaml

from preflight.execution.checks import SENSITIVE_CFG, sensitive_keys
from preflight.execution.client import Exchange
from preflight.safety import redaction
from preflight.safety.redaction import (
    PRESENT,
    PRESENT_MASKED,
    REDACTED,
    is_sensitive_key,
    redact_json,
    redact_text,
    redact_url,
    scrub,
)
from tests.test_gateway_hardening import BASE, Rig

PII = {"passport_no": "P1234567", "dob": "1990-01-01", "date_of_birth": "1990-01-01",
       "card_number": "4111111111111111", "phone": "+91-98765-43210", "mobile_number": "9876543210",
       "supplier_cost": 4200, "internal_margin": 812.5, "margin_pct": 16.2}
VALUES = ("P1234567", "1990-01-01", "4111111111111111", "98765-43210", "9876543210", "4200", "812.5", "16.2")


def test_the_reported_defect_passport_and_dob_are_masked():
    out = json.loads(redact_text(json.dumps({"passport_no": "P1234567", "dob": "1990-01-01"})))
    assert out == {"passport_no": PRESENT, "dob": PRESENT}


def test_redact_text_also_accepts_a_decoded_value():
    assert json.loads(redact_text({"passport_no": "P1234567"})) == {"passport_no": PRESENT}


@pytest.mark.parametrize("key", list(PII))
def test_each_personal_field_is_masked_but_named(key):
    out = redact_json({"booking": {key: PII[key], "status": "confirmed"}})
    marker = REDACTED if is_sensitive_key(key) else PRESENT  # card_number is also a credential-like key
    assert out["booking"] == {key: marker, "status": "confirmed"}


def test_nested_and_listed_personal_data_is_masked_whole():
    customer = {"name": "Ravi Kumar", "passport": {"no": "P1234567", "exp": "2031-01-01"}}
    out = redact_json({"customer": customer, "phones": ["+91-98765-43210"]})
    assert out == {"customer": {"name": "Ravi Kumar", "passport": PRESENT}, "phones": PRESENT}


def test_absent_and_masked_at_source_stay_distinguishable():
    """INV-08 proof: an unmasked passport is a leak, a masked one is allowed, an empty one is absent."""
    out = redact_json({"a": {"passport_no": "*****567"}, "b": {"passport_no": ""}, "c": {"dob": None},
                       "d": {"phone_verified": True}})
    assert out == {"a": {"passport_no": PRESENT_MASKED}, "b": {"passport_no": ""}, "c": {"dob": None},
                   "d": {"phone_verified": True}}


def test_masking_is_idempotent():
    once = redact_json({**PII, "x": {"passport_no": "**67"}})
    assert redact_json(once) == once


@pytest.mark.parametrize("key", ["status", "booking_id", "amount", "total_amount", "currency", "name",
                                 "tenant_id", "hotel", "nights", "pax", "created_by", "costs_url"])
def test_ordinary_fields_stay_readable(key):
    assert redact_json({key: "value-1"}) == {key: "value-1"}


@pytest.mark.parametrize("text", [
    "passport_no=P1234567&x=1", '{"broken": "json", "passport_no": "P1234567"', "dob: 1990-01-01",
    "supplier_cost=4200;", "card 4111 1111 1111 1111 declined", "paid with 4111-1111-1111-1111",
    "phone: +91-98765-43210",
])
def test_personal_data_in_free_text_is_masked(text):
    out = scrub(text)
    assert not any(v in out for v in ("P1234567", "1990-01-01", "4200", "4111", "98765")), out


def test_numbers_that_are_not_cards_stay():
    for text in ("booking BK-1001 for 2 nights, total 12500", "ts 1734567890123", "order 1234567890123456"):
        assert scrub(text) == text  # the last one fails the Luhn check, so it is not a card number


def test_personal_data_in_a_url_query_is_masked():
    out = redact_url(f"{BASE}/api/v1/customers?passport_no=P1234567&phone=9876543210&city=Goa")
    assert "P1234567" not in out and "9876543210" not in out and "city=Goa" in out


def test_one_list_drives_both_the_check_and_the_redactor():
    cfg = yaml.safe_load(SENSITIVE_CFG.read_text(encoding="utf-8"))
    assert set(cfg) == {"always_sensitive", "masked_when_present", "personal_data"}
    for section in cfg.values():
        for pattern in section:
            name = pattern.replace(".*", "x").replace("(", "").replace(")", "").replace("?", "")
            name = name.split("|")[0]
            out = redact_json({name: "value-1234"})[name]
            assert out != "value-1234", f"{pattern} is in sensitive_fields.yaml but not masked"
    assert redaction.FIELD_LIST == SENSITIVE_CFG


def test_inv08_still_sees_the_leak_on_raw_data_and_the_evidence_still_names_it():
    leak = {"id": "BK-1001", "customer": {"name": "Ravi", "passport_no": "P1234567"}, "supplier_cost": 4200,
            "internal_margin": 812.5}
    cfg = yaml.safe_load(SENSITIVE_CFG.read_text(encoding="utf-8"))
    assert set(sensitive_keys(leak, cfg)) == {"customer.passport_no", "supplier_cost", "internal_margin"}
    ex = Exchange("variation: agent reads /api/v1/bookings/{booking_id}", "acme_agent", "GET",
                  "/api/v1/bookings/BK-1001", f"{BASE}/api/v1/bookings/BK-1001", 200, None,
                  raw=json.dumps(leak))
    ev = json.loads(ex.evidence()["response"])
    assert ev["customer"]["passport_no"] == PRESENT and ev["supplier_cost"] == PRESENT
    assert ev["internal_margin"] == PRESENT and ev["id"] == "BK-1001"


def test_the_audit_log_never_holds_personal_data(policy, tmp_path):
    body = {"bookings": [{"id": "BK-1", "customer": dict(PII)}]}
    rig = Rig(policy, tmp_path, lambda r: httpx.Response(200, json=body))
    rig.gw.send("POST", f"{BASE}/api/v1/customers", json_body={"name": "Ravi", **PII})
    text = rig.gw.audit.path.read_text()
    assert not [v for v in VALUES if v in text]
    response = json.loads(rig.events("response")[0]["data"]["body"])
    assert response["bookings"][0]["customer"]["passport_no"] == PRESENT
    request = json.loads(rig.events("request")[0]["data"]["body"])
    assert request["passport_no"] == PRESENT and request["name"] == "Ravi"


def test_the_key_cache_stays_bounded_and_correct_under_many_distinct_keys():
    hostile = {f"k{i}": "v" for i in range(redaction.KIND_CACHE_MAX * 2)}
    assert redact_json(hostile) == hostile
    assert len(redaction._kinds) <= redaction.KIND_CACHE_MAX
    assert redact_json({"passport_no": "P1234567", "password": "pw-123456", "status": "ok"}) == {
        "passport_no": PRESENT, "password": REDACTED, "status": "ok"}


@pytest.mark.parametrize("header", ["X-Session", "X-Session-Id", "X-Auth-Signature", "X-Otp"])
def test_a_credential_header_is_masked_even_where_the_target_echoes_it(policy, tmp_path, header):
    secret = "hdr-secret-value-778899"
    rig = Rig(policy, tmp_path, lambda r: httpx.Response(200, json={"seen": r.headers.get(header)}))
    rig.gw.send("GET", f"{BASE}/api/v1/me", headers={header: secret})
    assert secret not in rig.gw.audit.path.read_text()
