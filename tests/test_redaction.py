import json
import time

import pytest

from preflight.execution.client import Exchange
from preflight.safety.audit import AuditLog
from preflight.safety.redaction import (
    REDACTED,
    learn,
    learn_json,
    redact_headers,
    redact_json,
    redact_text,
    redact_url,
    scrub,
)


@pytest.mark.parametrize("key", [
    "password", "newPassword", "token", "reset_token", "accessToken", "refresh_token", "secret",
    "client_secret", "api_key", "apiKey", "x-api-key", "supplier_webhook_key", "private_key",
    "jwt_signing_key", "otp", "sms_otp", "sid", "session_id", "reset_code", "recovery_codes",
    "verification_code", "reset_link", "csrf", "cookie", "card_number", "cvv",
])
def test_sensitive_keys_are_masked(key):
    assert redact_json({key: "value-123"})[key] == REDACTED


@pytest.mark.parametrize("key", ["status", "city_code", "airport_code", "confirmation_code", "amount",
                                 "tenant_id", "booking_id", "offer_key_count", "passenger"])
def test_ordinary_keys_stay_readable(key):
    assert redact_json({key: "value-123"})[key] == "value-123"


@pytest.mark.parametrize("text", [
    "Authorization: Bearer SECRETVALUE123", "Cookie: a=SECRETVALUE123; b=2", "set-cookie: sid=SECRETVALUE123",
    "password=SECRETVALUE123&user=a", '{"broken json, "reset_token": "SECRETVALUE123"', "otp: SECRETVALUE123",
    "key sk-ant-SECRETVALUE123SECRETVALUE123", "eyJhbGciOi.SECRETVALUE123.SECRETVALUE123",
    "-----BEGIN RSA PRIVATE KEY-----\nSECRETVALUE123\n-----END RSA PRIVATE KEY-----",
])
def test_secret_shapes_in_free_text_are_masked(text):
    assert "SECRETVALUE123" not in scrub(text) and "SECRETVALUE123" not in redact_text(text)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8000/r?reset_token=SECRETVALUE", "http://127.0.0.1:8000/r?a=1&code=SECRETVALUE",
    "http://127.0.0.1:8000/r?sid=SECRETVALUE#x", "http://user:SECRETVALUE@127.0.0.1:8000/",
    "http://SECRETVALUE@evil.example/",
])
def test_secrets_in_urls_are_masked(url):
    assert "SECRETVALUE" not in redact_url(url)


def test_harmless_urls_are_unchanged():
    url = "http://127.0.0.1:8000/api/v1/search?city=Goa&airport_code=GOI"
    assert redact_url(url) == url


def test_learned_values_are_masked_everywhere_and_in_every_encoding():
    learn_json({"user": {"email": "a@b.test"}, "reset_token": 'abc/+"def123',
                "items": [{"otp": "90210-4471"}]})
    assert "abc/+" not in scrub('see abc/+"def123 here')
    assert "def123" not in redact_text(json.dumps({"note": 'x abc/+"def123'}))
    assert "def123" not in redact_url("http://127.0.0.1:8000/reset/abc%2F%2B%22def123")
    assert redact_json(["90210-4471"]) == [REDACTED]
    assert redact_json({"90210-4471": 1}) == {REDACTED: 1}  # also as a key
    assert scrub("a@b.test") == "a@b.test"


def test_short_values_are_not_learned():
    learn("123", "")
    assert scrub("booking 123") == "booking 123"


def test_redacting_twice_changes_nothing():
    once = redact_json({"h": "Bearer abcdef123456", "u": "http://h/?token=abc", "token": "t"})
    assert redact_json(once) == once


def test_headers():
    out = redact_headers({"X-Api-Key": "k", "Set-Cookie": "a=b", "X-CSRF-Token": "t", "Accept": "x"})
    assert out == {"X-Api-Key": REDACTED, "Set-Cookie": REDACTED, "X-CSRF-Token": REDACTED, "Accept": "x"}


def test_audit_log_redacts_even_if_the_caller_forgot(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    log.append("x", note="Bearer SECRETVALUE123", nested={"password": "SECRETVALUE123"})
    assert "SECRETVALUE123" not in log.path.read_text() and AuditLog.verify(log.path).ok


def test_ticket_evidence_masks_a_learned_token_in_the_path():
    learn("resettoken-778899")
    path = "/reset/resettoken-778899"
    ex = Exchange("l", "a", "GET", path, "http://127.0.0.1:8000" + path, 200,
                  {"t": "resettoken-778899"}, raw='{"echo":"resettoken-778899"}')
    assert "resettoken-778899" not in json.dumps(ex.evidence())


@pytest.mark.parametrize("unit", ["eyJ", "a-", "token", "cookie: ", "Bearer ", "sk-",
                                  "-----BEGIN PRIVATE KEY-----"])
def test_hostile_text_is_scanned_quickly(unit):
    started = time.perf_counter()
    redact_text(unit * (1_000_000 // len(unit)))
    assert time.perf_counter() - started < 5


def test_cutting_long_text_never_leaves_half_a_secret():
    learn("SECRETVALUE" * 10)
    text = "x " * 32_750 + "SECRETVALUE" * 10 + " tail"  # the cut falls inside the secret
    assert "SECRETVALUE" not in scrub(text)
