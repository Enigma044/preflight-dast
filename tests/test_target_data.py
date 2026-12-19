"""Defender-side checks: seed list matches the target, and generated traffic has the right shape."""

import json
from pathlib import Path

import pytest
import yaml

from target import bugs, gen_data

SEEDS = Path(__file__).resolve().parent.parent / "seeds" / "seeds.yaml"


@pytest.mark.skipif(not SEEDS.exists(), reason="seeds/ is defender-only and git-ignored")
def test_seed_list_matches_target_switches():
    seeds = yaml.safe_load(SEEDS.read_text("utf-8"))["seeds"]
    assert len(seeds) >= 15
    assert {s["id"] for s in seeds} == set(bugs.BUG_IDS)
    assert len({s["class"] for s in seeds}) >= 7


@pytest.mark.skipif(not SEEDS.exists(), reason="seeds/ is defender-only and git-ignored")
def test_every_seed_points_at_a_real_route_and_known_check_kinds():
    """The scorer matches tickets to seeds by method + endpoint + kind, so a typo would hide a find."""
    import re
    import typing

    from preflight.discovery.invariant_schema import InvariantKind

    def shape(path):
        return re.sub(r"\{[^}]+\}", "{}", path)

    routes = {(m, shape(path)) for m, path, _ in gen_data.flat_routes()}  # includes the identity router
    kinds = set(typing.get_args(InvariantKind))
    for s in yaml.safe_load(SEEDS.read_text("utf-8"))["seeds"]:
        assert {"id", "class", "title", "method", "endpoint", "kinds"} <= set(s), s["id"]
        assert set(s["kinds"]) <= kinds, s["id"]
        if s["endpoint"] != "*":
            assert (s["method"], shape(s["endpoint"])) in routes, s["id"]


def test_generated_logs_have_active_zombie_shadow_shape():
    import random

    rows = gen_data.access_logs(90, random.Random(1))
    recent = [r for r in rows if r["ts"] >= "2026-10-20"]
    assert any(r["path"].startswith("/api/v1/") for r in recent)
    v0 = [r for r in rows if r["path"].startswith("/api/v0/")]
    assert v0 and not [r for r in v0 if r["ts"] >= "2026-10-20"]  # zombie: silent for 30 days
    assert any(r["path"] == "/internal/debug/config" for r in rows)  # shadow


def test_har_is_valid_and_covers_all_roles():
    before = (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys)
    har = gen_data.journeys()
    entries = har["log"]["entries"]
    assert len(entries) > 30
    paths = {e["request"]["url"] for e in entries}
    assert any(p.endswith("/refunds") for p in paths)
    assert all(e["response"]["status"] < 500 for e in entries)
    json.dumps(har)
    # the recorder leaves the build as it found it
    assert (bugs.state.version, bugs.state.mode, set(bugs.state.patched), bugs.state.deploys) == before


def test_identity_routes_have_recent_traffic():
    import random

    recent = [r["path"] for r in gen_data.access_logs(90, random.Random(1)) if r["ts"] >= "2026-10-20"]
    for _, template, _, _ in gen_data.IDENTITY:
        prefix = template.split("{")[0]
        assert any(p == template or (prefix != template and p.startswith(prefix)) for p in recent), template
    assert not any(p.startswith(("/_mail", "/_fixtures")) for p in recent)  # test infrastructure


def test_har_records_identity_journeys_without_one_time_secrets(monkeypatch):
    from target import identity

    issued = []
    real = identity.deliver

    def spy(to, kind, subject, token=None):
        if token:
            issued.append(token)
        return real(to, kind, subject, token)

    monkeypatch.setattr(identity, "deliver", spy)
    har = gen_data.journeys()
    entries = har["log"]["entries"]
    text = json.dumps(har)
    paths = [e["request"]["url"].split(":8000", 1)[1] for e in entries]
    for route in ("/api/v1/auth/step-up", "/api/v1/agency/profile/email",
                  "/api/v1/agency/profile/email/confirm",
                  "/api/v1/auth/password-reset/request", "/api/v1/auth/password-reset/confirm",
                  "/api/v1/wallet", "/api/v1/pnr/PNR-1002"):
        assert route in paths, route
    assert len(issued) == 2 and not any(t in text for t in issued)
    assert not any(p.startswith(("/_mail", "/_fixtures")) for p in paths)
    assert all(e["response"]["status"] < 300 for e in entries)
    assert "set-cookie" not in text.lower()
