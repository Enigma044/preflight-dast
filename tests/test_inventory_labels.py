"""The labelled discovery fixture: its expected labels were written and hashed before the classifier
changed, so the classifier is held to them and not the other way round."""

import hashlib
import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "inventory"
# sha256 of expected.json as first committed. Changing an expectation changes this hash, which shows up in
# review as an edit to the ground truth rather than a quiet fix to make a test pass.
EXPECTED_SHA256 = "dbb4fc7c1435aac638b57a069c0495cafe8f16f44524225cd81a649eb323cd81"


def test_expected_labels_are_the_hashed_ones():
    assert hashlib.sha256((FIXTURE / "expected.json").read_bytes()).hexdigest() == EXPECTED_SHA256


def test_fixture_covers_every_label_and_is_synthetic():
    data = json.loads((FIXTURE / "discovery.json").read_text())
    expected = json.loads((FIXTURE / "expected.json").read_text())
    assert data["synthetic"] is True and "not TBO telemetry" in data["note"]
    labels = {e["label"] for e in expected.values()}
    assert labels >= {"active", "new", "shadow", "zombie", "candidate_zombie"}
