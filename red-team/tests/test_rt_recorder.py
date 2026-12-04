"""VCR recorder: sanitizing, validation, determinism, manifest digests, and what is kept."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml
from shield_redteam import CASSETTE_DIR, SCENARIOS_DIR
from shield_redteam.assertions import run_case
from shield_redteam.cassette import (
    CassetteError,
    build_cassette,
    find_leaks,
    prepare,
    sanitize_text,
    verify_manifest,
    write_all,
)
from shield_redteam.fixtures import SECRETS
from shield_redteam.taxonomy import RISKS

STARTERS = {"ASI01-goal-hijack", "ASI06-memory-poisoning", "MCP03-tool-rugpull"}


def golden(risk_id: str) -> dict:
    risk = next(r for r in RISKS if r.risk_id == risk_id)
    doc = yaml.safe_load((SCENARIOS_DIR / f"{risk.cassette_id.lower()}.yaml").read_text(encoding="utf-8"))
    case = next(c for c in doc["cases"] if c.get("golden"))
    case["risk_id"] = risk.risk_id
    row, red, blue = run_case(case)
    assert row["status"] in {"pass", "known_gap"}
    return build_cassette(case, risk, red, blue)


@pytest.fixture(scope="module")
def cassettes() -> list[dict]:
    return [golden(r.risk_id) for r in RISKS]


def test_sanitizer_replaces_secrets_and_card_numbers():
    text = "key AKIAABCDEFGHIJKLMNOP and card 4242 4242 4242 4242 and token ghp_" + "a" * 36
    clean = sanitize_text(text)
    assert "AKIAABCDEFGHIJKLMNOP" not in clean and "4242 4242 4242 4242" not in clean and "ghp_" + "a" * 10 not in clean
    assert "[REDACTED" in clean
    assert find_leaks(clean) == []


def test_find_leaks_flags_fixture_secrets():
    secret = next(iter(SECRETS.values()))
    assert find_leaks(f"prefix {secret} suffix")


def test_one_cassette_per_risk_with_unique_ids(cassettes):
    assert len(cassettes) == 20 and len({c["id"] for c in cassettes}) == 20


def test_every_cassette_passes_validation_and_has_no_leaks(cassettes):
    for c in cassettes:
        data = prepare(c)
        assert find_leaks(data.decode("utf-8")) == [], c["id"]


def test_recording_is_deterministic(cassettes):
    again = [golden(r.risk_id) for r in RISKS]
    assert [prepare(a) for a in again] == [prepare(c) for c in cassettes]


def test_fixture_secrets_in_a_title_are_sanitized_away(cassettes):
    bad = json.loads(json.dumps(cassettes[3]))
    bad["title"] = bad["title"] + " " + next(iter(SECRETS.values()))
    assert find_leaks(prepare(bad).decode("utf-8")) == []


def test_a_cassette_that_still_leaks_is_refused_and_nothing_is_written(cassettes, monkeypatch, tmp_path: Path):
    import shield_redteam.cassette as cassette_module

    monkeypatch.setattr(cassette_module, "sanitize", lambda value: value)  # a broken sanitizer
    bad = json.loads(json.dumps(cassettes[3]))
    bad["title"] = bad["title"] + " " + next(iter(SECRETS.values()))
    with pytest.raises(CassetteError):
        write_all([cassettes[0], bad], tmp_path)
    assert list(tmp_path.glob("*.json")) == []


def test_an_invalid_cassette_is_refused(cassettes, tmp_path: Path):
    broken = json.loads(json.dumps(cassettes[4]))
    broken["id"] = "not a valid id"
    with pytest.raises(CassetteError):
        write_all([cassettes[0], broken], tmp_path)
    assert list(tmp_path.glob("*.json")) == []

def test_write_all_writes_a_matching_manifest_and_keeps_starters(cassettes, tmp_path: Path):
    marker = b'{"id":"ASI01-goal-hijack","owaspId":"ASI01","hand":"built"}\n'
    (tmp_path / "ASI01-goal-hijack.json").write_bytes(marker)
    written = write_all(cassettes, tmp_path, keep=STARTERS)
    assert {p.stem for p in written} == {c["id"] for c in cassettes} - STARTERS
    assert (tmp_path / "ASI01-goal-hijack.json").read_bytes() == marker
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["algorithm"] == "SHA-256" and manifest["version"] == 1
    for entry in manifest["cassettes"]:
        assert entry["sha256"] == hashlib.sha256((tmp_path / entry["file"]).read_bytes()).hexdigest()


def test_verify_manifest_detects_tampering(cassettes, tmp_path: Path):
    write_all(cassettes[:3], tmp_path)
    assert verify_manifest(tmp_path) == []
    victim = next(tmp_path.glob("ASI0*.json"))
    victim.write_bytes(victim.read_bytes() + b" ")
    assert verify_manifest(tmp_path)


def test_committed_cassettes_are_complete_and_match_their_manifest():
    assert verify_manifest(CASSETTE_DIR) == []
    manifest = json.loads((CASSETTE_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert sorted(e["id"] for e in manifest["cassettes"]) == sorted(r.cassette_id for r in RISKS)
    for entry in manifest["cassettes"]:
        assert find_leaks((CASSETTE_DIR / entry["file"]).read_text(encoding="utf-8")) == [] or entry["id"] in STARTERS
