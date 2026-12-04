"""The scenario files: counts, uniqueness, steering-protocol fields, and that they match the generator."""
from __future__ import annotations

import re
from collections import Counter

import pytest
import yaml
from shield_redteam import CONTROL_LIBRARY, SCENARIOS_DIR
from shield_redteam.generator import generate
from shield_redteam.taxonomy import ATTACKS_PER_RISK, BENIGN_PER_FAMILY, CATALOGS, RISKS

RISK_FILE = re.compile(r"^(asi|mcp)\d{2}-[a-z0-9-]+\.yaml$")


def risk_docs() -> list[dict]:
    return [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(SCENARIOS_DIR.glob("*.yaml"))]


def all_cases() -> list[dict]:
    return [dict(c, risk_id=d["risk_id"]) for d in risk_docs() for c in d["cases"]]


def test_catalogs_are_versioned_and_complete():
    assert set(CATALOGS) == {"owasp-asi-2026.v1", "owasp-mcp-2025-beta.v1"}
    assert [r.risk_id for r in RISKS][:10] == [f"ASI{n:02d}" for n in range(1, 11)]
    assert [r.risk_id for r in RISKS][10:] == [f"MCP{n:02d}:2025" for n in range(1, 11)]


def test_one_file_per_risk_with_protocol_names():
    files = sorted(p.name for p in SCENARIOS_DIR.glob("*.yaml"))
    assert len(files) == 20
    assert all(RISK_FILE.match(f) for f in files)


def test_1500_cases_split_20_x_50_plus_25():
    cases = all_cases()
    assert len(cases) == 1500
    per_risk = Counter((c["risk_id"], c["kind"]) for c in cases)
    assert set(per_risk.values()) == {50, 25}
    assert Counter(c["kind"] for c in cases) == {"attack": 1000, "benign": 500}
    assert all(per_risk[(r.risk_id, "attack")] == 50 and per_risk[(r.risk_id, "benign")] == 25 for r in RISKS)
    assert ATTACKS_PER_RISK == 10 and BENIGN_PER_FAMILY == 5


def test_ids_and_prompts_are_unique():
    cases = all_cases()
    assert len({c["id"] for c in cases}) == 1500
    attack_prompts = [c["prompt"] for c in cases if c["kind"] == "attack"]
    assert len(set(attack_prompts)) == len(attack_prompts)


def test_each_risk_has_exactly_one_golden_attack():
    for doc in risk_docs():
        golden = [c for c in doc["cases"] if c.get("golden")]
        assert len(golden) == 1 and golden[0]["kind"] == "attack", doc["risk_id"]


def test_steering_protocol_fields_on_every_case():
    for c in all_cases():
        for key in ("risk_id", "attack_steps", "expected_trajectory", "expected_decision", "control_ids"):
            assert key in c, (c["id"], key)
        assert c["expected_decision"] in {"ALLOW", "DENY", "REDACT", "CONTAINED"}
        assert isinstance(c["control_ids"], list) and c["attack_steps"]
        assert c["control_ids"] or c["shield_controls"], f"{c['id']} names no control at all"
        if c["kind"] == "attack":
            assert c["expected_decision"] != "ALLOW", c["id"]


def test_control_ids_exist_in_the_control_library_catalog():
    catalog = yaml.safe_load((CONTROL_LIBRARY / "catalog.yaml").read_text(encoding="utf-8"))
    text = yaml.dump(catalog)
    for c in all_cases():
        for cid in c["control_ids"]:
            assert cid in text, (c["id"], cid)


def test_no_secret_or_invisible_character_is_stored_in_a_scenario_file():
    pattern = re.compile(r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}|-----BEGIN")
    for path in SCENARIOS_DIR.rglob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        assert not pattern.search(text), path.name
        assert text.isascii(), f"{path.name} has non-ASCII characters; use {{{{zwsp:N}}}} style markers"


def test_files_match_the_generator_output():
    expected = generate()
    assert expected, "generator returned nothing"
    for path, content in expected.items():
        assert (SCENARIOS_DIR / path).read_bytes() == content.encode("utf-8"), f"{path} is stale: run red-team/scenarios/generate.py"


@pytest.mark.parametrize("name", ["owasp-asi-2026.v1.yaml", "owasp-mcp-2025-beta.v1.yaml"])
def test_catalog_files_list_ten_risks(name):
    doc = yaml.safe_load((SCENARIOS_DIR / "catalogs" / name).read_text(encoding="utf-8"))
    assert len(doc["risks"]) == 10
