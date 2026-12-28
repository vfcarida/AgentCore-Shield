"""docs/compliance/owasp-crosswalk.json and OWASP_CROSSWALK.md: current, complete, and every id they cite exists."""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("generate_owasp_crosswalk", REPO / "scripts" / "docs" / "generate_owasp_crosswalk.py")
assert _spec and _spec.loader
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

DATA = json.loads(gen.JSON_OUT.read_text(encoding="utf-8"))
CATALOG = yaml.safe_load((REPO / "control-library" / "catalog.yaml").read_text(encoding="utf-8"))
README = (REPO / "README.md").read_text(encoding="utf-8")


def test_the_committed_files_match_a_fresh_generation():
    assert gen.main(["--check"]) == 0


def test_every_one_of_the_twenty_risks_appears_once_in_taxonomy_order():
    assert [r["id"] for r in DATA["risks"]] == [r.risk_id for r in gen.RISKS]
    assert len(DATA["risks"]) == 20


def test_the_2026_ids_are_the_2025_ids_renumbered_and_every_id_is_in_its_edition():
    renumbering = DATA["renumbering_2025_to_2026"]
    assert sorted(renumbering.values()) == [f"LLM{n:02d}" for n in range(1, 11)]
    for r in DATA["risks"]:
        assert set(r["llm_2025"]) <= set(DATA["editions"]["llm-2025"]["risks"]), r["id"]
        assert r["llm_2026"] == [renumbering[x] for x in r["llm_2025"]], r["id"]
        assert r["llm_2025"] or r["llm_note"], f"{r['id']}: no LLM entry and no note"


def test_the_renamed_entry_is_hidden_context_exposure():
    assert DATA["editions"]["llm-2025"]["risks"]["LLM07"] == "System Prompt Leakage"
    assert DATA["editions"]["llm-2026"]["risks"][DATA["renumbering_2025_to_2026"]["LLM07"]] == "Hidden Context Exposure"


def test_control_ids_are_exactly_the_catalog_artifacts_that_cite_the_risk():
    for r in DATA["risks"]:
        citing = [a["id"] for a in CATALOG["artifacts"] if r["id"] in [str(x) for x in a["owasp"]]]
        assert r["control_ids"] == citing, r["id"]
        assert r["library_coverage"] == ("covered" if citing else "gap")


def test_every_policy_statement_is_an_id_of_the_control_library():
    known = gen.statement_ids()
    for r in DATA["risks"]:
        assert set(r["policy_statements"]) <= known, r["id"]


def test_every_scenario_exists_and_holds_its_golden_case():
    for r in DATA["risks"]:
        doc = yaml.safe_load((REPO / r["scenario"]).read_text(encoding="utf-8"))
        assert doc["risk_id"] == r["id"] and doc["cassette_id"] == r["cassette_id"]
        golden = [c["id"] for c in doc["cases"] if c.get("golden")]
        assert golden == [r["golden_case"]]


@pytest.mark.parametrize("broken", [
    lambda m: m["risks"].pop("ASI07"),
    lambda m: m["risks"]["ASI01"].update(llm_2025=["LLM11"]),
    lambda m: m["risks"]["ASI07"].pop("note"),
    lambda m: m["renumbering"].update(LLM01="LLM02"),
])
def test_a_broken_mapping_is_refused(monkeypatch, broken):
    mapping = yaml.safe_load(gen.MAPPING.read_text(encoding="utf-8"))
    broken(mapping)
    monkeypatch.setattr(gen.yaml, "safe_load", lambda _text: mapping)
    with pytest.raises(ValueError):
        gen.load_mapping()


def test_the_doc_states_what_is_unverified_and_the_readme_links_to_it():
    doc = gen.MD_OUT.read_text(encoding="utf-8")
    assert re.search(r"^## Not verified", doc, flags=re.MULTILINE)
    assert "not re-read against the OWASP page" in doc
    assert "docs/compliance/OWASP_CROSSWALK.md" in README
