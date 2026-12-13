"""docs/compliance/NIST_AI_RMF_MAPPING.md: all 19 categories appear once, evidence paths exist, no invented claims."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOC = (REPO / "docs" / "compliance" / "NIST_AI_RMF_MAPPING.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")

# NIST AI 100-1: GOVERN 6 categories, MAP 5, MEASURE 4, MANAGE 4 (19 in all).
CATEGORIES = [f"GOVERN {n}" for n in range(1, 7)] + [f"MAP {n}" for n in range(1, 6)] + [f"MEASURE {n}" for n in range(1, 5)] + [f"MANAGE {n}" for n in range(1, 5)]
STATUSES = {"Evidence", "Partial", "Not addressed"}


def _rows() -> dict[str, tuple[str, str, str]]:
    rows = {}
    for line in DOC.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 4 and re.fullmatch(r"(GOVERN|MAP|MEASURE|MANAGE) \d", cells[0]):
            assert cells[0] not in rows, f"{cells[0]} appears twice"
            rows[cells[0]] = (cells[1], cells[2], cells[3])
    return rows


def test_there_are_nineteen_categories_and_each_is_in_the_matrix_once():
    assert len(CATEGORIES) == 19
    assert sorted(_rows()) == sorted(CATEGORIES)


def test_every_status_is_a_known_value_and_every_gap_is_stated():
    for category, (status, _evidence, gap) in _rows().items():
        assert status in STATUSES, category
        assert gap, f"{category} has no gap text"


def test_a_category_without_evidence_paths_is_marked_not_addressed_and_the_reverse():
    for category, (status, evidence, _gap) in _rows().items():
        assert bool(re.findall(r"`[^`]+`", evidence)) == (status != "Not addressed"), category


def test_every_evidence_path_exists():
    for category, (_status, evidence, _gap) in _rows().items():
        for path in re.findall(r"`([^`]+)`", evidence):
            assert (REPO / path).exists(), f"{category}: {path} does not exist"


@pytest.mark.parametrize("text", ["83%", "85%", "MTTR", "99.95", "$2.10", "AgentCore-Audit", "dogwood-temporal"])
def test_invented_figures_stay_out(text):
    assert text not in DOC


def test_it_does_not_claim_conformance_and_says_what_is_unverified():
    assert "makes no claim of conformance" in DOC
    assert re.search(r"^## Not verified", DOC, flags=re.MULTILINE)


def test_the_readme_links_to_it():
    assert "docs/compliance/NIST_AI_RMF_MAPPING.md" in README
