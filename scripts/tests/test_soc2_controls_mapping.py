"""docs/compliance/SOC2_CONTROLS.md: every mapped criterion appears once, evidence paths exist, counts match the rows."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOC = (REPO / "docs" / "compliance" / "SOC2_CONTROLS.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")

# Trust Services Criteria 2017 (points of focus revised 2022): the common criteria (33), A1 (3), C1 (2), PI1 (5).
COUNTS = {"CC1": 5, "CC2": 3, "CC3": 4, "CC4": 2, "CC5": 3, "CC6": 8, "CC7": 5, "CC8": 1, "CC9": 2, "A1": 3, "C1": 2, "PI1": 5}
CRITERIA = [f"{group}.{n}" for group, count in COUNTS.items() for n in range(1, count + 1)]
STATUSES = {"Evidence", "Partial", "Not addressed"}


def _rows() -> dict[str, tuple[str, str, str]]:
    rows = {}
    for line in DOC.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 4 and re.fullmatch(r"(CC\d|A1|C1|PI1)\.\d", cells[0]):
            assert cells[0] not in rows, f"{cells[0]} appears twice"
            rows[cells[0]] = (cells[1], cells[2], cells[3])
    return rows


def test_there_are_43_criteria_and_each_is_in_the_matrix_once():
    assert len(CRITERIA) == 43
    assert sorted(_rows()) == sorted(CRITERIA)


def test_every_status_is_known_and_every_row_states_its_gap():
    for criterion, (status, _evidence, gap) in _rows().items():
        assert status in STATUSES, criterion
        assert gap, f"{criterion} has no gap text"


def test_a_row_has_evidence_paths_exactly_when_it_is_not_not_addressed():
    for criterion, (status, evidence, _gap) in _rows().items():
        assert bool(re.findall(r"`[^`]+`", evidence)) == (status != "Not addressed"), criterion


def test_every_evidence_path_exists():
    for criterion, (_status, evidence, _gap) in _rows().items():
        for path in re.findall(r"`([^`]+)`", evidence):
            assert (REPO / path).exists(), f"{criterion}: {path} does not exist"


def test_the_summary_counts_match_the_rows():
    actual = Counter(status for status, _e, _g in _rows().values())
    for status in STATUSES:
        match = re.search(rf"^\| {re.escape(status)} \| (\d+) \|", DOC, flags=re.MULTILINE)
        assert match and int(match.group(1)) == actual[status], status
    assert re.search(r"^\| \*\*Total\*\* \| \*\*43\*\* \|", DOC, flags=re.MULTILINE)


def test_nothing_in_the_matrix_claims_a_criterion_is_met():
    assert "makes no claim that any criterion is met" in " ".join(DOC.split())
    assert not re.search(r"Compliant|✅|readiness\s*:?\s*\d", DOC, flags=re.IGNORECASE)


@pytest.mark.parametrize("text", ["87%", "99.95", "MTTR", "AgentCore-SLO", "DISASTER_RECOVERY", "generate_soc2_report", "Next Audit", "chaos"])
def test_invented_figures_and_files_stay_out(text):
    assert text not in DOC


def test_it_says_what_the_auditor_needs_and_what_is_not_verified():
    for heading in ("## What you have to produce", "## Gaps and what to do", "## Not verified"):
        assert re.search(rf"^{re.escape(heading)}", DOC, flags=re.MULTILINE), heading


def test_the_readme_links_to_it():
    assert "docs/compliance/SOC2_CONTROLS.md" in README
