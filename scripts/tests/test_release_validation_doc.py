"""docs/RELEASE_VALIDATION.md quotes the counts of the repository, and the gate reports the same ones."""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "red-team"))
sys.path.insert(0, str(REPO / "scripts"))

import runner
import validate_release as vr

DOC = (REPO / "docs" / "RELEASE_VALIDATION.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")


def _cases(suite: str) -> int:
    return sum(len(d["cases"]) for d in runner.load_documents(suite, None))


def test_the_case_counts_in_the_page_are_the_real_ones():
    owasp, cve, findings = _cases("owasp"), _cases("cve"), _cases("findings")
    assert (owasp, cve, findings) == (1500, 134, 10)
    assert f"{owasp + cve + findings:,}" in DOC and f"{owasp:,} OWASP" in DOC and f"{cve} CVE" in DOC


def test_the_five_cve_suites_are_named_and_exist():
    suites = {d["cve"] for d in runner.load_documents("cve", None)}
    assert len(suites) == 5
    for cve in suites:
        assert cve in DOC


def test_the_number_of_findings_and_the_open_one_match_the_findings_file():
    found = vr.parse_findings((REPO / "red-team" / "FINDINGS.md").read_text(encoding="utf-8"))
    fixed = [f for f in found if f.status == "Fixed"]
    assert f"{len(fixed)} of {len(found)} fixed" in DOC
    assert [f.id for f in found if f.status != "Fixed"] == ["F13"] and "F13 is open" in DOC


def test_the_page_lists_every_phase_the_script_runs():
    for name, *_ in vr.quick_phases():
        keyword = {"Controls": "Controls", "Terraform": "Terraform and CDK", "Power": "power", "diagrams": "diagrams", "Scenario": "scenario files", "links": "links", "Lint": "Lint", "mypy": "mypy", "bandit": "bandit"}
        assert any(word.lower() in DOC.lower() for key, word in keyword.items() if key.lower() in name.lower()), name
    assert "Red-team, all suites" in DOC and "whole test suite" in DOC


def test_the_page_invents_no_result_and_writes_no_stub():
    assert "None of the missing files was written as a stub" in " ".join(DOC.split())
    for invented in ("8m 32s", "p99 <", "validate_cost.py` passes", "42 of 42", "15 of 15"):
        assert invented not in DOC, invented
    assert re.search(r"^## Not verified", DOC, flags=re.MULTILINE)


def test_the_readme_links_to_it():
    assert "docs/RELEASE_VALIDATION.md" in README
