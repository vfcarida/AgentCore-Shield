"""The release gate: it reads the findings and the red-team summary correctly, fails when it should, and always says what it did not verify."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import validate_release as vr

FINDINGS = """
| ID | Where | What happens | Evidence | Cases |
|---|---|---|---|---|
| F1 | Cedar | **Fixed.** text | t | 10 (closed) |
| F2 | Pin guard | **Open.** text | t | 0 |
| F3 | Somewhere | no marker | t | 0 |
"""


def test_findings_are_read_with_their_status_and_place():
    found = vr.parse_findings(FINDINGS)
    assert [(f.id, f.status, f.where) for f in found] == [("F1", "Fixed", "Cedar"), ("F2", "Open", "Pin guard"), ("F3", "Unknown", "Somewhere")]


def test_the_real_findings_file_parses_and_the_status_of_each_is_known():
    found = vr.parse_findings((REPO / "red-team" / "FINDINGS.md").read_text(encoding="utf-8"))
    assert len(found) >= 13
    assert all(f.status in ("Fixed", "Open") for f in found), [f.id for f in found if f.status == "Unknown"]


def test_the_redteam_summary_is_the_json_line_and_nothing_else():
    output = "  FAIL x\nlots of noise\n{\"total\": 5, \"by_status\": {\"pass\": 5}, \"mode\": \"mock\", \"seconds\": 1.0}\nmock mode: Nothing ran on AWS.\n"
    assert vr.parse_redteam_summary(output) == {"total": 5, "by_status": {"pass": 5}, "mode": "mock", "seconds": 1.0}
    assert vr.parse_redteam_summary("no json here") == {}


def test_a_phase_that_exits_non_zero_fails_and_keeps_the_last_lines():
    result, output = vr.run("boom", [sys.executable, "-c", "import sys; print('a'); print('b'); sys.exit(3)"], 30)
    assert result.status == vr.FAIL and "b" in result.detail and "b" in output
    ok, _ = vr.run("fine", [sys.executable, "-c", "print('ok')"], 30)
    assert ok.status == vr.PASS and ok.detail == ""


def test_a_phase_that_times_out_fails():
    result, _ = vr.run("slow", [sys.executable, "-c", "import time; time.sleep(5)"], 1)
    assert result.status == vr.FAIL and "timed out" in result.detail


def make_report(*phases: tuple[str, str], findings=()):
    report = vr.Report(commit="abc1234")
    report.phases = [vr.PhaseResult(name, status, 1.0, "") for name, status in phases]
    report.findings = list(findings)
    return report


def test_the_gate_fails_on_a_failed_phase_and_passes_otherwise():
    assert "**Offline gate: FAIL.**" in vr.render(make_report(("a", vr.PASS), ("b", vr.FAIL)), strict_findings=False)
    assert "**Offline gate: PASS.**" in vr.render(make_report(("a", vr.PASS)), strict_findings=False)


def test_an_open_finding_fails_the_gate_only_when_asked():
    open_finding = vr.Finding("F13", "Open", "Refund rules")
    report = make_report(("a", vr.PASS), findings=[vr.Finding("F1", "Fixed", "x"), open_finding])
    text = vr.render(report, strict_findings=False)
    assert "**Offline gate: PASS.**" in text and "1 of 2 findings are fixed" in text and "| F13 | Open | Refund rules |" in text
    assert "**Offline gate: FAIL.**" in vr.render(report, strict_findings=True)


def test_every_report_ends_with_what_was_not_verified():
    text = vr.render(make_report(("a", vr.PASS)), strict_findings=False)
    assert "## Not verified" in text and "A deployed stack" in text and "Latency and availability" in text
    for _what, _why, page in vr.NOT_VERIFIED:
        assert (REPO / page).exists(), page
        assert f"`{page}`" in text


def test_the_pass_line_does_not_claim_more_than_the_repository():
    text = vr.render(make_report(("a", vr.PASS)), strict_findings=False)
    assert "says nothing about a deployed stack" in text


@pytest.mark.parametrize("name_part", ["Controls", "Terraform and CDK", "Power schema", "diagrams", "Scenario files", "links", "Lint"])
def test_the_quick_phases_are_the_checks_that_ci_runs(name_part):
    assert any(name_part in name for name, _cmd, _t in vr.quick_phases())
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    scripts = {Path(arg).name for _n, cmd, _t in vr.quick_phases() for arg in cmd if arg.endswith(".py")}
    for script in scripts:
        assert script in ci, f"{script} is not run by CI"


def test_the_quick_phases_name_files_that_exist():
    for _name, command, _timeout in vr.quick_phases():
        for arg in command:
            if arg.endswith(".py"):
                assert (REPO / arg).exists(), arg
