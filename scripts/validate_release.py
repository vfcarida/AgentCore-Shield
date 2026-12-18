#!/usr/bin/env python3
"""One command for everything about the repository that can be checked without AWS, and a list of what cannot.

    uv run python scripts/validate_release.py                       # all phases
    uv run python scripts/validate_release.py --skip-pytest         # the quick phases only
    uv run python scripts/validate_release.py --report release-report.md --strict-findings

Phases (the same checks as CI, plus the red-team run in strict mode): controls, Terraform and CDK parity, the power
schema, the generated diagrams and scenarios, links, lint, the red-team suites in mock mode (all, and the CVE suites alone),
and the test suite. It also reads ``red-team/FINDINGS.md`` and lists every finding that is not fixed.

The exit code is 1 when a phase fails, and, with ``--strict-findings``, when a finding is open. A pass means the
repository is consistent and its offline checks hold. It says nothing about a deployed stack: the report ends with the
list of what was not verified and why. Terraform and CDK tests run in CI; run them here with the helpers in docs/ if needed.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable

PASS, FAIL = "PASS", "FAIL"

# What no offline run can show. Each entry names the page that explains it.
NOT_VERIFIED = (
    ("A deployed stack", "Nothing has been applied to an AWS account. Every template is tested with mock providers or template assertions.", "docs/LIVE_BENCHMARKS.md"),
    ("The six layers end to end on AWS", "The red-team harness runs the repository's code and models Cedar, Guardrails, Automated Reasoning and Titan.", "docs/ARCHITECTURE.md"),
    ("Latency and availability against an SLO", "No request has been sent to a Gateway. The SLO dashboard and the canary have never shown data.", "docs/SLO.md"),
    ("Cost", "No bill exists. The repository holds no price, and the cost figures in older documents are targets, not measurements.", "docs/FINOPS_AND_BUDGET.md"),
    ("The CloudTrail trail, the erasure function, the canary and the alarms", "They are tested as templates and with fakes. None has run in an account.", "docs/AUDIT_LOGGING.md"),
    ("Recovery", "No restore drill has been run.", "docs/RECOVERY.md"),
    ("The security scans on GitHub", "Read the Security scans workflow of the commit you release.", "docs/SECURITY_SCANNING.md"),
)


@dataclass
class PhaseResult:
    name: str
    status: str
    seconds: float
    detail: str = ""


@dataclass
class Finding:
    id: str
    status: str  # Fixed, Open or Unknown
    where: str


@dataclass
class Report:
    commit: str
    phases: list[PhaseResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    redteam: dict[str, dict[str, object]] = field(default_factory=dict)

    @property
    def failed(self) -> list[PhaseResult]:
        return [p for p in self.phases if p.status == FAIL]

    @property
    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.status != "Fixed"]


# ---- reading the outputs ---------------------------------------------------------------------------------------------


def parse_findings(text: str) -> list[Finding]:
    """The rows ``| F<n> | where | **Fixed.** or **Open.** ... |`` of red-team/FINDINGS.md."""
    found = []
    for line in text.replace("\r\n", "\n").split("\n"):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3 and re.fullmatch(r"F\d+", cells[0]):
            status = "Fixed" if "**Fixed.**" in cells[2] else "Open" if "**Open.**" in cells[2] else "Unknown"
            found.append(Finding(cells[0], status, cells[1]))
    return found


def parse_redteam_summary(output: str) -> dict[str, object]:
    """The JSON line that ``red-team/runner.py`` prints last: ``{"total", "by_status", "mode", "seconds"}``."""
    for line in reversed(output.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and '"total"' in line:
            return json.loads(line)
    return {}


# ---- running phases -------------------------------------------------------------------------------------------------


def run(name: str, command: list[str], timeout: int, ok_exit: tuple[int, ...] = (0,)) -> tuple[PhaseResult, str]:
    start = time.monotonic()
    try:
        done = subprocess.run(command, cwd=REPO, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return PhaseResult(name, FAIL, time.monotonic() - start, f"timed out after {timeout} s"), ""
    output = (done.stdout or "") + (done.stderr or "")
    status = PASS if done.returncode in ok_exit else FAIL
    detail = "" if status == PASS else " ".join(output.strip().splitlines()[-3:])[:300]
    return PhaseResult(name, status, time.monotonic() - start, detail), output


def git_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def quick_phases() -> list[tuple[str, list[str], int]]:
    return [
        ("Controls (syntax, parameters, catalog)", [PY, "scripts/kiro-hooks/validate_controls.py", "--all"], 300),
        ("Terraform and CDK use every catalog artifact and parameter", [PY, "infra/terraform/verify_parity.py"], 300),
        ("Power schema", [PY, "scripts/validate_power_schema.py"], 300),
        ("Generated diagrams are current", [PY, "scripts/docs/generate_visuals.py", "--check"], 600),
        ("Scenario files match the generator", [PY, "red-team/scenarios/generate.py", "--check"], 300),
        ("Relative links resolve", [PY, "scripts/docs/check_links.py"], 300),
        ("Lint", [PY, "-m", "ruff", "check", "."], 300),
        ("Types of the SDK (mypy)", [PY, "-m", "mypy", "packages/strands-agentcore-shield/src"], 600),
        ("Security lint, medium and above (bandit)", [PY, "-m", "bandit", "-r", "packages/strands-agentcore-shield/src", "interceptors", "tools", "agents", "scripts", "control-library", "red-team", "benchmarks", "-ll", "-q", "--exclude", "*/tests/*,*/test_*,*/.venv/*,*/node_modules/*,*/pbt/*,*/.terraform/*"], 600),
    ]


def build_report(skip_pytest: bool, skip_redteam: bool) -> Report:
    report = Report(commit=git_commit())
    for name, command, timeout in quick_phases():
        result, _ = run(name, command, timeout)
        report.phases.append(result)
    if not skip_redteam:
        for label, extra in (("all suites", []), ("CVE suites", ["--suite", "cve"])):
            result, output = run(f"Red-team, {label}, mock mode, known gaps count as failures", [PY, "red-team/runner.py", "--mode", "mock", "--strict", *extra], 900)
            summary = parse_redteam_summary(output)
            result.detail = result.detail or f"{summary.get('total', '?')} cases, {summary.get('by_status', {})}"
            report.phases.append(result)
            report.redteam[label] = summary
    if not skip_pytest:
        result, output = run("Test suite", [PY, "-m", "pytest", "-p", "no:cacheprovider", "-q"], 3600)
        last = [line for line in output.strip().splitlines() if "passed" in line or "failed" in line]
        result.detail = result.detail or (last[-1] if last else "")
        report.phases.append(result)
    report.findings = parse_findings((REPO / "red-team" / "FINDINGS.md").read_text(encoding="utf-8"))
    return report


# ---- the report ------------------------------------------------------------------------------------------------------


def render(report: Report, strict_findings: bool) -> str:
    lines = [f"# Release validation, {date.today().isoformat()}, commit {report.commit}", ""]
    gate = "FAIL" if report.failed or (strict_findings and report.open_findings) else "PASS"
    lines += [f"**Offline gate: {gate}.** This says the repository is consistent and its offline checks hold. It says nothing about a deployed stack: see the end of this report.", ""]
    lines += ["## Phases", "", "| Phase | Result | Seconds | Detail |", "|---|---|---|---|"]
    for p in report.phases:
        lines.append(f"| {p.name} | {p.status} | {p.seconds:.0f} | {p.detail.replace('|', '/')} |")
    lines += ["", "## Findings of the red-team and the stacks", ""]
    total = len(report.findings)
    fixed = sum(1 for f in report.findings if f.status == "Fixed")
    lines.append(f"{fixed} of {total} findings are fixed (`red-team/FINDINGS.md`).")
    if report.open_findings:
        lines += ["", "| Finding | Status | Where |", "|---|---|---|"]
        lines += [f"| {f.id} | {f.status} | {f.where} |" for f in report.open_findings]
        lines += ["", "An open finding needs a decision, not a rerun." + (" It fails the gate (`--strict-findings`)." if strict_findings else " It does not fail the gate unless `--strict-findings` is given.")]
    lines += ["", "## Not verified", "", "| What | Why | Where to read |", "|---|---|---|"]
    lines += [f"| {what} | {why} | `{page}` |" for what, why, page in NOT_VERIFIED]
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--skip-pytest", action="store_true", help="skip the test suite (it takes several minutes)")
    parser.add_argument("--skip-redteam", action="store_true", help="skip the red-team runs")
    parser.add_argument("--strict-findings", action="store_true", help="an open finding fails the gate")
    parser.add_argument("--report", type=Path, help="write the report here (Markdown)")
    args = parser.parse_args(argv)
    report = build_report(args.skip_pytest, args.skip_redteam)
    text = render(report, args.strict_findings)
    print(text)
    if args.report:
        args.report.write_text(text, encoding="utf-8", newline="\n")
    return 1 if report.failed or (args.strict_findings and report.open_findings) else 0


if __name__ == "__main__":
    sys.exit(main())
