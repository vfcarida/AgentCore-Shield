"""CHANGELOG.md, the readiness page and the README badges say only what the repository shows, and the review tools are wired into CI."""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import validate_release as vr

CHANGELOG = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
READINESS = (REPO / "docs" / "PRODUCTION_READINESS.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
CI = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
FLAT_READINESS = " ".join(READINESS.split())


def test_the_changelog_has_no_release_that_never_happened():
    versions = re.findall(r"^## \[([^\]]+)\]", CHANGELOG, flags=re.MULTILINE)
    assert versions == ["Unreleased"]
    assert "Nothing has been released" in " ".join(CHANGELOG.split())
    pyprojects = [p for p in (REPO / "packages").glob("*/pyproject.toml")]
    assert pyprojects and all('version = "0.1.0"' in p.read_text(encoding="utf-8") for p in pyprojects)


def test_the_changelog_and_the_readiness_page_carry_no_invented_figure():
    for text in (CHANGELOG, READINESS):
        for invented in ("4.8/5.0", "4.2/5.0", "-27%", "99.95", "87%", "83%", "100% coverage", "100% pass", "Production-Ready", "Reference-Level", "15 CVE", "42 findings"):
            assert invented not in text, invented


def test_the_changelog_counts_are_the_real_ones():
    assert "1,500 OWASP cases, 134 CVE cases" in CHANGELOG
    assert "43 criteria" in CHANGELOG and "19 categories" in CHANGELOG


def test_the_readiness_page_has_unchecked_boxes_and_says_what_is_not_verified():
    assert len(re.findall(r"^- \[ \] ", READINESS, flags=re.MULTILINE)) >= 10
    assert re.search(r"^## Not verified", READINESS, flags=re.MULTILINE)
    assert "Nothing here is a statement that the system is \"production ready\"" in FLAT_READINESS
    assert "It is not 100" in FLAT_READINESS


def test_the_release_steps_are_left_to_the_owner_and_nothing_was_uploaded():
    assert "these steps need the owner" in FLAT_READINESS
    assert "Nobody has released this repository" in FLAT_READINESS
    assert not (REPO / "dist").exists() or not list((REPO / "dist").glob("*.whl"))


def test_the_readme_badges_read_real_workflows_and_claim_no_metric():
    head = README[:1500]
    for name in ("ci.yml", "security.yml"):
        assert f"actions/workflows/{name}/badge.svg" in head and (REPO / ".github" / "workflows" / name).exists()
    for forbidden in ("badge/tests", "badge/coverage", "badge/maturity", "img.shields.io/pypi", "Production-Ready"):
        assert forbidden not in README, forbidden


def test_mypy_and_bandit_run_in_ci_and_in_the_gate_with_the_same_scope():
    assert "uv run mypy packages/strands-agentcore-shield/src" in CI
    assert "uv run bandit -r packages/strands-agentcore-shield/src interceptors tools agents scripts control-library red-team benchmarks -ll" in CI
    names = [name for name, _cmd, _t in vr.quick_phases()]
    assert any("mypy" in n for n in names) and any("bandit" in n for n in names)
    bandit = next(cmd for name, cmd, _t in vr.quick_phases() if "bandit" in name)
    assert bandit[bandit.index("-r") + 1 : bandit.index("-ll")] == ["packages/strands-agentcore-shield/src", "interceptors", "tools", "agents", "scripts", "control-library", "red-team", "benchmarks"]


def test_the_tools_are_in_the_lock_so_ci_and_the_gate_use_the_same_versions():
    lock = (REPO / "uv.lock").read_text(encoding="utf-8")
    for tool in ("bandit", "mypy", "pytest-cov"):
        assert f'name = "{tool}"' in lock, tool


def test_every_nosec_in_the_source_has_its_reason_on_the_line_above():
    count = 0
    for path in REPO.glob("**/*.py"):
        if any(part in (".venv", "node_modules", ".terraform", "dist", "site") for part in path.parts):
            continue
        lines = path.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")
        for i, line in enumerate(lines):
            if "# nosec" in line and path.name != "test_release_artifacts.py":
                count += 1
                assert i > 0 and lines[i - 1].strip().startswith("#"), f"{path.relative_to(REPO)}:{i + 1} has a nosec without a reason above it"
    assert count >= 7
