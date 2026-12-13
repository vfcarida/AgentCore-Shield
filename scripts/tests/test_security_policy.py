"""SECURITY.md: GitHub finds it, it only promises what the project can do, and the README points to it."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
POLICY = (REPO / "SECURITY.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")


def remote_slug() -> str | None:
    try:
        url = subprocess.run(["git", "remote", "get-url", "origin"], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    match = re.search(r"github\.com[:/]([\w.-]+/[\w.-]+?)(?:\.git)?$", url)
    return match.group(1) if match else None


def test_the_policy_is_at_the_root_where_github_looks_for_it():
    assert (REPO / "SECURITY.md").is_file()
    assert POLICY.startswith("# Security policy")


def test_it_has_the_sections_a_reporter_needs():
    for heading in ("## Supported versions", "## Report a vulnerability", "## What to expect", "## Coordinated disclosure", "## Scope", "## Doing research safely"):
        assert heading in POLICY, heading


def test_it_says_not_to_report_in_public_and_gives_a_private_way_that_exists():
    assert "Do not open a public issue" in POLICY
    slug = remote_slug()
    if slug is None:
        pytest.skip("no GitHub remote")
    assert f"https://github.com/{slug}/security/advisories/new" in POLICY


def test_it_has_a_90_day_coordinated_disclosure_target():
    assert "90 days" in POLICY and "Coordinated disclosure" in POLICY


def test_it_names_no_address_or_person_that_was_made_up():
    """The first draft used a domain that does not exist, a Hall of Fame of invented people and legal claims."""
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", POLICY), "an e-mail address: use the private reporting form, or add one that is yours"
    for invented in ("agentcore-shield.dev", "Hall of Fame", "XXXXX", "[Your Name]", "PGP", "swag", "Swag", "t-shirts"):
        assert invented not in POLICY, invented


def test_it_makes_no_legal_claim_it_cannot_back():
    for claim in ("Computer Fraud and Abuse Act", "CFAA", "DMCA", "Exempt", "exempt from"):
        assert claim not in POLICY, claim
    assert "not legal advice" in " ".join(POLICY.split())  # the sentence may wrap


def test_the_supported_version_is_the_real_one():
    version = re.search(r'^version = "([^"]+)"', (REPO / "packages" / "strands-agentcore-shield" / "pyproject.toml").read_text(encoding="utf-8"), re.MULTILINE)
    assert version and f"version {version.group(1)}" in POLICY


def test_the_readme_links_to_it():
    assert "](SECURITY.md)" in README
