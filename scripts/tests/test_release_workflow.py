""".github/workflows/release.yml and scripts/release_check.py: a tag builds, attests and drafts; nothing else can."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import release_check as rc

PATH = REPO / ".github" / "workflows" / "release.yml"
TEXT = PATH.read_text(encoding="utf-8")
WORKFLOW = yaml.safe_load(TEXT)
ON = WORKFLOW.get("on") or WORKFLOW[True]
JOBS = WORKFLOW["jobs"]
DOC = (REPO / "docs" / "RELEASING.md").read_text(encoding="utf-8")


def steps(job: str) -> list[dict]:
    return JOBS[job]["steps"]


def step(job: str, uses_prefix: str) -> dict:
    return next(s for s in steps(job) if str(s.get("uses", "")).startswith(uses_prefix))


# ---- triggers and permissions --------------------------------------------------------------------------------------

def test_only_a_version_tag_or_a_manual_dry_run_starts_it():
    assert set(ON) == {"push", "workflow_dispatch"}
    assert ON["push"] == {"tags": ["v*.*.*"]}
    assert "pull_request_target" not in TEXT and "pull_request" not in ON


def test_the_token_is_read_only_unless_a_job_asks_and_only_the_release_job_can_write_contents():
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert JOBS["build"]["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    assert JOBS["release"]["permissions"] == {"contents": "write"}


def test_every_action_is_pinned_by_commit_and_no_secret_or_latest_tag_is_used():
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", TEXT, flags=re.MULTILINE)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert "secrets." not in TEXT and ":latest" not in TEXT
    for job in JOBS.values():
        for s in job["steps"]:
            if str(s.get("uses", "")).startswith("actions/checkout@"):
                assert s["with"]["persist-credentials"] is False


def test_untrusted_github_values_reach_the_shell_only_through_env():
    for job in JOBS.values():
        for s in job["steps"]:
            assert "${{" not in str(s.get("run", "")), s.get("name")


# ---- what the build does -------------------------------------------------------------------------------------------

def test_the_tag_is_checked_before_anything_is_built():
    names = [s.get("name", s.get("uses", "")) for s in steps("build")]
    check = next(i for i, s in enumerate(steps("build")) if "release_check.py" in str(s.get("run", "")))
    build = next(i for i, s in enumerate(steps("build")) if "uv build" in str(s.get("run", "")))
    gate = next(i for i, s in enumerate(steps("build")) if "validate_release.py" in str(s.get("run", "")))
    assert check < gate < build, names
    assert steps("build")[check]["if"] == "github.ref_type == 'tag'"


def test_it_builds_the_sdk_the_verified_lambdas_the_canary_and_an_sbom():
    run = " ".join(str(s.get("run", "")) for s in steps("build"))
    assert "uv build --package strands-agentcore-shield" in run
    assert "build_lambdas.py --out" in run and "build_lambdas.py --verify" in run
    assert "build_canary.py --out" in run
    assert step("build", "anchore/sbom-action@")["with"]["format"] == "cyclonedx-json"


def test_the_release_files_are_flat_and_unique():
    run = " ".join(str(s.get("run", "")) for s in steps("build"))
    for renamed in ("dist/lambdas-manifest.json", "dist/lambdas-pins.json", "dist/canary-manifest.json"):
        assert renamed in run
    assert "-maxdepth 1" in run and "SHA256SUMS" in run


def test_provenance_covers_every_checksummed_file_and_only_for_a_tag():
    attest = step("build", "actions/attest-build-provenance@")
    assert attest["with"] == {"subject-checksums": "dist/SHA256SUMS"} and attest["if"] == "github.ref_type == 'tag'"
    order = [str(s.get("uses", "")) + str(s.get("run", "")) for s in steps("build")]
    assert next(i for i, o in enumerate(order) if "SHA256SUMS" in o and "sha256sum" in o) < next(i for i, o in enumerate(order) if "attest-build-provenance" in o)


def test_the_release_is_a_draft_made_only_for_a_tag():
    release = JOBS["release"]
    assert release["needs"] == "build" and release["if"] == "github.ref_type == 'tag'"
    run = " ".join(str(s.get("run", "")) for s in release["steps"])
    assert "gh release create" in run and "--draft" in run and "--verify-tag" in run
    assert "gh release edit" not in run and "--latest" not in run


def test_nothing_is_published_to_a_package_index_or_a_registry():
    for word in ("twine upload", "uv publish", "pypa/gh-action-pypi-publish", "docker push", "packages: write"):
        assert word not in TEXT, word


# ---- release_check -------------------------------------------------------------------------------------------------

def repo_at(tmp_path: Path, version: str, changelog_version: str | None) -> Path:
    (tmp_path / "packages" / "sdk").mkdir(parents=True)
    (tmp_path / "packages" / "sdk" / "pyproject.toml").write_text(f'[project]\nname = "sdk"\nversion = "{version}"\n', encoding="utf-8")
    heading = f"## [{changelog_version}] - 2027-01-10\n" if changelog_version else ""
    (tmp_path / "CHANGELOG.md").write_text(f"# Changelog\n\n## [Unreleased]\n\n{heading}", encoding="utf-8")
    return tmp_path


def test_a_tag_that_matches_the_packages_and_the_changelog_passes(tmp_path):
    assert rc.problems("v0.2.0", repo_at(tmp_path, "0.2.0", "0.2.0")) == []


@pytest.mark.parametrize(("tag", "version", "changelog", "expected"), [
    ("v0.2", "0.2.0", "0.2.0", "is not vX.Y.Z"),
    ("0.2.0", "0.2.0", "0.2.0", "is not vX.Y.Z"),
    ("v0.2.0-rc1", "0.2.0", "0.2.0", "is not vX.Y.Z"),
    ("v0.2.0", "0.1.0", "0.2.0", "says 0.1.0, the tag says 0.2.0"),
    ("v0.2.0", "0.2.0", None, "has no '## [0.2.0]' section"),
])
def test_a_tag_the_repository_does_not_describe_is_refused(tmp_path, tag, version, changelog, expected):
    found = rc.problems(tag, repo_at(tmp_path, version, changelog))
    assert any(expected in p for p in found), found


def test_the_current_repository_is_not_ready_for_any_tag():
    """Nothing has been released: 0.1.0 has no changelog section yet, so even v0.1.0 is refused today."""
    assert any("CHANGELOG.md has no" in p for p in rc.problems("v0.1.0"))


def test_the_command_line(capsys):
    assert rc.main([]) == 2
    assert rc.main(["v0.1.0"]) == 1
    assert "release check:" in capsys.readouterr().err


# ---- the doc -------------------------------------------------------------------------------------------------------

def test_the_doc_says_how_to_verify_and_that_it_has_not_run():
    flat = " ".join(DOC.split())
    assert "gh attestation verify" in flat and "sha256sum -c SHA256SUMS" in flat
    assert re.search(r"^## Not verified", DOC, flags=re.MULTILINE)
    assert "has not run" in flat
