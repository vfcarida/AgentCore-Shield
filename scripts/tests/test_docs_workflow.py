"""The SDK docs workflow: strict build, pinned actions, least privilege, and publishing only on request."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
PATH = REPO / ".github" / "workflows" / "docs.yml"


def load() -> tuple[str, dict]:
    text = PATH.read_text(encoding="utf-8")
    return text, yaml.safe_load(text)


def test_it_builds_on_pull_requests_and_main_and_only_for_changes_that_can_alter_the_docs():
    _, wf = load()
    triggers = wf[True]  # PyYAML reads the key `on` as the boolean True
    assert set(triggers) == {"push", "pull_request", "workflow_dispatch"}
    assert triggers["push"]["branches"] == ["main"]
    for event in ("push", "pull_request"):
        paths = triggers[event]["paths"]
        assert {"docs/sdk/**", "mkdocs.yml", "packages/strands-agentcore-shield/**", "uv.lock"} <= set(paths)


def test_the_build_is_strict_and_uses_the_lock_file():
    text, wf = load()
    runs = [s.get("run", "") for s in wf["jobs"]["build"]["steps"]]
    assert any("mkdocs build --strict" in r and "--frozen" in r for r in runs)
    assert ":latest" not in text and "pull_request_target" not in text


def test_every_action_is_pinned_to_a_commit():
    text, _ = load()
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses


def test_the_token_is_read_only_except_in_the_deploy_job():
    _, wf = load()
    assert wf["permissions"] == {"contents": "read"}
    assert wf["jobs"]["build"].get("permissions") is None
    assert wf["jobs"]["deploy"]["permissions"] == {"contents": "read", "pages": "write", "id-token": "write"}


def test_nothing_is_published_unless_main_and_the_repository_variable_say_so():
    _, wf = load()
    deploy = wf["jobs"]["deploy"]
    assert deploy["needs"] == "build"
    assert "refs/heads/main" in deploy["if"] and "vars.DOCS_DEPLOY == 'true'" in deploy["if"]
    upload = next(s for s in wf["jobs"]["build"]["steps"] if "upload-pages-artifact" in s.get("uses", ""))
    assert upload["if"] == "env.PUBLISH == 'true'"
    assert "refs/heads/main" in wf["jobs"]["build"]["env"]["PUBLISH"] and "DOCS_DEPLOY" in wf["jobs"]["build"]["env"]["PUBLISH"]


def test_no_expression_is_interpolated_into_a_shell_script():
    _, wf = load()
    for job_name, job in wf["jobs"].items():
        for step in job["steps"]:
            assert "${{" not in step.get("run", ""), (job_name, step.get("name") or step.get("id"))


def test_the_docs_group_is_not_in_the_dev_group_so_the_other_jobs_do_not_install_it():
    groups = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["dependency-groups"]
    assert not any(d.startswith("mkdocs") for d in groups["dev"])
    assert any(d.startswith("mkdocs") for d in groups["docs"]) and any(d.startswith("mkdocstrings") for d in groups["docs"])
