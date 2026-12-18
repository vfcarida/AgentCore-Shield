"""docs/LIVE_BENCHMARKS.md names flags that exist, and claims no result that was not measured."""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOC = (REPO / "docs" / "LIVE_BENCHMARKS.md").read_text(encoding="utf-8")
FLAT = " ".join(DOC.split())
RUNNER = (REPO / "red-team" / "runner.py").read_text(encoding="utf-8")
MATRIX = (REPO / "benchmarks" / "run_matrix.py").read_text(encoding="utf-8")
RT_README = (REPO / "red-team" / "README.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")


def _commands(prefix: str) -> list[str]:
    return [" ".join(line.split()) for line in re.findall(r"^\s+(uv run python " + re.escape(prefix) + r".*)$", DOC, flags=re.MULTILINE)]


def test_every_flag_in_a_runner_command_exists():
    commands = _commands("red-team/runner.py")
    assert commands
    for command in commands:
        for flag in re.findall(r"--[a-z-]+", command):
            assert f'"{flag}"' in RUNNER, f"{flag} is not an option of runner.py"


def test_every_flag_in_a_matrix_command_exists():
    commands = _commands("benchmarks/run_matrix.py")
    assert commands
    for command in commands:
        for flag in re.findall(r"--[a-z-]+", command):
            assert f'"{flag}"' in MATRIX, f"{flag} is not an option of run_matrix.py"


def test_the_flags_the_page_names_in_prose_exist():
    for flag in ("--max-calls", "--dry-run", "--strict", "--limit", "--scenario", "--report"):
        assert f'"{flag}"' in RUNNER, flag
    for flag in ("--max-usd", "--prices", "--limit-cases"):
        assert f'"{flag}"' in MATRIX, flag


def test_the_default_cap_and_the_plan_are_the_numbers_of_the_code():
    assert "DEFAULT_MAX_CALLS = 4000" in RUNNER and "4,000 by default" in DOC
    assert "7,500 Converse calls" in DOC and "1,500 cases and 5 models" in DOC


def test_the_page_says_no_live_run_has_happened_and_gives_no_result():
    assert "Neither tool has run against AWS" in FLAT
    assert "No live run has happened" in FLAT
    for invented in ("$398", "847ms", "1,243", "100% pass", "99.6%", "$0.0364", "$0.0266"):
        assert invented not in DOC, invented
    assert not re.search(r"p99\s*[:=]?\s*\d", DOC)


def test_an_unanswered_request_invalidates_the_run_as_the_page_says():
    assert "INVALID RUN" in DOC and "INVALID RUN" in RUNNER
    assert "transport_errors" in DOC and "transport_errors" in RUNNER


def test_the_page_warns_about_the_unprotected_gateway_and_the_token():
    assert "The Red Gateway is the Gateway without the Shield" in FLAT
    assert "narrowest scope" in FLAT and "never prints it" in FLAT


def test_the_readmes_link_to_the_page():
    assert "docs/LIVE_BENCHMARKS.md" in README and "LIVE_BENCHMARKS.md" in RT_README
