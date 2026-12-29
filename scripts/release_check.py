"""Refuse a release tag that the repository does not describe.

    uv run python scripts/release_check.py v0.2.0

Passes only when the tag is ``vX.Y.Z``, every ``packages/*/pyproject.toml`` says ``version = "X.Y.Z"``, and
``CHANGELOG.md`` has a ``## [X.Y.Z]`` section. The release workflow runs it before it builds anything, so a tag pushed
by mistake (or before the release commit) builds nothing. Exit code 1 with the reasons on stderr.
"""
from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TAG = re.compile(r"v(\d+\.\d+\.\d+)")


def problems(tag: str, repo: Path = REPO) -> list[str]:
    match = TAG.fullmatch(tag)
    if not match:
        return [f"tag {tag!r} is not vX.Y.Z"]
    version = match.group(1)
    found: list[str] = []
    pyprojects = sorted((repo / "packages").glob("*/pyproject.toml"))
    if not pyprojects:
        found.append("no packages/*/pyproject.toml")
    for path in pyprojects:
        declared = re.search(r'^version\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"), flags=re.MULTILINE)
        if not declared or declared.group(1) != version:
            found.append(f"{path.relative_to(repo).as_posix()} says {declared.group(1) if declared else 'no version'}, the tag says {version}")
    changelog = (repo / "CHANGELOG.md").read_text(encoding="utf-8")
    if not re.search(rf"^## \[{re.escape(version)}\]", changelog, flags=re.MULTILINE):
        found.append(f"CHANGELOG.md has no '## [{version}]' section")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: release_check.py vX.Y.Z", file=sys.stderr)
        return 2
    found = problems(args[0])
    for problem in found:
        print(f"release check: {problem}", file=sys.stderr)
    if not found:
        print(f"{args[0]} matches the packages and the changelog")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
