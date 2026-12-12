"""Things that passed on a Windows machine and broke the Linux CI: a byte order mark and line endings in compared files."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
BOM = b"\xef\xbb\xbf"


def tracked_files() -> list[Path]:
    git = shutil.which("git")
    if git is None or not (REPO / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run([git, "ls-files", "-z"], cwd=REPO, capture_output=True, check=True).stdout.decode("utf-8")
    return [REPO / name for name in out.split("\0") if name and (REPO / name).is_file()]


def test_no_tracked_file_starts_with_a_byte_order_mark():
    """A BOM made `pnpm/action-setup` fail on package.json ("Unexpected token") and would break any JSON, YAML or TOML reader."""
    with_bom = [str(p.relative_to(REPO)) for p in tracked_files() if p.read_bytes()[:3] == BOM]
    assert not with_bom, with_bom


def test_tracked_package_json_files_are_plain_utf_8_json():
    packages = [p for p in tracked_files() if p.name == "package.json"]
    assert packages, "no package.json is tracked"
    for path in packages:
        data = path.read_bytes()
        assert data[:3] != BOM, path
        json.loads(data.decode("utf-8"))


def test_the_generated_svgs_have_unix_line_endings():
    """generate_visuals.py --check compares the SVGs byte for byte, and matplotlib writes CRLF on Windows and LF on Linux."""
    svgs = sorted((REPO / "docs" / "assets").glob("*.svg"))
    assert len(svgs) == 5
    assert [s.name for s in svgs if b"\r" in s.read_bytes()] == []

def _index_modes() -> dict[str, str]:
    git = shutil.which("git")
    if git is None or not (REPO / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run([git, "ls-files", "-s", "-z"], cwd=REPO, capture_output=True, check=True).stdout.decode("utf-8")
    modes = {}
    for entry in out.split("\0"):
        meta, _, name = entry.partition("\t")
        if name:
            modes[name] = meta.split()[0]
    return modes


def test_python_scripts_with_a_shebang_are_executable_and_the_others_are_not():
    """ruff checks this on Linux (EXE001, EXE002) and cannot on Windows, where the CI broke while the local run passed.

    On Windows, set the bit with `git update-index --chmod=+x <file>`.
    """
    modes = _index_modes()
    wrong = []
    for name, mode in sorted(modes.items()):
        path = REPO / name
        if not name.endswith(".py") or not path.is_file() or mode not in ("100644", "100755"):
            continue
        has_shebang = path.read_bytes()[:2] == b"#!"
        if has_shebang != (mode == "100755"):
            wrong.append(f"{name} ({mode}, {'has' if has_shebang else 'no'} shebang)")
    assert not wrong, wrong
