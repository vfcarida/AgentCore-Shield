"""The workspace hooks run on any machine with uv: no bare ``python`` (which is ``python3`` or absent on macOS and Linux)."""

import json
import shlex
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HOOKS = REPO / ".kiro" / "hooks"


def _commands():
    for path in sorted(HOOKS.glob("*.json")):
        for hook in json.loads(path.read_text(encoding="utf-8"))["hooks"]:
            action = hook["action"]
            if action["type"] == "command":
                yield path.name, hook["name"], action["command"]


def test_there_are_command_hooks():
    assert list(_commands())


def test_every_python_hook_runs_through_uv_and_its_script_exists():
    for file, name, command in _commands():
        argv = shlex.split(command)
        assert argv[:3] == ["uv", "run", "python"], f"{file}:{name} must start with 'uv run python', not {argv[:3]}"
        script = REPO / argv[3]
        assert script.is_file(), f"{file}:{name} names a missing script {argv[3]}"
