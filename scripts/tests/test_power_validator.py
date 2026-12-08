"""The power validator accepts the real package and rejects each kind of violation."""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
REPO = SCRIPTS.parent
POWER = REPO / "power" / "agentcore-shield-power"


def _load():
    spec = importlib.util.spec_from_file_location("validate_power_schema", SCRIPTS / "validate_power_schema.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["validate_power_schema"] = module
    spec.loader.exec_module(module)
    return module


vps = _load()


@pytest.fixture()
def power(tmp_path: Path, monkeypatch) -> Path:
    """A writable copy of the power. The executable bit lives in the git index, so it is not tested on copies."""
    dest = tmp_path / "agentcore-shield-power"
    shutil.copytree(POWER, dest)
    monkeypatch.setattr(vps, "is_executable", lambda path: (True, "test"))
    return dest


def run(power: Path, marketplace: Path | None = None):
    report = vps.Report()
    manifest = vps.check_manifest(power, report)
    vps.check_mcp(power, report, manifest)
    vps.check_layout(power, report)
    vps.check_skills(power, report, run=False)
    if marketplace:
        vps.check_marketplace(marketplace, power, report)
    return {i.code for i in report.errors}, report


def edit_json(path: Path, fn) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    fn(data)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def test_the_real_power_passes(capsys):
    assert vps.main([]) == 0
    assert "checks passed" in capsys.readouterr().out


def test_the_copy_is_clean(power):
    codes, report = run(power)
    assert codes == set(), [i for i in report.issues]


@pytest.mark.parametrize("key", ["icon", "supportUrl", "mcpServers", "skills"])
def test_unknown_manifest_keys_are_rejected(power, key):
    edit_json(power / "plugin.json", lambda d: d.__setitem__(key, "x"))
    codes, _ = run(power)
    assert "unknown-key" in codes and "official-schema" in codes


def test_unknown_author_key_is_rejected(power):
    edit_json(power / "plugin.json", lambda d: d["author"].__setitem__("twitter", "x"))
    assert "unknown-key" in run(power)[0]


@pytest.mark.parametrize("name", ["Agent-Shield", "-lead", "dou--ble", "dot..dot", "x" * 65, ""])
def test_bad_plugin_names_are_rejected(power, name):
    edit_json(power / "plugin.json", lambda d: d.__setitem__("name", name))
    assert "name" in run(power)[0]


def test_wrong_schema_id_and_missing_keywords_are_rejected(power):
    def mutate(d):
        d["$schema"] = "https://agent-plugins.org/schemas/0.9.0/plugin.schema.json"
        d["keywords"].remove("dogwood")

    edit_json(power / "plugin.json", mutate)
    codes, _ = run(power)
    assert {"schema-id", "keywords"} <= codes


@pytest.mark.parametrize("kind", ["sse", "streamable-http"])
def test_only_stdio_is_allowed(power, kind):
    def mutate(d):
        d["mcpServers"]["mcp-proxy-for-aws"] = {"type": kind, "url": "https://example.com/mcp"}

    edit_json(power / "mcp.json", mutate)
    assert "transport" in run(power)[0]


def test_secret_placeholders_and_secret_env_are_rejected(power):
    def mutate(d):
        env = d["mcpServers"]["awslabs.amazon-bedrock-agentcore-mcp-server"]["env"]
        env["AWS_SECRET_ACCESS_KEY"] = "${AWS_SECRET_ACCESS_KEY}"

    edit_json(power / "mcp.json", mutate)
    assert {"placeholder", "secret"} <= run(power)[0]


def test_a_credential_literal_is_rejected(power):
    def mutate(d):
        d["mcpServers"]["mcp-proxy-for-aws"]["args"].append("AKIAABCDEFGHIJKLMNOP")

    edit_json(power / "mcp.json", mutate)
    assert "secret" in run(power)[0]


def test_plugin_variables_are_allowed(power):
    def mutate(d):
        d["mcpServers"]["mcp-proxy-for-aws"]["env"] = {"CACHE": "${PLUGIN_DATA}/cache"}
        d["mcpServers"]["mcp-proxy-for-aws"]["cwd"] = "${PLUGIN_ROOT}"

    edit_json(power / "mcp.json", mutate)
    assert "placeholder" not in run(power)[0]


@pytest.mark.parametrize("spec", ["awslabs.amazon-bedrock-agentcore-mcp-server@latest", "awslabs.amazon-bedrock-agentcore-mcp-server", "awslabs.amazon-bedrock-agentcore-mcp-server>=0.2"])
def test_unpinned_packages_are_rejected(power, spec):
    edit_json(power / "mcp.json", lambda d: d["mcpServers"]["awslabs.amazon-bedrock-agentcore-mcp-server"].__setitem__("args", [spec]))
    assert "pin" in run(power)[0]


def test_command_must_be_one_token(power):
    edit_json(power / "mcp.json", lambda d: d["mcpServers"]["mcp-proxy-for-aws"].__setitem__("command", "uvx mcp-proxy-for-aws-cli"))
    assert "command" in run(power)[0]


def test_reserved_env_names_are_rejected(power):
    edit_json(power / "mcp.json", lambda d: d["mcpServers"]["mcp-proxy-for-aws"].__setitem__("env", {"PLUGIN_ROOT": "/x"}))
    assert "env" in run(power)[0]


def test_tool_groups_and_endpoint_are_enforced(power):
    def mutate(d):
        d["mcpServers"]["awslabs.amazon-bedrock-agentcore-mcp-server"]["env"]["AGENTCORE_ENABLE_TOOLS"] = "runtime,browser"
        d["mcpServers"]["mcp-proxy-for-aws"]["args"] = ["mcp-proxy-for-aws-cli==2.0.0", "https://example.com/mcp", "--skip-auth"]

    edit_json(power / "mcp.json", mutate)
    assert {"tool-groups", "endpoint", "sigv4"} <= run(power)[0]


def test_unknown_server_key_is_rejected(power):
    edit_json(power / "mcp.json", lambda d: d["mcpServers"]["mcp-proxy-for-aws"].__setitem__("disabled", True))
    assert "unknown-key" in run(power)[0]


def test_root_steering_is_rejected(power):
    (power / "steering").mkdir()
    (power / "steering" / "x.md").write_text("x", encoding="utf-8")
    assert "root-steering" in run(power)[0]


@pytest.mark.parametrize("where", ["agents", ".kiro", "dev.kiro/agents"])
def test_custom_agents_are_rejected(power, where):
    (power / where).mkdir(parents=True)
    codes = run(power)[0]
    assert codes & {"custom-agent", "dev-kiro"}


def test_missing_steering_is_rejected(power):
    shutil.rmtree(power / "dev.kiro" / "steering")
    assert "steering" in run(power)[0]


def test_skill_frontmatter_rules(power):
    md = power / "skills" / "owasp-agentic-audit" / "SKILL.md"
    text = md.read_text(encoding="utf-8")
    md.write_text(text.replace("name: owasp-agentic-audit", "name: Owasp_Audit", 1), encoding="utf-8")
    assert "frontmatter" in run(power)[0]
    md.write_text(text.replace("license: Apache-2.0", "license: Apache-2.0\ncolor: red", 1), encoding="utf-8")
    assert "frontmatter" in run(power)[0]
    md.write_text(text.replace("version: \"1.0.0\"", "version: 1.0", 1), encoding="utf-8")
    assert "frontmatter" in run(power)[0]
    md.write_text("no frontmatter\n" + text, encoding="utf-8")
    assert "frontmatter" in run(power)[0]


def test_skill_description_limit(power):
    md = power / "skills" / "cedar-dogwood-authoring" / "SKILL.md"
    text = md.read_text(encoding="utf-8")
    start = text.index("description: ") + len("description: ")
    end = text.index("\n", start)
    md.write_text(text[:start] + "x" * 1025 + text[end:], encoding="utf-8")
    assert "frontmatter" in run(power)[0]


def test_missing_script_reference_and_bad_link(power):
    (power / "skills" / "memory-poisoning-hardening" / "scripts" / "check_memory_isolation.py").unlink()
    (power / "skills" / "owasp-agentic-audit" / "references" / "owasp-2026-checklist.md").unlink()
    codes = run(power)[0]
    assert {"script", "reference", "link"} <= codes


def test_script_rules(power):
    script = power / "skills" / "owasp-agentic-audit" / "scripts" / "scan_owasp_gaps.py"
    text = script.read_text(encoding="utf-8")
    script.write_text(text.replace("#!/usr/bin/env python3", "#!/bin/sh", 1), encoding="utf-8")
    assert "shebang" in run(power)[0]
    script.write_text(text.replace("import argparse", "import argparse\nimport requests", 1), encoding="utf-8")
    assert "imports" in run(power)[0]
    script.write_text(text + "\ndef broken(:\n", encoding="utf-8")
    assert "syntax" in run(power)[0]


def test_extra_skill_is_rejected(power):
    extra = power / "skills" / "extra-skill"
    extra.mkdir()
    (extra / "SKILL.md").write_text("---\nname: extra-skill\ndescription: x. Use when y.\n---\nbody\n", encoding="utf-8")
    assert "skills" in run(power)[0]


def test_marketplace_must_point_at_the_power(power, tmp_path: Path):
    market = tmp_path / ".agents" / "plugins" / "marketplace.json"
    market.parent.mkdir(parents=True)
    (tmp_path / "power").mkdir()
    shutil.copytree(power, tmp_path / "power" / "agentcore-shield-power")

    def write(path: str) -> None:
        market.write_text(json.dumps({"name": "m", "interface": {"displayName": "M"}, "plugins": [{"name": "agentcore-shield", "source": {"source": "local", "path": path}, "policy": {"installation": "AVAILABLE", "authentication": "ON_USE"}}]}), encoding="utf-8")

    write("./power/agentcore-shield-power")
    assert "marketplace" not in run(tmp_path / "power" / "agentcore-shield-power", market)[0]
    for bad in ("power/agentcore-shield-power", "../power/agentcore-shield-power", "./power/other", "/abs/path"):
        write(bad)
        assert "marketplace" in run(tmp_path / "power" / "agentcore-shield-power", market)[0], bad


def test_real_marketplace_entry():
    data = json.loads((REPO / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))
    assert [p["source"]["path"] for p in data["plugins"]] == ["./power/agentcore-shield-power"]


def test_skill_scripts_are_executable_in_the_git_index():
    ok = [vps.is_executable(POWER / "skills" / n / rel.split(" ")[0])[0] for n, (rel, _) in vps.EXPECTED_SKILLS.items()]
    assert all(ok)
