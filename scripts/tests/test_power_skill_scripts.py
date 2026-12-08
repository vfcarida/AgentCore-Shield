"""The three skill scripts find seeded problems and stay quiet on clean input."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SKILLS = Path(__file__).resolve().parents[2] / "power" / "agentcore-shield-power" / "skills"


def load(skill: str, script: str):
    path = SKILLS / skill / "scripts" / script
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[path.stem] = module
    spec.loader.exec_module(module)
    return module


scan = load("owasp-agentic-audit", "scan_owasp_gaps.py")
cedar = load("cedar-dogwood-authoring", "validate_cedar_schema.py")
memory = load("memory-poisoning-hardening", "check_memory_isolation.py")

# Built from pieces so this file holds no credential-shaped literal.
FAKE_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_GH = "ghp_" + "a" * 36


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def rules(root: Path) -> set[str]:
    return {f.rule for f in scan.scan(root)[0]}


# ---- owasp-agentic-audit -------------------------------------------------------------------------

def test_scanner_finds_seeded_problems(tmp_path: Path):
    write(tmp_path, "agent/app.py", f'KEY = "{FAKE_AWS_KEY}"\nTOKEN = "{FAKE_GH}"\nimport os\nos.system(cmd)\nclient.retrieve_memory_records(x)\n')
    write(tmp_path, "agent/auth.py", 'def check(t):\n    try:\n        return verify(t)\n    except Exception:\n        return True\n')
    write(tmp_path, "agent/roles.py", 'role = claims.get("role", "admin")\n')
    write(tmp_path, "agent/log.py", 'logger.info(f"calling with {token}")\n')
    write(tmp_path, "agent/fetch.py", "import requests\nrequests.get(url)\n")
    write(tmp_path, "mcp.json", '{"mcpServers": {"x": {"type": "sse", "url": "https://e.example/sse"}}}')
    write(tmp_path, "Dockerfile", "FROM public.example/base:latest\n")
    write(tmp_path, "infra/policy.json", '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}')
    write(tmp_path, "infra/engine.tf", 'mode = "LOG_ONLY"\n')
    write(tmp_path, "policy.cedar", 'permit (principal, action, resource);\n')
    found = rules(tmp_path)
    assert {"secret-literal", "code-exec", "gateway-bypass", "fail-open-auth", "fail-open-fallback", "raw-log", "ssrf-fetch",
            "sse-transport", "unpinned-tag", "iam-wildcard-action", "iam-wildcard-resource", "policy-not-enforced",
            "cedar-no-id", "cedar-open-permit"} <= found


def test_scanner_is_quiet_on_clean_code(tmp_path: Path):
    write(tmp_path, "agent/app.py", 'import subprocess\nsubprocess.run(["ls"], check=True)\nlogger.info("done", extra={"hash": h})\n')
    write(tmp_path, "mcp.json", '{"mcpServers": {"x": {"type": "stdio", "command": "uvx", "args": ["pkg==1.0.0"]}}}')
    write(tmp_path, "policy.cedar", '@id("a")\npermit (principal is U, action == A::"t___x", resource == G::"g")\nwhen { principal.hasTag("scope") };\n')
    assert scan.scan(tmp_path)[0] == []


def test_scanner_ignores_wildcards_in_deny_statements(tmp_path: Path):
    write(tmp_path, "scp.json", '{"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}')
    assert not rules(tmp_path) & {"iam-wildcard-action", "iam-wildcard-resource"}


def test_scanner_masks_credentials_in_its_output(tmp_path: Path, capsys):
    write(tmp_path, "a.py", f'KEY = "{FAKE_AWS_KEY}"\n')
    scan.main([str(tmp_path)])
    out = capsys.readouterr().out
    assert FAKE_AWS_KEY not in out and "masked" in out


def test_scanner_downgrades_test_paths_and_skips_vendored_dirs(tmp_path: Path):
    write(tmp_path, "tests/test_x.py", f'KEY = "{FAKE_AWS_KEY}"\n')
    write(tmp_path, "node_modules/p/index.js", f'const k = "{FAKE_AWS_KEY}"\n')
    findings = scan.scan(tmp_path)[0]
    assert [f.severity for f in findings] == ["low"] and findings[0].in_test_path


def test_scanner_exit_codes(tmp_path: Path):
    write(tmp_path, "a.py", f'KEY = "{FAKE_AWS_KEY}"\n')
    assert scan.main([str(tmp_path)]) == 1
    assert scan.main([str(tmp_path), "--fail-on", "critical"]) == 1
    write(tmp_path, "a.py", "x = 1\n")
    assert scan.main([str(tmp_path)]) == 0
    assert scan.main([str(tmp_path / "missing")]) == 2


def test_scanner_reports_the_risks_it_cannot_assess(tmp_path: Path, capsys):
    scan.main([str(tmp_path), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert {"ASI01", "MCP03:2025", "MCP06:2025"} <= set(data["not_assessed"])


# ---- cedar-dogwood-authoring ---------------------------------------------------------------------

GOOD_CEDAR = '''// definition.cedar | test
@id("role-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"triage-tools___classify_ticket",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when { principal.hasTag("scope") && principal.getTag("scope") like "*triage:read*" };
'''


def lint(tmp_path: Path, text: str, name: str = "p.cedar", **kw):
    write(tmp_path, name, text)
    return cedar.lint_file(tmp_path / name, name, kw.get("schema"), kw.get("params"))


def codes(issues) -> set[str]:
    return {i.code for i in issues}


def test_good_policy_has_no_issues(tmp_path: Path):
    assert lint(tmp_path, GOOD_CEDAR) == []


def test_missing_and_duplicate_ids(tmp_path: Path):
    text = GOOD_CEDAR + GOOD_CEDAR + GOOD_CEDAR.replace('@id("role-permit")\n', "")
    assert {"duplicate-id", "no-id"} <= codes(lint(tmp_path, text))


def test_unbalanced_and_stray_text(tmp_path: Path):
    assert "unbalanced" in codes(lint(tmp_path, GOOD_CEDAR.replace("};", "}")[:-3] + "(\n"))
    assert "unparsed" in codes(lint(tmp_path, GOOD_CEDAR + "garbage here\n"))


def test_unknown_effect(tmp_path: Path):
    assert "bad-effect" in codes(lint(tmp_path, GOOD_CEDAR.replace("permit (", "allow (")))


def test_guardrails_in_a_cedar_file_and_mixed_conditions(tmp_path: Path):
    guard = '// definition.cedar\n@id("g")\nforbid (principal, action, resource == G::"g")\nwhen guardrails { X::Y(["a"], [context.input.q])["a"].confidenceScore.greaterThan(decimal("0.6")) };\n'
    assert "wrong-target" in codes(lint(tmp_path, guard))
    assert "wrong-target" not in codes(lint(tmp_path, guard.replace("definition.cedar", "definition.policy")))
    mixed = '// definition.policy\n@id("m")\nforbid (principal, action, resource == G::"g")\nwhen { true } when guardrails { X::Y(["a"], [c])["a"].confidenceScore.greaterThan(decimal("0.6")) };\n'
    assert "mixed-conditions" in codes(lint(tmp_path, mixed))


def test_open_permit_and_decimal_and_window(tmp_path: Path):
    open_permit = '// definition.policy\n@id("o")\npermit (principal, action, resource);\n'
    assert {"open-permit", "open-resource"} <= codes(lint(tmp_path, open_permit))
    bad_dec = GOOD_CEDAR.replace("// definition.cedar", "// definition.policy") + '@id("d")\nforbid (principal, action, resource == G::"g")\nwhen guardrails { X::Y(["a"], [c])["a"].confidenceScore.greaterThan(decimal("7")) };\n'
    assert "decimal-range" in codes(lint(tmp_path, bad_dec))
    long_window = '// definition.policy\n@id("t")\nforbid (principal, action, resource == G::"g")\nwhen temporal { formerly within 2d A::Action::"x___y"::response };\n'
    assert "window-over-session" in codes(lint(tmp_path, long_window))


def test_schema_and_catalog_checks(tmp_path: Path):
    schema = tmp_path / "schema.json"
    schema.write_text(json.dumps({"AgentCore": {"entityTypes": {"OAuthUser": {}, "Gateway": {}}, "actions": {"triage-tools___classify_ticket": {}}}}), encoding="utf-8")
    loaded = cedar.load_schema(schema)
    assert lint(tmp_path, GOOD_CEDAR, schema=loaded) == []
    bad = GOOD_CEDAR.replace("classify_ticket", "other_tool").replace("OAuthUser", "Person")
    assert {"unknown-action", "unknown-entity"} <= codes(lint(tmp_path, bad, schema=loaded))
    assert "undeclared-param" in codes(lint(tmp_path, GOOD_CEDAR, params={"memory_arn"}))
    assert lint(tmp_path, GOOD_CEDAR, params={"gateway_arn"}) == []


def test_comments_do_not_confuse_the_parser(tmp_path: Path):
    text = GOOD_CEDAR.replace("when {", '// a comment with a ; and a ( paren\nwhen {')
    assert lint(tmp_path, text) == []


def test_cedar_cli_exit_codes(tmp_path: Path):
    write(tmp_path, "ok.cedar", GOOD_CEDAR)
    assert cedar.main([str(tmp_path / "ok.cedar")]) == 0
    write(tmp_path, "bad.cedar", GOOD_CEDAR.replace('@id("role-permit")\n', ""))
    assert cedar.main([str(tmp_path / "bad.cedar")]) == 1
    assert cedar.main([str(tmp_path / "nothing.cedar")]) == 2


def test_cedar_lints_the_repository_control_library_without_errors():
    library = Path(__file__).resolve().parents[2] / "control-library"
    files = cedar.collect([library])
    assert files
    for f in files:
        errors = [i for i in cedar.lint_file(f, f.name, None, None) if i.level == "error"]
        assert errors == [], (f.name, errors)


# ---- memory-poisoning-hardening ------------------------------------------------------------------

@pytest.mark.parametrize("template,code", [
    ("actors/{actorId}/", "namespace-slashes"),
    ("/actors/{actorId}", "namespace-slashes"),
    ("/", "namespace-root"),
    ("/actors/../{actorId}/", "namespace-segment"),
    ("/actors/*/", "namespace-wildcard"),
    ("/shared/", "namespace-shared"),
])
def test_bad_namespace_templates(template, code):
    assert code in {c for _, c, _ in memory.check_template(template)}


def test_good_namespace_templates():
    assert memory.check_template("/actors/{actorId}/") == []
    assert memory.check_template("/tenants/{tenantId}/actors/{actorId}/") == []


def test_templates_are_extracted_from_python_json_yaml_and_terraform():
    py = 'cfg = {"namespaceTemplates": ["/a/{actorId}/", "/b/"]}'
    tf = 'namespace_templates = ["/t/{tenantId}/"]'
    js = '{"namespaceTemplates": ["/j/{actorId}/"]}'
    yml = "namespaceTemplates:\n  - /y/{actorId}/\n  - '/z/'\nother: 1\n"
    assert [t for t, _ in memory.extract_templates(py)] == ["/a/{actorId}/", "/b/"]
    assert [t for t, _ in memory.extract_templates(tf)] == ["/t/{tenantId}/"]
    assert [t for t, _ in memory.extract_templates(js)] == ["/j/{actorId}/"]
    assert [t for t, _ in memory.extract_templates(yml)] == ["/y/{actorId}/", "/z/"]


def test_memory_scan_finds_seeded_problems(tmp_path: Path):
    write(tmp_path, "agent/mem.py", 'client.retrieve_memory_records(namespace="x")\nTEMPLATES = {"namespaceTemplates": ["/shared/"]}\nMODEL = "amazon.titan-embed-text-v1"\n')
    write(tmp_path, "cfg.env", "QUARANTINE_AT=70\nDENY_AT=50\nSATURATION_DISTANCE=3\n")
    write(tmp_path, "policy.json", json.dumps({"Statement": [{"Sid": "Open", "Effect": "Allow", "Principal": "*", "Action": "bedrock-agentcore:*", "Resource": "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/m"}]}))
    found = {i.code for i in memory.scan(tmp_path)[0]}
    assert {"direct-memory-access", "namespace-shared", "old-embedding-model", "threshold-order", "saturation-range",
            "policy-open-principal", "policy-wildcard-action", "policy-no-direct-deny"} <= found


def test_memory_scan_accepts_a_gateway_only_policy(tmp_path: Path):
    arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/m"
    policy = {"Statement": [
        {"Sid": "Allow", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/gw"}, "Action": ["bedrock-agentcore:CreateEvent"], "Resource": arn},
        {"Sid": "Deny", "Effect": "Deny", "Principal": "*", "Action": ["bedrock-agentcore:CreateEvent", "bedrock-agentcore:RetrieveMemoryRecords"], "Resource": arn,
         "Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::111122223333:role/gw"}}},
    ]}
    write(tmp_path, "policy.json", json.dumps(policy))
    assert memory.scan(tmp_path)[0] == []


def test_memory_findings_in_test_files_are_warnings(tmp_path: Path):
    write(tmp_path, "tests/test_mem.py", 'client.retrieve_memory_records(namespace="x")\n')
    issues = memory.scan(tmp_path)[0]
    assert issues and all(i.level == "warning" for i in issues)


def test_weights_must_sum_to_one(tmp_path: Path):
    write(tmp_path, "w.py", "WEIGHT_SEMANTIC = 0.5\nWEIGHT_HIDDEN = 0.25\nWEIGHT_NAMESPACE = 0.25\nWEIGHT_WRITE_RATE = 0.10\n")
    assert "weights-sum" in {i.code for i in memory.scan(tmp_path)[0]}
    write(tmp_path, "w.py", "WEIGHT_SEMANTIC = 0.40\nWEIGHT_HIDDEN = 0.25\nWEIGHT_NAMESPACE = 0.25\nWEIGHT_WRITE_RATE = 0.10\n")
    assert "weights-sum" not in {i.code for i in memory.scan(tmp_path)[0]}


def test_memory_cli_exit_codes(tmp_path: Path):
    assert memory.main([str(tmp_path)]) == 0
    write(tmp_path, "a.py", 'client.create_event(x)\n')
    assert memory.main([str(tmp_path)]) == 1
    assert memory.main([str(tmp_path / "missing")]) == 2


def test_memory_check_matches_the_repository_defaults():
    """The threshold reference documents these numbers; they must match the scorer."""
    import re

    src = (Path(__file__).resolve().parents[2] / "packages" / "strands-agentcore-shield" / "src" / "strands_agentcore_shield" / "titan_drift.py").read_text(encoding="utf-8")
    assert re.search(r"^QUARANTINE_AT = 35\.0", src, re.MULTILINE) and re.search(r"^DENY_AT = 60\.0", src, re.MULTILINE)
    assert memory.DEFAULT_QUARANTINE == 35.0 and memory.DEFAULT_DENY == 60.0
    doc = (SKILLS / "memory-poisoning-hardening" / "references" / "titan-v2-thresholds.md").read_text(encoding="utf-8")
    assert "below 35" in doc and "60 or more" in doc
