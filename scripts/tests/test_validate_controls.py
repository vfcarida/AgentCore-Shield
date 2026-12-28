"""The control-library validator: IGNORE_ALL_FINDINGS is for one guardrail statement only."""
import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("validate_controls", REPO / "scripts" / "kiro-hooks" / "validate_controls.py")
vc = importlib.util.module_from_spec(spec)
sys.modules["validate_controls"] = vc
spec.loader.exec_module(vc)


def catalog(file: str, mode: str) -> dict:
    return {"version": "v1", "parameters": {"gateway_arn": "x"}, "artifacts": [
        {"id": "g", "file": file, "kind": "policy", "api_target": "definition.policy", "validation_mode": mode, "params": ["gateway_arn"], "owasp": []}]}


def test_the_real_catalog_passes():
    assert vc.check_catalog(vc.load_catalog()) == []


def test_the_prompt_injection_forbid_may_ignore_findings():
    cat = vc.load_catalog()
    guardrail = next(a for a in cat["artifacts"] if a["validation_mode"] == "IGNORE_ALL_FINDINGS")
    assert guardrail["file"].startswith("guardrails/")
    assert not [e for e in vc.check_catalog(cat) if "IGNORE_ALL_FINDINGS" in e]


def test_another_guardrail_statement_may_not(tmp_path, monkeypatch):
    lib = tmp_path / "lib"
    (lib / "guardrails").mkdir(parents=True)
    (lib / "guardrails" / "x.cedar").write_text('@id("mcp-input-forbid-prompt-injection")\nforbid (principal, action, resource);\n@id("something-else")\nforbid (principal, action, resource);\n', encoding="utf-8")
    monkeypatch.setattr(vc, "LIB", lib)
    errors = vc.check_catalog(catalog("guardrails/x.cedar", "IGNORE_ALL_FINDINGS"))
    assert any("something-else" in e and "IGNORE_ALL_FINDINGS" in e for e in errors), errors


@pytest.mark.parametrize("file", ["cedar/x.cedar", "dogwood/x.dw"])
def test_outside_the_guardrails_folder_it_is_refused(tmp_path, monkeypatch, file):
    (tmp_path / file).parent.mkdir(parents=True)
    (tmp_path / file).write_text('@id("a")\nforbid (principal, action, resource);\n', encoding="utf-8")
    monkeypatch.setattr(vc, "LIB", tmp_path)
    errors = vc.check_catalog(catalog(file, "IGNORE_ALL_FINDINGS"))
    assert any("validation_mode must be FAIL_ON_ANY_FINDINGS" in e for e in errors), errors
