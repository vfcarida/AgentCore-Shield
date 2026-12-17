"""docs/GDPR_ERASURE.md and the two stacks agree with the erasure code, and the page invents nothing."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOC = (REPO / "docs" / "GDPR_ERASURE.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
CODE = (REPO / "tools" / "gdpr-erasure" / "src" / "shield_erasure" / "erasure.py").read_text(encoding="utf-8")
HANDLER = (REPO / "tools" / "gdpr-erasure" / "src" / "shield_erasure" / "handler.py").read_text(encoding="utf-8")
TF = (REPO / "infra" / "terraform" / "modules" / "gdpr-erasure" / "main.tf").read_text(encoding="utf-8")
CDK = (REPO / "infra" / "cdk" / "lib" / "gdpr-erasure.ts").read_text(encoding="utf-8")


def _camel(snake: str) -> str:
    return "".join(part.capitalize() for part in snake.split("_"))


def test_both_stacks_grant_the_memory_calls_the_code_makes_and_no_others():
    called = {_camel(m) for m in re.findall(r"self\._memory\.(\w+)\(", CODE)}
    assert called == {"ListSessions", "ListEvents", "DeleteEvent", "ListMemoryRecords", "BatchDeleteMemoryRecords"}
    for name, text in (("terraform", TF), ("cdk", CDK)):
        granted = set(re.findall(r"bedrock-agentcore:(\w+)", text))
        assert granted == called, f"{name} grants {sorted(granted)}"


def test_both_stacks_grant_the_same_dynamodb_actions_per_statement():
    def per_sid(text: str, pattern: str) -> dict[str, frozenset[str]]:
        return {sid: frozenset(re.findall(r"dynamodb:(\w+)", actions)) for sid, actions in re.findall(pattern, text, flags=re.DOTALL)}

    tf = per_sid(TF, r'sid\s*=\s*"(\w+)"\s*actions\s*=\s*\[([^\]]*)\]')
    cdk = per_sid(CDK, r'Sid: "(\w+)", Effect: "Allow", Action: \[([^\]]*)\]')
    for sid in ("Baseline", "WriteRate", "Audit", "Approvals"):
        assert tf[sid] == cdk[sid], sid
    assert "DeleteItem" not in tf["Approvals"], "the approvals cannot be deleted"


def test_the_settings_the_stacks_give_the_function_are_the_ones_the_handler_reads():
    for name in ("MEMORY_ID", "BASELINE_TABLE", "RATE_TABLE", "AUDIT_TABLE", "APPROVALS_TABLE", "APPROVALS_MODE", "NAMESPACE_TEMPLATE"):
        assert name in HANDLER and name in TF and name in CDK, name


def test_the_default_namespace_template_is_the_same_in_the_code_and_in_both_stacks():
    template = "/tenants/{tenantId}/actors/{actorId}/"
    assert template in CODE and template in (REPO / "infra" / "terraform" / "modules" / "gdpr-erasure" / "variables.tf").read_text(encoding="utf-8")
    assert template in CDK


def test_the_response_codes_in_the_page_are_the_ones_the_handler_returns():
    assert {200, 202, 400, 409, 500} == {int(c) for c in re.findall(r"^\| (\d{3}) \|", DOC, flags=re.MULTILINE)}
    for code in ("invalid_request", "request_id_conflict", "not_configured"):
        assert code in HANDLER and code in DOC


def test_the_audit_statuses_in_the_page_exist_in_the_code():
    for status in ("RUNNING", "COMPLETED", "INCOMPLETE"):
        assert f'"{status}"' in CODE and status in DOC


def test_the_page_says_what_is_not_covered_and_what_is_not_verified():
    for heading in ("## What this does not cover", "## Not verified", "## Backups"):
        assert re.search(rf"^{re.escape(heading)}", DOC, flags=re.MULTILINE), heading
    assert "not legal advice" in DOC


@pytest.mark.parametrize("text", ["agentcore-logs-archive", "agentcore-sessions", "gdpr-deletion-audit", "api.agentcore-shield.dev", "AWS_IAM", "marked_for_archival_deletion"])
def test_invented_names_stay_out(text):
    assert text not in DOC and text not in CODE


def test_the_audit_record_and_logs_never_get_the_identifiers():
    assert "subjectHash" in CODE
    # The only places the actor ID may go are the AWS calls and the approvals comparison, never a log line or the audit item.
    for line in CODE.splitlines():
        if "LOG." in line or "Item={" in line:
            assert "actor_id" not in line, line


def test_the_readme_links_to_the_page():
    assert "docs/GDPR_ERASURE.md" in README
