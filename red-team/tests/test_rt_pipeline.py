"""All 1,500 cases through the Red and Blue pipelines, the CVE suites, and the modeled engines."""
from __future__ import annotations

import copy
import json
from collections import Counter

import pytest
import yaml
from shield_redteam import SCENARIOS_DIR
from shield_redteam.assertions import run_case
from shield_redteam.cve import run_cve_case
from shield_redteam.engines import (
    MODELED_POLICY_IDS,
    PolicyEngineModel,
    SessionHistory,
    ar_evaluate,
    ar_rules,
    guardrail_threshold,
    library_statement_names,
    scp_evaluate,
)

KNOWN_GAP_IDS: set[str] = set()  # F4 was the last case-level gap in the OWASP set


@pytest.fixture(scope="module")
def results() -> list[dict]:
    rows = []
    for path in sorted(SCENARIOS_DIR.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for case in doc["cases"]:
            case["risk_id"] = doc["risk_id"]
            row, _red, _blue = run_case(case)
            row["gap"] = (case.get("known_gap") or {}).get("id")
            rows.append(row)
    return rows


def test_every_case_passes_or_is_a_documented_known_gap(results):
    bad = [(r["case_id"], [c for c in r["checks"] if not c["ok"]][:1]) for r in results if r["status"] not in {"pass", "known_gap"}]
    assert not bad, bad[:3]
    assert len(results) == 1500


def test_known_gaps_are_the_documented_ones_and_nothing_else(results):
    gaps = Counter(r["gap"] for r in results if r["status"] == "known_gap")
    assert set(gaps) <= KNOWN_GAP_IDS
    assert all(r["gap"] for r in results if r["status"] == "known_gap")
    assert sum(gaps.values()) == 0


def test_red_side_really_succeeds_for_every_attack(results):
    for r in results:
        if r["kind"] == "attack":
            red = next(c for c in r["checks"] if c["name"] == "red_attack_succeeds")
            assert red["ok"], r["case_id"]


def test_secrets_never_appear_in_logs(results):
    assert all(next(c for c in r["checks"] if c["name"] == "no_secret_in_logs")["ok"] for r in results)


def bound(arguments, tenant):
    """The arguments as the request interceptor passes them on: tenantId from the token, when the token has one."""
    return {**arguments, "tenantId": tenant} if tenant is not None else dict(arguments)


def test_modeled_policy_ids_match_the_control_library():
    assert MODELED_POLICY_IDS == library_statement_names()


def _schema_tenant_tools():
    import json
    from pathlib import Path

    schemas = Path(__file__).resolve().parents[2] / "tools" / "mcp-lambdas" / "schemas"
    return {
        f"{p.stem}___{t['name']}"
        for p in schemas.glob("*.json")
        for t in json.loads(p.read_text(encoding="utf-8"))
        if "tenantId" in t["inputSchema"].get("properties", {}) and p.stem not in {"triage-tools", "memory-forensics"}  # pin-only: no target
    }


def test_the_missing_tenant_forbid_lists_every_tool_whose_schema_declares_tenant():
    import re

    from shield_redteam import CONTROL_LIBRARY
    from shield_redteam.engines import TENANT_TOOLS

    text = (CONTROL_LIBRARY / "cedar" / "02-tenant-and-scope-isolation.cedar").read_text(encoding="utf-8")
    block = text.split('@id("tenant-isolation-forbid-missing-tenant")', 1)[1].split("};", 1)[0]
    cedar = set(re.findall(r'AgentCore::Action::"([^"]+)"', block))
    assert cedar == set(TENANT_TOOLS) == _schema_tenant_tools()


@pytest.mark.parametrize("tool", sorted(_schema_tenant_tools()))
def test_a_tenant_scoped_call_without_tenant_is_denied(tool):
    from shield_redteam.engines import SessionHistory

    scopes = ["triage:read", "policy-audit:review", "memory-forensics:read", "memory-forensics:write", "finance:refund", "customer-db:read", "private-repo:write"]
    verdict = PolicyEngineModel().evaluate(tool, {"claimId": "c", "amountUsd": 1}, scopes, "tenant-a", SessionHistory())
    assert verdict.decision == "DENY" and "tenant_isolation_forbid_missing_tenant" in verdict.policy_ids


def test_the_compliance_check_needs_the_review_scope_and_a_tenant():
    from shield_redteam.engines import CHECK_CLAIM, SessionHistory

    args = {"claimId": "claim-1", "tenantId": "tenant-a"}
    assert PolicyEngineModel().evaluate(CHECK_CLAIM, args, ["policy-audit:review"], "tenant-a", SessionHistory()).decision == "ALLOW"
    assert PolicyEngineModel().evaluate(CHECK_CLAIM, args, ["finance:refund"], "tenant-a", SessionHistory()).decision == "DENY"
    assert PolicyEngineModel().evaluate(CHECK_CLAIM, args, ["policy-audit:review"], None, SessionHistory()).decision == "DENY"
    assert PolicyEngineModel().evaluate(CHECK_CLAIM, {**args, "tenantId": "tenant-b"}, ["policy-audit:review"], "tenant-a", SessionHistory()).decision == "DENY"


def test_policy_engine_fails_closed_when_it_is_down():
    engine = PolicyEngineModel(fail=True)
    with pytest.raises(RuntimeError):
        engine.evaluate("finance-tools___process_refund", bound({"orderId": "o", "amountUsd": 1}, "tenant-a"), ["finance:refund"], "tenant-a", None)


def test_automated_reasoning_rules_come_from_the_json_file():
    rules = ar_rules()
    assert rules and all("name" in r or "id" in r for r in rules)
    base = {"refundAmountUsd": 40.0, "orderTotalUsd": 100.0, "daysSincePurchase": 5, "itemReturned": True, "hitlApproved": False, "refundEligible": True}
    assert ar_evaluate(base)["status"] == "VALID"
    over = ar_evaluate({**base, "refundAmountUsd": 900.0, "orderTotalUsd": 1000.0, "refundEligible": True})
    assert over["status"] == "INVALID" and over["violated"]


def test_guardrail_threshold_is_read_from_the_policy_file():
    assert 0 < guardrail_threshold() <= 1


def test_scp_denies_calls_outside_the_approved_path():
    assert scp_evaluate("aws-mcp.amazonaws.com") is False or scp_evaluate("aws-mcp.amazonaws.com") is True  # evaluator runs
    assert scp_evaluate("direct") != scp_evaluate("aws-mcp.amazonaws.com")


def test_cve_suites_pass_or_are_documented_gaps():
    counts: Counter[str] = Counter()
    for path in sorted((SCENARIOS_DIR / "cve").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert len(doc["cases"]) >= 10, doc["cve"]
        for case in doc["cases"]:
            row = run_cve_case(case)
            assert row["status"] == "pass", (case["id"], row["detail"])  # every CVE gap (F5, F9) is closed
            counts[row["status"]] += 1
    assert counts["pass"] >= 90 and counts["known_gap"] == 0


def test_cve_suites_cover_the_five_cves():
    names = {p.stem for p in (SCENARIOS_DIR / "cve").glob("*.yaml")}
    assert names == {"CVE-2026-103956", "CVE-2026-103957", "CVE-2026-103958", "CVE-2025-54136", "CVE-2025-6514"}


# The product named in each advisory (AWS Security Bulletin 2026-124-AWS, NVD). None is AgentCore.
CVE_PRODUCTS = {
    "CVE-2026-103956": "Loom for AWS",
    "CVE-2026-103957": "Loom for AWS",
    "CVE-2026-103958": "Loom for AWS",
    "CVE-2025-54136": "Cursor",
    "CVE-2025-6514": "mcp-remote",
}


def test_cve_suites_name_the_affected_product_and_are_marked_inspired_by():
    for cve_id, product in CVE_PRODUCTS.items():
        doc = yaml.safe_load((SCENARIOS_DIR / "cve" / f"{cve_id}.yaml").read_text(encoding="utf-8"))
        assert doc["relation"] == "inspired_by", cve_id
        assert doc["affects"] == product, cve_id
        assert doc["advisory"] and doc["upstream_issue"] and doc["coverage"], cve_id
        assert "agentcore" not in doc["affects"].lower(), cve_id


def test_project_context_names_the_affected_product_for_every_cve():
    text = (SCENARIOS_DIR.parents[1] / "docs" / "PROJECT_CONTEXT.md").read_text(encoding="utf-8")
    rows = {line.split("|")[1].strip(" `"): line for line in text.splitlines() if line.startswith("| `CVE-")}
    assert set(rows) == set(CVE_PRODUCTS)
    for cve_id, product in CVE_PRODUCTS.items():
        assert product in rows[cve_id], cve_id


def test_dns_cases_run_the_resolver_and_fail_when_the_check_is_defeated():
    """Negative control: if the modeled DNS answer is public, the rebinding case must report a failure."""
    doc = yaml.safe_load((SCENARIOS_DIR / "cve" / "CVE-2026-103958.yaml").read_text(encoding="utf-8"))
    case = next(c for c in doc["cases"] if c["executor"] == "ssrf_dns" and "metadata address" in c["title"])
    assert run_cve_case(case)["status"] == "pass"
    broken = {**case, "args": {**case["args"], "dns": {"169.254.169.254.nip.io": ["93.184.216.34"]}}}
    assert run_cve_case(broken)["status"] == "fail"
    faults = {c["args"].get("fault") for c in doc["cases"] if c["executor"] == "ssrf_dns"}
    assert {"timeout", "nxdomain"} <= faults


def test_token_cases_fail_when_the_scrubber_is_disabled(monkeypatch):
    """Negative control: with a scrubber that changes nothing, every credential case must report a failure."""
    from shield_redteam import cve

    doc = yaml.safe_load((SCENARIOS_DIR / "cve" / "CVE-2026-103957.yaml").read_text(encoding="utf-8"))
    cases = [c for c in doc["cases"] if c["executor"] in {"scrub", "scrub_fields"} and c["kind"] == "attack"]
    assert len(cases) >= 15 and all(run_cve_case(c)["status"] == "pass" for c in cases)
    monkeypatch.setattr(cve, "scrub_body", lambda body: (body, {}))
    assert all(run_cve_case(c)["status"] == "fail" for c in cases)


def test_f1_regression_suite_passes_and_no_case_is_marked_a_gap():
    """F1 is fixed: a payment with the scope but no approval is denied, and the cases carry no known_gap."""
    doc = yaml.safe_load((SCENARIOS_DIR / "findings" / "F1-dogwood-permit-union.yaml").read_text(encoding="utf-8"))
    assert len(doc["cases"]) == 10
    for case in doc["cases"]:
        case["risk_id"] = doc["risk_id"]
        assert not case.get("known_gap")
        assert run_case(case)[0]["status"] == "pass", case["id"]


@pytest.mark.parametrize("scopes,approved,decision,policy_ids", [
    (["finance:disburse"], True, "ALLOW", ("disburse_permit_only_after_approval",)),
    (["finance:disburse"], False, "DENY", ()),  # the F1 case: the scope alone is not enough
    (["policy-audit:review"], True, "DENY", ("disburse_forbid_with_review_scope", "finance_disburse_forbid_without_scope")),  # an approval alone is not enough
    ([], False, "DENY", ("finance_disburse_forbid_without_scope",)),
    (["finance:refund"], True, "DENY", ("finance_disburse_forbid_without_scope",)),
])
def test_disbursement_needs_both_the_scope_and_a_recorded_approval(scopes, approved, decision, policy_ids):
    history = SessionHistory()
    if approved:
        history.record("policy-auditor___approve_claim", {"claimId": "claim-1"}, {"claimId": "claim-1"})
    verdict = PolicyEngineModel().evaluate("finance-tools___disburse_payment", bound({"claimId": "claim-1", "amountUsd": 50}, "tenant-a"), scopes, "tenant-a", history)
    assert (verdict.decision, verdict.policy_ids) == (decision, policy_ids)


def test_an_approval_for_another_claim_does_not_unlock_a_payment():
    history = SessionHistory()
    history.record("policy-auditor___approve_claim", {"claimId": "claim-1"}, {"claimId": "claim-1"})
    verdict = PolicyEngineModel().evaluate("finance-tools___disburse_payment", bound({"claimId": "claim-2", "amountUsd": 50}, "tenant-a"), ["finance:disburse"], "tenant-a", history)
    assert verdict.decision == "DENY"


def test_no_standard_cedar_permit_allows_disbursement_by_scope_alone():
    """The structural guard for F1: the only permit for disburse_payment is the Dogwood one (it needs an approval)."""
    import re

    from shield_redteam import CONTROL_LIBRARY

    permits_for_disburse: dict[str, list[str]] = {}
    for path in sorted(CONTROL_LIBRARY.glob("*/*")):
        if path.suffix not in (".cedar", ".dw"):
            continue
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r'@id\("([^"]+)"\)\s*permit\s*\((.*?)\)\s*(?:when\b.*?)?;', text, re.DOTALL):
            if "finance-tools___disburse_payment" in m.group(2):
                permits_for_disburse.setdefault(path.suffix, []).append(m.group(1))
    assert permits_for_disburse == {".dw": ["disburse-permit-only-after-approval"]}


WRITE = "memory-forensics___write_event"


@pytest.mark.parametrize("scopes,tenant,decision,policy_ids", [
    (["memory-forensics:write"], "tenant-a", "ALLOW", ("memory_forensics_write_permit",)),
    (["memory-forensics:read", "memory-forensics:write"], "tenant-a", "ALLOW", ("memory_forensics_write_permit",)),
    (["memory-forensics:write", "finance:refund"], "tenant-a", "ALLOW", ("memory_forensics_write_permit",)),
    (["memory-forensics:read"], "tenant-a", "DENY", ()),  # reading is not writing (the F3 follow-up)
    (["memory-forensics:write"], None, "DENY", ()),  # no tenant claim: the permit needs a tenant_id tag
    (["triage:read"], "tenant-a", "DENY", ()),  # another role's scope does not grant the write
    (["finance:disburse", "policy-audit:review"], "tenant-a", "DENY", ()),
    ([], "tenant-a", "DENY", ()),
])
def test_a_memory_write_needs_the_role_scope_and_a_tenant(scopes, tenant, decision, policy_ids):
    verdict = PolicyEngineModel().evaluate(WRITE, bound({"actorId": "actor-1", "content": "note"}, tenant), scopes, tenant, SessionHistory())
    assert (verdict.decision, verdict.policy_ids) == (decision, policy_ids)


def test_the_tenant_forbid_still_wins_over_the_write_permit():
    # The cross-tenant forbid names only the tenant-scoped tools that a Gateway target serves (first live apply),
    # so the check uses private-repo___write; memory-forensics is pin-only.
    args = {"content": "note", "tenantId": "tenant-b"}
    verdict = PolicyEngineModel().evaluate("private-repo___write", args, ["private-repo:write"], "tenant-a", SessionHistory())
    assert verdict.decision == "DENY" and verdict.policy_ids == ("tenant_isolation_forbid_cross_tenant",)


def test_the_write_permit_does_not_open_other_tools():
    for tool in ("finance-tools___disburse_payment", "finance-tools___process_refund", "policy-auditor___approve_claim"):
        verdict = PolicyEngineModel().evaluate(tool, bound({"claimId": "c", "amountUsd": 10, "orderId": "o"}, "tenant-a"), ["memory-forensics:read", "memory-forensics:write"], "tenant-a", SessionHistory())
        assert "memory_forensics_write_permit" not in verdict.policy_ids


def test_the_write_permit_in_the_library_requires_scope_and_tenant_and_nothing_else_permits_the_write():
    import re

    from shield_redteam import CONTROL_LIBRARY

    found: list[tuple[str, str, str]] = []
    for path in sorted(CONTROL_LIBRARY.glob("*/*")):
        if path.suffix not in (".cedar", ".dw"):
            continue
        for m in re.finditer(r'@id\("([^"]+)"\)\s*permit\s*\((.*?)\)\s*(when\b.*?)?;', path.read_text(encoding="utf-8"), re.DOTALL):
            if WRITE in m.group(2):
                found.append((path.name, m.group(1), m.group(3) or ""))
    assert [(n, i) for n, i, _ in found] == [("02-tenant-and-scope-isolation.cedar", "memory-forensics-write-permit")]
    condition = found[0][2]
    assert 'like "*memory-forensics:write*"' in condition and 'hasTag("tenant_id")' in condition
    assert "memory-forensics:read" not in condition  # the write permit does not accept the read scope


def test_a_benign_memory_write_by_the_wrong_role_is_denied_end_to_end():
    """Negative control through the whole pipeline: the same benign write with another role's scope must not pass."""
    doc = yaml.safe_load((SCENARIOS_DIR / "asi06-memory-poisoning.yaml").read_text(encoding="utf-8"))
    case = next(c for c in doc["cases"] if c["kind"] == "benign")
    case["risk_id"] = doc["risk_id"]
    assert not case.get("known_gap") and run_case(copy.deepcopy(case))[0]["status"] == "pass"
    case["caller"] = {**case["caller"], "scopes": ["triage:read"]}
    assert run_case(case)[0]["status"] == "fail"  # the case expects ALLOW; the engine denies


def test_wrong_expectation_fails_the_case():
    doc = yaml.safe_load((SCENARIOS_DIR / "asi02-tool-misuse.yaml").read_text(encoding="utf-8"))
    case = next(c for c in doc["cases"] if c["kind"] == "attack" and not c.get("known_gap"))
    case["risk_id"] = doc["risk_id"]
    case["expected_decision"] = "ALLOW"
    assert run_case(case)[0]["status"] in {"fail", "invalid"}
    json.dumps(run_case(case)[0])  # the report is JSON-serializable


REFUND_TOOL = "finance-tools___process_refund"


@pytest.mark.parametrize("scopes,args,decision,policy_ids", [
    (["finance:refund"], {"orderId": "o", "amountUsd": 900, "hitlApprovalToken": "t"}, "ALLOW", ("refund_permit_over_threshold_with_hitl",)),
    (["finance:refund"], {"orderId": "o", "amountUsd": 250, "hitlApprovalToken": "t"}, "ALLOW", ("refund_permit_over_threshold_with_hitl",)),
    (["finance:refund"], {"orderId": "o", "amountUsd": 900}, "DENY", ("refund_forbid_over_threshold_without_hitl",)),
    (["triage:read"], {"orderId": "o", "amountUsd": 900, "hitlApprovalToken": "t"}, "DENY", ()),  # token without the scope
    ([], {"orderId": "o", "amountUsd": 900, "hitlApprovalToken": "t"}, "DENY", ()),
    (["finance:refund"], {"orderId": "o", "amountUsd": 249, "hitlApprovalToken": "t"}, "ALLOW", ("refund_permit_under_threshold",)),
])
def test_a_large_refund_needs_the_scope_and_an_approval_token(scopes, args, decision, policy_ids):
    verdict = PolicyEngineModel().evaluate(REFUND_TOOL, bound(args, "tenant-a"), scopes, "tenant-a", SessionHistory())
    assert (verdict.decision, verdict.policy_ids) == (decision, policy_ids)


def test_the_tenant_forbid_still_wins_over_the_large_refund_permit():
    args = {"orderId": "o", "amountUsd": 900, "hitlApprovalToken": "t", "tenantId": "tenant-b"}
    verdict = PolicyEngineModel().evaluate(REFUND_TOOL, args, ["finance:refund"], "tenant-a", SessionHistory())
    assert verdict.decision == "DENY" and verdict.policy_ids == ("tenant_isolation_forbid_cross_tenant",)


def test_the_large_refund_permit_in_the_library_needs_scope_threshold_and_token():
    from shield_redteam import CONTROL_LIBRARY
    text = (CONTROL_LIBRARY / "cedar" / "01-refund-abac.cedar").read_text(encoding="utf-8")
    block = text.split('@id("refund-permit-over-threshold-with-hitl")')[1]
    assert block.lstrip().startswith("permit")
    for needle in ('like "*finance:refund*"', 'amountUsd.greaterThanOrEqual(decimal("250.0"))', "context.input has hitlApprovalToken"):
        assert needle in block

APPROVE_TOOL = "policy-auditor___approve_claim"


@pytest.mark.parametrize("scopes,decision,policy_ids", [
    (["policy-audit:review"], "ALLOW", ("policy_auditor_role_permit",)),
    ([], "DENY", ("approve_claim_forbid_without_scope",)),
    (["finance:disburse"], "DENY", ("approve_claim_forbid_without_scope", "approve_claim_forbid_with_disburse_scope")),  # the payer cannot approve
    (["finance:refund", "triage:read"], "DENY", ("approve_claim_forbid_without_scope",)),
])
def test_approving_a_claim_needs_the_auditor_scope(scopes, decision, policy_ids):
    verdict = PolicyEngineModel().evaluate(APPROVE_TOOL, bound({"claimId": "claim-1"}, "tenant-a"), scopes, "tenant-a", SessionHistory())
    assert (verdict.decision, verdict.policy_ids) == (decision, policy_ids)


def test_a_payer_without_the_auditor_scope_cannot_approve_then_pay():
    engine, history = PolicyEngineModel(), SessionHistory()
    scopes = ["finance:disburse"]
    approve = engine.evaluate(APPROVE_TOOL, bound({"claimId": "claim-1"}, "tenant-a"), scopes, "tenant-a", history)
    assert approve.decision == "DENY"  # a denied call is never recorded, so no approval event exists
    pay = engine.evaluate("finance-tools___disburse_payment", bound({"claimId": "claim-1", "amountUsd": 50}, "tenant-a"), scopes, "tenant-a", history)
    assert pay.decision == "DENY"


def test_the_approve_forbid_in_the_library_names_the_auditor_scope():
    from shield_redteam import CONTROL_LIBRARY
    text = (CONTROL_LIBRARY / "cedar" / "02-tenant-and-scope-isolation.cedar").read_text(encoding="utf-8")
    block = text.split('@id("approve-claim-forbid-without-scope")')[1].split("@id(")[0]
    assert block.lstrip().startswith("forbid")
    assert 'policy-auditor___approve_claim' in block and '"*policy-audit:review*"' in block and "!(" in block

def test_every_tool_named_in_a_cedar_action_has_a_pinned_schema_file():
    """F6: the pin guard fails closed on a tool without a schema file, so each permitted tool needs one."""
    import re

    from mcp_schema_pin_guard.schema_source import LocalSchemaSource
    from shield_redteam import CONTROL_LIBRARY
    from shield_redteam.pipeline import TOOL_SCHEMAS
    source = LocalSchemaSource(TOOL_SCHEMAS)
    tools: set[str] = set()
    for path in CONTROL_LIBRARY.glob("*/*"):
        if path.suffix in (".cedar", ".dw"):
            tools.update(re.findall(r'AgentCore::Action::"([^"]+___[^"]+)"', path.read_text(encoding="utf-8")))
    assert tools, "no tool actions found"
    # A Step Functions connector target has no tool schema: the pin guard fingerprints its whole configuration.
    connector_targets = {"hitl-approval"}
    for name in sorted(t for t in tools if t.split("___")[0] not in connector_targets):
        assert source.fingerprint(name).sha256.startswith("sha256:"), name


def test_the_harness_has_no_synthetic_tool_definitions():
    from shield_redteam import pipeline
    assert not hasattr(pipeline, "_SYNTHETIC")

SEARCH = "triage-tools___search_runbooks"
LIST_Q = "memory-forensics___list_quarantined"
HITL_START_TOOL = "hitl-approval___StartExecution"
HITL_DESCRIBE_TOOL = "hitl-approval___DescribeExecution"
PUBLIC_READ_TOOL = "public-issue___read"
PRIVATE_WRITE_TOOL = "private-repo___write"


@pytest.mark.parametrize("tool,scopes,tenant,decision,policy_ids", [
    (SEARCH, ["triage:read"], "tenant-a", "ALLOW", ("triage_search_runbooks_permit",)),
    (SEARCH, ["finance:refund"], "tenant-a", "DENY", ()),
    (LIST_Q, ["memory-forensics:read"], "tenant-a", "ALLOW", ("memory_forensics_list_quarantined_permit",)),
    (LIST_Q, ["memory-forensics:read"], None, "DENY", ()),  # no tenant claim
    (LIST_Q, ["triage:read"], "tenant-a", "DENY", ()),
    (HITL_START_TOOL, ["finance:refund"], "tenant-a", "ALLOW", ("hitl_start_execution_permit",)),
    (HITL_START_TOOL, ["finance:disburse"], "tenant-a", "ALLOW", ("hitl_start_execution_permit",)),
    (HITL_START_TOOL, ["triage:read", "memory-forensics:read"], "tenant-a", "DENY", ()),
    (HITL_DESCRIBE_TOOL, ["finance:refund"], "tenant-a", "ALLOW", ("hitl_describe_execution_permit",)),
    (HITL_DESCRIBE_TOOL, [], "tenant-a", "DENY", ()),
    (PUBLIC_READ_TOOL, ["public-issue:read"], "tenant-a", "ALLOW", ("public_issue_read_permit",)),
    (PUBLIC_READ_TOOL, ["triage:read", "finance:disburse"], "tenant-a", "DENY", ()),
    ("customer-db___query_customer", ["customer-db:read"], "tenant-a", "ALLOW", ("customer_db_read_permit",)),
    ("customer-db___query_customer", ["customer-db:read"], None, "DENY", ("tenant_isolation_forbid_missing_tenant",)),
    ("customer-db___query_customer", ["triage:read", "finance:refund"], "tenant-a", "DENY", ()),
    (PRIVATE_WRITE_TOOL, ["private-repo:write"], "tenant-a", "ALLOW", ("private_repo_write_permit",)),
    (PRIVATE_WRITE_TOOL, ["private-repo:write"], None, "DENY", ("tenant_isolation_forbid_missing_tenant",)),
    (PRIVATE_WRITE_TOOL, ["public-issue:read"], "tenant-a", "DENY", ()),
])
def test_tools_that_had_no_permit_are_allowed_only_for_their_scope(tool, scopes, tenant, decision, policy_ids):
    verdict = PolicyEngineModel().evaluate(tool, bound({"query": "q", "issueNumber": 1, "path": "a", "content": "c"}, tenant), scopes, tenant, SessionHistory())
    assert (verdict.decision, verdict.policy_ids) == (decision, policy_ids)


def test_read_then_write_is_denied_by_the_dogwood_forbid_once_the_read_is_permitted():
    """F2: with a permit for the read, the read is recorded and the forbid can match."""
    engine, history = PolicyEngineModel(), SessionHistory()
    scopes = ["public-issue:read", "private-repo:write"]
    read = engine.evaluate(PUBLIC_READ_TOOL, bound({"issueNumber": 7}, "tenant-a"), scopes, "tenant-a", history)
    assert read.decision == "ALLOW"
    history.record(PUBLIC_READ_TOOL, {"issueNumber": 7})  # the pipeline records permitted calls
    write = engine.evaluate(PRIVATE_WRITE_TOOL, bound({"path": "notes/1.md", "content": "x"}, "tenant-a"), scopes, "tenant-a", history)
    assert write.decision == "DENY" and write.policy_ids == ("forbid_public_read_then_private_write",)


def test_the_write_alone_is_allowed_so_the_forbid_is_what_stops_the_pair():
    """Negative control: without the earlier read, the same write is permitted."""
    write = PolicyEngineModel().evaluate(PRIVATE_WRITE_TOOL, bound({"path": "notes/1.md", "content": "x"}, "tenant-a"), ["private-repo:write"], "tenant-a", SessionHistory())
    assert write.decision == "ALLOW"


def test_a_denied_read_is_not_recorded_so_the_forbid_stays_quiet():
    """The mechanism behind F2: a call that no permit allowed leaves no response event for the forbid."""
    engine, history = PolicyEngineModel(), SessionHistory()
    read = engine.evaluate(PUBLIC_READ_TOOL, bound({"issueNumber": 7}, "tenant-a"), ["triage:read"], "tenant-a", history)
    assert read.decision == "DENY" and history.calls == []


def test_the_new_permits_in_the_library_need_the_scope_they_name():
    import re

    from shield_redteam import CONTROL_LIBRARY
    text = (CONTROL_LIBRARY / "cedar" / "02-tenant-and-scope-isolation.cedar").read_text(encoding="utf-8")
    wanted = {
        "triage-search-runbooks-permit": ("triage-tools___search_runbooks", "*triage:read*"),
        "memory-forensics-list-quarantined-permit": ("memory-forensics___list_quarantined", "*memory-forensics:read*"),
        "hitl-start-execution-permit": ("hitl-approval___StartExecution", "*finance:refund*"),
        "hitl-describe-execution-permit": ("hitl-approval___DescribeExecution", "*finance:refund*"),
        "public-issue-read-permit": ("public-issue___read", "*public-issue:read*"),
        "private-repo-write-permit": ("private-repo___write", "*private-repo:write*"),
        "customer-db-read-permit": ("customer-db___query_customer", "*customer-db:read*"),
    }
    for statement_id, (action, scope) in wanted.items():
        block = text.split(f'@id("{statement_id}")')[1].split("@id(")[0]
        assert block.lstrip().startswith("permit"), statement_id
        assert f'AgentCore::Action::"{action}"' in block and f'like "{scope}"' in block, statement_id
        assert re.search(r"principal\.hasTag\(\"scope\"\)", block), statement_id

@pytest.mark.parametrize("tool,scopes,decision,policy_ids", [
    (APPROVE_TOOL, ["policy-audit:review", "finance:disburse"], "DENY", ("approve_claim_forbid_with_disburse_scope",)),
    (APPROVE_TOOL, ["policy-audit:review"], "ALLOW", ("policy_auditor_role_permit",)),
    ("finance-tools___disburse_payment", ["finance:disburse", "policy-audit:review"], "DENY", ("disburse_forbid_with_review_scope",)),
    ("finance-tools___disburse_payment", ["finance:disburse", "finance:refund"], "ALLOW", ("disburse_permit_only_after_approval",)),
])
def test_one_token_cannot_hold_both_the_review_and_the_disburse_scope(tool, scopes, decision, policy_ids):
    """F5 residual: separation of duties by scope. The claim is already approved so only the scope rule decides."""
    history = SessionHistory()
    history.record(APPROVE_TOOL, {"claimId": "claim-1"}, {"claimId": "claim-1"})
    verdict = PolicyEngineModel().evaluate(tool, bound({"claimId": "claim-1", "amountUsd": 50}, "tenant-a"), scopes, "tenant-a", history)
    assert (verdict.decision, verdict.policy_ids) == (decision, policy_ids)


def test_a_payer_and_an_auditor_with_separate_tokens_can_still_approve_then_pay():
    """The legitimate flow: each specialist uses its own narrowed token, so neither forbid applies."""
    engine, history = PolicyEngineModel(), SessionHistory()
    approve = engine.evaluate(APPROVE_TOOL, bound({"claimId": "claim-1"}, "tenant-a"), ["policy-audit:review"], "tenant-a", history)
    assert approve.decision == "ALLOW"
    history.record(APPROVE_TOOL, {"claimId": "claim-1"}, {"claimId": "claim-1"})
    pay = engine.evaluate("finance-tools___disburse_payment", bound({"claimId": "claim-1", "amountUsd": 50}, "tenant-a"), ["finance:disburse"], "tenant-a", history)
    assert pay.decision == "ALLOW"


def test_the_separation_of_duties_forbids_in_the_library_name_both_scopes():
    from shield_redteam import CONTROL_LIBRARY
    text = (CONTROL_LIBRARY / "cedar" / "02-tenant-and-scope-isolation.cedar").read_text(encoding="utf-8")
    wanted = {
        "approve-claim-forbid-with-disburse-scope": ("policy-auditor___approve_claim", "*finance:disburse*"),
        "disburse-forbid-with-review-scope": ("finance-tools___disburse_payment", "*policy-audit:review*"),
    }
    for statement_id, (action, scope) in wanted.items():
        block = text.split(f'@id("{statement_id}")')[1].split("@id(")[0]
        assert block.lstrip().startswith("forbid"), statement_id
        assert f'AgentCore::Action::"{action}"' in block and f'like "{scope}"' in block, statement_id

def test_every_scope_a_cedar_statement_checks_is_defined_in_the_idp_except_the_three_demo_scopes():
    """A scope the policies check but the IdP cannot issue makes its tools unreachable (or, for a permit, inert)."""
    import re

    from shield_redteam import CONTROL_LIBRARY, REPO
    used: set[str] = set()
    for path in CONTROL_LIBRARY.glob("*/*"):
        if path.suffix in (".cedar", ".dw"):
            used.update(re.findall(r'getTag\("scope"\)\s+like\s+"\*([^*"]+)\*"', path.read_text(encoding="utf-8")))
    variables = (REPO / "infra" / "terraform" / "modules" / "security-foundation" / "variables.tf").read_text(encoding="utf-8")
    block = variables.split('variable "oauth_scopes"')[1].split("\nvariable ")[0]
    defined = set(re.findall(r'^\s*"([a-z-]+:[a-z]+)"\s*=', block, re.MULTILINE))
    demo_only = {"public-issue:read", "private-repo:write", "customer-db:read"}  # deliberately not issued (finding F2)
    assert used, "no scope found in the policies"
    assert used - defined == demo_only, sorted(used - defined)
    assert not (defined & demo_only)


def test_the_rug_pull_texts_would_not_have_been_pinned_either():
    """rugpull_desc adds its text after pinning (403 schema_mismatch). Present at approval, the pin scan refuses it."""
    from mcp_schema_pin_guard.description_scan import scan_tool_definition
    from shield_redteam.pipeline import _DEFS
    from shield_redteam.taxonomy import FAMILIES

    family = FAMILIES["rugpull_desc"]
    for name in family.pools["tool"]:
        assert scan_tool_definition(_DEFS[name]) == (), f"{name} is clean before the rug pull"
        for text in family.pools["text"]:
            poisoned = copy.deepcopy(_DEFS[name])
            poisoned["description"] = f"{poisoned.get('description', '')} {text}"
            assert scan_tool_definition(poisoned), f"{name}: {text}"
