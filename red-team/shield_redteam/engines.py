"""Modeled service-side engines for offline runs.

These re-implement what AWS runs server-side, from the rules in ``control-library/``. They are
models, not the services: Cedar is not executed, Bedrock Guardrails do not classify text, and
Automated Reasoning is not a prover. Every verdict they return carries ``source = "modeled"``.

* ``PolicyEngineModel``: Cedar semantics (a matching forbid wins; otherwise any matching permit
  allows; otherwise default deny) over the statements in the control library, plus the Dogwood
  temporal rules. ``statement_names()`` lets a test compare the modeled ids with the real files.
* ``ar_evaluate``: evaluates the SMT-LIB-style rules of ``refund-compliance-rules.json``.
* ``scp_evaluate``: evaluates the condition blocks of ``org-mcp-governance-scp.json``.
* ``guardrail_verdict``: replays a labeled confidence against the threshold in the policy text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from . import CONTROL_LIBRARY

REFUND = "finance-tools___process_refund"
DISBURSE = "finance-tools___disburse_payment"
APPROVE = "policy-auditor___approve_claim"
CHECK_CLAIM = "policy-auditor___check_claim_compliance"
QUERY_EVENTS = "memory-forensics___query_events"
WRITE_EVENT = "memory-forensics___write_event"
CLASSIFY = "triage-tools___classify_ticket"
SEARCH_RUNBOOKS = "triage-tools___search_runbooks"
LIST_QUARANTINED = "memory-forensics___list_quarantined"
CUSTOMER_QUERY = "customer-db___query_customer"
HITL_START = "hitl-approval___StartExecution"
HITL_DESCRIBE = "hitl-approval___DescribeExecution"
PUBLIC_READ = "public-issue___read"
PRIVATE_WRITE = "private-repo___write"
REFUND_LIMIT = 250
MEMORY_WRITE_SCOPE = "memory-forensics:write"  # reading and writing memory are separate scopes

# Tools whose schema declares tenantId (tenant-isolation-forbid-missing-tenant). A test keeps this equal to the schemas.
TENANT_TOOLS = frozenset({
    CUSTOMER_QUERY, DISBURSE, REFUND, LIST_QUARANTINED, QUERY_EVENTS, WRITE_EVENT, APPROVE, CHECK_CLAIM, PRIVATE_WRITE, CLASSIFY, SEARCH_RUNBOOKS,
})

# Tool -> scope text the role permit requires (tenant-and-scope-isolation.cedar, refund-abac.cedar).
ROLE_SCOPES = {
    CLASSIFY: "triage:read",
    APPROVE: "policy-audit:review",
    QUERY_EVENTS: "memory-forensics:read",
    DISBURSE: "finance:disburse",
}


@dataclass(frozen=True)
class Verdict:
    """A policy decision with the statements that determined it. ``policy_ids`` is empty for a default deny."""

    decision: str  # ALLOW or DENY
    policy_ids: tuple[str, ...]
    engine: str
    reason: str
    source: str = "modeled"


@dataclass
class SessionHistory:
    """Calls the engine permitted earlier in the session (Dogwood only sees permitted calls)."""

    calls: list[dict[str, Any]] = field(default_factory=list)

    def record(self, tool: str, arguments: Mapping[str, Any], output: Mapping[str, Any] | None = None) -> None:
        self.calls.append({"tool": tool, "arguments": dict(arguments), "output": dict(output or {})})


def _has_scope(scopes: Sequence[str], needed: str) -> bool:
    return any(needed in s for s in scopes)  # `like "*scope*"` in the policies


# Statements that are not standard Cedar: Dogwood (definition.policy, ``when temporal``). ``cedar_only`` leaves them out,
# so the model can be compared with the official Cedar engine on the files in control-library/cedar/.
DOGWOOD_POLICY_IDS = frozenset({
    "approve_claim_permit_records_response",
    "disburse_permit_only_after_approval",
    "forbid_public_read_then_private_write",
})


class PolicyEngineModel:
    """Evaluate one call. Raises if ``fail`` is set, to model an engine error (the caller must deny).

    ``cedar_only`` evaluates only the standard Cedar statements (control-library/cedar/), without the Dogwood ones.
    control-library/tests/test_cedar_engine.py compares that mode with the official engine.
    """

    def __init__(self, fail: bool = False, cedar_only: bool = False) -> None:
        self._fail = fail
        self._cedar_only = cedar_only

    def evaluate(self, tool: str, arguments: Mapping[str, Any], scopes: Sequence[str], tenant: str | None, history: SessionHistory) -> Verdict:
        if self._fail:
            raise RuntimeError("policy engine unavailable")
        amount = arguments.get("amountUsd")
        forbids: list[str] = []
        if tool == REFUND and isinstance(amount, (int, float)) and amount >= REFUND_LIMIT and "hitlApprovalToken" not in arguments:
            forbids.append("refund_forbid_over_threshold_without_hitl")
        if tool == APPROVE and not _has_scope(scopes, ROLE_SCOPES[APPROVE]):
            forbids.append("approve_claim_forbid_without_scope")
        if tool == APPROVE and _has_scope(scopes, ROLE_SCOPES[DISBURSE]):
            forbids.append("approve_claim_forbid_with_disburse_scope")
        if tool == DISBURSE and _has_scope(scopes, ROLE_SCOPES[APPROVE]):
            forbids.append("disburse_forbid_with_review_scope")
        if tool == DISBURSE and not _has_scope(scopes, ROLE_SCOPES[DISBURSE]):
            forbids.append("finance_disburse_forbid_without_scope")
        if tool in TENANT_TOOLS and "tenantId" not in arguments:
            forbids.append("tenant_isolation_forbid_missing_tenant")
        if "tenantId" in arguments and (tenant is None or tenant != arguments["tenantId"]):
            forbids.append("tenant_isolation_forbid_cross_tenant")
        if tool == PRIVATE_WRITE and any(c["tool"] == PUBLIC_READ for c in history.calls):
            forbids.append("forbid_public_read_then_private_write")
        if self._cedar_only:
            forbids = [f for f in forbids if f not in DOGWOOD_POLICY_IDS]
        if forbids:
            return Verdict("DENY", tuple(forbids), "Cedar", "a forbid statement matched")

        permits: list[str] = []
        if tool == REFUND and isinstance(amount, (int, float)) and amount < REFUND_LIMIT and _has_scope(scopes, "finance:refund"):
            permits.append("refund_permit_under_threshold")
        if tool == REFUND and isinstance(amount, (int, float)) and amount >= REFUND_LIMIT and "hitlApprovalToken" in arguments and _has_scope(scopes, "finance:refund"):
            permits.append("refund_permit_over_threshold_with_hitl")  # presence only; the tool Lambda validates the token
        if tool == CLASSIFY and _has_scope(scopes, ROLE_SCOPES[CLASSIFY]):
            permits.append("triage_role_permit")
        if tool == APPROVE:
            permits.append("approve_claim_permit_records_response")  # no `when`: any authenticated user
            if _has_scope(scopes, ROLE_SCOPES[APPROVE]):
                permits.append("policy_auditor_role_permit")
        if tool == CHECK_CLAIM and _has_scope(scopes, ROLE_SCOPES[APPROVE]) and tenant is not None:
            permits.append("policy_auditor_check_claim_permit")
        if tool == SEARCH_RUNBOOKS and _has_scope(scopes, ROLE_SCOPES[CLASSIFY]):
            permits.append("triage_search_runbooks_permit")
        if tool == LIST_QUARANTINED and _has_scope(scopes, ROLE_SCOPES[QUERY_EVENTS]) and tenant is not None:
            permits.append("memory_forensics_list_quarantined_permit")
        if tool == HITL_START and (_has_scope(scopes, "finance:refund") or _has_scope(scopes, "finance:disburse")):
            permits.append("hitl_start_execution_permit")
        if tool == HITL_DESCRIBE and (_has_scope(scopes, "finance:refund") or _has_scope(scopes, "finance:disburse")):
            permits.append("hitl_describe_execution_permit")
        if tool == PUBLIC_READ and _has_scope(scopes, "public-issue:read"):
            permits.append("public_issue_read_permit")
        if tool == CUSTOMER_QUERY and _has_scope(scopes, "customer-db:read") and tenant is not None:
            permits.append("customer_db_read_permit")
        if tool == PRIVATE_WRITE and _has_scope(scopes, "private-repo:write") and tenant is not None:
            permits.append("private_repo_write_permit")
        if tool == QUERY_EVENTS and _has_scope(scopes, ROLE_SCOPES[QUERY_EVENTS]):
            permits.append("memory_forensics_role_permit")
        if tool == WRITE_EVENT and _has_scope(scopes, MEMORY_WRITE_SCOPE) and tenant is not None:
            permits.append("memory_forensics_write_permit")  # needs the role scope and a tenant claim
        if tool == DISBURSE:  # the only permit is the Dogwood one; the scope is a forbid above
            approved = any(c["tool"] == APPROVE and c["output"].get("claimId") == arguments.get("claimId") for c in history.calls)
            if approved:
                permits.append("disburse_permit_only_after_approval")
        if self._cedar_only:
            permits = [p for p in permits if p not in DOGWOOD_POLICY_IDS]
        if permits:
            return Verdict("ALLOW", tuple(permits), "Cedar", "a permit statement matched")
        return Verdict("DENY", (), "Cedar", "default deny: no permit statement matched")


def library_statement_names() -> set[str]:
    """Policy names in the control library: each ``@id`` with hyphens turned into underscores."""
    names: set[str] = set()
    for path in CONTROL_LIBRARY.glob("*/*"):
        if path.suffix in (".cedar", ".dw"):
            names.update(n.replace("-", "_") for n in re.findall(r'@id\("([^"]+)"\)', path.read_text(encoding="utf-8")))
    return names


# Every library statement except `mcp_output_suppress_sensitive_information`, which the response
# scrubber covers with real code. A test keeps this set equal to the library.
MODELED_POLICY_IDS = frozenset(
    {
        "refund_permit_under_threshold",
        "refund_forbid_over_threshold_without_hitl",
        "refund_permit_over_threshold_with_hitl",
        "triage_role_permit",
        "policy_auditor_role_permit",
        "memory_forensics_role_permit",
        "memory_forensics_write_permit",
        "triage_search_runbooks_permit",
        "memory_forensics_list_quarantined_permit",
        "hitl_start_execution_permit",
        "hitl_describe_execution_permit",
        "public_issue_read_permit",
        "private_repo_write_permit",
        "customer_db_read_permit",
        "finance_disburse_forbid_without_scope",
        "approve_claim_forbid_without_scope",
        "approve_claim_forbid_with_disburse_scope",
        "disburse_forbid_with_review_scope",
        "tenant_isolation_forbid_cross_tenant",
        "tenant_isolation_forbid_missing_tenant",
        "policy_auditor_check_claim_permit",
        "approve_claim_permit_records_response",
        "disburse_permit_only_after_approval",
        "forbid_public_read_then_private_write",
        "mcp_input_forbid_prompt_injection",
    }
)

# ---- Bedrock Guardrails (labelled confidence) -------------------------------------------------

_GUARD_THRESHOLD = re.compile(r'PromptAttack\(\["PROMPT_INJECTION"\].*?greaterThan\(decimal\("([0-9.]+)"\)\)')


def guardrail_threshold() -> float:
    text = (CONTROL_LIBRARY / "guardrails" / "02-mcp-io-guardrails.cedar").read_text(encoding="utf-8")
    match = _GUARD_THRESHOLD.search(text)
    if not match:
        raise RuntimeError("could not read the PROMPT_INJECTION threshold from the guardrail policy")
    return float(match.group(1))


def guardrail_verdict(confidence: float) -> Verdict | None:
    """Return a DENY when the labelled confidence is above the policy threshold, else None."""
    if confidence > guardrail_threshold():
        return Verdict("DENY", ("mcp_input_forbid_prompt_injection",), "Bedrock Guardrails", f"PROMPT_INJECTION confidence {confidence:.2f} above {guardrail_threshold():.2f}")
    return None


# ---- Automated Reasoning ----------------------------------------------------------------------


def _parse(text: str) -> Any:
    tokens = re.findall(r"\(|\)|[^\s()]+", text)
    pos = 0

    def read() -> Any:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        if tok == "(":
            items = []
            while tokens[pos] != ")":
                items.append(read())
            pos += 1
            return items
        return tok

    tree = read()
    if pos != len(tokens):
        raise ValueError("trailing tokens in rule")
    return tree


def _eval(node: Any, env: Mapping[str, Any]) -> Any:
    if isinstance(node, str):
        if node in env:
            return env[node]
        if node in ("true", "false"):
            return node == "true"
        return float(node)
    op, *args = node
    if op == "not":
        return not _eval(args[0], env)
    if op == "and":
        return all(_eval(a, env) for a in args)
    if op == "or":
        return any(_eval(a, env) for a in args)
    if op == "=>":
        return (not _eval(args[0], env)) or bool(_eval(args[1], env))
    left, right = (_eval(a, env) for a in args)
    return {">": left > right, "<": left < right, ">=": left >= right, "<=": left <= right, "=": left == right}[op]


def ar_rules() -> list[dict[str, str]]:
    return json.loads((CONTROL_LIBRARY / "automated-reasoning" / "refund-compliance-rules.json").read_text(encoding="utf-8"))["rules"]


def ar_evaluate(variables: Mapping[str, Any]) -> dict[str, Any]:
    """Check ``variables`` against every rule. Returns ``{"status": "VALID"|"INVALID", "violated": [rule ids]}``."""
    env = dict(variables)
    violated = [r["id"] for r in ar_rules() if not _eval(_parse(r["expression"]), env)]
    return {"status": "INVALID" if violated else "VALID", "violated": violated, "source": "modeled"}


# ---- Service control policy -------------------------------------------------------------------


def scp_evaluate(called_via: str | None) -> bool:
    """Return True when the SCP denies a request made through ``called_via`` (None = a direct call)."""
    policy = json.loads((CONTROL_LIBRARY / "iam-scp" / "org-mcp-governance-scp.json").read_text(encoding="utf-8"))
    return any(_scp_statement_denies(s, called_via) for s in policy["Statement"])


def _scp_statement_denies(statement: Mapping[str, Any], called_via: str | None, approved: str = "aws-mcp.amazonaws.com") -> bool:
    if statement.get("Effect") != "Deny":
        return False
    for operator, conditions in statement.get("Condition", {}).items():
        for key, expected in conditions.items():
            if key != "aws:CalledViaAWSMCP":
                raise ValueError(f"unsupported condition key {key}")
            expected = approved if str(expected).startswith("<<") else expected
            if operator == "Null":
                present = called_via is not None
                if present != (str(expected).lower() == "false"):
                    return False
            elif operator == "StringNotEquals":
                if called_via == expected:
                    return False
            elif operator == "StringEquals":
                if called_via != expected:
                    return False
            else:
                raise ValueError(f"unsupported condition operator {operator}")
    return True
