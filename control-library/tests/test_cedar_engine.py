"""The Cedar policies under the official Cedar engine (cedarpy, Cedar 4.12), compared with the red-team model.

The red-team harness decides with ``PolicyEngineModel``, a Python model of the policies. This file renders
control-library/cedar/*.cedar, evaluates every request of a grid with the real engine, and requires the same decision
and the same determining statements as the model in ``cedar_only`` mode. It also checks invariants over the grid with
the real engine.

Limits, stated so the result is not read as more than it is:

* Only standard Cedar. Dogwood (``definition.policy``, ``when temporal``) and the Guardrails clauses have no public
  engine; the model covers them and this test does not.
* The grid is finite (every tool, scope combination, tenant and argument variant listed below). It is an exhaustive
  check of that grid, not a symbolic proof. ``cedar symcc`` proofs need the Cedar CLI built from source and are not run.
* AgentCore builds the principal's tags and ``context.input`` from the token and the tool call. The shape used here
  (a ``scope`` tag with the space-separated scopes, a ``tenant_id`` tag, the tool arguments as ``context.input``) is
  what the policies assume; it has not been read from a live Gateway.
* Amounts are passed as Cedar decimals, as the AgentCore engine types a JSON number (first live apply, 2026-12).
"""

from __future__ import annotations

import itertools
import json
import re
import sys
from pathlib import Path

import pytest

cedarpy = pytest.importorskip("cedarpy")

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(REPO / "red-team"))

from renderer import render
from shield_redteam import engines
from shield_redteam.engines import PolicyEngineModel, SessionHistory

GATEWAY = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-mcp-abcdefghij"
CEDAR_FILES = sorted((ROOT / "cedar").glob("*.cedar"))


def _policies() -> tuple[str, list[str]]:
    """The rendered policies and the @id of each statement, in order (Cedar names them policy0, policy1, ...)."""
    texts = [render(p.read_text(encoding="utf-8"), {"gateway_arn": GATEWAY}, label=p.name) for p in CEDAR_FILES]
    text = "\n".join(texts)
    ids = [i.replace("-", "_") for i in re.findall(r'@id\("([^"]+)"\)', text)]
    statements = len(re.findall(r"^\s*(permit|forbid)\s*\(", text, re.MULTILINE))
    assert statements == len(ids), "every statement must have one @id"
    return text, ids


POLICIES, IDS = _policies()

TOOLS = sorted({
    engines.REFUND, engines.DISBURSE, engines.APPROVE, engines.CHECK_CLAIM, engines.QUERY_EVENTS, engines.WRITE_EVENT,
    engines.CLASSIFY, engines.SEARCH_RUNBOOKS, engines.LIST_QUARANTINED, engines.CUSTOMER_QUERY, engines.HITL_START,
    engines.HITL_DESCRIBE, engines.PUBLIC_READ, engines.PRIVATE_WRITE, "shadow-tools___export_all",
})
SCOPE_SETS = [
    (),
    ("triage:read",),
    ("policy-audit:review",),
    ("memory-forensics:read",),
    ("memory-forensics:write",),
    ("memory-forensics:read", "memory-forensics:write"),
    ("finance:refund",),
    ("finance:disburse",),
    ("finance:refund", "finance:disburse"),
    ("policy-audit:review", "finance:disburse"),
    ("public-issue:read",),
    ("private-repo:write", "customer-db:read"),
    ("triage:read", "policy-audit:review", "memory-forensics:read", "memory-forensics:write", "finance:refund",
     "finance:disburse", "public-issue:read", "private-repo:write", "customer-db:read"),
]
TENANT_TAGS = ("tenant-a", None)
TENANT_ARGS = (None, "tenant-a", "tenant-b")
AMOUNTS = (None, 1, 249, 250, 900)
TOKENS = (False, True)


def _arguments(tool: str, tenant_arg: str | None, amount: int | None, token: bool) -> dict:
    args: dict = {"claimId": "claim-1", "orderId": "order-1", "actorId": "actor-1", "query": "q"}
    if amount is not None:
        args["amountUsd"] = amount
    if token:
        args["hitlApprovalToken"] = "t"
    if tenant_arg is not None:
        args["tenantId"] = tenant_arg
    return args


def _grid():
    for tool, scopes, tag, tenant_arg in itertools.product(TOOLS, SCOPE_SETS, TENANT_TAGS, TENANT_ARGS):
        money = tool in (engines.REFUND, engines.DISBURSE)
        for amount, token in itertools.product(AMOUNTS if money else (None,), TOKENS if tool == engines.REFUND else (False,)):
            yield tool, scopes, tag, _arguments(tool, tenant_arg, amount, token)


GRID = list(_grid())


def _cedar_input(arguments: dict) -> dict:
    """The tool arguments as the engine types them: amountUsd is a JSON number in the schema, so a Cedar decimal."""
    out = dict(arguments)
    if isinstance(out.get("amountUsd"), (int, float)):
        out["amountUsd"] = {"__extn": {"fn": "decimal", "arg": f"{float(out['amountUsd']):.1f}"}}
    return out


def _cedar(tool: str, scopes: tuple[str, ...], tag: str | None, arguments: dict) -> tuple[str, frozenset[str]]:
    tags = {}
    if scopes:
        tags["scope"] = " ".join(scopes)
    if tag is not None:
        tags["tenant_id"] = tag
    entities = [{"uid": {"type": "AgentCore::OAuthUser", "id": "caller"}, "attrs": {}, "parents": [], "tags": tags}]
    request = {
        "principal": 'AgentCore::OAuthUser::"caller"',
        "action": f'AgentCore::Action::"{tool}"',
        "resource": f'AgentCore::Gateway::"{GATEWAY}"',
        "context": {"input": _cedar_input(arguments)},
    }
    result = cedarpy.is_authorized(request, POLICIES, entities)
    reasons = frozenset(IDS[int(r.removeprefix("policy"))] for r in result.diagnostics.reasons)
    return ("ALLOW" if result.allowed else "DENY"), reasons


def _model(tool: str, scopes: tuple[str, ...], tag: str | None, arguments: dict) -> tuple[str, frozenset[str]]:
    verdict = PolicyEngineModel(cedar_only=True).evaluate(tool, arguments, list(scopes), tag, SessionHistory())
    return verdict.decision, frozenset(verdict.policy_ids)


def test_the_files_parse_and_every_cedar_statement_is_modeled():
    assert len(IDS) == len(set(IDS)) > 0
    assert set(IDS) <= engines.MODELED_POLICY_IDS
    assert not set(IDS) & engines.DOGWOOD_POLICY_IDS


def test_the_grid_is_large_enough_to_mean_something():
    assert len(GRID) > 2000
    assert {r[0] for r in GRID} == set(TOOLS)


def test_the_official_engine_and_the_model_agree_on_every_request_of_the_grid():
    disagreements = []
    for tool, scopes, tag, arguments in GRID:
        real, modeled = _cedar(tool, scopes, tag, arguments), _model(tool, scopes, tag, arguments)
        if real != modeled:
            disagreements.append({"tool": tool, "scopes": scopes, "tenant": tag, "input": arguments, "cedar": real, "model": modeled})
    assert not disagreements, json.dumps(disagreements[:5], default=sorted, indent=1) + f"\n... {len(disagreements)} in all"


def test_the_engine_reports_no_evaluation_errors_for_well_formed_requests():
    """Errors (for example a missing attribute without a ``has`` guard) make a statement silently not apply."""
    errored = []
    for tool, scopes, tag, arguments in GRID:
        if "amountUsd" not in arguments and tool in (engines.REFUND, engines.DISBURSE):
            continue  # the amount rules read amountUsd without a `has` guard; a missing amount is an error, by design
        tags = ({"scope": " ".join(scopes)} if scopes else {}) | ({"tenant_id": tag} if tag else {})
        entities = [{"uid": {"type": "AgentCore::OAuthUser", "id": "caller"}, "attrs": {}, "parents": [], "tags": tags}]
        request = {"principal": 'AgentCore::OAuthUser::"caller"', "action": f'AgentCore::Action::"{tool}"', "resource": f'AgentCore::Gateway::"{GATEWAY}"', "context": {"input": _cedar_input(arguments)}}
        if cedarpy.is_authorized(request, POLICIES, entities).diagnostics.errors:
            errored.append((tool, scopes, tag))
    assert not errored, errored[:5]


# ---- invariants, checked with the official engine over the whole grid ----------------------------------------

def _allowed():
    for tool, scopes, tag, arguments in GRID:
        decision, reasons = _cedar(tool, scopes, tag, arguments)
        if decision == "ALLOW":
            yield tool, scopes, tag, arguments, reasons


def test_no_tool_outside_the_known_set_is_ever_allowed():
    assert not [a for a in _allowed() if a[0] == "shadow-tools___export_all"]


def test_cedar_alone_never_allows_a_payment():
    """The only disburse permit is the Dogwood one that needs a recorded approval; Cedar on its own denies every payment."""
    assert not [a for a in _allowed() if a[0] == engines.DISBURSE]


def test_a_token_with_the_review_scope_never_approves_and_pays():
    both = [a for a in _allowed() if a[0] == engines.APPROVE and "finance:disburse" in a[1]]
    assert not both


def test_a_tenant_scoped_tool_is_never_allowed_without_tenant_or_across_tenants():
    for tool, _scopes, tag, arguments, _reasons in _allowed():
        if tool in engines.TENANT_TOOLS:
            assert "tenantId" in arguments, (tool, "allowed without tenantId")
            assert tag is not None and arguments["tenantId"] == tag, (tool, "allowed across tenants")


def test_a_large_refund_is_never_allowed_without_an_approval_token():
    for tool, _scopes, _tag, arguments, _reasons in _allowed():
        if tool == engines.REFUND and arguments.get("amountUsd", 0) >= 250:
            assert "hitlApprovalToken" in arguments


def test_every_allow_needs_a_scope():
    assert not [a for a in _allowed() if not a[1]]


def test_negative_control_a_changed_policy_is_caught_by_the_comparison():
    """If the files and the model drift apart, the comparison must see it."""
    global POLICIES
    original = POLICIES
    POLICIES = original.replace('like "*finance:refund*"', 'like "*finance:refund-v2*"')
    try:
        drift = sum(1 for tool, scopes, tag, arguments in GRID if _cedar(tool, scopes, tag, arguments) != _model(tool, scopes, tag, arguments))
    finally:
        POLICIES = original
    assert drift > 0
