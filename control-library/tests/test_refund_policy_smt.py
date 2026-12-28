"""The refund rules of the Automated Reasoning policy, checked with an SMT solver (z3).

Three questions, each answered for every possible request and not for a sample:

1. Are the five rules consistent and each necessary? (They are the file ``refund-compliance-rules.json``, parsed as SMT-LIB.)
2. Does the model of the enforcement path agree with the code it models? (Differential test on a grid of amounts.)
3. Which rules does the enforcement path (the Cedar policy and the refund tool) actually enforce?

Answer to 3: R1 and R4. R2 (30 days), R3 (item returned) and R5 (5000 USD hard maximum) are declared in the Automated
Reasoning policy and enforced nowhere in the request path, which only sees the amount, a token and the order total.
``KNOWN_UNENFORCED`` pins that result. When a rule gets an enforcement point, this test fails and says so: move the rule
out of the set and update docs/AUTOMATED_REASONING.md and red-team/FINDINGS.md (F13).
"""
from __future__ import annotations

import json
import re
import sys
from decimal import Decimal
from pathlib import Path

import pytest
import z3

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "red-team"))
sys.path.insert(0, str(REPO / "tools" / "mcp-lambdas" / "src"))

from shield_mcp_lambdas.common import HITL_THRESHOLD_USD
from shield_redteam.engines import REFUND, REFUND_LIMIT, PolicyEngineModel, SessionHistory

RULES_FILE = REPO / "control-library" / "automated-reasoning" / "refund-compliance-rules.json"
CEDAR_FILE = REPO / "control-library" / "cedar" / "01-refund-abac.cedar"
RULES = json.loads(RULES_FILE.read_text(encoding="utf-8"))
SORTS = {"NUMBER": z3.Real, "INT": z3.Int, "BOOL": z3.Bool}  # Bedrock accepts NUMBER, INT and BOOL; REAL is refused (first live apply)

# Rules that the declared policy has and the request path does not enforce. See the module docstring.
KNOWN_UNENFORCED = {"R2-within-30-days", "R3-item-must-be-returned", "R5-hard-maximum-5000"}
ALL_RULES = [r["id"] for r in RULES["rules"]]


def constants() -> dict[str, z3.ExprRef]:
    return {v["name"]: SORTS[v["type"]](v["name"]) for v in RULES["variables"]}


def rule_formulas(consts: dict[str, z3.ExprRef]) -> dict[str, z3.BoolRef]:
    """Each rule's SMT-LIB expression, read by z3 as it is written in the file."""
    return {r["id"]: z3.parse_smt2_string(f"(assert {r['expression']})", decls=consts)[0] for r in RULES["rules"]}


def solver_with(*formulas: z3.BoolRef) -> z3.Solver:
    s = z3.Solver()
    s.set("timeout", 10_000)
    s.add(*formulas)
    return s


# ---- 1. the rules by themselves -----------------------------------------------------------------------------------


def test_the_rules_file_is_five_rules_over_six_variables():
    assert len(RULES["rules"]) == 5 and len(RULES["variables"]) == 6
    assert ALL_RULES == [r["id"] for r in RULES["rules"]] and len(set(ALL_RULES)) == 5


def test_an_eligible_refund_exists_so_the_rules_do_not_forbid_everything():
    c = constants()
    s = solver_with(*rule_formulas(c).values(), c["refundEligible"])
    assert s.check() == z3.sat


def test_a_refund_of_exactly_5000_is_eligible_and_one_cent_more_is_not():
    c = constants()
    rules = rule_formulas(c).values()
    base = [*rules, c["refundEligible"], c["orderTotalUsd"] >= 6000, c["daysSincePurchase"] == 1, c["itemReturned"], c["hitlApproved"]]
    assert solver_with(*base, c["refundAmountUsd"] == 5000).check() == z3.sat
    assert solver_with(*base, c["refundAmountUsd"] == z3.RealVal("5000.01")).check() == z3.unsat


def test_each_rule_is_necessary_there_is_a_request_that_only_it_forbids():
    c = constants()
    formulas = rule_formulas(c)
    for rule_id, formula in formulas.items():
        others = [f for other, f in formulas.items() if other != rule_id]
        # eligible claimed, this rule broken, all the others kept
        assert solver_with(*others, z3.Not(formula), c["refundEligible"]).check() == z3.sat, f"{rule_id} is redundant"


def test_the_rules_are_all_implications_that_close_the_refund_not_open_it():
    """Declared rules only say when a refund is not eligible or what it needs. None of them makes a refund eligible by itself."""
    c = constants()
    s = solver_with(*rule_formulas(c).values(), z3.Not(c["refundEligible"]))
    assert s.check() == z3.sat  # not eligible is always allowed by the rules


# ---- 2. the model of the enforcement path --------------------------------------------------------------------------


def cedar_permit(amount: z3.ArithRef, scope: z3.BoolRef, token: z3.BoolRef) -> z3.BoolRef:
    """``01-refund-abac.cedar``: two permits, one forbid, default deny."""
    limit = z3.RealVal(str(REFUND_LIMIT))
    under = z3.And(scope, amount < limit)
    over_with_token = z3.And(scope, amount >= limit, token)
    forbid = z3.And(amount >= limit, z3.Not(token))
    return z3.And(z3.Or(under, over_with_token), z3.Not(forbid))


def tool_ok(c: dict[str, z3.ExprRef], token_valid: z3.BoolRef) -> z3.BoolRef:
    """``process_refund``: the amount is within the order (the real check is on the balance left, which is stricter), and from the threshold the approval is valid."""
    amount, total = c["refundAmountUsd"], c["orderTotalUsd"]
    approval = z3.Implies(amount >= z3.RealVal(str(HITL_THRESHOLD_USD)), token_valid)
    return z3.And(amount <= total, approval)


def allowed(c: dict[str, z3.ExprRef]) -> tuple[z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef]:
    scope, token = z3.Bool("hasScope"), z3.Bool("tokenPresent")
    # A token the tool accepts is a human approval of this refund: that is what `hitlApproved` means in the rules.
    token_valid = c["hitlApproved"]
    domain = z3.And(c["refundAmountUsd"] > 0, c["orderTotalUsd"] >= 0, c["daysSincePurchase"] >= 0, z3.Implies(token_valid, token))
    return z3.And(domain, cedar_permit(c["refundAmountUsd"], scope, token), tool_ok(c, token_valid)), scope, token, domain


def test_the_three_thresholds_are_the_same_number():
    cedar = CEDAR_FILE.read_text(encoding="utf-8")
    assert re.findall(r"amountUsd\.(?:lessThan|greaterThanOrEqual)\(decimal\(\"(\d+)\.0\"\)\)", cedar) == ["250", "250", "250"]
    assert Decimal(REFUND_LIMIT) == HITL_THRESHOLD_USD == Decimal(250)
    assert any(r["expression"].find("250.0") > 0 for r in RULES["rules"])


@pytest.mark.parametrize("amount", ["0.01", "1", "249.99", "250", "250.01", "5000", "5000.01", "1000000"])
@pytest.mark.parametrize("token", [False, True])
@pytest.mark.parametrize("scope", [False, True])
def test_the_model_of_the_policy_agrees_with_the_engine_that_the_red_team_runs(amount, token, scope):
    engine = PolicyEngineModel()
    arguments = {"amountUsd": float(amount), "tenantId": "tenant-a", **({"hitlApprovalToken": "t"} if token else {})}
    verdict = engine.evaluate(REFUND, arguments, ["finance:refund"] if scope else [], "tenant-a", SessionHistory())
    model = cedar_permit(z3.RealVal(amount), z3.BoolVal(scope), z3.BoolVal(token))
    assert z3.is_true(z3.simplify(model)) == (verdict.decision == "ALLOW"), f"model and engine disagree for amount={amount} token={token} scope={scope}"


# ---- 3. what the enforcement path enforces ---------------------------------------------------------------------------


def unenforced_rules() -> dict[str, z3.ModelRef]:
    """Rules that the enforcement path allows a request to break, each with such a request."""
    c = constants()
    permit, *_ = allowed(c)
    found: dict[str, z3.ModelRef] = {}
    for rule_id, formula in rule_formulas(c).items():
        # The rule reads `refundEligible`. Here a refund is eligible when the enforcement path lets it through.
        in_force = z3.substitute(formula, (c["refundEligible"], permit))
        s = solver_with(permit, z3.Not(in_force))
        if s.check() == z3.sat:
            found[rule_id] = s.model()
    return found


def test_the_enforcement_path_enforces_r1_and_r4_and_nothing_else():
    found = unenforced_rules()
    assert set(found) == KNOWN_UNENFORCED, (
        f"unenforced rules are now {sorted(found)}; a rule that gained an enforcement point must leave KNOWN_UNENFORCED, "
        "and docs/AUTOMATED_REASONING.md and red-team/FINDINGS.md (F13) must say so"
    )
    assert set(ALL_RULES) - set(found) == {"R1-not-above-order-total", "R4-hitl-at-or-above-250"}


def test_the_counterexamples_are_requests_the_path_would_let_through():
    found = unenforced_rules()
    c = constants()

    def value(model: z3.ModelRef, name: str) -> z3.ExprRef:
        return model.eval(c[name], model_completion=True)

    r5 = found["R5-hard-maximum-5000"]
    assert z3.simplify(value(r5, "refundAmountUsd") > 5000) and z3.is_true(z3.simplify(value(r5, "refundAmountUsd") <= value(r5, "orderTotalUsd")))
    r2 = found["R2-within-30-days"]
    assert z3.is_true(z3.simplify(value(r2, "daysSincePurchase") > 30))
    r3 = found["R3-item-must-be-returned"]
    assert z3.is_false(z3.simplify(value(r3, "itemReturned")))
