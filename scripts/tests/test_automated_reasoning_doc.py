"""docs/AUTOMATED_REASONING.md and F13 say what the solver test proves, and the page names no API that does not exist."""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOC = (REPO / "docs" / "AUTOMATED_REASONING.md").read_text(encoding="utf-8")
FLAT = " ".join(DOC.split())
FINDINGS = (REPO / "red-team" / "FINDINGS.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
SMT_TEST = (REPO / "control-library" / "tests" / "test_refund_policy_smt.py").read_text(encoding="utf-8")
RULES = json.loads((REPO / "control-library" / "automated-reasoning" / "refund-compliance-rules.json").read_text(encoding="utf-8"))


def _pinned() -> set[str]:
    block = re.search(r"KNOWN_UNENFORCED = \{([^}]*)\}", SMT_TEST)
    assert block
    return set(re.findall(r'"([^"]+)"', block.group(1)))


def test_the_page_lists_the_five_rules_and_the_unenforced_ones_are_the_pinned_set():
    ids = [r["id"] for r in RULES["rules"]]
    assert len(ids) == 5
    pinned = _pinned()
    assert pinned <= set(ids) and len(pinned) == 3
    for rule_id in ids:
        short = rule_id.split("-")[0]
        row = next(line for line in DOC.splitlines() if line.startswith(f"| {short} ") and "Enforced?" not in line and "|" in line[len(short) + 3:] and ("Yes" in line or "No" in line))
        assert ("**No**" in row) == (rule_id in pinned), f"{short}: the page and the pinned set disagree"


def test_f13_is_in_the_findings_as_open_and_names_both_tests():
    row = next(line for line in FINDINGS.splitlines() if line.startswith("| F13 |"))
    assert "**Open.**" in row and "R2" in row and "R3" in row and "R5" in row
    assert "test_refund_policy_smt.py" in row and "test_refund_rule_gaps.py" in row
    assert (REPO / "tools" / "mcp-lambdas" / "tests" / "test_refund_rule_gaps.py").exists()


def test_the_page_says_automated_reasoning_is_detect_mode_and_not_a_gateway_call():
    assert "detect mode only" in FLAT
    assert "not a call that a Gateway makes on every refund" in FLAT


def test_the_page_names_the_api_that_does_not_exist_only_to_say_so():
    assert "None of that is an AWS API" in FLAT
    # Links to the AWS pages about Automated Reasoning are fine; only prose naming a client or a call is checked.
    for text in re.sub(r"https?://\S+", "", FLAT).split(". "):
        if "check_satisfiability" in text or "automated-reasoning" in text.replace("automated-reasoning/", ""):
            assert "boto3.client" in text or "UNSAT" in text


def test_the_page_does_not_adopt_the_numbers_of_the_request():
    assert "the maximum there was 500 USD" in FLAT and "no such rule exists" in FLAT
    assert not re.search(r"annual cap of 1,000 USD per user[^.]*\b(is|are) enforced", FLAT)


def test_the_page_says_what_is_not_verified_and_the_readme_links_to_it():
    assert re.search(r"^## Not verified", DOC, flags=re.MULTILINE)
    assert "docs/AUTOMATED_REASONING.md" in README and "F13 is open" in README
