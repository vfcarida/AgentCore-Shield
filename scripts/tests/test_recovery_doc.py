"""docs/RECOVERY.md lists every stateful Terraform resource, and what it says protects each one is what the module sets."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
MODULES = REPO / "infra" / "terraform" / "modules"
DOC = (REPO / "docs" / "RECOVERY.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
SOC2 = (REPO / "docs" / "compliance" / "SOC2_CONTROLS.md").read_text(encoding="utf-8")

STATEFUL = {
    "aws_dynamodb_table", "aws_s3_bucket", "aws_kms_key", "aws_cognito_user_pool", "aws_ssm_parameter",
    "aws_bedrockagentcore_memory", "aws_s3vectors_vector_bucket", "aws_sns_topic", "aws_sfn_state_machine",
}
# The alternative resource for Memory, used when the module needs namespace keys (modules/memory-s3vectors).
DOCUMENTED_AS = {"awscc_bedrockagentcore_memory": "aws_bedrockagentcore_memory"}


def _blocks(text: str):
    for m in re.finditer(r'^resource "(\w+)" "(\w+)" \{', text, flags=re.MULTILINE):
        depth, i = 1, m.end()
        while depth:
            depth += text[i] == "{"
            depth -= text[i] == "}"
            i += 1
        yield m.group(1), m.group(2), text[m.end() : i]


def _inventory() -> dict[tuple[str, str, str], set[str]]:
    found: dict[tuple[str, str, str], set[str]] = {}
    for tf in sorted(MODULES.rglob("*.tf")):
        if ".terraform" in tf.parts or "tests" in tf.parts:
            continue
        text = tf.read_text(encoding="utf-8").replace("\r\n", "\n")
        versioned = set(re.findall(r'resource "aws_s3_bucket_versioning" "(\w+)"', text))
        for typ, name, body in _blocks(text):
            typ = DOCUMENTED_AS.get(typ, typ)
            if typ not in STATEFUL:
                continue
            flags: set[str] = set()
            if re.search(r"point_in_time_recovery\s*\{\s*enabled\s*=\s*true", body):
                flags.add("PITR")
            if re.search(r"deletion_protection(_enabled)?\s*=", body):
                flags.add("deletion protection")
            if re.search(r"\bttl \{", body):
                flags.add("TTL")
            if typ == "aws_s3_bucket" and name in versioned:
                flags.add("Versioning")
            if typ == "aws_s3_bucket" and "object_lock_enabled" in body:
                flags.add("Object Lock")
            if typ == "aws_kms_key" and "enable_key_rotation     = true" in body:
                flags.add("Rotation")
            found[(tf.parent.name, typ, name)] = flags
    return found


def _rows() -> dict[tuple[str, str], str]:
    rows = {}
    for line in DOC.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 5 and cells[0].startswith("`") and cells[1].startswith("`"):
            rows[(cells[0].strip("`"), cells[1].strip("`"))] = cells[3]
    return rows


INVENTORY = _inventory()


def test_the_inventory_is_not_empty_and_has_the_tables_the_page_is_about():
    names = {name for (_m, typ, name) in INVENTORY if typ == "aws_dynamodb_table"}
    assert {"approvals", "audit", "baseline", "rate", "tool"} <= names


@pytest.mark.parametrize(("module", "typ", "name"), sorted(INVENTORY))
def test_every_stateful_resource_has_a_row_with_its_protection(module, typ, name):
    rows = _rows()
    key = (module, f"{typ}.{name}")
    assert key in rows, f"docs/RECOVERY.md has no row for {module} {typ}.{name}"
    text = rows[key]
    for flag in ("PITR", "deletion protection", "TTL", "Versioning", "Object Lock", "Rotation"):
        assert (flag in text) == (flag in INVENTORY[(module, typ, name)]), f"{module} {typ}.{name}: the page and the module disagree about {flag}"


def test_the_rows_name_resources_that_exist():
    for module, resource in _rows():
        typ, name = resource.split(".", 1)
        assert (module, DOCUMENTED_AS.get(typ, typ), name) in INVENTORY or (module, typ, name) in INVENTORY, f"{module} {resource} is not in the modules"


def test_every_procedure_the_table_points_to_exists():
    letters = set(re.findall(r"procedure ([A-G])", DOC))
    headings = set(re.findall(r"^### ([A-G])\. ", DOC, flags=re.MULTILINE))
    assert letters <= headings and headings == set("ABCDEFG")


def test_the_page_states_no_time_and_no_result_it_does_not_have():
    flat = " ".join(DOC.split())
    assert "no recovery time or recovery point was measured" in flat
    assert "Nobody should quote one from this page" in flat
    # The record is empty: no drill has been run.
    record = DOC.split("## Record")[1].split("## Not verified")[0]
    assert len([r for r in record.splitlines() if r.startswith("|")]) == 3  # header, separator, one empty row
    assert not re.search(r"\b(RTO|RPO)\b\s*[:=]?\s*\d", DOC)


def test_the_recovery_drills_and_the_readme_and_the_soc2_page_point_to_each_other():
    assert "docs/RECOVERY.md" in README and "docs/RECOVERY.md" in SOC2
    assert len(re.findall(r"^\d\. \*\*", DOC.split("## Drills")[1].split("## Record")[0], flags=re.MULTILINE)) == 5
