"""RUNBOOK.md has a section for every alarm that notifies, and the docs added with it stay honest."""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RUNBOOK = (REPO / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")
THREAT = (REPO / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
SLO_TF = (REPO / "infra" / "terraform" / "modules" / "slo" / "main.tf").read_text(encoding="utf-8")
SLO_DOC = (REPO / "docs" / "SLO.md").read_text(encoding="utf-8")


def test_every_notifying_alarm_in_the_slo_doc_has_a_runbook_section():
    # The Alarms table of SLO.md lists the alarms that notify, in the first column.
    names = set(re.findall(r"^\| `<prefix>-([a-z0-9-]+)`", SLO_DOC, flags=re.MULTILINE))
    assert {"slo-error-burn-fast", "slo-error-burn-slow", "slo-latency-p99", "security-alert", "slo-no-traffic"} <= names
    for name in names:
        assert f"`<prefix>-{name}`" in RUNBOOK, f"no runbook section for {name}"


def test_the_alarm_names_in_the_runbook_exist_in_the_templates():
    tf = SLO_TF + (REPO / "infra" / "terraform" / "modules" / "security-foundation" / "alerts.tf").read_text(encoding="utf-8")
    tf += (REPO / "infra" / "terraform" / "modules" / "canary" / "main.tf").read_text(encoding="utf-8")
    for name in re.findall(r"^## `<prefix>-([a-z0-9-]+)`", RUNBOOK, flags=re.MULTILINE):
        assert name.replace("slo-", "") in tf or name in tf, f"{name} is not defined in the Terraform modules"


def test_the_runbook_never_says_to_switch_a_control_off():
    assert "Do not turn off a control" in RUNBOOK
    assert "Never bypass it" in RUNBOOK


def test_the_threat_model_says_what_it_does_not_cover_and_is_linked():
    assert re.search(r"^## Residual risk", THREAT, flags=re.MULTILINE)
    assert re.search(r"^## Not verified", THREAT, flags=re.MULTILINE)
    for doc in ("docs/THREAT_MODEL.md", "docs/RUNBOOK.md"):
        assert doc in README


def test_the_threat_model_names_a_scenario_file_for_every_owasp_risk():
    ids = set(re.findall(r"\b(?:ASI|MCP)\d{2}\b", THREAT))
    expected = {f"ASI{n:02d}" for n in range(1, 11)} | {f"MCP{n:02d}" for n in range(1, 11)}
    assert expected <= ids
    for risk in expected:
        assert list((REPO / "red-team" / "scenarios").glob(f"{risk.lower()}-*.yaml")), risk


def test_a_code_owner_file_exists():
    text = (REPO / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    assert re.search(r"^\* @\S+", text, flags=re.MULTILINE)
