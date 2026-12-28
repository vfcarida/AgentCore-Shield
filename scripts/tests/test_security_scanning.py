"""The security scans: the comparison logic, the baselines, and a workflow that is pinned and read-only."""
from __future__ import annotations

import json
import re
import sys
from datetime import date
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import security_baseline as sb

WORKFLOW = (REPO / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
DEPENDABOT = yaml.safe_load((REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
JS_BASELINE = json.loads((REPO / "security" / "js-audit-baseline.json").read_text(encoding="utf-8"))
CKV_BASELINE = json.loads((REPO / "security" / "checkov-baseline.json").read_text(encoding="utf-8"))
PY_BASELINE = json.loads((REPO / "security" / "python-audit-baseline.json").read_text(encoding="utf-8"))
DOC = (REPO / "docs" / "SECURITY_SCANNING.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
TODAY = date(2026, 12, 17)


def advisory(ghsa: str, package: str, severity: str) -> dict:
    return {"github_advisory_id": ghsa, "module_name": package, "severity": severity, "id": 1}


def js_baseline(**entries: str) -> dict:
    return {"minSeverity": "high", "entries": {k: {"package": "p", "reason": "read it", "reviewBy": v} for k, v in entries.items()}}


# ---- pnpm audit ----------------------------------------------------------------------------------------------------


def test_a_finding_in_the_baseline_passes_and_a_new_one_fails():
    report = {"advisories": {"1": advisory("GHSA-aaaa", "undici", "high"), "2": advisory("GHSA-bbbb", "zod", "high")}}
    result = sb.compare_js(report, js_baseline(**{"GHSA-aaaa": "2027-03-17"}), TODAY)
    assert result.new == ["GHSA-bbbb zod (high)"] and result.failed


def test_findings_below_the_floor_are_ignored_and_critical_is_not():
    report = {"advisories": {"1": advisory("GHSA-low", "katex", "low"), "2": advisory("GHSA-mod", "x", "moderate"), "3": advisory("GHSA-crit", "y", "critical")}}
    result = sb.compare_js(report, js_baseline(), TODAY)
    assert result.new == ["GHSA-crit y (critical)"]


def test_an_entry_past_its_review_date_fails_even_when_the_finding_is_still_there():
    report = {"advisories": {"1": advisory("GHSA-aaaa", "undici", "high")}}
    result = sb.compare_js(report, js_baseline(**{"GHSA-aaaa": "2026-12-16"}), TODAY)
    assert result.expired and not result.new and result.failed
    assert not sb.compare_js(report, js_baseline(**{"GHSA-aaaa": "2026-12-17"}), TODAY).failed  # the day itself is allowed


def test_an_entry_without_a_finding_is_a_warning_not_a_failure():
    result = sb.compare_js({"advisories": {}}, js_baseline(**{"GHSA-gone": "2027-03-17"}), TODAY)
    assert result.stale == ["GHSA-gone"] and not result.failed


def test_an_entry_without_a_reason_or_with_a_bad_date_is_refused():
    report = {"advisories": {}}
    with pytest.raises(SystemExit, match="needs a reason"):
        sb.compare_js(report, {"entries": {"GHSA-x": {"reviewBy": "2027-03-17", "reason": " "}}}, TODAY)
    with pytest.raises(SystemExit, match="reviewBy"):
        sb.compare_js(report, {"entries": {"GHSA-x": {"reviewBy": "soon", "reason": "r"}}}, TODAY)


# ---- checkov -------------------------------------------------------------------------------------------------------


def ckv_report(*pairs: tuple[str, str]) -> list[dict]:
    return [{"check_type": "terraform", "results": {"failed_checks": [{"check_id": c, "resource": r} for c, r in pairs]}}]


def ckv_baseline(**checks: list[str]) -> dict:
    return {"checks": {c: {"reason": "r", "reviewBy": "2027-03-17", "resources": res} for c, res in checks.items()}}


def test_a_new_resource_with_a_known_check_still_fails():
    report = ckv_report(("CKV_AWS_1", "module.a.aws_x.y"), ("CKV_AWS_1", "module.b.aws_x.y"))
    result = sb.compare_checkov(report, ckv_baseline(CKV_AWS_1=["module.a.aws_x.y"]), TODAY)
    assert result.new == ["CKV_AWS_1 module.b.aws_x.y"] and result.failed


def test_a_fixed_finding_is_reported_as_stale_and_other_check_types_are_skipped():
    report = ckv_report() + [{"check_type": "secrets", "results": {"failed_checks": [{"check_id": "CKV_SECRET_1", "resource": "f"}]}}]
    result = sb.compare_checkov(report, ckv_baseline(CKV_AWS_1=["module.a.aws_x.y"]), TODAY)
    assert result.stale == ["CKV_AWS_1 module.a.aws_x.y"] and not result.new and not result.failed


def test_a_single_report_object_and_a_list_are_both_read():
    one = ckv_report(("CKV_AWS_1", "r"))[0]
    assert sb.checkov_findings(one) == sb.checkov_findings([one]) == {("CKV_AWS_1", "r")}


def test_a_checkov_entry_past_its_review_date_fails():
    result = sb.compare_checkov(ckv_report(), ckv_baseline(CKV_AWS_1=[]), date(2027, 3, 18))
    assert result.expired and result.failed


def test_the_command_line_exit_codes(tmp_path):
    report, base = tmp_path / "r.json", tmp_path / "b.json"
    report.write_text(json.dumps({"advisories": {"1": advisory("GHSA-new", "p", "high")}}), encoding="utf-8")
    base.write_text(json.dumps(js_baseline()), encoding="utf-8")
    assert sb.main(["js", "--report", str(report), "--baseline", str(base), "--today", "2026-12-17"]) == 1
    base.write_text(json.dumps(js_baseline(**{"GHSA-new": "2027-03-17"})), encoding="utf-8")
    assert sb.main(["js", "--report", str(report), "--baseline", str(base), "--today", "2026-12-17"]) == 0
    with pytest.raises(SystemExit):
        sb.main(["js", "--report", str(tmp_path / "missing.json"), "--baseline", str(base)])


# ---- pip-audit -----------------------------------------------------------------------------------------------------


def pip_report(*vulns: tuple[str, str, list[str]]) -> dict:
    """A ``pip-audit -f json`` report: (package, id, aliases) for each vulnerability."""
    return {"dependencies": [{"name": p, "version": "1.0", "vulns": [{"id": i, "aliases": a, "fix_versions": []}]} for p, i, a in vulns] + [{"name": "clean", "version": "2.0", "vulns": []}]}


def py_baseline(**entries: str) -> dict:
    return {"entries": {k: {"package": "p", "reason": "read it", "reviewBy": v} for k, v in entries.items()}}


def test_a_python_finding_is_matched_by_its_id_or_by_an_alias():
    report = pip_report(("pillow", "GHSA-aaaa-bbbb-cccc", ["CVE-2026-1"]))
    assert not sb.compare_python(report, py_baseline(**{"GHSA-aaaa-bbbb-cccc": "2027-03-17"}), TODAY).failed
    assert not sb.compare_python(report, py_baseline(**{"CVE-2026-1": "2027-03-17"}), TODAY).failed
    result = sb.compare_python(report, py_baseline(**{"GHSA-other": "2027-03-17"}), TODAY)
    assert result.failed and result.new == ["GHSA-aaaa-bbbb-cccc pillow 1.0"] and result.stale == ["GHSA-other"]


def test_a_python_entry_past_its_review_date_fails_and_a_clean_report_only_warns():
    report = pip_report(("pillow", "GHSA-aaaa-bbbb-cccc", []))
    assert sb.compare_python(report, py_baseline(**{"GHSA-aaaa-bbbb-cccc": "2026-12-01"}), TODAY).expired
    clean = sb.compare_python(pip_report(), py_baseline(**{"GHSA-aaaa-bbbb-cccc": "2027-03-17"}), TODAY)
    assert not clean.failed and clean.stale


def test_an_empty_python_baseline_fails_on_any_finding_and_the_command_line_reads_it(tmp_path):
    report, base = tmp_path / "r.json", tmp_path / "b.json"
    report.write_text(json.dumps(pip_report(("x", "GHSA-new", []))), encoding="utf-8")
    base.write_text(json.dumps(py_baseline()), encoding="utf-8")
    assert sb.main(["python", "--report", str(report), "--baseline", str(base), "--today", "2026-12-17"]) == 1
    base.write_text(json.dumps(py_baseline(**{"GHSA-new": "2027-03-17"})), encoding="utf-8")
    assert sb.main(["python", "--report", str(report), "--baseline", str(base), "--today", "2026-12-17"]) == 0


# ---- the committed baselines ---------------------------------------------------------------------------------------


def test_every_committed_entry_has_a_reason_and_a_review_date():
    for key, entry in JS_BASELINE["entries"].items():
        assert key.startswith("GHSA-") and len(entry["reason"]) > 40 and date.fromisoformat(entry["reviewBy"]), key
    for key, entry in PY_BASELINE["entries"].items():
        assert key.startswith("GHSA-") and len(entry["reason"]) > 40 and date.fromisoformat(entry["reviewBy"]), key
        assert entry["package"] and entry["severity"]
    for check, entry in CKV_BASELINE["checks"].items():
        assert re.fullmatch(r"CKV2?_AWS_\d+", check) and len(entry["reason"]) > 40 and entry["resources"], check
        assert date.fromisoformat(entry["reviewBy"])


def test_the_checkov_resources_are_stable_names_not_paths():
    for entry in CKV_BASELINE["checks"].values():
        for resource in entry["resources"]:
            assert re.fullmatch(r"(?:module\.[a-z0-9_]+\.)+[a-z0-9_]+\.[A-Za-z0-9_]+(?:\[[^\]]+\])?", resource) or re.fullmatch(r"[a-z0-9_]+\.[A-Za-z0-9_]+", resource), resource


def test_the_js_baseline_names_the_floor_the_workflow_uses():
    assert JS_BASELINE["minSeverity"] == "high"


# ---- the workflow and Dependabot -----------------------------------------------------------------------------------


def test_every_action_is_pinned_by_commit_and_the_token_is_read_only():
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", WORKFLOW, flags=re.MULTILINE)
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref
    assert re.search(r"^permissions:\n  contents: read$", WORKFLOW, flags=re.MULTILINE)
    assert "pull_request_target" not in WORKFLOW and "secrets." not in WORKFLOW and "id-token" not in WORKFLOW


def test_the_scanners_are_pinned_and_the_workflow_runs_weekly():
    assert re.search(r'PIP_AUDIT_VERSION: "\d+\.\d+\.\d+"', WORKFLOW) and re.search(r'CHECKOV_VERSION: "\d+\.\d+\.\d+"', WORKFLOW)
    assert "pip-audit==${PIP_AUDIT_VERSION}" in WORKFLOW and "checkov==${CHECKOV_VERSION}" in WORKFLOW
    assert "schedule:" in WORKFLOW and re.search(r'cron: "\d+ \d+ \* \* 1"', WORKFLOW)
    assert ":latest" not in WORKFLOW


def test_the_python_scan_is_decided_by_the_baseline():
    assert "-f json" in WORKFLOW and "security_baseline.py python" in WORKFLOW and "security/python-audit-baseline.json" in WORKFLOW


def test_the_tenant_claim_function_is_in_the_checkov_baseline_like_the_other_functions():
    for check in ("CKV_AWS_115", "CKV_AWS_116", "CKV_AWS_117", "CKV_AWS_272"):
        assert "module.lambdas.module.tenant_claim.aws_lambda_function.this" in CKV_BASELINE["checks"][check]["resources"], check


def test_the_workflow_scans_the_same_lock_the_agents_install():
    assert "--all-extras" in WORKFLOW and "--frozen" in WORKFLOW


def test_dependabot_covers_every_ecosystem_with_a_directory_that_exists():
    updates = {u["package-ecosystem"]: u for u in DEPENDABOT["updates"]}
    assert set(updates) == {"github-actions", "uv", "npm", "docker"}
    assert (REPO / "uv.lock").exists() and (REPO / "pnpm-lock.yaml").exists() and (REPO / ".github" / "workflows").is_dir()
    assert list((REPO / "agents").glob("*/Dockerfile")), "the docker ecosystem needs Dockerfiles under agents/*"
    for update in updates.values():
        assert update["schedule"]["interval"] == "weekly"


def test_the_page_and_the_readme():
    flat = " ".join(DOC.split())
    for heading in ("## What runs", "## The baselines", "## Known findings", "## Not verified"):
        assert re.search(rf"^{re.escape(heading)}", DOC, flags=re.MULTILINE), heading
    assert "not been assessed for exploitability" in flat
    assert "docs/SECURITY_SCANNING.md" in README


# ---- secrets, SBOM, Scorecard and CodeQL (docs/adr/0003-supply-chain-baseline.md) ----------------------------------

WORKFLOWS = REPO / ".github" / "workflows"


def _uses(text: str) -> list[str]:
    return re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, flags=re.MULTILINE)


def test_gitleaks_is_pinned_by_version_and_checksum_and_uses_no_secret():
    assert re.search(r'GITLEAKS_VERSION: "\d+\.\d+\.\d+"', WORKFLOW)
    assert re.search(r'GITLEAKS_SHA256: "[0-9a-f]{64}"', WORKFLOW)
    assert 'sha256sum -c -' in WORKFLOW and "--config .gitleaks.toml" in WORKFLOW and "--redact" in WORKFLOW


def test_the_gitleaks_allowlist_is_narrow():
    import tomllib

    config = tomllib.loads((REPO / ".gitleaks.toml").read_text(encoding="utf-8"))
    assert config["extend"]["useDefault"] is True
    paths = [p for a in config["allowlists"] for p in a.get("paths", [])]
    assert paths and all(p.endswith("$") and "tests/" in p for p in paths)  # single test files, never a directory
    for a in config["allowlists"]:
        assert len(a["description"]) > 20


def test_the_sbom_is_cyclonedx_and_kept_as_an_artifact():
    assert "format: cyclonedx-json" in WORKFLOW and "upload-artifact: true" in WORKFLOW


def test_the_workflows_that_write_results_get_write_permission_only_in_their_job():
    for name in ("scorecard.yml", "codeql.yml"):
        text = (WORKFLOWS / name).read_text(encoding="utf-8")
        top = text.split("\njobs:")[0]
        assert not re.search(r"^\s*[a-z-]+: write", top, flags=re.MULTILINE), name  # the workflow default stays read-only
        assert "security-events: write" in text.split("\njobs:")[1], name
        assert "pull_request_target" not in text and "secrets." not in text, name
        uses = _uses(text)
        assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), name
    assert "id-token: write" in (WORKFLOWS / "scorecard.yml").read_text(encoding="utf-8")  # Scorecard publishing
    assert "id-token" not in (WORKFLOWS / "codeql.yml").read_text(encoding="utf-8")


def test_codeql_covers_both_languages_of_the_repository():
    text = (WORKFLOWS / "codeql.yml").read_text(encoding="utf-8")
    assert "language: [python, javascript-typescript]" in text and "security-extended" in text
