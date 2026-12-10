"""The drift-detection workflow: schedule, least privilege, pinned actions, and honest skip and failure paths."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
PATH = REPO / ".github" / "workflows" / "drift-detection.yml"


def load() -> tuple[str, dict]:
    text = PATH.read_text(encoding="utf-8")
    return text, yaml.safe_load(text)


def test_it_runs_daily_and_on_demand_and_never_on_a_pull_request():
    _, wf = load()
    triggers = wf[True]  # PyYAML reads the key `on` as the boolean True
    assert triggers["schedule"] == [{"cron": "0 8 * * *"}]
    assert "workflow_dispatch" in triggers
    assert set(triggers) == {"schedule", "workflow_dispatch"}


def test_the_token_is_read_only_and_only_the_drift_job_may_request_an_oidc_token():
    _, wf = load()
    assert wf["permissions"] == {"contents": "read"}
    assert wf["jobs"]["check-config"].get("permissions") is None
    assert wf["jobs"]["detect-drift"]["permissions"] == {"contents": "read", "id-token": "write"}


def test_every_action_is_pinned_to_a_commit_and_there_are_no_long_lived_aws_keys():
    text, _ = load()
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert "role-to-assume" in text
    assert "AWS_ACCESS_KEY_ID" not in text and "AWS_SECRET_ACCESS_KEY" not in text
    assert ":latest" not in text and "pull_request_target" not in text


def test_no_expression_is_interpolated_into_a_shell_script():
    """Values reach scripts through env, so a variable cannot inject shell."""
    _, wf = load()
    for job_name, job in wf["jobs"].items():
        for step in job["steps"]:
            run = step.get("run", "")
            assert "${{" not in run, (job_name, step.get("name") or step.get("id"))


def test_a_missing_configuration_is_reported_as_skipped_not_passed():
    _, wf = load()
    check = wf["jobs"]["check-config"]["steps"][0]["run"]
    assert "::warning" in check and "skipped" in check and "This is not a pass" in check
    detect = wf["jobs"]["detect-drift"]
    assert detect["needs"] == "check-config"
    assert "configured == 'true'" in detect["if"]


def test_it_compares_reality_with_the_state_and_tells_drift_from_a_failed_check():
    text, wf = load()
    steps = wf["jobs"]["detect-drift"]["steps"]
    plan = next(s for s in steps if s.get("id") == "plan")["run"]
    assert "-refresh-only" in plan and "-detailed-exitcode" in plan and "set +e" in plan
    assert 'code" = "2"' in plan and 'code" = "0"' in plan
    fail = next(s for s in steps if "Fail the run" in s.get("name", ""))
    assert "exit 1" in fail["run"] and "!cancelled()" in fail["if"]
    assert "upload-artifact" not in text  # plan files and logs of a public repository are public


def test_a_public_repository_never_prints_plan_output_or_attributes():
    _, wf = load()
    plan = next(s for s in wf["jobs"]["detect-drift"]["steps"] if s.get("id") == "plan")["run"]
    assert 'REPO_PRIVATE" = "true"' in plan and "withheld" in plan
    assert "resource_drift" in plan and ".address" in plan
    assert "cat \"$RUNNER_TEMP/drift-plan.txt\"" in plan
    # the plan text is printed only inside the private-repository branch
    private_branch = plan.split('REPO_PRIVATE" = "true"')[1].split("else")[0]
    assert "drift-plan.txt" in private_branch


def test_the_metric_matches_what_the_terraform_alarms_and_dashboard_read():
    """The workflow, the alarms and the dashboard must agree on the namespace and the metric name."""
    _, wf = load()
    publish = next(s for s in wf["jobs"]["detect-drift"]["steps"] if "metric" in s.get("name", "").lower())
    alerts = (REPO / "infra" / "terraform" / "modules" / "security-foundation" / "alerts.tf").read_text(encoding="utf-8")
    assert 'drift_namespace = "AgentCoreShield/Drift"' in alerts and 'drift_metric    = "DriftDetected"' in alerts
    assert 'AgentCoreShield/Drift' in publish["run"] and "DriftDetected" in publish["run"]
    assert "vars.DRIFT_PUBLISH_METRIC == 'true'" in publish["if"]
    assert "exit_code == '0'" in publish["if"] and "exit_code == '2'" in publish["if"]  # a failed check publishes nothing
    steps = [s.get("name") or s.get("id") for s in wf["jobs"]["detect-drift"]["steps"]]
    assert steps.index(publish["name"]) < steps.index("Fail the run when there is drift or the check failed")


def test_the_alert_is_optional_and_carries_a_link_and_a_count_only():
    _, wf = load()
    notify = next(s for s in wf["jobs"]["detect-drift"]["steps"] if "SNS" in s.get("name", ""))
    assert "vars.DRIFT_ALERT_TOPIC_ARN != ''" in notify["if"]
    assert "RUN_URL" in notify["run"] and "DRIFT_COUNT" in notify["run"]
    assert "drift-plan" not in notify["run"] and "drift-list" not in notify["run"]
