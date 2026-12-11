"""The state machine definition and the Gateway target: shape, timeouts, and task token isolation."""

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]
sys.path.insert(0, str(REPO / "control-library"))
import renderer  # noqa: E402

PARAMS = {
    "hitl_register_function_arn": "arn:aws:lambda:us-east-1:123456789012:function:hitl-register",
    "approvals_table_name": "shield-approvals",
    "state_machine_arn": "arn:aws:states:us-east-1:123456789012:stateMachine:high-value-disbursement-hitl",
}
# The definition lives in control-library/ (catalog artifact hitl-approval-workflow), so both IaC stacks render it.
ASL_TEXT = (REPO / "control-library" / "workflows" / "high-value-disbursement-hitl.asl.json").read_text(encoding="utf-8")
TARGET_TEXT = (ROOT / "gateway-target.hitl-approval.json").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def asl():
    return json.loads(renderer.render(ASL_TEXT, {k: v for k, v in PARAMS.items() if k != "state_machine_arn"}))


def test_tokens_render_and_a_missing_value_fails_closed():
    assert "<<" not in json.dumps(json.loads(renderer.render(ASL_TEXT, PARAMS)))
    with pytest.raises(renderer.RenderError):
        renderer.render(ASL_TEXT, {"approvals_table_name": "t"})
    assert set(re.findall(r"<<([a-z_]+)>>", ASL_TEXT)) == {"hitl_register_function_arn", "approvals_table_name"}


def test_the_wait_task_uses_the_callback_pattern_with_a_300_second_heartbeat(asl):
    task = asl["States"]["RequestHumanApproval"]
    assert task["Type"] == "Task" and task["Resource"] == "arn:aws:states:::lambda:invoke.waitForTaskToken"
    assert task["HeartbeatSeconds"] == 300
    assert 300 < task["TimeoutSeconds"] <= 86400
    assert task["Parameters"]["FunctionName"] == PARAMS["hitl_register_function_arn"]


def test_this_is_a_standard_workflow_without_express_only_features(asl):
    assert "TimeoutSeconds" not in asl or asl["TimeoutSeconds"] > 0
    assert not any(s.get("Resource", "").endswith(":startSyncExecution") for s in asl["States"].values())


def test_stale_and_failed_approvals_end_in_a_failed_execution_and_an_expired_record(asl):
    catches = {tuple(c["ErrorEquals"]): c["Next"] for c in asl["States"]["RequestHumanApproval"]["Catch"]}
    assert catches[("States.HeartbeatTimeout", "States.Timeout")] == "MarkExpired"
    assert catches[("HitlRejected",)] == "Rejected" and catches[("States.ALL",)] == "MarkFailed"
    assert asl["States"]["Expired"] == {"Type": "Fail", "Error": "ApprovalExpired", "Cause": asl["States"]["Expired"]["Cause"]}
    update = asl["States"]["MarkExpired"]["Parameters"]
    assert update["ConditionExpression"] == "#s = :pending" and "approvalTokenHash" in update["UpdateExpression"]
    assert update["TableName"] == PARAMS["approvals_table_name"]


def test_every_transition_points_at_a_real_state_and_there_is_a_path_to_every_state(asl):
    states = asl["States"]
    targets = {asl["StartAt"]}
    for state in states.values():
        for choice in state.get("Choices", []):
            targets.add(choice["Next"])
        targets |= {state[k] for k in ("Next", "Default") if k in state}
        targets |= {c["Next"] for c in state.get("Catch", [])}
    assert targets <= set(states) and set(states) <= targets
    for name, state in states.items():
        assert state["Type"] in ("Choice", "Fail", "Succeed") or "Next" in state or state.get("End"), name


def test_only_high_value_requests_wait_for_a_human(asl):
    choice = asl["States"]["CheckThreshold"]["Choices"][0]
    assert choice["Variable"] == "$.amountUsd" and choice["NumericGreaterThanEquals"] == 250
    assert asl["States"]["CheckThreshold"]["Default"] == "ApprovalNotRequired"


# ---- task token isolation -----------------------------------------------------------

def test_the_task_token_appears_exactly_once_and_only_in_the_register_payload(asl):
    assert ASL_TEXT.count("$$.Task.Token") == 1 and "$$." not in ASL_TEXT.replace("$$.Task.Token", "")
    payload = asl["States"]["RequestHumanApproval"]["Parameters"]["Payload"]
    assert payload["taskToken.$"] == "$$.Task.Token"


def test_no_state_output_or_result_path_can_carry_the_task_token(asl):
    for name, state in asl["States"].items():
        if name == "RequestHumanApproval":
            continue
        assert "taskToken" not in json.dumps(state), name
    approved = asl["States"]["Approved"]["Parameters"]
    assert set(approved) == {"status", "approvalRequestId.$", "approvalToken.$"}
    assert asl["States"]["Rejected"]["Parameters"].keys() == {"status", "approvalRequestId.$"}
    # The Lambda's own return value is ignored by the callback pattern; the decision is the task output.
    assert asl["States"]["RequestHumanApproval"]["ResultPath"] == "$.decision"


def test_the_gateway_target_exposes_only_start_and_describe_and_pins_the_state_machine():
    target = json.loads(renderer.render(TARGET_TEXT, PARAMS))
    connector = target["targetConfiguration"]["mcp"]["connector"]
    assert connector["source"]["connectorId"] == "states"
    names = [c["name"] for c in connector["configurations"]]
    assert names == ["StartExecution", "DescribeExecution"]
    for forbidden in ("SendTaskSuccess", "SendTaskFailure", "SendTaskHeartbeat", "GetExecutionHistory", "StopExecution", "StartSyncExecution"):
        assert forbidden not in names and forbidden not in json.dumps(connector)
    assert connector["configurations"][0]["parameterValues"] == {"stateMachineArn": PARAMS["state_machine_arn"]}
    assert "overrides" not in TARGET_TEXT.lower() and "visible" not in TARGET_TEXT


def test_the_gateway_target_needs_the_state_machine_arn_token():
    assert re.findall(r"<<([a-z_]+)>>", TARGET_TEXT) == ["state_machine_arn"]
    with pytest.raises(renderer.RenderError):
        renderer.render(TARGET_TEXT, {})
