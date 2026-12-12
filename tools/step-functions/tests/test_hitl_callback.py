import base64
import json

import pytest
import shield_hitl.hitl_callback as callback
from hitl_kit import (
    APPROVAL_ID,
    DECISION,
    HEARTBEAT,
    OTHER_ID,
    PENDING,
    TASK_TOKEN,
    FakeSfn,
    api_event,
    make_store,
    register,
)
from moto import mock_aws
from shield_hitl.approvals_store import hash_token
from shield_hitl.hitl_callback import CallbackHandler


def setup(sfn=None):
    db, store, clock = make_store()
    register(store)
    return CallbackHandler(store, sfn or FakeSfn()), store, db, clock


def body_of(response):
    return json.loads(response["body"])


def item(db, approval_id=APPROVAL_ID):
    return db.Table("approvals").get_item(Key={"approvalRequestId": approval_id})["Item"]


def assert_no_secret(response, *extra):
    text = json.dumps(response)
    assert TASK_TOKEN not in text and "taskToken" not in text
    for value in extra:
        assert value not in text


@mock_aws
def test_approve_sends_task_success_with_an_approval_token_and_hides_the_task_token():
    sfn = FakeSfn()
    handler, _, db, _ = setup(sfn)
    response = handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE", "reason": "looks fine"}))
    assert response["statusCode"] == 200 and body_of(response) == {"approvalRequestId": APPROVAL_ID, "status": "APPROVED"}
    name, kwargs = sfn.calls[0]
    assert name == "send_task_success" and kwargs["taskToken"] == TASK_TOKEN
    output = json.loads(kwargs["output"])
    assert output["approvedBy"] == "approver-1" and len(output["approvalToken"]) >= 32
    assert_no_secret(response, output["approvalToken"])
    stored = item(db)
    assert stored["status"] == "APPROVED" and stored["approvalTokenHash"] == hash_token(output["approvalToken"])
    assert output["approvalToken"] not in json.dumps({k: str(v) for k, v in stored.items()}), "only the hash is stored"
    assert response["headers"]["Cache-Control"] == "no-store"


@mock_aws
def test_reject_sends_task_failure_with_the_reserved_error_name():
    sfn = FakeSfn()
    handler, _, db, _ = setup(sfn)
    response = handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "REJECT", "reason": "not justified"}))
    assert response["statusCode"] == 200 and body_of(response)["status"] == "REJECTED"
    name, kwargs = sfn.calls[0]
    assert name == "send_task_failure" and kwargs["error"] == "HitlRejected" and kwargs["cause"] == "not justified"
    assert "approvalTokenHash" not in item(db)
    assert_no_secret(response)


@mock_aws
def test_the_requester_cannot_approve_their_own_request():
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    response = handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}, sub="requester-1"))
    assert response["statusCode"] == 409 and sfn.calls == []


@mock_aws
def test_another_tenants_approval_looks_missing():
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    response = handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}, tenant="tenant-b"))
    assert response["statusCode"] == 404 and sfn.calls == []
    assert handler.handle(api_event(DECISION, OTHER_ID, {"decision": "APPROVE"}))["statusCode"] == 404


@mock_aws
@pytest.mark.parametrize(
    "event_kwargs,status",
    [
        ({"with_auth": False}, 401),
        ({"sub": None}, 401),
        ({"tenant": None}, 401),
        ({"scope": None}, 403),
        ({"scope": "hitl:read"}, 403),
        ({"groups": None}, 403),
        ({"groups": "[viewers]"}, 403),
        ({"groups": "[approvers-extra]"}, 403),
        ({"groups": "[xapprovers]"}, 403),
        ({"groups": ""}, 403),
        ({"groups": 7}, 403),
    ],
)
def test_authentication_and_scope_fail_closed(event_kwargs, status):
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}, **event_kwargs))["statusCode"] == status
    assert sfn.calls == []


@mock_aws
def test_scopes_from_the_authorizer_list_count():
    handler, *_ = setup()
    event = api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}, scope=None)
    event["requestContext"]["authorizer"]["jwt"]["scopes"] = ["openid", "hitl:approve"]
    assert handler.handle(event)["statusCode"] == 200


@mock_aws
@pytest.mark.parametrize(
    "body",
    [
        {"decision": "APPROVE", "taskToken": TASK_TOKEN},
        {"decision": "APPROVE", "approvalToken": "x" * 40},
        {"decision": "MAYBE"},
        {"decision": "approve"},
        {"decision": "APPROVE", "reason": "x" * 501},
        {},
        [],
        "APPROVE",
    ],
)
def test_the_decision_body_is_strict_and_a_client_supplied_task_token_is_refused(body):
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    response = handler.handle(api_event(DECISION, APPROVAL_ID, body))
    assert response["statusCode"] == 400 and sfn.calls == []
    assert_no_secret(response)


@mock_aws
def test_bad_bodies_and_ids():
    handler, *_ = setup()
    for event in (
        api_event(DECISION, APPROVAL_ID),
        api_event(DECISION, APPROVAL_ID, raw_body="not json"),
        api_event(DECISION, APPROVAL_ID, raw_body="x" * 20_000),
        api_event(DECISION, "not-a-uuid", {"decision": "APPROVE"}),
        api_event(DECISION, "../../etc", {"decision": "APPROVE"}),
    ):
        assert handler.handle(event)["statusCode"] == 400
    encoded = base64.b64encode(json.dumps({"decision": "APPROVE"}).encode()).decode()
    event = api_event(DECISION, APPROVAL_ID, raw_body=encoded)
    event["isBase64Encoded"] = True
    assert handler.handle(event)["statusCode"] == 200


@mock_aws
def test_a_second_decision_is_refused_and_task_success_is_sent_once():
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}))["statusCode"] == 200
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "REJECT"}, sub="approver-2"))["statusCode"] == 409
    assert [c[0] for c in sfn.calls] == ["send_task_success"]


@mock_aws
def test_an_expired_approval_cannot_be_decided():
    sfn = FakeSfn()
    handler, _, _, clock = setup(sfn)
    clock.now += 3601
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}))["statusCode"] == 409
    assert sfn.calls == []


@mock_aws
@pytest.mark.parametrize("code", ["TaskTimedOut", "TaskDoesNotExist", "InvalidToken"])
def test_a_dead_task_marks_the_approval_expired_and_drops_the_token(code):
    handler, _, db, _ = setup(FakeSfn(fail={"send_task_success": code}))
    response = handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}))
    assert response["statusCode"] == 410
    stored = item(db)
    assert stored["status"] == "EXPIRED" and "approvalTokenHash" not in stored
    assert_no_secret(response)


@mock_aws
def test_a_transient_failure_reverts_the_decision_so_it_can_be_retried():
    sfn = FakeSfn(fail={"send_task_success": "ThrottlingException"})
    handler, _, db, _ = setup(sfn)
    response = handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}))
    assert response["statusCode"] == 502 and item(db)["status"] == "PENDING" and "approvalTokenHash" not in item(db)
    sfn.fail.clear()
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}))["statusCode"] == 200


# ---- heartbeat and list ----------------------------------------------------------------

@mock_aws
def test_heartbeat_keeps_a_pending_approval_alive_without_exposing_the_token():
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    response = handler.handle(api_event(HEARTBEAT, APPROVAL_ID))
    assert response["statusCode"] == 200 and body_of(response)["status"] == "PENDING"
    assert sfn.calls == [("send_task_heartbeat", {"taskToken": TASK_TOKEN})]
    assert_no_secret(response)


@mock_aws
def test_heartbeat_rules():
    sfn = FakeSfn()
    handler, _, db, _ = setup(sfn)
    assert handler.handle(api_event(HEARTBEAT, APPROVAL_ID, sub="requester-1"))["statusCode"] == 404
    assert handler.handle(api_event(HEARTBEAT, APPROVAL_ID, tenant="tenant-b"))["statusCode"] == 404
    assert handler.handle(api_event(HEARTBEAT, APPROVAL_ID, scope=None))["statusCode"] == 403
    assert sfn.calls == []
    sfn.fail["send_task_heartbeat"] = "TaskTimedOut"
    assert handler.handle(api_event(HEARTBEAT, APPROVAL_ID))["statusCode"] == 410 and item(db)["status"] == "EXPIRED"


@mock_aws
def test_the_pending_list_shows_only_what_the_caller_may_decide_and_no_secrets():
    handler, store, _, clock = setup()
    from hitl_kit import register as reg

    reg(store, OTHER_ID, requester="approver-1", subject="order-3001", amount="400.00", task_token="AQ" + "C" * 120)  # requested by the caller
    reg(store, "11111111-2222-4333-8444-555555555555", tenant="tenant-b", task_token="AQ" + "D" * 120)  # other tenant
    response = handler.handle(api_event(PENDING))
    approvals = body_of(response)["approvals"]
    assert [a["approvalRequestId"] for a in approvals] == [APPROVAL_ID]
    assert set(approvals[0]) <= {"approvalRequestId", "subjectId", "amountUsd", "reason", "status", "createdAt", "expiresAt"}
    assert_no_secret(response, "AQ" + "C" * 20, "AQ" + "D" * 20, "requester-1")
    clock.now += 4000
    assert body_of(handler.handle(api_event(PENDING)))["approvals"] == []


@mock_aws
def test_unknown_routes_and_unexpected_errors():
    handler, *_ = setup()
    assert handler.handle(api_event("POST /approvals/{approvalRequestId}/delete", APPROVAL_ID, {}))["statusCode"] == 404

    class Broken:
        def get_public(self, *a):
            raise RuntimeError(f"boom {TASK_TOKEN}")

    response = CallbackHandler(Broken(), FakeSfn()).handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}))
    assert response["statusCode"] == 500 and body_of(response) == {"error": "internal_error"}


@mock_aws
def test_logs_never_contain_the_task_token(caplog):
    handler, *_ = setup(FakeSfn(fail={"send_task_success": "ThrottlingException"}))
    with caplog.at_level("INFO"):
        handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}))
        handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "REJECT"}, sub="approver-2"))
    assert TASK_TOKEN not in caplog.text and "AQCEAAAA" not in caplog.text


def test_the_lambda_answers_503_when_it_cannot_be_built(monkeypatch):
    monkeypatch.setattr(callback, "_HANDLER", None)
    monkeypatch.delenv("APPROVALS_TABLE", raising=False)
    response = callback.lambda_handler(api_event(PENDING), None)
    assert response["statusCode"] == 503 and body_of(response) == {"error": "unavailable"}


@pytest.mark.parametrize("scope,allowed", [
    ("hitl:approve", True),
    ("agentcore-shield/hitl:approve", True),  # how a Cognito access token carries it
    ("openid agentcore-shield/agents:invoke agentcore-shield/hitl:approve", True),
    ("evil-hitl:approve", False),
    ("hitl:approve-all", False),
    ("agentcore-shield/hitl:approve/x", False),
    ("a/b/hitl:approve", False),
    ("/hitl:approve", False),
    ("hitl:approver", False),
    ("", False),
])
def test_the_approver_scope_is_accepted_with_a_resource_server_prefix_and_nothing_looser(scope, allowed):
    from shield_hitl.hitl_callback import has_approver_scope

    assert has_approver_scope(frozenset(scope.split())) is allowed


@mock_aws
@pytest.mark.parametrize("groups", ["[approvers]", "[admins approvers]", "approvers", "[approvers,admins]", ["admins", "approvers"]])
def test_the_approver_group_is_read_from_the_claim_in_the_forms_api_gateway_sends(groups):
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}, groups=groups))["statusCode"] == 200
    assert len(sfn.calls) == 1


@mock_aws
def test_the_scope_alone_is_not_enough_to_list_or_decide_or_keep_alive():
    sfn = FakeSfn()
    handler, *_ = setup(sfn)
    for route, approval_id, body in ((PENDING, None, None), (HEARTBEAT, APPROVAL_ID, {}), (DECISION, APPROVAL_ID, {"decision": "APPROVE"})):
        assert handler.handle(api_event(route, approval_id, body, groups=None))["statusCode"] == 403
    assert sfn.calls == []


@mock_aws
def test_another_group_name_can_be_configured_and_the_default_is_then_refused():
    _, store, _ = make_store()
    register(store)
    handler = CallbackHandler(store, FakeSfn(), approver_group="payment-approvers")
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}, groups="[approvers]"))["statusCode"] == 403
    assert handler.handle(api_event(DECISION, APPROVAL_ID, {"decision": "APPROVE"}, groups="[payment-approvers]"))["statusCode"] == 200


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("[a b]", {"a", "b"}), ("a,b", {"a", "b"}), (" [a , b] ", {"a", "b"}), ("", set()), ("[]", set()),
        (["a", 3, "", "b"], {"a", "b"}), (None, set()), (5, set()), ({"a": 1}, set()),
    ],
)
def test_parse_groups(raw, expected):
    assert callback.parse_groups(raw) == frozenset(expected)


def test_a_blank_required_group_never_matches():
    assert callback.has_approver_group(frozenset({"approvers"}), "approvers")
    assert not callback.has_approver_group(frozenset({"approvers"}), "")
    assert not callback.has_approver_group(frozenset({""}), "")


def test_the_handler_is_not_built_with_a_blank_approver_group():
    with pytest.raises(RuntimeError, match="APPROVER_GROUP"):
        callback.build_handler({"APPROVALS_TABLE": "approvals", "APPROVER_GROUP": "  "}, dynamodb=object(), sfn=object())
    handler = callback.build_handler({"APPROVALS_TABLE": "approvals"}, dynamodb=_FakeDb(), sfn=object())
    assert handler._approver_group == "approvers"


class _FakeDb:
    def Table(self, name):
        return object()
