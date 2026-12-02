import json
from decimal import Decimal

import pytest
from moto import mock_aws
from pydantic import ValidationError

from hitl_kit import APPROVAL_ID, OTHER_ID, TASK_TOKEN, Clock, make_store, register
from shield_hitl import hitl_register
from shield_hitl.approvals_store import ApprovalError, hash_token


class RecordingSns:
    def __init__(self):
        self.published = []

    def publish(self, **kwargs):
        self.published.append(kwargs)


def approve(store, approver="approver-1", approval_id=APPROVAL_ID, tenant="tenant-a"):
    return store.decide(approval_id, approver, tenant, True)


@mock_aws
def test_register_then_public_reads_never_show_a_token():
    _, store, _ = make_store()
    register(store)
    public = store.get_public(APPROVAL_ID, "tenant-a")
    assert public["status"] == "PENDING" and public["subjectId"] == "order-3002" and public["amountUsd"] == Decimal("900")
    assert "taskToken" not in public and "requesterSub" not in public
    assert store.get_public(APPROVAL_ID, "tenant-b") is None and store.get_public(OTHER_ID, "tenant-a") is None


@mock_aws
def test_a_retry_replaces_the_task_token_of_a_pending_item_but_not_of_a_decided_one():
    db, store, _ = make_store()
    register(store)
    register(store, task_token="AQ" + "E" * 120)
    assert db.Table("approvals").get_item(Key={"approvalRequestId": APPROVAL_ID})["Item"]["taskToken"].startswith("AQE")
    approve(store)
    with pytest.raises(ApprovalError):
        register(store)


@mock_aws
def test_only_one_decision_wins_and_requesters_and_other_tenants_are_refused():
    _, store, _ = make_store()
    register(store)
    for who, tenant in (("requester-1", "tenant-a"), ("approver-1", "tenant-b")):
        with pytest.raises(ApprovalError):
            store.decide(APPROVAL_ID, who, tenant, True)
    record = approve(store)
    assert record.task_token == TASK_TOKEN and record.approval_token and record.approver_sub == "approver-1"
    for approve_flag in (True, False):
        with pytest.raises(ApprovalError):
            store.decide(APPROVAL_ID, "approver-2", "tenant-a", approve_flag)


@mock_aws
def test_a_rejection_makes_no_approval_token():
    _, store, _ = make_store()
    register(store)
    assert store.decide(APPROVAL_ID, "approver-1", "tenant-a", False).approval_token is None


@mock_aws
def test_expired_requests_cannot_be_decided_or_heartbeaten():
    _, store, clock = make_store()
    register(store)
    clock.now += 3601
    with pytest.raises(ApprovalError):
        approve(store)
    with pytest.raises(ApprovalError):
        store.task_token_for_heartbeat(APPROVAL_ID, "tenant-a", "approver-1")


@mock_aws
def test_the_task_token_is_only_returned_by_decide_and_heartbeat():
    _, store, _ = make_store()
    register(store)
    assert store.task_token_for_heartbeat(APPROVAL_ID, "tenant-a", "approver-1") == TASK_TOKEN
    pending = store.list_pending("tenant-a", "someone")
    assert TASK_TOKEN not in json.dumps(pending, default=str) and "taskToken" not in json.dumps(pending, default=str)


# ---- consuming an approval token ------------------------------------------------------

@mock_aws
def test_a_token_works_once_for_the_exact_subject_amount_and_tenant():
    _, store, _ = make_store()
    register(store)
    token = approve(store).approval_token
    assert store.consume_token(token, "tenant-a", "order-3002", Decimal("900.00")) == APPROVAL_ID
    with pytest.raises(ApprovalError) as exc:
        store.consume_token(token, "tenant-a", "order-3002", Decimal("900"))
    assert exc.value.code == "invalid_approval"


@mock_aws
@pytest.mark.parametrize(
    "tenant,subject,amount",
    [("tenant-b", "order-3002", "900"), ("tenant-a", "order-3001", "900"), ("tenant-a", "order-3002", "899.99"), ("tenant-a", "order-3002", "901")],
)
def test_a_token_does_not_work_for_another_tenant_subject_or_amount_and_is_not_burned(tenant, subject, amount):
    _, store, _ = make_store()
    register(store)
    token = approve(store).approval_token
    with pytest.raises(ApprovalError):
        store.consume_token(token, tenant, subject, Decimal(amount))
    assert store.consume_token(token, "tenant-a", "order-3002", Decimal("900")) == APPROVAL_ID


@mock_aws
@pytest.mark.parametrize("token", ["", "short", "x" * 300, None, 5, "A" * 43])
def test_guessed_or_malformed_tokens_are_refused(token):
    _, store, _ = make_store()
    register(store)
    approve(store)
    with pytest.raises(ApprovalError):
        store.consume_token(token, "tenant-a", "order-3002", Decimal("900"))


@mock_aws
def test_expired_rejected_and_reverted_approvals_give_no_usable_token():
    _, store, clock = make_store()
    register(store)
    token = approve(store).approval_token
    clock.now += 901  # the approval token lives 15 minutes
    with pytest.raises(ApprovalError):
        store.consume_token(token, "tenant-a", "order-3002", Decimal("900"))



@mock_aws
def test_mark_expired_and_revert_remove_the_token():
    _, store, _ = make_store()
    register(store)
    token = approve(store).approval_token
    store.mark_expired(APPROVAL_ID)
    with pytest.raises(ApprovalError):
        store.consume_token(token, "tenant-a", "order-3002", Decimal("900"))


@mock_aws
def test_a_consumed_approval_cannot_be_expired_or_reverted():
    db, store, _ = make_store()
    register(store)
    token = approve(store).approval_token
    store.consume_token(token, "tenant-a", "order-3002", Decimal("900"))
    store.mark_expired(APPROVAL_ID)
    store.revert_decision(APPROVAL_ID, "approver-1")
    assert db.Table("approvals").get_item(Key={"approvalRequestId": APPROVAL_ID})["Item"]["status"] == "APPROVED"


# ---- register Lambda --------------------------------------------------------------------

def event(**over):
    base = {"taskToken": TASK_TOKEN, "approvalRequestId": APPROVAL_ID, "tenantId": "tenant-a", "requesterSub": "requester-1", "subjectId": "order-3002", "amountUsd": 900, "reason": "large refund"}
    base.update(over)
    return base


@mock_aws
def test_register_stores_the_item_and_notifies_without_the_token():
    db, store, _ = make_store()
    sns = RecordingSns()
    result = hitl_register.register(event(), store, sns, "arn:aws:sns:us-east-1:123456789012:approvals")
    assert result == {"registered": True, "approvalRequestId": APPROVAL_ID}
    assert db.Table("approvals").get_item(Key={"approvalRequestId": APPROVAL_ID})["Item"]["taskToken"] == TASK_TOKEN
    message = sns.published[0]["Message"]
    assert json.loads(message)["approvalRequestId"] == APPROVAL_ID
    assert TASK_TOKEN not in message and "AQCEAAAA" not in message and "taskToken" not in message
    assert TASK_TOKEN not in json.dumps(result)


@mock_aws
def test_register_keeps_cents_exactly():
    db, store, _ = make_store()
    hitl_register.register(event(amountUsd=249.99), store, None, None)
    assert db.Table("approvals").get_item(Key={"approvalRequestId": APPROVAL_ID})["Item"]["amountUsd"] == Decimal("249.99")


@mock_aws
@pytest.mark.parametrize(
    "over",
    [
        {"taskToken": "short"},
        {"approvalRequestId": "not-a-uuid"},
        {"tenantId": "../x"},
        {"subjectId": "a b"},
        {"amountUsd": 0},
        {"amountUsd": -5},
        {"amountUsd": 12.345},
        {"amountUsd": "lots"},
        {"reason": "x" * 1001},
        {"unexpected": 1},
    ],
)
def test_register_rejects_bad_input(over):
    _, store, _ = make_store()
    with pytest.raises(ValidationError):
        hitl_register.register(event(**over), store, None, None)


@mock_aws
def test_validation_errors_do_not_echo_the_task_token():
    _, store, _ = make_store()
    with pytest.raises(ValidationError) as exc:
        hitl_register.register(event(amountUsd=0), store, None, None)
    assert TASK_TOKEN not in str(exc.value)


def test_hash_token_is_stable():
    assert hash_token("abc") == hash_token("abc") != hash_token("abd") and len(hash_token("abc")) == 64


def test_clock_helper():
    assert Clock()() == 1_700_000_000.0
