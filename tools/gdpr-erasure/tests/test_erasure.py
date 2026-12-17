"""Erasure of one person: what is deleted, what is left alone, what the audit record holds, and how it fails."""
from __future__ import annotations

import json
from typing import Any

import pytest
from botocore.exceptions import ClientError
from erasure_kit import (
    ACTOR,
    NS,
    OTHER,
    REQUEST,
    TENANT,
    FakeMemory,
    make_eraser,
    make_tables,
    seed,
)
from moto import mock_aws
from shield_erasure import Eraser, ErasureError
from shield_erasure import handler as handler_module
from shield_erasure.erasure import subject_hash


@pytest.fixture
def world():
    with mock_aws():
        memory, tables = FakeMemory(), make_tables()
        seed(memory, tables)
        yield memory, tables


def step(report: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in report["steps"] if s["step"] == name)


def test_it_erases_every_store_and_leaves_other_people_alone(world):
    memory, tables = world
    report = make_eraser(memory, tables).erase(TENANT, ACTOR, REQUEST)

    assert report["status"] == "COMPLETED" and report["replayed"] is False
    assert step(report, "memory_events")["deleted"] == 5
    assert step(report, "memory_records")["deleted"] == 3  # the namespace, an episode below it, and the quarantine namespace
    assert step(report, "baseline")["deleted"] == 1
    assert step(report, "write_rate")["deleted"] == 3
    assert step(report, "verify")["remaining"] == {"events": 0, "records": 0, "baseline": 0}
    assert memory.events[(OTHER, "o1")] == ["o1-e0", "o1-e1"]
    assert "other-r" in memory.records
    assert tables["baseline"].get_item(Key={"pk": f"{TENANT}#{OTHER}"}).get("Item")
    assert tables["rate"].query(KeyConditionExpression="pk = :p", ExpressionAttributeValues={":p": f"{TENANT}#{OTHER}"})["Count"] == 1


def test_it_never_fetches_event_payloads(world):
    memory, tables = world
    make_eraser(memory, tables).erase(TENANT, ACTOR, REQUEST)  # FakeMemory.list_events asserts includePayloads is False


def test_approvals_are_anonymized_in_this_tenant_only_and_keep_their_other_fields(world):
    memory, tables = world
    report = make_eraser(memory, tables).erase(TENANT, ACTOR, REQUEST)
    assert step(report, "approvals")["anonymized"] == 2
    a1 = tables["approvals"].get_item(Key={"approvalRequestId": "a1"})["Item"]
    a2 = tables["approvals"].get_item(Key={"approvalRequestId": "a2"})["Item"]
    assert a1["requesterSub"].startswith("erased#") and a1["decidedBy"] == OTHER and a1["amountUsd"] == 300
    assert a2["decidedBy"].startswith("erased#") and a2["requesterSub"] == OTHER
    assert a1["requesterSub"] != a2["decidedBy"]  # one marker per approval
    assert tables["approvals"].get_item(Key={"approvalRequestId": "a4"})["Item"]["requesterSub"] == ACTOR  # another tenant
    assert tables["approvals"].get_item(Key={"approvalRequestId": "a3"})["Item"]["requesterSub"] == OTHER


def test_keep_mode_leaves_approvals_and_says_so(world):
    memory, tables = world
    report = make_eraser(memory, tables, approvals_mode="keep").erase(TENANT, ACTOR, REQUEST)
    assert step(report, "approvals")["status"] == "kept"
    assert tables["approvals"].get_item(Key={"approvalRequestId": "a1"})["Item"]["requesterSub"] == ACTOR
    assert report["status"] == "COMPLETED"


def test_without_the_approval_workflow_the_step_is_skipped(world):
    memory, tables = world
    eraser = Eraser(memory=memory, memory_id="m", baseline_table=tables["baseline"], rate_table=tables["rate"], audit_table=tables["audit"])
    assert step(eraser.erase(TENANT, ACTOR, REQUEST), "approvals")["status"] == "skipped"


def test_logs_are_reported_as_not_erasable(world):
    memory, tables = world
    logs = step(make_eraser(memory, tables).erase(TENANT, ACTOR, REQUEST), "cloudwatch_logs")
    assert logs["status"] == "not_erasable" and "retention" in logs["note"]


def test_the_audit_record_holds_a_hash_and_counts_and_never_the_identifiers(world):
    memory, tables = world
    make_eraser(memory, tables).erase(TENANT, ACTOR, REQUEST)
    item = tables["audit"].get_item(Key={"requestId": REQUEST})["Item"]
    assert item["subjectHash"] == subject_hash(TENANT, ACTOR) and item["status"] == "COMPLETED"
    assert item["requestedAt"] == item["completedAt"] == 1_700_000_000
    dumped = json.dumps(item, default=str)
    assert ACTOR not in dumped and OTHER not in dumped


def test_a_finished_request_is_replayed_without_touching_the_stores_again(world):
    memory, tables = world
    eraser = make_eraser(memory, tables)
    first = eraser.erase(TENANT, ACTOR, REQUEST)
    memory.events[(ACTOR, "new")] = ["new-e"]  # data written after the erasure is not this request's business
    memory.calls.clear()
    second = eraser.erase(TENANT, ACTOR, REQUEST)
    assert second["replayed"] is True and second["status"] == "COMPLETED" and second["steps"] == first["steps"]
    assert memory.calls == [] and memory.events[(ACTOR, "new")] == ["new-e"]


def test_a_request_id_cannot_be_reused_for_another_person(world):
    memory, tables = world
    eraser = make_eraser(memory, tables)
    eraser.erase(TENANT, ACTOR, REQUEST)
    with pytest.raises(ErasureError) as err:
        eraser.erase(TENANT, OTHER, REQUEST)
    assert err.value.code == "request_id_conflict"
    assert memory.events[(OTHER, "o1")] == ["o1-e0", "o1-e1"]


def test_a_failed_record_delete_is_incomplete_and_a_retry_with_the_same_id_finishes_it(world):
    memory, tables = world
    memory.fail_records = {"r2"}
    eraser = make_eraser(memory, tables)
    first = eraser.erase(TENANT, ACTOR, REQUEST)
    assert first["status"] == "INCOMPLETE"
    assert step(first, "memory_records")["status"] == "failed" and step(first, "memory_records")["failed"] == 1
    assert step(first, "baseline")["status"] == "done"  # later steps still ran
    assert tables["audit"].get_item(Key={"requestId": REQUEST})["Item"]["status"] == "INCOMPLETE"

    memory.fail_records = set()
    second = eraser.erase(TENANT, ACTOR, REQUEST)
    assert second["status"] == "COMPLETED" and second["replayed"] is False
    assert tables["audit"].get_item(Key={"requestId": REQUEST})["Item"]["attempts"] == 2


def test_a_record_that_appears_after_the_delete_is_found_by_the_check(world):
    memory, tables = world
    memory.recreate_records = True  # extraction that finishes late
    report = make_eraser(memory, tables).erase(TENANT, ACTOR, REQUEST)
    assert report["status"] == "INCOMPLETE"
    assert step(report, "verify")["remaining"]["records"] == 1


def test_an_exception_in_a_step_is_reported_by_type_only_and_the_other_steps_run(world):
    memory, tables = world

    def boom(**_: Any) -> Any:
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": f"actor {ACTOR} denied"}}, "ListSessions")

    memory.list_sessions = boom  # type: ignore[method-assign]
    report = make_eraser(memory, tables).erase(TENANT, ACTOR, REQUEST)
    assert step(report, "memory_events") == {"step": "memory_events", "status": "failed", "error": "ClientError"}
    assert ACTOR not in json.dumps(report)
    assert step(report, "baseline")["status"] == "done" and report["status"] == "INCOMPLETE"


@pytest.mark.parametrize("tenant,actor,request_id", [
    ("", ACTOR, REQUEST), (TENANT, "", REQUEST), (TENANT, "a/b", REQUEST), (TENANT, "..", REQUEST),
    ("t/../x", ACTOR, REQUEST), (TENANT, ACTOR, ""), (TENANT, ACTOR, "x" * 65), (TENANT, ACTOR, "a b"),
])
def test_unsafe_identifiers_are_refused_before_anything_is_touched(world, tenant, actor, request_id):
    memory, tables = world
    with pytest.raises(ErasureError) as err:
        make_eraser(memory, tables).erase(tenant, actor, request_id)
    assert err.value.code == "invalid_request"
    assert memory.calls == [] and tables["audit"].scan()["Count"] == 0


def test_an_unknown_approvals_mode_is_refused(world):
    memory, tables = world
    with pytest.raises(ErasureError):
        make_eraser(memory, tables, approvals_mode="delete")


# ---- the Lambda handler ----------------------------------------------------------------------------------


def body(reply: dict[str, Any]) -> dict[str, Any]:
    return json.loads(reply["body"])


def test_handler_returns_200_with_the_report(world):
    memory, tables = world
    reply = handler_module.lambda_handler({"tenant_id": TENANT, "actor_id": ACTOR, "request_id": REQUEST}, None, eraser=make_eraser(memory, tables))
    assert reply["statusCode"] == 200 and body(reply)["status"] == "COMPLETED"


def test_handler_returns_202_when_a_step_failed(world):
    memory, tables = world
    memory.fail_records = {"r1"}
    reply = handler_module.lambda_handler({"tenant_id": TENANT, "actor_id": ACTOR, "request_id": REQUEST}, None, eraser=make_eraser(memory, tables))
    assert reply["statusCode"] == 202 and body(reply)["status"] == "INCOMPLETE"


def test_handler_maps_refusals_to_status_codes_without_echoing_the_input(world):
    memory, tables = world
    eraser = make_eraser(memory, tables)
    bad = handler_module.lambda_handler({"tenant_id": TENANT, "actor_id": "../x", "request_id": REQUEST}, None, eraser=eraser)
    assert bad["statusCode"] == 400 and body(bad) == {"error": "invalid_request"}
    assert handler_module.lambda_handler("not a dict", None, eraser=eraser)["statusCode"] == 400
    assert handler_module.lambda_handler({}, None, eraser=eraser)["statusCode"] == 400
    handler_module.lambda_handler({"tenant_id": TENANT, "actor_id": ACTOR, "request_id": REQUEST}, None, eraser=eraser)
    conflict = handler_module.lambda_handler({"tenant_id": TENANT, "actor_id": OTHER, "request_id": REQUEST}, None, eraser=eraser)
    assert conflict["statusCode"] == 409 and OTHER not in conflict["body"]


def test_handler_without_settings_fails_closed_and_erases_nothing(monkeypatch):
    for name in ("MEMORY_ID", "BASELINE_TABLE", "RATE_TABLE", "AUDIT_TABLE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(handler_module, "_eraser", None)
    reply = handler_module.lambda_handler({"tenant_id": TENANT, "actor_id": ACTOR, "request_id": REQUEST}, None)
    assert reply["statusCode"] == 500 and body(reply) == {"error": "not_configured"}


def test_the_handler_never_logs_the_event(world, caplog):
    memory, tables = world
    with caplog.at_level("DEBUG"):
        handler_module.lambda_handler({"tenant_id": TENANT, "actor_id": ACTOR, "request_id": REQUEST}, None, eraser=make_eraser(memory, tables))
    ours = "\n".join(r.getMessage() for r in caplog.records if r.name == "shield_erasure")  # botocore debug logs are not ours
    assert ours and ACTOR not in ours and NS not in ours
