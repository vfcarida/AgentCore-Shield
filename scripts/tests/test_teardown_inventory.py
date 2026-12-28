import datetime
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("teardown_inventory", REPO / "scripts" / "teardown_inventory.py")
inv = importlib.util.module_from_spec(_spec)
sys.modules["teardown_inventory"] = inv
_spec.loader.exec_module(inv)

KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
BUCKET = "arn:aws:s3:::shbox-tool-schemas-111122223333-us-east-1"
TAGGED_LOG = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/shbox-mcp-tools"


class Tagging:
    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def get_resources(self, **kw):
        self.calls.append(kw)
        return self.pages[len(self.calls) - 1]


class Logs:
    def __init__(self, groups):
        self.groups, self.calls = groups, []

    def describe_log_groups(self, **kw):
        self.calls.append(kw)
        return {"logGroups": [{"logGroupName": g} for g in self.groups if g.startswith(kw["logGroupNamePrefix"])]}


class Kms:
    def describe_key(self, KeyId):
        return {"KeyMetadata": {"KeyState": "PendingDeletion", "DeletionDate": datetime.datetime(2026, 12, 26)}}


def test_tagged_leftovers_and_untagged_log_groups_are_listed_with_a_reason():
    tagging = Tagging([
        {"ResourceTagMappingList": [{"ResourceARN": KEY}], "PaginationToken": "p2"},
        {"ResourceTagMappingList": [{"ResourceARN": BUCKET}, {"ResourceARN": TAGGED_LOG}]},
    ])
    logs = Logs(["/aws/lambda/shbox-mcp-tools", "/aws/lambda/cwsyn-shbox-gw-canary-abc", "/aws/lambda/other-fn"])
    found = inv.inventory(tagging, logs, Kms(), "shbox", "sandbox")
    by_arn = {f.arn: f for f in found}
    assert by_arn[KEY].detail == "PendingDeletion, deleted on 2026-12-26"
    assert "Object Lock" in by_arn[BUCKET].detail
    assert "/aws/lambda/cwsyn-shbox-gw-canary-abc" in by_arn and "/aws/lambda/other-fn" not in by_arn
    assert "/aws/lambda/shbox-mcp-tools" not in by_arn, "a tagged log group is listed once, by its ARN"
    assert tagging.calls[0]["TagFilters"] == [{"Key": "project", "Values": ["agentcore-shield"]}, {"Key": "environment", "Values": ["sandbox"]}]
    assert tagging.calls[1]["PaginationToken"] == "p2"


def test_nothing_left_means_exit_zero_and_leftovers_mean_exit_one(monkeypatch, capsys):
    monkeypatch.setattr(inv, "inventory", lambda *a: [])
    import types

    fake = types.SimpleNamespace(session=types.SimpleNamespace(Session=lambda region_name: types.SimpleNamespace(client=lambda name: None)))
    monkeypatch.setitem(sys.modules, "boto3", fake)
    assert inv.main(["--region", "us-east-1", "--name-prefix", "shbox"]) == 0
    assert "nothing left" in capsys.readouterr().out
    monkeypatch.setattr(inv, "inventory", lambda *a: [inv.Leftover("s3", BUCKET, "x")])
    assert inv.main(["--region", "us-east-1", "--name-prefix", "shbox", "--json"]) == 1


def test_an_error_is_reported_by_type_only(monkeypatch, capsys):
    def boom(*a):
        raise RuntimeError("arn:aws:iam::111122223333:role/secret-role")

    monkeypatch.setattr(inv, "inventory", boom)
    import types

    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(session=types.SimpleNamespace(Session=lambda region_name: types.SimpleNamespace(client=lambda name: None))))
    assert inv.main(["--region", "us-east-1", "--name-prefix", "shbox"]) == 2
    err = capsys.readouterr().err
    assert "RuntimeError" in err and "111122223333" not in err


def test_the_script_never_calls_a_delete_api():
    text = (REPO / "scripts" / "teardown_inventory.py").read_text(encoding="utf-8")
    for verb in ("delete_", "schedule_key_deletion", "put_", "update_", "remove_"):
        assert f".{verb}" not in text, verb
