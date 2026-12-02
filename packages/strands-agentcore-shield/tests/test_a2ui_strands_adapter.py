import asyncio
import copy

import pytest

from strands_agentcore_shield.a2ui_strands_adapter import (
    DEFAULT_CATALOG,
    ShieldA2UIStrandsAgent,
    validate_envelope,
)
from strands_agentcore_shield.errors import A2UIValidationError

CATALOG_ID = DEFAULT_CATALOG.catalog_id
CREATE = {"createSurface": {"surfaceId": "s1", "catalogId": CATALOG_ID}}
COMPONENTS = [
    {"id": "root", "component": "Card", "title": "Review", "children": ["diff", "ok"]},
    {"id": "diff", "component": "DiffView", "diff": {"@path": "/serverVerifiedDiff"}},
    {"id": "ok", "component": "Button", "label": "Approve", "action": "approve"},
]
UPDATE = {"updateComponents": {"surfaceId": "s1", "components": COMPONENTS}}


def hook(*envelopes):
    return {"type": "CUSTOM", "name": "shield.a2ui", "value": list(envelopes)}


class Inner:
    def __init__(self, *events):
        self.events = events

    async def run(self, input_data):
        for e in self.events:
            yield e


def collect(events, server=None):
    server = server if server is not None else {"/serverVerifiedDiff": "- a\n+ b"}
    agent = ShieldA2UIStrandsAgent(Inner(*events), lambda sid: server)

    async def go():
        return [e async for e in agent.run({})]

    return asyncio.run(go())


def test_snapshot_shape_and_server_binding():
    out = collect([{"type": "TEXT_MESSAGE_START"}, hook(CREATE, UPDATE)])
    assert out[0] == {"type": "TEXT_MESSAGE_START"}
    snap = out[1]
    assert snap["type"] == "ACTIVITY_SNAPSHOT"
    assert snap["activityType"] == "a2ui-surface" and snap["replace"] is True
    assert snap["messageId"] == "a2ui-s1"
    kinds = [next(k for k in m if k != "version") for m in snap["content"]["messages"]]
    assert kinds == ["createSurface", "updateComponents", "updateDataModel"]
    data = snap["content"]["messages"][-1]["updateDataModel"]
    assert data == {"surfaceId": "s1", "path": "/serverVerifiedDiff", "value": "- a\n+ b"}


def test_value_never_appears_in_llm_supplied_content():
    # The envelope sent by the LLM carries only the path, never the value.
    assert "- a" not in str(UPDATE)


@pytest.mark.parametrize("key", ["theme", "primaryColor", "themeprimaryColor"])
def test_forbidden_keys_rejected_at_any_depth(key):
    env = copy.deepcopy(CREATE)
    env["createSurface"][key] = {"x": 1}
    with pytest.raises(A2UIValidationError) as e:
        validate_envelope(env)
    assert e.value.code == "a2ui.forbidden_key"
    nested = {"updateComponents": {"surfaceId": "s1", "components": [
        {"id": "root", "component": "Text", "text": "x", "variant": {key: "red"}}]}}
    with pytest.raises(A2UIValidationError):
        validate_envelope(nested)


def run_error(*events, server=None):
    out = collect(events, server)
    assert out[-1]["type"] == "RUN_ERROR"
    return out


def mutated(fn):
    comps = copy.deepcopy(COMPONENTS)
    fn(comps)
    return {"updateComponents": {"surfaceId": "s1", "components": comps}}


@pytest.mark.parametrize(
    "fn,code",
    [
        (lambda c: c[1].__setitem__("component", "Script"), "a2ui.component_not_in_catalog"),
        (lambda c: c[1].__setitem__("onclick", "x"), "a2ui.prop_not_in_catalog"),
        (lambda c: c[2].__setitem__("action", "delete_all"), "a2ui.event_not_allowed"),
        (lambda c: c[1].__setitem__("children", ["ok"]), "a2ui.children_not_allowed"),
        (lambda c: c[0].__setitem__("children", ["diff", "ok", "ghost"]), "a2ui.unknown_child"),
        (lambda c: c[0].__setitem__("children", ["diff"]), "a2ui.orphan_component"),
        (lambda c: c[0].__setitem__("children", ["diff", "diff", "ok"]), "a2ui.shared_or_cyclic_child"),
        (lambda c: c[0].__setitem__("id", "main"), "a2ui.root_required"),
        (lambda c: c.append(dict(c[1])), "a2ui.duplicate_id"),
        (lambda c: c[1].__setitem__("diff", {"@path": "/a/../b"}), "a2ui.bad_path"),
        (lambda c: c[1].__setitem__("diff", {"@path": "/a", "x": 1}), "a2ui.bad_binding"),
        (lambda c: c[1].__setitem__("diff", {"other": 1}), "a2ui.bad_prop_value"),
    ],
)
def test_catalog_violations_rejected(fn, code):
    out = run_error(hook(CREATE, mutated(fn)))
    assert out[-1]["code"] == code
    assert "content" not in out[-1]


def test_cycle_via_container_nesting_is_rejected():
    comps = [
        {"id": "root", "component": "Column", "children": ["c"]},
        {"id": "c", "component": "Column", "children": ["root"]},
    ]
    out = run_error(hook(CREATE, {"updateComponents": {"surfaceId": "s1", "components": comps}}))
    assert out[-1]["code"] == "a2ui.shared_or_cyclic_child"


def test_too_deep_rejected():
    comps = [{"id": "root", "component": "Column", "children": ["n1"]}]
    for i in range(1, 10):
        comps.append({"id": f"n{i}", "component": "Column", "children": [f"n{i+1}"] if i < 9 else []})
    out = run_error(hook(CREATE, {"updateComponents": {"surfaceId": "s1", "components": comps}}))
    assert out[-1]["code"] == "a2ui.too_deep"


def test_llm_cannot_write_bound_path():
    llm_data = {"updateDataModel": {"surfaceId": "s1", "path": "/serverVerifiedDiff", "value": "forged"}}
    out = run_error(hook(CREATE, UPDATE, llm_data))
    assert out[-1]["code"] == "a2ui.bound_path_is_server_only"
    out = run_error(hook(CREATE, llm_data, UPDATE))
    assert out[-1]["code"] == "a2ui.bound_path_has_llm_data"


def test_missing_server_value_fails_closed():
    out = run_error(hook(CREATE, UPDATE), server={})
    assert out[-1]["code"] == "a2ui.bound_path_missing"
    assert not any(e.get("type") == "ACTIVITY_SNAPSHOT" for e in out)


def test_state_rules():
    assert run_error(hook(UPDATE))[-1]["code"] == "a2ui.surface_unknown"
    assert run_error(hook(CREATE, CREATE))[-1]["code"] == "a2ui.surface_exists"
    bad_catalog = {"createSurface": {"surfaceId": "s1", "catalogId": "other"}}
    assert run_error(hook(bad_catalog))[-1]["code"] == "a2ui.catalog_mismatch"


def test_delete_surface_emits_snapshot_and_forgets_state():
    delete = {"deleteSurface": {"surfaceId": "s1"}}
    out = collect([hook(CREATE, UPDATE), hook(delete), hook(UPDATE)])
    assert out[1]["content"]["messages"][0]["deleteSurface"] == {"surfaceId": "s1"}
    assert out[2]["code"] == "a2ui.surface_unknown"


def test_stream_stops_after_run_error():
    out = collect([hook(UPDATE), {"type": "TEXT_MESSAGE_START"}])
    assert [e["type"] for e in out] == ["RUN_ERROR"]


def test_bad_envelope_shapes():
    for env in ["x", {}, {"createSurface": {}, "deleteSurface": {}}, {"bogus": {}},
                {"version": "0.9", **CREATE}, {**CREATE, "extra": 1}]:
        with pytest.raises(A2UIValidationError):
            validate_envelope(env)
