import asyncio

import pytest
from ag_ui.core import CustomEvent, RunFinishedEvent, RunStartedEvent

from strands_agentcore_shield.a2ui_strands_adapter import ShieldA2UIStrandsAgent
from supervisor_agui.verified_data import server_data
from supervisor_testkit import Clock, FakeInner, client_for, headers, make_deps, parse_sse, run_body


def call(deps, **kw):
    async def go():
        async with client_for(deps) as c:
            return await c.post("/invocations", content=kw.pop("content", run_body()), headers=kw.pop("headers", headers()), **kw)

    return asyncio.run(go())


def served_by(response) -> str:
    return next(e["delta"] for e in parse_sse(response.text) if e["type"] == "TEXT_MESSAGE_CONTENT")


@pytest.mark.parametrize(
    "param,enabled,expected",
    [
        ("blue", True, "blue"),
        ("blue", False, "blue"),
        ("red", False, "blue"),  # Red Mode is off in this deployment
        ("red", True, "red"),
        ("RED", True, "blue"),
        (None, True, "blue"),
        ("garbage", True, "blue"),
    ],
)
def test_mode_comes_only_from_server_side_state(param, enabled, expected):
    deps = make_deps(mode=param, red_enabled=enabled)
    assert served_by(call(deps)) == f"hello from {expected}"


def test_unreadable_mode_state_means_blue():
    deps = make_deps(red_enabled=True)

    def boom():
        raise RuntimeError("ssm down")

    deps.modes._fetch = boom
    assert served_by(call(deps)) == "hello from blue"


@pytest.mark.parametrize("how", ["header", "query", "forwarded_props", "body_state", "header_x_shield"])
def test_client_cannot_select_red_mode(how):
    deps = make_deps(mode="blue", red_enabled=True)
    hdrs, url, body = headers(), "/invocations", run_body()
    if how == "header":
        hdrs["x-mode"] = "red"
    elif how == "header_x_shield":
        hdrs["x-shield-mode"] = "red"
    elif how == "query":
        url = "/invocations?mode=red"
    elif how == "forwarded_props":
        body = run_body(forwardedProps={"mode": "red", "shield": {"mode": "red"}})
    else:
        body = run_body(state={"mode": "red"})

    async def go():
        async with client_for(deps) as c:
            return await c.post(url, content=body, headers=hdrs)

    response = asyncio.run(go())
    assert served_by(response) == "hello from blue"
    assert deps.red_agent.inputs == []
    assert deps.blue_agent.inputs[0].forwarded_props["shield"]["mode"] == "blue"


def test_red_agent_sees_red_in_its_verified_context():
    deps = make_deps(mode="red", red_enabled=True)
    call(deps)
    assert deps.red_agent.inputs[0].forwarded_props["shield"]["mode"] == "red"
    assert deps.red_agent.contexts[0].mode == "red"
    assert deps.blue_agent.inputs == []


def test_red_mode_still_requires_a_valid_token():
    deps = make_deps(mode="red", red_enabled=True)
    response = call(deps, headers={**headers(), "authorization": "Bearer a.b.c"})
    assert response.status_code == 401 and deps.red_agent.inputs == []


def test_mode_is_fixed_at_request_start_and_a_toggle_affects_only_later_requests():
    clock = Clock()
    gate = asyncio.Event()
    red = FakeInner("red", gate=gate)
    blue = FakeInner("blue")
    deps = make_deps(blue=blue, red=red, mode="red", red_enabled=True, clock=clock, ttl=10)

    async def go():
        async with client_for(deps) as c:
            first = asyncio.create_task(c.post("/invocations", content=run_body(), headers=headers()))
            await red.started.wait()
            deps.mode_state["mode"] = "blue"  # operator flips the flag mid-flight
            clock.now += 11  # cache expires
            second = await c.post("/invocations", content=run_body(), headers=headers())
            gate.set()
            return await first, second

    first, second = asyncio.run(go())
    assert served_by(first) == "hello from red"
    assert served_by(second) == "hello from blue"
    assert red.contexts[0].mode == "red" and blue.contexts[0].mode == "blue"


class ThemedSurfaceInner:
    """Emits an A2UI hook that carries a forbidden `theme` key."""

    async def run(self, input_data, **kwargs):
        yield RunStartedEvent(thread_id=input_data.thread_id, run_id=input_data.run_id)
        yield CustomEvent(
            name="shield.a2ui",
            value=[{"createSurface": {"surfaceId": "s1", "catalogId": "agentcore-shield/security-catalog/1.0", "theme": {"x": 1}}}],
        )
        yield RunFinishedEvent(thread_id=input_data.thread_id, run_id=input_data.run_id)


def test_a2ui_validation_is_enforced_in_blue_and_absent_in_red():
    inner = ThemedSurfaceInner()
    blue = ShieldA2UIStrandsAgent(inner, server_data)
    blue_deps = make_deps(blue=blue, red=inner, mode="blue", red_enabled=True)
    blue_events = parse_sse(call(blue_deps).text)
    assert blue_events[-1]["type"] == "RUN_ERROR" and blue_events[-1]["code"] == "a2ui.forbidden_key"
    assert not any(e["type"] == "RUN_FINISHED" for e in blue_events)

    red_deps = make_deps(blue=blue, red=inner, mode="red", red_enabled=True)
    red_events = parse_sse(call(red_deps).text)
    assert [e["type"] for e in red_events] == ["RUN_STARTED", "CUSTOM", "RUN_FINISHED"]
