import asyncio

import pytest
from starlette.testclient import TestClient
from supervisor_agui.app import create_app
from supervisor_testkit import (
    SESSION,
    Clock,
    FakeInner,
    client_for,
    headers,
    make_deps,
    make_token,
    parse_sse,
    run_body,
)


def run(coro):
    return asyncio.run(coro)


# ---- /ping ---------------------------------------------------------------

def test_ping_is_stable_while_idle():
    clock = Clock()
    deps = make_deps(clock=clock)

    async def go():
        async with client_for(deps) as c:
            first = (await c.get("/ping")).json()
            for _ in range(50):
                clock.now += 60
                assert (await c.get("/ping")).json() == first
        return first

    assert run(go()) == {"status": "Healthy", "time_of_last_update": 1000}


def test_ping_reports_busy_during_a_stream_and_updates_only_on_flips():
    clock = Clock()
    gate = asyncio.Event()
    inner = FakeInner("blue", gate=gate)
    deps = make_deps(blue=inner, clock=clock)

    async def go():
        async with client_for(deps) as c:
            clock.now = 1100
            task = asyncio.create_task(c.post("/invocations", content=run_body(), headers=headers()))
            await inner.started.wait()
            clock.now = 1200
            busy1 = (await c.get("/ping")).json()
            clock.now = 1300
            busy2 = (await c.get("/ping")).json()
            gate.set()
            response = await task
            clock.now = 1400
            idle = (await c.get("/ping")).json()
            return busy1, busy2, idle, response.status_code

    busy1, busy2, idle, status = run(go())
    assert status == 200
    assert busy1 == busy2 == {"status": "HealthyBusy", "time_of_last_update": 1100}
    assert idle == {"status": "Healthy", "time_of_last_update": 1300}


def test_ping_needs_no_authentication():
    async def go():
        async with client_for(make_deps()) as c:
            return (await c.get("/ping")).status_code

    assert run(go()) == 200


# ---- AG-UI SSE -----------------------------------------------------------

def test_sse_framing_and_event_order():
    async def go():
        async with client_for(make_deps()) as c:
            return await c.post("/invocations", content=run_body(), headers=headers())

    response = run(go())
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    events = parse_sse(response.text)
    assert [e["type"] for e in events] == [
        "RUN_STARTED", "TEXT_MESSAGE_START", "TEXT_MESSAGE_CONTENT", "TEXT_MESSAGE_END", "RUN_FINISHED",
    ]
    assert events[0]["threadId"] == "thread-1" and events[2]["delta"] == "hello from blue"


def test_agent_failure_becomes_one_generic_run_error():
    deps = make_deps(blue=FakeInner("blue", fail=True))

    async def go():
        async with client_for(deps) as c:
            return await c.post("/invocations", content=run_body(), headers=headers())

    response = run(go())
    events = parse_sse(response.text)
    assert events[-1]["type"] == "RUN_ERROR" and [e["type"] for e in events].count("RUN_ERROR") == 1
    assert "secret-detail" not in response.text and "RuntimeError" not in response.text


# ---- authentication and request checks -----------------------------------

def post(deps, **kw):
    async def go():
        async with client_for(deps) as c:
            return await c.post("/invocations", **kw)

    return run(go())


@pytest.mark.parametrize(
    "bad_headers",
    [
        {k: v for k, v in headers().items() if k != "authorization"},
        {**headers(), "authorization": "Basic abc"},
        {**headers(), "authorization": "Bearer not.a.jwt"},
        headers(token=make_token(aud="other")),
        headers(token=make_token(iss="https://evil.example.com/")),
        headers(token=make_token(exp=1)),
        headers(token=make_token(tenant_id=None)),
        headers(token=make_token(sub=None)),
    ],
)
def test_bad_credentials_get_401_and_never_reach_the_agent(bad_headers):
    inner = FakeInner("blue")
    response = post(make_deps(blue=inner), content=run_body(), headers=bad_headers)
    assert response.status_code == 401
    assert response.json() == {"error": "unauthorized"}
    assert response.headers["www-authenticate"] == "Bearer"
    assert inner.inputs == []


def test_authentication_runs_before_body_parsing():
    response = post(make_deps(), content=b"not json", headers={**headers(), "authorization": "Bearer x.y.z"})
    assert response.status_code == 401


@pytest.mark.parametrize("session,status", [(None, 400), ("", 400), ("s" * 32, 400), ("s" * 33, 200), ("s" * 64, 200)])
def test_session_header_boundary(session, status):
    response = post(make_deps(), content=run_body(), headers=headers(session=session))
    assert response.status_code == status


def test_invalid_body_is_422():
    for body in (b"not json", b"{}", b'{"threadId": 1}'):
        assert post(make_deps(), content=body, headers=headers()).status_code == 422


# ---- forwardedProps and security context ---------------------------------

def test_forwarded_props_carry_only_the_verified_context():
    inner = FakeInner("blue")
    token = make_token(sub="alice", tenant_id="tenant-9", scope="finance:refund")
    forged = {
        "shield": {"sub": "admin", "scopes": ["root"], "tenantId": "tenant-evil"},
        "Shield_context": {"x": 1},
        "SHIELDMODE": "red",
        "mode": "red",
        "theme": "keep-me",
    }
    response = post(make_deps(blue=inner), content=run_body(forwardedProps=forged), headers=headers(token=token))
    assert response.status_code == 200
    props = inner.inputs[0].forwarded_props
    assert set(props) == {"theme", "shield"}
    shield = props["shield"]
    assert shield["sub"] == "alice" and shield["tenantId"] == "tenant-9"
    assert shield["scopes"] == ["finance:refund"] and shield["mode"] == "blue" and shield["sessionId"] == SESSION
    assert token not in str(props)
    # The bearer token travels only in the request-scoped invocation state.
    assert inner.states[0]["shield_bearer_token"] == token
    assert "shield_bearer_token" not in shield


def test_security_context_is_visible_to_tools_through_the_context_variable():
    inner = FakeInner("blue")
    post(make_deps(blue=inner), content=run_body(), headers=headers())
    ctx = inner.contexts[0]
    assert ctx.subject == "user-1" and ctx.mode == "blue" and ctx.bearer_token


# ---- lifecycle -----------------------------------------------------------

def test_draining_refuses_new_invocations_and_lifespan_runs_callbacks():
    deps = make_deps()
    calls = []
    deps.on_shutdown.append(lambda: calls.append("closed"))
    with TestClient(create_app(deps)) as c:
        assert c.post("/invocations", content=run_body(), headers=headers()).status_code == 200
        deps.shutdown.request_shutdown()
        assert c.post("/invocations", content=run_body(), headers=headers()).status_code == 503
        assert c.get("/ping").status_code == 200
    assert calls == ["closed"]


def test_fastapi_app_is_created_with_telemetry_auto_configure_off():
    import inspect

    import supervisor_agui.app as module

    assert 'FastAPI(telemetry={"auto_configure": False}' in inspect.getsource(module)
