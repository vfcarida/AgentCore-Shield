import asyncio

import httpx
from fastapi import FastAPI
from strands_agentcore_shield.deferred_app import DeferredApp


def inner_app(events):
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def lifespan(_):
        events.append("startup")
        yield
        events.append("shutdown")

    app = FastAPI(lifespan=lifespan)

    @app.get("/ping")
    def ping():
        return {"status": "Healthy", "from": "inner"}

    @app.post("/invocations")
    def invoke():
        return {"ok": True}

    return app


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


async def call(app, method, path):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        return await client.request(method, path)


def test_ping_answers_before_the_app_is_built_and_nothing_is_built_for_it():
    builds = []
    app = DeferredApp(lambda: builds.append(1) or inner_app([]))
    r = asyncio.run(call(app, "GET", "/ping"))
    assert r.status_code == 200 and r.json()["status"] == "Healthy" and builds == [] and not app.ready


def test_a_missing_configuration_fails_closed_and_is_retried_later():
    clock, attempts, events = Clock(), [], []

    def build():
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("missing SSM parameter")
        return inner_app(events)

    app = DeferredApp(build, retry_seconds=5, clock=clock)

    async def go():
        first = await call(app, "POST", "/invocations")
        throttled = await call(app, "POST", "/invocations")
        tries_in_window = len(attempts)
        clock.now = 6
        later = await call(app, "POST", "/invocations")
        ping = await call(app, "GET", "/ping")
        return first, throttled, later, ping, tries_in_window

    first, throttled, later, ping, tries_in_window = asyncio.run(go())
    assert first.status_code == 503 and first.json()["error"] == "unavailable"
    assert throttled.status_code == 503 and tries_in_window == 1, "no rebuild inside the retry window"
    assert later.status_code == 200 and later.json() == {"ok": True} and len(attempts) == 2
    assert ping.json()["from"] == "inner", "once built, /ping is the agent's own"
    assert events == ["startup"], "the inner lifespan started once"


def test_the_inner_lifespan_shuts_down_with_the_server():
    events = []
    app = DeferredApp(lambda: inner_app(events))

    async def go():
        await call(app, "POST", "/invocations")
        inbox = asyncio.Queue()
        sent = []
        await inbox.put({"type": "lifespan.startup"})
        await inbox.put({"type": "lifespan.shutdown"})

        async def send(m):
            sent.append(m["type"])

        await app({"type": "lifespan"}, inbox.get, send)
        return sent

    sent = asyncio.run(go())
    assert sent == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
    assert events == ["startup", "shutdown"]


def test_a_failed_inner_startup_is_a_failed_build():
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def broken(_):
        raise RuntimeError("card does not parse")
        yield

    app = DeferredApp(lambda: FastAPI(lifespan=broken))
    r = asyncio.run(call(app, "POST", "/invocations"))
    assert r.status_code == 503 and not app.ready
