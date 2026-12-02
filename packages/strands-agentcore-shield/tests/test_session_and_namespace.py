import asyncio

import pytest

from strands_agentcore_shield.errors import NamespaceError
from strands_agentcore_shield.memory_namespace import is_within, resolve_namespace
from strands_agentcore_shield.session_lock import (
    SESSION_PREFIX,
    SessionConcurrencyManager,
    derive_session_id,
    normalize_session_id,
)


def test_derived_id_is_deterministic_prefixed_and_long():
    a = derive_session_id("actor1:conv1", "branch-a")
    assert a == derive_session_id("actor1:conv1", "branch-a")
    assert a.startswith(SESSION_PREFIX) and len(a) >= 33
    assert a != derive_session_id("actor1:conv1", "branch-b")


def test_derivation_is_not_ambiguous_across_part_boundaries():
    assert derive_session_id("a", "bc") != derive_session_id("ab", "c")


def test_session_header_boundary_32_fails_33_passes():
    short = "a" * 32
    ok = "a" * 33
    assert normalize_session_id(short) != short
    assert len(normalize_session_id(short)) >= 33
    assert normalize_session_id(ok) == ok


def test_invalid_characters_are_rederived():
    assert normalize_session_id("a b" * 20).startswith(SESSION_PREFIX)


def test_same_session_calls_never_overlap_and_lock_is_freed():
    mgr = SessionConcurrencyManager()
    active = peak = 0

    async def call(sid: str) -> None:
        nonlocal active, peak
        async with mgr.serialized(sid):
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1

    async def main() -> None:
        await asyncio.gather(*(call("s" * 40) for _ in range(5)))

    asyncio.run(main())
    assert peak == 1
    assert mgr.active_sessions == 0


def test_different_sessions_run_in_parallel():
    mgr = SessionConcurrencyManager()
    active = peak = 0

    async def call(sid: str) -> None:
        nonlocal active, peak
        async with mgr.serialized(sid):
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.02)
            active -= 1

    async def main() -> None:
        await asyncio.gather(*(call(mgr.branch_session_id("parent", f"b{i}")) for i in range(4)))

    asyncio.run(main())
    assert peak == 4


def test_lock_released_on_exception():
    mgr = SessionConcurrencyManager()

    async def main() -> None:
        with pytest.raises(RuntimeError):
            async with mgr.serialized("x" * 40):
                raise RuntimeError("boom")
        async with mgr.serialized("x" * 40):
            pass

    asyncio.run(main())
    assert mgr.active_sessions == 0


TEMPLATE = "/tenants/{tenantId}/actors/{actorId}/"


def test_namespace_resolution_and_prefix_safety():
    t1 = resolve_namespace(TEMPLATE, {"tenantId": "tenant1", "actorId": "a"})
    t10 = resolve_namespace(TEMPLATE, {"tenantId": "tenant10", "actorId": "a"})
    assert t1 == "/tenants/tenant1/actors/a/"
    assert not t10.startswith(t1) and not t1.startswith(t10)


@pytest.mark.parametrize("bad", ["..", ".", "../x", "a/b", "", "a b", "a\x00", "t\n", "a\\b", "é"])
def test_unsafe_values_rejected(bad):
    with pytest.raises(NamespaceError):
        resolve_namespace(TEMPLATE, {"tenantId": bad, "actorId": "a"})


@pytest.mark.parametrize("tpl", ["tenants/{tenantId}/", "/tenants/{tenantId}", "/", "//", "/a//b/", "/a/../b/", "/x{tenantId}/"])
def test_bad_templates_rejected(tpl):
    with pytest.raises(NamespaceError):
        resolve_namespace(tpl, {"tenantId": "t"})


def test_missing_value_rejected():
    with pytest.raises(NamespaceError):
        resolve_namespace(TEMPLATE, {"tenantId": "t"})


def test_is_within():
    assert is_within("/tenants/t1/", "/tenants/t1/actors/a/")
    assert not is_within("/tenants/t1/", "/tenants/t10/actors/a/")
    assert not is_within("/tenants/t1/", "/tenants/t1/../t2/")
    assert not is_within("/tenants/t1/", "/tenants/t1")
