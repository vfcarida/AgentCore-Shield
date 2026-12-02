"""Invariant B: namespace resolution never collides across distinct tenants."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from strands_agentcore_shield.errors import NamespaceError
from strands_agentcore_shield.memory_namespace import is_within, resolve_namespace

CASES = settings(max_examples=1000, deadline=None)

TEMPLATES = [
    "/tenants/{tenantId}/",
    "/tenants/{tenantId}/actors/{actorId}/",
    "/memory/{tenantId}/sessions/{actorId}/summary/",
]
# Hostile and near-collision values are drawn alongside random text.
INTERESTING = st.sampled_from(
    ["tenant1", "tenant10", "tenant1/", "tenant1/..", "..", ".", "../tenant1", "../", "a/../b",
     "tenant1\x00", "tenant1 ", "T1", "t1", "t.1", "t-1", "t_1", "%2e%2e", "..%2f", "", "/", "\\"]
)
VALUES = st.one_of(INTERESTING, st.text(alphabet="t1.0/ \\-_%a", max_size=8))


def _resolve(template: str, tenant: str, actor: str) -> str | None:
    try:
        return resolve_namespace(template, {"tenantId": tenant, "actorId": actor})
    except NamespaceError:
        return None


@CASES
@given(template=st.sampled_from(TEMPLATES), a=VALUES, b=VALUES, actor=st.sampled_from(["x", "tenant1", "y.z"]))
def test_distinct_tenants_never_collide_or_nest(template, a, b, actor):
    ns_a, ns_b = _resolve(template, a, actor), _resolve(template, b, actor)
    if a != b and ns_a is not None and ns_b is not None:
        assert ns_a != ns_b
        assert not ns_a.startswith(ns_b) and not ns_b.startswith(ns_a)
        assert not is_within(ns_a, ns_b) and not is_within(ns_b, ns_a)


@CASES
@given(template=st.sampled_from(TEMPLATES), tenant=VALUES, actor=VALUES)
def test_resolved_namespaces_are_normalized_and_traversal_is_rejected(template, tenant, actor):
    ns = _resolve(template, tenant, actor)
    used = [v for name, v in (("{tenantId}", tenant), ("{actorId}", actor)) if name in template]
    unsafe = any(v in ("", ".", "..") or "/" in v or "\\" in v or not v.isascii() for v in used)
    if unsafe:
        assert ns is None, "traversal or separator values must be rejected"
        return
    if ns is not None:
        assert ns.startswith("/") and ns.endswith("/")
        assert "//" not in ns
        segments = ns[1:-1].split("/")
        assert ".." not in segments and "." not in segments
        assert is_within(ns, ns)


@CASES
@given(a=st.integers(0, 10**6), b=st.integers(0, 10**6))
def test_numeric_prefix_tenants_stay_separate(a, b):
    ns_a = resolve_namespace("/tenants/{tenantId}/", {"tenantId": f"tenant{a}"})
    ns_b = resolve_namespace("/tenants/{tenantId}/", {"tenantId": f"tenant{b}"})
    assert (ns_a == ns_b) == (a == b)
    if a != b:
        assert not ns_b.startswith(ns_a) and not ns_a.startswith(ns_b)
