"""Invariant C: any 1-bit mutation or field tamper of a signed Agent Card fails verification.

A mutation that parses to a card with the same canonical form (for example, a flipped
bit that only changes the case of an escape) is not a tamper and is skipped.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from strands_agentcore_shield.a2a_card_jws import (
    JWSAgentCardSigner,
    JWSAgentCardVerifier,
    LocalES256Signer,
    strip_signatures,
)
from strands_agentcore_shield.errors import AgentCardVerificationError
from strands_agentcore_shield.jcs import canonicalize

CASES = settings(
    max_examples=1000,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

_SIGNER = LocalES256Signer.generate("pbt-key")
_SIGN = JWSAgentCardSigner(_SIGNER)
_VERIFY = JWSAgentCardVerifier({"pbt-key": _SIGNER.public_key})

TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cc", "Cs")), max_size=12)
SKILL = st.fixed_dictionaries(
    {"id": TEXT, "name": TEXT, "description": TEXT},
    optional={"tags": st.lists(TEXT, max_size=3)},
)
CARD = st.fixed_dictionaries(
    {
        "name": TEXT,
        "url": TEXT,
        "version": TEXT,
        "skills": st.lists(SKILL, min_size=1, max_size=3),
    },
    optional={"description": TEXT},
)


def _compact(card: dict[str, Any]) -> bytes:
    return json.dumps(card, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _canon_full(card: Any) -> bytes:
    return canonicalize(card)


@CASES
@given(card=CARD)
def test_untampered_cards_verify(card):
    signed = _SIGN.sign(card)
    _VERIFY.verify(signed)
    assert _VERIFY.verify_bytes(_compact(signed)) == signed


@CASES
@given(card=CARD, data=st.data())
def test_any_single_bit_flip_fails_verification(card, data):
    signed = _SIGN.sign(card)
    raw = bytearray(_compact(signed))
    index = data.draw(st.integers(0, len(raw) - 1), label="byte index")
    bit = data.draw(st.integers(0, 7), label="bit index")
    raw[index] ^= 1 << bit
    try:
        parsed = json.loads(bytes(raw).decode("utf-8"))
        if _canon_full(parsed) == _canon_full(signed):
            return  # semantically identical JSON, not a tamper
    except Exception:  # noqa: BLE001, S110 - not parseable: verify_bytes must also reject it
        pass
    with pytest.raises(AgentCardVerificationError):
        _VERIFY.verify_bytes(bytes(raw))


def _leaf_paths(node: Any, path: tuple = ()) -> list[tuple]:
    paths: list[tuple] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key != "signatures":
                paths += _leaf_paths(value, (*path, key))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            paths += _leaf_paths(value, (*path, i))
    else:
        paths.append(path)
    return paths


def _container(node: Any, path: tuple) -> Any:
    for step in path[:-1]:
        node = node[step]
    return node


@CASES
@given(card=CARD, data=st.data(), kind=st.sampled_from(["replace", "delete", "add", "append_skill", "reverse_skills"]))
def test_any_field_tamper_fails_verification(card, data, kind):
    signed = _SIGN.sign(card)
    tampered = copy.deepcopy(signed)
    paths = _leaf_paths(tampered)
    path = data.draw(st.sampled_from(paths), label="leaf")
    parent = _container(tampered, path)
    if kind == "replace":
        new = data.draw(TEXT, label="new value")
        parent[path[-1]] = new
    elif kind == "delete":
        if isinstance(parent, dict):
            del parent[path[-1]]
        else:
            parent.pop(path[-1])
    elif kind == "add":
        tampered[data.draw(st.sampled_from(["admin", "scopes", "x-extra"]), label="new key")] = True
    elif kind == "append_skill":
        tampered["skills"].append(data.draw(SKILL, label="skill"))
    else:
        tampered["skills"].reverse()
    if canonicalize(strip_signatures(tampered)) == canonicalize(strip_signatures(signed)):
        return  # the edit did not change the card
    with pytest.raises(AgentCardVerificationError):
        _VERIFY.verify(tampered)
