"""Invariant A: OBO scope narrowing never grants a scope absent from the allowed ceiling."""

from __future__ import annotations

import base64
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from strands_agentcore_shield.errors import OBOExchangeError, ScopeEscalationError
from strands_agentcore_shield.obo_identity import AgentCoreOBOClient, OBOConfig, narrow_scopes

CASES = settings(max_examples=1000, deadline=None)

# A small alphabet makes overlap between request and ceiling likely, which is the hard case.
SCOPE = st.text(alphabet="ab:*/ ", min_size=0, max_size=4)
SCOPES = st.lists(SCOPE, max_size=8)
CEILING = st.frozensets(st.text(alphabet="ab:*/", min_size=1, max_size=4), min_size=1, max_size=6)

ISS, AUD, NOW = "https://idp.example.com/", "shield-api", 1_000_000.0


def _jwt() -> str:
    body = {"iss": ISS, "aud": AUD, "exp": NOW + 300}
    seg = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.sig"


class _RecordingClient:
    def __init__(self) -> None:
        self.oauth2_scopes: list[list[str]] = []
        self.calls = 0

    def get_workload_access_token_for_jwt(self, **kw):
        self.calls += 1
        return {"workloadAccessToken": "wl"}

    def get_resource_oauth2_token(self, **kw):
        self.calls += 1
        self.oauth2_scopes.append(kw["scopes"])
        return {"accessToken": "t"}


@CASES
@given(requested=SCOPES, ceiling=CEILING)
def test_narrowing_never_exceeds_ceiling(requested, ceiling):
    try:
        result = narrow_scopes(requested, ceiling)
    except ScopeEscalationError:
        return
    assert result, "an empty grant must be an error, not a result"
    assert set(result) <= set(ceiling)
    assert set(result) <= set(requested)
    assert list(result) == sorted(set(result))


@CASES
@given(requested=SCOPES, ceiling=CEILING)
def test_out_of_ceiling_or_empty_requests_are_always_denied(requested, ceiling):
    outside = set(requested) - set(ceiling)
    if outside or not requested:
        with pytest.raises(ScopeEscalationError):
            narrow_scopes(requested, ceiling)


@CASES
@given(requested=SCOPES, ceiling=CEILING)
def test_client_only_ever_sends_scopes_from_the_ceiling(requested, ceiling):
    fake = _RecordingClient()
    config = OBOConfig(ISS, AUD, "wl", "prov", ceiling)
    client = AgentCoreOBOClient(config, fake, clock=lambda: NOW)
    try:
        client.exchange(_jwt(), requested)
    except (ScopeEscalationError, OBOExchangeError):
        assert fake.oauth2_scopes == []
        return
    assert len(fake.oauth2_scopes) == 1
    assert set(fake.oauth2_scopes[0]) <= set(ceiling)
    assert fake.oauth2_scopes[0]
