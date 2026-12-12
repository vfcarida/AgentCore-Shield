import base64
import json

import pytest
from strands_agentcore_shield.errors import (
    OBOExchangeError,
    ScopeEscalationError,
    SecurityConfigurationError,
)
from strands_agentcore_shield.obo_identity import AgentCoreOBOClient, OBOConfig, narrow_scopes

ISS = "https://idp.example.com/"
AUD = "shield-api"
NOW = 1_000_000.0


def jwt(**claims) -> str:
    body = {"iss": ISS, "aud": AUD, "exp": NOW + 300, **claims}
    seg = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.sig"


def config(**over) -> OBOConfig:
    base = {
        "issuer": ISS,
        "audience": AUD,
        "workload_name": "wl",
        "credential_provider_name": "prov",
        "allowed_scopes": frozenset({"finance:read", "finance:refund"}),
    }
    return OBOConfig(**{**base, **over})


class FakeAgentCore:
    def __init__(self, access_token: str | None = "downstream-token") -> None:
        self.calls: list[tuple[str, dict]] = []
        self._token = access_token

    def get_workload_access_token_for_jwt(self, **kw):
        self.calls.append(("jwt", kw))
        return {"workloadAccessToken": "wl-token"}

    def get_resource_oauth2_token(self, **kw):
        self.calls.append(("oauth2", kw))
        return {"accessToken": self._token} if self._token else {"authorizationUrl": "https://consent"}


def client(fake=None, **over) -> tuple[AgentCoreOBOClient, FakeAgentCore]:
    fake = fake or FakeAgentCore()
    return AgentCoreOBOClient(config(**over), fake, clock=lambda: NOW), fake


@pytest.mark.parametrize(
    "over",
    [
        {"issuer": ""},
        {"issuer": "http://idp.example.com/"},
        {"issuer": "idp.example.com"},
        {"audience": ""},
        {"audience": "  "},
        {"allowed_scopes": frozenset()},
        {"workload_name": ""},
        {"grant_type": "PASSWORD"},
    ],
)
def test_bad_config_fails_at_startup(over):
    with pytest.raises(SecurityConfigurationError):
        config(**over)


def test_client_requires_config_and_boto_client():
    with pytest.raises(SecurityConfigurationError):
        AgentCoreOBOClient(None, FakeAgentCore())  # type: ignore[arg-type]
    with pytest.raises(SecurityConfigurationError):
        AgentCoreOBOClient(config(), None)


def test_exchange_calls_both_apis_in_order_with_narrowed_scopes():
    c, fake = client(resource_audiences=("https://api.example.com",))
    token = c.exchange(jwt(), ["finance:read"])
    assert [name for name, _ in fake.calls] == ["jwt", "oauth2"]
    assert fake.calls[0][1] == {"workloadName": "wl", "userToken": jwt()}
    second = fake.calls[1][1]
    assert second["workloadIdentityToken"] == "wl-token"
    assert second["scopes"] == ["finance:read"]
    assert second["oauth2Flow"] == "ON_BEHALF_OF_TOKEN_EXCHANGE"
    assert second["audiences"] == ["https://api.example.com"]
    assert token.access_token == "downstream-token" and token.scopes == ("finance:read",)


def test_token_is_not_in_repr():
    c, _ = client()
    assert "downstream-token" not in repr(c.exchange(jwt(), ["finance:read"]))


@pytest.mark.parametrize("scopes", [[], ["admin"], ["finance:read", "admin"], ["finance:*"], [""], [" finance:read"]])
def test_escalation_denied_without_aws_calls(scopes):
    c, fake = client()
    with pytest.raises(ScopeEscalationError):
        c.exchange(jwt(), scopes)
    assert fake.calls == []


@pytest.mark.parametrize(
    "token",
    [jwt(iss="https://evil.example.com/"), jwt(aud="other"), jwt(exp=NOW - 1), "not-a-jwt", ""],
)
def test_bad_user_token_rejected_before_aws(token):
    c, fake = client()
    with pytest.raises(OBOExchangeError):
        c.exchange(token, ["finance:read"])
    assert fake.calls == []


def test_audience_list_is_accepted():
    c, _ = client()
    c.exchange(jwt(aud=["x", AUD]), ["finance:read"])


def test_missing_access_token_fails_closed():
    c, _ = client(FakeAgentCore(access_token=None))
    with pytest.raises(OBOExchangeError):
        c.exchange(jwt(), ["finance:read"])


def test_narrow_scopes_basic():
    assert narrow_scopes(["b", "a", "a"], {"a", "b", "c"}) == ("a", "b")
