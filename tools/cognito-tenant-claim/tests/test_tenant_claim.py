import copy

import pytest
from shield_tenant_claim.handler import lambda_handler


def event(attributes=None, source="TokenGeneration_Authentication"):
    return {
        "version": "2",
        "triggerSource": source,
        "request": {"userAttributes": attributes if attributes is not None else {"sub": "u1", "custom:tenant_id": "tenant-a"}, "scopes": ["openid"]},
        "response": {"claimsAndScopeOverrideDetails": None},
    }


def test_the_tenant_goes_into_the_access_and_id_tokens():
    out = lambda_handler(event(), None)
    details = out["response"]["claimsAndScopeOverrideDetails"]
    assert details["accessTokenGeneration"] == {"claimsToAddOrOverride": {"tenant_id": "tenant-a"}}
    assert details["idTokenGeneration"] == {"claimsToAddOrOverride": {"tenant_id": "tenant-a"}}
    assert "scopesToAdd" not in details["accessTokenGeneration"]  # the scopes stay what Cognito granted


def test_the_claim_and_attribute_names_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("TENANT_CLAIM", "org")
    monkeypatch.setenv("TENANT_ATTRIBUTE", "custom:org")
    out = lambda_handler(event({"custom:org": "o1"}), None)
    assert out["response"]["claimsAndScopeOverrideDetails"]["accessTokenGeneration"]["claimsToAddOrOverride"] == {"org": "o1"}


@pytest.mark.parametrize("attributes", [
    {},
    {"custom:tenant_id": ""},
    {"custom:tenant_id": "../tenant-b"},
    {"custom:tenant_id": "a/b"},
    {"custom:tenant_id": ".."},
    {"custom:tenant_id": "x" * 129},
    {"custom:tenant_id": "tenant a"},
    {"tenant_id": "tenant-a"},  # not the custom attribute
])
def test_no_claim_without_a_safe_tenant_attribute(attributes):
    original = event(attributes)
    out = lambda_handler(copy.deepcopy(original), None)
    assert out == original


@pytest.mark.parametrize("bad", [None, {}, {"request": None}, {"request": {"userAttributes": "x"}}, []])
def test_a_malformed_event_is_returned_without_a_claim(bad):
    assert lambda_handler(bad, None) == bad
