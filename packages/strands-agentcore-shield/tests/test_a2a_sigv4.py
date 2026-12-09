import httpx
import pytest
from botocore.credentials import Credentials

from strands_agentcore_shield.a2a_sigv4 import (
    SESSION_HEADER,
    SigV4A2AAuth,
    build_runtime_url,
    is_blocked_address,
    runtime_host,
)
from strands_agentcore_shield.errors import CredentialsUnavailableError, EndpointNotAllowedError

REGION = "us-east-1"
HOST = f"bedrock-agentcore.{REGION}.amazonaws.com"
ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/agent-1"
CREDS = Credentials("AKIDEXAMPLE0000000000", "secretsecretsecretsecretsecretsecret00", "tok")


def make_auth(creds=CREDS) -> SigV4A2AAuth:
    return SigV4A2AAuth(REGION, {HOST}, credentials_provider=lambda: creds)


def sign(url: str, **headers: str) -> httpx.Request:
    req = httpx.Request("POST", url, content=b'{"a":1}', headers=headers)
    next(make_auth().auth_flow(req))
    return req


def test_requires_request_body():
    assert SigV4A2AAuth.requires_request_body is True


def test_runtime_url_is_percent_encoded_with_trailing_slash():
    url = build_runtime_url(ARN, REGION)
    assert url.endswith("/")
    assert "%3A" in url and "%2F" in url and ARN not in url
    assert url.startswith(f"https://{HOST}/runtimes/")


def test_signs_only_stable_headers():
    req = sign(
        build_runtime_url(ARN, REGION),
        **{"content-type": "application/json", SESSION_HEADER: "s" * 33, "accept": "*/*", "user-agent": "x"},
    )
    auth = req.headers["authorization"]
    signed = auth.split("SignedHeaders=")[1].split(",")[0].split(";")
    assert set(signed) == {"host", "content-type", SESSION_HEADER, "x-amz-date", "x-amz-security-token"}
    assert "Credential=AKIDEXAMPLE0000000000/" in auth and "/bedrock-agentcore/aws4_request" in auth


def test_session_header_optional():
    req = sign(build_runtime_url(ARN, REGION), **{"content-type": "application/json"})
    signed = req.headers["authorization"].split("SignedHeaders=")[1].split(",")[0]
    assert SESSION_HEADER not in signed


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/",
        "https://10.0.0.5/",
        "https://172.16.0.1/",
        "https://192.168.1.1/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:169.254.169.254]/",
        "https://localhost/",
        "https://evil.example.com/",
        f"https://user:pw@{HOST}/",
        f"http://{HOST}/",
        f"https://{HOST}.evil.example.com/",
    ],
)
def test_blocked_destinations(url):
    with pytest.raises(EndpointNotAllowedError):
        next(make_auth().auth_flow(httpx.Request("POST", url, content=b"x")))


@pytest.mark.parametrize("host", ["169.254.169.254", "10.1.2.3", "127.0.0.1", "::1", "fe80::1", "0.0.0.0"])
def test_is_blocked_address(host):
    assert is_blocked_address(host)


def test_public_ip_literal_is_not_blocked_but_still_off_allowlist():
    assert not is_blocked_address("8.8.8.8")
    with pytest.raises(EndpointNotAllowedError):
        next(make_auth().auth_flow(httpx.Request("POST", "https://8.8.8.8/", content=b"x")))


@pytest.mark.parametrize("entry", ["169.254.169.254", "*.amazonaws.com", "", "a/b"])
def test_allowlist_rejects_bad_entries(entry):
    with pytest.raises(ValueError):
        SigV4A2AAuth(REGION, {entry}, credentials_provider=lambda: CREDS)


def test_empty_allowlist_rejected():
    with pytest.raises(ValueError):
        SigV4A2AAuth(REGION, set(), credentials_provider=lambda: CREDS)


def test_no_credentials_fails_closed():
    auth = make_auth(creds=None)
    with pytest.raises(CredentialsUnavailableError):
        next(auth.auth_flow(httpx.Request("POST", build_runtime_url(ARN, REGION), content=b"x")))


def _redirecting_handler(request: httpx.Request) -> httpx.Response:
    if request.url.host == HOST:
        return httpx.Response(302, headers={"location": "https://169.254.169.254/latest/meta-data/"})
    raise AssertionError("request reached the redirect target")


def test_redirect_hop_is_blocked_by_request_hook_when_redirects_are_enabled():
    auth = make_auth()
    with httpx.Client(
        transport=httpx.MockTransport(_redirecting_handler),
        auth=auth,
        follow_redirects=True,
        event_hooks={"request": [auth.request_hook]},
    ) as client:
        with pytest.raises(EndpointNotAllowedError):
            client.post(build_runtime_url(ARN, REGION), content=b"{}")


def test_redirect_response_is_an_error_when_redirects_are_disabled():
    with httpx.Client(transport=httpx.MockTransport(_redirecting_handler), auth=make_auth()) as client:
        with pytest.raises(EndpointNotAllowedError):
            client.post(build_runtime_url(ARN, REGION), content=b"{}")


def test_create_async_client_blocks_redirects_and_rejects_overrides():
    import asyncio

    auth = make_auth()
    with pytest.raises(ValueError):
        auth.create_async_client(follow_redirects=True)

    async def go() -> None:
        async with auth.create_async_client(transport=httpx.MockTransport(_redirecting_handler)) as client:
            with pytest.raises(EndpointNotAllowedError):
                await client.post(build_runtime_url(ARN, REGION), content=b"{}")

    asyncio.run(go())


@pytest.mark.parametrize("region", ["us-east-1", "eu-central-1", "ap-southeast-2", "us-gov-west-1", "eu-isoe-west-1", "il-central-1"])
def test_a_region_name_builds_the_runtime_host(region):
    assert runtime_host(region) == f"bedrock-agentcore.{region}.amazonaws.com"
    assert build_runtime_url(ARN, region).startswith(f"https://bedrock-agentcore.{region}.amazonaws.com/runtimes/")


@pytest.mark.parametrize("region", [
    "evil.com/", "evil.com}/", "us-east-1.evil.com", "us-east-1/", "us-east-1@evil.com", "us-east-1:443", "us-east-1#",
    "us-east-1%2f", "us-east-1\n", " us-east-1", "US-EAST-1", "us-east-", "us-east", "not-a-region", "x-east-1", "us--east-1",
    "us-east-123", "us-éast-1", "us_east_1", "..", "",
])
def test_a_region_that_could_change_the_host_is_refused(region):
    with pytest.raises(ValueError):
        runtime_host(region)
    with pytest.raises(ValueError):
        build_runtime_url(ARN, region)


def test_a_region_that_is_not_text_is_refused():
    for region in (None, 1, b"us-east-1", ["us-east-1"]):
        with pytest.raises(ValueError):
            runtime_host(region)  # type: ignore[arg-type]