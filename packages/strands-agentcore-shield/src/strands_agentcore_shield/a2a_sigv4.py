"""SigV4 request signing for A2A calls to AgentCore Runtime, with SSRF defenses.

``SigV4A2AAuth`` is an ``httpx.Auth``. It validates the destination before it signs, so
credentials are never attached to a request for an unexpected host (CVE-2026-103958).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Generator, Iterable, Mapping
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials, ReadOnlyCredentials

from .errors import CredentialsUnavailableError, EndpointNotAllowedError

SESSION_HEADER = "x-amzn-bedrock-agentcore-runtime-session-id"
SERVICE_NAME = "bedrock-agentcore"
_SIGNED_COPY_HEADERS = ("authorization", "x-amz-date", "x-amz-security-token")

CredentialsProvider = Callable[[], "Credentials | ReadOnlyCredentials | None"]


def runtime_host(region: str) -> str:
    """Return the AgentCore data-plane host name for ``region``."""
    return f"bedrock-agentcore.{region}.amazonaws.com"


def build_runtime_url(runtime_arn: str, region: str) -> str:
    """Build the Runtime invocation URL with a percent-encoded ARN and a trailing slash."""
    if not runtime_arn.startswith("arn:") or not region:
        raise ValueError("a Runtime ARN and a region are required")
    return f"https://{runtime_host(region)}/runtimes/{quote(runtime_arn, safe='')}/invocations/"


def _ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return None


def is_blocked_address(host: str) -> bool:
    """Return True if ``host`` is an IP literal that must never be a destination.

    Blocks loopback, private (RFC 1918 and RFC 4193), link-local (including
    ``169.254.169.254``), multicast, reserved, and unspecified addresses, and IPv4-mapped
    IPv6 forms of them.
    """
    ip = _ip_literal(host)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


class SigV4A2AAuth(httpx.Auth):
    """Sign A2A requests with SigV4 after checking the destination.

    Signed headers: ``host``, ``content-type``, and the Runtime session header when
    present, plus ``x-amz-date`` and ``x-amz-security-token`` that SigV4 adds. Other
    headers are left unsigned so intermediaries that rewrite them do not break the
    signature. httpx runs ``auth_flow`` once per request, not per redirect hop, so use
    ``create_async_client`` (no redirects) or install ``request_hook`` on your own client.

    The allowlist matches host names exactly and does not resolve DNS.
    """

    requires_request_body = True

    def __init__(
        self,
        region: str,
        allowed_hosts: Iterable[str],
        credentials_provider: CredentialsProvider | None = None,
        service: str = SERVICE_NAME,
        headers_provider: Callable[[], Mapping[str, str]] | None = None,
    ) -> None:
        """Create the auth handler.

        Args:
            region: AWS region used in the signature scope.
            allowed_hosts: Exact host names that may receive signed requests.
            credentials_provider: Returns botocore credentials or None. Defaults to the
                botocore default credential chain.
            service: SigV4 service name.
            headers_provider: Returns extra headers to add before signing, for example the
                derived session ID or an on-behalf-of token. A header already on the request
                is kept. Only the headers listed in the class docstring are signed.

        Raises:
            ValueError: If the allowlist is empty or contains an IP literal or wildcard.
        """
        hosts = {h.lower() for h in allowed_hosts}
        if not hosts:
            raise ValueError("allowed_hosts must not be empty")
        for h in hosts:
            if _ip_literal(h) is not None or "*" in h or "/" in h or not h:
                raise ValueError(f"invalid allowlist entry: {h!r}")
        self._hosts = frozenset(hosts)
        self._region = region
        self._service = service
        self._provider = credentials_provider or _default_credentials_provider()
        self._headers_provider = headers_provider

    def check_url(self, url: httpx.URL) -> None:
        """Raise ``EndpointNotAllowedError`` unless ``url`` is a safe, allowed destination."""
        parts = urlsplit(str(url))
        host = (parts.hostname or "").lower()
        if parts.scheme != "https":
            raise EndpointNotAllowedError("only https destinations are allowed")
        if parts.username is not None or parts.password is not None:
            raise EndpointNotAllowedError("userinfo in URL is not allowed")
        if is_blocked_address(host):
            raise EndpointNotAllowedError("destination address is blocked")
        if host not in self._hosts:
            raise EndpointNotAllowedError("destination host is not on the allowlist")

    def _credentials(self) -> ReadOnlyCredentials | Credentials:
        creds: Any = self._provider()
        if creds is None:
            raise CredentialsUnavailableError("no AWS credentials available")
        if isinstance(creds, ReadOnlyCredentials):
            return Credentials(creds.access_key, creds.secret_key, creds.token)
        return creds  # type: ignore[no-any-return]

    def request_hook(self, request: httpx.Request) -> None:
        """httpx ``request`` event hook (sync client) that checks every outgoing request.

        httpx runs request hooks for each redirect hop, but runs ``auth_flow`` only for the
        first request. Install this hook if you enable ``follow_redirects``. Prefer
        ``create_async_client``, which disables redirects.
        """
        self.check_url(request.url)

    async def async_request_hook(self, request: httpx.Request) -> None:
        """Async variant of ``request_hook`` for ``httpx.AsyncClient``."""
        self.check_url(request.url)

    def create_async_client(self, **kwargs: Any) -> httpx.AsyncClient:
        """Create an ``httpx.AsyncClient`` that signs requests and never follows redirects.

        Raises:
            ValueError: If ``follow_redirects=True``, ``auth``, or ``event_hooks`` is passed.
        """
        if kwargs.get("follow_redirects") or "auth" in kwargs or "event_hooks" in kwargs:
            raise ValueError("follow_redirects, auth, and event_hooks are managed by the SDK")
        return httpx.AsyncClient(
            auth=self,
            follow_redirects=False,
            event_hooks={"request": [self.async_request_hook]},
            **kwargs,
        )

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        """Validate the destination, sign the request, and yield it.

        A redirect response is an error: Runtime calls never redirect, and following one
        would send a request to a host that was not checked.
        """
        self.check_url(request.url)
        credentials = self._credentials()
        if self._headers_provider is not None:
            for name, value in self._headers_provider().items():
                if name not in request.headers:
                    request.headers[name] = value
        headers = {"host": request.url.netloc.decode("ascii")}
        for name in ("content-type", SESSION_HEADER):
            value = request.headers.get(name)
            if value is not None:
                headers[name] = value
        aws_request = AWSRequest(
            method=request.method,
            url=str(request.url),
            data=request.content,
            headers=headers,
        )
        SigV4Auth(credentials, self._service, self._region).add_auth(aws_request)
        for name in _SIGNED_COPY_HEADERS:
            value = aws_request.headers.get(name)
            if value is not None:
                request.headers[name] = value
        response = yield request
        if response.is_redirect:
            raise EndpointNotAllowedError("redirect responses are not allowed")


def _default_credentials_provider() -> CredentialsProvider:
    import botocore.session

    session = botocore.session.get_session()

    def provider() -> Credentials | ReadOnlyCredentials | None:
        creds = session.get_credentials()
        return creds.get_frozen_credentials() if creds is not None else None

    return provider
