"""SigV4 request signing for A2A calls to AgentCore Runtime, with SSRF defenses.

``SigV4A2AAuth`` is an ``httpx.Auth``. It validates the destination before it signs, so
credentials are never attached to a request for an unexpected host (the SSRF class of
CVE-2026-103958, a Loom for AWS CVE).
"""

from __future__ import annotations

import ipaddress
import re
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


# An AWS Region name: lowercase labels joined by hyphens and ending in a number (us-east-1, us-gov-west-1).
# It has no dot, slash, at sign, colon, or percent, so it cannot change the host it is placed in.
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}")


def runtime_host(region: str) -> str:
    """Return the AgentCore data-plane host name for ``region``.

    Raises ``ValueError`` if ``region`` is not shaped like an AWS Region name, so a caller-chosen value
    cannot point the request (and its signature) at another host. The check is on the shape only; it
    does not know whether AgentCore runs in that Region.
    """
    if not isinstance(region, str) or _REGION.fullmatch(region) is None:
        raise ValueError("region is not a valid AWS Region name")
    return f"bedrock-agentcore.{region}.amazonaws.com"


def build_runtime_url(runtime_arn: str, region: str) -> str:
    """Build the Runtime invocation URL with a percent-encoded ARN and a trailing slash."""
    if not runtime_arn.startswith("arn:") or not region:
        raise ValueError("a Runtime ARN and a region are required")
    return f"https://{runtime_host(region)}/runtimes/{quote(runtime_arn, safe='')}/invocations/"


# Networks that are never a valid destination. ``ipaddress`` flags (is_private, is_link_local, ...)
# already cover these; the explicit list documents the intent and is checked as well.
BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    )
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_IPV4_LAST_LABEL = re.compile(r"0[xX][0-9a-fA-F]*|[0-9]+")
_INVALID = object()


def _ipv4_number(part: str) -> int | None:
    """Parse one IPv4 part the way browsers and ``inet_aton`` do: 0x hex, leading-0 octal, else decimal."""
    if part == "":
        return None
    if part[:2] in ("0x", "0X"):
        digits, base = part[2:] or "0", 16
    elif len(part) > 1 and part[0] == "0":
        digits, base = part[1:], 8
    else:
        digits, base = part, 10
    try:
        return int(digits, base)
    except ValueError:
        return None


def _canonical_ipv4(host: str) -> ipaddress.IPv4Address | None | object:
    """Return the IPv4 address ``host`` stands for, None if it is a name, or ``_INVALID``.

    A host whose last label is a number is an IPv4 address in every URL parser, in any of the
    forms ``2852039166``, ``0xa9fea9fe``, ``0251.0376.0251.0376``, ``127.1``, ``0``, with or
    without one trailing dot. A host that ends in a number but does not parse is ``_INVALID``;
    callers treat it as blocked, because a resolver may still map it to an address.
    """
    labels = host.split(".")
    if labels and labels[-1] == "" and len(labels) > 1:
        labels = labels[:-1]  # one trailing dot
    if not _IPV4_LAST_LABEL.fullmatch(labels[-1]):
        return None
    if len(labels) > 4:
        return _INVALID
    numbers = [_ipv4_number(p) for p in labels]
    parsed = [n for n in numbers if n is not None]
    if len(parsed) != len(numbers):
        return _INVALID
    *head, last = parsed
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(labels)):
        return _INVALID
    value = last
    for i, n in enumerate(head):
        value += n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def _ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None | object:
    host = host.strip()
    if host.startswith("["):
        host = host.strip("[]")
    if ":" in host:
        try:
            return ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError:
            return _INVALID
    return _canonical_ipv4(host)


def _address_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        embedded: list[ipaddress.IPv4Address] = []
        if ip.ipv4_mapped is not None:
            embedded.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            embedded.append(ip.sixtofour)
        if ip.teredo is not None:
            embedded.extend(ip.teredo)
        if ip in _NAT64:
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if any(_address_blocked(v4) for v4 in embedded):
            return True
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
        or any(ip in n for n in BLOCKED_NETWORKS if n.version == ip.version)
    )


def is_blocked_address(host: str) -> bool:
    """Return True if ``host`` is an IP address, in any notation, that must never be a destination.

    Blocks loopback, private (RFC 1918 and RFC 4193), shared (100.64.0.0/10), link-local
    (including ``169.254.169.254`` and ``fd00:ec2::254``), multicast, reserved, and unspecified
    addresses, and IPv6 forms that embed a blocked IPv4 address (IPv4-mapped, 6to4, Teredo,
    NAT64). IPv4 is read the way URL parsers read it, so ``2852039166``, ``0xa9fea9fe``,
    ``0251.0376.0251.0376``, ``169.254.169.254.`` and ``127.1`` are all recognized.

    Fail closed: a host that ends in a number but is not a valid address, a host that contains a
    percent escape or non-ASCII characters, and a malformed IPv6 literal are blocked.
    A DNS name returns False. This function does not resolve names, so a name that points at a
    blocked address (``169.254.169.254.nip.io``) is not detected here (finding F10).
    """
    if not isinstance(host, str) or not host:
        return True
    # A percent escape in a name can hide digits from this check and be decoded later by a client.
    # Only an IPv6 zone id (fe80::1%eth0) may contain a percent sign.
    if not host.isascii() or ("%" in host and ":" not in host):
        return True
    ip = _ip_literal(host)
    if ip is None:
        return False
    if ip is _INVALID:
        return True
    return _address_blocked(ip)  # type: ignore[arg-type]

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
