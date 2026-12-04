"""AgentCore Memory: episodic namespace templates, and writes that go only through the Gateway.

Namespace templates (``namespaceTemplates``, never the deprecated ``namespaces`` field):

* Episodes:    ``/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/``
* Reflections: ``/tenants/{tenantid}/actors/{actorId}/``

Two service rules shape these templates (botocore model and AgentCore Memory docs):

1. A custom namespace key must match ``[a-z][a-z0-9]*`` and its runtime value must be
   lowercase, so the tenant variable is ``{tenantid}``, not ``{tenantId}``. Built-in
   variables keep their case: ``{actorId}``, ``{sessionId}``, ``{memoryStrategyId}``.
2. The reflections namespace must be a prefix of the episodes namespace (the same path with
   trailing levels removed). A separate ``/reflections/`` branch is not a prefix and is
   rejected by ``validate_episodic_pair``.

Writes: ``GatewayMemoryClient`` calls the Gateway's ``agentcore-memory`` connector target over
HTTP with the caller's bearer token. The Memory resource policy (control library
``memory-gateway-only-resource-policy.json``) allows data-plane calls only when
``aws:SourceArn`` is the Gateway, so a direct SDK ``CreateEvent`` is denied. This module never
creates a ``bedrock-agentcore`` data-plane client.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from .a2a_sigv4 import is_blocked_address
from .errors import GatewayError, NamespaceError, SecurityConfigurationError
from .trace_context import outbound_headers

BUILTIN_VARIABLES = frozenset({"actorId", "sessionId", "memoryStrategyId"})
TENANT_KEY = "tenantid"
EPISODES_TEMPLATE = "/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/"
REFLECTIONS_TEMPLATE = "/tenants/{tenantid}/actors/{actorId}/"
TENANT_VALUE_PATTERN = "^[a-z0-9][a-z0-9-]{0,62}$"  # service limit: regexPattern up to 64 characters

# From the botocore model of CreateMemory (namespaceTemplates member and NamespaceKeyEntry.key).
_TEMPLATE_PATTERN = re.compile(r"[a-zA-Z0-9\-_\/]*(\{[a-zA-Z][a-zA-Z0-9]*\}[a-zA-Z0-9\-_\/]*)*")
_CUSTOM_KEY_PATTERN = re.compile(r"(?!memoryStrategyId$|actorId$|sessionId$)[a-z][a-z0-9]*")
_VARIABLE = re.compile(r"\{([a-zA-Z][a-zA-Z0-9]*)\}")
_STRATEGY_NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,47}")
# From the botocore model of CreateEvent. '/' is allowed by the service in actor ids but refused
# here, because the actor id becomes a namespace segment.
_ACTOR = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-_/]*(?::[a-zA-Z0-9-_/]+)*[a-zA-Z0-9-_/]*")
_SESSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-_]*")
MAX_TEMPLATE_LENGTH = 512


def template_variables(template: str) -> list[str]:
    """Return the variable names used in ``template``, in order."""
    return _VARIABLE.findall(template)


def validate_template(template: str, custom_keys: Sequence[str] = (TENANT_KEY,)) -> str:
    """Check one namespace template and return it.

    Rules: the service pattern and length; a leading and a trailing slash; no empty, ``.``,
    or ``..`` segments; every variable is a whole segment; every variable is built in or
    declared in ``custom_keys``.

    Raises:
        NamespaceError: With the rule that failed.
    """
    if not isinstance(template, str) or not 2 <= len(template) <= MAX_TEMPLATE_LENGTH:
        raise NamespaceError("template length must be 2 to 512 characters")
    if not _TEMPLATE_PATTERN.fullmatch(template):
        raise NamespaceError("template does not match the service pattern")
    if not (template.startswith("/") and template.endswith("/")):
        raise NamespaceError("template must start and end with '/'")
    for segment in template[1:-1].split("/"):
        if segment in ("", ".", ".."):
            raise NamespaceError("template has an empty or relative segment")
        if "{" in segment and not _VARIABLE.fullmatch(segment):
            raise NamespaceError("a variable must be a whole path segment")
    declared = set(custom_keys)
    for name in template_variables(template):
        if name not in BUILTIN_VARIABLES and name not in declared:
            raise NamespaceError(f"variable {{{name}}} is neither built in nor a declared custom key")
    return template


def validate_custom_key(key: str) -> str:
    """Check a custom namespace key against the service rule ``[a-z][a-z0-9]*`` (max 32)."""
    if not isinstance(key, str) or len(key) > 32 or not _CUSTOM_KEY_PATTERN.fullmatch(key):
        raise NamespaceError(f"custom namespace key {key!r} must match [a-z][a-z0-9]* and not be a built-in name")
    return key


def is_prefix_template(prefix: str, template: str) -> bool:
    """True if ``prefix`` equals ``template`` with zero or more trailing segments removed."""
    a, b = prefix[1:-1].split("/"), template[1:-1].split("/")
    return len(a) <= len(b) and b[: len(a)] == a


def validate_episodic_pair(episodes: str, reflections: str, custom_keys: Sequence[str] = (TENANT_KEY,)) -> None:
    """Check the episodes and reflections templates together.

    Raises:
        NamespaceError: If a template is invalid, the reflections template is not a prefix of
            the episodes template, or the reflections template does not keep the tenant (which
            would let reflections from one tenant reach another).
    """
    validate_template(episodes, custom_keys)
    validate_template(reflections, custom_keys)
    if not is_prefix_template(reflections, episodes):
        raise NamespaceError("the reflections namespace must be a prefix of the episodes namespace")
    if TENANT_KEY in custom_keys and f"{{{TENANT_KEY}}}" not in reflections:
        raise NamespaceError("the reflections namespace must keep the tenant variable")


@dataclass(frozen=True)
class EpisodicMemorySpec:
    """What ``build_create_memory_request`` needs."""

    name: str
    description: str = "AgentCore Shield episodic incident memory"
    strategy_name: str = "ShieldIncidentEpisodes"
    episodes_template: str = EPISODES_TEMPLATE
    reflections_template: str = REFLECTIONS_TEMPLATE
    event_expiry_days: int = 30
    tenant_value_pattern: str = TENANT_VALUE_PATTERN
    encryption_key_arn: str | None = None
    execution_role_arn: str | None = None
    tags: Mapping[str, str] = field(default_factory=dict)


def build_create_memory_request(spec: EpisodicMemorySpec) -> dict[str, Any]:
    """Return ``CreateMemory`` keyword arguments with an episodic strategy and a tenant key.

    Raises:
        NamespaceError: If a template or key breaks a rule.
        SecurityConfigurationError: If another value is out of the service's range.
    """
    validate_custom_key(TENANT_KEY)
    validate_episodic_pair(spec.episodes_template, spec.reflections_template)
    if not _STRATEGY_NAME.fullmatch(spec.strategy_name):
        raise SecurityConfigurationError("strategy name must match [a-zA-Z][a-zA-Z0-9_]{0,47}")
    if not 3 <= spec.event_expiry_days <= 3650:
        raise SecurityConfigurationError("event expiry must be 3 to 3650 days")
    if not 1 <= len(spec.tenant_value_pattern) <= 64:
        raise SecurityConfigurationError("tenant value pattern must be 1 to 64 characters")
    request: dict[str, Any] = {
        "name": spec.name,
        "description": spec.description,
        "eventExpiryDuration": spec.event_expiry_days,
        "memoryStrategies": [
            {
                "episodicMemoryStrategy": {
                    "name": spec.strategy_name,
                    "namespaceTemplates": [spec.episodes_template],
                    "reflectionConfiguration": {"namespaceTemplates": [spec.reflections_template]},
                }
            }
        ],
        "namespaceKeys": [{"key": TENANT_KEY, "validation": {"regexPattern": spec.tenant_value_pattern}}],
    }
    if spec.encryption_key_arn:
        request["encryptionKeyArn"] = spec.encryption_key_arn
    if spec.execution_role_arn:
        request["memoryExecutionRoleArn"] = spec.execution_role_arn
    if spec.tags:
        request["tags"] = dict(spec.tags)
    assert_no_legacy_namespaces(request)
    return request


def assert_no_legacy_namespaces(request: Any) -> None:
    """Raise ``NamespaceError`` if the deprecated ``namespaces`` field appears anywhere in ``request``."""
    if isinstance(request, dict):
        if "namespaces" in request:
            raise NamespaceError("use namespaceTemplates; the namespaces field is deprecated")
        for value in request.values():
            assert_no_legacy_namespaces(value)
    elif isinstance(request, list):
        for value in request:
            assert_no_legacy_namespaces(value)


def create_memory(control_client: Any, spec: EpisodicMemorySpec) -> dict[str, Any]:
    """Create the memory with a ``bedrock-agentcore-control`` client (control plane, used by IaC or admins)."""
    return control_client.create_memory(**build_create_memory_request(spec))  # type: ignore[no-any-return]


def resolve(template: str, values: Mapping[str, str]) -> str:
    """Resolve a template with concrete values, the way the service does. For reads and tests."""
    def sub(match: re.Match[str]) -> str:
        name = match.group(1)
        value = values.get(name)
        if not isinstance(value, str) or not value or "/" in value or value in (".", ".."):
            raise NamespaceError(f"missing or unsafe value for {{{name}}}")
        return value

    return _VARIABLE.sub(sub, template)


# ---- writes and reads through the Gateway ------------------------------------------------

_GATEWAY_HOST = r"[a-z0-9-]+\.gateway\.bedrock-agentcore\.{region}\.amazonaws\.com"
_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_TARGET_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
MAX_TEXT_CHARS = 100_000


@dataclass(frozen=True)
class MemoryWrite:
    """One conversational event for ``CreateEvent``."""

    tenant_id: str
    actor_id: str
    session_id: str
    text: str
    role: str = "ASSISTANT"
    metadata: Mapping[str, str] = field(default_factory=dict)


class GatewayMemoryClient:
    """Reads and writes AgentCore Memory through a Gateway ``agentcore-memory`` connector target.

    Requests go to ``<gateway origin>/<target name>/memories/<memoryId>/...`` with the
    caller's bearer token. The path prefix with the target name follows the documented path
    of HTTP targets (``/<target-name>/invocations``) and must be checked against a live
    Gateway.
    """

    def __init__(
        self,
        gateway_url: str,
        region: str,
        target_name: str,
        memory_id: str,
        token_provider: Callable[[], str | None],
        http_client: httpx.AsyncClient | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        """Create the client.

        Raises:
            SecurityConfigurationError: If the URL is not an https Gateway endpoint of
                ``region`` or an identifier is malformed.
        """
        parts = urlsplit(gateway_url)
        host = (parts.hostname or "").lower()
        if (
            parts.scheme != "https" or parts.username or parts.password or is_blocked_address(host)
            or not re.fullmatch(_GATEWAY_HOST.format(region=re.escape(region)), host)
        ):
            raise SecurityConfigurationError("gateway URL is not an https Gateway endpoint for the region")
        if not _TARGET_NAME.fullmatch(target_name) or not _MEMORY_ID.fullmatch(memory_id):
            raise SecurityConfigurationError("invalid target name or memory id")
        self._base = f"https://{host}/{target_name}/memories/{quote(memory_id, safe='')}"
        self._token = token_provider
        self._http = http_client or httpx.AsyncClient(timeout=15.0, follow_redirects=False)
        self._clock = clock

    @staticmethod
    def build_event(write: MemoryWrite, now: datetime) -> dict[str, Any]:
        """Return the ``CreateEvent`` body, with the tenant passed as a namespace variable.

        Raises:
            NamespaceError: If the tenant, actor, or session value is unsafe.
        """
        if not re.fullmatch(TENANT_VALUE_PATTERN, write.tenant_id):
            raise NamespaceError("tenant id must be lowercase letters, digits, and hyphens")
        actor, session = write.actor_id, write.session_id
        if not isinstance(actor, str) or not 1 <= len(actor) <= 255 or not _ACTOR.fullmatch(actor) or "/" in actor:
            raise NamespaceError("actor id must be a safe identifier without '/'")
        if not isinstance(session, str) or not 1 <= len(session) <= 100 or not _SESSION.fullmatch(session):
            raise NamespaceError("session id must match [a-zA-Z0-9][a-zA-Z0-9-_]* (max 100)")
        if len(write.metadata) > 15:
            raise NamespaceError("at most 15 metadata entries")
        if write.role not in ("USER", "ASSISTANT", "TOOL", "OTHER"):
            raise NamespaceError("role must be USER, ASSISTANT, TOOL, or OTHER")
        if not write.text or len(write.text) > MAX_TEXT_CHARS:
            raise NamespaceError("text is empty or too long")
        body: dict[str, Any] = {
            "actorId": write.actor_id,
            "sessionId": write.session_id,
            "eventTimestamp": now.timestamp(),
            "payload": [{"conversational": {"content": {"text": write.text}, "role": write.role}}],
            "extractionConfig": {"namespaceVariables": {TENANT_KEY: write.tenant_id}},
        }
        if write.metadata:
            body["metadata"] = {k: {"stringValue": v} for k, v in write.metadata.items()}
        return body

    async def _post(self, path: str, body: Mapping[str, Any]) -> dict[str, Any]:
        token = self._token()
        if not token:
            raise GatewayError("no bearer token for this request")
        try:
            response = await self._http.post(
                self._base + path,
                json=dict(body),
                headers={**outbound_headers(), "Authorization": f"Bearer {token}"},
                follow_redirects=False,
            )
        except httpx.HTTPError:
            raise GatewayError("memory request failed") from None
        if response.status_code != 200:
            raise GatewayError(f"memory request returned status {response.status_code}")
        try:
            return response.json()  # type: ignore[no-any-return]
        except ValueError:
            raise GatewayError("memory reply is malformed") from None

    async def create_event(self, write: MemoryWrite) -> dict[str, Any]:
        """Create one event through the Gateway. Returns the service reply."""
        return await self._post("/events", self.build_event(write, self._clock()))

    async def retrieve(self, tenant_id: str, actor_id: str, query: str, top_k: int = 5) -> dict[str, Any]:
        """Retrieve records under the caller's actor namespace prefix (reflections and episodes)."""
        prefix = resolve(REFLECTIONS_TEMPLATE, {TENANT_KEY: tenant_id, "actorId": actor_id})
        body = {"namespacePath": prefix, "searchCriteria": {"searchQuery": query[:10_000], "topK": max(1, min(int(top_k), 50))}}
        return await self._post("/retrieve", body)

    async def aclose(self) -> None:
        """Close the HTTP client."""
        await self._http.aclose()
