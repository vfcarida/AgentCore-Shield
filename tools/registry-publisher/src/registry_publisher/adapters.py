"""A2A Agent Card adapters, one per protocol version.

The registry can hold cards of different A2A versions. Each adapter has a JSON Schema for its
card shape and a function that reads the fields the manifest needs. Allowed versions come
from configuration (``A2A_PROTOCOL_VERSIONS``), and a deployment can register more adapters.
A card with a version that has no adapter is rejected.

The ``1.0`` shape (``supportedInterfaces`` instead of a top-level ``url``) is written from the
A2A v1.0 specification and has not been checked against a live v1.0 registry record. Replace
the adapter if the published shape differs.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

_SKILL = {
    "type": "object",
    "required": ["id", "name", "description"],
    "properties": {
        "id": {"type": "string", "minLength": 1, "maxLength": 128},
        "name": {"type": "string", "minLength": 1, "maxLength": 200},
        "description": {"type": "string", "maxLength": 2000},
        "tags": {"type": "array", "items": {"type": "string", "maxLength": 64}, "maxItems": 50},
    },
}
_COMMON = {
    "name": {"type": "string", "minLength": 1, "maxLength": 200},
    "description": {"type": "string", "maxLength": 2000},
    "version": {"type": "string", "minLength": 1, "maxLength": 64},
    "capabilities": {"type": "object"},
    "defaultInputModes": {"type": "array", "items": {"type": "string"}},
    "defaultOutputModes": {"type": "array", "items": {"type": "string"}},
    "skills": {"type": "array", "items": _SKILL, "maxItems": 200},
}

SCHEMA_030: dict[str, Any] = {
    "type": "object",
    "required": ["name", "description", "url", "version", "protocolVersion", "capabilities", "defaultInputModes", "defaultOutputModes", "skills"],
    "properties": {**_COMMON, "url": {"type": "string", "maxLength": 2048}, "protocolVersion": {"const": "0.3.0"}},
}
SCHEMA_100: dict[str, Any] = {
    "type": "object",
    "required": ["name", "description", "version", "supportedInterfaces", "capabilities", "defaultInputModes", "defaultOutputModes", "skills"],
    "properties": {
        **_COMMON,
        "supportedInterfaces": {
            "type": "array",
            "minItems": 1,
            "maxItems": 10,
            "items": {
                "type": "object",
                "required": ["url", "protocolBinding", "protocolVersion"],
                "properties": {
                    "url": {"type": "string", "maxLength": 2048},
                    "protocolBinding": {"type": "string", "maxLength": 64},
                    "protocolVersion": {"type": "string", "maxLength": 16},
                },
            },
        },
    },
}


@dataclass(frozen=True)
class NormalizedAgent:
    """The fields of an Agent Card that the manifest records, whatever its protocol version."""

    name: str
    version: str
    protocol_version: str
    urls: tuple[str, ...]
    skill_ids: tuple[str, ...]


@dataclass(frozen=True)
class A2AAdapter:
    """Schema and field reader for one A2A protocol version."""

    protocol_version: str
    schema: Mapping[str, Any]
    extract: Callable[[Mapping[str, Any]], NormalizedAgent]


def _skill_ids(card: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(sorted(str(s["id"]) for s in card["skills"]))


def _extract_030(card: Mapping[str, Any]) -> NormalizedAgent:
    return NormalizedAgent(card["name"], card["version"], "0.3.0", (card["url"],), _skill_ids(card))


def _extract_100(card: Mapping[str, Any]) -> NormalizedAgent:
    return NormalizedAgent(card["name"], card["version"], "1.0", tuple(i["url"] for i in card["supportedInterfaces"]), _skill_ids(card))


BUILTIN_ADAPTERS = (
    A2AAdapter("0.3.0", SCHEMA_030, _extract_030),
    A2AAdapter("1.0", SCHEMA_100, _extract_100),
)


def detect_version(card: Mapping[str, Any]) -> str | None:
    """Return the card's protocol version: top-level ``protocolVersion``, else the first interface's."""
    top = card.get("protocolVersion")
    if isinstance(top, str):
        return top
    interfaces = card.get("supportedInterfaces")
    if isinstance(interfaces, list) and interfaces and isinstance(interfaces[0], dict):
        version = interfaces[0].get("protocolVersion")
        return version if isinstance(version, str) else None
    return None


class AdapterRegistry:
    """The adapters a deployment accepts."""

    def __init__(self, allowed_versions: Iterable[str], adapters: Iterable[A2AAdapter] = BUILTIN_ADAPTERS) -> None:
        """Create the registry. Only adapters whose version is in ``allowed_versions`` are active."""
        allowed = set(allowed_versions)
        self._adapters = {a.protocol_version: a for a in adapters if a.protocol_version in allowed}

    def register(self, adapter: A2AAdapter) -> None:
        """Add or replace the adapter for ``adapter.protocol_version``."""
        self._adapters[adapter.protocol_version] = adapter

    @property
    def versions(self) -> frozenset[str]:
        """Active protocol versions."""
        return frozenset(self._adapters)

    def adapter_for(self, card: Mapping[str, Any]) -> A2AAdapter | None:
        """Return the adapter for ``card``, or None if its version is unknown or not allowed."""
        version = detect_version(card)
        return self._adapters.get(version) if version else None
