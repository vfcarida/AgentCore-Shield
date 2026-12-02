"""Filter and validate registry records, and turn them into manifest entries.

A record is published only if all of these hold:

* its status is ``APPROVED`` (the discovery plane already returns only approved records,
  and this is checked again),
* its descriptor's ``_meta.kiroDistribution`` equals ``direct``,
* its descriptor passes the JSON Schema for its kind (and, for an Agent Card, the adapter for
  its protocol version), and every URL in it is a safe https URL.

The registry stores descriptors as publishers wrote them and does not verify what they point
at, so URLs are checked here, not trusted.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator

from strands_agentcore_shield.jcs import canonicalize
from strands_agentcore_shield.safe_input import UnsafeInputError, validate_safe_url

from .adapters import AdapterRegistry

DISTRIBUTION_KEY = "kiroDistribution"
DISTRIBUTION_VALUE = "direct"
MAX_DESCRIPTOR_CHARS = 500_000

MCP_SERVER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["name", "description", "version"],
    "properties": {
        "name": {"type": "string", "minLength": 3, "maxLength": 200, "pattern": r"^[A-Za-z0-9][A-Za-z0-9._/-]*$"},
        "description": {"type": "string", "maxLength": 2000},
        "version": {"type": "string", "pattern": r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$"},
        "remotes": {
            "type": "array",
            "maxItems": 10,
            "items": {
                "type": "object",
                "required": ["type", "url"],
                "properties": {"type": {"enum": ["streamable-http", "sse"]}, "url": {"type": "string", "maxLength": 2048}},
            },
        },
        "_meta": {"type": "object"},
    },
}
_MCP_VALIDATOR = Draft202012Validator(MCP_SERVER_SCHEMA)


class RecordRejected(ValueError):
    """A record was not published. ``code`` is a short reason that contains no descriptor content."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ManifestEntry:
    """What the manifest says about one published record."""

    record_id: str
    name: str
    record_type: str
    record_version: str
    descriptor_sha256: str
    urls: tuple[str, ...]
    protocol_version: str | None = None

    def as_json(self) -> dict[str, Any]:
        """Return the entry as a JSON-ready dict."""
        out: dict[str, Any] = {
            "recordId": self.record_id, "name": self.name, "recordType": self.record_type,
            "recordVersion": self.record_version, "descriptorSha256": self.descriptor_sha256, "urls": list(self.urls),
        }
        if self.protocol_version:
            out["protocolVersion"] = self.protocol_version
        return out


def _descriptor(record: Mapping[str, Any]) -> tuple[str, Any]:
    """Return ``(kind, parsed JSON)`` of the record's MCP server or A2A card descriptor."""
    descriptors = record.get("descriptors")
    if not isinstance(descriptors, dict):
        raise RecordRejected("no_descriptor")
    for kind in ("mcpServer", "a2aAgentCard"):
        part = descriptors.get(kind)
        if isinstance(part, dict) and isinstance(part.get("data"), str):
            data = part["data"]
            if len(data) > MAX_DESCRIPTOR_CHARS:
                raise RecordRejected("descriptor_too_large")
            try:
                return kind, json.loads(data)
            except ValueError:
                raise RecordRejected("descriptor_not_json") from None
    raise RecordRejected("no_supported_descriptor")


def find_meta(descriptor: Any) -> Mapping[str, Any]:
    """Return the descriptor's ``_meta`` object (top level, or inside ``server``), or an empty dict."""
    if isinstance(descriptor, dict):
        for holder in (descriptor, descriptor.get("server")):
            if isinstance(holder, dict) and isinstance(holder.get("_meta"), dict):
                return holder["_meta"]  # type: ignore[no-any-return]
    return {}


def _check_urls(urls: tuple[str, ...]) -> None:
    for url in urls:
        try:
            validate_safe_url(url)
        except UnsafeInputError:
            raise RecordRejected("unsafe_url") from None


def to_entry(record: Mapping[str, Any], adapters: AdapterRegistry) -> ManifestEntry:
    """Validate ``record`` and return its manifest entry.

    Raises:
        RecordRejected: With a reason code, if any rule fails.
    """
    if record.get("status") != "APPROVED":
        raise RecordRejected("not_approved")
    record_id, record_type = record.get("recordId"), record.get("recordType")
    if not isinstance(record_id, str) or not record_id or record_type not in ("MCP", "AGENT"):
        raise RecordRejected("unsupported_record")
    kind, descriptor = _descriptor(record)
    if find_meta(descriptor).get(DISTRIBUTION_KEY) != DISTRIBUTION_VALUE:
        raise RecordRejected("not_direct_distribution")
    digest = "sha256:" + hashlib.sha256(canonicalize(descriptor)).hexdigest()
    version = str(record.get("recordVersion", ""))

    if kind == "mcpServer":
        if record_type != "MCP" or not isinstance(descriptor, dict) or next(iter(_MCP_VALIDATOR.iter_errors(descriptor)), None):
            raise RecordRejected("schema_invalid")
        urls = tuple(r["url"] for r in descriptor.get("remotes", []))
        _check_urls(urls)
        return ManifestEntry(record_id, descriptor["name"], "MCP", version, digest, urls)

    if record_type != "AGENT" or not isinstance(descriptor, dict):
        raise RecordRejected("schema_invalid")
    adapter = adapters.adapter_for(descriptor)
    if adapter is None:
        raise RecordRejected("unsupported_protocol_version")
    if next(iter(Draft202012Validator(adapter.schema).iter_errors(descriptor)), None):
        raise RecordRejected("schema_invalid")
    agent = adapter.extract(descriptor)
    _check_urls(agent.urls)
    return ManifestEntry(record_id, agent.name, "AGENT", version, digest, agent.urls, agent.protocol_version)
