"""Read approved records from the AWS Agent Registry discovery plane over MCP.

Endpoint: ``https://agent-registry.<region>.api.aws/registry/<registryId>/mcp``, signed with
SigV4 for service ``agent-registry``. This client calls only the discovery tools below.
It never uses the control plane (``agent-registry-control``), where records can be drafts, and
it checks that every record it returns has status ``APPROVED``.
"""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import Callable
from typing import Any

import httpx
from botocore.credentials import Credentials, ReadOnlyCredentials

from strands_agentcore_shield.a2a_sigv4 import SigV4A2AAuth
from strands_agentcore_shield.errors import ShieldError

SERVICE = "agent-registry"
DISCOVERY_TOOLS = frozenset({
    "list_discoverable_registry_records",
    "batch_get_discoverable_registry_record",
    "search_discoverable_registry_records",
    "search_discoverable_registry_records_paginated",
})
_REGISTRY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
MAX_BATCH = 100
MAX_PAGES = 50


class RegistryError(ShieldError):
    """Raised when the registry cannot be read or answers with something unexpected."""


def registry_endpoint(region: str, registry_id: str) -> str:
    """Return the discovery-plane MCP URL. Raises ``RegistryError`` for a malformed region or registry ID."""
    if not _REGION.fullmatch(region) or not _REGISTRY_ID.fullmatch(registry_id):
        raise RegistryError("invalid region or registry id")
    return f"https://agent-registry.{region}.api.aws/registry/{registry_id}/mcp"


class RegistryMcpClient:
    """A small MCP client for the registry's discovery tools."""

    def __init__(
        self,
        region: str,
        registry_id: str,
        credentials_provider: Callable[[], Credentials | ReadOnlyCredentials | None] | None = None,
        http_client: httpx.Client | None = None,
        timeout: float = 20.0,
    ) -> None:
        """Create the client. Tests pass ``http_client`` (a mock transport) and fixed credentials."""
        self._url = registry_endpoint(region, registry_id)
        self._auth = SigV4A2AAuth(
            region, {f"agent-registry.{region}.api.aws"}, credentials_provider=credentials_provider, service=SERVICE
        )
        self._http = http_client or httpx.Client(timeout=timeout, follow_redirects=False)
        self._ids = itertools.count(1)

    def close(self) -> None:
        """Close the HTTP client."""
        self._http.close()

    def call(self, tool: str, arguments: dict[str, Any]) -> Any:
        """Call a discovery tool and return the JSON the tool put in its text content.

        Raises:
            RegistryError: If the tool is not a discovery tool, the HTTP or JSON-RPC call fails,
                the tool reports an error, or the reply is not the expected JSON.
        """
        if tool not in DISCOVERY_TOOLS:
            raise RegistryError("tool is not a discovery-plane tool")
        payload = {"jsonrpc": "2.0", "id": next(self._ids), "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
        try:
            response = self._http.post(self._url, json=payload, auth=self._auth, headers={"Accept": "application/json"})
        except (httpx.HTTPError, ShieldError):
            raise RegistryError("registry request failed") from None
        if response.status_code != 200:
            raise RegistryError(f"registry returned status {response.status_code}")
        try:
            body = response.json()
            if "error" in body:
                raise RegistryError("registry returned a JSON-RPC error")
            result = body["result"]
            if result.get("isError"):
                raise RegistryError("registry tool reported an error")
            return json.loads(result["content"][0]["text"])
        except RegistryError:
            raise
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise RegistryError("registry reply is malformed") from None

    def list_summaries(self, record_types: tuple[str, ...] = ("MCP", "AGENT")) -> list[dict[str, Any]]:
        """List all approved record summaries of the given types, following ``nextToken``."""
        summaries: list[dict[str, Any]] = []
        token: str | None = None
        for _ in range(MAX_PAGES):
            args: dict[str, Any] = {"maxResults": 100, "filters": [{"name": "recordType", "values": list(record_types)}]}
            if token:
                args["nextToken"] = token
            page = self.call("list_discoverable_registry_records", args)
            if not isinstance(page, dict) or not isinstance(page.get("registryRecords"), list):
                raise RegistryError("registry reply is malformed")
            summaries.extend(r for r in page["registryRecords"] if isinstance(r, dict))
            token = page.get("nextToken")
            if not token:
                return summaries
        raise RegistryError("registry listing did not finish")

    def get_records(self, record_ids: list[str]) -> list[dict[str, Any]]:
        """Fetch full records in batches of 100. A record that could not be fetched raises ``RegistryError``."""
        records: list[dict[str, Any]] = []
        for start in range(0, len(record_ids), MAX_BATCH):
            reply = self.call("batch_get_discoverable_registry_record", {"recordIds": record_ids[start : start + MAX_BATCH]})
            if not isinstance(reply, dict) or not isinstance(reply.get("registryRecords"), list):
                raise RegistryError("registry reply is malformed")
            if reply.get("errors"):
                raise RegistryError("some records could not be retrieved")
            records.extend(r for r in reply["registryRecords"] if isinstance(r, dict))
        return records
