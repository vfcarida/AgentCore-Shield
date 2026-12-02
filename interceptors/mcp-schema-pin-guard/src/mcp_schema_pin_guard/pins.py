"""The pinned manifest: which fingerprint each tool (or connector target) must have."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

Sha256 = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]


class PinManifest(BaseModel):
    """Pinned fingerprints.

    ``tools`` maps ``<target>___<tool>`` to the fingerprint of a Lambda target's tool
    definition. ``targets`` maps a connector target name to the fingerprint of its
    configuration.
    """

    model_config = ConfigDict(extra="forbid", strict=True)

    version: Literal[1]
    tools: dict[str, Sha256]
    targets: dict[str, Sha256] = {}


def ssm_loader(ssm_client: Any, parameter_name: str) -> Callable[[], PinManifest]:
    """Load the manifest from one SSM parameter (JSON, ``SecureString`` allowed)."""

    def load() -> PinManifest:
        value = ssm_client.get_parameter(Name=parameter_name, WithDecryption=True)["Parameter"]["Value"]
        return PinManifest.model_validate(json.loads(value))

    return load


def dynamodb_loader(table: Any) -> Callable[[], PinManifest]:
    """Load the manifest from a DynamoDB table. Items: ``pk`` = ``tool#<name>`` or ``target#<name>``, ``sha256``."""

    def load() -> PinManifest:
        tools: dict[str, str] = {}
        targets: dict[str, str] = {}
        start: dict[str, Any] | None = None
        while True:
            page = table.scan(**({"ExclusiveStartKey": start} if start else {}), ConsistentRead=True)
            for item in page.get("Items", []):
                kind, _, name = str(item["pk"]).partition("#")
                (tools if kind == "tool" else targets if kind == "target" else {})[name] = item["sha256"]
            start = page.get("LastEvaluatedKey")
            if not start:
                break
        return PinManifest.model_validate({"version": 1, "tools": tools, "targets": targets})

    return load


class PinStore:
    """A cached view of the manifest. If a refresh fails, the error propagates (fail closed)."""

    def __init__(self, loader: Callable[[], PinManifest], ttl_seconds: float = 60.0, clock: Callable[[], float] = time.monotonic) -> None:
        """Create the store. ``loader`` fetches a fresh manifest."""
        self._loader, self._ttl, self._clock = loader, ttl_seconds, clock
        self._cached: PinManifest | None = None
        self._expires = 0.0

    def get(self) -> PinManifest:
        """Return the manifest, reloading when the cache has expired."""
        now = self._clock()
        if self._cached is None or now >= self._expires:
            self._cached = self._loader()
            self._expires = now + self._ttl
        return self._cached
