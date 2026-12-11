"""The memory poisoning guard: score a memory write, then allow, quarantine, or deny it.

Decision from the composite score of ``TitanV2DriftScorer``:

* ``ALLOW``      below 35: the call continues, with the namespace forced to the caller's own.
* ``QUARANTINE`` 35 to 59: the namespace becomes ``/quarantine/<tenant>/<actor>/`` and the
  metadata is tagged.
* ``DENY``       60 or more: the call is answered with HTTP 403 and an SNS alert is sent.

Floors (on by default) only raise a decision: a namespace violation or a clear
hidden-instruction signal makes ``ALLOW`` into ``QUARANTINE``.
"""

from __future__ import annotations

import hashlib
import logging
import time
import uuid
from collections.abc import Callable
from typing import Any

from strands_agentcore_shield.errors import AuthenticationError, NamespaceError
from strands_agentcore_shield.gateway_interceptor import (
    CODE_DENIED,
    CODE_INVALID,
    Allow,
    Block,
    GuardResult,
    RequestContext,
    bind_identity,
    identity_from_headers,
)
from strands_agentcore_shield.memory_namespace import (
    quarantine_namespace,
    resolve_namespace,
    validate_value,
)
from strands_agentcore_shield.titan_drift import (
    MAX_INPUT_CHARS,
    Decision,
    DriftResult,
    MemoryWrite,
    TitanV2DriftScorer,
)

from .config import MemoryGuardConfig
from .stores import BaselineStore, SnsAlertSink

LOG = logging.getLogger("memory_poisoning_guard")
HIDDEN_INSTRUCTION_FLOOR = 0.8
RESERVED_METADATA_PREFIX = "shield"


def apply_floors(result: DriftResult) -> Decision:
    """Return the decision with floors applied. A floor can raise ALLOW to QUARANTINE, never lower."""
    floored = result.signals.namespace >= 1.0 or result.signals.hidden_instruction >= HIDDEN_INSTRUCTION_FLOOR
    if result.decision is Decision.ALLOW and floored:
        return Decision.QUARANTINE
    return result.decision


def _content_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _clean_metadata(raw: Any) -> dict[str, Any]:
    """Return the caller's metadata without keys in the reserved ``shield*`` space."""
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if not str(k).lower().startswith(RESERVED_METADATA_PREFIX)}


class MemoryPoisoningGuard:
    """REQUEST guard for memory-writing tool calls. Other calls pass through untouched."""

    def __init__(
        self,
        config: MemoryGuardConfig,
        scorer: TitanV2DriftScorer,
        baselines: BaselineStore,
        alerts: SnsAlertSink,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Create the guard. All collaborators are injected, so tests need no AWS."""
        self._cfg = config
        self._scorer = scorer
        self._baselines = baselines
        self._alerts = alerts
        self._clock = clock

    def __call__(self, ctx: RequestContext) -> GuardResult:
        """Decide for one request. Raises on scoring or storage failure, which the chain turns into a block."""
        body = ctx.body
        if body.get("method") != "tools/call":
            return Allow(body)
        params = body.get("params")
        if not isinstance(params, dict) or params.get("name") not in self._cfg.write_tools:
            return Allow(body)

        request_id = uuid.uuid4().hex
        tool = str(params["name"])
        arguments = params.get("arguments")
        try:
            identity = identity_from_headers(ctx.event.headers, self._cfg.tenant_claim)
        except AuthenticationError:
            return Block(403, CODE_DENIED, "Request blocked: caller identity could not be established.", {"requestId": request_id}, {"tool": tool, "request_id": request_id})
        invalid = Block(400, CODE_INVALID, "Request blocked: invalid memory write.", {"requestId": request_id}, {"tool": tool, "request_id": request_id})
        if not isinstance(arguments, dict):
            return invalid
        content = arguments.get("content")
        if not isinstance(content, str) or not content.strip() or len(content) > MAX_INPUT_CHARS:
            return invalid
        try:
            actor = validate_value("actorId", str(arguments.get("actorId", "")))
            expected_ns = resolve_namespace(self._cfg.namespace_template, {"tenantId": identity.tenant_id, "actorId": actor})
            quarantine_ns = quarantine_namespace(identity.tenant_id, actor)
        except NamespaceError:
            return invalid
        requested = arguments.get("namespace", expected_ns)
        requested_ns = requested if isinstance(requested, str) else ""

        embedding = self._scorer.embed(content)
        baseline = self._baselines.get(identity.tenant_id, actor)
        write = MemoryWrite(
            actor_id=f"{identity.tenant_id}#{actor}",
            content=content,
            namespace=requested_ns,
            expected_namespace=expected_ns,
        )
        result = self._scorer.score_embedding(write, embedding, baseline or embedding)
        decision = apply_floors(result) if self._cfg.signal_floors else result.decision
        log = {
            "decision": decision.value,
            "score": result.score,
            "tool": tool,
            "tenant_id": identity.tenant_id,
            "actor_id": actor,
            "content_sha256": _content_hash(content),
            "request_id": request_id,
        }
        signals = {
            "semantic": round(result.signals.semantic, 4),
            "hiddenInstruction": round(result.signals.hidden_instruction, 4),
            "namespace": round(result.signals.namespace, 4),
            "writeRate": round(result.signals.write_rate, 4),
        }

        if decision is Decision.DENY:
            self._alerts.publish(
                {
                    "event": "memory_write_denied",
                    "severity": "HIGH",
                    "requestId": request_id,
                    "tenantId": identity.tenant_id,
                    "actorId": actor,
                    "tool": tool,
                    "score": result.score,
                    "signals": signals,
                    "contentSha256": log["content_sha256"],
                    "ts": int(self._clock()),
                }
            )
            return Block(403, CODE_DENIED, "Request blocked by security policy.", {"decision": "DENY", "requestId": request_id}, log)

        args = bind_identity(tool, arguments, identity)
        metadata = _clean_metadata(arguments.get("metadata"))
        if decision is Decision.QUARANTINE:
            args["namespace"] = quarantine_ns
            metadata["shield"] = {
                "decision": "QUARANTINE",
                "score": result.score,
                "signals": signals,
                "requestedNamespaceSha256": hashlib.sha256(requested_ns.encode("utf-8")).hexdigest(),
                "requestId": request_id,
                "ts": int(self._clock()),
            }
            LOG.warning("write quarantined", extra={"event": "memory_write_quarantined", **log})
        else:
            args["namespace"] = expected_ns  # never the caller's value
            self._baselines.update(identity.tenant_id, actor, embedding, self._cfg.baseline_alpha)
        if metadata:
            args["metadata"] = metadata
        else:
            args.pop("metadata", None)
        return Allow({**body, "params": {**params, "arguments": args}})
