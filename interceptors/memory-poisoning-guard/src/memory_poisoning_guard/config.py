"""Configuration for the memory poisoning guard, read from Lambda environment variables."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from strands_agentcore_shield.errors import SecurityConfigurationError

DEFAULT_NAMESPACE_TEMPLATE = "/tenants/{tenantId}/actors/{actorId}/"
DEFAULT_WRITE_TOOLS = ("memory-forensics___write_event",)


@dataclass(frozen=True)
class MemoryGuardConfig:
    """Validated settings.

    Attributes:
        baseline_table: DynamoDB table of per-actor baseline embeddings.
        rate_table: DynamoDB table for the sliding-window write counter.
        alert_topic_arn: SNS topic that receives DENY alerts.
        write_tools: Gateway tool names that write memory and are scored.
        namespace_template: Template of the namespace a caller may write to.
        tenant_claim: JWT claim that holds the tenant ID.
        rate_window_seconds: Sliding window length.
        rate_expected: Normal number of writes per window.
        saturation_distance: Cosine distance at which the semantic signal reaches 1.
        baseline_alpha: Weight of a new allowed write in the baseline (moving average).
        signal_floors: If true, a namespace violation or a clear hidden-instruction signal
            raises ``ALLOW`` to ``QUARANTINE``. Floors never lower a decision.
    """

    baseline_table: str
    rate_table: str
    alert_topic_arn: str
    write_tools: frozenset[str]
    namespace_template: str = DEFAULT_NAMESPACE_TEMPLATE
    tenant_claim: str = "tenant_id"
    rate_window_seconds: float = 60.0
    rate_expected: float = 5.0
    saturation_distance: float = 0.8
    baseline_alpha: float = 0.1
    signal_floors: bool = True

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> MemoryGuardConfig:
        """Build the config. Raises ``SecurityConfigurationError`` if a required value is missing or invalid."""
        missing = [k for k in ("BASELINE_TABLE", "RATE_TABLE", "ALERT_TOPIC_ARN") if not env.get(k, "").strip()]
        if missing:
            raise SecurityConfigurationError(f"missing configuration: {', '.join(missing)}")
        tools = frozenset(
            t.strip() for t in env.get("MEMORY_WRITE_TOOLS", ",".join(DEFAULT_WRITE_TOOLS)).split(",") if t.strip()
        )
        if not tools:
            raise SecurityConfigurationError("MEMORY_WRITE_TOOLS must name at least one tool")
        try:
            cfg = cls(
                baseline_table=env["BASELINE_TABLE"],
                rate_table=env["RATE_TABLE"],
                alert_topic_arn=env["ALERT_TOPIC_ARN"],
                write_tools=tools,
                namespace_template=env.get("NAMESPACE_TEMPLATE", DEFAULT_NAMESPACE_TEMPLATE),
                tenant_claim=env.get("TENANT_CLAIM", "tenant_id"),
                rate_window_seconds=float(env.get("WRITE_RATE_WINDOW_SECONDS", "60")),
                rate_expected=float(env.get("WRITE_RATE_EXPECTED", "5")),
                saturation_distance=float(env.get("SATURATION_DISTANCE", "0.8")),
                baseline_alpha=float(env.get("BASELINE_ALPHA", "0.1")),
                signal_floors=env.get("SIGNAL_FLOORS", "on").strip().lower() != "off",
            )
        except ValueError as exc:
            raise SecurityConfigurationError("a numeric setting is not a number") from exc
        if not (cfg.rate_window_seconds > 0 and cfg.rate_expected > 0 and 0 < cfg.saturation_distance <= 2 and 0 < cfg.baseline_alpha <= 1):
            raise SecurityConfigurationError("a numeric setting is out of range")
        return cfg
