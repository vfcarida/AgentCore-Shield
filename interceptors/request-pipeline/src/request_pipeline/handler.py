"""Lambda entrypoint: ``request_pipeline.handler.lambda_handler`` (the one Gateway REQUEST interceptor).

A gateway accepts at most two interceptor configurations (one REQUEST, one RESPONSE), so
the two REQUEST guards run in one Lambda, in this order:

1. ``SchemaPinGuard``: strict request parsing, unsafe-argument checks, tool-definition pin,
   and tenant binding. It is cheap and blocks the obvious cases first.
2. ``MemoryPoisoningGuard``: Titan embedding, DynamoDB write rate, and the
   allow, quarantine, or deny decision for memory writes.

Configure the pipeline with the environment variables of both guards.
"""

from __future__ import annotations

from typing import Any

from mcp_schema_pin_guard.handler import guard as schema_pin_guard
from memory_poisoning_guard.handler import guard as memory_guard

from strands_agentcore_shield.gateway_interceptor import run_request_chain

GUARDS = (schema_pin_guard, memory_guard)


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    """Handle a REQUEST interceptor invocation. Fails closed."""
    return run_request_chain(event, GUARDS)
