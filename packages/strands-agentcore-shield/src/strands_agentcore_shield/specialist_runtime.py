"""Shared startup for the four A2A Specialist agents.

Needs the ``server`` and ``agents`` extras. Each Specialist describes itself with a
``SpecialistDefinition`` and calls ``run_specialist``. The Agent Card is always signed with
an AWS KMS key; there is no local-key path in production code.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import boto3
from a2a.types import AgentSkill
from fastapi import FastAPI
from strands import Agent
from strands.models.bedrock import BedrockModel, CacheConfig

from .a2a_card_jws import CardSigner, JWSAgentCardSigner, KmsES256Signer
from .a2a_server import build_specialist_app, current_obo_token
from .deferred_app import DeferredApp
from .errors import GatewayError, SecurityConfigurationError
from .gateway_client import GatewayClient, GatewayToolResult
from .runtime_support import (
    PingState,
    ShutdownCoordinator,
    bootstrap_from_env,
    configure_json_logging,
    create_server,
    load_ssm_config,
)
from .trace_context import ensure_genai_redaction

PORT = 9000
COMMON_REQUIRED = ("model_id", "gateway_url", "public_url", "card_kms_key_id", "card_kid")
MAX_ERROR_CHARS = 300


@dataclass
class ToolContext:
    """What a Specialist's tool builder receives."""

    gateway: GatewayClient
    values: Mapping[str, str]
    region: str
    aws_client: Callable[[str], Any]


@dataclass(frozen=True)
class SpecialistDefinition:
    """Static description of one Specialist."""

    name: str
    description: str
    version: str
    skills: list[AgentSkill]
    system_prompt: str
    gateway_tools: frozenset[str]
    build_tools: Callable[[ToolContext], list[Any]]
    extra_required: tuple[str, ...] = ()
    extra_optional: tuple[str, ...] = ()


def tool_text(result: GatewayToolResult) -> str:
    """Return the tool text, or raise ``GatewayError`` (with a short message) if it is an error."""
    if result.is_error:
        raise GatewayError(result.text[:MAX_ERROR_CHARS] or "tool reported an error")
    return result.text


def build_specialist(
    definition: SpecialistDefinition,
    values: Mapping[str, str],
    region: str,
    *,
    signer: CardSigner,
    aws_client: Callable[[str], Any],
    model: Any | None = None,
    http_client: Any | None = None,
    ping: PingState | None = None,
    shutdown: ShutdownCoordinator | None = None,
) -> tuple[FastAPI, GatewayClient]:
    """Create the Specialist app. Makes no network calls."""
    missing = [k for k in (*COMMON_REQUIRED, *definition.extra_required) if not values.get(k)]
    if missing:
        raise SecurityConfigurationError(f"missing configuration: {', '.join(sorted(missing))}")
    gateway = GatewayClient(
        values["gateway_url"],
        region,
        current_obo_token,
        definition.gateway_tools,
        http_client=http_client,
    )
    tools = definition.build_tools(ToolContext(gateway, values, region, aws_client))
    model = model or BedrockModel(
        model_id=values["model_id"], region_name=region, cache_config=CacheConfig(strategy="auto")
    )
    agent = Agent(
        model=model,
        system_prompt=definition.system_prompt,
        tools=tools,
        name=definition.name,
        description=definition.description,
    )
    app = build_specialist_app(
        agent=agent,
        public_url=values["public_url"],
        version=definition.version,
        skills=definition.skills,
        signer=JWSAgentCardSigner(signer),
        ping=ping or PingState(),
        shutdown=shutdown or ShutdownCoordinator(),
        on_shutdown=[gateway.aclose],
        port=PORT,
    )
    return app, gateway


def run_specialist(definition: SpecialistDefinition) -> None:
    """Load SSM configuration, build the Specialist, and serve it on ``0.0.0.0:9000``."""
    configure_json_logging()
    ensure_genai_redaction()  # before the Agent (and the Strands tracer) exists
    bootstrap = bootstrap_from_env()
    shutdown = ShutdownCoordinator()

    def build() -> Any:
        # Runs on the first request (DeferredApp): the SSM values may be written after the runtime exists.
        ssm = boto3.client("ssm", region_name=bootstrap.region)
        values = load_ssm_config(
            ssm,
            bootstrap.ssm_prefix,
            (*COMMON_REQUIRED, *definition.extra_required),
            definition.extra_optional,
        )
        kms = boto3.client("kms", region_name=bootstrap.region)
        signer = KmsES256Signer(kms, values["card_kms_key_id"], values["card_kid"])
        app, _ = build_specialist(
            definition,
            values,
            bootstrap.region,
            signer=signer,
            aws_client=lambda service: boto3.client(service, region_name=bootstrap.region),
            shutdown=shutdown,
        )
        return app

    # The AgentCore Runtime reaches the container on all interfaces.
    create_server(DeferredApp(build), "0.0.0.0", PORT, shutdown).run()  # nosec B104
