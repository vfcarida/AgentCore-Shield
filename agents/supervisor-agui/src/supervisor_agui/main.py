"""Supervisor entrypoint: ``python -m supervisor_agui.main`` (run under ``opentelemetry-instrument``)."""

from __future__ import annotations

from typing import Any

import boto3
import httpx
from a2a.client import ClientConfig
from strands.agent.a2a_agent import A2AAgent
from strands_agentcore_shield.a2a_card_jws import JWSAgentCardVerifier
from strands_agentcore_shield.a2a_client import VerifiedA2AAgent
from strands_agentcore_shield.a2a_sigv4 import SigV4A2AAuth, build_runtime_url, runtime_host
from strands_agentcore_shield.a2ui_strands_adapter import ShieldA2UIStrandsAgent
from strands_agentcore_shield.deferred_app import DeferredApp
from strands_agentcore_shield.obo_identity import AgentCoreOBOClient, OBOConfig
from strands_agentcore_shield.request_identity import JwksKeyResolver, JwtVerifier
from strands_agentcore_shield.runtime_support import (
    ModeProvider,
    ShutdownCoordinator,
    bootstrap_from_env,
    configure_json_logging,
    create_server,
    load_ssm_config,
)
from strands_agentcore_shield.session_lock import SessionConcurrencyManager
from strands_agentcore_shield.trace_context import ensure_genai_redaction

from .agent_factory import build_bedrock_model, build_strands_agent
from .app import SupervisorDeps, create_app
from .config import OPTIONAL_KEYS, REQUIRED_KEYS, SupervisorConfig
from .delegation import Delegator, build_delegation_tools, outbound_headers
from .verified_data import server_data

PORT = 8080
SPECIALIST_TIMEOUT_SECONDS = 300.0


def build_deps(cfg: SupervisorConfig, ssm_client: Any) -> SupervisorDeps:
    """Wire the Supervisor from a validated config. Makes no network calls."""
    key_resolver = JwksKeyResolver(cfg.jwks_uri)
    verifier = JwtVerifier(cfg.issuer, cfg.audience, key_resolver, tenant_claim=cfg.tenant_claim)

    auth = SigV4A2AAuth(cfg.region, {runtime_host(cfg.region)}, headers_provider=outbound_headers)
    http = auth.create_async_client(timeout=httpx.Timeout(SPECIALIST_TIMEOUT_SECONDS))
    card_verifier = JWSAgentCardVerifier(cfg.card_trusted_keys)
    urls = {key: build_runtime_url(arn, cfg.region) for key, arn in cfg.runtime_arns.items()}
    blue_agents = {
        key: VerifiedA2AAgent(url, verifier=card_verifier, http_client=http, name=key, trusted_hosts={runtime_host(cfg.region)}) for key, url in urls.items()
    }
    red_agents = {
        key: A2AAgent(url, name=key, client_config=ClientConfig(httpx_client=http)) for key, url in urls.items()
    }

    obo = AgentCoreOBOClient(
        OBOConfig(
            issuer=cfg.issuer,
            audience=cfg.audience,
            workload_name=cfg.obo_workload_name,
            credential_provider_name=cfg.obo_credential_provider,
            allowed_scopes=cfg.obo_allowed_scopes,
            grant_type=cfg.obo_grant_type,  # type: ignore[arg-type]
            resource_audiences=cfg.obo_resource_audiences,
        ),
        boto3.client("bedrock-agentcore", region_name=cfg.region),
    )
    delegator = Delegator(blue_agents, red_agents, SessionConcurrencyManager(namespace="supervisor"), obo)
    inner = build_strands_agent(build_bedrock_model(cfg.model_id, cfg.region), build_delegation_tools(delegator))

    modes = ModeProvider(
        fetch=lambda: ssm_client.get_parameter(Name=cfg.mode_parameter_name)["Parameter"]["Value"],
        red_mode_enabled=cfg.red_mode_enabled,
    )
    return SupervisorDeps(
        verifier=verifier,
        modes=modes,
        blue_agent=ShieldA2UIStrandsAgent(inner, server_data),
        red_agent=inner,
        on_shutdown=[http.aclose],
    )


def main() -> None:
    """Serve on ``0.0.0.0:8080``; load the SSM configuration and build the app on the first request."""
    configure_json_logging()
    ensure_genai_redaction()  # before the Agent (and the Strands tracer) exists
    bootstrap = bootstrap_from_env()
    shutdown = ShutdownCoordinator()

    def build() -> Any:
        # DeferredApp: the specialists' ARNs and the other values exist only after the runtimes are created.
        ssm = boto3.client("ssm", region_name=bootstrap.region)
        values = load_ssm_config(ssm, bootstrap.ssm_prefix, REQUIRED_KEYS, OPTIONAL_KEYS)
        cfg = SupervisorConfig.from_ssm(values, bootstrap.region)
        deps = build_deps(cfg, ssm)
        deps.shutdown = shutdown
        return create_app(deps)

    # The AgentCore Runtime reaches the container on all interfaces.
    server = create_server(DeferredApp(build), "0.0.0.0", PORT, shutdown)  # nosec B104
    server.run()


if __name__ == "__main__":
    main()
