# AgentCore Shield SDK

`strands-agentcore-shield` is the library the agents and the Lambda functions of this repository share. It holds
the security checks that must be the same everywhere: signed Agent Cards, SigV4 calls to the Runtime, on-behalf-of
identity, memory namespaces and drift scoring, session control, the Gateway client, and the input checks that stop
SSRF.

The package is in `packages/strands-agentcore-shield`. It is part of the workspace and is not published to PyPI.
Install it from the repository with `uv sync`. Its version is `0.1.0`.

## What is exported

`from strands_agentcore_shield import ...` gives these 33 names. They are the stable surface. Modules such as
`gateway_client`, `safe_input`, `memory_client` and `runtime_support` are public too, but you import them from their
module (the [examples](examples.md) show how), and they may change faster.

| Area | Names | Reference |
|---|---|---|
| Agent cards and A2A | `JWSAgentCardSigner`, `JWSAgentCardVerifier`, `KmsES256Signer`, `LocalES256Signer`, `fetch_verified_card`, `public_key_from_kms`, `SigV4A2AAuth`, `build_runtime_url` | [a2a](reference/a2a.md) |
| Identity | `AgentCoreOBOClient`, `OBOConfig`, `OBOToken`, `narrow_scopes` | [identity](reference/identity.md) |
| Memory and drift | `is_within`, `resolve_namespace`, `Decision`, `MemoryWrite`, `TitanV2DriftScorer`, `WriteRateTracker` | [memory](reference/memory.md) |
| Sessions | `SessionConcurrencyManager`, `derive_session_id` | [sessions](reference/sessions.md) |
| UI | `DEFAULT_CATALOG`, `SecurityCatalog`, `ShieldA2UIStrandsAgent` | [ui](reference/ui.md) |
| Errors | `ShieldError`, `A2UIValidationError`, `AgentCardVerificationError`, `CredentialsUnavailableError`, `DriftScoringError`, `EndpointNotAllowedError`, `NamespaceError`, `OBOExchangeError`, `ScopeEscalationError`, `SecurityConfigurationError` | [errors](reference/errors.md) |

## Rules that hold across the SDK

- **Fail closed.** A check that cannot run refuses the request; it does not fall back to a default.
- **No default identity.** An issuer, an audience or a trusted key that is missing stops startup.
- **No secrets in logs.** Errors and log lines carry identifiers and error types, not tokens or request bodies.

The [examples](examples.md) show the common patterns and run offline. The deployed system is described in the
repository's `docs/ARCHITECTURE.md`.
