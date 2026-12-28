# Design: Multi-Agent Runtime v2

## Facts checked against installed versions

| Item | Finding |
|---|---|
| `FastAPI(telemetry=...)` | Real parameter in FastAPI 0.165 (native OpenTelemetry config). `{"auto_configure": False}` is accepted. |
| Strands `A2AServer` / `A2AAgent` | Present in `strands-agents` 1.68. They pin `a2a-sdk<0.4`, so the wire protocol is A2A **0.3.0**. A2A v1.0 needs `a2a-sdk` 1.x, which Strands' A2A extra does not allow yet. |
| `ag-ui-strands` 1.0.4 | `StrandsAgent.run(input_data, *, invocation_state=...)` accepts trusted request state that stays out of the model context. It also ships A2UI support (`a2ui_tool`). |
| AG-UI `EventEncoder` | `encode(event)` returns `data: <json>\n\n`. |
| Bedrock Automated Reasoning | `ApplyGuardrail` returns `assessments[].automatedReasoningPolicy.findings[]` with one of `valid`, `invalid`, `satisfiable`, `impossible`, `translationAmbiguous`, `tooComplex`, `noTranslations`. |
| `BedrockModel` | Config has `cache_prompt`, `cache_config`, `cache_tools`. |
| `AgentCardSignature` (a2a 0.3) | `protected`, `signature`, `header`. This matches the SDK's JWS entries. |

## Layout

```
agents/
  supervisor-agui/        src/supervisor_agui/   Dockerfile  tests/
  triage-a2a/             src/triage_a2a/        Dockerfile  tests/
  policy-auditor-a2a/     src/policy_auditor_a2a/ ...
  memory-forensics-a2a/   src/memory_forensics_a2a/ ...
  action-executor-a2a/    src/action_executor_a2a/ ...
  tests/                  cross-agent static checks
packages/strands-agentcore-shield/src/strands_agentcore_shield/
  runtime_support.py      PingState, ShutdownCoordinator, SSM loader, ModeProvider, ShieldServer
  request_identity.py     JwtVerifier, SecurityContext, header checks
  gateway_client.py       Gateway MCP JSON-RPC client with allowlist
  a2a_client.py           VerifiedA2AAgent
  a2a_server.py           build_specialist_app, request-context middleware
```

Each agent is a uv workspace member with its own package name, so the five test suites import side by side. The shared parts live in the SDK behind extras: `server` (FastAPI, uvicorn, PyJWT), `agents` (Strands A2A, AG-UI). The SDK core stays light.

## SDK additions

### `PingState`
Holds `status` and `time_of_last_update`. `track()` is a context manager around each invocation. It counts active invocations, and writes `time_of_last_update` only when the status flips between `Healthy` and `HealthyBusy`. `snapshot()` is a pure read, used by `/ping`.

### `ShutdownCoordinator` and `ShieldServer`
`ShieldServer` subclasses `uvicorn.Server` and overrides `handle_exit`. On `SIGTERM` it marks the coordinator as draining, then calls uvicorn's own graceful shutdown (stop accepting, wait up to `timeout_graceful_shutdown`). The ASGI middleware answers `503` while draining. The FastAPI lifespan runs the shutdown callbacks (close HTTP clients).

### SSM loader
`load_ssm_config(client, prefix, required, optional)` paginates `get_parameters_by_path` with decryption, keeps only the named keys, and raises `SecurityConfigurationError` listing missing required keys. The only environment variables are `SHIELD_SSM_PREFIX` and `AWS_REGION`, far below the 4 KB limit.

### `ModeProvider`
Returns `blue` unless the SSM mode parameter is exactly `red` and `red_mode_enabled` is `true`. Any exception returns `blue`. Results are cached for a TTL. `acurrent()` runs the SSM call in a thread. The handler reads the mode once per request.

### `JwtVerifier`
PyJWT with `RS256` and `ES256` only, required claims `exp`, `iss`, `aud`, `sub`, plus a tenant claim. Keys come from an injectable resolver; the default uses the JWKS URI. Construction fails when issuer, audience, or JWKS is missing or not https. Failures raise `AuthenticationError` with no detail.

### `GatewayClient`
Posts JSON-RPC `tools/call` to the Gateway MCP URL. Constructor checks https, the Gateway host pattern for the region, and blocked IPs. Each call needs a bearer token from a provider (the on-behalf-of token), and a tool name from the agent's allowlist. Redirects are off. Assumption: the Gateway accepts `tools/call` without a prior `initialize` and answers in JSON.

### `VerifiedA2AAgent`
Subclass of Strands `A2AAgent`. `get_agent_card()` fetches the card bytes with the SigV4 client, verifies them with `JWSAgentCardVerifier`, and only then parses and caches the card. If verification fails, no message is sent.

### `build_specialist_app`
Builds an `A2AServer` with `serve_at_root=True`, takes its card, signs it (JWS, ES256, KMS), replaces the built-in card route with one that serves the signed card, adds `/ping`, and installs the middleware. The app uses `FastAPI(telemetry={"auto_configure": False})`.

The middleware (pure ASGI, so context variables propagate to handler tasks) does four things: returns `503` while draining, skips accounting for `/ping` and the card route, copies the `X-Amzn-Bedrock-AgentCore-Runtime-Custom-Shield-Obo-Token` header into a context variable, and wraps the request in `PingState.track()`. It also creates a per-request state dict used by the Specialists.

### `SigV4A2AAuth.headers_provider`
New optional callable. It returns extra headers (the derived session ID and the on-behalf-of token) that are added before signing. Only `host`, `content-type`, and the session header are signed, as before.

## Supervisor

```
POST /invocations
  1. draining?            -> 503
  2. Authorization        -> JwtVerifier        (401)
  3. session header       -> >= 33 chars        (400)
  4. body                 -> RunAgentInput      (422)
  5. mode = ModeProvider.acurrent()   (fixed for this request)
  6. SecurityContext -> forwardedProps.shield (public fields only)
                     -> invocation_state (adds bearer token)
  7. inner = blue ? ShieldA2UIStrandsAgent(strands_agent) : strands_agent
  8. StreamingResponse(EventEncoder), tracked by PingState
```

`forwardedProps` handling: copy the client's dict, delete every key that starts with `shield` (case-insensitive), then set `shield` to the verified context. A client-sent `mode` has no effect because the mode is never read from the request.

### Delegation
`Delegator.delegate(key, prompt)`:
1. Read the `SecurityContext` from a context variable. No context raises.
2. Blue: check the caller's scopes against the Specialist's required scopes (any of). Request an OBO token for the Specialist's scopes that the caller holds. Red: skip both and use the caller's bearer token.
3. Derive `sid = branch_session_id(parent_session, key)`. `async with serialized(sid)`: set the context variables read by `headers_provider`, then call the `A2AAgent`.

The four tools (`ask_triage`, `ask_policy_auditor`, `ask_memory_forensics`, `ask_action_executor`) are async functions, so Strands runs them in the event loop and context variables work.

| Specialist | Required scopes (any of) | Tool allowlist |
|---|---|---|
| triage | `triage:read` | `triage-tools___search_runbooks` |
| policy-auditor | `policy-audit:review` | `policy-auditor___check_claim_compliance`, `policy-auditor___approve_claim` |
| memory-forensics | `memory-forensics:read`, `memory-forensics:write` | `memory-forensics___query_events`, `___write_event`, `___list_quarantined` |
| action-executor | `finance:refund`, `finance:disburse` | `finance-tools___process_refund`, `finance-tools___disburse_payment`, `hitl-approval___StartExecution`, `hitl-approval___DescribeExecution` |

## Specialists

Each Specialist module: `config.py` (SSM keys), `tools.py` (async Strands tools over `GatewayClient`), `agent.py` (system prompt, `BedrockModel`), `main.py` (bootstrap, signer, app, server).

- **Card signing:** KMS key from SSM (`card_kms_key_id`, `card_kid`). No local key path exists in production code.
- **Policy auditor:** `check_claim_compliance` calls the Gateway tool `policy-auditor___check_claim_compliance` with the claim ID only. The tool (MCP tools Lambda) reads the stored claim text, calls `ApplyGuardrail` (`source=OUTPUT`), and records the verdict on the claim. Compliant only if there is at least one finding and all findings are `valid`. The agent records the claim ID in the request state and `approve_claim` requires that record; the tool also refuses an approval without a recorded COMPLIANT verdict. The agent has no AWS client and no Bedrock permission.
- **Action executor:** `request_approval` calls the connector action `hitl-approval___StartExecution` (workflow input `subjectId`, `amountUsd`, `reason`; the request interceptor adds `tenantId` and `requesterSub`) and returns the execution ARN as the approval request id. `check_approval` calls `hitl-approval___DescribeExecution`, and when the execution succeeded with status `APPROVED` it stores the token from the execution output in the request state. `disburse_payment` takes an `approval_request_id` too, from 250 USD. `process_refund` takes an `approval_request_id`, looks the token up, and sends it as `hitlApprovalToken`. A refund of 250 USD or more without a token is refused locally. The Cedar policy (`01-refund-abac.cedar`) still enforces the rule at the Gateway.
- **Memory forensics:** a static test forbids `create_event` and a direct `bedrock-agentcore` client in this package.

## Docker

```
FROM --platform=linux/arm64 ghcr.io/astral-sh/uv:<ver>@sha256:<digest> AS uv
FROM --platform=linux/arm64 python:<ver>-slim-bookworm@sha256:<digest> AS builder
  uv sync --frozen --no-dev --no-editable --package <name> --extra observability   (into /opt/venv)
FROM --platform=linux/arm64 python:<ver>-slim-bookworm@sha256:<digest>
  non-root user 10001, COPY /opt/venv, ENV x4, ENTRYPOINT opentelemetry-instrument python -m <module>
```

Build context is the repository root, so the workspace and `uv.lock` are available. Each agent declares an `observability` extra with `aws-opentelemetry-distro~=0.21.0`.

## Test design

- Every test runs offline. `agents/conftest.py` blocks outbound sockets to non-local addresses. Specialist tests use `OfflineModel`, so a test mistake cannot reach Bedrock. (An early test with a wrong tamper case did send one request to Bedrock before this guard existed. The request failed validation. The guard and `OfflineModel` came from that.)
- Supervisor tests run the app in-process with `httpx.ASGITransport` and fake AG-UI agents. Specialist tests run the real app, with the Runtime simulated by a small ASGI proxy that strips the invocation prefix, records requests, and can alter responses.
- `agents/tests` is excluded from the uv workspace (`exclude`), because it is not a package.

## Limits and open points

- A2A wire version is 0.3.0, not 1.0 (see the table).
- `ag-ui-strands` already has A2UI support. `ShieldA2UIStrandsAgent` stays as the enforcement layer (catalog, server-side binding) but the "middleware gap" it was written for may be closed.
- The Control Library has no `permit` for the tools new to this spec (`triage-tools___search_runbooks`, the `memory-forensics` write and list tools, and the `hitl-approval` tools). Default deny blocks them until those permits are added.
- No test calls Bedrock, the Gateway, SSM, or KMS. Live behavior is unverified.
