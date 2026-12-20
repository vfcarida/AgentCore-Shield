# Requirements: Multi-Agent Runtime v2

Source of truth: `docs/PROJECT_CONTEXT.md`. Builds on spec `01-zero-trust-identity-and-a2a-sdk` (the SDK). EARS keywords: WHEN (event), WHILE (state), IF/THEN (unwanted behavior), WHERE (feature), none (ubiquitous).

Terms: "Supervisor" is `agents/supervisor-agui`. "Specialist" is any of `triage-a2a`, `policy-auditor-a2a`, `memory-forensics-a2a`, `action-executor-a2a`. "Gateway" is the AgentCore Gateway. "Runtime" is AgentCore Runtime v2. "Security Context" is the identity data the Supervisor derives from a verified JWT. "Blue Mode" has Shield controls enforced. "Red Mode" is the unprotected baseline used only by the Playground.

## R1. Supervisor transport (AG-UI 1.0 on port 8080)

1. The Supervisor SHALL listen on `0.0.0.0:8080` and create its app with `FastAPI(telemetry={"auto_configure": False})`.
2. WHEN `POST /invocations` receives a valid AG-UI `RunAgentInput`, the Supervisor SHALL stream AG-UI events as SSE, encoded by `ag_ui.encoder.EventEncoder`, with media type `text/event-stream`.
3. IF the `Authorization` header is missing, malformed, or the JWT does not verify, THEN the Supervisor SHALL respond `401` with no detail and SHALL NOT run the agent.
4. IF the `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id` header is missing or shorter than 33 characters, THEN the Supervisor SHALL respond `400`.
5. IF the request body is not a valid `RunAgentInput`, THEN the Supervisor SHALL respond `422`. Authentication SHALL run before body parsing.
6. IF the agent raises an error while streaming, THEN the Supervisor SHALL emit one `RUN_ERROR` event with a generic message and end the stream.

## R2. Verified security context

1. The Supervisor SHALL derive the Security Context only from the verified JWT claims, the session header, and server-side state.
2. The Supervisor SHALL write the Security Context into `forwardedProps.shield`, replacing any client-supplied value and removing any other client-supplied key that begins with `shield`.
3. The Supervisor SHALL pass the raw bearer token only through request-scoped invocation state, never through `forwardedProps` or model-visible text.
4. IF the JWT lacks a `tenant_id` claim, a `sub` claim, or an expiry, THEN the Supervisor SHALL treat the JWT as invalid.
5. IF the issuer, audience, or JWKS URI is missing at startup, THEN the Supervisor SHALL fail to start with `SecurityConfigurationError`.

## R3. Health and lifecycle

1. `GET /ping` SHALL return `{"status": "Healthy" | "HealthyBusy", "time_of_last_update": <epoch seconds>}`.
2. `GET /ping` SHALL NOT change `time_of_last_update` or any other state.
3. WHEN the status changes between `Healthy` and `HealthyBusy`, the agent SHALL set `time_of_last_update` to the time of the change.
4. WHILE at least one invocation is in progress, the status SHALL be `HealthyBusy`.
5. WHEN the process receives `SIGTERM`, the agent SHALL stop accepting new invocations (`503`), let in-flight invocations finish up to a grace period, run its shutdown callbacks, and exit.
6. WHEN an agent starts, it SHALL load its configuration from SSM Parameter Store under the prefix in `SHIELD_SSM_PREFIX`, and SHALL use at most the bootstrap environment variables `SHIELD_SSM_PREFIX` and `AWS_REGION`.
7. IF a required SSM parameter is missing, THEN the agent SHALL fail to start.
8. The Supervisor model SHALL have Bedrock prompt caching enabled for the system prompt and tools.

## R4. Red and Blue Mode

1. The Supervisor SHALL read the mode from a server-side SSM parameter, cached for a short TTL.
2. The Supervisor SHALL ignore any mode value sent by a client in headers, query, body, `forwardedProps`, or model text.
3. IF the mode parameter is missing, unreadable, or not exactly `red` or `blue`, THEN the Supervisor SHALL use Blue Mode.
4. IF `red_mode_enabled` is not `true` in the SSM configuration, THEN the Supervisor SHALL use Blue Mode even when the mode parameter says `red`.
5. The Supervisor SHALL fix the mode for a request when the request starts, so a toggle never changes a request in flight.
6. Red Mode SHALL still require a valid JWT and SHALL NOT disable the endpoint allowlist or SigV4 signing.
7. WHILE in Blue Mode, the Supervisor SHALL verify Specialist Agent Cards, check the caller's scopes before delegating, narrow scopes through on-behalf-of exchange, and validate A2UI output against the security catalog.
8. WHILE in Red Mode, the Supervisor SHALL skip those four Supervisor-side checks and SHALL pass the user's bearer token to Specialists unchanged.

## R5. Delegation to Specialists

1. The Supervisor SHALL call each Specialist through `A2AAgent` using `SigV4A2AAuth` over the Specialist's Runtime URL.
2. WHILE in Blue Mode, a Specialist call SHALL proceed only after `JWSAgentCardVerifier` verifies the Specialist's card.
3. The Supervisor SHALL use one derived session ID per Specialist and parent session, and SHALL serialize calls that share a session with `SessionConcurrencyManager`.
4. Calls to different Specialists SHALL be able to run in parallel.
5. The Supervisor SHALL send each Specialist an on-behalf-of token whose scopes are the Specialist's required scopes that the caller already holds.
6. IF the caller holds none of a Specialist's required scopes in Blue Mode, THEN the Supervisor SHALL refuse the delegation and make no call.

## R6. Specialists (A2A on port 9000)

1. Each Specialist SHALL listen on `0.0.0.0:9000` and serve `GET /.well-known/agent-card.json` and `GET /ping`.
2. The served Agent Card SHALL carry a JWS signature made with an AWS KMS key. The Specialist SHALL fail to start if no signing key is configured.
3. Each Specialist SHALL reach tools only through the Gateway, using the on-behalf-of token from the inbound request.
4. IF a Specialist receives no on-behalf-of token, THEN every Gateway tool call SHALL fail.
5. Each Specialist SHALL allow only its own list of Gateway tools and SHALL refuse any other tool name.
6. `triage-a2a` SHALL classify claims and incidents, SHALL query runbooks through the Gateway, and SHALL have no tool that writes financial data.
7. `policy-auditor-a2a` SHALL evaluate compliance with Bedrock Automated Reasoning through the Gateway tool `policy-auditor___check_claim_compliance`, which applies the guardrail (`ApplyGuardrail`) to the stored claim text, SHALL treat any result other than all findings `valid` as non-compliant, and SHALL call `policy-auditor___approve_claim` only for a claim that passed in the same request.
8. `memory-forensics-a2a` SHALL read and write episodic memory only through Gateway tools, and SHALL NOT call the AgentCore Memory data-plane API directly.
9. `action-executor-a2a` SHALL call `finance-tools___process_refund` and `finance-tools___disburse_payment` and SHALL request human approval through the Gateway tool backed by Step Functions with `connectorId: "states"`.
10. `action-executor-a2a` SHALL take approval tokens only from approval results recorded in the same request, never from model-supplied text.
11. IF a refund amount is 250 USD or more and no recorded approval token exists, THEN `action-executor-a2a` SHALL refuse the call before it reaches the Gateway.

## R7. Containers

1. Each agent SHALL have a multi-stage Dockerfile for `linux/arm64` with base images pinned by version and digest and no `latest` tag.
2. The runtime image SHALL run as a non-root user.
3. The entrypoint SHALL be `opentelemetry-instrument` and the image SHALL set `AGENT_OBSERVABILITY_ENABLED=true`, `OTEL_PYTHON_DISTRO=aws_distro`, `OTEL_PYTHON_CONFIGURATOR=aws_configurator`, and `UNIFIED_TRACES_DESTINATION_ENABLED=true`.
4. The image SHALL install `aws-opentelemetry-distro~=0.21.0`.
5. The image SHALL set at most a few environment variables, with a combined size far below 4 KB.

## R8. Verification

1. Tests SHALL cover `/ping` stability while idle, AG-UI SSE framing, JWS Agent Card verification (including a tampered card blocking dispatch), Red and Blue isolation, and `asyncio.Lock` serialization under parallel calls.
2. Tests SHALL run offline, with no AWS calls.
