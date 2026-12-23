---
status: accepted
date: 2026-12-22
decision-makers: [repository owner]
consulted: [adversarial plan review, .evolution]
---

# ADR 0002: MCP sessions in GatewayClient

## Context and problem statement

On 2026-12-21 the deployed AgentCore MCP Gateway (supported versions 2025-03-26 and 2025-06-18) answered `tools/call`
without `Mcp-Session-Id` with HTTP 400 and JSON-RPC error -32600 ("Missing required Mcp-Session-Id header")
(`docs/LIVE_RUN_2026-12.md`, L16). `GatewayClient` sent no `initialize`, so every agent tool call would have failed.
MCP 2026-07-28 is stateless and has no session, so a client must work both ways.

## Considered options

1. Lazy session in `GatewayClient`, opened on the session error.
2. Always run `initialize` before the first call.
3. The official `mcp` Python SDK client (`streamablehttp_client`).
4. Configure the Gateway for 2026-07-28 only.

## Decision outcome

Chosen option: 1, combined with 2 after the first session error.

- `tools/call` is sent as before.
- On the session error (HTTP 400 with JSON-RPC -32600 naming `Mcp-Session-Id`), or on HTTP 404 for a session the
  client sent, the client runs `initialize` and `notifications/initialized`, keeps the session id, and retries once.
  The Gateway refuses the request before any interceptor or tool runs, so the retry repeats no side effect.
- After the first session error, the client opens the session before the first call of each new token.
- It sends `MCP-Protocol-Version` with the negotiated version on every request after initialization, as the 2025-06-18
  transport requires.

Option 2 alone would add two requests to every call against a stateless Gateway, and it changes the request count of
every existing test double. Option 3 brings its own HTTP stack, which would bypass the URL allow-list, the no-redirect
rule and the 1 MB reply cap that `GatewayClient` enforces. Option 4 is not available: the Gateway did not offer 2026-07-28.

### Consequences

- Sessions are per bearer token, because an on-behalf-of token differs per delegation. They are keyed by the token's
  SHA-256, never by the token itself, and kept in an LRU of 256 entries with a one-hour TTL, below the Gateway
  session timeout of 8 hours. Each key has its own `asyncio.Lock`, created in the running event loop.
- Cost: four requests for the first call ever against a session-requiring Gateway; three for the first call of each
  later token; one for every later call of a token.
- An SSE reply is read only if it holds exactly one event. Anything else is an error.
- The session code adds about 140 lines (159 added, 17 removed) to `gateway_client.py`. If it grows much past that, or the Gateway offers
  2026-07-28, revisit option 3 or 4.
- The red-team live runner has the same need. It uses its own synchronous client and the same contract fixture.

## Verification

- `packages/strands-agentcore-shield/tests/test_gateway_client_session.py` replays the recorded contract.
- `interceptors/request-pipeline/tests/test_request_pipeline.py::test_the_mcp_session_handshake_passes_both_guards_unchanged`.
- To be confirmed on the next sandbox run: one live agent tool call through the new client.
