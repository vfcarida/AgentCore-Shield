# Requirements: Zero-Trust Identity and A2A SDK

Source of truth: `docs/PROJECT_CONTEXT.md`. EARS keywords: WHEN (event), WHILE (state), IF/THEN (unwanted behavior), WHERE (feature), none (ubiquitous).

Terms: "SDK" is the Python package `strands-agentcore-shield` (import name `strands_agentcore_shield`). "Runtime" is Amazon Bedrock AgentCore Runtime. "Caller" is the code that uses an SDK class.

## R1. SigV4 A2A authentication (`a2a_sigv4.py`)

1. The `SigV4A2AAuth` class SHALL be an `httpx.Auth` subclass with `requires_request_body` set to `True`.
2. WHEN `SigV4A2AAuth` signs a request, it SHALL include only the headers `host`, `content-type`, and `x-amzn-bedrock-agentcore-runtime-session-id` (when present), plus the headers SigV4 itself requires (`x-amz-date`, and `x-amz-security-token` for temporary credentials).
3. The SDK SHALL build Runtime URLs from the percent-encoded Runtime ARN with a trailing `/`.
4. IF the destination scheme is not `https`, THEN `SigV4A2AAuth` SHALL reject the request before signing.
5. IF the destination host is not on the configured endpoint allowlist, THEN `SigV4A2AAuth` SHALL reject the request before signing (CVE-2026-103958, ASI07).
6. IF the destination host is an IP literal in a loopback, private (RFC 1918, RFC 4193), link-local (including `169.254.169.254`), multicast, reserved, or unspecified range, THEN `SigV4A2AAuth` SHALL reject the request, even when the literal appears on the allowlist.
7. IF the destination URL contains userinfo, THEN `SigV4A2AAuth` SHALL reject the request.
8. IF no AWS credentials are available, THEN `SigV4A2AAuth` SHALL reject the request.
9. IF a response is a redirect, THEN `SigV4A2AAuth` SHALL raise an error instead of returning it.
10. The SDK SHALL provide a client factory that disables redirects, and a request hook that applies requirements 4 to 7 to every hop when a Caller enables redirects.

## R2. Signed Agent Cards (`a2a_card_jws.py`)

1. `JWSAgentCardSigner` SHALL canonicalize the Agent Card with JCS (RFC 8785), excluding the `signatures` member, and attach a JWS (RFC 7515) with `alg` `ES256` and a `kid`.
2. `JWSAgentCardSigner` SHALL support a local ES256 key and an AWS KMS asymmetric key (`ECC_NIST_P256`, `ECDSA_SHA_256`).
3. `JWSAgentCardVerifier` SHALL accept only `alg` `ES256` and only a `kid` present in its trusted key set.
4. IF a card has no signature, a malformed signature, an unknown `kid`, a non-ES256 `alg`, or a signature that does not verify, THEN `JWSAgentCardVerifier` SHALL raise `AgentCardVerificationError`.
5. IF any byte of the serialized card or any card field (including skill metadata) differs from what was signed, THEN `JWSAgentCardVerifier` SHALL raise `AgentCardVerificationError`.
6. IF raw card bytes contain duplicate object keys, non-finite numbers, or invalid UTF-8 or JSON, THEN `JWSAgentCardVerifier` SHALL raise `AgentCardVerificationError`.
7. WHEN the SDK fetches a card for an A2A call, it SHALL verify the card before returning it, so that no A2A RPC is dispatched on an unverified card.

## R3. Session concurrency (`session_lock.py`)

1. WHILE a shared-context call holds a session, `SessionConcurrencyManager` SHALL make other shared-context calls for the same session wait, so the Runtime never sees two concurrent operations on one session (HTTP 409, code `-32054`).
2. WHEN independent parallel branches need separate sessions, `SessionConcurrencyManager` SHALL derive a deterministic session ID with prefix `shield-sess-` and at least 33 characters from the parent session ID and a branch label.
3. The same inputs SHALL always derive the same session ID, and distinct inputs SHALL derive distinct session IDs.
4. IF a session ID passed to the Runtime is shorter than 33 characters or has unsupported characters, THEN `SessionConcurrencyManager` SHALL derive a valid ID from it instead of passing it through.
5. WHEN the last waiter for a session releases it, `SessionConcurrencyManager` SHALL free the lock entry.

## R4. On-behalf-of identity (`obo_identity.py`)

1. IF the IdP issuer or audience is missing, empty, or the issuer is not an `https` URL, THEN `AgentCoreOBOClient` SHALL raise `SecurityConfigurationError` at construction (CVE-2026-103956).
2. IF the allowed scope ceiling is empty, THEN `AgentCoreOBOClient` SHALL raise `SecurityConfigurationError` at construction.
3. WHEN exchanging a user JWT, `AgentCoreOBOClient` SHALL call `GetWorkloadAccessTokenForJWT` and then `GetResourceOauth2Token` with `oauth2Flow` `ON_BEHALF_OF_TOKEN_EXCHANGE` and the narrowed scopes.
4. The narrowed scopes SHALL be a non-empty subset of both the requested scopes and the allowed ceiling.
5. IF any requested scope is outside the ceiling, or no scope is requested, THEN `AgentCoreOBOClient` SHALL raise `ScopeEscalationError` and make no AWS call.
6. IF the user JWT `iss` or `aud` claim does not match the configuration, or the JWT is expired, THEN `AgentCoreOBOClient` SHALL reject it before any AWS call.
7. IF `GetResourceOauth2Token` returns no access token (for example, a consent URL), THEN `AgentCoreOBOClient` SHALL raise `OBOExchangeError`.
8. The SDK SHALL NOT include tokens in exception messages, `repr` output, or logs.

## R5. Memory namespaces (`memory_namespace.py`)

1. The SDK SHALL resolve namespace templates that start and end with `/`.
2. IF a template value is empty, contains `/`, `\`, whitespace, or control characters, equals `.` or `..`, or contains characters outside `A-Za-z0-9_.-`, THEN resolution SHALL raise `NamespaceError`.
3. Distinct value sets SHALL resolve to namespaces where neither is a prefix of the other.

## R6. A2UI adapter (`a2ui_strands_adapter.py`)

1. `ShieldA2UIStrandsAgent` SHALL wrap an inner AG-UI agent and pass its events through unchanged, except events it converts under requirement 2.
2. WHEN the inner agent emits a `CUSTOM` event named `shield.a2ui`, the adapter SHALL validate its A2UI envelopes and emit an `ACTIVITY_SNAPSHOT` event with `activityType` `a2ui-surface` and `replace` `true`.
3. The adapter SHALL accept only the envelopes `createSurface`, `updateComponents`, `updateDataModel`, and `deleteSurface`.
4. IF an envelope contains the key `theme`, `primaryColor`, or `themeprimaryColor` at any depth, THEN the adapter SHALL reject it.
5. IF a component type, property, parent-child relation, nesting depth, or component count is outside the registered security catalog, THEN the adapter SHALL reject the envelope.
6. The adapter SHALL accept data bindings only in the form `{"@path": "/pointer"}`.
7. WHEN a component binds a path, the adapter SHALL fill that path from the server-side data provider, and SHALL reject an LLM-supplied `updateDataModel` for a bound path.
8. IF a bound path has no server-side value, THEN the adapter SHALL reject the surface.
9. IF validation fails, THEN the adapter SHALL emit a `RUN_ERROR` event with a stable error code and no surface content, and stop the stream.

## R7. Memory poisoning scorer (`titan_drift.py`)

1. `TitanV2DriftScorer` SHALL embed text with `amazon.titan-embed-text-v2:0` at 1024 dimensions and compute cosine distance.
2. IF the embedding response is not a finite vector of 1024 floats, THEN the scorer SHALL raise `DriftScoringError`.
3. The scorer SHALL compute a composite score from 40% semantic drift, 25% hidden instruction and Unicode zero-width detection, 25% namespace violation, and 10% write-rate anomaly, each signal normalized to 0 to 1.
4. The scorer SHALL return `ALLOW` below 35, `QUARANTINE` from 35 to below 60, and `DENY` at 60 or above.
5. IF the Titan call fails, THEN the scorer SHALL raise `DriftScoringError` and the Caller SHALL deny the write.

## R8. Packaging

1. The SDK SHALL be named `strands-agentcore-shield`, require Python 3.12 or later, declare `Apache-2.0`, and ship a `py.typed` marker.
2. Public functions and classes SHALL have type hints and docstrings.

## R9. Property-based invariants (`red-team/pbt/`)

1. Invariant A: for any requested scopes and ceiling, scope narrowing SHALL either raise or return a non-empty subset of the ceiling.
2. Invariant B: for any two distinct tenant values, resolved namespaces SHALL differ and neither SHALL be a prefix of the other, and traversal values SHALL be rejected.
3. Invariant C: for any 1-bit mutation of a signed card's bytes that changes the canonical card, and for any field tamper, verification SHALL fail.
4. Each invariant SHALL run at least 1,000 generated cases.
