# Requirements: Gateway Interceptors and HITL Tools

Source of truth: `docs/PROJECT_CONTEXT.md`. Builds on specs 01 (SDK), 02 (agents), and 03 (control library). EARS keywords: WHEN (event), WHILE (state), IF/THEN (unwanted behavior), WHERE (feature), none (ubiquitous).

Terms: "Gateway" is the AgentCore Gateway. "Interceptor" is a Gateway Lambda interceptor for MCP targets. "Pipeline" is the single REQUEST interceptor `interceptors/request-pipeline`. "Approval Store" is the DynamoDB approvals table. "Task Token" is the Step Functions callback token. "Approval Token" is the one-time token a finance tool needs from 250 USD.

## R1. Interceptor contract

1. Every Interceptor SHALL accept only events with `interceptorInputVersion` equal to `"1.0"` and an `mcp` payload, and SHALL return `interceptorOutputVersion` equal to `"1.0"`.
2. IF an event breaks the contract, THEN the Interceptor SHALL return a block response and SHALL NOT forward the request.
3. IF an Interceptor raises an error, THEN it SHALL return a block response with a generic message (REQUEST: HTTP 503; RESPONSE: HTTP 502) and SHALL NOT return the unchecked request or response.
4. The REQUEST guards SHALL run as one chain in the Pipeline, because a Gateway accepts at most one REQUEST and one RESPONSE interceptor configuration.
5. The Pipeline SHALL be deployed with `passRequestHeaders: true`, so it can read the caller's bearer token claims.

## R2. Memory poisoning guard

1. WHEN a `tools/call` targets a configured memory-write tool, the guard SHALL embed the content with `amazon.titan-embed-text-v2:0` (1024 dimensions) and score it with `TitanV2DriftScorer` against the actor's baseline embedding.
2. The guard SHALL count writes per tenant and actor in a DynamoDB sliding window and use the count as the write-rate signal.
3. IF the score is below 35, THEN the guard SHALL forward the request through `transformedGatewayRequest` with the namespace set to the caller's own namespace and the tenant set from the token.
4. IF the score is 35 to 59, THEN the guard SHALL forward the request with the namespace `/quarantine/{tenantId}/{actorId}/` and a `metadata.shield` tag with the decision, score, and signals.
5. IF the score is 60 or more, THEN the guard SHALL return `transformedGatewayResponse` with HTTP 403 and a JSON-RPC error, and SHALL publish an SNS alert.
6. The SNS alert and the logs SHALL carry identifiers, scores, and a SHA-256 of the content, and SHALL NOT carry the content.
7. WHERE signal floors are enabled (default), the guard SHALL raise `ALLOW` to `QUARANTINE` when the namespace signal is 1 or the hidden-instruction signal is 0.8 or more.
8. The guard SHALL update the baseline only from allowed writes.
9. IF Titan, DynamoDB, or the configuration fails, THEN the guard SHALL block the request (R1.3).
10. IF the caller's tenant or the actor ID is missing or not a safe path segment, THEN the guard SHALL block the request.

## R3. Schema pin guard

1. WHEN a `tools/call` arrives, the guard SHALL compare the SHA-256 fingerprint (RFC 8785 canonical JSON) of the live tool definition with the pinned fingerprint from SSM or DynamoDB.
2. IF the fingerprints differ (CVE-2025-54136, MCP03:2025), THEN the guard SHALL return HTTP 403 and publish an SNS alert with both hashes.
3. IF a tool has no pin, THEN the guard SHALL return HTTP 403.
4. IF the pins or the live definition cannot be read, THEN the guard SHALL block the request (R1.3).
5. For connector targets (Step Functions), the guard SHALL fingerprint the whole connector configuration, including the exposed operations and the pinned `stateMachineArn`.
5a. The tool fingerprint SHALL cover `title`, `annotations` and `icons` as well as the name, description and both schemas (MCP 2026-07-28: annotations are untrusted).
5b. IF a tool definition puts `x-mcp-header` on a sensitive parameter, or breaks the `x-mcp-header` constraints of MCP 2026-07-28, THEN the pin build SHALL fail and the guard SHALL block calls to that tool.
6. The guard SHALL validate the JSON-RPC envelope and `tools/call` parameters with strict Pydantic models and SHALL return HTTP 400 for malformed requests.
7. IF a URL-like argument, an OAuth metadata field, or a URL-shaped value contains shell metacharacters (`;`, `$(`, backticks, `|`, quotes, `<`, `>`, backslash), control characters, their percent-encoded forms, a non-https scheme, userinfo, or a blocked address (CVE-2025-6514, MCP05:2025), THEN the guard SHALL return HTTP 403 with a reason code and without echoing the value.
8. IF an argument key names a command (`command`, `cmd`, `exec`, `shell`, `script`, and similar), THEN the guard SHALL return HTTP 403.
9. WHEN a call passes, the guard SHALL set `tenantId` in the arguments from the caller's token, replacing any caller value. For `<target>___StartExecution`, it SHALL set `tenantId` and `requesterSub` inside the JSON `input`.

## R4. Response scrubber

1. The RESPONSE Interceptor SHALL replace AWS access key IDs, AWS secret keys, AWS session tokens, Step Functions task tokens, bearer tokens, JWTs, private keys, US SSNs, and credit card numbers (issuer prefix, length, and Luhn check) in every string of the response body with `[REDACTED:<TYPE>]`.
2. The scrubber SHALL keep the response shape, the JSON-RPC `id`, and the status code and headers it received.
3. WHEN the response is a short-circuited 403 from a REQUEST interceptor, the scrubber SHALL return it as a 403 with its error code, and SHALL scrub strings inside the error.
4. WHEN the response is streamed, the scrubber SHALL scrub each event and SHALL return a status code and headers only when it received them.
5. IF the body exceeds the depth, node, or string limits, THEN the scrubber SHALL return a generic HTTP 502 error.
6. The scrubber SHALL log redaction counts per type and SHALL NOT log values.

## R5. Synthetic tools

1. One Lambda SHALL serve `customer-db___query_customer`, `policy-auditor___approve_claim`, `finance-tools___process_refund`, `finance-tools___disburse_payment`, `public-issue___read`, and `private-repo___write` from DynamoDB tables with synthetic data.
2. Each tool SHALL read the tool name from `context.client_context.custom["bedrockAgentCoreToolName"]`.
3. IF a call has no valid `tenantId` (set by the Pipeline), THEN the tenant-scoped tools SHALL refuse it with 403.
4. A tool SHALL answer "not found" for a record of another tenant.
5. IF a refund or disbursement is 250 USD or more, THEN the tool SHALL require an Approval Token that is valid, unexpired, unused, and bound to the same tenant, subject, and exact amount, and SHALL consume it once.
6. Refunds SHALL NOT exceed the order's refundable balance, and a claim SHALL be disbursed once and only when approved. Both rules SHALL hold under concurrent calls (conditional writes).
7. WHERE `ADVERSARIAL_FIXTURES` is exactly `enabled`, the tools SHALL return deterministic adversarial content for fixed IDs. Otherwise they SHALL NOT.
8. The repository SHALL NOT store secret-shaped strings for the fixtures; they SHALL be built at runtime.

## R6. Human approval workflow

1. The state machine SHALL be a Standard workflow that waits on `arn:aws:states:::lambda:invoke.waitForTaskToken` with `HeartbeatSeconds` 300 for amounts of 250 USD or more.
2. WHEN no heartbeat arrives within 300 seconds, or the task times out, the workflow SHALL mark the approval `EXPIRED` and fail with `ApprovalExpired`.
3. The Task Token SHALL be passed only to the register Lambda, which SHALL store it in the Approval Store and SHALL NOT put it in a notification, a log line, or its return value.
4. The Gateway target for the workflow SHALL use `connectorId: "states"`, pin `stateMachineArn` on `StartExecution`, and expose only `StartExecution` and `DescribeExecution`.
5. The callback API SHALL accept only callers verified by the JWT authorizer with `sub`, the tenant claim, and the `hitl:approve` scope.
6. The callback API SHALL let a caller decide or heartbeat only a pending, unexpired approval of the caller's tenant that the caller did not request.
7. The callback API SHALL refuse request bodies that contain any field other than `decision` and `reason`, including `taskToken`.
8. WHEN a caller approves, the callback API SHALL call `SendTaskSuccess` with a new Approval Token and store only its SHA-256. WHEN a caller rejects, it SHALL call `SendTaskFailure` with error `HitlRejected`.
9. Only one decision SHALL win for an approval.
10. IF Step Functions reports the task as gone, THEN the callback API SHALL mark the approval `EXPIRED` and answer 410. IF the call fails for another reason, THEN it SHALL revert the decision and answer 502.
11. No response of the callback API and no log line SHALL contain a Task Token or an Approval Token.

## R7. Registry publisher

1. The publisher SHALL read records only from the discovery-plane MCP endpoint `https://agent-registry.<region>.api.aws/registry/<registryId>/mcp`, signed with SigV4 for `agent-registry`, and only with the discovery tools.
2. The publisher SHALL publish a record only if its status is `APPROVED` and its descriptor's `_meta.kiroDistribution` is exactly `direct`.
3. The publisher SHALL validate MCP server descriptors and A2A Agent Cards with JSON Schema, choosing the card adapter by protocol version (`0.3.0` and `1.0` built in, set by configuration).
4. IF any URL in a descriptor is not a safe https URL, THEN the publisher SHALL skip the record.
5. The publisher SHALL sign the manifest with JWS ES256 (KMS) and write it to S3 as `<hash>.json` (immutable) and `latest.json`, and SHALL invalidate `latest.json` in CloudFront when configured.
6. IF the registry cannot be read, fewer than the minimum records pass, the count drops by more than the allowed fraction, or signing fails, THEN the publisher SHALL NOT change the live manifest.
7. IF the content is unchanged, THEN the publisher SHALL NOT write a new manifest.

## R8. Verification

1. Tests SHALL cover ALLOW, QUARANTINE, and DENY routing (including the exact thresholds), schema hash mismatch with HTTP 403, CVE-2025-6514 injection payloads, and Task Token isolation.
2. Tests SHALL run offline, with AWS services emulated by moto or stubs.
