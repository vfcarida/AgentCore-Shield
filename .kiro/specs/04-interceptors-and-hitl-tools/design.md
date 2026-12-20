# Design: Gateway Interceptors and HITL Tools

## Facts checked against AWS documentation and the installed SDKs

| Item | Finding | Effect on this design |
|---|---|---|
| Interceptor payloads | MCP targets use `mcp.gatewayRequest.body` (parsed JSON), `mcp.gatewayResponse` for RESPONSE, and `isStreamingResponse` for streamed events. Headers come only with `passRequestHeaders: true`. | `gateway_interceptor.parse_event` follows this exactly. |
| Short-circuit | A REQUEST output with `transformedGatewayResponse` answers at once and skips the target. The RESPONSE interceptor still runs. | DENY and schema mismatch use a 403 short circuit. The scrubber handles 403 bodies. |
| Interceptor count | `interceptorConfigurations` allows 1 to 2 entries (`botocore` model). | One REQUEST Pipeline that chains both guards, plus one RESPONSE scrubber. |
| `failurePolicy: BLOCK` | Not a Gateway setting. The API model has no failure policy. An interceptor that errors or exceeds 30 s fails the request. | Fail-closed is implemented in the handlers: every exception becomes a block response. |
| Lambda targets | Arguments arrive as the event; the tool name is `context.client_context.custom["bedrockAgentCoreToolName"]` as `<target>___<tool>`. | One tools Lambda dispatches on that name. |
| Step Functions connector | `connectorId: "states"`, ten operations, `stateMachineArn` pinned on four. `SendTask*` accept any task token, and IAM cannot scope them. | The workflow target exposes only `StartExecution` and `DescribeExecution`. Task tokens never reach an agent. |
| Agent Registry | Discovery MCP endpoint `https://agent-registry.<region>.api.aws/registry/<id>/mcp`, SigV4 service `agent-registry`, tools `list_discoverable_registry_records` and `batch_get_discoverable_registry_record`. Records carry `descriptors.mcpServer.data` or `descriptors.a2aAgentCard.data` as JSON strings. | `registry_client.py` uses only these tools. |
| `_meta.kiroDistribution` | Not in AWS documentation. | Treated as a publisher-defined descriptor field. The check is exact (`"direct"`). |

## Layout

```
interceptors/
  memory-poisoning-guard/   src/memory_poisoning_guard/{config,stores,guard,handler}.py
  mcp-schema-pin-guard/     src/mcp_schema_pin_guard/{fingerprints,pins,schema_source,models,guard,handler,manifest_cli}.py
  response-pii-scrubber/    src/response_pii_scrubber/{patterns,scrubber,handler}.py
  request-pipeline/         src/request_pipeline/handler.py    (the deployed REQUEST interceptor)
tools/
  mcp-lambdas/              schemas/*.json (tool definitions), fixtures/rugpull-*.json, src/shield_mcp_lambdas/
  step-functions/           gateway-target.hitl-approval.json (the state machine is control-library/workflows/high-value-disbursement-hitl.asl.json), src/shield_hitl/
  registry-publisher/       src/registry_publisher/{registry_client,adapters,records,publisher,handler}.py
packages/strands-agentcore-shield/src/strands_agentcore_shield/
  gateway_interceptor.py    contract parsing, output builders, guard chain, caller identity, tenant binding
  safe_input.py             strict URL validation and shell metacharacter detection
  alerts.py                 SNS alert sink
```

## Shared interceptor core

- `run_request_chain(event, guards)` parses the event, runs each guard on the body left by the previous one, and returns either `transformedGatewayRequest` or a `transformedGatewayResponse` short circuit. Any exception returns HTTP 503 with JSON-RPC code `-32004`.
- `run_response_transform(event, transform)` does the same for RESPONSE events, with HTTP 502 on error.
- `identity_from_headers` reads `sub`, the tenant claim, and `scope` from the bearer token. It does not verify the signature: the Gateway's JWT authorizer has done so before interceptors run. It rejects a tenant that is not a safe path segment.
- `bind_identity` overwrites `tenantId` in the arguments. For connector `StartExecution`, it overwrites `tenantId` and `requesterSub` inside the JSON `input` string, because the state machine and the approval rules need them.

## Memory poisoning guard

```
tools/call memory-forensics___write_event {actorId, content, namespace?, metadata?}
  identity (token) -> validate actorId -> expected = /tenants/{tenant}/actors/{actor}/
  embed (Titan) -> baseline (DynamoDB) -> score_embedding (+ DynamoDB write rate)
  floors -> decision
  ALLOW       namespace = expected, baseline += alpha * (e - baseline)
  QUARANTINE  namespace = /quarantine/{tenant}/{actor}/, metadata.shield = {...}
  DENY        403 + SNS alert
```

- First write of an actor: the baseline is the write's own embedding, so the semantic signal is 0. Other signals still apply.
- `score_embedding` was added to the SDK so the guard embeds once and reuses the vector for the baseline update.
- Baseline item: `pk = tenant#actor`, `embedding` as 1024 little-endian float32 (4 KB).
- Write-rate table: `pk = tenant#actor`, `sk = <epoch ms>#<uuid>`, TTL. Count is a consistent query with `Select=COUNT`. Every attempt counts, including denied ones.
- Client metadata keys starting with `shield` are dropped, so a caller cannot forge a quarantine tag.

## Schema pin guard

- Fingerprint: SHA-256 of RFC 8785 JSON of `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `icons`. A changed description changes the hash, which is how MCPoison rug pulls are seen. MCP 2026-07-28 says annotations are untrusted, so an annotation-only change (for example `readOnlyHint`) is a change too.
- Definition rules (`definition_rules.py`, MCP 2026-07-28): `x-mcp-header` only on a direct property of `inputSchema`, a valid and unique HTTP token, on a string, integer or boolean, and never on a parameter or header whose name looks like a credential, personal data or the tenant. A definition that breaks a rule is refused when the pins are built and when it is called.
- Protocol revisions: the guard needs no protocol session. A stateless `tools/call` with `params._meta` (protocol version, capabilities) and the older session shape both work; `server/discover`, `tools/list` and `initialize` pass through. A `tools/call` with extra params, such as the `inputResponses` of a multi round-trip retry, is refused with 400.
- Live source: `ListGatewayTargets` and `GetGatewayTarget` (control plane), cached 30 s. Inline Lambda schemas are fingerprinted per tool; connector targets as a whole; other target types are refused.
- Pins: `{"version": 1, "tools": {...}, "targets": {...}}` in an SSM SecureString or a DynamoDB table, cached 60 s. `manifest_cli` builds them from the repository schemas and from live connector targets. A human reviews the diff before it is stored.
- Argument rules: URL-like keys and URL-shaped values go through `validate_safe_url`; OAuth metadata objects go through the `OAuthMetadata` model; command-like keys are refused; control characters and oversized strings are refused; depth and node count are limited.
- Order in the Pipeline: schema pin guard first (cheap, and it binds the tenant), then memory guard.

## Response scrubber

Detectors run in order: private key, AWS access key ID, AWS secret key (needs a key-name prefix to avoid false positives), AWS session token, Step Functions task token, bearer, JWT, SSN (with invalid-area exclusions), credit card (issuer prefix + length + Luhn). The scrubber walks every string, adds `result._meta.shield.redactions` to successful results only, and echoes status and headers only when given.

## Synthetic tools

- Tables: customers, orders, claims, issues, repo, and approvals (shared with the HITL workflow). Seed data has two tenants.
- Response envelope: `{"statusCode", "body": "<json>"}`, as AWS samples use for Gateway Lambda targets. To verify against a live Gateway.
- Approval Token check: `ApprovalStore.consume_token` looks up the SHA-256 in a GSI, checks tenant, subject, exact amount, status, expiry, and non-use, then sets `consumedAt` with a conditional update. Every failure gives the same `invalid_approval`.

## HITL workflow

```
agent -> hitl-approval___StartExecution {input: {subjectId, amountUsd, reason}}
         (Pipeline adds tenantId, requesterSub)
SFN:  ValidateInput -> CheckThreshold (>= 250) -> GenerateApprovalId (States.UUID)
      -> RequestHumanApproval (lambda:invoke.waitForTaskToken, Heartbeat 300 s, Timeout 3600 s)
         Payload {taskToken: $$.Task.Token, approvalRequestId, tenant, requester, subject, amount, reason}
      -> hitl_register stores the item (taskToken stays in DynamoDB) and notifies by SNS (no token)
human (A2UI approval card) -> API Gateway (JWT) -> hitl_callback
      GET pending | POST heartbeat | POST decision {decision, reason}
      decide: conditional update PENDING -> APPROVED/REJECTED (one winner)
      APPROVE -> SendTaskSuccess {approvalToken, approvedBy}   (token hash stored)
      REJECT  -> SendTaskFailure HitlRejected
SFN:  Approved {status, approvalRequestId, approvalToken} | Rejected | MarkExpired -> Expired
agent -> hitl-approval___DescribeExecution (ALL_DATA) -> reads approvalToken from the output
agent -> finance-tools___process_refund {..., hitlApprovalToken}
```

- Task Token: in the state machine only in the register payload; in DynamoDB only in the item, never in a GSI projection; returned only by `decide` and `task_token_for_heartbeat`, inside the callback Lambda.
- Approval Token: plaintext only in the task output (the execution output). An agent that can read it can use it only for the approved tenant, subject, and amount, once, within 15 minutes.
- `ApprovalStore.revert_decision` handles a transient `SendTaskSuccess` failure, so the human can retry.

## Registry publisher

- Every run lists all approved MCP and AGENT summaries, fetches full records in batches of 100, filters, validates, and builds a manifest sorted by record ID.
- The manifest has `contentSha256` over the canonical records. Unchanged content means no write.
- Fail-safe rules: minimum record count, maximum drop fraction against the live manifest, any registry error aborts, signing errors abort. Writes happen only after signing succeeds.
- The A2A `1.0` adapter (`supportedInterfaces`) is written from the A2A v1.0 specification and is unverified against live registry data.

## Limits and open points

- `failurePolicy: BLOCK` does not exist as a Gateway setting; fail-closed is in code (see the table).
- The action-executor agent (spec 02) calls `hitl-approval___request_approval` and `hitl-approval___check_approval`, which do not exist. With the connector, the tools are `hitl-approval___StartExecution` and `hitl-approval___DescribeExecution`, and the token is in the execution output. The agent now calls the connector names (done).
- `DescribeExecution` is not pinned by the connector. Scope the Gateway service role to executions of this state machine.
- Cedar `permit` statements are still missing for several tools (spec 02 task 14), and the Cedar `amountUsd < 250` compares whole numbers.
- The Lambda target response envelope, `_meta.kiroDistribution`, and the A2A 1.0 card shape need checking against live services.
