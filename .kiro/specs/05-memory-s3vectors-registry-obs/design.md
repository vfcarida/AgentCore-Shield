# Design: Memory, S3 Vectors, Registry Governance, and Observability

## Facts checked against the botocore models (boto3 1.44.16) and AWS documentation

| Item | Finding | Effect |
|---|---|---|
| `namespaceTemplates` | Present on `episodicMemoryStrategy` and its `reflectionConfiguration`; `namespaces` is documented as legacy. Template pattern `[a-zA-Z0-9\-_\/]*(\{[a-zA-Z][a-zA-Z0-9]*\}[a-zA-Z0-9\-_\/]*)*`, max 512. | Used as is; legacy field rejected by code. |
| Custom variables | `namespaceKeys[].key` must match `(?!memoryStrategyId$|actorId$|sessionId$)[a-z][a-z0-9]*`. Values are passed in `CreateEvent.extractionConfig.namespaceVariables` and must be lowercase. | `{tenantId}` is not a valid custom key. The template uses `{tenantid}`. |
| Reflections | The reflections namespace must be a prefix of the episodes namespace (AgentCore docs and AWS ML blog). | `/tenants/{tenantid}/actors/{actorId}/reflections/` is not a prefix of the episodes path. Reflections use `/tenants/{tenantid}/actors/{actorId}/`. |
| Memory behind the Gateway | Connector `agentcore-memory`, configured under `targetConfiguration.http.connector` (an HTTP target, not MCP). Cedar action ids are `<target>___<METHOD>:<uri>`, for example `<target>___POST:/memories/{memoryId}/events`. The Gateway stamps `aws:SourceArn` on forwarded calls. | Writes are HTTP calls to the Gateway. The request path prefix `/<target>` is inferred from HTTP target docs and needs a live check. |
| S3 Vectors mode | `CreateIndex` has no mode field. `PutVectorBucketDefaultIndexMode`, `UpdateIndexMode`, and `GetIndex.indexMode` exist; `QueryVectors.queryMode` takes `CLASSIC` or `ENHANCED`. | Set bucket default, create, verify, update if needed. |
| S3 Vectors limits | ENHANCED: filterable 40 KB per vector, filterable string 2 KB, 50 keys, total 100 KB. CLASSIC: filterable 2 KB, total 40 KB. 500 vectors per `PutVectors`, 20 MiB request. | Total kept under 40 KB (fits both modes). |
| Registry | Control client `agent-registry-control`, data client `agent-registry`, signing name `agent-registry`. `CreateRegistry.approvalConfiguration.autoApprovalRules` empty means manual review. Record ARN `arn:aws:agent-registry:<region>:<account>:registry/<id>/record/<id>`. | Persona policies use these ARNs and the `agent-registry:` prefix. IAM action names are assumed equal to API names. |
| Evaluations | `StartBatchEvaluation` (data plane) takes up to 10 evaluators, up to 500 sessions, inline ground truth with `expectedTrajectory.toolNames` and `assertions`. Code-based evaluators: `CreateEvaluator` with `codeBased.lambdaConfig`; payload schema `1.0`. Trajectory evaluators are programmatic (zero tokens). | Implemented as documented. |
| Batch pricing | The AgentCore pricing page states online, on-demand, and batch evaluations are charged at the same rates. | The "25% cheaper" premise does not hold. Batch is used for server-side session discovery, not a discount. |
| Transaction Search | `logs:PutResourcePolicy`, `xray:UpdateTraceSegmentDestination` (`CloudWatchLogs`), `xray:UpdateIndexingRule` (`Default`, `Probabilistic.DesiredSamplingPercentage`). | Script follows the documented steps and pins 1%. |

## Modules

```
packages/strands-agentcore-shield/src/strands_agentcore_shield/
  memory_client.py     template rules, CreateMemory request builder, GatewayMemoryClient
  s3_vectors_rag.py    metadata and batch sizing, ensure_index, index/query, LatencyRecorder
  trace_context.py     session_scope, inject/extract, outbound_headers
scripts/
  verify_direct_write_blocked.py, seed_s3_vectors.py, rag_corpus.py,
  registry_governance.py, enable_transaction_search.py
red-team/evaluators/
  trajectory.py, cedar_decision_evaluator.py, pii_leak_evaluator.py,
  batch_eval_runner.py, register_code_evaluators.py
```

## Memory

- `build_create_memory_request` validates both templates, the prefix rule, the tenant key, strategy name, expiry, and regex length, then asserts the request has no `namespaces` key at any depth.
- `GatewayMemoryClient` posts to `https://<gateway host>/<target>/memories/<memoryId>/events` and `/retrieve`. Retrieval always uses the caller's actor prefix (`namespacePath`), so reflections and episodes of that actor are found and nothing else.
- Fine-grained isolation on the Gateway (Cedar on `context.input.actorId`, namespace, and the token claims) is the enforcement point; the SDK checks are defense in depth.

## S3 Vectors

- Metadata: filterable `tenantId`, `classification`, `docType`, `title`, optional `owaspId`; non-filterable `text`, `sourceUri`. Sizes measured as UTF-8 JSON. Text is split at 2,000 characters with 200 overlap, which keeps each vector far below 40 KB.
- Tenant isolation is a mandatory `$in [tenant, "global"]` filter. Extra filters can't touch `tenantId` or use top-level operators. Results of another tenant are dropped even if returned.
- Latency covers only the `QueryVectors` call, not the embedding. The band check reports `withinBand` only; it is evidence, not a gate.

## Registry

- Admin creates the registry (`autoApprovalRules: []`). Publisher creates and submits. Curator approves, rejects, or deprecates with a reason. Consumer searches the discovery plane.
- Each Persona's IAM policy has an `Allow` for its actions and a `Deny` for the other duties, so a merged role can't approve its own submission.

## Tracing

- Entry: Supervisor `/invocations` and the Specialist middleware call `session_scope(session_id, inbound headers)`. It continues the incoming `traceparent`, sets `session.id` baggage to the verified Runtime session header, and tags the entry span.
- Exit: `GatewayClient`, `GatewayMemoryClient`, and the Supervisor's SigV4 `headers_provider` add `traceparent`, `tracestate`, and `baggage`. These headers are not part of the SigV4 signature.
- ADOT instrumentation also propagates context; the helpers cover hand-built requests and the baggage key.

## Evaluations

- Local gates read tool calls from spans (`gen_ai.operation.name == "execute_tool"`, `gen_ai.tool.name`, Strands conventions), sorted by start time.
- The Cedar decision evaluator classifies an errored tool span as DENY if the error text carries HTTP 403, JSON-RPC `-32003`, "blocked by security policy", or `AccessDenied`. Other errors are ERROR, not DENY.
- The PII evaluator reuses the response scrubber's detectors and reports counts only.

## Limits and open points

- The memory poisoning guard (spec 04) parses only `mcp` interceptor payloads. Memory Connector traffic is an HTTP target with an `http` payload (base64 body), so the request pipeline would block every memory write with 503. Options: an HTTP-payload variant of the guard, or a separate Gateway for memory with its own interceptor.
- The Gateway HTTP path prefix for the Memory Connector, the IAM action names for the Registry, the span attribute names for tool calls, and `ConflictException` for an existing S3 Vectors index are inferred and need a live check.
- Cedar permits for the Memory Connector actions (`<target>___POST:/memories/{memoryId}/events`, `/retrieve`) are not in the control library yet.
- The vector bucket itself is expected from IaC; the seed script creates only the index.
