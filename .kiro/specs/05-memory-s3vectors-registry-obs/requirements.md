# Requirements: Memory, S3 Vectors, Registry Governance, and Observability

Source of truth: `docs/PROJECT_CONTEXT.md`. Builds on specs 01 to 04. EARS keywords: WHEN (event), WHILE (state), IF/THEN (unwanted behavior), WHERE (feature), none (ubiquitous).

Terms: "Memory" is AgentCore Memory. "Memory Connector" is a Gateway target with connector `agentcore-memory`. "Index" is the Amazon S3 Vectors index. "Registry" is the AWS Agent Registry. "Persona" is one of Admin, Publisher, Curator, Consumer.

## R1. Episodic memory namespaces

1. The SDK SHALL configure the episodic strategy with `namespaceTemplates` and SHALL NOT send the deprecated `namespaces` field anywhere in a `CreateMemory` request.
2. The episodes template SHALL be `/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/` and the reflections template `/tenants/{tenantid}/actors/{actorId}/`.
3. Every template SHALL start and end with `/`, match the service pattern, have no empty or relative segments, and use variables only as whole segments.
4. Every variable SHALL be built in (`actorId`, `sessionId`, `memoryStrategyId`) or declared in `namespaceKeys`; custom keys SHALL match `[a-z][a-z0-9]*`.
5. IF the reflections template is not a prefix of the episodes template, or drops the tenant variable, THEN the SDK SHALL refuse the configuration.
6. The SDK SHALL declare `tenantid` in `namespaceKeys` with a lowercase regex validation, and SHALL pass the tenant on each event in `extractionConfig.namespaceVariables`.

## R2. Gateway-only memory writes

1. The SDK SHALL write events and retrieve records only through the Memory Connector on the Gateway, with the caller's bearer token.
2. The SDK SHALL accept only an https Gateway endpoint of the configured Region, and SHALL NOT create a `bedrock-agentcore` data-plane client.
3. IF a tenant, actor, session, role, or text value breaks the service pattern or a namespace rule, THEN the SDK SHALL refuse the write before sending it.
4. IF the Gateway answers with an error or no token is available, THEN the SDK SHALL raise an error.
5. `scripts/verify_direct_write_blocked.py` SHALL pass only WHEN a direct SDK `CreateEvent` returns `AccessDeniedException`, SHALL fail and delete the canary event WHEN the write succeeds, and SHALL report other errors as inconclusive.

## R3. S3 Vectors retrieval

1. The Index SHALL use data type `float32`, dimension 1024, distance `cosine`, and index mode `ENHANCED`.
2. IF an existing Index has another data type, dimension, or distance metric, THEN the SDK SHALL refuse it. IF its mode is not `ENHANCED`, THEN the SDK SHALL update it and check again.
3. Embeddings SHALL come from `amazon.titan-embed-text-v2:0` with 1024 dimensions.
4. Each vector SHALL carry filterable `tenantId`, `classification`, `docType`, `title`, and, for playbooks, `owaspId`; the chunk text SHALL be a non-filterable key.
5. IF a vector's total metadata exceeds 40 KB, its filterable metadata exceeds 40 KB, a filterable string exceeds 2 KB, or it has more than 50 keys, THEN the SDK SHALL refuse it before calling the service.
6. `PutVectors` batches SHALL hold at most 500 vectors and stay under 20 MiB.
7. Every query SHALL filter on the caller's tenant plus `global`, and SHALL drop any returned vector of another tenant.
8. The SDK SHALL record query latency and report p50 and p95 against the 100 to 300 ms band.
9. `scripts/seed_s3_vectors.py` SHALL index public OWASP playbooks for all 20 risks and synthetic per-tenant compliance runbooks, and SHALL print the latency summary.

## R4. Registry governance

1. `scripts/registry_governance.py` SHALL require `boto3 >= 1.42.87`.
2. The script SHALL provide least-privilege IAM policies for the four Personas, each with an explicit `Deny` for the other Personas' duties.
3. Only the Curator SHALL be allowed to change a record's status, only the Publisher to create and submit records, only the Admin to create registries, and the Consumer only discovery-plane reads.
4. The script SHALL create registries with an empty `autoApprovalRules` list, and SHALL refuse to publish to a registry with any auto-approval rule.
5. WHEN a Publisher publishes, the script SHALL create a DRAFT record and submit it; IF the service reports it as already APPROVED, THEN the script SHALL fail.
6. A Curator decision SHALL need a non-empty reason and a record in the right state (`PENDING_APPROVAL` for approve or reject, `APPROVED` for deprecate).

## R5. Trace propagation

1. Every hop (AG-UI to Supervisor, Supervisor to Specialist, Specialist and SDK clients to Gateway) SHALL carry W3C `traceparent` and `baggage` headers.
2. The entry point of each service SHALL put its verified Runtime session ID into baggage as `session.id` and onto the entry span, replacing any incoming `session.id`.
3. Baggage SHALL carry only the session ID.

## R6. Evaluations

1. CI SHALL run deterministic local gates with the rules of `Builtin.TrajectoryExactOrderMatch`, `Builtin.TrajectoryInOrderMatch`, and `Builtin.TrajectoryAnyOrderMatch`, without AWS calls or model tokens.
2. `cedar_decision_evaluator.py` SHALL score `DENY`, `ALLOW`, and `ABSENT` assertions against tool-call spans, and `pii_leak_evaluator.py` SHALL fail any session whose spans hold secrets or personal data, naming detector counts only.
3. Both evaluators SHALL follow the code-based evaluator contract (schema version `1.0` input; `label`, `value`, `explanation` or `errorCode`, `errorMessage` output) and SHALL NOT raise.
4. `batch_eval_runner.py` SHALL start one `StartBatchEvaluation` job per suite with the trajectory evaluators, the code evaluator IDs, and inline ground truth, wait for it, and fail unless every evaluator reaches the minimum score.

## R7. Transaction Search

1. `scripts/enable_transaction_search.py` SHALL set the Logs resource policy for X-Ray (scoped to the account), the trace segment destination `CloudWatchLogs`, and the `Default` indexing rule at 1%.
2. The script SHALL never set a sampling percentage above 1, SHALL change only what differs, and SHALL change nothing without `--apply`.

## R8. Verification

1. Unit tests SHALL validate `namespaceTemplates` syntax, S3 Vectors payload sizing, and deterministic trajectory scoring, with AWS calls replaced by `botocore.stub.Stubber` (which also checks request shapes against the API models) or stubs.
