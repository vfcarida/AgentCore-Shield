# Design: Terraform IaC Parity

## 1. Checked facts
Every resource type and attribute was read from `terraform providers schema -json` (aws 6.75.0, awscc 1.112.0, time 0.14.2) and the provider docs; API limits from the botocore models (bedrock-agentcore-control, bedrock, agent-registry-control).

| Topic | Finding | Effect |
|---|---|---|
| `aws_bedrockagentcore_policy` | Only `definition.cedar`; no `enforcement_mode` | Guardrails/Dogwood via `awscc_bedrockagentcore_policy`, which has `definition.policy` and `enforcement_mode` |
| Policy enforcement | Per policy `ACTIVE`/`LOG_ONLY` (default ACTIVE); per Gateway `ENFORCE`/`LOG_ONLY` | `ENFORCE` on the Gateway, `ACTIVE` on awscc policies |
| Policy names | `[A-Za-z][A-Za-z0-9_]*`, at most 48 | Spec 03 said the `@id` is the name; `@id`s have hyphens, so they become underscores |
| Gateway `protocol_type` | Only `MCP`; omitted means HTTP targets; the service refuses HTTP targets on MCP Gateways | Two Gateways |
| Gateway interceptors | At most 2 configurations, `REQUEST` and `RESPONSE` | request-pipeline and response-pii-scrubber |
| Step Functions connector | `target_configuration.mcp.connector` with `enabled` and per-tool `configuration.parameter_values` | `StartExecution` pinned to the state machine; only two tools enabled |
| Memory connector | API has `targetConfiguration.http.connector`; aws 6.75 `http` has only `agentcore_runtime` and `passthrough`; awscc has no gateway target | Cannot be created by Terraform yet |
| `aws_bedrockagentcore_memory` | No namespace keys (only `indexed_key`) | `awscc_bedrockagentcore_memory` (has `namespace_keys`) when keys are configured |
| Memory, strategy, runtime names | `[a-zA-Z][a-zA-Z0-9_]{0,47}` | Hyphens in the prefix become underscores |
| S3 Vectors index mode | Neither provider models it | AWS CLI `put-vector-bucket-default-index-mode` before the index; the seed script checks `GetIndex` |
| S3 Vectors KMS | Service principal `indexing.s3vectors.amazonaws.com` needs `kms:Decrypt`; full key ARN required | Key policy statement with source and encryption-context conditions |
| `aws_bedrock_guardrail` | No `automated_reasoning_policy_config` | `awscc_bedrock_guardrail` when the AR policy is attached |
| AR rule ids | `[A-Z][0-9A-Z]{11}` | The control file's ids (`R1-not-above-order-total`) are invalid; mapped to `R` + 11 uppercase hex of SHA-256(id) |
| AR checks | Detect mode only; 7 Regions | The Supervisor must act on findings; Region precondition |
| Runtime | `platform_version` V1/V2 (V1 default); `lifecycle_configuration` is a list-of-object attribute; protocols HTTP, MCP, A2A, AGUI; max 50 env vars | V2, `max_lifetime = 28800`, AGUI/A2A |
| Runtime execution role | AWS recommends denying `GetWorkloadAccessTokenForUserId` when JWTs are available | Explicit deny |
| Vended logs | Runtimes: APPLICATION_LOGS; Memory and Gateways: APPLICATION_LOGS and TRACES | One shared resource policy; TRACES only for Memory/Gateways |
| OAuth2 provider | `client_id_wo`/`client_secret_wo` + version, or `client_secret_source = EXTERNAL`; OBO grants `TOKEN_EXCHANGE`, `JWT_AUTHORIZATION_GRANT` | Ephemeral Secrets Manager read for write-only; EXTERNAL mode |
| Token vault | `key_type` `CustomerManagedKey`/`ServiceManagedKey` | CMK |
| Agent Registry | `RegistryAuthorizerType` CUSTOM_JWT/AWS_IAM; empty `auto_approval_rules` means manual review | AWS_IAM, manual |
| `aws:CalledViaAWSMCP` | Documented global key with the MCP service principal | SCP as written |

## 2. Renderer
`split("<<", text)`: piece 0 is literal; each later piece that starts with `name>>` for a declared parameter of the artifact is replaced, otherwise `<<` is restored and the unresolved check fails. This is single-pass and never rescans values. `file()` does not interpolate, so `${aws:...}` stays unchanged. Checks are output preconditions. Policy statements are split from the raw text so that `for_each` keys are known at plan time; each statement is rendered separately. A one-off comparison rendered all 8 catalog artifacts with the same parameters in both renderers: identical bytes.

## 3. Wiring
```
security-foundation ──kms, cognito──▶ every module
gateway-policy ◀──memory_arn── memory-s3vectors ◀──http gateway arn + role── gateway-policy
runtime-v2 ◀── guardrail, vector index, OBO provider; ──runtime ARNs──▶ gateway-policy (HTTP targets)
runtime-v2 log delivery ◀── gateway and memory ARNs
```
Mutual references between modules have no resource-level cycle: roles and role policies are separate resources (for example the HTTP Gateway role policy reads the Memory ARN, the Memory resource policy reads the role ARN). The root `terraform test` applies the whole graph with mock providers.

## 4. Strategy chain
Six fixed slots (the service limit) call `memory-s3vectors/strategy-slot`. Slot *n* waits on `time_sleep` whose trigger is slot *n-1*'s strategy id, then creates its strategy. Empty slots create nothing and pass the dependency on. The Memory (awscc) ignores `memory_strategies`, which the separate resources manage.

## 5. Parity script
`verify_parity.py` reads the Catalog, finds `artifact_ids` lists in module code, checks that the module declares the resource type for the artifact's kind and that the root instantiates the module, and that every parameter appears in a `params` map. For CDK it looks for artifact ids and L1 construct names in `infra/cdk/**/*.ts` (names provisional). It also checks provider versions, Runtime V2 and 28800, no plain `client_secret`, no `:latest` image, and `personas.json` against `registry_governance.py`.

## 6. Deviations from the request
- `infra/cdk/` is empty, so there is no CDK baseline. The Terraform stack was built from the context, control library, and specs; `verify_parity.py` reports every CDK gap and exits 1 for `--stack both`.
- `aws_bedrockagentcore_memory` is used only when no namespace keys are set; the default (with `tenantid`) uses `awscc_bedrockagentcore_memory`.
- `aws_bedrock_guardrail` is used only when no Automated Reasoning policy is attached; the default uses `awscc_bedrock_guardrail`.
- The Memory connector target is not created (no provider support).
- ENHANCED index mode needs the AWS CLI during apply.
- The control library is unchanged; the AR rule id mapping lives in Terraform and must be copied by CDK.
- `max_lifetime = 28800` is set on the Runtime (`lifecycle_configuration`), the only Identity/session resource that exposes it; the Gateway MCP session timeout is also 28800.
- Lambdas, the state machine, ECR images, and the publisher Lambda are inputs (built by specs 02 and 04), not created here.

## 7. Risks and unverified points
- No `terraform plan` or `apply` against AWS was run (no credentials). Mock tests check wiring, validations, and invariants, not service acceptance.
- awscc Memory with externally managed strategies: `ignore_changes = [memory_strategies]` should keep plans quiet; check on a real apply.
- Policy creation order: every Gateway is in ENFORCE before its policies exist, so the first apply denies all calls until the policies are created (fail closed, by design).
- Cedar policies name the MCP Gateway only; the HTTP Gateway shares the engine, so its traffic (Runtime targets, Memory connector) is denied until permits are added (spec 05 task 11).
- Registry IAM action prefix `agent-registry` and the vended log delivery for Runtimes are taken from docs and botocore; not checked live.
