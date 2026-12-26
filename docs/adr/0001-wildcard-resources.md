# ADR 0001: Wildcard actions and resources in IAM and resource policies

Status: Accepted (approved by the repository owner on 2026-12-12)
Date: 2026-12-04
Scope: `infra/terraform/` and the matching CDK stack, `infra/cdk/`

## Context

Steering rule `00-zero-trust-core` forbids `*` actions or resources without an ADR. Some AWS APIs
have no resource-level permissions, some statements are explicit denies where `*` is the safest
scope, and two control-library files (specs 03 and 05) already use wildcards. This ADR lists every
wildcard so it can be reviewed in one place.

## Decision

The following wildcards are allowed. Anything not listed here stays forbidden.

### Allow statements, required by the service

| Where | Statement | Why `*` |
|---|---|---|
| `modules/runtime-v2/iam.tf` | `ecr:GetAuthorizationToken` on `*` | The action has no resource-level permissions. Image pulls are scoped to the repository ARN. |
| `modules/runtime-v2/iam.tf` | `xray:PutTraceSegments`, `PutTelemetryRecords`, `GetSamplingRules`, `GetSamplingTargets` on `*` | X-Ray has no resource-level permissions for these actions. This matches the AgentCore Runtime execution role reference. |
| `modules/lambdas/main.tf`, `modules/lambda-function/main.tf`, `lib/lambdas.ts`, `lib/lambda-function.ts` | `xray:PutTraceSegments`, `xray:PutTelemetryRecords` on `*`, only when an ADOT layer is set | X-Ray has no resource-level permissions for these actions. |
| `modules/lambdas/main.tf`, `lib/lambdas.ts` | `bedrock-agentcore:ListGateways` on `*` (request interceptor) | The action has no resource-level permission. The Lambda lists Gateways to find its own by name; the other reads are scoped to `gateway/*` of this account and Region. |
| `modules/hitl/main.tf`, `lib/hitl.ts` | `states:SendTaskSuccess`, `SendTaskFailure`, `SendTaskHeartbeat` on `*` (callback Lambda) | These actions take a task token, not a resource ARN. The task token is only in the approvals table; the callback checks tenant, scope and not-the-requester before it calls them. |
| `modules/hitl/main.tf`, `lib/hitl.ts` | `logs:CreateLogDelivery`, `GetLogDelivery`, `UpdateLogDelivery`, `DeleteLogDelivery`, `ListLogDeliveries`, `PutResourcePolicy`, `DescribeResourcePolicies`, `DescribeLogGroups` on `*` (state machine role) | Step Functions log delivery has no resource-level permissions. The log level is ERROR and execution data is off. |
| `modules/runtime-v2/iam.tf` | `cloudwatch:PutMetricData` on `*` | No resource-level permissions. It is limited by the condition `cloudwatch:namespace = bedrock-agentcore`. |
| `modules/security-foundation/kms.tf` | Key policy `kms:*` for the account root on `*` | This is the standard KMS root statement. Without it the key can become unmanageable. Use of the key is still granted per role through IAM. In a key policy, `*` means "this key". |
| `modules/security-foundation/kms.tf` | Service statements on `*` (S3 Vectors indexing, CloudWatch Logs) | In a key policy `Resource` is the key itself. Each statement is narrowed by `aws:SourceAccount`, `aws:SourceArn`, or encryption-context conditions. |
| `modules/audit-trail/main.tf`, `lib/audit-trail.ts` | Key policy `kms:*` for the account root on `*`, and `kms:GenerateDataKey*`, `kms:DescribeKey` for `cloudtrail.amazonaws.com` on `*` | The standard KMS root statement, and the statement CloudTrail needs to encrypt its files. In a key policy `*` means this key. The CloudTrail statement is narrowed to one trail by `aws:SourceArn` and the encryption context. |
| `modules/canary/main.tf`, `lib/canary.ts` | `cloudwatch:PutMetricData` on `*` (canary role) | No resource-level permissions. It is limited by the condition `cloudwatch:namespace = CloudWatchSynthetics`. |
| `modules/gateway-policy/iam.tf`, `lib/gateway-policy.ts` | `bedrock:InvokeGuardrailChecks` on `*` (MCP Gateway role) | Added 2026-12-21 after the first live run, approved by the repository owner on 2026-12-24. Policy in AgentCore calls it to score the guardrail forbid; the AWS permission reference for guardrails in policies grants it on `*`. Only the MCP Gateway role has it. |
| `modules/registry-obs` | Admin persona allow on `arn:aws:agent-registry:<region>:<account>:*` | `CreateRegistry` has no registry ARN before the registry exists (spec 05, `registry_governance.persona_policy`). The scope is one account and one Region. |
| `control-library/iam-scp/memory-gateway-only-resource-policy.json` | `bedrock-agentcore:*` for the Gateway role on one Memory ARN | Spec 03 control. The resource is a single Memory, and the condition `aws:SourceArn` is the Gateway. |

### Deny statements

| Where | Statement | Why `*` |
|---|---|---|
| `modules/runtime-v2/iam.tf` | Deny `GetWorkloadAccessTokenForUserId` on `*` | A broad deny is stricter than a narrow one. AWS recommends denying this action when JWTs are available. |
| `modules/registry-obs` | Deny of other personas' duties on `*` | Separation of duties must hold for every registry. |
| `modules/gateway-policy/targets.tf` | Deny `s3:*` without TLS, principal `*` | The standard TLS-only bucket policy. |
| `modules/audit-trail/main.tf`, `lib/audit-trail.ts` | Deny `s3:*` without TLS, and deny `s3:BypassGovernanceRetention`, both with principal `*` | The TLS-only bucket policy. The second deny keeps anyone from deleting audit files before their retention date unless the principal is named in `bypass_principal_arns`. |
| `modules/canary/main.tf`, `lib/canary.ts` | Deny `s3:*` without TLS, principal `*` | The standard TLS-only bucket policy, for the canary artifacts. |
| `modules/memory-s3vectors/s3vectors.tf` | Deny vector reads and writes to principal `*` except the listed roles | This is how a bucket policy restricts access to named roles. |
| `control-library/iam-scp/org-mcp-governance-scp.json` | Deny `*` on `*` when called through an unapproved AWS MCP service | Spec 03 control. An SCP deny must cover every action to block a shadow MCP server. |
| `control-library/iam-scp/policy-mode-guard-scp.json` | Deny seven Gateway and policy-engine write actions on `*` to every principal but the admin | The deny must hold for every Gateway and engine in the accounts it is attached to, including ones created later. It only removes access. |

### Conditions (not resources)

The trust policies use `aws:SourceArn` with `arn:aws:bedrock-agentcore:<region>:<account>:gateway/*`
or `:*`, because the Gateway or Runtime ARN does not exist when its role is created. `aws:SourceAccount`
pins the account.

## Consequences

- Reviewers check new wildcards against this list. A new entry needs an update to this ADR.
- The CDK stack must use the same statements (steering `10-iac-parity-cdk-tf`).
- When a service adds resource-level permissions for one of these actions, narrow the statement
  and remove its row.
