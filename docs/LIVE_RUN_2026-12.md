# First live deployment (sandbox, December 2026)

The first apply of the Terraform stack to an AWS account (`us-east-1`, sandbox profile, prefix `shbox`). This page lists
what the account rejected, what was changed in the repository because of it, and what is still open. It is a running
log; it ends when the stack is destroyed and `scripts/teardown_inventory.py` reports nothing left.

Images: the five agents built for `linux/arm64` and pushed to ECR, pinned by digest. Lambda packages from
`scripts/build_lambdas.py --arch arm64`. The account and the image digests are not recorded here.

## Rejected by the account, and fixed

| # | What failed | Cause | Change |
|---|---|---|---|
| L1 | Automated Reasoning policy: `Variable "refundAmountUsd" uses a type that is not defined` | The service accepts the type names `NUMBER`, `INT` and `BOOL`. `REAL` (and lowercase names) are refused; a probe of each name confirmed it. | `refund-compliance-rules.json` uses `NUMBER`; the SMT test maps it to a real. |
| L2 | Four A2A runtimes: `Authorization header can be specified in requestHeaderAllowlist only when runtime is set up with customJWTAuthorizer` | The default header allowlist included `Authorization` for IAM-authenticated runtimes. | Both stacks drop `Authorization` from the allowlist of a runtime whose inbound auth is not JWT. |
| L3 | Supervisor runtime `CREATE_FAILED`: `The runtime process exited unexpectedly` | The container read its SSM configuration at start, while the runtime was being created and before the configuration could exist (the specialist ARNs and each runtime's own URL only exist afterwards). The role was also denied `ssm:GetParametersByPath` on the path itself, because the policy named only `<path>/*`. | `DeferredApp` (SDK) serves `/ping` at once and builds the agent on the first other request, answering 503 until the configuration loads. Both stacks grant the read on the path and below. |
| L4 | Cost anomaly monitor: `Limit exceeded on dimensional spend monitor creation` | The account already has one; AWS allows one. | Configuration, as documented: `create_anomaly_monitor = false` with `existing_anomaly_monitor_arn`. |
| L5 | Memory strategy: `Episodic strategy namespace variables [tenantid] missing in namespaceKeys` | `UpdateMemory` checks a new strategy's template variables against the `namespaceKeys` of the same request, and `aws_bedrockagentcore_memory_strategy` sends none. A CLI call with both in one request succeeded. | With namespace keys, Terraform now declares the strategies inline on the `awscc` Memory, as CDK already did. |
| L6 | Gateways: `Access denied while calling GetPolicyEngine` and then `not authorized to perform bedrock-agentcore:AuthorizeAction on resource ...:gateway/<name>` | The Gateway roles had no permission on the policy engine, and `AuthorizeAction` is evaluated on the Gateway's own ARN. | Both stacks grant `GetPolicyEngine`, `AuthorizeAction` and `PartiallyAuthorizeActions` on the engine and on `gateway/<prefix>-*`. |
| L7 | Guardrail: `To use Automated Reasoning checks, your guardrail must have a cross-Region inference profile` | A guardrail with an Automated Reasoning policy needs a guardrail profile. | Both stacks set the cross-Region guardrail profile of the Region's geography (`us.guardrail.v1:0` in the US). |
| L8 | Gateways: `not authorized to perform kms:GenerateDataKey` on the data key | The roles' key permission had a `kms:ViaService` condition, and the Gateway encrypts its targets with the role's own credentials. | The condition is removed; the key is still the only resource. |

## Rejected by the policy engine, and fixed

The policy engine validates every statement with `FAIL_ON_ANY_FINDINGS` against a schema it builds from the Gateway's
tools. These failures show where the control library assumed more than the service accepts:

| Statement(s) | Message (shortened) | What it means | Change |
|---|---|---|---|
| Permits and the missing-tenant forbid that name `triage-tools___*` and `memory-forensics___*` | `unrecognized action` | Those two schemas are pin-only: no Gateway target serves them, so the actions do not exist. | Both stacks skip, at deploy time, a statement that names an action no target serves. The missing-tenant forbid lists only served tools. |
| `tenant-isolation-forbid-cross-tenant` | `attribute input in context for <action> not found`, with the hint `context has input && ..` | The statement covers every action, and some actions have no `input`. Second apply, with `context has input &&`: `unable to guarantee safety of access to tag "tenant_id"` (the validator accepts `getTag` only behind `hasTag` in an `&&`, not after `!hasTag ||`), and then `Overly Restrictive` for "Any Future Tools". | The forbid names the six served tenant-scoped tools, like the missing-tenant forbid, and tests the tag as `!(hasTag && getTag == tenantId)`. |
| The three refund statements | `expected Long but saw decimal` | `amountUsd` is a JSON `number` in the tool schema, so Cedar sees a `decimal`, and the statements compare it with `250`. | The amounts are Cedar decimals: `amountUsd.lessThan(decimal("250.0"))` and `greaterThanOrEqual`. |
| `disburse-permit-only-after-approval` | `output.claimId` is not declared (declared: `eventPrincipal`, `eventResource`, `input.claimId`, `input.tenantId`, `requestId`, `sessionId`) | Lambda targets without an output schema record only input fields; the correlation must use `input.claimId`. | The rule correlates on `input.claimId`. |
| `forbid-public-read-then-private-write` | `unexpected token ::` | A temporal predicate needs a field block, at least `{ eventResource: resource }`. | The predicate has `{ eventResource: resource }`. |
| `approve-claim-permit-records-response` | `Overly Permissive` | An unconditioned permit. The role permit already records the approval. | Removed. |
| `finance-disburse-forbid-without-scope`, `disburse-forbid-with-review-scope` | `Overly Restrictive` | With the only disburse permit (Dogwood) rejected, the engine sees a forbid that denies every request. | Both stacks create the Cedar statements after the Guardrails/Dogwood ones. |
| `mcp-input-forbid-prompt-injection` | `A forbid policy that invokes a guardrail must specify the actions it applies to` | The guardrail statement names every action; it must name the tools whose text it screens. | The forbid names `private-repo___write` and screens `context.input.content`. Guardrail files use `IGNORE_ALL_FINDINGS` (validator and both stacks allow it only under `guardrails/`). |
| `mcp-output-suppress-sensitive-information` | `policy effect must be permit or forbid, found suppressOutput` | Output effects need named actions and an output field the tool declares; the tools declare no output schema. | Removed. The response PII scrubber interceptor redacts output. |

The AWS guide adds two facts the design did not account for: a request to an engine that holds a temporal policy must
carry the header `x-amzn-bedrock-agentcore-policy-session-id`, and the default validation mode reports a single-action
guardrail forbid as overly restrictive, so AWS recommends `IGNORE_ALL_FINDINGS` for guardrail statements. The SDK's
`GatewayClient` now sends the header, with the value of the `session.id` baggage entry.

## Not done yet

- A second apply with the fixed statements.
- Runtime configuration in SSM, seed data, a Cognito user and token, and the live checks (Gateway calls, interceptor
  fail-closed, Cedar decisions, the policy-change alert, CloudTrail coverage).
- Destroy and the leftover inventory.
