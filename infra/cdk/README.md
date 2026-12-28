# AgentCore Shield on AWS CDK

The CDK stack deploys the same controls as `infra/terraform`, from the same `control-library/` files. The steering rule `10-iac-parity-cdk-tf` says both stacks must produce the same deployed result, and a change to one needs the matching change in the other.

**Status.** The stack synthesizes and its tests pass. It has not been deployed to an AWS account. The policies it loads come from the same `control-library/` files that the AgentCore policy validator accepted in the Terraform sandbox run, and it carries every fix of that run ([docs/LIVE_RUN_2026-12.md](../../docs/LIVE_RUN_2026-12.md)); its own templates have not been deployed.

## Layout

One stack, `ShieldStack`, with one construct per Terraform module.

| Construct (`lib/`) | Terraform module | What it creates |
|---|---|---|
| `control-renderer.ts` | `control-renderer` | Not a resource. Renders `control-library/` with the rules of `renderer.py`: only `<<name>>` is replaced, one pass, and any unknown, unsafe, malformed or unresolved input fails. |
| `security-foundation.ts` | `security-foundation` | The data key and the ES256 signing key, the Cognito user pool, resource server and PKCE client, the budget and anomaly monitor, the alerts topic, the drift alarms and the dashboard. |
| `guardrails-ar.ts` | `guardrails-ar` | The Bedrock Guardrail and its numbered version, and the Automated Reasoning policy and version. |
| `memory-s3vectors.ts` | `memory-s3vectors` | The AgentCore Memory, its Gateway-only resource policy, the S3 Vectors bucket, index and bucket policy. |
| `identity-obo.ts` | `identity-obo` | The OAuth2 credential provider for on-behalf-of exchange and the workload identities. |
| `runtime-v2.ts` | `runtime-v2` | The Runtime agents, their execution roles, and vended log delivery. |
| `gateway-policy.ts` | `gateway-policy` | The policy engine, both Gateways, their roles and targets, the tool schema bucket, and one AgentCore policy per control-library statement. |
| `registry-obs.ts` | `registry-obs` | The Agent Registry, the persona roles and the publisher schedule. |
| `org-scps.ts` | `org-scps` | The optional MCP governance service control policy. |
| `lambdas.ts` | `lambdas` | The two Gateway interceptor Lambdas, their DynamoDB tables, the pin parameter and the optional ADOT layer. Off by default (`createLambdas`); see `docs/ADOT_LAMBDA.md`. |
| `lambda-function.ts` | `lambda-function` | Helper: one function with log group, role and the optional ADOT layer. Used by the three constructs below. |
| `hitl.ts` | `hitl` | Approvals table, approval state machine (rendered from the control library), register and callback Lambdas, JWT approval API, and an SNS topic of its own for the requests (`approverEmails`). Off by default (`createHitl`). Who may decide is the Cognito group `approvers`; see `docs/HITL_APPROVAL.md`. |
| `mcp-tools.ts` | `mcp-tools` | MCP tool Lambda and five tables; the stack adds one Gateway target per served schema. Needs `createHitl` (`createMcpTools`). |
| `registry-publisher.ts` | `registry-publisher` | Publisher Lambda, private manifest bucket, optional CloudFront policy (`createRegistryPublisher`, `registryManifestKid`). |
| `slo.ts` | `slo` | SLO dashboard and burn-rate alarms for the Gateway. On by default (`createSlo`); see `docs/SLO.md`. |

## Use it

```bash
pnpm install
cd infra/cdk
pnpm test                 # vitest: renderer, constructs, and parity checks
pnpm typecheck
pnpm exec cdk synth       # writes cdk.out/, no AWS access needed
pnpm exec cdk deploy -c shield='{"namePrefix":"shield","environment":"dev", ... }'
```

Settings come from the CDK context key `shield` (see `lib/config.ts` for every field and its default). The defaults are placeholders in the style of `infra/terraform/terraform.tfvars.example`: the Cognito callback URL, the interceptor Lambda ARNs and the vector writer role must be replaced before you deploy. Nothing in the settings is a secret. The OBO client secret is read from Secrets Manager by a dynamic reference and never enters the template.

## What differs from Terraform, and why

| Difference | Reason |
|---|---|
| Memory strategies are inline on the Memory. Terraform creates them one at a time with a 30 s delay. | The delay avoids concurrent-update errors that CloudFormation handles itself. |
| Nothing sets the S3 Vectors index mode to ENHANCED. Terraform runs the AWS CLI during apply. | CloudFormation has no property for it. `scripts/seed_s3_vectors.py` checks the mode and fixes it. |
| The token vault key is not set. | CloudFormation has no resource for it. Call `SetTokenVaultCMK` once. |
| `CUSTOM` memory strategies are refused. | Neither stack takes their model settings. |
| One stack, not nine. | Terraform has one root and one state. One stack keeps the cross references (Gateway ARN, Memory ARN, key) as plain references. |
| The tag `managed_by` is `cdk`. | It names the tool that manages the resource. |
| With the default profile, the Lambda log groups and the tool-schema bucket stay after `cdk destroy` (RETAIN). Terraform deletes them. | The L2 constructs default to RETAIN. The sandbox profile (`sandbox.context.example.json`, [docs/TEARDOWN.md](../../docs/TEARDOWN.md)) deletes them. |

## Parity checks

- `infra/terraform/verify_parity.py --stack cdk` finds every catalog artifact and parameter in these sources.
- `tests/gateway.test.ts` reads the policy names that the Terraform module test expects and requires the same names in the template.
- `tests/golden/ar-rule-ids.json` is the Automated Reasoning rule id mapping. `scripts/tests/test_cdk_parity.py` checks it against the Terraform formula.
- `tests/runtime-identity-registry.test.ts` reads `personas.json`, the file the Terraform module uses, and checks the persona roles against it.

CI runs `cdk synth`, the typecheck and these tests (job "CDK synth" in `.github/workflows/ci.yml`).
