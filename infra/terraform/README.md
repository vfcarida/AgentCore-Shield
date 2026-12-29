# AgentCore Shield on Terraform

Terraform for the AgentCore Shield stack. Every control comes from `../../control-library/`
through `modules/control-renderer`, which replaces `<<param>>` tokens and nothing else (the same
rules as `control-library/renderer.py`; the outputs are byte-identical).

Requires Terraform >= 1.11 (write-only arguments), `hashicorp/aws >= 6.68.0`, and `hashicorp/awscc`.
Checked with Terraform 1.17.3, aws 6.75.0, awscc 1.112.0, time 0.14.2.

## Modules

| Module | Creates |
|---|---|
| `control-renderer` | No resources. Renders catalog artifacts and splits policy files into statements. |
| `security-foundation` | KMS data key and ES256 card-signing key, Cognito user pool (public PKCE client, resource server), budget, cost anomaly monitor and alerts. |
| `memory-s3vectors` | AgentCore Memory (with the `tenantid` namespace key), episodic and other strategies created one at a time with `time_sleep`, the gateway-only Memory resource policy, the S3 Vectors bucket, ENHANCED index, and bucket policy. |
| `gateway-policy` | MCP Gateway (Lambda tools, Step Functions connector) and HTTP Gateway (Runtime targets), policy engine in ENFORCE, one policy per control-library statement. |
| `guardrails-ar` | Bedrock Guardrail, Automated Reasoning policy and its version, pinned Guardrail version. |
| `runtime-v2` | AgentCore Runtimes (`platform_version = "V2"`, `max_lifetime = 28800`, PUBLIC or VPC), execution roles, vended log delivery with one shared resource policy. |
| `identity-obo` | OBO OAuth2 credential provider (write-only or EXTERNAL secret), workload identities, token vault CMK. |
| `registry-obs` | Agent Registry with manual approval, four persona roles, publisher schedule. |
| `org-scps` | Optional SCP for `aws:CalledViaAWSMCP` (management account only). |

## Where a provider is missing something

| Need | hashicorp/aws 6.75 | What this stack does |
|---|---|---|
| `definition.policy` (Guardrails `when guardrails`, Dogwood `when temporal`) | Only `definition.cedar` (#48648) | `awscc_bedrockagentcore_policy` |
| Memory custom namespace keys (`{tenantid}`) | No `namespace_keys` | `awscc_bedrockagentcore_memory` when keys are set; strategies stay on `aws_bedrockagentcore_memory_strategy` |
| Guardrail with an Automated Reasoning policy | No `automated_reasoning_policy_config` | `awscc_bedrock_guardrail` when AR is attached, `aws_bedrock_guardrail` otherwise |
| S3 Vectors index mode `ENHANCED` | Not modeled (awscc neither) | `aws s3vectors put-vector-bucket-default-index-mode` before the index is created (`set_index_mode_with_aws_cli`); `scripts/seed_s3_vectors.py` checks the mode |
| Memory connector `agentcore-memory` (`targetConfiguration.http.connector`) | Not modeled (no awscc target resource) | Not created. The HTTP Gateway and its role are ready for it. |

## Usage

```bash
cp terraform.tfvars.example terraform.tfvars   # placeholders only; no secrets
terraform init
terraform plan
```

Credentials come from the environment (SSO profile or a CI OIDC role).

For a stack you will destroy, start from `sandbox.tfvars.example` instead: no deletion protection, 7-day key windows,
and nothing that locks or probes. [docs/TEARDOWN.md](../../docs/TEARDOWN.md) has the destroy order and the leftovers.

## Checks

```bash
terraform fmt -check -recursive
terraform init -backend=false && terraform validate
terraform test                                  # root wiring, mock providers, no AWS access
(cd modules/<module> && terraform init -backend=false && terraform test)
terraform test -filter=tests/root                # one file, without the .tftest.hcl suffix
terraform test -verbose                           # print each plan or apply
# from the repository root: every module the way CI runs them, one shared provider cache (about 0.8 GB once),
# each module's .terraform deleted after its test, and a stop before a module when less than 2 GB is free
uv run python scripts/terraform_test.py [module ...]
uv run python infra/terraform/verify_parity.py  # from the repository root
```

CI runs the root tests and then each module's tests (`.github/workflows/ci.yml`, job "Terraform validate"). The Cedar checks in these tests look at the rendered statement shape only; the Cedar parser check is `scripts/kiro-hooks/validate_controls.py --all`.

## Lambda functions

`modules/lambdas` creates the two Gateway interceptors (`request-pipeline` and `response-pii-scrubber`) with their DynamoDB tables, the SSM parameter with the tool fingerprints, encrypted log groups and least-privilege roles. Build the packages first, then turn it on:

```bash
uv run python scripts/build_lambdas.py --arch arm64   # writes dist/lambdas/
terraform apply -var create_lambdas=true
```

`adot_layer_arn` adds the ADOT tracing layer; read [docs/ADOT_LAMBDA.md](../../docs/ADOT_LAMBDA.md) and measure the cold start first.

**More functions.** Three more groups are in the stack, each behind its own switch and each using the packages from `scripts/build_lambdas.py`:

| Switch | Module | Creates |
|---|---|---|
| `create_hitl` | `modules/hitl` | Approvals table, the approval state machine (rendered from `control-library/workflows/`), the register and callback Lambdas, and the JWT-protected approval API. Replaces `hitl_state_machine_arn`. Needs the scope `agentcore-shield/hitl:approve` and the Cognito group `approvers` (both created by `security-foundation`; the group is empty, put the approvers in it). Creates its own SNS topic for the requests unless you give `hitl_approval_topic_arn`; list the addresses in `approver_emails`. See [docs/HITL_APPROVAL.md](../../docs/HITL_APPROVAL.md). |
| `create_mcp_tools` | `modules/mcp-tools` | The tool Lambda and five DynamoDB tables, plus one Gateway target for each tool schema in `tools/mcp-lambdas/schemas/` that the Lambda serves. Needs `create_hitl`. `enable_adversarial_fixtures` is for a red-team stack only. |
| `create_registry_publisher` | `modules/registry-publisher` | The publisher Lambda, a private versioned manifest bucket, and the schedule in `registry-obs`. Needs `registry_manifest_kid`; `registry_cloudfront_distribution_id` is optional. |

`enable_demo_scopes = true` also issues the three scopes that the demo tools check (`public-issue:read`, `private-repo:write`, `customer-db:read`; finding F2). They are off by default, so a deployment grants them on purpose.

All of them take `adot_layer_arn`, `adot_sampling_ratio` and `lambda_architecture` like the interceptors. The ARN variables (`mcp_lambda_targets`, `hitl_state_machine_arn`, `registry_publisher_lambda_arn`) still work when you deploy these functions yourself.

The SLO dashboard and burn-rate alarms for the Gateway (`modules/slo`, on by default; `create_slo = false` to skip) are described in [docs/SLO.md](../../docs/SLO.md).

Daily drift detection (real resources against the state) is described in [docs/DRIFT_DETECTION.md](../../docs/DRIFT_DETECTION.md). It stays skipped until you configure a state backend and an AWS role.

`verify_parity.py` checks both stacks; `--stack terraform` checks this stack alone and `--stack cdk` checks `infra/cdk/`.
