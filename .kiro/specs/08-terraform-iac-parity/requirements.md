# Requirements: Terraform IaC Parity
Source of truth: `docs/PROJECT_CONTEXT.md` section 4 and steering `10-iac-parity-cdk-tf`. Builds on specs 01 to 05 and 07. EARS keywords: WHEN (event), WHILE (state), IF/THEN (unwanted behavior), WHERE (feature), none (ubiquitous).
Terms: "Stack" is `infra/terraform/`. "Catalog" is `control-library/catalog.yaml`. "Renderer" is `modules/control-renderer`. "Statement" is one `@id`-annotated Cedar, Guardrails, or Dogwood policy in a control file.

## R1. Providers and layout
1. The Stack SHALL require Terraform >= 1.11, `hashicorp/aws >= 6.68.0`, and `hashicorp/awscc`, and SHALL commit a lock file with hashes for Linux, macOS, and Windows.
2. The Stack SHALL hold the modules `security-foundation`, `memory-s3vectors`, `gateway-policy`, `guardrails-ar`, `runtime-v2`, `identity-obo`, `registry-obs`, and `org-scps` under `modules/`, composed by the root module.
3. No variable, default, example file, or state SHALL contain a secret.

## R2. Controls from the control library only
1. The Stack SHALL read controls only from `../../control-library/` through the Renderer.
2. The Renderer SHALL replace only `<<param>>` tokens, in one pass, and SHALL leave `${aws:...}` IAM variables unchanged.
3. IF an artifact is unknown, a parameter is undeclared, a value is unsafe, a token is malformed or unresolved, or the Catalog params differ from the tokens a file uses, THEN the plan SHALL fail.
4. The Renderer output SHALL be byte-identical to `control-library/renderer.py` for the same parameters.
5. The Renderer SHALL split policy files into Statements (comments stripped, split on `;`) and name each policy after its `@id` with hyphens replaced by underscores; IF a name breaks `[A-Za-z][A-Za-z0-9_]{0,47}` or repeats, THEN the plan SHALL fail.

## R3. Policies
1. Statements of `definition.cedar` artifacts SHALL be created with `aws_bedrockagentcore_policy`; Statements of `definition.policy` artifacts SHALL be created with `awscc_bedrockagentcore_policy` (hashicorp/aws#48648).
2. Every policy SHALL use `FAIL_ON_ANY_FINDINGS` (`mcp-input-forbid-prompt-injection` only: `IGNORE_ALL_FINDINGS`); a statement for one action that no Gateway target serves SHALL NOT be created, and a statement for a list of actions SHALL keep only the actions that have a target and SHALL NOT be created when none does; awscc policies SHALL be `ACTIVE`; every Gateway SHALL use the policy engine in `ENFORCE` mode.

## R4. Gateways
1. MCP targets (Lambda tools, the Step Functions connector) SHALL attach only to the MCP Gateway (`protocol_type = "MCP"`); AgentCore Runtime targets SHALL attach only to the HTTP Gateway (no `protocol_type`).
2. Each Gateway SHALL have one REQUEST and one RESPONSE interceptor and a Cognito JWT authorizer with a non-empty client list.
3. The HITL target SHALL use connector `states`, pin the state machine ARN in `StartExecution`, and enable only `StartExecution` and `DescribeExecution`.
4. MCP sessions SHALL time out after 28800 seconds.

## R5. Memory and S3 Vectors
1. The Memory SHALL declare the `tenantid` namespace key with a lowercase pattern; strategies SHALL be `aws_bedrockagentcore_memory_strategy` resources created one at a time, each after the previous one plus a configurable `time_sleep`.
2. Namespace templates SHALL start and end with `/`; reflection templates SHALL be prefixes of episodes templates; at most 6 strategies.
3. The Memory SHALL carry the control-library gateway-only resource policy.
4. The vector bucket SHALL use SSE-KMS; the index SHALL be float32, 1024 dimensions, cosine, with the bucket default index mode set to ENHANCED before the index exists; vector reads and writes SHALL be limited to named roles.

## R6. Guardrails and Automated Reasoning
1. The Guardrail SHALL be built from `bedrock-guardrail-config.json`, and the Automated Reasoning policy from `refund-compliance-rules.json`.
2. The Guardrail SHALL reference an immutable Automated Reasoning policy version.
3. Rule ids SHALL be mapped to the service pattern `[A-Z][0-9A-Z]{11}` deterministically.
4. IF the Region does not offer Automated Reasoning checks, THEN the plan SHALL fail.

## R7. Runtimes
1. Every Runtime SHALL set `platform_version = "V2"` and `max_lifetime = 28800`.
2. Network mode SHALL be PUBLIC unless `private_vpc` is set.
3. IF an image is not pinned by digest or version tag, or uses `:latest`, THEN the plan SHALL fail.
4. Environment variables SHALL stay within 50 entries and 4096 characters; the module SHALL set `SHIELD_SSM_PREFIX` to the path the role may read.
5. Execution roles SHALL follow the AgentCore Runtime reference, deny `GetWorkloadAccessTokenForUserId`, and grant model, vector, OBO, and peer access only where configured.
6. Vended logs SHALL share one CloudWatch Logs resource policy; TRACES SHALL be delivered only for Memory and Gateway sources.

## R8. Identity
1. The OBO credential provider SHALL take its client secret only through write-only arguments read ephemerally from Secrets Manager, or through `client_secret_source = "EXTERNAL"`.
2. The default grant SHALL be `TOKEN_EXCHANGE` (RFC 8693); `JWT_AUTHORIZATION_GRANT` (RFC 7523) SHALL be selectable.
3. The token vault SHALL use the customer managed key.

## R9. Registry and SCP
1. The registry SHALL use IAM authorization and manual approval (no auto-approval rules).
2. The four persona policies SHALL equal `scripts/registry_governance.py`; IF one principal holds two personas, THEN the plan SHALL fail.
3. WHERE `enable_org_scps` is true, the Stack SHALL create the SCP from `org-mcp-governance-scp.json`.

## R10. Parity check
1. `infra/terraform/verify_parity.py` SHALL report, per stack, whether each Catalog artifact and parameter is mapped to the resource type its kind needs.
2. It SHALL check the steering invariants Terraform can show in code and the persona parity.
3. IF any gap exists in the checked stacks, THEN it SHALL exit 1.

## R11. Verification
1. `terraform fmt -check -recursive` and `terraform validate` SHALL pass.
2. `terraform test` (mock providers, no AWS access) SHALL pass for the root and every module.
