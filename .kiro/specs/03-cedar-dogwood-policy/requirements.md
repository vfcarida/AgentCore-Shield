# Requirements: Cedar and Dogwood Policy Control Library

Source of truth: `docs/PROJECT_CONTEXT.md`. EARS keywords: WHEN (event), WHILE (state), IF/THEN (unwanted behavior), WHERE (feature), none (ubiquitous).

Terms: "Control Library" is the `control-library/` directory. "Renderer" is `control-library/renderer.py`. "Validator" is `scripts/kiro-hooks/validate_controls.py`. "Catalog" is `control-library/catalog.yaml`. "Gateway" is the AgentCore Gateway identified by `<<gateway_arn>>`.

## R1. Catalog

1. The Catalog SHALL declare every artifact in the Control Library with its file path, API target, required `<<param>>` tokens, mapped OWASP IDs, and validation mode.
2. The Catalog SHALL use `definition.cedar` as the API target for files in `control-library/cedar/` and `definition.policy` for files in `control-library/guardrails/` and `control-library/dogwood/` that contain policy statements.
3. The Catalog SHALL set the validation mode to `FAIL_ON_ANY_FINDINGS` for every artifact whose API target is `definition.cedar` or `definition.policy`, except the artifact in `control-library/guardrails/` whose only statement is `mcp-input-forbid-prompt-injection`, which SHALL use `IGNORE_ALL_FINDINGS`.
4. The Catalog SHALL declare every `<<param>>` token with a description.

## R2. Refund ABAC (`cedar/01-refund-abac.cedar`)

1. The refund policy SHALL permit `AgentCore::OAuthUser` to invoke `AgentCore::Action::"finance-tools___process_refund"` on `AgentCore::Gateway::"<<gateway_arn>>"` only WHEN the principal has a `scope` tag matching `*finance:refund*` and `context.input.amountUsd` is less than 250.
2. IF `context.input.amountUsd` is 250 or more and `context.input` has no `hitlApprovalToken`, THEN the refund policy SHALL forbid the action.
3. IF `context.input.amountUsd` is missing or not evaluable, THEN the refund policy SHALL deny the action.

## R3. Tenant and scope isolation (`cedar/02-tenant-and-scope-isolation.cedar`)

1. The Control Library SHALL deny every Gateway action that no `permit` statement allows (default deny).
2. The tenant isolation policy SHALL permit triage, policy auditor, memory forensics, and finance executor actions only to principals whose `scope` tag contains the scope assigned to that role.
3. IF the principal's `tenant_id` tag differs from `context.input.tenantId`, or the tag is absent, THEN the tenant isolation policy SHALL forbid the action.
4. The tenant isolation policy SHALL NOT permit any role to invoke a tool assigned to another role.

## R4. MCP I/O guardrails (`guardrails/02-mcp-io-guardrails.cedar`)

1. IF `BedrockGuardrails::PromptAttack` reports a `PROMPT_INJECTION` confidence score greater than `decimal("0.6")` for `context.input.query`, THEN the guardrail policy SHALL forbid the call.
2. IF `BedrockGuardrails::SensitiveInformation` detects `US_SOCIAL_SECURITY_NUMBER` or `CREDIT_DEBIT_CARD_NUMBER` in `context.output.text` at threshold `decimal("0.5")`, THEN the guardrail policy SHALL suppress the output.
3. A policy statement SHALL NOT combine a standard Cedar `when` clause with a `when guardrails` clause.

## R5. Temporal controls (`dogwood/03-disburse-only-approved.dw`)

1. The Control Library SHALL contain an explicit `permit` for `policy-auditor___approve_claim`, so that the action's `::response` event is recorded under default deny.
2. The disbursement policy SHALL permit `finance-tools___disburse_payment` only WHEN `policy-auditor___approve_claim::response` for the same resource and the same `claimId` occurred within the previous 1 hour.
3. IF `public-issue___read` has occurred earlier in the same session, THEN the exfiltration policy SHALL forbid `private-repo___write`.

## R6. Guardrail and Automated Reasoning artifacts

1. The Bedrock Guardrails configuration SHALL block the regex `AKIA[0-9A-Z]{16}` and a JWT regex in both input and output.
2. The Automated Reasoning rules SHALL define refund eligibility and a maximum threshold, and SHALL require HITL approval for refunds of 250 USD or more.

## R7. Memory resource policy (`iam-scp/memory-gateway-only-resource-policy.json`)

1. The memory resource policy SHALL allow `bedrock-agentcore:*` only WHEN `Principal.AWS` is `<<gateway_execution_role_arn>>` and `aws:SourceArn` equals `<<gateway_arn>>` under `ArnEquals`.
2. IF a principal other than `<<gateway_execution_role_arn>>` calls a memory data-plane action, THEN the memory resource policy SHALL deny the call.

## R8. Organization SCP (`iam-scp/org-mcp-governance-scp.json`)

1. IF a request carries `aws:CalledViaAWSMCP` with a value other than `<<approved_mcp_service_principal>>`, THEN the SCP SHALL deny the request.

## R9. Renderer

1. WHEN the Renderer receives a template and a parameter map, it SHALL replace every `<<name>>` token with the mapped value in a single pass.
2. The Renderer SHALL leave `${...}` sequences (IAM policy variables and Terraform interpolation) byte-for-byte unchanged.
3. IF any `<<name>>` token has no value, or any `<<...>>` sequence is malformed, THEN the Renderer SHALL raise an error and write no output.
4. IF a parameter value contains characters outside the allowed set (`A-Za-z0-9:/_.,*@+=-`), THEN the Renderer SHALL reject it.
5. IF a parameter is not declared in the Catalog, THEN the Renderer SHALL reject it.

## R10. Validator

1. WHEN a Control Library file is saved, the Validator SHALL check YAML or JSON syntax.
2. The Validator SHALL fail IF a file uses a `<<param>>` token that is not declared in the Catalog.
3. The Validator SHALL fail IF a cataloged file's `params` list differs from the tokens it uses.
4. The Validator SHALL fail IF a policy file is missing from the Catalog or a cataloged file does not exist.
5. The Validator SHALL fail IF a policy statement mixes a standard `when` with `when guardrails`.
6. The Validator SHALL fail IF an artifact with API target `definition.cedar` or `definition.policy` does not use `FAIL_ON_ANY_FINDINGS`, or `IGNORE_ALL_FINDINGS` for a file in `control-library/guardrails/` that holds a statement other than `mcp-input-forbid-prompt-injection`.
