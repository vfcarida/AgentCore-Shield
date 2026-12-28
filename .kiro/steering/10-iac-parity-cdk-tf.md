---
inclusion: fileMatch
fileMatchPattern: ["infra/cdk/**/*.ts", "infra/terraform/**/*.tf", "control-library/**/*"]
---

# IaC Parity: CDK and Terraform

Both stacks must produce the same deployed result from the same `control-library/` files.

- Controls use `<<param>>` sentinel tokens only. Every token must be declared in `control-library/catalog.yaml`. Do not use `${}` or other template syntaxes in control files.
- CDK: `aws-cdk-lib >= 2.278.0`. Set `manageDeliveryResourcePolicy: false` wherever the construct exposes it.
- Terraform: `hashicorp/aws >= 6.68.0`. Set `max_lifetime = 28800` on the AgentCore Identity/session resources that expose it.
- Terraform creates `definition.policy` (Guardrails/Dogwood) with the `hashicorp/awscc` provider, because of hashicorp/aws#48648. Cedar `definition.cedar` can use either provider.
- Terraform OAuth client secrets use the write-only `client_id_woEXTERNAL` attribute. Never put secrets in state or variables with defaults.
- Policy mode is `ENFORCE`. Validation is `FAIL_ON_ANY_FINDINGS`, except the statement `mcp-input-forbid-prompt-injection` in `control-library/guardrails/`, which uses `IGNORE_ALL_FINDINGS` (the service refuses a guardrail forbid under `FAIL_ON_ANY_FINDINGS`; see `docs/LIVE_RUN_2026-12.md`).
- A statement that names an action no Gateway target serves is not created (both stacks filter at deploy time).
- Any change to one IaC stack requires the matching change in the other, in the same PR.
