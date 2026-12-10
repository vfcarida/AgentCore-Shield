# Design: Cedar and Dogwood Policy Control Library

## Overview

`control-library/` holds IaC-agnostic control files. CDK and Terraform read the same files, run them through `renderer.py` (or an equivalent token substitution), and pass the result to AgentCore. No control file contains IaC syntax.

```
control-library/
  catalog.yaml                 master index
  renderer.py                  <<param>> resolver
  cedar/                       definition.cedar
  guardrails/                  definition.policy + Bedrock guardrail config
  dogwood/                     definition.policy (temporal rules)
  automated-reasoning/         formal refund rules
  iam-scp/                     memory resource policy, org SCP
  tests/                       renderer unit tests
```

## Catalog schema

```yaml
version: v1
parameters:            # token name -> description
  gateway_arn: {description: ...}
artifacts:
  - id: refund-abac
    file: cedar/01-refund-abac.cedar
    kind: policy                     # policy | guardrail-config | automated-reasoning | resource-policy | scp
    api_target: definition.cedar     # or definition.policy, or a service API name for non-policy kinds
    validation_mode: FAIL_ON_ANY_FINDINGS   # required for definition.cedar and definition.policy
    params: [gateway_arn]            # must equal the set of tokens used in the file
    owasp: [ASI02, MCP02:2025]
```

Mapping rule: `cedar/` implies `definition.cedar`; `dogwood/` and `guardrails/*.cedar` imply `definition.policy`.

## Policy statements

Each file holds several statements, each annotated with `@id("...")`. The registry publisher splits a file on statement boundaries (`;` after comments are stripped) and creates one AgentCore policy per statement. The `@id` value becomes the policy name.

### Cedar (`definition.cedar`)

- Resource is always `AgentCore::Gateway::"<<gateway_arn>>"`. Action names use three underscores between tool target and tool name.
- Default deny comes from the engine. Files contain only `permit` statements for known roles, plus `forbid` statements for hard limits.
- Role scopes: `triage:read`, `policy-audit:review`, `memory-forensics:read`, `memory-forensics:write`, `finance:refund` and `finance:disburse`. A role's tools require its scope in the `scope` tag.
- Tenant isolation is a `forbid` statement. It applies to every tool and wins over any `permit`.
- Missing attributes: Cedar evaluation errors make a `permit` not apply, so the request is denied. A `forbid` that errors does not apply, so every `forbid` is paired with a `permit` that requires the same attribute.

### Guardrails policies (`definition.policy`)

Two statements, each with a single `when guardrails` clause and no standard `when`. Any standard condition goes into a separate statement.

### Dogwood temporal rules (`definition.policy`)

- An explicit `permit` for `policy-auditor___approve_claim` exists because under default deny, an action that is never permitted never produces a `::response` event to match against.
- Disbursement is permitted when the approval response occurred within 1 hour for the same `eventResource` and `claimId`.
- The read-then-write rule forbids `private-repo___write` after `public-issue___read` within 8 hours. The window equals the session `max_lifetime` of 28800 seconds, so it covers the whole session.

## Other artifacts

- **Bedrock Guardrails config** follows the `CreateGuardrail` request shape. It uses prompt-attack content filters, PII entity filters, and two regex filters (AWS access key, JWT), all with `BLOCK` on input and output.
- **Automated Reasoning rules** follow the policy definition shape (`variables`, `rules` with SMT-style expressions). Thresholds: refunds of 250 USD or more require HITL approval, and refunds above 5000 USD are never eligible. These numbers are illustrative defaults and match the Cedar threshold of 250.
- **Memory resource policy** has an `Allow` for the Gateway execution role with `aws:SourceArn` equal to the Gateway, and a `Deny` for every other principal on memory data-plane actions. An `Allow` alone does not block same-account principals that hold identity-policy permissions, so the `Deny` is what blocks a direct `CreateEvent` call.
- **Org SCP** denies requests whose `aws:CalledViaAWSMCP` is present and not the approved principal. A `Null` condition guards the check because negated string operators evaluate to true when the key is absent.

## Renderer

```python
render(template: str, params: Mapping[str, str]) -> str
render_catalog(root: Path, params: Mapping[str, str], out: Path) -> list[Path]
```

- Token grammar: `<<[a-z][a-z0-9_]*>>`. Substitution is one regex pass with `re.sub`. Replacement values are never rescanned, so a value cannot introduce a token.
- `${...}` is untouched because the regex only matches `<<` and `>>`.
- Fail closed: collect all errors (missing tokens, malformed `<<...>>`, bad values, undeclared parameter names) and raise `RenderError` before returning any text. `render_catalog` renders everything in memory and writes files only if all succeed.
- Value charset: `A-Za-z0-9:/_.,*@+=-`. This excludes quotes, backslashes, `$`, whitespace, and newlines, so a value cannot break out of a Cedar or JSON string.
- CLI: `python control-library/renderer.py --params params.json --out build/controls`.

## Validator

`validate_controls.py` loads the Catalog and runs these checks on the saved file, or on all files with `--all`:

1. JSON or YAML syntax.
2. Token grammar (no malformed `<<...>>`) and every token declared in `parameters`.
3. Cataloged file: `params` equals used tokens, `api_target` matches directory, validation mode is `FAIL_ON_ANY_FINDINGS` where required.
4. Catalog file: every `file` exists, and every file in the library is cataloged.
5. Policy files: no statement mixes a standard `when` with `when guardrails`.

It imports the token regex from `renderer.py` so both tools share one grammar.

## Assumptions to verify before release

- Dogwood temporal syntax (`when temporal`, `formerly within`, `::response{...}`) and the `BedrockGuardrails::SensitiveInformation` score expression are written from the task description. They have not been checked against a live AgentCore Policy engine.
- The names of the memory data-plane actions in the `Deny` statement and the Automated Reasoning JSON field names need confirmation against current AWS API references.
- The `aws:CalledViaAWSMCP` condition key name is taken from the task description.
