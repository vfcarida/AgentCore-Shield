---
name: cedar-dogwood-authoring
description: Writes, reviews, and lints Amazon Bedrock AgentCore Gateway policies in Cedar (definition.cedar) and Dogwood or Guardrails syntax (definition.policy), including default-deny role permits, amount limits with human approval, temporal rules, and Bedrock Guardrails input and output rules. Use when creating or editing .cedar or .dw files, reviewing a policy engine, debugging a denied tool call, or checking a policy for gaps before enforcement.
license: Apache-2.0
compatibility: Python 3.10 or later, standard library only. The script is an offline structural lint and does not call AWS.
metadata:
  version: "1.0.0"
  policy-fields: "definition.cedar, definition.policy"
---

# Cedar and Dogwood authoring

## Steps

1. Decide the target API field. Standard Cedar goes in `definition.cedar`. Guardrails, temporal rules, and `suppressOutput` go in `definition.policy`. Put `// definition.cedar` or `// definition.policy` on the first line of the file.
2. Write one statement per rule, each with a unique `@id("name")`, and one condition kind per statement. Patterns are in [the pattern guide](references/dogwood-patterns.md).
3. Lint the files:

   ```
   python scripts/validate_cedar_schema.py <file-or-dir>
   python scripts/validate_cedar_schema.py control-library --catalog control-library/catalog.yaml
   python scripts/validate_cedar_schema.py policies/ --schema schema.json --strict
   ```

   Exit code 0: no errors (and no warnings with `--strict`). Exit code 1: errors. Exit code 2: bad input.
4. For each action you touched, list every permit and forbid that names it. Cedar allows a call when any permit matches and no forbid does, so a loose permit can cancel a strict one. Fix the loose one.
5. Check that every temporal rule's prerequisite action has its own permit. An action that is never permitted never records a `::response`, so the rule never matches.
6. Add or update a fail-closed test: the call is denied when the policy engine errors or is unreachable.
7. Before you enforce, validate in the service with `FAIL_ON_ANY_FINDINGS`, then run in `ENFORCE` mode. The lint does not replace this.

## What the lint checks

| Code | Level | Meaning |
|---|---|---|
| `unbalanced`, `unparsed`, `empty` | error | Brackets or quotes do not balance, text sits outside a statement, or no statement was found |
| `bad-effect`, `no-id`, `empty-id`, `duplicate-id` | error | Unknown effect, missing, empty, or repeated `@id` |
| `mixed-conditions` | error | One statement mixes standard, `guardrails`, and `temporal` conditions |
| `wrong-target` | error | A guardrails, temporal, or `suppressOutput` statement in a file that declares `definition.cedar` |
| `bad-decimal` | error | `decimal("x")` is not a number |
| `undeclared-param` | error | A `<<param>>` token is missing from the catalog (with `--catalog`) |
| `unknown-action`, `unknown-entity` | error | Not in the Cedar JSON schema (with `--schema`) |
| `open-permit`, `open-resource`, `match-all` | warning | A permit with no condition, no pinned resource, or a `like "*"` pattern |
| `decimal-range`, `window-over-session`, `action-name`, `no-target` | warning | A confidence outside 0 to 1, a window longer than 8 h, an action not in `target___tool` form, or no target header |

## Limits

- The lint reads structure with patterns. It does not evaluate Cedar, check types, or know the AgentCore entity model. Action and entity checks need a `--schema` file you supply.
- It cannot tell you that a policy is correct, only that it is well-formed and free of common gaps.
- Dogwood and guardrails syntax is checked loosely: the lint knows the statement shape and the condition kinds, not the full grammar. Treat the service validator as the authority.
