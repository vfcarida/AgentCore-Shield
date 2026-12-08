---
name: memory-poisoning-hardening
description: Hardens Amazon Bedrock AgentCore Memory against poisoning (OWASP ASI06). Checks namespace templates for per-actor isolation, finds code that reads or writes memory without going through the Gateway, reviews memory resource policies, and sanity-checks Titan Text Embeddings V2 drift thresholds (allow below 35, quarantine 35-60, deny 60 and up). Use when configuring episodic memory, namespaceTemplates, memory write tools, drift scoring, or investigating one actor's data leaking to another.
license: Apache-2.0
compatibility: Python 3.10 or later, standard library only. Reads source files; makes no AWS calls.
metadata:
  version: "1.0.0"
  owasp-risks: "ASI06, MCP07:2025"
---

# Memory poisoning hardening

## Steps

1. Pick the project root.
2. Run the check:

   ```
   python scripts/check_memory_isolation.py <project-root>
   python scripts/check_memory_isolation.py <project-root> --format json --strict
   ```

   Exit code 0: no errors (and no warnings with `--strict`). Exit code 1: errors. Exit code 2: bad arguments.
3. Fix errors first, then read each warning in context.
4. Review the design questions below. The script cannot answer them.
5. If you change thresholds, follow the tuning procedure in [the threshold reference](references/titan-v2-thresholds.md) and keep a test that proves a scoring failure denies the write.

## What the check covers

| Code | Level | Meaning |
|---|---|---|
| `namespace-slashes`, `namespace-root`, `namespace-segment`, `namespace-wildcard` | error | A template that does not start and end with `/`, is the root, has an empty, `.`, or `..` segment, or has a wildcard |
| `namespace-shared` | warning | No actor or tenant placeholder, so every actor shares the records |
| `deprecated-namespaces` | warning | The old `namespaces` field instead of `namespaceTemplates` |
| `direct-memory-access` | error | Code calls a memory data-plane API itself instead of going through the Gateway |
| `policy-open-principal` | error | A memory resource policy allows any principal with no condition |
| `policy-wildcard-action`, `policy-no-direct-deny` | warning | An `Allow` with `*` actions, or no `Deny` for principals other than the Gateway role |
| `threshold-order`, `threshold-range`, `saturation-range`, `weights-sum` | error | Quarantine not below deny, a value out of range, or signal weights that do not sum to 1.0 |
| `threshold-loose` | warning | A threshold looser than the default (35 and 60) |
| `old-embedding-model` | warning | Titan Text Embeddings V1 instead of V2 |

Findings inside test directories and test files are reported as warnings, because tests often contain the bad pattern on purpose.

## Design questions for the human review

- Does a write by one actor ever become a read for another actor or tenant? What stops it?
- Who can reach the memory resource without the Gateway: the agent role, a developer role, a CI role?
- What happens to a quarantined write? Who reviews it, and how fast?
- Can the baseline be moved slowly by an attacker who stays under the thresholds?
- Is retrieved memory handed to the model as data, with a marker, or mixed into the instructions?

## Limits

- Static check of source text. It cannot see a deployed memory resource, its attached policy, or real traffic.
- Namespace extraction handles list syntax in Python, TypeScript, JSON, YAML, and Terraform. Templates built at run time from variables are not seen.
- The thresholds are starting values. This skill does not calibrate them. Calibration needs real Titan V2 embeddings and a labeled set.
