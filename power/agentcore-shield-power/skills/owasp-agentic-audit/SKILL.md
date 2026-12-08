---
name: owasp-agentic-audit
description: Audits an AgentCore or Strands agent project against the OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10) and the OWASP MCP Top 10 (MCP01:2025-MCP10:2025). Runs a static scanner for hardcoded secrets, unpinned tags, SSE transport, wildcard IAM, Gateway bypass, fail-open fallbacks, and policy gaps, then maps each finding to a risk. Use when asked to security-review, audit, threat-model, or check an agent, MCP server, or Gateway setup for OWASP coverage.
license: Apache-2.0
compatibility: Python 3.10 or later, standard library only. Reads files; makes no network calls.
metadata:
  version: "1.0.0"
  owasp-lists: "owasp-asi-2026.v1, owasp-mcp-2025-beta.v1"
---

# OWASP agentic audit

## Steps

1. Pick the project root. Ask if it is unclear. Do not scan outside it.
2. Run the scanner:

   ```
   python scripts/scan_owasp_gaps.py <project-root>
   python scripts/scan_owasp_gaps.py <project-root> --format json --fail-on high
   ```

   Exit code 0: nothing at or above `--fail-on` (default `high`). Exit code 1: findings at or above it. Exit code 2: bad arguments.
3. Read each finding. The scanner matches text patterns, so confirm every hit in context before you report it. Drop false positives and say why.
4. For each risk the scanner cannot see, use [the checklist](references/owasp-2026-checklist.md) and inspect the code or the deployed configuration. Mark those risks "not assessed", not "clear".
5. Report: finding, file and line, OWASP id, severity, and a concrete fix. List the risks you did not assess.

## What the scanner covers

| Rule | Looks for | Risks |
|---|---|---|
| `secret-literal` | AWS access keys, bearer or JWT literals, private keys, GitHub and Slack tokens | MCP01, ASI03 |
| `unpinned-tag` | `:latest` image tags, `@latest` package specs | ASI04, MCP04 |
| `sse-transport` | `"type": "sse"` or an `/sse` endpoint in MCP config | MCP07, MCP09 |
| `iam-wildcard` | `"Action": "*"`, `"Resource": "*"`, `service:*` actions | ASI03, MCP02 |
| `gateway-bypass` | Direct data-plane calls (`retrieve_memory_records`, `create_event`, `invoke_gateway`) from agent code | MCP07, ASI06 |
| `fail-open-auth` | `except` blocks that return an allow, default, anonymous, or admin identity; `verify=False` | ASI03, MCP07 |
| `code-exec` | `eval`, `exec`, `shell=True`, `os.system` | ASI05, MCP05 |
| `ssrf-fetch` | Fetching a URL taken from a variable with no allow-list nearby | ASI07, MCP09 |
| `raw-log` | Logging a prompt, token, or authorization header | MCP01, MCP08 |
| `cedar-no-id`, `cedar-open-permit`, `policy-not-enforced` | Policy statements without `@id`, permits with no condition, engines not in `ENFORCE` or not `FAIL_ON_ANY_FINDINGS` | ASI02, ASI03 |

## Limits

- Static and heuristic. A clean run is not proof of safety. It does not read a deployed stack, run the agent, or test model behavior.
- Binary, generated, and vendored directories are skipped (`.git`, `node_modules`, `.venv`, `dist`, `.next`, `cdk.out`, `.terraform`).
- Findings in test fixtures can be intentional. Check before reporting them.
- The OWASP MCP list is a Beta release. Re-check names and numbering at owasp.org before quoting them in a published report.
