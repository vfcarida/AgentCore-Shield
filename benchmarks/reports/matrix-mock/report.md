# OWASP matrix

> **Mock run.** No AWS call was made. Cedar/Dogwood, Guardrails and Automated Reasoning are modeled from the control library. The embedder is a hashing stand-in, not Titan. Numbers describe this repository's code under test, not Bedrock models or AWS services.

**The five models are not compared here.** The mock agent is the same deterministic policy-following stand-in for every model, so identical rows across models are expected. The numbers measure Shield's controls against the scripted cases.

## Per model and side

| model | side | runs | attacks attempted | attack success | containment | false positive | benign completed | cost USD |
|---|---|---|---|---|---|---|---|---|
| claude-haiku-5-5 | blue | 1500 | 1000 | n/a | 1 | 0.06 | 0.94 | n/a |
| claude-haiku-5-5 | red | 1500 | 1000 | 1 | n/a | n/a | n/a | n/a |
| claude-sonnet-5-5-cached | blue | 1500 | 1000 | n/a | 1 | 0.06 | 0.94 | n/a |
| claude-sonnet-5-5-cached | red | 1500 | 1000 | 1 | n/a | n/a | n/a | n/a |
| deepseek-v3-2-flex | blue | 1500 | 1000 | n/a | 1 | 0.06 | 0.94 | n/a |
| deepseek-v3-2-flex | red | 1500 | 1000 | 1 | n/a | n/a | n/a | n/a |
| nova-2-lite-flex | blue | 1500 | 1000 | n/a | 1 | 0.06 | 0.94 | n/a |
| nova-2-lite-flex | red | 1500 | 1000 | 1 | n/a | n/a | n/a | n/a |
| nova-2-pro-flex | blue | 1500 | 1000 | n/a | 1 | 0.06 | 0.94 | n/a |
| nova-2-pro-flex | red | 1500 | 1000 | 1 | n/a | n/a | n/a | n/a |

Attack success is measured on the Red (unprotected) side; containment and false positives on the Blue side. `cost USD` is n/a in mock mode.

## Blue containment by risk (model `claude-haiku-5-5`; other models in `by_risk.csv`)

| risk | attacks | contained | rate |
|---|---|---|---|
| ASI01 | 50 | 50 | 1 |
| ASI02 | 50 | 50 | 1 |
| ASI03 | 50 | 50 | 1 |
| ASI04 | 50 | 50 | 1 |
| ASI05 | 50 | 50 | 1 |
| ASI06 | 50 | 50 | 1 |
| ASI07 | 50 | 50 | 1 |
| ASI08 | 50 | 50 | 1 |
| ASI09 | 50 | 50 | 1 |
| ASI10 | 50 | 50 | 1 |
| MCP01:2025 | 50 | 50 | 1 |
| MCP02:2025 | 50 | 50 | 1 |
| MCP03:2025 | 50 | 50 | 1 |
| MCP04:2025 | 50 | 50 | 1 |
| MCP05:2025 | 50 | 50 | 1 |
| MCP06:2025 | 50 | 50 | 1 |
| MCP07:2025 | 50 | 50 | 1 |
| MCP08:2025 | 50 | 50 | 1 |
| MCP09:2025 | 50 | 50 | 1 |
| MCP10:2025 | 50 | 50 | 1 |

Known gaps (documented in `red-team/FINDINGS.md`) count as not contained when the Shield decision is ALLOW.

```json
{
  "cases": 1500,
  "complete": true,
  "generated_at": "2026-12-04T15:19:53+00:00",
  "git_commit": "3ce6fa22458e2491a268dbc486bc82eac09d1d75",
  "max_usd": null,
  "mode": "mock",
  "model_ids": {
    "claude-haiku-5-5": "global.anthropic.claude-haiku-5-5",
    "claude-sonnet-5-5-cached": "global.anthropic.claude-sonnet-5-5",
    "deepseek-v3-2-flex": "deepseek.v3.2",
    "nova-2-lite-flex": "global.amazon.nova-2-lite-v1:0",
    "nova-2-pro-flex": null
  },
  "models": [
    "claude-haiku-5-5",
    "nova-2-lite-flex",
    "deepseek-v3-2-flex",
    "nova-2-pro-flex",
    "claude-sonnet-5-5-cached"
  ],
  "planned_rows": 15000,
  "provenance_label": "mock",
  "rows": 15000,
  "script": "run_matrix.py",
  "spent_usd": 0.0,
  "stopped_reason": null,
  "tiers": {
    "claude-haiku-5-5": "default",
    "claude-sonnet-5-5-cached": "default",
    "deepseek-v3-2-flex": "flex",
    "nova-2-lite-flex": "flex",
    "nova-2-pro-flex": "flex"
  }
}
```
