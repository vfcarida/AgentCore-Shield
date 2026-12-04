# Session concurrency and HTTP 409 (-32054)

> **Mock run.** No AWS call was made. Cedar/Dogwood, Guardrails and Automated Reasoning are modeled from the control library. The embedder is a hashing stand-in, not Titan. Numbers describe this repository's code under test, not Bedrock models or AWS services.

Latencies below are the stub's service time (and lock wait). They are not Runtime latencies, and no cold start was measured.

| strategy | calls | ok | 409 conflicts | other errors | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|---|---|
| naive_fan_out | 400 | 50 | 350 | 0 | 0.0438 | 0.1006 | 0.1724 |
| serialized | 400 | 400 | 0 | 0 | 50.93 | 99.44 | 113.1 |
| derived_branches | 400 | 400 | 0 | 0 | 15.3 | 16.49 | 17.02 |

`naive_fan_out`: all calls share one session id at once. `serialized`: `SessionConcurrencyManager.serialized`. `derived_branches`: `branch_session_id` per call.

## Result

PASS: serialized and derived strategies saw no 409.

## Cold start (first call on a new session id)

Not measured in this run. Cold start needs a deployed Runtime (`--mode live`).

```json
{
  "cold_start_measured": false,
  "conflict_code": -32054,
  "fan_out": 8,
  "generated_at": "2026-12-04T15:18:06+00:00",
  "git_commit": "3ce6fa22458e2491a268dbc486bc82eac09d1d75",
  "mode": "mock",
  "problems": [],
  "script": "run_concurrency_409.py",
  "sessions": 50
}
```
