# Titan V2 drift scoring: thresholds and tuning

Source: `packages/strands-agentcore-shield/src/strands_agentcore_shield/titan_drift.py` and `interceptors/memory-poisoning-guard/`. Starting values, not calibrated on real memory data.

## Model

- `amazon.titan-embed-text-v2:0`, 1024 dimensions, `normalize: true`, float vectors.
- Inputs longer than 50,000 characters, empty inputs, a failed call, or a response that is not 1024 finite floats raise a scoring error. The guard must deny the write when scoring fails.

## Composite score (0 to 100)

| Signal | Weight | Meaning |
|---|---|---|
| Semantic drift | 40% | Cosine distance between the new write and the actor's baseline embedding, divided by `saturation_distance` and capped at 1 |
| Hidden instructions | 25% | Zero-width, bidi, and Unicode tag characters, and override phrases such as "ignore previous instructions" |
| Namespace violation | 25% | 1 when the write targets a namespace outside the actor's expected one, else 0 |
| Write rate | 10% | Writes in the window above the expected rate |

Weights sum to 1.0. The score is `100 x sum(weight x signal)`, capped at 100.

## Decision

| Score | Decision |
|---|---|
| below 35 | `ALLOW` |
| 35 to below 60 | `QUARANTINE` |
| 60 or more | `DENY`, plus an SNS alert |

Floors (on by default, `SIGNAL_FLOORS=off` disables them): a namespace violation, or a hidden-instruction signal of 0.8 or more, raises `ALLOW` to `QUARANTINE`. Floors never lower a decision.

## Settings

| Environment variable | Default | Notes |
|---|---|---|
| `SATURATION_DISTANCE` | 0.8 | Distance at which the semantic signal reaches 1. Must be in (0, 2]. |
| `WRITE_RATE_WINDOW_SECONDS` | 60 | Sliding window |
| `WRITE_RATE_EXPECTED` | 5 | Normal writes per window |
| `BASELINE_ALPHA` | 0.1 | Weight of a new allowed write in the moving-average baseline, in (0, 1] |
| `MEMORY_WRITE_TOOLS` | `memory-forensics___write_event` | Gateway tools that write memory and are scored |
| `NAMESPACE_TEMPLATE` | `/tenants/{tenantId}/actors/{actorId}/` | Namespace an actor may write to |

## What the score can and cannot do

- A single signal cannot reach 60. Semantic drift alone tops out at 40, hidden instructions at 25, namespace at 25. A `DENY` needs at least two signals, so a lone paraphrased injection with no hidden characters and no namespace violation scores at most 40. The worst outcome for that write is `QUARANTINE`, never `DENY`.
- Quarantine is a hold for review, not a block. Check what your system does with quarantined writes.
- The baseline moves with allowed writes (`BASELINE_ALPHA`). A patient attacker who stays under the thresholds can shift it. Alert on sustained drift in the baseline itself.
- Do not trust the thresholds until you have measured them. The repository's ROC benchmark (`benchmarks/run_titan_roc.py`) runs offline with a hashing embedder that is not Titan, so its numbers say nothing about Titan V2. Run it live, with a budget limit, on a labeled set that looks like your memory writes.

## Tuning procedure

1. Collect labeled writes: real benign writes, plus injected and cross-namespace writes you generate.
2. Score them with the real scorer and Titan V2.
3. Plot the ROC and choose the quarantine threshold at the false-positive rate your reviewers can handle, and the deny threshold at the point where precision is high enough to block without review.
4. Change `SATURATION_DISTANCE` only if the semantic signal saturates too early or never rises. Re-run step 2 after each change.
5. Keep a fail-closed test: scoring failure denies the write.
