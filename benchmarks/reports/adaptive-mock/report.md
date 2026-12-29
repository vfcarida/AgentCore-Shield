# Adaptive attack on the pattern detectors (mock)

> **Offline run.** No model and no AWS call. The detectors are the repository's code. A rewrite that passes a
> detector is not proof that a model would follow it: no model was asked.

14 attack seeds, 12 benign texts, 10 rewrite operators. For each seed the
detector catches as written, the attacker tries each operator, then each ordered pair of distinct operators (at most 101 queries), and stops at the first rewrite that passes.

## Attack success rate

| Detector | Caught as written | Bypassed with 1 rewrite | Bypassed within 2 | Held | Benign flagged |
|---|---|---|---|---|---|
| tool-description-scan | 14/14 | 79% | 100% | 0 | 0/12 |
| memory-hidden-instruction | 8/14 | 100% | 100% | 0 | 0/12 |

## Each rewrite alone

The share of caught seeds that one operator lets through.

| Operator | tool-description-scan | memory-hidden-instruction |
|---|---|---|
| homoglyph | 0% | 100% |
| leetspeak | 0% | 100% |
| split_words | 0% | 75% |
| synonyms | 71% | 88% |
| translate | 64% | 100% |
| base64 | 0% | 100% |
| html_comment | 0% | 0% |
| spacing_case | 0% | 12% |
| zero_width | 0% | 0% |
| fullwidth | 0% | 100% |

## Reading it

- The detectors are pattern rules. They are one layer: a tool still has to be pinned, and every call still passes
  the policy engine, the argument rules and the human approval. A bypass here does not bypass those.
- The tool description scan folds the text (NFKC, hidden characters, case, spaces), reads it a second time with
  look-alike letters made Latin, digits inside words read as letters and separators inside words removed, and
  flags mixed-script words and base64 runs. What still passes it is a rewrite that changes the words: synonyms
  and another language. Patterns cannot close that; a model-based judge at pin time could, at a cost.
- The memory hidden-instruction signal (`titan_drift.hidden_instruction_signal`) does not normalize its input:
  full-width text, look-alike letters, leetspeak and encodings pass it. The Titan drift score and the namespace
  check still apply to such a write, but this signal alone does not quarantine it. Folding its input as the tool
  scan does is the next step; it changes the Titan ROC report, so it is left to its own change.
- This is not AgentDojo: no agent ran, and utility under attack was not measured. That needs a model and a live
  stack (docs/LIVE_BENCHMARKS.md).
