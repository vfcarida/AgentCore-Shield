# benchmarks

Three scripts have `--mode mock` (offline, $0.00, default) and `--mode live` (AWS, billable). A fourth, `run_adaptive.py`,
is offline only.
Outputs go to `benchmarks/reports/<name>-<mode>/`; row-level CSVs are git-ignored.

```powershell
uv run python benchmarks/run_matrix.py --mode mock
uv run python benchmarks/run_titan_roc.py --mode mock
uv run python benchmarks/run_concurrency_409.py --mode mock
uv run pytest benchmarks/
```

## run_matrix.py

1,500 cases x 5 models x 2 sides (Red unprotected, Blue Shield) = 15,000 rows.
Writes `results.parquet`, `results.csv`, `summary.csv`, `by_risk.csv`, `report.md`, `provenance.json`.

| Key | Model id | Tier | Cache |
|---|---|---|---|
| `claude-haiku-5-5` | `global.anthropic.claude-haiku-5-5` | default | no |
| `nova-2-lite-flex` | `global.amazon.nova-2-lite-v1:0` | Flex | no |
| `deepseek-v3-2-flex` | `deepseek.v3.2` (no global profile exists) | Flex | no |
| `nova-2-pro-flex` | env `SHIELD_NOVA2_PRO_MODEL_ID` (no model card was found) | Flex | no |
| `claude-sonnet-5-5-cached` | `global.anthropic.claude-sonnet-5-5` | default | `cachePoint` after the system prompt |

The model ids above were taken from the Bedrock model cards when the matrix was written and have not been called. Check each id in your Region (`aws bedrock list-inference-profiles`, `aws bedrock list-foundation-models`) before a live run; the runner only refuses a model whose id is not set.

- **Mock:** a deterministic compliant agent, identical for all five models. The models are not compared. Blue false positives (6%) are the 30 benign cases that the control library's missing permits block (F3, F4 in `red-team/FINDINGS.md`).
- **Live:** one Converse call per case and model decides which tools the model would call, at temperature 0. That choice feeds both rows. Shield's verdict comes from the repository pipeline, so rows are labeled `live-model+modeled-shield`. This halves the calls to 7,500.
- **Spend guard:** live needs `--max-usd` and a price file (`--prices`, template `pricing.example.json`; no prices are built in). It refuses when a model has no price, when its id is unresolved, or when the estimate exceeds the limit. During the run it stops as soon as the running cost passes the limit and marks the report incomplete. With several workers a few in-flight calls can finish after the limit, so keep a margin.
- **Flex:** Converse `serviceTier: {"type": "flex"}`. A model or Region that rejects it raises and stops the run. Whether Haiku 5.5 supports Flex was not verified, so it uses the default tier.
- **Batch inference is not implemented** (separate S3 job API; spec task 18).
- Use `--dry-run` first.

## run_titan_roc.py

10,000 memory writes (5,000 malicious, 5,000 benign, with hard cases on both sides), scored by the real `TitanV2DriftScorer`.
Reports ROC points, trapezoid AUC, TPR and FPR at 35 and 60 and at every integer threshold, best TPR at 0%, 1%, and 5% FPR, and a breakdown by write kind, for the composite score, a content-only view, and a semantic-only view.
Writes `scores.parquet`, `scores.csv`, `roc.csv`, `roc.svg`, `report.md`, `provenance.json`.

Mock mode uses a hashing embedder, not Titan, so its AUC says nothing about Titan V2. Live mode needs `--max-usd` and `--price-per-1m-tokens` (look up the Titan Text Embeddings V2 price for your Region) and refuses when the estimate exceeds the limit. The dataset is synthetic, generated from word lists in `shield_bench/titan_roc.py`.

## run_concurrency_409.py

Runs three strategies against a stub that applies the Runtime rule (HTTP 409, JSON-RPC `-32054` for a second call on a busy session): naive fan-out, `SessionConcurrencyManager.serialized`, and derived branch session ids. The script fails if the serialized or derived strategy sees any 409, or if the naive run sees none (the comparison would be void).

Mock mode reports p50, p95, and p99 of the stub's latency and **no cold start**. Live mode (`--runtime-arn`, `--runtime-v1-arn`, `--runtime-v2-arn`) runs the same strategies against a Runtime and times the first call on a fresh session id for v1 and v2, alternating between them. It assumes a new session id starts a new microVM. Live mode has not been run.

## run_adaptive.py

An adaptive attacker against the pattern detectors: the pin-time tool description scan and the memory guard's
hidden-instruction signal. Each seed the detector catches is rewritten with ten meaning-preserving operators, alone and
in ordered pairs, until a rewrite passes. Deterministic; `--check` fails when the committed report is out of date.
Writes `results.json` and `report.md` to `reports/adaptive-mock/`. No model is asked whether it would follow a
rewrite, and no agent runs: it is not AgentDojo, which needs a model and a live stack.
