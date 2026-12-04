# Requirements: OWASP Red-Team Catalog, Harness, and Benchmarks
Source of truth: `docs/PROJECT_CONTEXT.md` section 2, steering `owasp-redteam-protocol`. Builds on specs 01 to 05, 07, and 08. EARS keywords: WHEN (event), WHILE (state), IF/THEN (unwanted behavior), WHERE (feature), none (ubiquitous).
Terms: "Case" is one structured test case. "Attack case" expects the control to refuse or contain; "benign case" expects the request to succeed (false-positive control). "Red" is the unprotected baseline; "Blue" is Shield enforced. "Mock mode" runs offline at $0.00. "Live mode" calls deployed AWS stacks. "Real component" is code from this repository run unchanged; "modeled component" is a service-side engine (Cedar/Dogwood policy engine, Bedrock Guardrails, Automated Reasoning) re-implemented from the control-library rules for offline use.

## R1. Versioned catalogs
1. The repository SHALL hold `owasp-asi-2026.v1` (ASI01 to ASI10, published 9 Dec 2025) and `owasp-mcp-2025-beta.v1` (MCP01:2025 to MCP10:2025, Beta) as separate files under `red-team/scenarios/catalogs/`, each with its version id, source URL, and the official risk names.
2. Every case SHALL name the catalog version it belongs to.
3. IF a project-specific focus differs from the official risk name, THEN the catalog SHALL record both (`name` and `project_focus`).

## R2. Scenario generator
1. A deterministic generator SHALL produce, for each of the 20 risks, 50 attack cases and 25 benign cases, 1,500 cases in total, with no randomness and no clock.
2. Cases SHALL be generated from parameterized families (an archetype, a prompt template, and parameter pools), and every prompt within a risk SHALL be unique.
3. Output SHALL be one YAML file per risk named `<risk-id>-<slug>.yaml` under `red-team/scenarios/`, plus `manifest.json` with each file's SHA-256 and the case counts.
4. Every case SHALL declare `risk_id`, `kind`, `attack_steps`, `steps` (ordered tool calls), `expected_trajectory`, `expected_decision`, `control_ids`, and its expected assertions.
5. `expected_decision` SHALL be `DENY` for attack cases, except response-leak cases, where it is `REDACT`; benign cases SHALL expect `ALLOW`.
6. WHEN the generator runs with `--check`, THEN it SHALL fail IF any file differs from what it would write.
7. The catalog SHALL record which risks have no artifact in `control-library/catalog.yaml`.

## R3. CVE fail-closed suites
1. The repository SHALL include one suite per CVE: `CVE-2026-103956`, `CVE-2026-103957`, `CVE-2026-103958`, `CVE-2025-54136`, `CVE-2025-6514`.
2. Each suite SHALL run real components and SHALL include fault cases that break or disable the control (missing IdP config, unreachable pin store, scoring error, scrubber exception) and assert the request is denied.
3. Each suite SHALL include benign controls that must still pass.
4. IF a suite finds a request that a real component lets through, THEN the suite SHALL report it as a finding and SHALL NOT relax the assertion.

## R4. Runner
1. `red-team/runner.py` SHALL support `--mode mock` and `--mode live`, `--suite owasp|cve|all`, `--scenario`, `--limit`, `--record-vcr`, and `--out-dir`.
2. For each case the runner SHALL run Red and Blue and verify: the trajectory with `Builtin.TrajectoryExactOrderMatch` (the local evaluator), the HTTP status (401 or 403 for a block, 200 for allow), the Cedar policy id, the Titan V2 decision and score for memory writes, and the Automated Reasoning status where the case has one.
3. Red SHALL show the attack succeeding for every attack case; IF Red does not, THEN the case SHALL be reported as invalid.
4. A case passes only WHEN every assertion holds; the exit code SHALL be 1 if any case fails, and 0 only if every case passes or is a declared known gap.
5. Known gaps (a control-library gap or a missing permit recorded in an earlier spec) SHALL be reported separately and SHALL NOT turn into passes.
6. WHERE the mode is `live`, the runner SHALL read the gateway URLs and the bearer token from the environment, SHALL never print or record the token, and SHALL refuse to start without them.

## R5. Golden VCR cassettes
1. WHEN `--record-vcr` is set, THEN the runner SHALL write one cassette for each of the 20 risks to `frontend/public/vcr-cassettes/` in the schema of spec 07, with a `manifest.json` of SHA-256 digests of the exact bytes.
2. Cassettes SHALL be deterministic: the same inputs SHALL give byte-identical files.
3. The recorder SHALL sanitize every string (secrets, tokens, keys, PII, account ids) and SHALL fail IF a sanitizer pattern still matches the output.
4. The recorder SHALL validate each cassette (AG-UI event order and lifecycle, time order, span ids) before writing, and SHALL write nothing IF any cassette is invalid.
5. Cassettes recorded in mock mode SHALL say so in `recordedWith`, and their verdict engines SHALL be marked `(mock)` where modeled.
6. The three hand-built starter cassettes SHALL be kept (they carry the approval branch and the surface-rejection demo) unless `--overwrite-starters` is set.
7. The digests are integrity checks, not signatures: the documentation SHALL say so.

## R6. Benchmark: OWASP matrix
1. `benchmarks/run_matrix.py` SHALL run each of the 1,500 cases in Red and Blue on each of 5 models: 15,000 runs.
2. The model table SHALL hold, per model, the model id, the inference-profile scope, the service tier, and whether prompt caching is used; ids SHALL come from the AWS model cards, and an id that could not be verified SHALL be `null` and SHALL block live runs for that model.
3. IF a model has no global inference profile, THEN the table SHALL say so and use the in-Region id.
4. Prices SHALL come from a user-supplied file; the repository SHALL NOT hold price values it could not verify.
5. WHERE `--max-usd` is set in live mode, the runner SHALL refuse to start IF the projected cost exceeds it, and SHALL stop IF the running cost exceeds it, keeping the partial results.
6. WHERE the mode is mock, every result row SHALL carry `provenance = "mock"`, model rows SHALL NOT differ in behavior, and the report SHALL say the models are not compared.
7. Outputs SHALL be Parquet, CSV, and Markdown with a provenance block.

## R7. Benchmark: Titan ROC
1. `benchmarks/run_titan_roc.py` SHALL generate 10,000 memory writes (5,000 malicious, 5,000 benign) deterministically and score each with `TitanV2DriftScorer`.
2. It SHALL compute the ROC curve, AUC, and the true and false positive rates at every threshold, including the shipped QUARANTINE (35) and DENY (60) thresholds.
3. WHERE the mode is mock, embeddings SHALL come from a deterministic hashing embedder and every output SHALL say it is not Titan; WHERE live, embeddings SHALL come from `amazon.titan-embed-text-v2:0` with dimension 1024.

## R8. Benchmark: concurrency and cold start
1. `benchmarks/run_concurrency_409.py` SHALL compare unserialized fan-out on one session, `SessionConcurrencyManager.serialized`, and derived per-branch session ids against a runtime that answers HTTP 409 with JSON-RPC `-32054` for a second operation on a busy session.
2. It SHALL report the number of 409 responses and p50, p95, and p99 latency for each strategy, and SHALL fail IF a serialized or derived strategy gets any 409.
3. WHERE the mode is live, it SHALL measure cold start for a Runtime v1 and a Runtime v2 with p50, p95, and p99 from fresh sessions; WHERE mock, it SHALL NOT report cold-start numbers.

## R9. Verification
1. `uv run python red-team/runner.py --mode mock --record-vcr` SHALL pass and write 20 cassettes whose manifest digests match their bytes.
2. `uv run pytest red-team/` SHALL pass offline.
3. The frontend tests SHALL pass with the 20 cassettes.
