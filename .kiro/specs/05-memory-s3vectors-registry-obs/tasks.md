# Tasks: Memory, S3 Vectors, Registry Governance, and Observability

- [x] 1. Check `CreateMemory`, `CreateEvent`, `RetrieveMemoryRecords`, the Memory Connector, S3 Vectors, Agent Registry, Evaluations, X-Ray, and Logs against the botocore models and AWS docs.
- [x] 2. Write the spec (`requirements.md`, `design.md`, `tasks.md`).
- [x] 3. `memory_client.py` and `scripts/verify_direct_write_blocked.py`. _R1, R2_
- [x] 4. `s3_vectors_rag.py`, `scripts/rag_corpus.py`, `scripts/seed_s3_vectors.py`. _R3_
- [x] 5. `scripts/registry_governance.py`. _R4_
- [x] 6. `trace_context.py`, wired into the Supervisor, the Specialist middleware, `GatewayClient`, and `GatewayMemoryClient`. _R5_
- [x] 7. `red-team/evaluators/`: trajectory gates, two code-based evaluators, batch runner, evaluator registration. _R6_
- [x] 8. `scripts/enable_transaction_search.py`. _R7_
- [x] 9. Tests with `botocore.stub.Stubber` and stubs; full suite. _R8_
- [ ] 10. HTTP-payload support in the memory poisoning guard (or a separate memory Gateway), so Memory Connector writes are scored instead of blocked.
- [ ] 11. Cedar permits for the Memory Connector actions, with `actorId` and namespace bound to token claims (spec 03).
- [ ] 12. IaC: Memory with this request, Memory Connector target, vector bucket, evaluator Lambdas and their invoke role, registry and persona roles.
- [ ] 13. Live checks: Memory Connector path prefix, `verify_direct_write_blocked.py` against a real Memory, registry IAM action names, S3 Vectors latency from the agents' Region, span attribute names in real Strands traces.
- [ ] 14. Red-team suite files and recorded spans for the 20 scenarios, used by `batch_eval_runner.py` in CI.
