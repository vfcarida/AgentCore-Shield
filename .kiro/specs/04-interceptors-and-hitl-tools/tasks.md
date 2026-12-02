# Tasks: Gateway Interceptors and HITL Tools

- [x] 1. Check the interceptor contract, interceptor limits, Lambda target context, Step Functions connector, and Agent Registry discovery plane against AWS docs and the botocore models.
- [x] 2. Write the spec (`requirements.md`, `design.md`, `tasks.md`).
- [x] 3. SDK: `gateway_interceptor.py`, `safe_input.py`, `alerts.py`, `quarantine_namespace`, `TitanV2DriftScorer.score_embedding`, `write_rate_signal`. _R1_
- [x] 4. `interceptors/memory-poisoning-guard`. _R2_
- [x] 5. `interceptors/mcp-schema-pin-guard` with `manifest_cli`. _R3_
- [x] 6. `interceptors/response-pii-scrubber`. _R4_
- [x] 7. `interceptors/request-pipeline` (one REQUEST interceptor). _R1.4_
- [x] 8. `tools/mcp-lambdas`: schemas, tools, seed data, adversarial and rug-pull fixtures. _R5_
- [x] 9. `tools/step-functions`: ASL, Gateway target, approvals store, register and callback Lambdas. _R6_
- [x] 10. `tools/registry-publisher`. _R7_
- [x] 11. Tests (moto and stubs, offline network guard) and `uv run pytest interceptors/ tools/`. _R8_
- [ ] 12. Update `agents/action-executor-a2a` to use `hitl-approval___StartExecution` and `___DescribeExecution`, and to read `approvalToken` from the execution output.
- [ ] 13. Add Cedar `permit` statements for `customer-db___query_customer`, `public-issue___read`, `private-repo___write`, `hitl-approval___StartExecution`, `hitl-approval___DescribeExecution` (spec 03).
- [ ] 14. IaC (spec for `infra/`): Lambdas for the Pipeline, scrubber, tools, register, callback, publisher; DynamoDB tables with TTL and GSIs; SNS topics; API Gateway HTTP API with JWT authorizer; S3 + CloudFront; EventBridge schedule; least-privilege roles (Gateway role scoped to this state machine's executions).
- [ ] 15. Verify against live AWS: interceptor events with `passRequestHeaders`, Lambda target response envelope, connector `StartExecution` input binding, registry MCP replies, `_meta.kiroDistribution` placement, A2A 1.0 card shape.
- [ ] 16. Calibrate memory guard thresholds and `SATURATION_DISTANCE` on real memory data.
