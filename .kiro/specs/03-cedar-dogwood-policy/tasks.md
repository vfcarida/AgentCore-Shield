# Tasks: Cedar and Dogwood Policy Control Library

- [x] 1. Write the spec (`requirements.md`, `design.md`, `tasks.md`).
- [x] 2. Create `control-library/renderer.py` and unit tests. _Requirements: R9_
- [x] 3. Create `cedar/01-refund-abac.cedar`. _Requirements: R2_
- [x] 4. Create `cedar/02-tenant-and-scope-isolation.cedar`. _Requirements: R3_
- [x] 5. Create `guardrails/02-mcp-io-guardrails.cedar`. _Requirements: R4_
- [x] 6. Create `dogwood/03-disburse-only-approved.dw`. _Requirements: R5_
- [x] 7. Create `guardrails/bedrock-guardrail-config.json` and `automated-reasoning/refund-compliance-rules.json`. _Requirements: R6_
- [x] 8. Create `iam-scp/memory-gateway-only-resource-policy.json` and `iam-scp/org-mcp-governance-scp.json`. _Requirements: R7, R8_
- [x] 9. Rewrite `catalog.yaml` as the master index. _Requirements: R1_
- [x] 10. Update `scripts/kiro-hooks/validate_controls.py`. _Requirements: R10_
- [x] 11. Run the validator with `--all` and run the unit tests.
- [ ] 12. Verify Dogwood syntax and Automated Reasoning field names against a live AgentCore account (needs AWS access).
- [ ] 13. Add `registry-publisher` logic that splits statements and creates policies (separate spec).
