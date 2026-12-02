# Tasks: Zero-Trust Identity and A2A SDK

- [x] 1. Write the spec (`requirements.md`, `design.md`, `tasks.md`).
- [x] 2. Package metadata, `py.typed`, `errors.py`. _R8_
- [x] 3. `jcs.py` and `a2a_card_jws.py`. _R2_
- [x] 4. `a2a_sigv4.py`. _R1_
- [x] 5. `session_lock.py`. _R3_
- [x] 6. `memory_namespace.py`. _R5_
- [x] 7. `obo_identity.py`. _R4_
- [x] 8. `a2ui_strands_adapter.py`. _R6_
- [x] 9. `titan_drift.py`. _R7_
- [x] 10. Unit tests for each module.
- [x] 11. Property-based tests for invariants A, B, C (1,000 cases each). _R9_
- [x] 12. Run `uv run pytest packages/strands-agentcore-shield red-team/pbt`.
- [ ] 13. Check SigV4 signing against a live AgentCore Runtime endpoint (double-encoded ARN path). Needs AWS access.
- [ ] 14. Run a real Titan V2 call and calibrate `saturation_distance` and the 35/60 thresholds on real memory data.
- [ ] 15. Check the A2UI 1.0 envelope shapes and `ag-ui-strands` event flow against the released specs.
- [ ] 16. Publish to PyPI (see `90-release-hero-checklist.md`).
