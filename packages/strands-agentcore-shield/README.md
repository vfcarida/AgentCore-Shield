# strands-agentcore-shield

Zero-trust building blocks for Strands agents on Amazon Bedrock AgentCore. Apache-2.0.

| Module | Purpose |
|---|---|
| `a2a_sigv4` | SigV4 signing for A2A calls, with an endpoint allowlist and private-IP blocking |
| `a2a_card_jws` | JCS (RFC 8785) + JWS (RFC 7515) signed Agent Cards, local ES256 or AWS KMS |
| `session_lock` | Per-session locks and derived session IDs to avoid HTTP 409 `-32054` |
| `obo_identity` | On-behalf-of token exchange with scope narrowing and fail-closed config |
| `memory_namespace` | Namespace templates with leading and trailing slashes |
| `a2ui_strands_adapter` | Validated A2UI 1.0 surfaces over AG-UI `ACTIVITY_SNAPSHOT` |
| `titan_drift` | Memory poisoning score from Titan Text Embeddings V2 |

See `docs/PROJECT_CONTEXT.md` and `.kiro/specs/01-zero-trust-identity-and-a2a-sdk/` in the repository.
