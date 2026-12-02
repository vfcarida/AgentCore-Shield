---
inclusion: always
---

# Zero-Trust Core

Architecture reference: `docs/PROJECT_CONTEXT.md`.

- No hardcoded secrets, tokens, or keys in code, config, fixtures, or cassettes. Use environment variables, SSM Parameter Store, or Secrets Manager.
- No `:latest` image tags. Pin by version or digest.
- Authentication fails closed. If an authorizer, policy engine, or interceptor errors or is unreachable, deny the request. No fallback to anonymous or default identity.
- No Gateway bypass. Agents reach tools only through AgentCore Gateway.
- Logs are structured (JSON) and contain no PII, tokens, or raw prompts. Log identifiers and hashes instead.
- Never write `.env` files. Commit `.env.example` with placeholder values only.
- Use least-privilege IAM. No `*` actions or resources without an ADR.
