# AgentCore conventions

Defaults that the skills in this power assume. Change them only with a reason you can state.

## Policy

- Cedar goes in `definition.cedar`. Guardrails and Dogwood go in `definition.policy`. Do not mix the two in one policy.
- Run policy engines in `ENFORCE` mode with validation `FAIL_ON_ANY_FINDINGS`. A guardrail forbid names its actions; only `mcp-input-forbid-prompt-injection` uses `IGNORE_ALL_FINDINGS`.
- Every statement carries a unique `@id(...)`. Default deny: only explicit permits allow.
- A statement uses a standard `when` or `when guardrails` or `when temporal`, never a combination.

## Memory

- Use `namespaceTemplates`, never the deprecated `namespaces` field.
- A namespace starts and ends with `/` and contains the actor, for example `/actors/{actorId}/`.
- Memory is written and read through the Gateway. Nothing else holds data-plane permissions on the memory resource.
- Titan Text Embeddings V2 drift score: allow below 35, quarantine from 35 to below 60, deny at 60 or more. A scoring failure denies the write.

## Runtime and sessions

- Runtime v2 (`platformVersion: V2`, `linux/arm64`). Keep large configuration in SSM Parameter Store and load it at startup, because of the 4 KB environment variable limit.
- A runtime session ID is at least 33 characters. Derive it from actor and conversation so a retry maps to the same session.
- Guard each session with one lock to avoid HTTP 409 (`-32054`) on concurrent calls.
- `/ping` is read-only.

## Verification

- A change to a control is not done until a fail-closed test shows the request is denied when the control errors or is unreachable.
- Say what was checked offline and what was not. A static scan does not replace a deployed `ENFORCE` run.
