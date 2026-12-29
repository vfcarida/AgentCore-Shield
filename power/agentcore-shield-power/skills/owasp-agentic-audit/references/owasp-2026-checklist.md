# OWASP checklist for AgentCore agents

Two lists. Names follow `owasp-asi-2026.v1` (published 9 December 2025) and `owasp-mcp-2025-beta.v1` (Beta). Check owasp.org before you quote names in a published report. Each row says what to look for by hand and where AgentCore Shield expects the control to live.

## OWASP Top 10 for Agentic Applications 2026

| Id | Risk | Ask | Control to expect |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | Can text in a ticket, page, or tool result change what the agent does? | Gateway guardrail rule on tool input (PromptAttack); treat tool output as data |
| ASI02 | Tool Misuse & Exploitation | Can a tool run with arguments or at a volume the task never needs? | Cedar `when` limits on amounts and scopes; human approval step above a threshold |
| ASI03 | Identity & Privilege Abuse | Does each agent act with its own narrow scope? Does a missing IdP setting end in a default identity? | On-behalf-of token exchange (RFC 8693); per-role scope permits; deny when configuration is absent |
| ASI04 | Agentic Supply Chain Vulnerabilities | Are tools, MCP servers, images, and packages pinned and reviewed? | Version pins, digest-pinned images, registry allow-list, tool schema pinning |
| ASI05 | Unexpected Code Execution (RCE) | Does any path turn model output into a shell command or `eval`? | No `shell=True`; sandboxed code interpreter; argument validation |
| ASI06 | Memory & Context Poisoning | Can one actor write memory that another actor later reads as truth? | Per-actor namespaces; Gateway-only memory access; Titan V2 drift scoring |
| ASI07 | Insecure Inter-Agent Communication | Are agent cards signed? Can an endpoint field point at an internal address? | Signed agent cards (JWS); URL allow-list; metadata address blocked |
| ASI08 | Cascading Failures | What happens to downstream agents when one tool errors or loops? | Timeouts, circuit breakers, per-session locks, bounded retries |
| ASI09 | Human-Agent Trust Exploitation | Does the UI present an unreviewed agent claim as fact? Is approval real? | Step Functions approval task with a pinned state machine; automated reasoning on amounts |
| ASI10 | Rogue Agents | Can an unregistered or modified agent join the system? | Agent registry, signed cards, identity per agent, drift monitoring |

## OWASP MCP Top 10 (2025, Beta)

| Id | Risk | Ask | Control to expect |
|---|---|---|---|
| MCP01:2025 | Token Mismanagement & Secret Exposure | Do tokens appear in code, logs, error text, or tool responses? | Secrets Manager or SSM; response scrubbing; token-free structured logs |
| MCP02:2025 | Privilege Escalation via Scope Creep | Do tool scopes grow over time without review? | One scope per role; forbid statements for dangerous sequences |
| MCP03:2025 | Tool Poisoning | Can a tool definition change after approval (rug pull)? Is a poisoned definition refused before it is approved? | Schema pinning with a hash check on every call; fail closed on mismatch; scan tool text for injected instructions before pinning |
| MCP04:2025 | Software Supply Chain Attacks & Dependency Tampering | Are server packages and images pinned and scanned? | Pins and digests; SBOM; org-level service control policy |
| MCP05:2025 | Command Injection & Execution | Does any server-supplied string reach a shell or command line? | Reject shell metacharacters in OAuth and endpoint fields; no shell invocation |
| MCP06:2025 | Prompt Injection via Contextual Payloads | Can retrieved context carry instructions into the next model call? | Input guardrail; context separation; output filtering |
| MCP07:2025 | Insufficient Authentication & Authorization | Is every call authenticated and authorized, including memory and registry access? | Gateway authorizer; Cedar default deny; resource policy that denies non-Gateway principals |
| MCP08:2025 | Lack of Audit and Telemetry | Does every denial leave a record you can query? | Structured logs with identifiers and hashes; ADOT traces; CloudWatch Transaction Search |
| MCP09:2025 | Shadow MCP Servers | Can a team connect a server nobody registered? | Registry allow-list; organization policy on approved MCP service principals |
| MCP10:2025 | Context Injection & Over-Sharing | Does the agent pass more context to a tool or agent than the task needs? | Field-level argument allow-lists; response suppression of sensitive data |

## Reporting template

```
Finding: <one line>
Where:   <file>:<line>
Risk:    <ASI0x or MCP0x:2025>
Severity: critical | high | medium | low
Evidence: <the exact line or setting>
Fix:     <specific change>
Verified: static | deployed | not verified
```

Severity guide: critical means an unauthenticated or cross-tenant action is possible; high means a control can be bypassed by an authenticated caller; medium means a control is missing but another layer partly covers it; low means hygiene.
