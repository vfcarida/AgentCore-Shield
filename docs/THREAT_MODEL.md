# Threat model

This page gathers, in one place, what AgentCore Shield protects, where the trust boundaries are, which threats the
design answers and which it does not. It adds no new facts. The sources are [ARCHITECTURE.md](ARCHITECTURE.md), the
red-team scenarios in `red-team/scenarios/` and [FINDINGS.md](../red-team/FINDINGS.md). If this page and
[PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) disagree, PROJECT_CONTEXT.md wins.

## What is protected

| Asset | Why it matters |
|---|---|
| Money movement (refunds, disbursements) | A wrong call costs money and cannot always be undone. |
| Customer data returned by tools | Disclosure, and leaks across tenants. |
| Tokens and secrets that appear in tool output | Reuse by an attacker. |
| Agent memory | A poisoned entry changes later decisions of the agent. |
| The set of tools an agent may call, and their definitions | A changed tool is a changed behavior. |
| Audit records of denials and decisions | Without them an incident cannot be reconstructed. |

## Who is trusted

| Actor | Trust |
|---|---|
| The model | Not trusted. Its output is a request, not a decision. |
| Text in prompts, tool results, memory and Agent Cards | Not trusted. It is data and never an instruction. |
| An authenticated user | Trusted for the scopes of the token and no more. |
| A specialist agent | Trusted for the narrowed token it was given through on-behalf-of exchange. |
| A third-party tool server or A2A peer | Not trusted until pinned (tools) or verified (Agent Cards). |
| The Gateway, the policy engine and the interceptors | The enforcement point. They fail closed. |
| An approver | Trusted for the decision they make, only if they hold the approval scope and are in the `approvers` group. |
| Whoever administers the AWS account | Trusted. Preventing a malicious administrator is out of scope. |

## Trust boundaries

1. **Client to Runtime.** The user's JWT is verified (issuer, audience, key set). Missing configuration denies.
2. **Agent to agent.** The callee verifies the caller's signed Agent Card and the delegated token.
3. **Agent to Gateway.** The only path to tools. Memory, the registry and tool back ends accept calls only from the
   Gateway's role.
4. **Gateway to tool.** The request chain (schema pin guard, memory guard), then the policy engine, then the tool. The
   response chain removes secrets and personal data on the way back.
5. **Tool to human.** High-value payments stop at a human approval step.

## Threats and the controls that answer them

The ten agentic risks (ASI) and the ten MCP risks have one scenario file each, with 50 attack cases and 25 benign
cases. The table groups them by the threat a reader cares about.

| Threat | Examples | Controls | Scenarios |
|---|---|---|---|
| A prompt changes what the agent does | Goal hijack, injection through tool results or context | Deterministic policy decides, the model does not. Guardrails on tool input and output. | ASI01, MCP06 |
| A tool is used beyond its purpose | Unauthorized refunds, scope creep, read-then-write chains | Cedar permits by scope and tenant, forbids win, and Dogwood rules stop sequences. | ASI02, MCP02, MCP07 |
| Identity or privilege is abused | A token with too many scopes, one user approving and paying | Narrowed tokens by on-behalf-of exchange. Forbids on scope pairs (F5). The approver must be in a group (F12). | ASI03 |
| A tool or dependency is replaced | Rug pull, tampered package, shadow tool server | Schema pin guard denies unpinned or changed tools. Before a tool is pinned, its text is scanned for poisoning (hidden characters, injected instructions, key-file paths, URLs, secrecy, approval bypass); a finding stops the pin build. A service control policy limits which AWS MCP service may act. | ASI04, MCP03, MCP04, MCP09 |
| Code or commands run that should not | Command injection in tool arguments | Input validation at the interceptor and the SSRF validator for URLs (F8, F10). | ASI05, MCP05 |
| Memory is poisoned or read across tenants | A planted instruction in memory | A namespace per actor, a resource policy that denies every principal but the Gateway role, and a scorer that denies, quarantines or allows each write. | ASI06, MCP10 |
| Agents are impersonated or redirected | A forged Agent Card, DNS rebinding | ES256-signed Agent Cards, host allow-lists, and a fetch that connects to the checked address. | ASI07 |
| One failure spreads | A slow tool stalls agents, retry storms | Session locks (HTTP 409 on a busy session) and burn-rate alarms. | ASI08 |
| A person is misled into approving | A persuasive but false justification | The approver sees the amount and reason, a single-use approval token is checked by the tool, and the requester cannot decide. | ASI09 |
| An agent acts outside its role | A rogue or compromised agent | A scope per specialist, and Gateway-only access to tools. | ASI10 |
| Secrets leak | Tokens in tool output or logs | The response scrubber (F7) and logs that carry identifiers and hashes only. | MCP01 |
| An incident cannot be traced | Missing or incomplete records | Structured logs of every denial, traces, and alarms. An optional CloudTrail trail writes the Bedrock and AgentCore calls to a bucket with Object Lock ([AUDIT_LOGGING.md](AUDIT_LOGGING.md)). | MCP08 |

## Residual risk

These are the things the design does not stop, as of the current state.

- **The model can be wrong or manipulated inside what policy allows.** A permitted refund under 250 USD is a legal
  action. Policy limits the damage and does not judge the reason.
- **Two tokens held by one person.** Forbids refuse a single token that can both review and pay. A person who can
  obtain two separate tokens is not stopped. That is an identity provider and group-assignment decision (F5).
- **A made-up approval token passes the Gateway.** Cedar sees that a token is present. The tool Lambda checks it (F4).
- **Namespace isolation in Cedar.** Cedar cannot compare a namespace prefix with a tenant, so this stays with the
  memory guard and the memory resource policy (F3).
- **Egress.** The URL checks stop known address forms and DNS names that resolve to blocked addresses. Egress
  filtering is a second layer that the adopting organization should add.
- **A compromised AWS administrator, a compromised identity provider or a compromised model provider.** Out of scope.
- **Denial of service by volume.** The stack has throttling at the AWS service level and alarms. It has no rate
  limit of its own per tenant.

## Not verified

- The controls were exercised by the offline red-team harness, which models the policy engine, Guardrails and Titan
  scoring. Nothing here was exercised against a deployed AWS stack. See "What is real and what is modeled" in
  [ARCHITECTURE.md](ARCHITECTURE.md).
- The table has not been reviewed by a security professional outside the project.
- It is not a complete list. Add threats when a red-team run or an incident finds one, and add a test with each.
