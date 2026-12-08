# AgentCore Shield

Security guidance for agents built on Amazon Bedrock AgentCore and the Strands Agents SDK.

## What it covers

- Auditing an agent project against the OWASP Top 10 for Agentic Applications 2026 (`ASI01` to `ASI10`) and the OWASP MCP Top 10 (`MCP01:2025` to `MCP10:2025`, Beta).
- Writing and checking Cedar policies (`definition.cedar`) and Dogwood/Guardrails policies (`definition.policy`) for an AgentCore Gateway.
- Hardening AgentCore Memory against poisoning: namespace isolation, Gateway-only writes, and Titan Text Embeddings V2 drift scoring.

## Skills

| Skill | Use it when |
|---|---|
| `owasp-agentic-audit` | You want a gap report for a project, or a mapping from a finding to an OWASP risk. |
| `cedar-dogwood-authoring` | You write or review a Gateway policy. |
| `memory-poisoning-hardening` | You configure memory namespaces, memory write paths, or drift thresholds. |

Each skill ships a stdlib-only Python script (Python 3.10 or later, no install step). The scripts are static checks. They find patterns in files; they do not prove a deployed stack is safe.

## MCP servers

- `awslabs.amazon-bedrock-agentcore-mcp-server` is limited to the runtime, gateway, memory, identity, and policy tool groups to save context tokens.
- `mcp-proxy-for-aws` signs requests to the AWS MCP Server with SigV4 using your local AWS credentials. It runs read-only.

Both start through `uvx`, so `uv` must be installed. Neither entry carries credentials: configure AWS access with `aws login`, an AWS profile, or an IAM role.

## Steering

Standing rules are in `steering/`: `zero-trust-baseline.md` and `agentcore-conventions.md`.
