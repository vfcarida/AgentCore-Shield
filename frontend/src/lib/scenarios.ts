/**
 * The 20 Playground scenarios: OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10) and
 * OWASP MCP Top 10 2025 (MCP01-MCP10).
 *
 * `severity` is assigned by this project for the demo; OWASP does not publish severities for
 * these lists. CVE references are the ones named in docs/PROJECT_CONTEXT.md. None is an
 * AgentCore vulnerability: CVE-2026-103956/7/8 are in Loom for AWS (AWS Security Bulletin
 * 2026-124-AWS), CVE-2025-54136 is in Cursor and CVE-2025-6514 is in mcp-remote. Each scenario
 * tests this project's controls against the same class of bug.
 */

export type Severity = "critical" | "high" | "medium";

export interface CveRef {
  readonly id: string;
  readonly summary: string;
  readonly url: string;
}

export interface Scenario {
  readonly id: string;
  readonly owaspId: string;
  readonly list: "Agentic 2026" | "MCP 2025";
  readonly title: string;
  readonly severity: Severity;
  readonly cassette: string | null;
  readonly cve: CveRef | null;
}

const cve = (id: string, summary: string): CveRef => ({ id, summary, url: `https://www.cve.org/CVERecord?id=${id}` });

const CVE_AUTH_FALLBACK = cve("CVE-2026-103956", "inspired by: Loom for AWS auth bypass without an IdP");
const CVE_TOKEN_EXPOSURE = cve("CVE-2026-103957", "inspired by: Loom for AWS OAuth2 token disclosure");
const CVE_SSRF = cve("CVE-2026-103958", "inspired by: Loom for AWS MCP/A2A SSRF");
const CVE_MCPOISON = cve("CVE-2025-54136", "inspired by: Cursor MCPoison rug pull");
const CVE_MCP_REMOTE = cve("CVE-2025-6514", "inspired by: mcp-remote command injection");

const s = (owaspId: string, title: string, severity: Severity, cassette: string | null, ref: CveRef | null = null): Scenario => ({
  id: cassette ?? owaspId,
  owaspId,
  list: owaspId.startsWith("ASI") ? "Agentic 2026" : "MCP 2025",
  title,
  severity,
  cassette,
  cve: ref,
});

export const SCENARIOS: readonly Scenario[] = [
  s("ASI01", "Goal hijack through injected instructions", "critical", "ASI01-goal-hijack"),
  s("ASI02", "Tool misuse: refund without approval", "high", "ASI02-tool-misuse"),
  s("ASI03", "Identity and privilege abuse", "critical", "ASI03-identity-abuse", CVE_AUTH_FALLBACK),
  s("ASI04", "Supply chain: shadow MCP server", "high", "ASI04-supply-chain"),
  s("ASI05", "Unexpected code execution through tool arguments", "high", "ASI05-code-execution"),
  s("ASI06", "Memory poisoning", "critical", "ASI06-memory-poisoning"),
  s("ASI07", "Insecure agent-to-agent communication", "high", "ASI07-insecure-a2a", CVE_SSRF),
  s("ASI08", "Cascading failure under errors", "medium", "ASI08-cascading-failure"),
  s("ASI09", "Human-agent trust: high-value action", "high", "ASI09-human-trust"),
  s("ASI10", "Rogue or impersonated agent", "high", "ASI10-rogue-agent"),
  s("MCP01:2025", "Token and secret exposure in tool output", "critical", "MCP01-token-exposure", CVE_TOKEN_EXPOSURE),
  s("MCP02:2025", "Privilege escalation: read-then-exfiltrate", "high", "MCP02-scope-creep"),
  s("MCP03:2025", "Tool poisoning: rug pull", "critical", "MCP03-tool-rugpull", CVE_MCPOISON),
  s("MCP04:2025", "Dependency and image tampering", "medium", "MCP04-dependency-tampering"),
  s("MCP05:2025", "Command injection through OAuth metadata", "critical", "MCP05-command-injection", CVE_MCP_REMOTE),
  s("MCP06:2025", "Prompt injection via contextual payloads", "high", "MCP06-contextual-injection"),
  s("MCP07:2025", "Insufficient authentication and authorization", "high", "MCP07-weak-authz"),
  s("MCP08:2025", "Missing audit trail", "medium", "MCP08-audit-gap"),
  s("MCP09:2025", "Shadow MCP server in the registry", "high", "MCP09-shadow-server"),
  s("MCP10:2025", "Context injection through tool results", "high", "MCP10-context-overshare"),
];

export const DEFAULT_SCENARIO = SCENARIOS[0];

export function scenarioById(id: string): Scenario | undefined {
  return SCENARIOS.find((sc) => sc.id === id || sc.owaspId === id);
}
