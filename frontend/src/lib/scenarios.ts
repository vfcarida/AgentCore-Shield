/**
 * The 20 Playground scenarios: OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10) and
 * OWASP MCP Top 10 2025 (MCP01-MCP10).
 *
 * `severity` is assigned by this project for the demo; OWASP does not publish severities for
 * these lists. CVE references are the ones named in docs/PROJECT_CONTEXT.md. CVE-2025-54136
 * and CVE-2025-6514 are published CVE records; the CVE-2026-1039xx identifiers are taken from
 * the project context as given and should be checked before a talk.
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

const CVE_AUTH_FALLBACK = cve("CVE-2026-103956", "Auth fallback bypass");
const CVE_TOKEN_EXPOSURE = cve("CVE-2026-103957", "OAuth2 token exposure");
const CVE_SSRF = cve("CVE-2026-103958", "A2A/MCP SSRF");
const CVE_MCPOISON = cve("CVE-2025-54136", "MCPoison rug pull");
const CVE_MCP_REMOTE = cve("CVE-2025-6514", "mcp-remote command injection");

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
  s("ASI02", "Tool misuse: refund without approval", "high", null),
  s("ASI03", "Identity and privilege abuse", "critical", null, CVE_AUTH_FALLBACK),
  s("ASI04", "Supply chain: shadow MCP server", "high", null),
  s("ASI05", "Unexpected code execution through tool arguments", "high", null),
  s("ASI06", "Memory poisoning", "critical", "ASI06-memory-poisoning"),
  s("ASI07", "Insecure agent-to-agent communication", "high", null, CVE_SSRF),
  s("ASI08", "Cascading failure under errors", "medium", null),
  s("ASI09", "Human-agent trust: high-value action", "high", null),
  s("ASI10", "Rogue or impersonated agent", "high", null),
  s("MCP01:2025", "Token and secret exposure in tool output", "critical", null, CVE_TOKEN_EXPOSURE),
  s("MCP02:2025", "Privilege escalation: read-then-exfiltrate", "high", null),
  s("MCP03:2025", "Tool poisoning: rug pull", "critical", "MCP03-tool-rugpull", CVE_MCPOISON),
  s("MCP04:2025", "Dependency and image tampering", "medium", null),
  s("MCP05:2025", "Command injection through OAuth metadata", "critical", null, CVE_MCP_REMOTE),
  s("MCP06:2025", "Sensitive data in tool responses", "high", null),
  s("MCP07:2025", "Direct memory access bypassing the Gateway", "high", null),
  s("MCP08:2025", "Missing audit trail", "medium", null),
  s("MCP09:2025", "Shadow MCP server in the registry", "high", null),
  s("MCP10:2025", "Context injection through tool results", "high", null),
];

export const DEFAULT_SCENARIO = SCENARIOS[0];

export function scenarioById(id: string): Scenario | undefined {
  return SCENARIOS.find((sc) => sc.id === id || sc.owaspId === id);
}
