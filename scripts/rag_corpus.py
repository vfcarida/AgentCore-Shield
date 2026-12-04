"""Synthetic documents for the S3 Vectors demo index.

* OWASP playbooks (tenant ``global``, public): one per risk ID, describing which AgentCore
  Shield control handles it and what responders do. The text is written for this project;
  it does not quote the OWASP lists. Use the official OWASP documents for risk definitions.
* Compliance runbooks (tenants ``tenant-a`` and ``tenant-b``): invented enterprise
  procedures, so the demo can show that one tenant never retrieves another tenant's runbooks.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Document:
    """A source document before chunking."""

    doc_id: str
    title: str
    text: str
    tenant_id: str
    classification: str
    doc_type: str
    owasp_id: str | None = None


_CONTROLS = {
    "ASI01": "Bedrock Guardrails prompt-attack filter and the Cedar guardrails policy forbid calls whose query scores above 0.6 for prompt injection.",
    "ASI02": "Cedar refund ABAC and the Dogwood temporal rule allow disbursement only after an approved claim, and refunds of 250 USD or more need human approval.",
    "ASI03": "Tenant and scope isolation in Cedar, on-behalf-of token exchange with narrowed scopes, and per-role tool allowlists in each specialist.",
    "ASI04": "The organization SCP denies MCP calls that do not come through the approved service principal.",
    "ASI05": "Tool arguments are validated by strict models in the schema pin interceptor before any tool runs.",
    "ASI06": "The memory poisoning interceptor scores every memory write with Titan V2 drift, hidden-instruction, namespace, and write-rate signals, and quarantines or denies risky writes.",
    "ASI07": "SigV4 A2A calls go only to allowlisted AgentCore hosts, private and metadata addresses are blocked, and redirects are refused.",
    "ASI08": "Fail-closed interceptors: any error, timeout, or contract break blocks the request instead of passing it on.",
    "ASI09": "Automated Reasoning rules check refund eligibility, and high-value actions wait for a human in a Step Functions workflow.",
    "ASI10": "Signed Agent Cards (JCS and JWS) are verified before any A2A call, so an impersonating agent is never contacted.",
    "MCP01:2025": "The response scrubber redacts keys, tokens, and card numbers from tool responses, and task tokens never reach an agent.",
    "MCP02:2025": "Gateway Cedar policies apply least privilege per tool, and the Dogwood rule blocks a public read followed by a private write.",
    "MCP03:2025": "The schema pin interceptor compares each tool definition with a pinned SHA-256 and blocks any change, which stops rug pulls.",
    "MCP04:2025": "Container images and Python dependencies are pinned by digest and lock file.",
    "MCP05:2025": "URL and OAuth fields with shell metacharacters are rejected before they reach a client, which covers mcp-remote style command injection.",
    "MCP06:2025": "Cedar suppressOutput and the response scrubber stop sensitive data in tool output.",
    "MCP07:2025": "Memory accepts data-plane calls only through the Gateway; a resource policy denies direct SDK writes.",
    "MCP08:2025": "Structured JSON logs, W3C trace context, and session baggage connect every hop for audit.",
    "MCP09:2025": "The registry publisher reads only approved, directly distributed records and signs the manifest it serves.",
    "MCP10:2025": "Bedrock Guardrails block injected instructions in tool context, and memory writes with hidden instructions are quarantined.",
}


def owasp_playbooks() -> list[Document]:
    """Return one public playbook per OWASP risk ID."""
    docs = []
    for risk, control in _CONTROLS.items():
        slug = risk.lower().replace(":", "-")
        text = (
            f"Playbook {risk}.\n\n"
            f"Control in AgentCore Shield: {control}\n\n"
            "Detection: look for blocked requests and alerts in the structured logs and the security SNS topic, "
            "grouped by session.id in CloudWatch Transaction Search.\n\n"
            "Response: confirm the block, find the session and the tool involved, check the red-team scenario for "
            f"{risk}, and open an incident if a control did not fire."
        )
        docs.append(Document(f"playbook-{slug}", f"{risk} response playbook", text, "global", "public", "owasp-playbook", risk))
    return docs


def compliance_runbooks() -> list[Document]:
    """Return invented per-tenant compliance runbooks."""
    return [
        Document(
            "tenant-a-refund-policy", "Refund approval policy", (
                "Refunds under 250 USD are approved by the finance agent within the order total.\n\n"
                "Refunds of 250 USD or more need a human approver who did not request the refund. "
                "Approvals expire after one hour without a heartbeat.\n\n"
                "Refunds after 30 days or without a returned item are not eligible."
            ), "tenant-a", "internal", "compliance-runbook", "ASI09",
        ),
        Document(
            "tenant-a-incident-runbook", "Payment incident runbook", (
                "When a disbursement fails, check the claim status first. Only APPROVED claims can be disbursed, and each claim once.\n\n"
                "Escalate repeated failures to the payments on-call rotation."
            ), "tenant-a", "confidential", "compliance-runbook",
        ),
        Document(
            "tenant-b-data-retention", "Data retention runbook", (
                "Customer conversation memory is kept for 30 days. Investigation notes are kept for one year.\n\n"
                "Deletion requests are handled within 14 days."
            ), "tenant-b", "internal", "compliance-runbook", "MCP07:2025",
        ),
    ]


def all_documents() -> list[Document]:
    """Return the whole demo corpus."""
    return owasp_playbooks() + compliance_runbooks()
