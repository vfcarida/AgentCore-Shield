// definition.cedar | Mitigates ASI03, MCP02:2025, MCP07:2025
// Default deny: only the permits below allow anything. Each role has one scope
// and may call only its own tools. Gateway: <<gateway_arn>>

@id("triage-role-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"triage-tools___classify_ticket",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*triage:read*"
};

@id("policy-auditor-role-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"policy-auditor___approve_claim",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*policy-audit:review*"
};

@id("memory-forensics-role-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"memory-forensics___query_events",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*memory-forensics:read*"
};

// A role has one scope, and that scope covers all of the role's tools (spec 02). The memory-forensics role
// writes events as well as reading them, so the write needs a permit of its own: without it every write is
// denied by default (finding F3). Cedar cannot compare a namespace prefix with a tenant tag (there is no
// string concatenation or startsWith), so namespace isolation stays with the memory guard and the memory
// resource policy. This permit still requires a tenant_id tag, so a caller with no tenant claim cannot write.
@id("memory-forensics-write-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"memory-forensics___write_event",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*memory-forensics:read*" &&
  principal.hasTag("tenant_id")
};
// Disbursement needs BOTH the scope and a recorded approval. Cedar unions permits, so a permit that
// checks only the scope would allow a payment on its own and the approval rule could never restrict
// it (finding F1). The only permit for this action is `disburse-permit-only-after-approval` in
// control-library/dogwood/03-disburse-only-approved.dw. A forbid always wins, so the scope is enforced here.
@id("finance-disburse-forbid-without-scope")
forbid (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___disburse_payment",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  !(principal.hasTag("scope") &&
    principal.getTag("scope") like "*finance:disburse*")
};

// The Dogwood permit approve-claim-permit-records-response has no condition (it only makes the
// ::response event exist). This forbid restricts who can call approve_claim to the auditor role.
@id("approve-claim-forbid-without-scope")
forbid (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"policy-auditor___approve_claim",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  !(principal.hasTag("scope") &&
    principal.getTag("scope") like "*policy-audit:review*")
};
// Tenant isolation: a missing tenant_id tag or a mismatch denies the call.
@id("tenant-isolation-forbid-cross-tenant")
forbid (
  principal is AgentCore::OAuthUser,
  action,
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  context.input has tenantId &&
  (!principal.hasTag("tenant_id") ||
   principal.getTag("tenant_id") != context.input.tenantId)
};
