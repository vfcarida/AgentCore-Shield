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

@id("finance-executor-disburse-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___disburse_payment",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*finance:disburse*"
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
