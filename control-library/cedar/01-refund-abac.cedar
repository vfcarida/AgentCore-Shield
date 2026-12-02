// definition.cedar | Mitigates ASI02, ASI03, ASI09, MCP02:2025
// Refunds under 250 USD need the finance:refund scope. Refunds of 250 USD or more
// additionally need a HITL approval token. Gateway: <<gateway_arn>>

@id("refund-permit-under-threshold")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___process_refund",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*finance:refund*" &&
  context.input.amountUsd < 250
};

@id("refund-forbid-over-threshold-without-hitl")
forbid (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___process_refund",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  context.input.amountUsd >= 250 &&
  !(context.input has hitlApprovalToken)
};
