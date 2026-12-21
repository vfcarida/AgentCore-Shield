// definition.cedar | Mitigates ASI02, ASI03, ASI09, MCP02:2025
// Refunds under 250 USD need the finance:refund scope. Refunds of 250 USD or more
// additionally need a HITL approval token. Gateway: <<gateway_arn>>
// amountUsd is a JSON number in the tool schema, so the engine types it as decimal (first live apply).

@id("refund-permit-under-threshold")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___process_refund",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*finance:refund*" &&
  context.input.amountUsd.lessThan(decimal("250.0"))
};

@id("refund-forbid-over-threshold-without-hitl")
forbid (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___process_refund",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  context.input.amountUsd.greaterThanOrEqual(decimal("250.0")) &&
  !(context.input has hitlApprovalToken)
};
// The forbid above only lifts when a token is present, so a permit is needed for the approved case.
// Cedar sees presence only; the tool Lambda checks the token (amount, tenant, single use).
@id("refund-permit-over-threshold-with-hitl")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___process_refund",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*finance:refund*" &&
  context.input.amountUsd.greaterThanOrEqual(decimal("250.0")) &&
  context.input has hitlApprovalToken
};
