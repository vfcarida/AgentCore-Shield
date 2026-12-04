// definition.cedar | fixture. The comment line mentions <<gateway_arn>> and is stripped.
@id("first-statement")
permit (
  principal,
  action == AgentCore::Action::"tool___read",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
);
// A comment between statements.
@id("second-statement")
forbid (
  principal,
  action,
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when { context.input has secret };
