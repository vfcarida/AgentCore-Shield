// Uses a token that its catalog entry does not declare.
@id("uses-undeclared")
permit (principal, action, resource == AgentCore::Gateway::"<<gateway_arn>>");
