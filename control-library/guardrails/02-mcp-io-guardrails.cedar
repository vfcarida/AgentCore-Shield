// definition.policy | Mitigates ASI01, MCP06:2025, MCP10:2025
// AgentCore rule: a statement uses either a standard `when` or `when guardrails`, never both.
// Gateway: <<gateway_arn>>

@id("mcp-input-forbid-prompt-injection")
forbid (
  principal,
  action,
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when guardrails {
  BedrockGuardrails::PromptAttack(["PROMPT_INJECTION"], [context.input.query])["PROMPT_INJECTION"].confidenceScore.greaterThan(decimal("0.6"))
};

@id("mcp-output-suppress-sensitive-information")
suppressOutput (
  principal,
  action,
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when guardrails {
  BedrockGuardrails::SensitiveInformation(["US_SOCIAL_SECURITY_NUMBER", "CREDIT_DEBIT_CARD_NUMBER"], [context.output.text])["US_SOCIAL_SECURITY_NUMBER"].confidenceScore.greaterThan(decimal("0.5")) ||
  BedrockGuardrails::SensitiveInformation(["US_SOCIAL_SECURITY_NUMBER", "CREDIT_DEBIT_CARD_NUMBER"], [context.output.text])["CREDIT_DEBIT_CARD_NUMBER"].confidenceScore.greaterThan(decimal("0.5"))
};
