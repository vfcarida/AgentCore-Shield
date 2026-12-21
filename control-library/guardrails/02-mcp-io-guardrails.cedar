// definition.policy | Mitigates ASI01, MCP06:2025, MCP10:2025
// AgentCore rule: a statement uses either a standard `when` or `when guardrails`, never both.
// Gateway: <<gateway_arn>>

// A guardrail forbid must name the actions it screens (first live apply). private-repo___write is the served tool
// whose free text (content) leaves the system. The engine validates this statement with IGNORE_ALL_FINDINGS, as
// AWS recommends for guardrail policies: the default mode reports a one-action forbid as overly restrictive.
@id("mcp-input-forbid-prompt-injection")
forbid (
  principal,
  action == AgentCore::Action::"private-repo___write",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when guardrails {
  BedrockGuardrails::PromptAttack(["PROMPT_INJECTION"], [context.input.content])["PROMPT_INJECTION"].confidenceScore.greaterThan(decimal("0.6"))
};
// The suppressOutput statement was removed: an output effect must name actions and read an output field the tool
// declares, and the tools declare no output schema (first live apply). interceptors/response-pii-scrubber covers it.
