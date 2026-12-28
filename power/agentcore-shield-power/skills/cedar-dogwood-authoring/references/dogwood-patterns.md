# Cedar and Dogwood patterns for an AgentCore Gateway

All examples use the `<<gateway_arn>>` sentinel that `control-library/` declares in `catalog.yaml`. Replace it when you render the policy. Tool actions use the Gateway form `target___tool`.

## Which API field

| File header | API field | Holds |
|---|---|---|
| `// definition.cedar` | `definition.cedar` | Standard Cedar: `permit`, `forbid`, `when { ... }` |
| `// definition.policy` | `definition.policy` | Guardrails (`when guardrails`), Dogwood temporal rules (`when temporal`), `suppressOutput` |

A statement uses one condition kind: standard, `when guardrails`, or `when temporal`. Do not combine them in one statement. Run both engines in `ENFORCE` mode with validation `FAIL_ON_ANY_FINDINGS`. A forbid that invokes a guardrail must name its actions and is validated with `IGNORE_ALL_FINDINGS`. `suppressOutput` needs an output field that the tool declares in an output schema.

## Default deny and one permit per role

Only an explicit `permit` allows a call. Give each role one scope and one tool.

```cedar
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
```

Avoid a permit with no `when`. It allows every authenticated caller that matches the scope.

## Amount limit with a human approval gate

A permit below the threshold and a forbid at or above it unless an approval token is present.

```cedar
@id("refund-permit-under-threshold")
permit (principal is AgentCore::OAuthUser,
        action == AgentCore::Action::"finance-tools___process_refund",
        resource == AgentCore::Gateway::"<<gateway_arn>>")
when { principal.hasTag("scope") && principal.getTag("scope") like "*finance:refund*" && context.input.amountUsd < 250 };

@id("refund-forbid-over-threshold-without-hitl")
forbid (principal is AgentCore::OAuthUser,
        action == AgentCore::Action::"finance-tools___process_refund",
        resource == AgentCore::Gateway::"<<gateway_arn>>")
when { context.input.amountUsd >= 250 && !(context.input has hitlApprovalToken) };
```

A `forbid` always wins over a `permit`. Approved large refunds need their own permit (`refund-permit-over-threshold-with-hitl` in the library). Without one, Cedar's default deny blocks them even with a token, because the forbid only lifts.

## Union of permits

Cedar allows a call when any permit matches and no forbid does. A scope-only permit for an action therefore makes a stricter permit for the same action useless. Before you add a stricter permit, find every permit for that action and tighten or remove the loose one.

When two conditions must both hold and they live in different policy kinds (a scope in standard Cedar, an approval in a Dogwood `when temporal` rule), do not give the scope its own permit. Keep one permit, the temporal one, and enforce the other condition with a forbid, which always wins:

```cedar
@id("finance-disburse-forbid-without-scope")
forbid (principal is AgentCore::OAuthUser,
        action == AgentCore::Action::"finance-tools___disburse_payment",
        resource == AgentCore::Gateway::"<<gateway_arn>>")
when { !(principal.hasTag("scope") && principal.getTag("scope") like "*finance:disburse*") };
```

## Dogwood temporal rule: require a prior approval

```
@id("disburse-permit-only-after-approval")
permit (principal is AgentCore::OAuthUser,
        action == AgentCore::Action::"finance-tools___disburse_payment",
        resource == AgentCore::Gateway::"<<gateway_arn>>")
when temporal {
  formerly within 1h AgentCore::Action::"policy-auditor___approve_claim"::response{
    eventResource: resource,
    output.claimId: context.input.claimId
  }
};
```

An action that is never permitted never records a `::response` event, so a temporal rule that looks for it never matches. Add a permit for the approving action first, and give that permit a `when` clause.

## Dogwood temporal rule: block read-then-exfiltrate

```
@id("forbid-public-read-then-private-write")
forbid (principal is AgentCore::OAuthUser,
        action == AgentCore::Action::"private-repo___write",
        resource == AgentCore::Gateway::"<<gateway_arn>>")
when temporal { formerly within 8h AgentCore::Action::"public-issue___read"::response };
```

Use a window no longer than the session limit (8 h, 28800 s). The read action needs its own permit, or no `::response` is recorded and the forbid never fires.

## Guardrails input rule

```
@id("mcp-input-forbid-prompt-injection")
forbid (principal, action, resource == AgentCore::Gateway::"<<gateway_arn>>")
when guardrails {
  BedrockGuardrails::PromptAttack(["PROMPT_INJECTION"], [context.input.query])["PROMPT_INJECTION"].confidenceScore.greaterThan(decimal("0.6"))
};
```

Confidence scores run from 0 to 1. A lower threshold blocks more and raises false positives. Measure on real traffic before you move it.

## Guardrails output rule

```
@id("mcp-output-suppress-sensitive-information")
suppressOutput (principal, action, resource == AgentCore::Gateway::"<<gateway_arn>>")
when guardrails {
  BedrockGuardrails::SensitiveInformation(["CREDIT_DEBIT_CARD_NUMBER"], [context.output.text])["CREDIT_DEBIT_CARD_NUMBER"].confidenceScore.greaterThan(decimal("0.5"))
};
```

## Review checklist

1. Every statement has a unique `@id`.
2. The file header names the API field, and the statements match it.
3. Each permit has a `when` clause and a pinned `resource`.
4. For each action, list all permits and forbids. Check that no loose permit undoes a strict one.
5. Each temporal rule's prerequisite action has a permit.
6. A fail-closed test shows the call is denied when the policy engine errors or is unreachable.
7. Run `validate_cedar_schema.py`, then the service validator with `FAIL_ON_ANY_FINDINGS`.
