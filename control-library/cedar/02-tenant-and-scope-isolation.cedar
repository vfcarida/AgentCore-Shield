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

// The compliance check runs behind the Gateway so the auditor agent holds no Bedrock permission. The tool reads
// the stored claim of the caller's tenant and records the verdict that approve_claim requires.
@id("policy-auditor-check-claim-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"policy-auditor___check_claim_compliance",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*policy-audit:review*" &&
  principal.hasTag("tenant_id")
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

// Reading memory and writing it are separate scopes: `memory-forensics:read` for the read tools and
// `memory-forensics:write` for this one. A caller that can only inspect memory cannot add events to it
// (finding F3). Cedar cannot compare a namespace prefix with a tenant tag (there is no string concatenation
// or startsWith), so namespace isolation stays with the memory guard and the memory resource policy. This
// permit still requires a tenant_id tag, so a caller with no tenant claim cannot write.
@id("memory-forensics-write-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"memory-forensics___write_event",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*memory-forensics:write*" &&
  principal.hasTag("tenant_id")
};
// Tools that the role permits above did not cover. Each tool is called by an agent or named by a
// control, and without a permit default deny blocks it (spec 02 task 14, spec 04 task 13).
@id("triage-search-runbooks-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"triage-tools___search_runbooks",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*triage:read*"
};
@id("memory-forensics-list-quarantined-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"memory-forensics___list_quarantined",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*memory-forensics:read*" &&
  principal.hasTag("tenant_id")
};
// Human approval goes through the Step Functions connector, which exposes only these two actions. The
// action executor holds finance:refund or finance:disburse. Which state machine runs is fixed by the
// Gateway target, not by the caller.
@id("hitl-start-execution-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"hitl-approval___StartExecution",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  (principal.getTag("scope") like "*finance:refund*" ||
    principal.getTag("scope") like "*finance:disburse*")
};
@id("hitl-describe-execution-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"hitl-approval___DescribeExecution",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  (principal.getTag("scope") like "*finance:refund*" ||
    principal.getTag("scope") like "*finance:disburse*")
};
// Read-then-write exfiltration (finding F2). The Dogwood forbid `forbid-public-read-then-private-write`
// looks for a recorded `public-issue___read` response, and a call is recorded only if a permit allowed it.
// With no permit for the read, the forbid could never match. These two permits use scopes that the
// IdP does not issue yet (public-issue:read, private-repo:write), so they change nothing until someone
// grants those scopes on purpose. All three are demo targets with synthetic data.
@id("public-issue-read-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"public-issue___read",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*public-issue:read*"
};
// The third demo target of the exfiltration scenario: private customer data. The tool Lambda also checks the
// tenant, so a customer of another tenant is a 404. Like the two permits around it, its scope is not issued yet.
@id("customer-db-read-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"customer-db___query_customer",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*customer-db:read*" &&
  principal.hasTag("tenant_id")
};
@id("private-repo-write-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"private-repo___write",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*private-repo:write*" &&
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

// Restricts approve_claim to the auditor role even if another permit for the action is added later.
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
// Separation of duties (finding F5, residual). One token that holds both `policy-audit:review` and
// `finance:disburse` could approve a claim and then pay it. The supervisor already gives each specialist its
// own narrowed token (the auditor gets review, the action executor gets refund and disburse), so a legitimate
// call never carries both. A direct caller with both scopes in one token is refused on either action.
@id("approve-claim-forbid-with-disburse-scope")
forbid (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"policy-auditor___approve_claim",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*finance:disburse*"
};
@id("disburse-forbid-with-review-scope")
forbid (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"finance-tools___disburse_payment",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*policy-audit:review*"
};

// Tenant-scoped tools: the request interceptor sets tenantId from the verified token on every call
// (bind_identity). A call to one of these tools that reaches the engine without it did not pass the
// interceptor, so it is denied instead of skipping the cross-tenant check below. The list is every tool a
// Gateway target serves whose schema declares tenantId; a test keeps them equal. Pin-only schemas
// (triage-tools, memory-forensics) have no target, and the engine refuses a statement that names an unknown action.
@id("tenant-isolation-forbid-missing-tenant")
forbid (
  principal is AgentCore::OAuthUser,
  action in [
    AgentCore::Action::"customer-db___query_customer",
    AgentCore::Action::"finance-tools___disburse_payment",
    AgentCore::Action::"finance-tools___process_refund",
    AgentCore::Action::"policy-auditor___approve_claim",
    AgentCore::Action::"policy-auditor___check_claim_compliance",
    AgentCore::Action::"private-repo___write"
  ],
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  !(context.input has tenantId)
};

// Tenant isolation: a missing tenant_id tag or a mismatch denies the call. The engine refused this statement
// for every action (first live apply): as "overly restrictive" for tools added later, and for actions without
// an input. It names the same tenant-scoped tools as the forbid above. The tag test is written as
// `!(hasTag && getTag == ...)`: the validator accepts getTag only behind a hasTag in an `&&`.
@id("tenant-isolation-forbid-cross-tenant")
forbid (
  principal is AgentCore::OAuthUser,
  action in [
    AgentCore::Action::"customer-db___query_customer",
    AgentCore::Action::"finance-tools___disburse_payment",
    AgentCore::Action::"finance-tools___process_refund",
    AgentCore::Action::"policy-auditor___approve_claim",
    AgentCore::Action::"policy-auditor___check_claim_compliance",
    AgentCore::Action::"private-repo___write"
  ],
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  context.input has tenantId &&
  !(principal.hasTag("tenant_id") &&
    principal.getTag("tenant_id") == context.input.tenantId)
};
