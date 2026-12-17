# SOC 2 Trust Services Criteria mapping

This page maps the repository to the criteria of the AICPA Trust Services Criteria (TSC 2017, with the points of focus
revised in 2022) that a software repository can speak to: the 33 common criteria (CC1 to CC9, which cover Security and
are always in scope), Availability (A1), Confidentiality (C1) and Processing Integrity (PI1). For each criterion it
says what the repository gives you as evidence and what you still have to provide.

## What this page is and is not

SOC 2 is an attestation. A licensed CPA firm examines a service organization's controls and issues a report. A Type I
report covers the design of the controls at one date. A Type II report also covers whether they operated over a period
of time, usually from three to twelve months. Nothing in a repository can make a report, and no document can give a
"readiness percentage": the auditor decides, the criteria are not equal in size, and most of them are about people and
processes.

This repository is the code and configuration of one system. It is design evidence at most. It shows which controls
exist in the templates and the code, and which tests check them. It has not been deployed, and it has not produced any
operating evidence (access reviews, tickets, incident records, test results from a running system). It makes no claim
that any criterion is met.

The control statements in a SOC 2 report are written by your organization. The TSC are fixed. A control that satisfies
a criterion in one company can be different in another. Use this page as input to your own control descriptions.

Out of scope: the Privacy criteria (P1 to P8), because they concern the handling of personal information by the
organization as a whole. [GDPR_ERASURE.md](../GDPR_ERASURE.md) covers one part of that, the erasure of one person.

## Status values

| Status | Meaning |
|---|---|
| Evidence | The repository has the control in templates or code, and tests that check it. It still has to run in your account, and you still have to show that it operated. |
| Partial | The repository serves part of the criterion. The Gap column says what is left. |
| Not addressed | Nothing in the repository serves the criterion. It is for your organization, or AWS, or both. |

## Matrix

### CC1 Control environment

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC1.1 | Not addressed | | Integrity and ethical values: a code of conduct and its enforcement belong to the organization. |
| CC1.2 | Not addressed | | Board or equivalent oversight of internal control. |
| CC1.3 | Partial | `.github/CODEOWNERS`, `docs/HITL_APPROVAL.md` | The repository has a code owner, and the approval workflow defines who may decide a payment. An organization chart, reporting lines and defined authority are not in it. |
| CC1.4 | Not addressed | | Hiring, competence and training of the people who run the system. |
| CC1.5 | Not addressed | | Accountability of individuals for their control duties. |

### CC2 Communication and information

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC2.1 | Partial | `docs/SLO.md`, `docs/DRIFT_DETECTION.md` | Alarms and structured logs produce information about the controls. Their quality has not been tested on a running system. |
| CC2.2 | Partial | `docs/ARCHITECTURE.md`, `docs/RUNBOOK.md`, `docs/HITL_APPROVAL.md` | Internal documentation of the design and of what to do on an alarm exists. Delivery to staff and acknowledgement are yours. |
| CC2.3 | Partial | `SECURITY.md` | A route for outsiders to report vulnerabilities. Communication with customers and other external parties is not covered. |

### CC3 Risk assessment

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC3.1 | Partial | `docs/PROJECT_CONTEXT.md`, `docs/SLO.md` | Technical objectives (availability, latency, error rate) are stated. Business objectives are not. |
| CC3.2 | Partial | `docs/THREAT_MODEL.md`, `red-team/FINDINGS.md`, `red-team/scenarios` | Threats are identified and tracked to a fix. A periodic, documented risk assessment with owners is yours. |
| CC3.3 | Partial | `docs/HITL_APPROVAL.md`, `control-library/cedar` | Fraud risk in payments is addressed in design: approval by another person, forbids on scope pairs. The assessment itself is not written. |
| CC3.4 | Partial | `docs/adr/0001-wildcard-resources.md`, `docs/DRIFT_DETECTION.md` | Wildcards need an ADR, and drift is checked daily when set up. There is no process that reassesses risk when the business changes. |

### CC4 Monitoring activities

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC4.1 | Partial | `.github/workflows/ci.yml`, `.github/workflows/drift-detection.yml`, `red-team/runner.py` | Tests and the red-team run on every push, and drift runs daily when configured. The drift workflow is not running, and the red-team harness models the policy engine. Independent evaluations are yours. |
| CC4.2 | Partial | `red-team/FINDINGS.md`, `SECURITY.md` | Deficiencies are written down with their fixes. Reporting them to management or the board is yours. |

### CC5 Control activities

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC5.1 | Partial | `control-library/catalog.yaml`, `scripts/kiro-hooks/validate_controls.py` | Controls are written as code and validated in CI. Selection against your risks is yours. |
| CC5.2 | Partial | `infra/terraform`, `infra/cdk`, `scripts/build_lambdas.py` | Infrastructure is code in two stacks that are tested for parity, and the packages build the same twice. Access to the build and the cloud account is yours. |
| CC5.3 | Partial | `docs/RUNBOOK.md`, `docs/DRIFT_DETECTION.md`, `docs/GDPR_ERASURE.md` | Procedures are written next to the code. Policies approved by management are yours. |

### CC6 Logical and physical access

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC6.1 | Evidence | `control-library/cedar`, `packages/strands-agentcore-shield/src/strands_agentcore_shield/obo_identity.py`, `infra/terraform/modules/security-foundation/cognito.tf`, `infra/terraform/modules/identity-obo`, `docs/adr/0001-wildcard-resources.md` | Cedar denies by default. Tokens are verified and exchanged for narrower ones. Roles name their resources. The Cognito pool requires a TOTP authenticator of every user by default (`mfa_configuration`, `cognitoMfaConfiguration`). Cognito sets this for the whole pool, not per group, and whether a deployed pool enforces it was not checked. |
| CC6.2 | Partial | `infra/terraform/modules/security-foundation/cognito.tf` | No public sign-up, and the approver group starts empty. The process that registers, approves and reviews users before credentials are issued is yours. |
| CC6.3 | Partial | `control-library/cedar`, `docs/HITL_APPROVAL.md`, `infra/terraform/modules/security-foundation/cognito.tf` | Access is by scope, tenant and group, and no token may both review and pay. Access reviews and removal on leaving are yours. |
| CC6.4 | Not addressed | | Physical access to the data centers is AWS's. Cite the AWS SOC report as a subservice organization, and cover your own offices and devices yourself. |
| CC6.5 | Partial | `tools/gdpr-erasure`, `docs/GDPR_ERASURE.md` | Erasure of one person's data exists. Disposal of hardware and media is AWS's. Logs expire by retention and cannot be erased per person. |
| CC6.6 | Evidence | `packages/strands-agentcore-shield/src/strands_agentcore_shield/safe_input.py`, `infra/terraform/modules/org-scps`, `infra/terraform/modules/gateway-policy` | Tools are reachable only through the Gateway. URL arguments are checked against loopback, private and metadata addresses. A service control policy limits the AWS MCP service. There is no web application firewall or egress filter in this repository. |
| CC6.7 | Evidence | `infra/terraform/modules/security-foundation/alerts.tf`, `infra/terraform/modules/gateway-policy/targets.tf`, `interceptors/response-pii-scrubber` | Topics and buckets deny insecure transport and use the project key. The response scrubber removes credentials and personal data from tool output. |
| CC6.8 | Partial | `interceptors/mcp-schema-pin-guard`, `.github/workflows/security.yml`, `.github/dependabot.yml`, `docs/SECURITY_SCANNING.md`, `uv.lock` | Tool definitions are pinned, workflow actions are pinned by commit, dependencies are installed from a lock file, and weekly scans and update pull requests are defined. The scans have not run on GitHub yet, eight high JavaScript findings are accepted without an exploitability review, and there is no malware scanning. |

### CC7 System operations

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC7.1 | Partial | `.github/workflows/drift-detection.yml`, `docs/DRIFT_DETECTION.md`, `.github/workflows/security.yml` | Configuration drift is checked daily when set up, and the workflow is not running. Dependency and Terraform scans are defined, run weekly, and have not run on GitHub yet. Scanning of running systems is not covered. |
| CC7.2 | Partial | `docs/SLO.md`, `infra/terraform/modules/slo`, `interceptors/memory-poisoning-guard`, `infra/terraform/modules/audit-trail`, `docs/AUDIT_LOGGING.md` | Burn-rate, latency, policy-denial and drift alarms, a memory guard that scores writes, and an optional CloudTrail trail with Object Lock for the Bedrock and AgentCore calls. None has run in a real account, and CloudWatch Logs of the functions are not immutable. |
| CC7.3 | Partial | `docs/RUNBOOK.md` | Each alarm has a section that says what to check. Classifying an event as an incident, and recording it, is yours. |
| CC7.4 | Partial | `docs/RUNBOOK.md`, `SECURITY.md` | Steps for each alarm and a route for reports. No communication plan, on-call rota or exercise. |
| CC7.5 | Partial | `docs/RUNBOOK.md`, `docs/RECOVERY.md`, `docs/GDPR_ERASURE.md` | Tables have point-in-time recovery, and the runbook says what to do after an incident. Recovery procedures are written for each store. None has been run, and no recovery time is known. |

### CC8 Change management

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC8.1 | Partial | `.github/workflows/ci.yml`, `.github/CODEOWNERS`, `docs/adr/0001-wildcard-resources.md`, `scripts/build_lambdas.py` | Every push runs lint, the control checks, the stack parity check, Terraform and CDK tests, the red-team run and a reproducible package build. Required reviews and branch protection are GitHub settings that this repository cannot show. There is one code owner, so no second reviewer. A manual review of the Terraform plan is not recorded. |

### CC9 Risk mitigation

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| CC9.1 | Not addressed | | Business disruption, insurance and continuity planning. |
| CC9.2 | Partial | `.github/workflows/ci.yml`, `interceptors/mcp-schema-pin-guard`, `docs/adr/0001-wildcard-resources.md` | Third-party code is pinned: actions by commit, tool schemas by hash. There is no vendor register or review of AWS, the identity provider or the model provider. |

### A1 Availability

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| A1.1 | Partial | `docs/SLO.md`, `infra/terraform/modules/slo`, `scripts/load_test.py`, `infra/terraform/modules/canary`, `docs/CANARY.md` | Objectives, a dashboard, burn-rate and throttle visibility, a load test, and an optional canary that probes the Gateway every five minutes. No capacity plan, and no measurement from a running system. |
| A1.2 | Partial | `infra/terraform/modules/gateway-policy/targets.tf`, `infra/terraform/modules/hitl/main.tf`, `infra/terraform/modules/gdpr-erasure/main.tf`, `docs/RECOVERY.md` | Point-in-time recovery, deletion protection and versioning on the stateful tables and the schema bucket, and a page that lists every stateful resource with its protection (a test keeps it current). Multi-zone behavior is what each AWS service gives. Nothing backs up AgentCore Memory or the Cognito users, and there is no cross-region copy. |
| A1.3 | Partial | `docs/RECOVERY.md` | Five recovery drills are written with their pass criteria and an empty record. None has been run, so there is no result to show an auditor. |

### C1 Confidentiality

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| C1.1 | Partial | `packages/strands-agentcore-shield/src/strands_agentcore_shield/memory_namespace.py`, `interceptors/memory-poisoning-guard`, `interceptors/response-pii-scrubber`, `infra/terraform/modules/security-foundation/kms.tf` | Data is separated by tenant and actor, scrubbed on the way out and encrypted with a key that rotates every year. There is no data classification policy, and the rotation is a setting in the template, not a record. |
| C1.2 | Partial | `tools/gdpr-erasure`, `docs/GDPR_ERASURE.md` | Erasure of one person exists, and log groups expire by retention. A retention schedule for each kind of data is not written. |

### PI1 Processing integrity

| Criterion | Status | Evidence | Gap |
|---|---|---|---|
| PI1.1 | Partial | `tools/mcp-lambdas/schemas`, `control-library/catalog.yaml` | Tools have input schemas and controls have declared parameters. Specifications of what the whole system must process, and for whom, are yours. |
| PI1.2 | Evidence | `interceptors/mcp-schema-pin-guard`, `interceptors/request-pipeline`, `packages/strands-agentcore-shield/src/strands_agentcore_shield/safe_input.py`, `red-team/pbt` | Tool calls are checked against pinned schemas, identifiers and namespaces are validated, and property-based tests exercise the invariants. |
| PI1.3 | Partial | `control-library/cedar`, `tools/step-functions`, `tools/mcp-lambdas` | Policies deny by default, and a payment needs an approval that is single use and tied to the claim. Completeness and timeliness of processing are not measured. |
| PI1.4 | Partial | `interceptors/response-pii-scrubber`, `control-library/guardrails` | Output is scrubbed and guardrails can suppress it. Accuracy of what an agent says is not tested. |
| PI1.5 | Partial | `infra/terraform/modules/hitl/main.tf`, `infra/terraform/modules/lambdas/main.tf` | Stored items are encrypted, protected against deletion and recoverable to a point in time. Integrity checks of stored data are not covered. |

## Summary of the matrix

| Status | Criteria |
|---|---|
| Evidence | 4 |
| Partial | 33 |
| Not addressed | 6 |
| **Total** | **43** |

This is a count of rows. It is not a score, and a criterion marked Evidence is not met until your auditor says so.

## What you have to produce

For a Type II report the auditor samples evidence from the whole period. The repository cannot produce any of it:

- Management's description of the system and its written assertion.
- Policies approved by management, a risk assessment, a code of conduct, training records and background checks.
- Access reviews, records of joiners and leavers, and the list of who holds the approver group.
- Pull request reviews and approvals for the changes in the period, and the plan or the deployment record of each.
- Incident records, alarm responses and the post-incident notes the runbook asks for.
- A recovery test and its result.
- A vendor list with the reviews of AWS, the identity provider and the model provider, and the AWS SOC report.
- The complementary user entity controls you expect from customers.

## Gaps and what to do

1. **Evidence of operation.** Deploy to a development account, turn the alarms and the drift workflow on, and start
   collecting records. Without them there is nothing for a Type II period.
2. **MFA.** The pool requires TOTP by default (CC6.1). It is pool-wide: Cognito cannot require it for one group, and a
   machine client is not covered, so keep its secret in a secret store.
3. **Review of changes (CC8.1).** Turn on branch protection and required reviews in GitHub, and add a second code owner.
4. **Vulnerability and dependency scanning (CC6.8, CC7.1).** The scans exist. Read the accepted findings in
   `security/` against how the code uses them, and keep their review dates current.
5. **Recovery (CC7.5, A1.2, A1.3).** Run the drills in `docs/RECOVERY.md` and fill in the record, decide what to do
   about AgentCore Memory and the Cognito users (nothing here backs them up), and copy the stateful data to a second
   region if your commitments need it.
6. **Organizational criteria (CC1, CC2, CC3, CC9).** These need policies and people. Start with a risk assessment and
   a vendor register.
7. **Data classification and a retention schedule (C1.1, C1.2).**
8. **Quantified processing checks (PI1.3 to PI1.5).** Measure completeness, timeliness and accuracy where your
   commitments name them.

## Not verified

- The criteria IDs and titles come from the 2017 TSC with the 2022 points of focus, as published by the AICPA and
  repeated by secondary sources. The text of each criterion is not reproduced here. Read the AICPA publication.
- Nothing has been reviewed by an auditor or a compliance professional.
- No control was exercised in a running account. Alarms, the drift workflow and the erasure function have only run
  against mocks and offline tests.
- Branch protection, required reviews and Actions log retention are GitHub settings. They could not be checked from the
  repository.
