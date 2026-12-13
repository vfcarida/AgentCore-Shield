# NIST AI RMF 1.0 mapping

This page maps the controls in this repository to the 19 categories of the NIST AI Risk Management Framework 1.0
(NIST AI 100-1, January 2023). The framework has four functions (GOVERN, MAP, MEASURE, MANAGE), 19 categories and 72
subcategories. It is voluntary, and NIST expects an organization to build a profile (a chosen subset) instead of
meeting every item.

## What this mapping is and is not

AgentCore Shield is a set of security controls around agents: a Gateway with interceptors, Cedar policies, a human
approval step, memory and A2A guards, and monitoring. It is not an AI system with a purpose, users or a model of its
own, and it makes no claim of conformance to the framework. Most of GOVERN and MAP is about how an organization works
(policy, people, impact assessment), and a code repository cannot supply that. This page therefore says, per category,
what the repository gives you as evidence and what the adopting organization still has to do.

The mapping is at category level. Subcategories are not mapped one by one, and the repository has not been reviewed by
an assessor. The percentage of "covered" categories is deliberately not given: the categories differ in size, and a
count would suggest a compliance score that does not exist.

## Status values

| Status | Meaning |
|---|---|
| Evidence | The repository has working controls or measurements that serve the category, and tests or alarms that check them. |
| Partial | The repository serves part of the category. The Gap column says what is left. |
| Not addressed | Nothing in the repository serves the category. The adopting organization has to do the work. |

## Matrix

| Category | Status | Evidence | Gap |
|---|---|---|---|
| GOVERN 1 | Partial | `control-library/cedar`, `docs/adr/0001-wildcard-resources.md`, `scripts/kiro-hooks/validate_controls.py` | Controls are written as code and checked in CI. The organization's AI risk policy, legal and regulatory review are not in the repository. |
| GOVERN 2 | Partial | `docs/HITL_APPROVAL.md`, `tools/step-functions` | Who may approve a payment is defined (scope, the `approvers` group, tenant, not the requester). Named owners, escalation and a CODEOWNERS file are not defined. |
| GOVERN 3 | Not addressed | | Workforce diversity and accessibility are an organization matter. |
| GOVERN 4 | Partial | `red-team/FINDINGS.md`, `SECURITY.md` | Findings are written down with their fixes and limits, and there is a disclosure policy. A risk culture needs training and incentives the repository cannot hold. |
| GOVERN 5 | Partial | `SECURITY.md` | Outside researchers have a reporting path. Engagement with users, affected people and other AI actors is not covered. |
| GOVERN 6 | Partial | `interceptors/mcp-schema-pin-guard`, `tools/registry-publisher`, `packages/strands-agentcore-shield` | Tool schemas are pinned and changes are denied, and A2A Agent Cards are verified before use. Contract terms and vendor review for the model provider are not covered. |
| MAP 1 | Partial | `docs/ARCHITECTURE.md`, `docs/PROJECT_CONTEXT.md` | The architecture and trust boundaries are documented. The intended use, users and deployment context belong to each adopting system. There is no separate threat model document. |
| MAP 2 | Partial | `red-team/scenarios`, `README.md` | Risks are categorized with OWASP ASI01-10 and MCP01-10. Classifying the AI system by the organization's own risk tiers is not covered. |
| MAP 3 | Partial | `docs/FINOPS_AND_BUDGET.md`, `benchmarks` | Cost and spend limits are documented. Benefits and the intended purpose of an agent are not measured here. |
| MAP 4 | Partial | `red-team/scenarios`, `red-team/FINDINGS.md`, `interceptors/mcp-schema-pin-guard` | Risks of tools, third-party tool servers and A2A peers are modeled as scenarios (supply chain, rug pull, shadow server). The risks of the model itself are not assessed. |
| MAP 5 | Not addressed | | No impact assessment for individuals, groups or society. The adopting organization has to do it. |
| MEASURE 1 | Evidence | `docs/SLO.md`, `infra/terraform/modules/slo`, `scripts/load_test.py`, `red-team/runner.py` | Availability, latency and error objectives are defined on AgentCore's own metrics, and red-team results are reproducible offline. Live values need a deployed stack. |
| MEASURE 2 | Partial | `red-team/pbt`, `red-team/scenarios`, `interceptors/response-pii-scrubber`, `interceptors/memory-poisoning-guard`, `control-library/tests` | Security, resilience and privacy controls are tested, including property-based invariants. Validity, fairness, bias and explainability of model output are not evaluated. |
| MEASURE 3 | Evidence | `.github/workflows/drift-detection.yml`, `docs/DRIFT_DETECTION.md`, `docs/SLO.md` | Drift is checked daily and burn-rate and security alarms track risk over time. They need a deployed stack and an alarm recipient. |
| MEASURE 4 | Partial | `red-team/FINDINGS.md` | Red-team runs found defects in the controls (F1 to F12), and each fix added a test. Feedback from users and domain experts is not collected. |
| MANAGE 1 | Partial | `red-team/FINDINGS.md`, `infra/terraform/modules/slo` | Findings are tracked to a fix, and alarms notify an SNS topic. The repository has no severity scale and no rule for ranking risks against business impact. |
| MANAGE 2 | Partial | `control-library/cedar`, `control-library/guardrails`, `control-library/workflows`, `tools/step-functions` | Controls fail closed, and payments of 250 USD or more wait for a human decision. A plan that weighs benefits against these controls is not covered. |
| MANAGE 3 | Partial | `interceptors/mcp-schema-pin-guard`, `tools/registry-publisher`, `infra/terraform/modules/org-scps` | Third-party tool schemas are pinned, and a service control policy limits which AWS MCP service may act for a principal. Monitoring of a model provider is not covered. |
| MANAGE 4 | Partial | `docs/SLO.md`, `docs/HITL_APPROVAL.md`, `infra/terraform/modules/hitl` | Alarms and approver notifications exist. There is no incident runbook, no communication plan and no recovery procedure. |

## Gaps and what to do

1. **GOVERN 3 and MAP 5 have no evidence.** The adopting organization must supply a workforce policy and an impact
   assessment. The repository cannot.
2. **No incident runbook (MANAGE 4).** Alarms say that something is wrong and not what to do. A runbook for each alarm
   in `docs/SLO.md` is the most useful addition.
3. **No threat model document (MAP 1).** The architecture document and the red-team scenarios hold the material, but
   they are not in one place.
4. **No fairness, explainability or validity evaluation (MEASURE 2).** These concern the model and the agents'
   output. This repository does not test them.
5. **No user or expert feedback loop (MEASURE 4, GOVERN 5).** The only feedback today is from the red-team runs and
   from people who report a vulnerability.
6. **No named owners (GOVERN 2).** Add a CODEOWNERS file when the project has maintainers to name.

## Not verified

- The mapping has not been reviewed by an assessor or against the NIST AI RMF Playbook.
- Subcategory text is not reproduced. Read AI 100-1 for the exact wording of each category.
- Alarms, dashboards and notifications are defined in code and have not run in a live account.
- The red-team results come from the offline harness, which models the Gateway policies. The AgentCore policy
  validator has not run them.
