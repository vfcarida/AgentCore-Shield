# Governance

## Maintainers

AgentCore Shield has one maintainer today, [@vfcarida](https://github.com/vfcarida), who owns the whole repository
(`.github/CODEOWNERS`). One maintainer means one point of failure. The project wants more, and this file changes when
it has them.

A contributor becomes a maintainer after sustained, reviewed contributions, by the decision of the current maintainers.
CODEOWNERS is updated at the same time.

## How decisions are made

- Day-to-day changes are decided in pull request review.
- A decision that is hard to reverse goes in an Architecture Decision Record in `docs/adr/`. Examples: a new trust
  boundary, a new wildcard permission, a dependency on a new service, a change to what is open. The ADR is reviewed
  like code. An accepted ADR is not rewritten; a new ADR supersedes it.
- Security reports follow [SECURITY.md](SECURITY.md). They are handled privately and take priority over other work.
- If maintainers disagree, the ADR records the options and the reasons. With one maintainer, that person decides.

## What is open, and the extension seams

Everything in this repository is open source under the Apache License 2.0 and stays so. That includes the control
library, the interceptors, the SDK, the agents, both infrastructure stacks, the red-team corpus and the Kiro Power. The
project does not move a published feature behind a license.

A company that builds a product or managed service on this project extends it through these seams, without forking
the core:

| Seam | Where | What it takes |
|---|---|---|
| Caller identity | `JwtVerifier` and the key resolver in `strands_agentcore_shield.request_identity`; the Cognito user pool and tenant-claim trigger in both stacks | Any OIDC issuer whose access tokens carry `sub`, a tenant claim and scopes |
| On-behalf-of exchange | `AgentCoreOBOClient` and the `identity-obo` module or construct | An OAuth2 credential provider |
| Policies | `control-library/` with `catalog.yaml` | More Cedar, Dogwood or guardrail statements, rendered by both stacks |
| Request and response checks | The guards in `run_request_chain` and the response transform (`strands_agentcore_shield.gateway_interceptor`) | Another guard in the one REQUEST Lambda |
| Alerts | `SnsAlertSink` and the alerts topic | Any SNS subscriber |
| Evidence | `red-team/scenarios` and the runner | More scenario files |

The red-team corpus cites the OWASP Top 10 lists by their identifiers. The text of the OWASP MCP Top 10 is licensed
CC BY-NC-SA 4.0, so it is not copied into this repository.
