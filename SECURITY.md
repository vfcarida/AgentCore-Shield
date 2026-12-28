# Security policy

AgentCore Shield is a security project, so a weakness in it matters more than in most code. Thank you for reporting one
privately.

## Supported versions

The project is at version 0.1.0. The Terraform stack was applied once to a sandbox account and destroyed
([docs/LIVE_RUN_2026-12.md](docs/LIVE_RUN_2026-12.md)); there is no production deployment (see the status table in the [README](README.md)). There are no release branches. Only the latest commit of `main` is supported: a fix goes there, and
you are asked to confirm a report against it.

## Report a vulnerability

**Do not open a public issue, pull request or discussion for a vulnerability.**

Use GitHub's private reporting: on the [Security tab of the repository](https://github.com/vfcarida/AgentCore-Shield/security),
choose **Report a vulnerability**, or open
[the advisory form](https://github.com/vfcarida/AgentCore-Shield/security/advisories/new) directly. Only the maintainers
can see the report.

If that button is not there, open a public issue titled "Security contact request" with **no details of the problem**,
and the maintainers will reply with a private way to send it.

Please include:

- what the weakness is and which file, control or module is affected;
- the steps to reproduce it, and the commit you tested on;
- what an attacker gains, and any conditions (a role, a flag such as `enable_demo_scopes`, mock mode or a deployed stack);
- a fix or a mitigation, if you have one.

## What to expect

These are targets of a small project, not contractual deadlines:

| Step | Target |
|---|---|
| Acknowledge the report | 7 days |
| Say whether we can reproduce it and how serious we think it is | 30 days |
| Fix, or agree a plan with you | 90 days from the report |
| Publish the advisory | When the fix is out, or 90 days after the report, whichever comes first |

We ask you to keep the report private until then. If we cannot fix it in 90 days we will tell you why and agree a new
date with you rather than go silent. If a vulnerability is already being exploited, tell us, and we will move faster.

## Coordinated disclosure

1. You report privately.
2. We acknowledge it and try to reproduce it.
3. We write and test a fix, and tell you when it is ready.
4. We agree the publication date with you.
5. We publish the fix and a GitHub security advisory together, with credit to you if you want it, and request a CVE
   when the issue qualifies.

## Scope

**In scope**, in this repository:

- the SDK (`packages/strands-agentcore-shield`), the interceptors, the tool and approval Lambdas, and the registry publisher;
- the control library (`control-library/`): the Cedar and Dogwood policies, the guardrail configuration and the SCP;
- the Terraform and CDK code (`infra/`), including IAM policies and resource policies;
- the frontend and its static export, and the CI workflows (`.github/workflows/`).

**Out of scope:**

- Amazon Bedrock, AgentCore, Cognito or any other AWS service itself. Report those to AWS
  ([AWS vulnerability reporting](https://aws.amazon.com/security/vulnerability-reporting/)).
- Weaknesses in a dependency. Report them upstream. Tell us if our version or our use of it makes it worse.
- Gaps that [`red-team/FINDINGS.md`](red-team/FINDINGS.md) already lists as open or unverified.
- The fake secrets and personal data in test fixtures and cassettes. They are made up on purpose.
- Social engineering, physical attacks, and denial of service by sheer volume.

## Doing research safely

- Test against your own checkout, mock mode or your own AWS account. Do not attack anyone else's deployment of this code.
- Do not read, change or keep data that is not yours. Stop and report once you have shown the problem.
- Do not put real secrets or personal data in a report.

We will not take legal action against research that follows this policy and is done in good faith, and we will say so
to anyone who asks. This is the maintainers' statement. It does not bind AWS, your employer or anyone else, and it is not
legal advice.

## Recognition

There is no bug bounty. With your consent we credit you in the advisory and the commit that fixes the issue.

## Open findings

The weaknesses that the project's own red-team runs found, and what is still open, are in
[`red-team/FINDINGS.md`](red-team/FINDINGS.md). The controls and what is real or modeled are described in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

*Last updated: 2026-12-12.*
