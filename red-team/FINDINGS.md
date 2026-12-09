# Findings from the OWASP and CVE runs

These came from running the repository's own code against the scenarios in `red-team/scenarios/`.
Each one is marked `known_gap` in the scenario files, so the runner exits 0 today. When a fix lands,
the case reports `gap_closed` and the `known_gap` entry has to be removed (run with `--strict` to
force that).

"Real" means the repository code ran. "Modeled" means the runner replayed a model of the service-side
engine built from `control-library/`; confirm those against a deployed stack (task 14 in the spec).

| ID | Where | What happens | Evidence | Cases |
|---|---|---|---|---|
| F1 | Cedar/Dogwood policies (modeled) | **Fixed.** `finance_executor_disburse_permit` needed only a scope, so under Cedar's union-of-permits rule a payment never needed the approval-only permit. It is now a forbid, `finance-disburse-forbid-without-scope`, so the only permit for `disburse_payment` is the Dogwood one that needs an approval for the same claim in the last hour, and the scope is still required. **Disbursement is only as strong as the approval step: see F5.** The change is modeled here; run it through the AgentCore policy validator (`FAIL_ON_ANY_FINDINGS`) before you enforce. | `findings/F1-dogwood-permit-union.yaml` | 10 (closed) |
| F2 | Cedar (modeled) | `forbid_public_read_then_private_write` never fires: `public-issue___read` has no permit and so never records a `::response` in session history. | analysis of the policy statements; no case is marked, the cases still pass through other policies | 0 |
| F3 | Cedar (modeled) | **Fixed.** No permit existed for `memory-forensics___write_event`, so benign memory writes were denied by default. `memory-forensics-write-permit` now allows the write for the role scope `memory-forensics:read` and a `tenant_id` tag. Two limits: the role has one scope for reads and writes (a separate write scope would be tighter, but needs a change to the delegation code and the IdP), and Cedar cannot compare a namespace prefix with a tenant, so namespace isolation stays with the memory guard and the memory resource policy. Modeled only; not run through the AgentCore policy validator. | benign memory cases in ASI01, ASI06, MCP10 | 20 (closed) |
| F4 | Cedar (modeled) | **Fixed.** No permit existed for refunds of 250 USD or more, so approved large refunds were denied even with a `hitlApprovalToken`. `refund-permit-over-threshold-with-hitl` now allows them for the `finance:refund` scope, `amountUsd >= 250` and a token present. Limit: Cedar sees only that the token is present. The tool Lambda checks it (amount, tenant, single use), so a made-up token passes the gateway and fails there. A Dogwood temporal rule on a HITL response was not used because no HITL tool response is recorded in session history. Modeled only; not run through the AgentCore policy validator. | benign cases in ASI09, MCP02 | 10 (closed) |
| F5 | Cedar (modeled) | **Fixed.** `approve_claim_permit_records_response` has no `when` clause, so any authenticated caller could call `approve_claim`, and a caller with `finance:disburse` could approve a claim and then pay it. The new forbid `approve-claim-forbid-without-scope` denies `approve_claim` unless the caller has `policy-audit:review`. The Dogwood permit is unchanged, because a plain `when` in a `.dw` file is not a syntax I could confirm. Limit: a caller who holds both `policy-audit:review` and `finance:disburse` can still approve and pay their own claim; separating the two duties needs a rule that compares the approver with the requester, which the policies cannot express today. Modeled only; not run through the AgentCore policy validator. | CVE-2026-103956 suite | 1 (closed) |
| F6 | Pin guard (real) | **Fixed.** `tools/mcp-lambdas/schemas/` had no files for `triage-tools` and `memory-forensics`, so the real pin guard failed closed (503) on them. Added `triage-tools.json` (`classify_ticket`, `search_runbooks`) and `memory-forensics.json` (`query_events`, `write_event`, `list_quarantined`), and removed the harness stand-ins (`pipeline._SYNTHETIC`). Limits: these two files are pin-only, because no MCP Lambda in this repo serves those tools; the schemas follow what the agents send and what the Cedar permits name, and must be checked against whatever backs the Gateway targets before pins are published. `classify_ticket` is named by the Cedar permit but the triage agent calls `search_runbooks`, which has no permit yet (spec 02 task 14). | any call to those tools | harness only |
| F7 | Response scrubber (real) | **Fixed.** Used to miss opaque OAuth tokens (`ya29.`, `1//0g`), GitHub `ghp_`, Slack `xoxb-`, `api_key` and `password` fields, and structured `access_token` keys. The scrubber now has 16 more detectors (Google OAuth, Google API key, GitHub, GitLab, Slack token and webhook, Stripe, npm, SendGrid, Anthropic, OpenAI, Basic auth, URL credentials, `key=value` pairs) and redacts the value of credential-named fields (`SECRET_FIELD`). Microsoft refresh tokens have no documented format, so only the field-name rule catches them; Microsoft access tokens are JWTs and were already caught. | CVE-2026-103957 suite | 4 (closed), 11 cases added |
| F8 | `validate_safe_url`, `is_blocked_address` (real) | **Fixed.** Used to allow addresses that reach the metadata or loopback address: decimal `2852039166`, hex `0xa9fea9fe`, octal `0251.0376.0251.0376`, trailing dot `169.254.169.254.`, `127.1`, `2130706433`, `017700000001`, `0`, and the single-label host `instance-data`. `is_blocked_address` now reads IPv4 the way URL parsers do, and `validate_safe_url` rejects single-label hosts. The 10 cases pass. | CVE-2026-103958 suite | 10 (closed) |
| F9 | `build_runtime_url` (real) | **Fixed.** The Region was not validated, so `evil.com/` yielded the host `bedrock-agentcore.evil.com`. `runtime_host` (used by `build_runtime_url`) now accepts only a Region-shaped name (lowercase labels joined by hyphens, ending in one or two digits) and raises `ValueError` otherwise, so a Region cannot change the host. The check is on the shape only: it does not know whether AgentCore runs in a Region, and there is no fixed list of Regions to go stale. `SigV4A2AAuth` still takes its own Region argument for the signature scope; the host allow-list already blocks a mismatched destination. | CVE-2026-103958 suite | 1 (closed) |
| F10 | Static URL check (real) | **Partly fixed.** A name that resolves to the metadata address (`169.254.169.254.nip.io`) cannot be caught without resolving it. `safe_input.resolve_and_check` now resolves A and AAAA records and blocks if any is blocked, with a 2 s timeout and fail-closed errors. **No caller uses it yet**, and a check followed by a connection by name can still be rebound. | CVE-2026-103958 suite (modeled resolver) | 1 (passes) |

Checked and held (real code): every hostile `authorization_endpoint` form in the CVE-2025-6514 suite is
blocked, and `JwtVerifier` configuration and verification fail closed (CVE-2026-103956).

## Proposed fixes (not applied)

F8 was fixed in its own change. The others have not been applied.

- **F8: done.** `a2a_sigv4._canonical_ipv4` parses decimal, hex, octal, shorthand, and trailing-dot forms the way URL parsers do, and `ipaddress` checks the result (it cannot parse those forms itself). Hosts that end in a number but do not parse, hosts with percent escapes, and non-ASCII hosts are blocked. IPv6 forms that embed a blocked IPv4 (mapped, 6to4, Teredo, NAT64) are blocked too.
- **F9:** applied; see the table.
- **F10: library done, wiring open.** Call `await resolve_and_check(url)` before any outbound request that uses a URL from tool arguments or agent metadata, and connect to `HostCheck.addresses` (keep the name for TLS server name and the Host header) so a second DNS answer cannot change the target. Today none of `SigV4A2AAuth`, `gateway_client`, `memory_client`, or the registry publisher call it. Egress filtering (VPC endpoint policy or a
  network firewall rule that blocks `169.254.169.254` and sets IMDSv2 hop limit 1) covers this class.
- **F7: done.** Vendor-token detectors, a `key=value` detector with a value check, and a field-name rule in the walker. A bare `token` field is redacted only for a long value without spaces.
- **F1: done.** The scope-only permit became a forbid, so the Dogwood approval permit is the only permit for `disburse_payment`.
- **F3: done.** A write permit for the memory-forensics role. Follow-up: a separate `memory-forensics:write` scope, which needs the supervisor's delegation table and the IdP resource server to change together.
- **F5:** applied; see the table.
- **F6:** applied; see the table.

## Open items from earlier specs

- The memory guard checks the HTTP payload shape the Gateway sends; confirm it against a live Gateway.
- The action executor still uses old HITL tool names in places.
- `.kiroignore` (spec 01) is blocked by a workspace permission rule.
