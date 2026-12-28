# Live smoke test

`scripts/live_smoke.py` sends a fixed set of calls to a deployed Gateway and compares each answer with the decision
seen in the 2026-12 sandbox run ([LIVE_RUN_2026-12.md](LIVE_RUN_2026-12.md)). It has **not been run against AWS yet**.
The offline tests (`scripts/tests/test_live_smoke.py`) use a fake Gateway.

It goes through `GatewayClient`, so the MCP session handshake (`initialize`, `Mcp-Session-Id`) is exercised too.

## What it checks

15 checks, in order:

- no token gives HTTP 401 and a forged token gives 403;
- a user without tool scopes is denied by default (JSON-RPC -32002);
- a customer query for the user's own tenant is allowed, with SSN and card fields redacted;
- a forged `tenantId`, or a user of another tenant, gets a tool reply with `statusCode` 404;
- a 900 USD refund without approval is denied;
- a prompt-injection write is denied;
- a read followed by a write in one policy session is denied;
- the pin-only tool `triage-tools___search_runbooks` is blocked by the interceptor (HTTP 503).

Exit code: 0 all passed, 1 at least one check failed (a silent Gateway counts as a failure), 2 bad configuration.

## Side effects

It writes demo data: a 1 USD refund on `order-3001` and files in the demo repository. Run it only against a sandbox
you own, and pass `--i-own-this-gateway`. The seed data comes from `shield_mcp_lambdas.seed`.

## Tokens

Tokens are never printed or written to the report. Pick one way to supply them.

**From the environment:** `SHIELD_SMOKE_TOKEN_NONE` (tenant-a user, no tool scope), `SHIELD_SMOKE_TOKEN_FULL`
(tenant-a user with all tool scopes) and `SHIELD_SMOKE_TOKEN_OTHER` (tenant-b user).

**Through the Cognito Hosted UI:** create two sandbox users with `custom:tenant_id` set to `tenant-a` and `tenant-b`,
then pass `--hosted-ui-domain`, `--client-id`, `--redirect-uri`, `--user-a` and `--user-b`. Set the passwords in
`SHIELD_SMOKE_PASSWORD_A` and `SHIELD_SMOKE_PASSWORD_B`. Scopes are the `agentcore-shield/...` resource-server
scopes (`customer-db:read`, `finance:refund`, `finance:disburse`, `public-issue:read`, `private-repo:write`).
Only a `https://<prefix>.auth.<region>.amazoncognito.com` domain is accepted.

## Run

```powershell
python scripts/live_smoke.py --url https://<gateway>.gateway.bedrock-agentcore.<region>.amazonaws.com/mcp `
  --region <region> --i-own-this-gateway --report smoke.json
```
