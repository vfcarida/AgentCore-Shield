# Migrating from Bedrock Agents Classic to AgentCore Shield

This guide moves an agent that runs on Amazon Bedrock Agents Classic onto the stack in this repository: AgentCore Runtime,
Gateway, Memory and Policy, with the Shield controls in front of every tool call.

**Status.** Nothing in this guide has been run against a real AWS account, and nobody outside the project has followed it.
The code blocks marked "runs offline" are executed by the test suite. The AWS CLI commands are listed in "What is not
verified" at the end. Read that section before you plan a date.

## What AWS changed, and what it did not

Amazon Bedrock Agents was renamed Amazon Bedrock Agents Classic. From 30 July 2026 it is in maintenance mode. The AWS
documentation for this ([maintenance mode](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html),
read on 2026-12-12) says:

- It is closed to new customers. An account with Bedrock Agents activity in the past 12 months keeps access. Other accounts
  get `AccessDeniedException` (HTTP 403) on `CreateAgent` and `InvokeInlineAgent`. There is no exception process.
- Existing agents keep working. Their APIs (`InvokeAgent`, `UpdateAgent`, the action group, knowledge base and alias APIs)
  stay available. There is **no migration deadline** and no planned end-of-life date.
- No new features are planned, and the model catalog of Classic is frozen at that date. New models arrive through AgentCore.
- Bedrock models, Knowledge Bases and Guardrails are not affected.

So this is not an emergency. The reason to move is that nothing new is coming to Classic, and that the controls in this
repository (a policy on every tool call, tenant isolation, human approval, drift scoring) exist only on AgentCore.

AWS also describes the general migration, and you should read it: the managed **harness** (a config-based agent, the closest
to Classic), **code-defined agents** on Runtime (for custom orchestration), the AgentCore CLI that can import a Classic
configuration, and an `amazon-bedrock` migration skill in the
[agent toolkit for AWS](https://github.com/aws/agent-toolkit-for-aws). This guide does not repeat that. It covers what is
specific to this repository: the Gateway targets, the interceptors, the policies, the approval flow and the Terraform and CDK
that create them.

## How the pieces map

| Bedrock Agents Classic | AgentCore | In this repository |
|---|---|---|
| Agent (model, instruction, orchestration) | Runtime, running your container | A Strands agent in `agents/`, one container per agent (`runtimes` in Terraform, `runtimes` in the CDK context) |
| Action group (OpenAPI or function schema, optional Lambda) | A Gateway target that publishes MCP tools | A Lambda target with a tool schema in `tools/mcp-lambdas/schemas/` (`mcp_lambda_targets`) |
| Knowledge base attached to the agent | A knowledge base reached through a Gateway or a retrieval tool | The KB is unchanged; or S3 Vectors with a tenant filter (`S3VectorsRag`, `scripts/seed_s3_vectors.py`) |
| Guardrail on the agent | A guardrail on the model, and policy on the Gateway | `modules/guardrails-ar` and the `mcp-io-guardrails` policy |
| IAM permission to call `InvokeAgent` | A JWT or SigV4 on the Runtime, and an on-behalf-of token for tools | Cognito (`security-foundation`), `AgentCoreOBOClient`, `narrow_scopes` |
| Session and memory settings | Memory, with actor and session IDs | `modules/memory-s3vectors`, `derive_session_id`, `SessionConcurrencyManager` |
| Return of control | Inline function tools in the harness | The approval workflow (`create_hitl`, [HITL_APPROVAL.md](HITL_APPROVAL.md)) |
| Trace view | Observability in CloudWatch | The SLO dashboard (`create_slo`, [SLO.md](SLO.md)) and the optional ADOT layer |

## Step 1: Inventory the Classic agent

Read the agent before you change anything. These commands only read. Run `aws bedrock-agent help` if your CLI version names
them differently.

```bash
aws bedrock-agent list-agents
aws bedrock-agent get-agent --agent-id <AGENT_ID>
aws bedrock-agent list-agent-aliases --agent-id <AGENT_ID>
aws bedrock-agent list-agent-action-groups --agent-id <AGENT_ID> --agent-version DRAFT
aws bedrock-agent get-agent-action-group --agent-id <AGENT_ID> --agent-version DRAFT --action-group-id <ID>
aws bedrock-agent list-agent-knowledge-bases --agent-id <AGENT_ID> --agent-version DRAFT
```

Write down, for each agent:

- the model, the instruction, the guardrail and the session timeout;
- each action group: its schema (OpenAPI or function), the executor Lambda ARN, and what the Lambda does with the data;
- each knowledge base and where its documents are in S3;
- any prompt override, and whether the agent uses the built-in `AMAZON.UserInput` or `AMAZON.CodeInterpreter` groups;
- **who calls it**, with which IAM role, and what they do with the answer. The callers change in step 7.

Also record 20 to 50 real questions and the answers you accept. They are your acceptance test in step 8. AWS notes that an
agent does not behave identically after a move, and without agreed criteria every difference in wording becomes an argument.

## Step 2: Choose the path, and list what does not carry over

Two paths reach this repository's controls, because they sit on the Gateway and not in your agent code:

- **Harness.** You declare model, instruction and tools, and AWS runs the loop. Point its tools at the Gateway of this stack
  (`agentcore add tool --type agentcore_gateway --gateway-arn <mcp_gateway_arn>`, from the AWS procedure). Choose it for a
  simple agent: a model, some action groups, a knowledge base.
- **Code-defined agent.** You own the loop, in Strands or any framework, in a container that you deploy as a Runtime. This is
  what `agents/` contains. Choose it for supervisor patterns, A2A, custom orchestration, or when the agent needs the Shield
  SDK (signed Agent Cards, session locks, drift scoring).

AWS lists what has no direct equivalent. Check your inventory against it before you promise a date:

| Classic feature | What to expect |
|---|---|
| Prompt overrides at a stage (pre-processing, KB response, post-processing) | Not replicated. One system prompt covers the agent. |
| `AMAZON.UserInput` (automatic re-prompting for missing parameters) | An explicit tool that you define. |
| Routing-mode multi-agent collaboration | Limited. A supervisor that calls agents as tools works. See `agents/supervisor-agui`. |
| Agent guardrail enforced by the orchestrator | A guardrail on the model plus policy on the Gateway. |

## Step 3: Stand up the Shield stack

Do this in a development account first. It creates real resources and CloudWatch alarms that cost money.

```bash
uv sync
uv run python scripts/build_lambdas.py --arch arm64        # writes dist/lambdas/
cd infra/terraform
terraform init
terraform apply \
  -var create_lambdas=true -var create_hitl=true -var create_mcp_tools=false
terraform output
```

`create_mcp_tools` is off here because it serves this repository's demo tools. Your own tools come in step 4. The
`terraform.tfvars.example` file lists every variable, with placeholders. The CDK stack does the same from the context key
`shield` (`infra/cdk/README.md`). The outputs you need are `mcp_gateway_url`, `runtime_arns`, `memory_id`, `guardrail`,
`hitl` and `slo`. Use `--arch x86_64` only if the ADOT layer you choose is `amd64`. Details: [ADOT_LAMBDA.md](ADOT_LAMBDA.md).

Two things to check now, because they decide whether the rest can work: that AgentCore is available in your Region (AWS
publishes the list), and that the Cognito user pool has your users and the scopes your tools need.

## Step 4: Move action groups to Gateway tools

An action group becomes one **target** with one or more **tools**. A tool is named `<target>___<tool>`, with three
underscores, and the target name must not contain `___`. The agent and the policies use that full name.

Two things change in the Lambda: how it receives its input and how it answers. Classic gives the Lambda an event that
describes the agent, the action group and the parameters. A Gateway Lambda target gets the tool arguments as the event, and
the qualified tool name in the client context.

```python
# runs offline in the test suite: the Classic handler, as AWS documents the function-schema event
import json


def lookup_balance(account_id):
    return {"accountId": account_id, "balance": 120}


def lambda_handler(event, context):
    params = {p["name"]: p["value"] for p in event.get("parameters", [])}
    if event["function"] == "get_balance":
        body = json.dumps(lookup_balance(params["accountId"]))
    else:
        body = json.dumps({"error": "unknown function"})
    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event["actionGroup"],
            "function": event["function"],
            "functionResponse": {"responseBody": {"TEXT": {"body": body}}},
        },
    }
```

The same tool as a Gateway target, in the shape of `tools/mcp-lambdas`:

```python
# runs offline in the test suite: the Gateway handler for the same tool
import json
import re

_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def lookup_balance(account_id, tenant_id):
    return {"accountId": account_id, "balance": 120}


def lambda_handler(event, context):
    tool = str(context.client_context.custom["bedrockAgentCoreToolName"])  # for example bank-tools___get_balance
    if tool != "bank-tools___get_balance":
        return {"statusCode": 404, "body": json.dumps({"error": "unknown_tool"})}
    tenant_id = event.get("tenantId")  # set by the Gateway interceptor from the caller's token
    if not isinstance(tenant_id, str) or not _ID.fullmatch(tenant_id):
        return {"statusCode": 403, "body": json.dumps({"error": "tenant_required"})}
    account_id = event.get("accountId")
    if not isinstance(account_id, str) or not _ID.fullmatch(account_id):
        return {"statusCode": 400, "body": json.dumps({"error": "invalid_argument"})}
    return {"statusCode": 200, "body": json.dumps(lookup_balance(account_id, tenant_id))}
```

Then describe the tool in `tools/mcp-lambdas/schemas/bank-tools.json`. The file is a list of tools, each with an
`inputSchema`. Take `customer-db.json` as the model. Include `tenantId` in the schema, as that file does: the interceptor
replaces whatever a caller sends there with the tenant of the token.

```json
[
  {
    "name": "get_balance",
    "description": "Return the balance of one account of the caller's tenant.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "accountId": {"type": "string", "description": "Account ID, for example acc-1001."},
        "tenantId": {"type": "string", "description": "Set by the gateway from the caller's token. Any value sent by the caller is replaced."}
      },
      "required": ["accountId"]
    }
  }
]
```

Register the target with your Lambda, and rebuild the pins:

```hcl
mcp_lambda_targets = {
  "bank-tools" = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:bank-tools" }
}
```

```bash
uv run python scripts/build_lambdas.py --arch arm64   # recomputes pins.json from tools/mcp-lambdas/schemas/
terraform apply
```

The pin guard denies a tool that is not pinned, and a tool whose definition changed after it was pinned. That is on
purpose (a "rug pull" defense). Every change to a schema is a rebuild and an apply. Your Lambda also needs a resource policy
that lets the Gateway role invoke it. The stack adds the permission on the Gateway side, and you may need to review the
function's own policy.

## Step 5: Move knowledge bases

Bedrock Knowledge Bases are not part of the maintenance mode. The resource stays as it is, and you have two ways to use it.

**Keep the knowledge base.** Reach it through the Gateway or through a retrieval tool in your agent (AWS describes both).
Nothing is copied, and the stack does not touch it. Check one thing: a tool that queries it must filter by tenant, or one
tenant can read another's documents.

**Re-index into S3 Vectors.** The repository ships `S3VectorsRag`, which stores a `tenantId` with every chunk and filters on
it, and `scripts/seed_s3_vectors.py`, which writes the chunks and measures query latency. This guide does not copy vectors
out of a Classic knowledge base. Re-ingest from the original documents:

```bash
uv run python scripts/seed_s3_vectors.py --bucket <vector bucket> --index <index> --region us-east-1 --dry-run   # validates chunks and metadata
uv run python scripts/seed_s3_vectors.py --bucket <vector bucket> --index <index> --region us-east-1
```

The script reads the corpus of `scripts/rag_corpus.py`. Replace it with your documents, and give each one the tenant it belongs to.

## Step 6: Move authorization, identity and guardrails

Classic authorizes with IAM: whoever may call `InvokeAgent` may ask the agent anything. Here the decision is made on every
tool call, with the identity of the person.

- **Who is calling.** Users sign in to Cognito (`security-foundation`) and the Runtime accepts their JWT
  (`inbound_auth = "jwt"`). The agent exchanges it for a token for the tools with `AgentCoreOBOClient` and
  `narrow_scopes`, so it never has more rights than the person.
- **What they may do.** Scopes in the token (`finance:refund`, `triage:read`, and so on) and the Cedar policies in
  `control-library/cedar/`. Cedar denies by default, so a tool with no permit cannot be called. Take
  `01-refund-abac.cedar` as the model. A rule names the tool by its full name:

```cedar
@id("balance-permit")
permit (
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"bank-tools___get_balance",
  resource == AgentCore::Gateway::"<<gateway_arn>>"
)
when {
  principal.hasTag("scope") &&
  principal.getTag("scope") like "*bank:read*"
};
```

  To load a new policy: add the file under `control-library/`, add an artifact to `control-library/catalog.yaml` with
  `params: [gateway_arn]`, run `uv run python scripts/kiro-hooks/validate_controls.py --all`, and add its id to
  `policy_artifact_ids` of `modules/gateway-policy` and to `DEFAULT_POLICY_ARTIFACTS` in `infra/cdk/lib/gateway-policy.ts`.
  Both stacks must have it. `infra/terraform/verify_parity.py` checks that they do. Add the scope `bank:read` to
  `oauth_scopes` of `security-foundation`.
- **Payments and refunds.** The `disburse-only-approved` and `refund-abac` policies already require a human approval from
  250 USD. See [HITL_APPROVAL.md](HITL_APPROVAL.md) for who may approve.
- **Guardrails.** The guardrail of a Classic agent is a Bedrock guardrail and it still exists. Put its ID in the `guardrails-ar`
  module settings, or keep using it on the model call of your agent. The `mcp-io-guardrails` policy applies guardrails to
  tool input and output at the Gateway.

## Step 7: Move the agent, its sessions and its callers

Classic keeps the conversation for you under a `sessionId`. On Runtime, the session ID is yours to choose, and it must be at
least 33 characters. Two calls on the same session at the same moment fail with HTTP 409 (`-32054`). The SDK handles both:

```python
# runs offline in the test suite: session IDs for Runtime
from strands_agentcore_shield import derive_session_id

session = derive_session_id("conversation-42", namespace="tenant-a:alice")
assert len(session) >= 33
assert session == derive_session_id("conversation-42", namespace="tenant-a:alice")  # a retry reaches the same session
assert session != derive_session_id("conversation-42", namespace="tenant-b:alice")  # another tenant, another session
```

For a call to a tool, the agent uses `GatewayClient`, which allows only the tools you name:

```python
# runs offline in the test suite: the client of the Gateway for one tool
import asyncio

from strands_agentcore_shield.gateway_client import GatewayClient


async def main():
    client = GatewayClient(
        url="https://abc123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
        region="us-east-1",
        token_provider=lambda: None,  # return the on-behalf-of token of the current request
        allowed_tools={"bank-tools___get_balance"},
    )
    assert client.allowed_tools == {"bank-tools___get_balance"}
    await client.aclose()


asyncio.run(main())
```

Your callers change as well. Where the application called `invoke_agent`, it now calls the Runtime URL
(`build_runtime_url(runtime_arn, region)`) with the user's JWT, or with a SigV4 signature through `SigV4A2AAuth` when the
caller is another service. The response format is that of your agent, not that of Classic, so the code that reads the
answer changes too. For a first version, keep the application behind one function that either path can answer.

## Step 8: Test, cut over, and keep a way back

**Test first.**

- Run your 20 to 50 recorded questions against both agents and compare the outcomes you agreed, not the wording.
- Run `uv run pytest` and the mock red-team suite (`red-team/`). They test the controls of the repository, not your tools,
  so add cases for your own tools.
- Send traffic with `scripts/load_test.py` (a read tool, `--i-own-this-gateway`) and watch the SLO dashboard. Check the
  Policy widgets for denied calls that you did not expect.
- Run one approval from the request to the decision, with a person in the `approvers` group who is not the requester.

**Cut over.** Classic and AgentCore are different services, so the split happens in your application, not in AWS. Keep the
Classic agent as it is and route a share of the users to the new one: a few internal users, then 10 %, then half, then all,
with a pause between steps for the SLO alarms to speak. Move the callers, not the agent: one function in the application
decides which path to call.

**Keep a way back.** Do not delete the Classic agent, its alias or its Lambda functions until the new path has run for as
long as you can afford. Rolling back is a change in the routing function of your application, and it needs nothing in AWS.
Keep one thing in mind: AWS decides who may create agents from the last 12 months of Bedrock Agents activity in the account.
An account that stops using Classic completely for a year can lose the right to create agents there. If a way back to
Classic matters, keep a small, real use of it, or accept that the way back is a one-way door after that.

## Troubleshooting

### 403 from the Gateway on a call that worked in Classic

Cause: Cedar denies by default. The tool has no permit, the token lacks the scope, or the token is from a client that the
Gateway does not accept (`jwt_allowed_clients`).
Fix: look at `DenyDecisions` and the policy widgets of the SLO dashboard, then at the policy for that tool name. Decode the
token (do not paste it into a public site) and compare `scope`, `aud` and `client_id` with what the policy and the Gateway
expect.

### 503 with "Request blocked: security check unavailable"

Cause: an interceptor failed and the Gateway fails closed. The usual causes are a missing environment variable
(`GATEWAY_NAME`, `PIN_SSM_PARAMETER`, `TOOL_SCHEMA_BUCKETS`), a role that cannot read the pins or the schemas, or a Lambda that
is not built for the Region's architecture.
Fix: read the log group of `<prefix>-request-pipeline` (JSON logs, with an `error_type`), and check the packages with
`uv run python scripts/build_lambdas.py --verify dist/lambdas`.

### A new or changed tool is refused

Cause: the pin guard denies a tool that is not pinned or whose definition changed.
Fix: put the schema in `tools/mcp-lambdas/schemas/`, rebuild with `scripts/build_lambdas.py`, and apply so that the SSM
parameter with the pins is updated. Do this on every schema change.

### 409 or error `-32054` on a second call

Cause: two calls on one Runtime session at the same time, or a session ID shorter than 33 characters.
Fix: derive session IDs with `derive_session_id` so that a retry reaches the same session, and serialize calls that share
a session with `SessionConcurrencyManager`.

### "unknown tool" or the model cannot find a tool

Cause: the name is not the full `<target>___<tool>`, the target name contains `___`, or the tool is not in the
`allowed_tools` of `GatewayClient`.
Fix: list the tools of the Gateway and use the names it returns. Keep target names short, in lowercase, with hyphens.

### The tool answers 403 `tenant_required`

Cause: the call reached the Lambda without passing the interceptor, or the token has no tenant claim. A tool that reads
`tenantId` from the arguments refuses without it.
Fix: call the tool through the Gateway only (an agent never calls a tool Lambda directly), and check the tenant claim
(`tenant_id` by default) in the token.

### An approval answers 403

Cause: the caller lacks the scope, is not in the `approvers` group, belongs to another tenant, or is the person who asked.
Fix: see the table in [HITL_APPROVAL.md](HITL_APPROVAL.md). The checks are meant to be strict.

### The old Lambda fails with `KeyError: 'parameters'` or `KeyError: 'function'`

Cause: a Classic handler was registered as a Gateway target without being changed. The Gateway sends the arguments as the
event, with no `parameters` list.
Fix: change the handler as in step 4.

## What is not verified

- No part of this has been deployed or run in AWS, and nobody outside the project has followed the guide. A target such as
  "finish in four hours" is not measured. Run steps 1 to 3 in a development account before you plan.
- The `aws bedrock-agent` commands of step 1 and the Classic event of step 4 follow the AWS documentation and were not run
  here. Compare them with `aws bedrock-agent help` and with your own agent's action group.
- The AgentCore CLI commands (`agentcore ...`) are those in the AWS maintenance mode page. This repository does not use them.
- The way to attach a Lambda that you own to the Gateway (its resource policy, the Gateway role) is described from the
  Terraform and CDK code and its tests, not from a deployment.
- Cost is not compared. AWS says Classic itself has no charge and that AgentCore is billed by consumption, and that is all
  this guide claims. Estimate the cost of Runtime, Gateway, Memory and the CloudWatch alarms of this stack with your own
  traffic.

## Where to ask

Open an issue in the repository for a problem with this guide or the code. Report a security problem privately, as
described in [SECURITY.md](../SECURITY.md).

*Last updated: 2026-12-12.*
