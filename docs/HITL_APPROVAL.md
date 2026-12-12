# Human approval of payments of 250 USD or more

A refund or a payment of 250 USD or more does not run until a person approves it (OWASP ASI09). Both stacks can create the whole workflow (`create_hitl`, CDK `createHitl`): `infra/terraform/modules/hitl`, `infra/cdk/lib/hitl.ts`. The code is in `tools/step-functions`, and the state machine definition is `control-library/workflows/high-value-disbursement-hitl.asl.json`.

**Status.** Tested offline. Nothing has been deployed, so no approval has gone through a real Cognito, API Gateway and Step Functions.

## The path of a request

1. The agent calls the `hitl-approval` target of the Gateway, which starts the state machine.
2. The state machine invokes the register function. It stores the Step Functions task token in the approvals table and sends a message to the approvers' topic. The token is never returned or logged.
3. An approver opens the approval card, which calls the approval API with their Cognito access token: `GET /approvals/pending`, `POST /approvals/{id}/heartbeat`, `POST /approvals/{id}/decision`.
4. The callback function finds the task token by approval ID and answers the waiting task: `SendTaskSuccess` with an approval token for the executor, or `SendTaskFailure`.
5. The finance tool takes the approval token, looks it up by its SHA-256 hash, and marks it used. A token works once.

## Who may decide

The callback checks all of these, and refuses with 401 or 403 when one is missing:

| Check | Where it comes from |
|---|---|
| A valid JWT | The API's JWT authorizer (issuer and audience of the Cognito user pool) |
| The scope `agentcore-shield/hitl:approve` | The access token. The route needs it, and the function checks it again |
| Membership of the group `approvers` | The `cognito:groups` claim of the access token (`APPROVER_GROUP`) |
| The same tenant as the request | The tenant claim (`tenant_id`) against the approval |
| Not the person who asked | `sub` against the requester of the approval |

The group is needed because a Cognito scope belongs to the app client, not to a user: every user who signs in with the web client can ask for `hitl:approve`. The group is what separates an approver from other users. `security-foundation` creates the group `approvers`, and it is empty. Put people in it on purpose:

```bash
aws cognito-idp admin-add-user-to-group --user-pool-id <pool id> --username <user> --group-name approvers
```

API Gateway gives the Lambda a list claim as a string such as `[approvers admins]`. The function reads that form and a real list, compares group names exactly (`approvers-extra` is not `approvers`), and refuses to start when `APPROVER_GROUP` is blank.

## Who is told

By default the module creates its own encrypted SNS topic, `<prefix>-approvals`, with a TLS-only policy. The message carries the amount and the reason, so it is kept apart from the operational alerts. Give the addresses in `approver_emails` (CDK `approverEmails`); each person has to confirm the first message. Being subscribed does not allow anyone to decide: the group does. To use a topic you already have, set `hitl_approval_topic_arn` (CDK `hitlApprovalTopicArn`).

## Not verified

- That the Cognito access token of a user in a group carries `cognito:groups`, and in the string form described above. The function accepts both a list and the string.
- That the key policy of the project key lets SNS deliver to a topic encrypted with it from the register function's role. The alerts topic uses the same key.
- The approval API has no access log, because delivering it with a customer managed key was not verified.
- `states:SendTask*` has a wildcard resource (it takes a task token, not an ARN). Protection is the checks above. See `docs/adr/0001-wildcard-resources.md`.
