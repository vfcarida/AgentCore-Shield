# Erasing one person's data (GDPR Article 17)

`tools/gdpr-erasure` removes one person from the stores of this stack that hold data keyed by a person, and writes an
audit record that holds no personal data. Both stacks create it when you ask (`create_gdpr_erasure` in Terraform,
`createGdprErasure` in CDK). It needs the memory guard tables, so it needs `create_lambdas` too.

This page describes what the code does. It is not legal advice: whether you must erase, what you may keep and how fast
you must answer are decisions for your data protection officer. Article 12(3) asks for an answer without undue delay
and within one month. The function does not promise a time. A person with a long history takes longer, and a run that
stops part way continues when you send the same request again.

**Status.** The code is tested offline against DynamoDB (moto) and a fake AgentCore Memory client, and the templates
are tested with mock providers and CDK template tests. Nothing has run against AWS. See "Not verified".

## What it erases

| Store | What happens | Where it is keyed |
|---|---|---|
| AgentCore Memory, events | Every event of the actor in every session is deleted. | `actorId` |
| AgentCore Memory, long-term records | Every record under the actor's namespace and under their quarantine namespace is deleted. | `/tenants/<tenant>/actors/<actor>/` and `/quarantine/<tenant>/<actor>/` |
| Memory guard baseline | The actor's baseline embedding is deleted. | `<tenant>#<actor>` |
| Memory guard write rate | The actor's write-rate items are deleted (they expire by TTL anyway). | `<tenant>#<actor>` |
| Approvals | `requesterSub` and `decidedBy` are replaced by a one-way marker, or left alone (`keep`). The record stays. | `requesterSub`, `decidedBy` |
| Logs | Not erasable per person. The report says so. | |

The function never reads the content of an event (`includePayloads` is false). It lists identifiers and deletes them.

After the deletes it looks again at Memory and the baseline table. If anything is left, the request is `INCOMPLETE`,
not `COMPLETED`.

### Approvals: anonymize or keep

An approval is the record of a decision about a payment. You may have a duty to keep it (Article 17(3) lists
exceptions for a legal obligation and for legal claims). That is your decision, so the choice is a setting:

- `anonymize` (default). The identifier is replaced by `erased#<16 hex characters>`, a hash of the approval's own ID.
  The marker differs for each approval, so the rule "the requester cannot decide their own request" still holds for
  the records that remain. Amount, reason, subject and times stay.
- `keep`. Nothing changes in the approvals. The report says `kept`.

There is no `delete` mode: deleting a payment approval would destroy the audit trail that other controls rely on.

### Logs

The stack logs identifiers and hashes, never raw prompts or tokens. An identifier is still personal data when it can be
linked to a person, and CloudWatch Logs cannot delete the events of one person. They expire at `log_retention_days`
(30 by default). Set it as short as your obligations allow, and write down that logs are covered by retention.

## Before you run a request

1. **Stop new data.** Disable the person at your identity provider first. A person who can still sign in writes new
   events while you erase, and long-term records are extracted from events some time after they are written.
2. **Use the right identifier.** `actor_id` must be the identifier that Memory uses as `actorId`, and the same one the
   memory guard puts in the namespace. The approvals store keeps the token `sub`. If your actor ID differs from the
   `sub`, the approvals step finds nothing. Check this on a test account before you rely on it.
3. **Use an opaque identifier.** The audit record keeps `SHA-256("tenant#actor")`. A UUID is safe. An e-mail address
   or a name can be guessed and hashed again, so do not use one as an actor ID.
4. **Pick a request ID.** One per request, 1 to 64 characters from `A-Z a-z 0-9 _ . -`. The same ID is how you retry.

## Submit a request

The function has no public endpoint. It is invoked with `lambda:InvokeFunction`, so IAM decides who can ask and
CloudTrail records who did. Attach the policy of the Terraform output `gdpr_erasure.invoke_policy_json` (CDK:
`invokePolicy`) to the role of the people who handle requests, and to no one else.

```bash
aws lambda invoke --function-name <prefix>-gdpr-erasure \
  --cli-binary-format raw-in-base64-out \
  --payload '{"tenant_id": "tenant-a", "actor_id": "<opaque actor id>", "request_id": "dsr-2026-0042"}' \
  response.json
```

| `statusCode` in the response | Meaning |
|---|---|
| 200 | Every step is done and the check afterwards found nothing left. |
| 202 | A step failed or something was left. Read `steps`, fix the cause, and send the same `request_id` again. |
| 400 | `invalid_request`: an identifier is empty or unsafe (slashes, `..`, spaces). Nothing was touched. |
| 409 | `request_id_conflict`: that request ID was used for another person. |
| 500 | `not_configured`: a setting of the function is missing. The function does nothing without it. |

A request that finished is not run again: the same `request_id` returns the stored report with `replayed: true`. A
request that did not finish continues, and the audit record counts the attempts.

The report holds the hash of the subject, the step names, counts and errors by type. It holds no identifier and no
message from AWS (a message could contain one).

## The audit record

Table `<prefix>-erasure-audit`, key `requestId`: `subjectHash`, `tenantId`, `status` (`RUNNING`, `COMPLETED`,
`INCOMPLETE`), `requestedAt`, `completedAt`, `attempts` and the `steps` of the report. It has no TTL: it is how you show
that a request was met. It is encrypted with the project key and has deletion protection and point-in-time recovery.
To check whether a person was erased, hash `tenant#actor` and look for the hash.

## Backups

- The baseline, approvals and audit tables have point-in-time recovery (35 days). An erased item can still be in a
  recovery point until it ages out, and a restore brings it back. After a restore, run every `COMPLETED` request in the
  audit table again. The audit table keeps only hashes, so keep the list of requests and identifiers in your own
  request system, outside this stack.
- What AgentCore Memory keeps for backup or internal replication is not documented in this repository. Ask AWS.

## What this does not cover

- **Your tool back ends.** The demo tables in `modules/mcp-tools` and the systems behind your own Gateway targets hold
  your customers' data. Erase there with your own process.
- **The identity provider.** Delete the person's user in Cognito (or your IdP) yourself.
- **The audit trail bucket, if you turned it on.** CloudTrail records the actor ID of Memory calls, including the calls
  that this function makes, and the files are locked until their retention ends. See
  [AUDIT_LOGGING.md](AUDIT_LOGGING.md), "Personal data and erasure".
- **CloudWatch metrics and Bedrock model invocation logs, if you turned them on.** Check their retention.
- **Copies you made:** exports, notebooks, tickets, e-mails.
- **Other data subjects.** An event may mention a second person. The function erases by the actor, not by content.

## Not verified

- No request has run against a real account. No Memory, table or Lambda from this stack was involved.
- **The AgentCore calls.** The code uses `list_sessions`, `list_events`, `delete_event`, `list_memory_records` (by
  `namespacePath`) and `batch_delete_memory_records`. The parameters follow the botocore service model. Not checked
  against a live Memory: whether `namespacePath` matches the namespaces below a prefix as assumed, whether
  `list_sessions` returns every session of an actor, and how long extracted records survive the delete of their events.
  The final check reports what it finds, so a wrong assumption shows as `INCOMPLETE` and not as success.
- **IAM actions.** The service authorization reference confirms `DeleteEvent` and `BatchDeleteMemoryRecords` on the
  memory resource. `ListSessions`, `ListEvents` and `ListMemoryRecords` follow the same naming and were not looked up
  one by one. A missing action shows as a failed step (`ClientError`).
- **Timing.** A run is bounded by the Lambda timeout (300 seconds by default), and each event is one call. How many
  events one run can delete was not measured. For a very long history, send the same request again.
- **The 24-hour figure** in the request that led to this work is not a legal limit and not a measured result.
- **Concurrency.** Two simultaneous runs with the same `request_id` are not prevented from both working. They delete the
  same items, so the result is the same, but the attempt count can be off by one.
