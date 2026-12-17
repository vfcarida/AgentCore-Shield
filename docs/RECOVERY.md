# Recovery

What can be lost, what protects it, how to get it back, and how to test that you can. Read it with
[RUNBOOK.md](RUNBOOK.md) (what to do when an alarm fires) and [GDPR_ERASURE.md](GDPR_ERASURE.md) (what to do after a
restore of personal data).

**Status.** This is a plan. No restore has been run, nothing is deployed, and no recovery time or recovery point was
measured, so this page states none. SOC 2 A1.3 asks for a recovery test: the drills at the end are for that, and the
record at the bottom is empty until someone runs them.

## What is stored, and what protects it

| Module | Resource | Holds | Protection | If it is lost or damaged |
|---|---|---|---|---|
| `hitl` | `aws_dynamodb_table.approvals` | Approval requests and decisions of payments, with the requester and approver. | PITR, deletion protection | Restore from a point in time (procedure A). A lost record of a decision cannot be recreated. |
| `gdpr-erasure` | `aws_dynamodb_table.audit` | The audit of erasure requests: a hash of the person, counts, times. | PITR, deletion protection | Restore from a point in time (procedure A). Requests made after the restore point are not in it: keep your own request log. |
| `lambdas` | `aws_dynamodb_table.baseline` | The baseline embedding of each actor, for the memory guard. | PITR, deletion protection | Restore (procedure A), or let it rebuild: an actor with no baseline gets a new one from its next allowed writes. |
| `lambdas` | `aws_dynamodb_table.rate` | Write counters that expire by TTL. | TTL, no backup | Nothing to restore. The counters rebuild within the window. |
| `mcp-tools` | `aws_dynamodb_table.tool` | The demo tool data (customers, orders, claims, issues, repository). | PITR | Demo data. Restore (procedure A) or reseed. Your own tools keep their data elsewhere. |
| `lambdas` | `aws_ssm_parameter.pins` | The fingerprints of the tool schemas. | None, derived | Rebuild with `scripts/build_lambdas.py` and apply. Until then the pin guard denies unpinned tools: fail closed. |
| `gateway-policy` | `aws_s3_bucket.tool_schemas` | The tool schema files the Gateway reads. | Versioning | Restore the earlier version (procedure B), or re-apply from `tools/mcp-lambdas/schemas`. |
| `registry-publisher` | `aws_s3_bucket.manifests` | The signed registry manifest. | Versioning | Restore the earlier version (procedure B), or let the next scheduled run publish it again. |
| `audit-trail` | `aws_s3_bucket.audit` | CloudTrail files, locked by Object Lock. | Versioning, Object Lock | Cannot be deleted before the retention date, by design. If the trail was removed, apply again: events in between were not recorded. |
| `canary` | `aws_s3_bucket.artifacts` | Canary run artifacts. | None, expires | Expendable. |
| `security-foundation` | `aws_kms_key.data` | The key that encrypts the tables, the logs, the topics and the Memory. | Rotation, 30-day deletion window | Cancel a scheduled deletion (procedure D). Once deleted, everything encrypted with it is unreadable. |
| `security-foundation` | `aws_kms_key.card_signing` | Signs the Agent Cards and the registry manifest. | No rotation (a signing key), 30-day deletion window | Cancel a scheduled deletion (procedure D). A new key means new signatures and a new key ID in the manifest. |
| `audit-trail` | `aws_kms_key.audit` | Encrypts the audit files. | Rotation, 30-day deletion window | Cancel a scheduled deletion (procedure D). Once deleted, the audit files cannot be read. |
| `security-foundation` | `aws_cognito_user_pool.this` | The users and their MFA enrolment. | deletion protection | Users are not exported by this repository. A new pool means inviting users again and enrolling MFA again (procedure F). |
| `memory-s3vectors` | `aws_bedrockagentcore_memory.this` | Episodic memory of the agents. | None in this repository | AWS manages it. Nothing here exports or backs it up (procedure E). |
| `memory-s3vectors` | `aws_s3vectors_vector_bucket.this` | The vectors that Memory and RAG search. | None in this repository | Re-seed with `scripts/seed_s3_vectors.py` for the reference data. |
| `security-foundation` | `aws_sns_topic.alerts` | Alert delivery and its subscriptions. | None, derived | Apply again, and each e-mail address confirms its subscription again. |
| `hitl` | `aws_sns_topic.approvals` | Approver notification and its subscriptions. | None, derived | As above. |
| `hitl` | `aws_sfn_state_machine.approval` | The approval workflow definition. | None, derived | Apply again. Executions in progress are lost: their approvals expire and the payments do not happen. |

Outside the stack: the **source** is this repository (a clone is a backup); the **Terraform state** is yours (use a
versioned, encrypted bucket, see [DRIFT_DETECTION.md](DRIFT_DETECTION.md)); the **container images** of the agents are
in your registry and pinned by tag or digest; and **the logs** of CloudWatch expire at `log_retention_days` and are not
a backup of anything ([AUDIT_LOGGING.md](AUDIT_LOGGING.md)).

## Procedures

### A. A DynamoDB table

A point-in-time restore never writes into the existing table. It creates a new one, up to 35 days back.

1. Restore to a table with another name: `aws dynamodb restore-table-to-point-in-time --source-table-name <table> --target-table-name <table>-restored --restore-date-time <time>`.
   The new table has no PITR, no deletion protection and no encryption setting from this stack until you set them.
2. Check the restored items against what you expect (counts, the newest item, an item you know).
3. Copy the items you need into the live table. For `approvals`, only items that are **missing** in the live table:
   a conditional put (`attribute_not_exists(approvalRequestId)`) keeps a newer decision from being overwritten with an older one.
4. Delete the `-restored` table when you are done.

There is no variable that swaps a table for its restored copy. A swap means turning off deletion protection and
changing the Terraform state, which is a reviewed change, not an incident step.

### B. A bucket object

`aws s3api list-object-versions --bucket <bucket> --prefix <key>`, then copy the version you want over the current key
(`aws s3api copy-object ... --copy-source <bucket>/<key>?versionId=<id>`). For the tool schemas, run
`scripts/build_lambdas.py` and apply afterwards: the pins must match the files, or the pin guard denies the tool.

### C. The whole stack

1. Check the Terraform state is intact (or CDK's stack exists).
2. `uv run python scripts/build_lambdas.py`, and `scripts/build_canary.py` if the canary is on.
3. `terraform apply` (or `cdk deploy`). Resources that are lost are created again, empty.
4. Restore the data that matters (procedure A and B), confirm the alert e-mail addresses, and run
   `scripts/load_test.py` against a read tool to see the SLO widgets move.

### D. A KMS key that is scheduled for deletion

`aws kms cancel-key-deletion --key-id <key>` within the 30-day window, then `aws kms enable-key --key-id <key>`.
After the window the key is gone and nothing encrypted with it can be read. Do not schedule the deletion of a key that
a table, a topic, a log group or a bucket still uses, and consider a service control policy that denies
`kms:ScheduleKeyDeletion` for these keys.

### E. AgentCore Memory

This repository has no export of Memory. If it is deleted, apply creates a new empty one, and the agents start without
episodes. Ask AWS what it keeps for recovery. The `baseline` table can stay: it belongs to the guard, not to Memory.

### F. The Cognito pool

Deletion protection is on by default. If a pool is lost, create it again, invite the users, and each one enrols a TOTP
authenticator again. Tokens of the old pool stop working, because the Gateway and the Runtimes trust the issuer of the
new one after the apply. The `approvers` group starts empty: whoever may decide payments has to be added again.

### G. After any restore of data that holds personal data

A restore brings back what an erasure removed. Run every request again with a **new request ID** (for example
`dsr-2026-0042-restore-1`): a finished request ID is answered from its audit record and erases nothing a second time.
The identifiers come from your own request system, because the audit table holds only hashes. See
[GDPR_ERASURE.md](GDPR_ERASURE.md).

## Drills

Run these in a development account, one at a time, and write the result in the record below. A drill that was not run
is not evidence.

1. **Table restore.** Restore `approvals` to a point 10 minutes back, copy one item into the live table with the
   conditional put, delete the restored table. Pass: the item is there, a newer item was not overwritten.
2. **Object version.** Overwrite a tool schema file, restore the previous version, rebuild the pins, apply. Pass: the
   Gateway lists the tool again.
3. **Key deletion.** Schedule the deletion of a test key, cancel it, enable it. Pass: the key is `Enabled`.
4. **Rebuild.** In an empty account or Region, run procedure C from the repository only. Pass: the stack applies, and
   the canary (if on) reports success. Note the time it took.
5. **Erasure after a restore.** Restore a table that holds a test person's data, run their erasure with a new request ID.
   Pass: the report says `COMPLETED` and the data is gone.

## Record

| Date | Drill | Who | Time taken | Result | Notes |
|---|---|---|---|---|---|
| | | | | | |

## Not verified

- No procedure on this page has been run. The commands follow the AWS documentation and the resource names of this
  repository.
- Recovery time and recovery point are not known. Nobody should quote one from this page.
- What AgentCore Memory, S3 Vectors and the Cognito pool keep for recovery is AWS's, and not documented here.
- The restore of a table that is encrypted with a customer managed key needs permission on that key for the person who
  restores. Check it before you need it.
