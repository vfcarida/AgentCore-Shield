# Audit logging

Both stacks can create an audit trail: a CloudTrail trail for the Bedrock and AgentCore calls of the account and
Region, delivered to an S3 bucket that Object Lock protects. They also let you set how long CloudWatch Logs keeps the
logs of the Lambda functions. The audit trail is off by default (`create_audit_trail` in Terraform, `createAuditTrail`
in CDK), because data events are billed per event.

**Status.** The templates are tested offline (Terraform mock providers, CDK template tests). Nothing has been
deployed, and no trail has delivered a file. See "Not verified".

## What it creates

| Resource | What it is for |
|---|---|
| CloudTrail trail `<prefix>-audit` | Records management events and the data events of the Gateway, Memory, Runtime, policy engine, guardrails and model calls. Log file validation is on. |
| S3 bucket `<prefix>-audit-<account>-<region>` | Holds the log files. Object Lock with default retention (90 days), versioning, all public access blocked, TLS only, files expire when the lock does. |
| KMS key `alias/<prefix>-audit` | Encrypts the files. It is not the data key of the stack, so reading the audit is a separate permission from reading the data. It rotates every year. |

The bucket policy lets only this trail write, and only under its own prefix. It denies `s3:BypassGovernanceRetention` to
everyone except the principals you name.

## What is immutable and what is not

| Log | Immutable? |
|---|---|
| CloudTrail files in the audit bucket | Not before the retention date, within the limits below. |
| CloudWatch Logs of the Lambda functions, the Gateway and the Runtime | No. CloudWatch Logs has no immutability. They expire at `log_retention_days`, and anyone with `logs:DeleteLogGroup` can remove them. |
| Policy decisions (denials) | Only if the policy engine sends them to CloudTrail, which was not checked. Their metrics and logs are in CloudWatch. |

Object Lock has two modes, and the difference matters:

- **GOVERNANCE** (default). A principal with `s3:BypassGovernanceRetention` can delete a file early. This stack denies
  that permission to everyone unless you list the principal (`audit_bypass_principal_arns`). It is still a guard rail,
  not immutability: someone who can change the bucket policy can remove the deny and then bypass. Control who has
  `s3:PutBucketPolicy` on this bucket.
- **COMPLIANCE**. Nobody can delete or overwrite a file before its date, not even the root user, and the retention cannot
  be shortened. A wrong value or a wrong bucket costs the full retention in storage, and the bucket cannot be removed
  until the last lock ends. Try GOVERNANCE in a development account first, then switch.

If you need records that nobody can alter, use COMPLIANCE. "Immutable" and "GOVERNANCE" do not mean the same thing.

## Settings

| | Terraform | CDK (`-c shield=...`) |
|---|---|---|
| Create it | `create_audit_trail` (default false) | `"createAuditTrail"` |
| Retention | `audit_retention_days` (90) | `"auditRetentionDays"` |
| Mode | `audit_object_lock_mode` (`GOVERNANCE`) | `"auditObjectLockMode"` |
| Who may bypass | `audit_bypass_principal_arns` (nobody) | `"auditBypassPrincipalArns"` |
| Data events | `audit_data_event_resource_types` (null: the default list; `[]`: none) | `"auditDataEventResourceTypes"` |
| CloudWatch Logs retention of the functions | `log_retention_days` (30) | `"logRetentionDays"` |

`log_retention_days` must be a value that CloudWatch Logs accepts (for example 30, 90, 180, 365). It applies to the
interceptors, the approval workflow, the tools, the registry publisher and the erasure function.

The module takes a few more settings (`include_management_events`, `is_multi_region_trail`, `expire_after_days`).

## Cost

Data events are billed per event, and the Gateway and the model calls are the busiest. A second trail that records
management events is billed too, if an organization trail already records them. Set
`audit_data_event_resource_types` to a shorter list, or `include_management_events` to false in the module, to spend
less. S3 storage and KMS requests are billed as usual.

## Verify the files

The trail signs a digest of its files every hour. To check that none was changed or removed:

```bash
aws cloudtrail validate-logs --trail-arn <trail arn> --start-time 2026-12-01T00:00:00Z
```

The Terraform output `audit_trail` (CDK: the `AuditTrail` construct) gives the names. Reading the files needs
`kms:Decrypt` on the audit key and `s3:GetObject` on the bucket. The key policy names only the account root, so grant
both through IAM to the role of the auditors, and to no one else.

## Test the lock (development account only)

```bash
aws s3api put-object --bucket <bucket> --key test/lock-check.txt --body lock-check.txt
aws s3api delete-object --bucket <bucket> --key test/lock-check.txt --version-id <version id>
```

The delete must fail with `AccessDenied`. In COMPLIANCE mode the test file stays for the whole retention and cannot be
removed: use GOVERNANCE for this check.

## Personal data and erasure

CloudTrail records the request parameters of data events. Calls to Memory carry the actor ID and the session ID, and
so do the calls that [GDPR_ERASURE.md](GDPR_ERASURE.md) makes. These files are locked, so a request to erase a person
cannot remove the person's actor ID from the audit bucket before the retention ends. They expire by the lifecycle rule.
Decide with your data protection officer whether the audit is a legal obligation or a security measure that justifies
keeping the records (Article 17(3)), use opaque actor IDs, and state the retention in your privacy notice. Do not copy
more log content into the locked bucket than CloudTrail puts there.

## Not built, and why

- **A daily Lambda that copies CloudWatch logs into the bucket.** Nothing in this repository writes a log record with
  `level = AUDIT`, so the filter would find nothing. A copy would put the identifiers from the logs into a store that
  cannot be erased, and it needs paging and a cut-off that the first version of such a job usually gets wrong. If you
  need CloudWatch logs in the locked bucket, stream them with a subscription filter and Firehose, and decide first
  which fields may be kept.
- **A standard audit record format.** It would change every interceptor and tool. Define it first as a schema with the
  fields allowed in a log (identifiers and hashes only, as the repository rules say), then change the code.

## Not verified

- No trail has delivered a file. Whether CloudTrail writes to a bucket with Object Lock default retention and SSE-KMS
  with a bucket key, using the policies in this module, was not run.
- The data event resource types come from the CloudTrail documentation, whose table lists the Gateway, Memory,
  Runtime and policy engine types. The AgentCore observability page names only the Gateway and the Agent Registry
  for CloudTrail. Until a trail delivers files, treat the Gateway as the only confirmed source; whether the other
  types record the calls this stack makes was not checked, and some may need an explicit Region or ARN filter.
- Whether the AgentCore policy engine sends authorization decisions to CloudTrail was not checked.
- The recovery of an audit key that was scheduled for deletion, and the cost of the data events at your traffic, are
  yours to measure.
