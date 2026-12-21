# Sandbox profile and teardown

The default stack is built to be kept: deletion protection on the user pool and three tables, 30-day key windows,
retained buckets. That is right for a stack people rely on and wrong for one you create to measure and then remove.
This page describes the sandbox profile, the order in which to destroy a stack, and what can be left afterwards.

**Status.** The profile is tested offline: the `sandbox_profile` run of `infra/terraform/tests/root.tftest.hcl` and
`infra/cdk/tests/sandbox.test.ts` check that protection is off and that nothing that locks, probes or alarms is created.
`scripts/tests/test_sandbox_profile.py` keeps the two example files and the Terraform test equal. No stack has been
created and destroyed in an AWS account. See "Not verified".

## The profile

| Setting | Terraform (`infra/terraform/sandbox.tfvars.example`) | CDK (`infra/cdk/sandbox.context.example.json`) | Effect |
|---|---|---|---|
| Deletion protection | `deletion_protection = false` | `"deletionProtection": false` | The user pool and the approvals, baseline and erasure-audit tables can be deleted. Destroy empties the tool-schema bucket (Terraform also the vector bucket). CDK deletes the Lambda log groups with the stack. |
| Key window | `kms_deletion_window_days = 7` | `"kmsDeletionWindowDays": 7` | A destroyed key is deleted after 7 days, the shortest window AWS allows. Until then it can be recovered. |
| Log retention | `log_retention_days = 1` | `"logRetentionDays": 1` | The Lambda log groups keep one day. The vended Runtime, Gateway and Memory log groups keep 30 in both stacks. |
| Audit trail | `create_audit_trail = false` | `"createAuditTrail": false` | No Object Lock bucket. A locked bucket cannot be deleted until its last lock ends. |
| Canary | `create_canary = false` | `"createCanary": false` | No probe every five minutes, and no `cwsyn-` log groups. |
| SLO dashboard and alarms | `create_slo = false` | `"createSlo": false` | No billed dashboard and alarms. |
| Registry publisher | `create_registry_publisher = false` | `"createRegistryPublisher": false` | No versioned manifest bucket. |
| Erasure function | `create_gdpr_erasure = false` | `"createGdprErasure": false` | No erasure audit table. |
| Organization SCP | `enable_org_scps = false` | `"approvedMcpServicePrincipal": ""` | No policy in the organization. |

Both defaults stay as they were: `deletion_protection = true` and a 30-day window. The drift dashboard of the security
foundation and the monthly budget are part of every profile. The cost anomaly monitor stays too, because AWS allows one
per account; if the account already has one, set `create_anomaly_monitor = false` and `existing_anomaly_monitor_arn`.

## Create the sandbox

```bash
uv run python scripts/build_lambdas.py
cd infra/terraform
cp sandbox.tfvars.example sandbox.tfvars          # replace the placeholders; *.tfvars is git-ignored
terraform init
terraform apply -var-file=sandbox.tfvars
```

CDK:

```bash
cd infra/cdk
pnpm exec cdk deploy -c shield="$(cat sandbox.context.example.json)"   # after replacing the placeholders
```

## Destroy, in this order

1. **Turn protection off first if the stack was not created with the profile.** Deletion protection is a property of
   the resource, so destroy cannot remove it in the same step. Apply once with `deletion_protection = false` and
   `kms_deletion_window_days = 7` (CDK: deploy with the two settings), then continue.
2. **Remove data the stack did not write.** Vectors written by `scripts/seed_s3_vectors.py` are not in the state;
   Terraform's `force_destroy` on the vector bucket removes them, CloudFormation cannot. In CDK, delete the index's
   vectors (or the index) before the stack.
3. **Destroy.** `terraform destroy -var-file=sandbox.tfvars`, or `pnpm exec cdk destroy -c shield="..."` with the
   same settings that created the stack.
4. **List what is left.** The script only reads; it deletes nothing:

   ```bash
   uv run python scripts/teardown_inventory.py --region us-east-1 --name-prefix shbox --environment sandbox
   ```

   It exits 0 when nothing tagged `project=agentcore-shield` and no log group with the prefix is left.
5. **Remove the leftovers you do not want**, one by one, after reading the list. The usual ones are below.

## What can be left, and why

| Leftover | Why | What to do |
|---|---|---|
| KMS keys in `PendingDeletion` | Destroy schedules the deletion; the key goes after the window (7 days in the profile, 30 by default). | Nothing, or `aws kms cancel-key-deletion` to keep one ([RECOVERY.md](RECOVERY.md)). The keys cost nothing while pending. |
| The audit bucket | Object Lock keeps every file until its retention date. In COMPLIANCE mode nobody can shorten it; in GOVERNANCE only a principal listed in `audit_bypass_principal_arns` can ([AUDIT_LOGGING.md](AUDIT_LOGGING.md)). | Wait for the retention, or use the bypass principal in GOVERNANCE mode. The profile does not create the bucket. |
| `cwsyn-<prefix>-*` log groups | Synthetics creates them for the canary and neither stack owns them. | `aws logs delete-log-group`. The profile has no canary. |
| `/aws/bedrock-agentcore/runtimes/*` log groups | The Runtime service may create them. | Delete them if you do not need them. |
| Lambda log groups (CDK default profile) | The CDK `LogGroup` construct keeps them by default (RETAIN). Terraform deletes them. | The sandbox profile deletes them. With the default profile, delete them by hand. |
| The tool-schema bucket (CDK default profile) | The CDK `Bucket` construct keeps it by default (RETAIN). | The sandbox profile empties and deletes it. |
| The registry manifest and canary buckets | Their objects are written at run time and the buckets have no `force_destroy`. | Not created by the profile. Otherwise empty them (all versions) before destroy. |
| The S3 Vectors index mode | Terraform sets it with the AWS CLI during apply; it belongs to the bucket and goes with it. | Nothing. |
| The cost anomaly monitor | Account-wide; another stack may use it. | Delete it only if nothing else does. |

## Not verified

- No sandbox has been created and destroyed in an AWS account, so the order above and the leftover list come from
  the templates and the AWS documentation, not from a run.
- Whether the AgentCore resources (Gateway with targets, Runtime, Memory, registry, policy engine) delete in one pass,
  or need a retry because of dependencies the providers do not model, was not run.
- `autoDeleteObjects` in CDK adds a custom resource with its own Lambda function to the sandbox stack. Its cleanup at
  stack deletion was not run.
- The cost of a sandbox while it runs is not measured ([FINOPS_AND_BUDGET.md](FINOPS_AND_BUDGET.md)).
