# Drift detection

The workflow `.github/workflows/drift-detection.yml` runs every day at 08:00 UTC and on demand. It runs `terraform plan -refresh-only` against the remote state. That finds resources that someone changed outside Terraform (the console, the CLI, another tool). It does not report a merged change that nobody has applied yet, because that is a difference between code and state, not drift.

**Status: not running.** The only deployment so far was a sandbox that was destroyed the same day, and the repository has no remote state backend, so there is nothing to compare. Until you set the variables below, each run reports "skipped" in the job summary. A skipped run is not a pass.

## What the run does

1. The `check-config` job reads the repository variables. If one is missing, it prints a warning and the drift job does not start.
2. The `detect-drift` job signs in to AWS with GitHub OIDC (no stored AWS keys), writes a `backend_override.tf` that points Terraform at your S3 state, writes `drift.auto.tfvars` from the `DRIFT_TFVARS` secret, and runs the refresh-only plan.
3. Exit code 0 means no drift. Exit code 2 means drift. Any other code means the check itself failed.
4. If `DRIFT_PUBLISH_METRIC` is `true`, the run publishes one CloudWatch data point: `AgentCoreShield/Drift` `DriftDetected` = 1 for drift, 0 for none. A run that could not finish publishes nothing.
5. On drift or failure, the run publishes to the SNS topic (if you set one) and then fails, so GitHub also notifies the people who watch workflow failures.

The job summary lists the addresses of the changed resources and nothing else. A public repository shows workflow logs to everyone, so the run never prints plan attributes, account IDs or Terraform error output there. It uploads no plan file for the same reason. Run the plan on your machine for the details.

## Set it up

You need these before the first run:

- An S3 bucket for the Terraform state, with versioning and encryption. Terraform 1.11 or later locks the state with a lock file in the same bucket (`use_lockfile`), so no DynamoDB table is needed.
- An IAM role that GitHub can assume through OIDC (the GitHub OIDC identity provider must exist in the account). Restrict the trust policy to this repository and the `main` branch:
  `token.actions.githubusercontent.com:sub` equals `repo:<owner>/<repo>:ref:refs/heads/main` and `...:aud` equals `sts.amazonaws.com`.
- The role's permissions, as narrow as you can make them: read and write the state object and its lock file, use the state bucket's KMS key if there is one, read-only Describe, Get and List calls for every service the stack uses, `sns:Publish` on the alerts topic, and `cloudwatch:PutMetricData` with the condition `StringEquals cloudwatch:namespace = AgentCoreShield/Drift`. Do not attach an admin policy. A `*` resource needs an ADR (see `docs/adr/0001-wildcard-resources.md`).
- The alerts topic, the two alarms and the dashboard. `infra/terraform/modules/security-foundation/alerts.tf` creates them when you apply the stack: the topic `<prefix>-alerts` (encrypted with the data key, email subscriptions from `alert_emails`), the alarms `<prefix>-drift-detected` and `<prefix>-drift-check-missing`, and the dashboard `<prefix>-drift-detection`. The topic ARN is the Terraform output `alerts_topic_arn`.

Then set these in the repository settings:

| Where | Name | Value |
|---|---|---|
| Variable | `DRIFT_AWS_ROLE_ARN` | The role ARN |
| Variable | `DRIFT_AWS_REGION` | The Region of the stack and the state bucket |
| Variable | `DRIFT_STATE_BUCKET` | The state bucket name |
| Variable | `DRIFT_STATE_KEY` | The state object key, for example `agentcore-shield/terraform.tfstate` |
| Variable (optional) | `DRIFT_ALERT_TOPIC_ARN` | The Terraform output `alerts_topic_arn` |
| Variable (optional) | `DRIFT_PUBLISH_METRIC` | `true` to publish the drift metric that the alarms and the dashboard read |
| Secret | `DRIFT_TFVARS` | The full contents of the `terraform.tfvars` that you apply with |

**Apply with the same backend.** The check compares the deployed resources with the state at `DRIFT_STATE_KEY`. If you apply from a laptop with local state, that state is a different one and the check will report the whole stack as changed. Use the same bucket and key when you apply, for example with a local `backend_override.tf` like the one in the workflow (a Terraform override file). Do not commit it.

## Resolve drift

First find out what changed and who changed it. Run this from `infra/terraform` with the same backend and variables:

```bash
terraform plan -refresh-only
```

Then pick one of these:

1. **The change was wrong. Put the resource back.** Run `terraform apply`. Terraform changes the resource to match the code.
2. **The change was right. Keep it.** Edit the Terraform code so it describes the new setting. Run `terraform apply -refresh-only` to accept the change into the state, then `terraform plan` and check that it shows no changes. Commit the code change.
3. **A resource was created outside Terraform and should be managed.** Add its `resource` block, run `terraform import`, then `terraform plan` until it shows no changes.
4. **A resource was deleted outside Terraform.** Run `terraform apply` to create it again, or remove it from the code if the deletion was intended.

After resolving, run the workflow by hand (Actions, "Drift detection", Run workflow) and confirm the summary says "No drift".

## Test it

Do this only in a development account. Change something small on a resource of the stack, for example add a tag to the tool schema bucket in the AWS console, then run the workflow by hand. The run should fail with the bucket listed in the summary, and the SNS topic should get a message. `aws s3api put-bucket-tagging` replaces the whole tag set, so use the console or add the new tag to the existing ones. This has not been run, because there is no deployed stack.

## Alarms and dashboard

- `<prefix>-drift-detected` goes into alarm when one day's maximum of `DriftDetected` is 1 or more. It notifies the alerts topic.
- `<prefix>-drift-check-missing` goes into alarm when the metric has no data point for two days. A check that is skipped, that fails before it reports, or whose workflow is disabled stays silent otherwise, and silence is not a pass. It needs `DRIFT_PUBLISH_METRIC=true` to ever receive data; without it this alarm will stay in alarm, which is the correct reading of "nobody is checking".
- The dashboard `<prefix>-drift-detection` shows runs that found drift, the number of runs that reported, and the state of both alarms.

The first time you apply the stack, the missing-check alarm starts in alarm until the first run reports. That is expected.

## Not done

- None of this has been applied or run. No deployed stack, GitHub run or AWS account was involved, so the alarms, the topic and the key policy have only been checked with mock providers.
- Creating the state bucket and the OIDC role.
- The drift workflow reads a Terraform state, so it covers the Terraform stack only. The CDK stack has the same topic, alarms and dashboard (`infra/cdk/lib/security-foundation.ts`); drift for a CDK deployment is a CloudFormation drift detection run, which this workflow does not do.
