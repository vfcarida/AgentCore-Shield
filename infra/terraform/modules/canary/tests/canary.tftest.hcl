# Offline tests with mock providers: `terraform test` in this directory.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::shield-canary-111122223333-us-east-1" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/shield-canary" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-canary-failure" }
  }
}

variables {
  name_prefix     = "shield"
  package_file    = "./tests/fixtures/gateway-canary.zip"
  gateway_url     = "https://abc123def4.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
  alarm_topic_arn = "arn:aws:sns:us-east-1:111122223333:shield-alerts"
  kms_key_arn     = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
}

run "canary_runs_the_script_every_five_minutes_on_a_pinned_runtime" {
  command = apply
  assert {
    condition     = aws_synthetics_canary.gateway.name == "shield-gw-canary" && aws_synthetics_canary.gateway.handler == "gateway_canary.handler" && aws_synthetics_canary.gateway.start_canary
    error_message = "The canary has the name and handler the build script writes, and starts."
  }
  assert {
    condition     = aws_synthetics_canary.gateway.runtime_version == "syn-python-selenium-14.0" && aws_synthetics_canary.gateway.schedule[0].expression == "rate(5 minutes)"
    error_message = "A pinned runtime, every 5 minutes."
  }
  assert {
    condition     = aws_synthetics_canary.gateway.run_config[0].timeout_in_seconds == 60 && aws_synthetics_canary.gateway.run_config[0].memory_in_mb == 1024 && !aws_synthetics_canary.gateway.run_config[0].active_tracing
    error_message = "60 seconds and 1024 MB."
  }
}

run "canary_gets_only_the_settings_the_script_reads_and_no_secret" {
  command = apply
  assert {
    condition     = aws_synthetics_canary.gateway.run_config[0].environment_variables == tomap({ GATEWAY_URL = "https://abc123def4.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp", LATENCY_MS = "2000" })
    error_message = "GATEWAY_URL and LATENCY_MS, which gateway_canary.py reads. Nothing that is a credential."
  }
}

run "artifacts_are_encrypted_with_the_project_key_and_expire" {
  command = apply
  assert {
    condition     = aws_synthetics_canary.gateway.artifact_config[0].s3_encryption[0].encryption_mode == "SSE_KMS" && aws_synthetics_canary.gateway.artifact_config[0].s3_encryption[0].kms_key_arn == var.kms_key_arn
    error_message = "The run artifacts use the project key."
  }
  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.artifacts.rule).apply_server_side_encryption_by_default[0].kms_master_key_id == var.kms_key_arn && aws_s3_bucket_public_access_block.artifacts.block_public_acls && aws_s3_bucket_public_access_block.artifacts.restrict_public_buckets
    error_message = "The bucket is encrypted with the project key and is private."
  }
  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.artifacts.rule[0].expiration[0].days == 30
    error_message = "Artifacts expire after 30 days."
  }
}

run "role_may_only_write_to_its_bucket_its_logs_and_the_synthetics_namespace" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.canary.statement : s if s.sid == "WriteArtifacts"][0].actions == toset(["s3:PutObject"]) && [for s in data.aws_iam_policy_document.canary.statement : s if s.sid == "WriteArtifacts"][0].resources == toset(["arn:aws:s3:::shield-canary-111122223333-us-east-1/*"])
    error_message = "s3:PutObject on this bucket and nothing else."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.canary.statement : s if s.sid == "PublishCanaryMetrics"][0].actions == toset(["cloudwatch:PutMetricData"]) && length([for c in [for s in data.aws_iam_policy_document.canary.statement : s if s.sid == "PublishCanaryMetrics"][0].condition : c if c.variable == "cloudwatch:namespace" && contains(c.values, "CloudWatchSynthetics")]) == 1
    error_message = "The one wildcard resource is limited to the Synthetics namespace."
  }
  assert {
    condition     = alltrue([for s in data.aws_iam_policy_document.canary.statement : !contains(s.resources, "*") if s.sid != "PublishCanaryMetrics"])
    error_message = "No other statement uses a wildcard resource."
  }
  assert {
    condition     = alltrue([for s in data.aws_iam_policy_document.canary.statement : !strcontains(join(",", s.actions), "secretsmanager") && !strcontains(join(",", s.actions), "bedrock-agentcore")])
    error_message = "The canary has no credentials and cannot call the Gateway through IAM."
  }
}

run "alarm_fires_below_the_threshold_and_treats_silence_as_failure" {
  command = apply
  assert {
    condition     = aws_cloudwatch_metric_alarm.failure.alarm_name == "shield-canary-failure" && aws_cloudwatch_metric_alarm.failure.metric_name == "SuccessPercent" && aws_cloudwatch_metric_alarm.failure.namespace == "CloudWatchSynthetics" && aws_cloudwatch_metric_alarm.failure.dimensions.CanaryName == "shield-gw-canary"
    error_message = "The alarm watches SuccessPercent of this canary, and its name starts with the stack prefix (the alerts topic policy needs that)."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.failure.comparison_operator == "LessThanThreshold" && aws_cloudwatch_metric_alarm.failure.threshold == 90 && aws_cloudwatch_metric_alarm.failure.period == 300 && aws_cloudwatch_metric_alarm.failure.evaluation_periods == 2 && aws_cloudwatch_metric_alarm.failure.datapoints_to_alarm == 2
    error_message = "Below 90 percent for two runs in a row."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.failure.treat_missing_data == "breaching"
    error_message = "A canary that stops reporting is an alarm."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.failure.alarm_actions == toset([var.alarm_topic_arn]) && aws_cloudwatch_metric_alarm.failure.ok_actions == toset([var.alarm_topic_arn])
    error_message = "The alarm tells the alerts topic when it fires and when it recovers."
  }
}

run "dashboard_shows_success_duration_failures_and_the_alarm" {
  command = apply
  assert {
    condition     = aws_cloudwatch_dashboard.canary.dashboard_name == "shield-canary" && length(jsondecode(aws_cloudwatch_dashboard.canary.dashboard_body).widgets) == 4
    error_message = "Four widgets."
  }
  assert {
    condition     = alltrue([for m in ["SuccessPercent", "Duration", "Failed"] : strcontains(aws_cloudwatch_dashboard.canary.dashboard_body, "\"${m}\"")])
    error_message = "The three canary metrics are on the dashboard."
  }
}

run "schedule_and_alarm_period_follow_schedule_minutes" {
  command = apply
  variables {
    schedule_minutes = 1
  }
  assert {
    condition     = aws_synthetics_canary.gateway.schedule[0].expression == "rate(1 minute)" && aws_cloudwatch_metric_alarm.failure.period == 60
    error_message = "rate(1 minute) and a 60 second alarm period."
  }
}

run "a_foreign_gateway_url_is_refused" {
  command = plan
  variables {
    gateway_url = "https://example.com/mcp"
  }
  expect_failures = [var.gateway_url]
}

run "a_plain_http_gateway_url_is_refused" {
  command = plan
  variables {
    gateway_url = "http://abc123def4.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
  }
  expect_failures = [var.gateway_url]
}

run "a_prefix_that_makes_the_canary_name_too_long_is_refused" {
  command = plan
  variables {
    name_prefix = "agentcore-shield"
  }
  expect_failures = [var.name_prefix]
}

run "a_latency_below_100_ms_is_refused" {
  command = plan
  variables {
    latency_ms = 50
  }
  expect_failures = [var.latency_ms]
}
