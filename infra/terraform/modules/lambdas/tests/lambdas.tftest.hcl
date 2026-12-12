# Offline tests with mock providers: `terraform test` in this directory.
# The functions themselves (runtime, ADOT, roles, logs) are built by ../lambda-function and tested there; these tests
# check what this module adds: the settings of each function, the tables, the pin parameter and the request policy.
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
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/shield-fn" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/shield-x" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-x" }
  }
  mock_resource "aws_ssm_parameter" {
    defaults = { arn = "arn:aws:ssm:us-east-1:111122223333:parameter/shield/pins/mcp-tools" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-fn" }
  }
}

variables {
  name_prefix     = "shield"
  package_dir     = "./tests/fixtures/package"
  kms_key_arn     = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  alert_topic_arn = "arn:aws:sns:us-east-1:111122223333:shield-alerts"
  gateway_name    = "shield-mcp"
  adot_layer_arn  = null
}

run "functions_run_on_arm64_with_the_package_hash_and_no_tracing_by_default" {
  command = apply
  assert {
    condition     = module.request.settings.runtime == "python3.12" && module.response.settings.runtime == "python3.12" && contains(module.request.settings.architectures, "arm64") && contains(module.response.settings.architectures, "arm64") && length(module.request.settings.layers) == 0 && length(module.response.settings.layers) == 0
    error_message = "Python 3.12 on arm64, and no layer unless ADOT is configured."
  }
  assert {
    condition     = module.request.settings.tracing_mode == "PassThrough" && module.response.settings.tracing_mode == "PassThrough"
    error_message = "Tracing stays off when no ADOT layer is given."
  }
  assert {
    condition     = module.request.settings.source_code_hash == filebase64sha256("./tests/fixtures/package/request-pipeline.zip") && module.response.settings.source_code_hash == filebase64sha256("./tests/fixtures/package/response-pii-scrubber.zip")
    error_message = "Each function changes when its package changes."
  }
  assert {
    condition     = alltrue([for k, v in merge(module.request.environment, module.response.environment) : !strcontains(k, "OTEL") && k != "AWS_LAMBDA_EXEC_WRAPPER"])
    error_message = "No OpenTelemetry setting without the layer: the wrapper would fail to start."
  }
}

run "request_interceptor_is_configured_for_the_guards" {
  command = apply
  assert {
    condition = (
      module.request.environment["GATEWAY_NAME"] == "shield-mcp" &&
      module.request.environment["PIN_STORE"] == "ssm" &&
      module.request.environment["PIN_SSM_PARAMETER"] == "/shield/pins/mcp-tools" &&
      module.request.environment["TOOL_SCHEMA_BUCKETS"] == "shield-tool-schemas-111122223333-us-east-1" &&
      module.request.environment["ALERT_TOPIC_ARN"] == var.alert_topic_arn
    )
    error_message = "The pin guard finds the Gateway by name, reads the pins from SSM and the schemas from the Gateway's schema bucket only."
  }
  assert {
    condition     = module.request.environment["BASELINE_TABLE"] == aws_dynamodb_table.baseline.name && module.request.environment["RATE_TABLE"] == aws_dynamodb_table.rate.name
    error_message = "The memory guard uses the baseline and rate tables of this module."
  }
  assert {
    condition     = module.request.settings.kms_key_arn == var.kms_key_arn && module.response.settings.kms_key_arn == var.kms_key_arn
    error_message = "Environment variables are encrypted with the project key."
  }
  assert {
    condition     = module.request.settings.timeout == 15 && module.response.settings.timeout == 10
    error_message = "The request interceptor may take 15 seconds, the response interceptor 10."
  }
}

run "the_response_interceptor_keeps_its_marker_with_and_without_adot" {
  command = apply
  assert {
    condition     = module.response.environment["SHIELD_LAMBDA"] == "response-pii-scrubber"
    error_message = "The marker is set without ADOT."
  }
}

run "tables_are_encrypted_and_the_rate_table_expires_items" {
  command = apply
  assert {
    condition     = aws_dynamodb_table.baseline.hash_key == "pk" && aws_dynamodb_table.baseline.deletion_protection_enabled && aws_dynamodb_table.baseline.point_in_time_recovery[0].enabled
    error_message = "The baseline table keeps its data: deletion protection and point-in-time recovery."
  }
  assert {
    condition     = aws_dynamodb_table.rate.range_key == "sk" && aws_dynamodb_table.rate.ttl[0].attribute_name == "ttl" && aws_dynamodb_table.rate.ttl[0].enabled
    error_message = "The write-rate table has string keys pk and sk and the TTL attribute ttl."
  }
  assert {
    condition     = alltrue([for t in [aws_dynamodb_table.baseline, aws_dynamodb_table.rate] : t.server_side_encryption[0].enabled && t.server_side_encryption[0].kms_key_arn == var.kms_key_arn && t.billing_mode == "PAY_PER_REQUEST"])
    error_message = "Both tables use the project key and on-demand billing."
  }
}

run "the_request_role_is_limited_to_what_the_guards_use" {
  command = apply
  assert {
    condition     = toset([for s in data.aws_iam_policy_document.request.statement : s.sid]) == toset(["ReadPins", "ListGateways", "ReadGatewayTargets", "ReadToolSchemas", "Baseline", "WriteRate", "Embed", "Alert", "UseDataKey"])
    error_message = "Nine statements, one per thing the guards do."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.request.statement : s if s.sid == "ReadToolSchemas"][0].resources == toset(["arn:aws:s3:::shield-tool-schemas-111122223333-us-east-1/tool-schemas/*"])
    error_message = "Only the schemas of this stack's Gateway can be read."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.request.statement : s.sid if contains(s.resources, "*")] == ["ListGateways"]
    error_message = "Only ListGateways has a wildcard resource (docs/adr/0001-wildcard-resources.md)."
  }
}

run "logs_are_encrypted_and_expire" {
  command = apply
  assert {
    condition     = module.request.settings.log_retention == 30 && module.response.settings.log_retention == 30 && module.request.settings.log_kms_key_id == var.kms_key_arn && module.response.settings.log_kms_key_id == var.kms_key_arn
    error_message = "Function logs expire and use the project key."
  }
  assert {
    condition     = module.request.settings.log_format == "JSON" && module.response.settings.log_format == "JSON"
    error_message = "Structured JSON logs (steering 00-zero-trust-core)."
  }
}

run "adot_adds_the_layer_the_wrapper_and_active_tracing_to_both_functions" {
  command = apply
  variables {
    adot_layer_arn      = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1"
    adot_sampling_ratio = 0.25
  }
  assert {
    condition     = contains(module.request.settings.layers, var.adot_layer_arn) && contains(module.response.settings.layers, var.adot_layer_arn) && module.request.settings.tracing_mode == "Active" && module.response.settings.tracing_mode == "Active"
    error_message = "ADOT attaches the layer and turns on active tracing."
  }
  assert {
    condition = alltrue([
      for e in [module.request.environment, module.response.environment] : (
        e["AWS_LAMBDA_EXEC_WRAPPER"] == "/opt/otel-instrument" &&
        e["OTEL_PROPAGATORS"] == "tracecontext,baggage,xray" &&
        e["OTEL_TRACES_SAMPLER"] == "parentbased_traceidratio" &&
        e["OTEL_TRACES_SAMPLER_ARG"] == "0.25" &&
        e["OTEL_METRICS_EXPORTER"] == "none" &&
        e["OTEL_LOGS_EXPORTER"] == "none" &&
        !contains(keys(e), "OTEL_TRACES_EXPORTER")
      )
    ])
    error_message = "The OpenTelemetry settings: wrapper, propagators, sampler, no metrics or log export, and no invalid `xray` trace exporter."
  }
  assert {
    condition     = module.request.environment["OTEL_SERVICE_NAME"] == "shield-request-pipeline" && module.response.environment["OTEL_SERVICE_NAME"] == "shield-response-pii-scrubber"
    error_message = "Each function reports under its own service name."
  }
  assert {
    condition     = module.response.environment["SHIELD_LAMBDA"] == "response-pii-scrubber"
    error_message = "The marker stays when ADOT is on. It used to be dropped."
  }
}

run "rejects_a_layer_arn_without_a_version" {
  command = plan
  variables {
    adot_layer_arn = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0"
  }
  expect_failures = [var.adot_layer_arn]
}

run "rejects_a_sampling_ratio_above_one" {
  command = plan
  variables {
    adot_sampling_ratio = 1.5
  }
  expect_failures = [var.adot_sampling_ratio]
}

run "rejects_an_unknown_architecture" {
  command = plan
  variables {
    architecture = "mips"
  }
  expect_failures = [var.architecture]
}

run "warns_when_the_package_was_built_for_another_architecture" {
  command = plan
  variables {
    package_dir  = "./tests/fixtures/package-x86"
    architecture = "arm64"
  }
  expect_failures = [check.package_matches_the_build]
}
