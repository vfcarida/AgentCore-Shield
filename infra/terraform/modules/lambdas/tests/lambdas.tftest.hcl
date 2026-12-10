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
    condition     = aws_lambda_function.request.runtime == "python3.12" && aws_lambda_function.response.runtime == "python3.12" && contains(aws_lambda_function.request.architectures, "arm64") && contains(aws_lambda_function.response.architectures, "arm64") && length(aws_lambda_function.request.layers) == 0 && length(aws_lambda_function.response.layers) == 0
    error_message = "Python 3.12 on arm64, and no layer unless ADOT is configured."
  }
  assert {
    condition     = aws_lambda_function.request.tracing_config[0].mode == "PassThrough" && aws_lambda_function.response.tracing_config[0].mode == "PassThrough"
    error_message = "Tracing stays off when no ADOT layer is given."
  }
  assert {
    condition     = aws_lambda_function.request.source_code_hash == filebase64sha256("./tests/fixtures/package/request-pipeline.zip")
    error_message = "The function changes when its package changes."
  }
  assert {
    condition     = alltrue([for k, v in aws_lambda_function.request.environment[0].variables : !strcontains(k, "OTEL") && k != "AWS_LAMBDA_EXEC_WRAPPER"])
    error_message = "No OpenTelemetry setting without the layer: the wrapper would fail to start."
  }
}

run "request_interceptor_is_configured_for_the_guards" {
  command = apply
  assert {
    condition = (
      aws_lambda_function.request.environment[0].variables["GATEWAY_NAME"] == "shield-mcp" &&
      aws_lambda_function.request.environment[0].variables["PIN_STORE"] == "ssm" &&
      aws_lambda_function.request.environment[0].variables["PIN_SSM_PARAMETER"] == "/shield/pins/mcp-tools" &&
      aws_lambda_function.request.environment[0].variables["TOOL_SCHEMA_BUCKETS"] == "shield-tool-schemas-111122223333-us-east-1" &&
      aws_lambda_function.request.environment[0].variables["ALERT_TOPIC_ARN"] == var.alert_topic_arn
    )
    error_message = "The pin guard finds the Gateway by name, reads the pins from SSM and the schemas from the Gateway's schema bucket only."
  }
  assert {
    condition     = aws_lambda_function.request.environment[0].variables["BASELINE_TABLE"] == aws_dynamodb_table.baseline.name && aws_lambda_function.request.environment[0].variables["RATE_TABLE"] == aws_dynamodb_table.rate.name
    error_message = "The memory guard uses the baseline and rate tables of this module."
  }
  assert {
    condition     = aws_lambda_function.request.kms_key_arn == var.kms_key_arn && aws_lambda_function.response.kms_key_arn == var.kms_key_arn
    error_message = "Environment variables are encrypted with the project key."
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

run "logs_are_encrypted_and_expire" {
  command = apply
  assert {
    condition     = alltrue([for g in values(aws_cloudwatch_log_group.function) : g.retention_in_days == 30 && g.kms_key_id == var.kms_key_arn])
    error_message = "Function logs expire and use the project key."
  }
  assert {
    condition     = aws_lambda_function.request.logging_config[0].log_format == "JSON" && aws_lambda_function.response.logging_config[0].log_format == "JSON"
    error_message = "Structured JSON logs (steering 00-zero-trust-core)."
  }
}

run "adot_adds_the_layer_the_wrapper_and_active_tracing" {
  command = apply
  variables {
    adot_layer_arn      = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1"
    adot_sampling_ratio = 0.25
  }
  assert {
    condition     = contains(aws_lambda_function.request.layers, var.adot_layer_arn) && contains(aws_lambda_function.response.layers, var.adot_layer_arn) && aws_lambda_function.request.tracing_config[0].mode == "Active" && aws_lambda_function.response.tracing_config[0].mode == "Active"
    error_message = "ADOT attaches the layer and turns on active tracing."
  }
  assert {
    condition = alltrue([
      for f in [aws_lambda_function.request, aws_lambda_function.response] : (
        f.environment[0].variables["AWS_LAMBDA_EXEC_WRAPPER"] == "/opt/otel-instrument" &&
        f.environment[0].variables["OTEL_PROPAGATORS"] == "tracecontext,baggage,xray" &&
        f.environment[0].variables["OTEL_TRACES_SAMPLER"] == "parentbased_traceidratio" &&
        f.environment[0].variables["OTEL_TRACES_SAMPLER_ARG"] == "0.25" &&
        f.environment[0].variables["OTEL_METRICS_EXPORTER"] == "none" &&
        f.environment[0].variables["OTEL_LOGS_EXPORTER"] == "none"
      )
    ])
    error_message = "The OpenTelemetry settings: wrapper, propagators, sampler, and no metrics or log export."
  }
  assert {
    condition     = aws_lambda_function.request.environment[0].variables["OTEL_SERVICE_NAME"] == "shield-request-pipeline" && aws_lambda_function.response.environment[0].variables["OTEL_SERVICE_NAME"] == "shield-response-pii-scrubber"
    error_message = "Each function reports under its own service name."
  }
  assert {
    condition     = !contains(keys(aws_lambda_function.request.environment[0].variables), "OTEL_TRACES_EXPORTER")
    error_message = "The exporter is the layer's own (OTLP to its collector, then X-Ray); `xray` is not a valid OTEL_TRACES_EXPORTER."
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
