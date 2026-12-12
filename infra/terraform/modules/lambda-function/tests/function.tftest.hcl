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
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/shield-fn" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-fn" }
  }
}

variables {
  name         = "shield-fn"
  package_file = "../lambdas/tests/fixtures/package/mcp-tools.zip"
  handler      = "shield_mcp_lambdas.handler.lambda_handler"
  kms_key_arn  = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  environment  = { SETTING = "value" }
}

run "default_function_is_python_312_on_arm64_without_tracing" {
  command = apply
  assert {
    condition     = aws_lambda_function.this.runtime == "python3.12" && contains(aws_lambda_function.this.architectures, "arm64") && length(aws_lambda_function.this.layers) == 0
    error_message = "Python 3.12 on arm64, no layer unless ADOT is configured."
  }
  assert {
    condition     = aws_lambda_function.this.tracing_config[0].mode == "PassThrough" && alltrue([for k in keys(aws_lambda_function.this.environment[0].variables) : !strcontains(k, "OTEL") && k != "AWS_LAMBDA_EXEC_WRAPPER"])
    error_message = "No OpenTelemetry setting without the layer: the wrapper would fail to start."
  }
  assert {
    condition     = aws_lambda_function.this.environment[0].variables["SETTING"] == "value" && aws_lambda_function.this.kms_key_arn == var.kms_key_arn && aws_lambda_function.this.logging_config[0].log_format == "JSON"
    error_message = "Caller settings pass through; the environment is encrypted and logs are JSON."
  }
  assert {
    condition     = aws_cloudwatch_log_group.this.kms_key_id == var.kms_key_arn && aws_cloudwatch_log_group.this.retention_in_days == 30
    error_message = "The log group is encrypted and expires."
  }
}

run "the_base_policy_writes_only_its_own_log_group_and_never_traces_without_adot" {
  command = apply
  assert {
    condition     = length([for s in data.aws_iam_policy_document.base.statement : s if s.sid == "SendTraces"]) == 0
    error_message = "No X-Ray permission without ADOT."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.base.statement : s if s.sid == "WriteOwnLogs"][0].resources == toset(["arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/shield-fn:*"])
    error_message = "Log writes are limited to the function's own log group."
  }
}

run "the_function_may_decrypt_its_own_environment_with_the_key_through_lambda_only" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.base.statement : s if s.sid == "DecryptEnvironment"][0].actions == toset(["kms:Decrypt"]) && [for s in data.aws_iam_policy_document.base.statement : s if s.sid == "DecryptEnvironment"][0].resources == toset([var.kms_key_arn])
    error_message = "Environment variables are encrypted with a customer managed key, so the role needs kms:Decrypt on that key."
  }
  assert {
    condition     = toset([for c in [for s in data.aws_iam_policy_document.base.statement : s if s.sid == "DecryptEnvironment"][0].condition : c.values if c.variable == "kms:ViaService"][0]) == toset(["lambda.us-east-1.amazonaws.com"])
    error_message = "The permission works through the Lambda service only."
  }
}

run "adot_adds_layer_wrapper_active_tracing_and_xray_permission" {
  command = apply
  variables {
    adot_layer_arn      = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1"
    adot_sampling_ratio = 0.25
  }
  assert {
    condition     = contains(aws_lambda_function.this.layers, var.adot_layer_arn) && aws_lambda_function.this.tracing_config[0].mode == "Active"
    error_message = "ADOT attaches the layer and turns on active tracing."
  }
  assert {
    condition = (
      aws_lambda_function.this.environment[0].variables["AWS_LAMBDA_EXEC_WRAPPER"] == "/opt/otel-instrument" &&
      aws_lambda_function.this.environment[0].variables["OTEL_SERVICE_NAME"] == "shield-fn" &&
      aws_lambda_function.this.environment[0].variables["OTEL_PROPAGATORS"] == "tracecontext,baggage,xray" &&
      aws_lambda_function.this.environment[0].variables["OTEL_TRACES_SAMPLER"] == "parentbased_traceidratio" &&
      aws_lambda_function.this.environment[0].variables["OTEL_TRACES_SAMPLER_ARG"] == "0.25" &&
      aws_lambda_function.this.environment[0].variables["OTEL_METRICS_EXPORTER"] == "none" &&
      aws_lambda_function.this.environment[0].variables["OTEL_LOGS_EXPORTER"] == "none" &&
      !contains(keys(aws_lambda_function.this.environment[0].variables), "OTEL_TRACES_EXPORTER")
    )
    error_message = "Wrapper, propagators, parent-based sampler, no metric or log export, and no invalid `xray` trace exporter."
  }
  assert {
    condition     = length([for s in data.aws_iam_policy_document.base.statement : s if s.sid == "SendTraces"]) == 1
    error_message = "With ADOT the role may send traces."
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
