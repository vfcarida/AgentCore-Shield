# Offline tests for the control-library renderer: `terraform test` in this module directory.

variables {
  control_library_dir = "./tests/fixtures"
}

run "renders_tokens_and_keeps_iam_variables" {
  command = plan

  variables {
    artifact_ids = ["iam-vars"]
    params       = { role_arn = "arn:aws:iam::111122223333:role/reader" }
  }

  assert {
    condition     = strcontains(output.files["iam-vars"], "\"AWS\": \"arn:aws:iam::111122223333:role/reader\"")
    error_message = "The <<role_arn>> token was not replaced."
  }
  assert {
    condition     = strcontains(output.files["iam-vars"], "bucket/$${aws:PrincipalTag/team}/*") && strcontains(output.files["iam-vars"], "\"$${aws:RequestTag/env}\"")
    error_message = "IAM policy variables must be left byte for byte."
  }
  assert {
    condition     = !strcontains(output.files["iam-vars"], "<<")
    error_message = "No token may remain after rendering."
  }
}

run "splits_policy_statements" {
  command = plan

  variables {
    artifact_ids = ["two-statements"]
    params       = { gateway_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/gw-1" }
  }

  assert {
    condition     = output.statement_names["two-statements"] == ["first_statement", "second_statement"]
    error_message = "Statements must be split on ';' with @id names (hyphens to underscores)."
  }
  assert {
    condition     = alltrue([for s in output.statements["two-statements"] : !strcontains(s.statement, "//") && endswith(s.statement, ";") && strcontains(s.statement, "gateway/gw-1")])
    error_message = "Each statement must be rendered, end with ';', and carry no comments."
  }
  assert {
    condition     = startswith(output.statements["two-statements"][0].statement, "@id(\"first-statement\")")
    error_message = "A statement starts at its @id annotation."
  }
}

run "fails_on_unresolved_token" {
  command = plan

  variables {
    artifact_ids = ["two-statements"]
    params       = {}
  }

  expect_failures = [output.files, output.statements]
}

run "fails_on_undeclared_parameter" {
  command = plan

  variables {
    artifact_ids = ["iam-vars"]
    params       = { role_arn = "arn:aws:iam::111122223333:role/r", not_in_catalog = "x" }
  }

  expect_failures = [output.files]
}

run "fails_on_unsafe_value" {
  command = plan

  variables {
    artifact_ids = ["iam-vars"]
    params       = { role_arn = "arn:aws:iam::111122223333:role/r\"}],\"Effect\":\"Allow" }
  }

  expect_failures = [output.files]
}

run "fails_when_catalog_params_differ_from_tokens" {
  command = plan

  variables {
    artifact_ids = ["wrong-params"]
    params       = { gateway_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/gw-1" }
  }

  expect_failures = [output.files, output.statements]
}

run "fails_on_unknown_artifact" {
  command = plan

  variables {
    artifact_ids = ["does-not-exist"]
  }

  expect_failures = [output.files, output.statements]
}
