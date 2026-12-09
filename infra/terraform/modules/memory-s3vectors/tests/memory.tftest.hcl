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
  mock_resource "aws_s3vectors_vector_bucket" {
    defaults = { vector_bucket_arn = "arn:aws:s3vectors:us-east-1:111122223333:bucket/shield-vectors" }
  }
  mock_resource "aws_bedrockagentcore_memory" {
    defaults = { arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/shield_memory-abcdefghij", id = "shield_memory-abcdefghij" }
  }
}

mock_provider "awscc" {
  mock_resource "awscc_bedrockagentcore_memory" {
    defaults = { memory_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/shield_memory-abcdefghij", memory_id = "shield_memory-abcdefghij" }
  }
}

mock_provider "time" {}

variables {
  name_prefix                 = "shield-dev"
  control_library_dir         = "../../../../control-library"
  kms_key_arn                 = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  vector_bucket_name          = "shield-vectors"
  vector_writer_role_arns     = ["arn:aws:iam::111122223333:role/shield-seeder"]
  set_index_mode_with_aws_cli = false
  memory_gateway_arn          = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-http-abc123"
  memory_gateway_role_arn     = "arn:aws:iam::111122223333:role/shield-http-gateway"
}

run "tenant_key_uses_awscc_and_gateway_only_policy" {
  command = apply

  assert {
    condition     = output.memory_provider == "awscc" && awscc_bedrockagentcore_memory.this[0].namespace_keys[0].key == "tenantid"
    error_message = "The {tenantid} namespace key needs the awscc Memory."
  }
  assert {
    condition     = awscc_bedrockagentcore_memory.this[0].name == "shield_dev_memory"
    error_message = "Memory names may not contain hyphens."
  }
  assert {
    condition = (
      strcontains(aws_bedrockagentcore_resource_policy.memory[0].policy, "shield-http-gateway") &&
      strcontains(aws_bedrockagentcore_resource_policy.memory[0].policy, "gateway/shield-http-abc123") &&
      strcontains(aws_bedrockagentcore_resource_policy.memory[0].policy, "memory/shield_memory-abcdefghij")
    )
    error_message = "The gateway-only resource policy is rendered from the control library."
  }
  assert {
    condition     = aws_s3vectors_index.this.dimension == 1024 && aws_s3vectors_index.this.distance_metric == "cosine" && aws_s3vectors_index.this.data_type == "float32"
    error_message = "The index is float32, 1024 dimensions, cosine."
  }
  assert {
    condition     = length(output.strategy_ids) == 1
    error_message = "The default configuration has one episodic strategy."
  }
}

run "strategies_are_chained_in_key_order" {
  command = apply

  variables {
    strategies = {
      a_episodic = {
        type                           = "EPISODIC"
        namespace_templates            = ["/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/"]
        reflection_namespace_templates = ["/tenants/{tenantid}/actors/{actorId}/"]
      }
      b_semantic = { type = "SEMANTIC", namespace_templates = ["/tenants/{tenantid}/actors/{actorId}/facts/"] }
      c_summary  = { type = "SUMMARIZATION", namespace_templates = ["/tenants/{tenantid}/actors/{actorId}/summaries/{sessionId}/"] }
    }
  }

  assert {
    condition     = length(output.strategy_ids) == 3
    error_message = "Three strategies are created."
  }
  assert {
    condition     = module.strategy_1.previous == module.strategy_0.strategy_id && module.strategy_2.previous == module.strategy_1.strategy_id
    error_message = "Each strategy waits for the previous one."
  }
  assert {
    condition     = module.strategy_3.strategy_id == null
    error_message = "Unused slots create nothing."
  }
}

run "no_keys_uses_aws_memory" {
  command = apply

  variables {
    namespace_keys = []
    strategies = {
      episodic = {
        type                           = "EPISODIC"
        namespace_templates            = ["/actors/{actorId}/incidents/{sessionId}/"]
        reflection_namespace_templates = ["/actors/{actorId}/"]
      }
    }
  }

  assert {
    condition     = output.memory_provider == "aws" && length(awscc_bedrockagentcore_memory.this) == 0
    error_message = "Without namespace keys the aws Memory resource is used."
  }
}

run "rejects_reflections_outside_episodes" {
  command = plan

  variables {
    strategies = {
      episodic = {
        type                           = "EPISODIC"
        namespace_templates            = ["/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/"]
        reflection_namespace_templates = ["/reflections/{tenantid}/"]
      }
    }
  }

  expect_failures = [var.strategies]
}

run "rejects_templates_without_slashes" {
  command = plan

  variables {
    strategies = {
      episodic = { type = "EPISODIC", namespace_templates = ["tenants/{tenantid}"] }
    }
  }

  expect_failures = [var.strategies]
}

run "rejects_uppercase_tenant_key" {
  command = plan

  variables {
    namespace_keys = [{ key = "tenantId", regex_pattern = "^[a-z0-9-]+$" }]
  }

  expect_failures = [var.namespace_keys]
}
run "vector_bucket_is_encrypted_with_the_project_key_and_not_force_destroyed" {
  command = apply
  assert {
    condition     = tolist(aws_s3vectors_vector_bucket.this.encryption_configuration)[0].sse_type == "aws:kms" && tolist(aws_s3vectors_vector_bucket.this.encryption_configuration)[0].kms_key_arn == var.kms_key_arn
    error_message = "The vector bucket uses SSE-KMS with the project key."
  }
  assert {
    condition     = !aws_s3vectors_vector_bucket.this.force_destroy
    error_message = "The vector bucket cannot be force-destroyed."
  }
}