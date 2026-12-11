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
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-registry-publisher" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::shield-registry-manifests-111122223333-us-east-1" }
  }
}

variables {
  name_prefix          = "shield"
  package_dir          = "../lambdas/tests/fixtures/package"
  kms_key_arn          = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  registry_id          = "shieldregistry01"
  registry_arn         = "arn:aws:agent-registry:us-east-1:111122223333:registry/shieldregistry01"
  card_signing_key_arn = "arn:aws:kms:us-east-1:111122223333:key/99999999-2222-3333-4444-555555555555"
  manifest_kid         = "shield-card-2026"
}

run "bucket_is_private_versioned_encrypted_and_tls_only" {
  command = apply
  assert {
    condition     = aws_s3_bucket_public_access_block.manifests.block_public_acls && aws_s3_bucket_public_access_block.manifests.block_public_policy && aws_s3_bucket_public_access_block.manifests.ignore_public_acls && aws_s3_bucket_public_access_block.manifests.restrict_public_buckets
    error_message = "All four public access blocks are on."
  }
  assert {
    condition     = aws_s3_bucket_versioning.manifests.versioning_configuration[0].status == "Enabled" && one(aws_s3_bucket_server_side_encryption_configuration.manifests.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
    error_message = "Versioned and SSE-KMS."
  }
  assert {
    condition     = length([for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "DenyInsecureTransport" && s.effect == "Deny"]) == 1 && length([for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "AllowCloudFrontRead"]) == 0
    error_message = "TLS is required, and without a distribution no principal outside the account is allowed."
  }
}

run "function_gets_consumer_reads_signing_and_manifest_writes_only" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.publisher.statement : s if s.sid == "ReadApprovedRecords"][0].actions == toset(jsondecode(file("../registry-obs/personas.json")).personas["Consumer"].allow)
    error_message = "The publisher holds the Consumer persona's actions: it cannot create, update or approve a record."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.publisher.statement : s if s.sid == "SignCards"][0].actions == toset(["kms:Sign", "kms:GetPublicKey"]) && [for s in data.aws_iam_policy_document.publisher.statement : s if s.sid == "SignCards"][0].resources == toset([var.card_signing_key_arn])
    error_message = "Signing is limited to the card key."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.publisher.statement : s if s.sid == "ReadAndWriteManifests"][0].resources == toset(["arn:aws:s3:::shield-registry-manifests-111122223333-us-east-1/manifests/*"])
    error_message = "Object access is limited to the manifests prefix."
  }
  assert {
    condition     = alltrue([for s in data.aws_iam_policy_document.publisher.statement : !contains(s.resources, "*")])
    error_message = "No wildcard resource in the publisher role."
  }
}

run "environment_has_what_the_handler_requires" {
  command = apply
  assert {
    condition = (
      module.function.environment["REGISTRY_ID"] == "shieldregistry01" &&
      module.function.environment["CARD_KMS_KEY_ID"] == var.card_signing_key_arn &&
      module.function.environment["MANIFEST_KID"] == "shield-card-2026" &&
      module.function.environment["S3_KMS_KEY_ID"] == var.kms_key_arn &&
      module.function.environment["MANIFEST_BUCKET"] == aws_s3_bucket.manifests.id &&
      !contains(keys(module.function.environment), "CLOUDFRONT_DISTRIBUTION_ID")
    )
    error_message = "REGISTRY_ID, MANIFEST_BUCKET, CARD_KMS_KEY_ID and MANIFEST_KID are required by handler.REQUIRED."
  }
}

run "cloudfront_adds_invalidation_and_an_origin_access_control_policy" {
  command = apply
  variables {
    cloudfront_distribution_id = "E1EXAMPLE"
  }
  assert {
    condition     = module.function.environment["CLOUDFRONT_DISTRIBUTION_ID"] == "E1EXAMPLE" && [for s in data.aws_iam_policy_document.publisher.statement : s if s.sid == "InvalidateCache"][0].resources == toset(["arn:aws:cloudfront::111122223333:distribution/E1EXAMPLE"])
    error_message = "Invalidation is limited to the one distribution."
  }
  assert {
    condition     = length([for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "AllowCloudFrontRead"]) == 1
    error_message = "CloudFront reads through an origin access control scoped to its distribution."
  }
}

run "rejects_an_empty_key_id" {
  command = plan
  variables {
    manifest_kid = " "
  }
  expect_failures = [var.manifest_kid]
}

run "warns_when_the_package_was_built_for_another_architecture" {
  command = plan
  variables {
    package_dir = "../lambdas/tests/fixtures/package-x86"
  }
  expect_failures = [check.package_matches_the_build]
}
