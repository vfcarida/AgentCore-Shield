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
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111122223333:key/99999999-2222-3333-4444-555555555555", key_id = "99999999-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::shield-audit-111122223333-us-east-1" }
  }
  mock_resource "aws_cloudtrail" {
    defaults = { arn = "arn:aws:cloudtrail:us-east-1:111122223333:trail/shield-audit" }
  }
}

variables {
  name_prefix = "shield"
}

run "bucket_is_locked_versioned_private_and_encrypted_with_its_own_key" {
  command = apply
  assert {
    condition     = aws_s3_bucket.audit.bucket == "shield-audit-111122223333-us-east-1" && aws_s3_bucket.audit.object_lock_enabled && !aws_s3_bucket.audit.force_destroy
    error_message = "The bucket is named for the account and Region, has Object Lock, and is never force-destroyed."
  }
  assert {
    condition     = aws_s3_bucket_versioning.audit.versioning_configuration[0].status == "Enabled"
    error_message = "Object Lock needs versioning."
  }
  assert {
    condition     = aws_s3_bucket_public_access_block.audit.block_public_acls && aws_s3_bucket_public_access_block.audit.block_public_policy && aws_s3_bucket_public_access_block.audit.ignore_public_acls && aws_s3_bucket_public_access_block.audit.restrict_public_buckets
    error_message = "All four public access blocks are on."
  }
  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.audit.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" && one(aws_s3_bucket_server_side_encryption_configuration.audit.rule).apply_server_side_encryption_by_default[0].kms_master_key_id == aws_kms_key.audit.arn
    error_message = "Files are encrypted with the key of this module, not the data key."
  }
  assert {
    condition     = aws_kms_key.audit.enable_key_rotation && aws_kms_key.audit.rotation_period_in_days == 365
    error_message = "The audit key rotates every year."
  }
}

run "default_retention_is_90_days_in_governance_mode_and_files_expire_with_it" {
  command = apply
  assert {
    condition     = one(aws_s3_bucket_object_lock_configuration.audit.rule).default_retention[0].mode == "GOVERNANCE" && one(aws_s3_bucket_object_lock_configuration.audit.rule).default_retention[0].days == 90
    error_message = "90 days in GOVERNANCE mode by default."
  }
  assert {
    condition     = [for r in aws_s3_bucket_lifecycle_configuration.audit.rule : r if r.id == "expire-after-retention"][0].expiration[0].days == 90
    error_message = "Files expire when their lock does."
  }
}

run "compliance_mode_and_longer_expiry_can_be_chosen" {
  command = apply
  variables {
    object_lock_mode  = "COMPLIANCE"
    retention_days    = 400
    expire_after_days = 450
  }
  assert {
    condition     = one(aws_s3_bucket_object_lock_configuration.audit.rule).default_retention[0].mode == "COMPLIANCE" && one(aws_s3_bucket_object_lock_configuration.audit.rule).default_retention[0].days == 400
    error_message = "COMPLIANCE with 400 days."
  }
  assert {
    condition     = [for r in aws_s3_bucket_lifecycle_configuration.audit.rule : r if r.id == "expire-after-retention"][0].expiration[0].days == 450
    error_message = "Expiry follows expire_after_days."
  }
}

run "expiry_before_the_lock_ends_is_refused" {
  command = plan
  variables {
    retention_days    = 90
    expire_after_days = 30
  }
  expect_failures = [var.expire_after_days]
}

run "an_unknown_lock_mode_is_refused" {
  command = plan
  variables {
    object_lock_mode = "NONE"
  }
  expect_failures = [var.object_lock_mode]
}

run "bucket_policy_denies_insecure_transport_and_bypass_and_lets_only_this_trail_write" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "DenyInsecureTransport"][0].effect == "Deny"
    error_message = "TLS only."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "DenyBypassOfRetention"][0].effect == "Deny" && length([for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "DenyBypassOfRetention"][0].condition) == 0
    error_message = "With no bypass principals, nobody may bypass the retention."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "CloudTrailWritesTheLogs"][0].actions == toset(["s3:PutObject"]) && [for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "CloudTrailWritesTheLogs"][0].resources == toset(["arn:aws:s3:::shield-audit-111122223333-us-east-1/AWSLogs/111122223333/*"])
    error_message = "CloudTrail may only put files under its own prefix for this account."
  }
  assert {
    condition     = alltrue([for s in data.aws_iam_policy_document.bucket.statement : length([for c in s.condition : c if c.variable == "aws:SourceArn"]) == 1 if startswith(s.sid, "CloudTrail")])
    error_message = "Both CloudTrail statements name the one trail that may write."
  }
}

run "named_bypass_principals_are_the_only_ones_exempt_from_the_deny" {
  command = apply
  variables {
    bypass_principal_arns = ["arn:aws:iam::111122223333:role/audit-break-glass"]
  }
  assert {
    condition     = length([for c in [for s in data.aws_iam_policy_document.bucket.statement : s if s.sid == "DenyBypassOfRetention"][0].condition : c if c.test == "ArnNotLike" && c.variable == "aws:PrincipalArn" && contains(c.values, "arn:aws:iam::111122223333:role/audit-break-glass")]) == 1
    error_message = "The deny applies to everyone except the named roles."
  }
}

run "trail_validates_its_files_and_records_management_and_the_bedrock_data_events" {
  command = apply
  assert {
    condition     = aws_cloudtrail.audit.name == "shield-audit" && aws_cloudtrail.audit.enable_log_file_validation && aws_cloudtrail.audit.enable_logging && aws_cloudtrail.audit.kms_key_id == aws_kms_key.audit.arn
    error_message = "Log file validation and the audit key are on."
  }
  assert {
    condition     = !aws_cloudtrail.audit.is_multi_region_trail && aws_cloudtrail.audit.include_global_service_events
    error_message = "One Region by default, with the global management events."
  }
  assert {
    condition     = toset([for s in aws_cloudtrail.audit.advanced_event_selector : s.name]) == toset(["Management events", "Bedrock and AgentCore data events"])
    error_message = "One selector for management events and one for the data events."
  }
  assert {
    condition     = contains([for f in [for s in aws_cloudtrail.audit.advanced_event_selector : s if s.name == "Bedrock and AgentCore data events"][0].field_selector : f if f.field == "resources.type"][0].equals, "AWS::BedrockAgentCore::Gateway") && contains([for f in [for s in aws_cloudtrail.audit.advanced_event_selector : s if s.name == "Bedrock and AgentCore data events"][0].field_selector : f if f.field == "resources.type"][0].equals, "AWS::BedrockAgentCore::Memory")
    error_message = "The Gateway and the Memory are recorded."
  }
}

run "data_events_can_be_turned_off_and_management_events_too_but_not_both" {
  command = apply
  variables {
    data_event_resource_types = []
  }
  assert {
    condition     = toset([for s in aws_cloudtrail.audit.advanced_event_selector : s.name]) == toset(["Management events"])
    error_message = "Only the management selector without data event types."
  }
}

run "a_trail_that_records_nothing_is_flagged" {
  command = plan
  variables {
    data_event_resource_types = []
    include_management_events = false
  }
  expect_failures = [check.something_is_recorded]
}

run "a_malformed_resource_type_is_refused" {
  command = plan
  variables {
    data_event_resource_types = ["Bedrock"]
  }
  expect_failures = [var.data_event_resource_types]
}
