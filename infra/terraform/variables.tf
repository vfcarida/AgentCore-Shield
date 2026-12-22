# No variable holds a secret. OAuth client credentials are read from Secrets Manager at apply
# time (identity-obo, write-only arguments).

variable "region" {
  description = "AWS Region. Needs AgentCore Runtime V2 and Automated Reasoning (for example us-east-1)."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "shield"
}

variable "environment" {
  description = "Environment tag (dev, demo, prod)."
  type        = string
  default     = "dev"
}

variable "tags" {
  description = "Extra tags for every resource."
  type        = map(string)
  default     = {}
}

# --- security-foundation -------------------------------------------------------------------

variable "cognito_domain_prefix" {
  description = "Cognito Hosted UI domain prefix."
  type        = string
}

variable "callback_urls" {
  description = "Playground callback URLs (https://<host>/api/auth/callback)."
  type        = list(string)
}

variable "logout_urls" {
  description = "Playground sign-out URLs."
  type        = list(string)
  default     = []
}

variable "alert_emails" {
  description = "Budget and cost anomaly alert recipients."
  type        = list(string)
  default     = []
}

variable "monthly_budget_usd" {
  description = "Monthly budget for resources tagged project=agentcore-shield."
  type        = number
  default     = 50
}

variable "create_anomaly_monitor" {
  description = "Create the AWS-services cost anomaly monitor (one per account)."
  type        = bool
  default     = true
}

variable "existing_anomaly_monitor_arn" {
  description = "Existing anomaly monitor ARN when create_anomaly_monitor is false."
  type        = string
  default     = null
}

# --- gateway-policy ------------------------------------------------------------------------

variable "request_interceptor_lambda_arn" {
  description = "ARN of the deployed interceptors/request-pipeline Lambda. Leave null when create_lambdas is true: the stack creates the function."
  type        = string
  default     = null
  validation {
    condition     = (var.create_lambdas && var.request_interceptor_lambda_arn == null) || can(regex("^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+(:[A-Za-z0-9_$-]+)?$", coalesce(var.request_interceptor_lambda_arn, "none")))
    error_message = "Set create_lambdas = true and leave this null, or give the ARN of a deployed Lambda function."
  }
}

variable "response_interceptor_lambda_arn" {
  description = "ARN of the deployed interceptors/response-pii-scrubber Lambda. Leave null when create_lambdas is true: the stack creates the function."
  type        = string
  default     = null
  validation {
    condition     = (var.create_lambdas && var.response_interceptor_lambda_arn == null) || can(regex("^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+(:[A-Za-z0-9_$-]+)?$", coalesce(var.response_interceptor_lambda_arn, "none")))
    error_message = "Set create_lambdas = true and leave this null, or give the ARN of a deployed Lambda function."
  }
}

variable "mcp_lambda_targets" {
  description = "Extra MCP Lambda tools by target name, for functions you deployed yourself. schema names a file in tools/mcp-lambdas/schemas/ (defaults to the target name). With create_mcp_tools the stack adds the targets for its own tools lambda and these are merged in."
  type = map(object({
    lambda_arn  = string
    schema      = optional(string)
    description = optional(string)
  }))
  default = {}
}

variable "hitl_state_machine_arn" {
  description = "Pinned ARN of a state machine you deployed yourself (the workflow is control-library/workflows/high-value-disbursement-hitl.asl.json). Null skips the HITL target. Leave it null when create_hitl is true: the stack creates the state machine."
  type        = string
  default     = null
}

variable "http_gateway_runtime_targets" {
  description = "Runtime keys exposed as targets on the HTTP Gateway. The specialists are normally called over A2A directly."
  type        = list(string)
  default     = []
}

# --- memory-s3vectors ----------------------------------------------------------------------

variable "vector_bucket_name" {
  description = "S3 Vectors bucket name (globally unique per Region and account)."
  type        = string
}

variable "vector_writer_role_arns" {
  description = "Roles allowed to write vectors (the seeding role used by scripts/seed_s3_vectors.py)."
  type        = list(string)
}

variable "set_index_mode_with_aws_cli" {
  description = "Set the S3 Vectors default index mode to ENHANCED with the AWS CLI during apply."
  type        = bool
  default     = true
}

# --- runtime-v2 ----------------------------------------------------------------------------

variable "runtimes" {
  description = <<-EOT
    AgentCore Runtime agents. Example keys: supervisor (AGUI, jwt) and triage, policy-auditor,
    memory-forensics, action-executor (A2A, iam). container_uri must be pinned (@sha256 or a
    version tag). use_obo grants the OBO token exchange; sign_cards grants kms:Sign on the card key.
  EOT
  type = map(object({
    description                  = optional(string)
    container_uri                = string
    server_protocol              = string
    inbound_auth                 = optional(string, "iam")
    idle_session_timeout_seconds = optional(number, 900)
    environment_variables        = optional(map(string), {})
    bedrock_model_arns           = optional(list(string), [])
    invokes                      = optional(list(string), [])
    query_vectors                = optional(bool, false)
    use_obo                      = optional(bool, false)
    sign_cards                   = optional(bool, false)
  }))
}

variable "private_vpc" {
  description = "Run the runtimes in a VPC. Null keeps PUBLIC network mode."
  type = object({
    subnet_ids         = list(string)
    security_group_ids = list(string)
  })
  default = null
}

# --- identity-obo --------------------------------------------------------------------------

variable "obo" {
  description = "OBO credential provider settings. Null skips identity-obo."
  type = object({
    client_credentials_secret_arn = string
    downstream_discovery_url      = string
    credentials_mode              = optional(string, "write_only")
    credentials_version           = optional(number, 1)
    external_client_id            = optional(string)
    grant_type                    = optional(string, "TOKEN_EXCHANGE")
  })
  default = null
}

# --- registry-obs --------------------------------------------------------------------------

variable "registry_persona_principals" {
  description = "Principals per registry persona (Admin, Publisher, Curator, Consumer)."
  type        = map(list(string))
  default     = {}
}

variable "registry_publisher_lambda_arn" {
  description = "ARN of a tools/registry-publisher Lambda you deployed yourself. Null skips the schedule. Leave it null when create_registry_publisher is true: the stack creates the function."
  type        = string
  default     = null
}

# --- org-scps ------------------------------------------------------------------------------

variable "enable_org_scps" {
  description = "Create the MCP governance SCP. Only from the Organizations management account."
  type        = bool
  default     = false
}

variable "approved_mcp_service_principal" {
  description = "The approved AWS MCP service principal for the SCP."
  type        = string
  default     = "aws-mcp.amazonaws.com"
}

variable "scp_target_ids" {
  description = "Root, OU, or account IDs for the SCP."
  type        = list(string)
  default     = []
}

# --- Lambda functions (modules/lambdas) ---------------------------------------------------------
variable "create_lambdas" {
  description = "Create the two Gateway interceptor Lambdas (scripts/build_lambdas.py builds the packages). When false, set request_interceptor_lambda_arn and response_interceptor_lambda_arn."
  type        = bool
  default     = false
}

variable "lambda_package_dir" {
  description = "Directory written by scripts/build_lambdas.py. Null means dist/lambdas at the repository root."
  type        = string
  default     = null
}

variable "lambda_architecture" {
  description = "Architecture of the Lambda functions. It must match the build (--arch) and the ADOT layer."
  type        = string
  default     = "arm64"
  validation {
    condition     = contains(["arm64", "x86_64"], var.lambda_architecture)
    error_message = "lambda_architecture must be arm64 or x86_64."
  }
}

variable "adot_layer_arn" {
  description = "ARN of the ADOT Lambda layer for Python (this Region and architecture). Null leaves tracing off. Measure the cold start first (docs/ADOT_LAMBDA.md)."
  type        = string
  default     = null
}

variable "adot_sampling_ratio" {
  description = "Share of requests to trace when ADOT is on (0 to 1)."
  type        = number
  default     = 1
}

# --- Lambda functions beyond the interceptors ---------------------------------------------------
variable "create_hitl" {
  description = "Create the human approval workflow: approvals table, state machine, the two Lambdas and the approval API (modules/hitl). It replaces hitl_state_machine_arn."
  type        = bool
  default     = false
}

variable "hitl_approval_topic_arn" {
  description = "SNS topic that notifies approvers, if you already have one. Null creates a topic of its own for the approvals (the message carries the amount and the reason, so it is kept apart from the operational alerts)."
  type        = string
  default     = null
}

variable "create_mcp_tools" {
  description = "Create the MCP tools Lambda and its tables (modules/mcp-tools) and a Gateway target for each tool schema that the Lambda serves. Needs create_hitl, because the tools spend approval tokens."
  type        = bool
  default     = false
  validation {
    condition     = !var.create_mcp_tools || var.create_hitl
    error_message = "create_mcp_tools needs create_hitl = true: the finance tools check the approvals table."
  }
}

variable "log_retention_days" {
  description = "Days that CloudWatch Logs keeps the logs of the Lambda functions this stack creates (interceptors, approval, tools, publisher, erasure). CloudWatch Logs cannot make logs immutable: see docs/AUDIT_LOGGING.md."
  type        = number
  default     = 30
  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a value that CloudWatch Logs accepts."
  }
}

variable "create_audit_trail" {
  description = "Create the audit trail (modules/audit-trail): a CloudTrail trail for the Bedrock and AgentCore calls, delivered to an S3 bucket with Object Lock and its own KMS key. Data events are billed per event."
  type        = bool
  default     = false
}

variable "audit_retention_days" {
  description = "Days that Object Lock keeps each audit log file."
  type        = number
  default     = 90
}

variable "audit_object_lock_mode" {
  description = "GOVERNANCE (a named principal can bypass) or COMPLIANCE (nobody can, not even root, and it cannot be undone). Read docs/AUDIT_LOGGING.md before choosing COMPLIANCE."
  type        = string
  default     = "GOVERNANCE"
}

variable "audit_bypass_principal_arns" {
  description = "IAM principals that may bypass GOVERNANCE retention on the audit bucket. Empty means nobody."
  type        = list(string)
  default     = []
}

variable "audit_data_event_resource_types" {
  description = "CloudTrail data event resource types to record. Null uses the module default (Gateway, Memory, Runtime, policy engine, guardrails, model calls). An empty list records no data events."
  type        = list(string)
  default     = null
}

variable "cognito_mfa_configuration" {
  description = "ON makes every user of the Cognito pool set up a TOTP authenticator at the first sign-in. OPTIONAL lets users choose. Cognito sets this for the whole pool, not per group."
  type        = string
  default     = "ON"
  validation {
    condition     = contains(["ON", "OPTIONAL"], var.cognito_mfa_configuration)
    error_message = "cognito_mfa_configuration must be ON or OPTIONAL."
  }
}

variable "create_canary" {
  description = "Create the Gateway canary (modules/canary): a CloudWatch Synthetics canary that sends one anonymous request to the MCP Gateway every few minutes, an alarm and a dashboard. Run scripts/build_canary.py first."
  type        = bool
  default     = false
}

variable "canary_package_file" {
  description = "Zip written by scripts/build_canary.py. Null means dist/canary/gateway-canary.zip at the repository root."
  type        = string
  default     = null
}

variable "canary_schedule_minutes" {
  type    = number
  default = 5
}

variable "canary_latency_ms" {
  description = "A run fails when the Gateway takes longer than this to answer."
  type        = number
  default     = 2000
}

variable "canary_success_threshold_pct" {
  type    = number
  default = 90
}

variable "create_gdpr_erasure" {
  description = "Create the GDPR Article 17 erasure Lambda and its audit table (modules/gdpr-erasure). It is invoked with IAM only. Needs create_lambdas (the guard tables it erases from)."
  type        = bool
  default     = false
  validation {
    condition     = !var.create_gdpr_erasure || var.create_lambdas
    error_message = "create_gdpr_erasure needs create_lambdas = true: it erases from the memory guard tables."
  }
}

variable "erasure_approvals_mode" {
  description = "anonymize replaces the person's identifier in approval records with a one-way marker and keeps the records (they record a payment decision). keep leaves them. Read docs/GDPR_ERASURE.md before choosing."
  type        = string
  default     = "anonymize"
  validation {
    condition     = contains(["anonymize", "keep"], var.erasure_approvals_mode)
    error_message = "erasure_approvals_mode must be anonymize or keep."
  }
}

variable "enable_adversarial_fixtures" {
  description = "Serve the red-team adversarial tool outputs from the MCP tools Lambda. Only for a red-team stack, never for production."
  type        = bool
  default     = false
}

variable "create_registry_publisher" {
  description = "Create the registry publisher Lambda, its manifest bucket and the schedule (modules/registry-publisher). It replaces registry_publisher_lambda_arn."
  type        = bool
  default     = false
}

variable "registry_manifest_kid" {
  description = "Key ID written in the signed registry manifest. Required when create_registry_publisher is true."
  type        = string
  default     = null
  validation {
    condition     = !var.create_registry_publisher || (var.registry_manifest_kid != null && trimspace(coalesce(var.registry_manifest_kid, " ")) != "")
    error_message = "Set registry_manifest_kid when create_registry_publisher is true: the publisher refuses to start without it."
  }
}

variable "registry_cloudfront_distribution_id" {
  description = "CloudFront distribution in front of the manifest bucket. Null means no CDN."
  type        = string
  default     = null
}

# --- SLO dashboard and alarms (modules/slo) -------------------------------------------------------
variable "create_slo" {
  description = "Create the SLO dashboard and burn-rate alarms for the MCP Gateway (docs/SLO.md). CloudWatch dashboards and alarms are billed."
  type        = bool
  default     = true
}

variable "slo_availability_target_pct" {
  description = "Availability SLO in percent (errors are Gateway SystemErrors over Invocations)."
  type        = number
  default     = 99.9
}

variable "slo_latency_ms" {
  description = "Latency SLO: p99 of the Gateway request duration, in milliseconds."
  type        = number
  default     = 1000
}

variable "approver_emails" {
  description = "E-mail addresses that are told about approval requests (the topic that create_hitl creates). Each one has to confirm the first message. Whoever may decide is set by the Cognito group, not by this list."
  type        = list(string)
  default     = []
}

variable "enable_demo_scopes" {
  description = "Also issue the three scopes that the demo tools check (public-issue:read, private-repo:write, customer-db:read; finding F2). Off by default. Turn it on for the Playground demo and the red-team stack."
  type        = bool
  default     = false
}

variable "slo_include_agentcore_layers" {
  description = "Show the AgentCore Runtime, Memory and Policy widgets on the SLO dashboard."
  type        = bool
  default     = true
}

variable "slo_alarm_on_no_traffic" {
  description = "Alarm when the Gateway has no requests, or its metrics do not arrive with the Resource dimension. Off by default, because a quiet Gateway is not an outage."
  type        = bool
  default     = false
}

variable "slo_no_traffic_minutes" {
  description = "Minutes without a request before the no-traffic alarm fires. A multiple of 5, from 5 to 1440."
  type        = number
  default     = 60
}

# --- teardown (docs/TEARDOWN.md) ----------------------------------------------------------------

variable "deletion_protection" {
  description = "Deletion protection on the user pool and the approvals, baseline and erasure-audit tables, and no force_destroy on the tool-schema and vector buckets. Set false only in a sandbox you intend to destroy (sandbox.tfvars.example). It does not touch the audit bucket: Object Lock decides when that can go."
  type        = bool
  default     = true
}

variable "kms_deletion_window_days" {
  description = "Days a destroyed KMS key of this stack (data, card signing, audit) waits before it is deleted, 7 to 30. A key can be recovered in that window (docs/RECOVERY.md)."
  type        = number
  default     = 30
  validation {
    condition     = var.kms_deletion_window_days >= 7 && var.kms_deletion_window_days <= 30 && floor(var.kms_deletion_window_days) == var.kms_deletion_window_days
    error_message = "kms_deletion_window_days must be a whole number from 7 to 30."
  }
}

# --- policy-mode guard (docs/RUNBOOK.md, Policy-mode change) --------------------------------------

variable "alert_on_policy_changes" {
  description = "Alert the alerts topic when a Gateway, policy or policy engine is changed (EventBridge on CloudTrail management events). EventBridge gets these events only while a CloudTrail trail logs management events in the account: create_audit_trail, or a trail you already have."
  type        = bool
  default     = true
}

variable "policy_admin_principal_arn" {
  description = "With enable_org_scps, also create the policy-mode guard SCP: only this principal (ARN or ArnLike pattern) may update or delete Gateways, policies and policy engines. Use the role that runs Terraform; a wrong value locks every deployer out. Null creates no guard."
  type        = string
  default     = null
}
