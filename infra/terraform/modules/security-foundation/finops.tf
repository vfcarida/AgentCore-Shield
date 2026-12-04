# Monthly cost budget and Cost Anomaly Detection (docs/PROJECT_CONTEXT.md section 6).

resource "aws_budgets_budget" "monthly" {
  name         = "${var.name_prefix}-monthly"
  budget_type  = "COST"
  limit_amount = format("%.2f", var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name = "TagKeyValue"
    # Budgets tag filter format: user:<key>$<value>
    values = [format("user:%s$%s", var.cost_allocation_tag_key, var.cost_allocation_tag_value)]
  }

  dynamic "notification" {
    for_each = length(var.alert_emails) > 0 ? { actual = 80, forecast = 100 } : {}
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = notification.key == "actual" ? "ACTUAL" : "FORECASTED"
      subscriber_email_addresses = var.alert_emails
    }
  }

  tags = var.tags
}

# AWS allows one AWS-services monitor per account. Set create_anomaly_monitor = false and pass
# existing_anomaly_monitor_arn when the account already has one.
resource "aws_ce_anomaly_monitor" "services" {
  count             = var.create_anomaly_monitor ? 1 : 0
  name              = "${var.name_prefix}-services"
  monitor_type      = "DIMENSIONAL"
  monitor_dimension = "SERVICE"
  tags              = var.tags
}

locals {
  anomaly_monitor_arn = var.create_anomaly_monitor ? aws_ce_anomaly_monitor.services[0].arn : var.existing_anomaly_monitor_arn
}

resource "aws_ce_anomaly_subscription" "alerts" {
  count            = length(var.alert_emails) > 0 ? 1 : 0
  name             = "${var.name_prefix}-anomalies"
  frequency        = "DAILY"
  monitor_arn_list = [local.anomaly_monitor_arn]

  dynamic "subscriber" {
    for_each = toset(var.alert_emails)
    content {
      type    = "EMAIL"
      address = subscriber.value
    }
  }

  threshold_expression {
    dimension {
      key           = "ANOMALY_TOTAL_IMPACT_ABSOLUTE"
      match_options = ["GREATER_THAN_OR_EQUAL"]
      values        = [format("%.2f", var.anomaly_threshold_usd)]
    }
  }

  lifecycle {
    precondition {
      condition     = local.anomaly_monitor_arn != null
      error_message = "Set existing_anomaly_monitor_arn when create_anomaly_monitor is false."
    }
  }

  tags = var.tags
}
