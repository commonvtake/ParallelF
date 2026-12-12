# Monthly cost budget with e-mail alerts at the given amounts (actual and
# forecast), filtered to resources tagged project=<project>.
terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "name" {
  type = string
}

variable "limit_usd" {
  type    = number
  default = 10
}

variable "alert_at_usd" {
  type    = list(number)
  default = [5, 10]
}

variable "email" {
  type = string
}

variable "project_tag" {
  type = string
}

resource "aws_budgets_budget" "this" {
  name         = "${var.name}-monthly"
  budget_type  = "COST"
  limit_amount = format("%.2f", var.limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name = "TagKeyValue"
    # Needs "project" activated as a cost allocation tag (Billing console).
    values = [format("user:project$%s", var.project_tag)]
  }

  dynamic "notification" {
    for_each = var.alert_at_usd
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "ABSOLUTE_VALUE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.email]
    }
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = var.limit_usd
    threshold_type             = "ABSOLUTE_VALUE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.email]
  }
}
