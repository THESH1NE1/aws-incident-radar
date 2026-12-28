variable "name_prefix" {
  description = "Naming prefix applied to budget and cost-anomaly resources."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Monthly cost ceiling in USD for budget notifications."
  type        = number
  default     = 25

  validation {
    condition     = var.monthly_budget_usd > 0
    error_message = "monthly_budget_usd must be greater than zero."
  }
}

variable "notification_email" {
  description = "Email address receiving budget and cost anomaly alerts."
  type        = string
}

variable "enable_cost_anomaly_detection" {
  description = "Provision an AWS services Cost Anomaly Detection monitor (false by default because AWS allows only one per account and may already have a default monitor)."
  type        = bool
  default     = false
}

variable "anomaly_threshold_usd" {
  description = "Minimum daily dollar impact to trigger a cost anomaly alert."
  type        = number
  default     = 5
}

variable "tags" {
  description = "Tags applied to all resources in this module."
  type        = map(string)
  default     = {}
}
