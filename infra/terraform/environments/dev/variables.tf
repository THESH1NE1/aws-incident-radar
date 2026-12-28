variable "aws_region" {
  description = "Target AWS region."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment label."
  type        = string
  default     = "dev"
}

variable "name_prefix" {
  description = "Resource naming prefix."
  type        = string
  default     = "incident-radar-dev"
}

variable "account_id" {
  description = "12-digit AWS account ID for scoped IAM/KMS/S3 policies."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name for Medallion telemetry storage."
  type        = string
}

variable "alert_email" {
  description = "Email endpoint for SNS and AWS Budgets notifications."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Monthly budget threshold in USD."
  type        = number
  default     = 25
}

variable "enable_cost_anomaly_detection" {
  description = "Provision an AWS services Cost Anomaly Detection monitor (false by default because AWS allows only one per account)."
  type        = bool
  default     = false
}
