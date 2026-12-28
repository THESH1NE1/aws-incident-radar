variable "name_prefix" {
  description = "Naming prefix applied to all observability resources."
  type        = string
}

variable "aws_region" {
  description = "AWS region for service principal conditions."
  type        = string
}

variable "account_id" {
  description = "AWS account ID used to scope KMS and CloudWatch policies."
  type        = string
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name for Medallion telemetry storage."
  type        = string
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention period in days."
  type        = number
  default     = 30

  validation {
    condition     = contains([7, 14, 30, 60, 90, 180, 365], var.log_retention_days)
    error_message = "log_retention_days must be a valid CloudWatch retention period."
  }
}

variable "access_denied_threshold" {
  description = "Alarm threshold for AccessDenied events per 5-minute period."
  type        = number
  default     = 5
}

variable "alert_email" {
  description = "Optional email endpoint for SNS alarm subscription (null skips email)."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags applied to all resources in this module."
  type        = map(string)
  default     = {}
}
