variable "name_prefix" {
  description = "Naming prefix applied to IAM roles and policies."
  type        = string
}

variable "aws_region" {
  description = "AWS region used for kms:ViaService condition scoping."
  type        = string
}

variable "account_id" {
  description = "AWS account ID for scoped trust policies."
  type        = string
}

variable "bucket_arn" {
  description = "ARN of the S3 telemetry lake bucket."
  type        = string
}

variable "kms_key_arn" {
  description = "ARN of the customer-managed KMS key encrypting telemetry."
  type        = string
}

variable "log_group_arn" {
  description = "ARN of the CloudWatch Log Group receiving telemetry logs."
  type        = string
}

variable "sns_topic_arn" {
  description = "ARN of the SNS topic receiving alert notifications."
  type        = string
}

variable "tags" {
  description = "Tags applied to all resources in this module."
  type        = map(string)
  default     = {}
}
