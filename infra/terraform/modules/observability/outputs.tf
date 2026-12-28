output "kms_key_arn" {
  description = "ARN of the telemetry customer-managed KMS key."
  value       = aws_kms_key.telemetry.arn
}

output "kms_key_id" {
  description = "ID of the telemetry customer-managed KMS key."
  value       = aws_kms_key.telemetry.key_id
}

output "bucket_name" {
  description = "Name of the S3 Medallion telemetry bucket."
  value       = aws_s3_bucket.telemetry_lake.bucket
}

output "bucket_arn" {
  description = "ARN of the S3 Medallion telemetry bucket."
  value       = aws_s3_bucket.telemetry_lake.arn
}

output "log_group_arn" {
  description = "ARN of the encrypted CloudWatch Log Group."
  value       = aws_cloudwatch_log_group.telemetry.arn
}

output "sns_topic_arn" {
  description = "ARN of the encrypted SNS alert topic."
  value       = aws_sns_topic.alerts.arn
}
