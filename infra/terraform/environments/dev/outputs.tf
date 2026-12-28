output "kms_key_arn" {
  description = "ARN of the telemetry CMK."
  value       = module.observability.kms_key_arn
}

output "telemetry_bucket_name" {
  description = "Name of the S3 Medallion telemetry lake bucket."
  value       = module.observability.bucket_name
}

output "ingest_role_arn" {
  description = "ARN of the least-privilege telemetry ingestion role."
  value       = module.iam_least_priv.ingest_role_arn
}

output "analyst_role_arn" {
  description = "ARN of the read-only Silver/Gold analyst role."
  value       = module.iam_least_priv.analyst_role_arn
}

output "monthly_budget_name" {
  description = "Name of the AWS Budgets monthly cost guardrail."
  value       = module.budget_guard.budget_name
}
