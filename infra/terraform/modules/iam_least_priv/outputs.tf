output "ingest_role_arn" {
  description = "ARN of the least-privilege telemetry ingestion role."
  value       = aws_iam_role.ingest_role.arn
}

output "analyst_role_arn" {
  description = "ARN of the read-only Silver/Gold analyst role."
  value       = aws_iam_role.analyst_role.arn
}

output "ingest_policy_arn" {
  description = "ARN of the managed least-privilege ingestion policy."
  value       = aws_iam_policy.ingest_policy.arn
}
