output "budget_name" {
  description = "Name of the monthly AWS Budgets guardrail."
  value       = aws_budgets_budget.monthly_guard.name
}

output "anomaly_monitor_arn" {
  description = "ARN of the Cost Anomaly Detection monitor, if enabled."
  value       = var.enable_cost_anomaly_detection ? aws_ce_anomaly_monitor.service_monitor[0].arn : null
}
