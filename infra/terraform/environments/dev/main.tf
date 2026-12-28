locals {
  common_tags = {
    Project     = "aws-incident-radar"
    Environment = var.environment
    Owner       = "THESH1NE1"
  }
}

module "observability" {
  source = "../../modules/observability"

  name_prefix             = var.name_prefix
  aws_region              = var.aws_region
  account_id              = var.account_id
  bucket_name             = var.bucket_name
  alert_email             = var.alert_email
  log_retention_days      = 30
  access_denied_threshold = 5
  tags                    = local.common_tags
}

module "iam_least_priv" {
  source = "../../modules/iam_least_priv"

  name_prefix   = var.name_prefix
  aws_region    = var.aws_region
  account_id    = var.account_id
  bucket_arn    = module.observability.bucket_arn
  kms_key_arn   = module.observability.kms_key_arn
  log_group_arn = module.observability.log_group_arn
  sns_topic_arn = module.observability.sns_topic_arn
  tags          = local.common_tags
}

module "budget_guard" {
  source = "../../modules/budget_guard"

  name_prefix                   = var.name_prefix
  monthly_budget_usd            = var.monthly_budget_usd
  notification_email            = var.alert_email
  enable_cost_anomaly_detection = var.enable_cost_anomaly_detection
  anomaly_threshold_usd         = 5
  tags                          = local.common_tags
}
