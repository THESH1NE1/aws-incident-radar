terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }

  # Remote S3 state backend with Terraform 1.10+ native S3 lockfile (no DynamoDB needed).
  # Uncomment and replace placeholders when deploying into a real AWS account.
  #
  # backend "s3" {
  #   bucket       = "replace-with-terraform-state-bucket"
  #   key          = "aws-incident-radar/dev/terraform.tfstate"
  #   region       = "us-east-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region              = var.aws_region
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      Project     = "aws-incident-radar"
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}
