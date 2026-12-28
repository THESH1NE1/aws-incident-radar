data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    sid     = "AllowLambdaServiceAssume"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    # Note: Restrict which callers can attach this role via iam:PassRole rather
    # than aws:SourceAccount/aws:SourceArn on the trust policy (those keys are
    # intended for resource-based policies invoking Lambda functions).
  }
}

resource "aws_iam_role" "ingest_role" {
  name               = "${var.name_prefix}-ingest-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json

  tags = var.tags
}

data "aws_iam_policy_document" "ingest_policy" {
  statement {
    sid    = "AllowScopedS3MedallionWrite"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
    ]
    resources = [
      "${var.bucket_arn}/bronze/*",
      "${var.bucket_arn}/silver/*",
      "${var.bucket_arn}/gold/*",
    ]
  }

  statement {
    sid    = "AllowScopedS3ListPrefixes"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
    ]
    resources = [var.bucket_arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values = [
        "bronze/*",
        "silver/*",
        "gold/*",
      ]
    }
  }

  statement {
    sid    = "AllowKmsViaS3AndSns"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey",
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [var.kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values = [
        "s3.${var.aws_region}.amazonaws.com",
        "sns.${var.aws_region}.amazonaws.com",
      ]
    }
  }

  # Lambda functions using this role should set logging_config.log_group to
  # the provisioned log group ARN so logs stay within this scoped grant.
  statement {
    sid    = "AllowScopedCloudWatchLogsWrite"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${var.log_group_arn}:log-stream:*"]
  }

  statement {
    sid    = "AllowScopedSnsPublish"
    effect = "Allow"
    actions = [
      "sns:Publish",
    ]
    resources = [var.sns_topic_arn]
  }
}

resource "aws_iam_policy" "ingest_policy" {
  name        = "${var.name_prefix}-ingest-least-priv"
  description = "Least-privilege ingestion policy with prefix scoping and kms:ViaService."
  policy      = data.aws_iam_policy_document.ingest_policy.json

  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "ingest_attach" {
  role       = aws_iam_role.ingest_role.name
  policy_arn = aws_iam_policy.ingest_policy.arn
}

data "aws_iam_policy_document" "analyst_assume_role" {
  statement {
    sid     = "AllowSameAccountAnalystAssume"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }

    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "analyst_role" {
  name               = "${var.name_prefix}-analyst-readonly-role"
  assume_role_policy = data.aws_iam_policy_document.analyst_assume_role.json

  tags = var.tags
}

data "aws_iam_policy_document" "analyst_policy" {
  statement {
    sid    = "AllowReadSilverAndGold"
    effect = "Allow"
    actions = [
      "s3:GetObject",
    ]
    resources = [
      "${var.bucket_arn}/silver/*",
      "${var.bucket_arn}/gold/*",
    ]
  }

  statement {
    sid    = "AllowListSilverAndGold"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
    ]
    resources = [var.bucket_arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values = [
        "silver/*",
        "gold/*",
      ]
    }
  }

  statement {
    sid    = "AllowKmsDecryptViaS3Only"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [var.kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.aws_region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_policy" "analyst_policy" {
  name        = "${var.name_prefix}-analyst-readonly"
  description = "Read-only Silver/Gold analytics policy with kms:ViaService scoping."
  policy      = data.aws_iam_policy_document.analyst_policy.json

  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "analyst_attach" {
  role       = aws_iam_role.analyst_role.name
  policy_arn = aws_iam_policy.analyst_policy.arn
}
