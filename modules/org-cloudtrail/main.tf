# Organization trail, created in the management account, delivering to the
# Log Archive bucket and to a CloudWatch Logs group in the management account
# that the alarm module builds metric filters on.

locals {
  log_group_name = "/lz/cloudtrail/${var.trail_name}"
  log_group_arn  = "arn:${var.partition}:logs:${var.region}:${var.account_id}:log-group:${local.log_group_name}"
  trail_arn      = "arn:${var.partition}:cloudtrail:${var.region}:${var.account_id}:trail/${var.trail_name}"

  cw_key_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = sort(var.key_admin_role_arns) }
        Action = [
          "kms:CancelKeyDeletion", "kms:Create*", "kms:Delete*", "kms:Describe*", "kms:Disable*",
          "kms:Enable*", "kms:Get*", "kms:List*", "kms:Put*", "kms:Revoke*", "kms:ScheduleKeyDeletion",
          "kms:TagResource", "kms:UntagResource", "kms:Update*",
        ]
        Resource = "*"
      },
      {
        Sid       = "CloudWatchLogsUse"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.region}.amazonaws.com" }
        Action    = ["kms:Decrypt*", "kms:Describe*", "kms:Encrypt*", "kms:GenerateDataKey*", "kms:ReEncrypt*"]
        Resource  = "*"
        Condition = {
          ArnEquals = { "kms:EncryptionContext:aws:logs:arn" = local.log_group_arn }
        }
      },
    ]
  }

  cloudtrail_assume = {
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
    }]
  }

  cloudtrail_to_cwl = {
    Version = "2012-10-17"
    Statement = [{
      Sid      = "WriteTrailLogGroupOnly"
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${local.log_group_arn}:log-stream:*"
    }]
  }
}

resource "aws_kms_key" "cloudwatch" {
  description             = "CloudWatch Logs group for the org trail."
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = jsonencode(local.cw_key_policy)
  tags                    = var.tags
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = local.log_group_name
  retention_in_days = var.cloudwatch_retention_days
  kms_key_id        = aws_kms_key.cloudwatch.arn
  tags              = var.tags
}

resource "aws_iam_role" "cloudtrail_to_cwl" {
  name                 = "LZ-CloudTrailToCloudWatch"
  assume_role_policy   = jsonencode(local.cloudtrail_assume)
  max_session_duration = 3600
  tags                 = var.tags
}

resource "aws_iam_role_policy" "cloudtrail_to_cwl" {
  name   = "write-trail-log-group"
  role   = aws_iam_role.cloudtrail_to_cwl.id
  policy = jsonencode(local.cloudtrail_to_cwl)
}

resource "aws_cloudtrail" "org" {
  #checkov:skip=CKV_AWS_252:Per-file SNS notifications are noise. Alerting runs on the CloudWatch Logs copy through metric filters in modules/security-alarms.
  name                          = var.trail_name
  s3_bucket_name                = var.s3_bucket_name
  kms_key_id                    = var.kms_key_arn
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  enable_logging                = true

  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.cloudtrail_to_cwl.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  tags = var.tags

  depends_on = [aws_iam_role_policy.cloudtrail_to_cwl]
}
