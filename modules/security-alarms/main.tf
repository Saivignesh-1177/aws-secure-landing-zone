# Metric filters and alarms on the org trail's CloudWatch Logs group, plus an
# encrypted SNS topic for the on-call security channel. Runs in the account
# that holds the log group (the management account).
#
# The filter patterns follow the CIS AWS Foundations monitoring section where
# one exists. Patterns are written as data so tests can check each one exists
# and points at the topic.

locals {
  namespace = "LZ/Security"

  filters = {
    "root-account-usage" = {
      description = "Root user activity (CIS AWS Foundations v3.0 4.3)."
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    }
    "scp-changes" = {
      description = "Any create, update, delete, attach or detach of an Organizations policy."
      pattern     = "{ ($.eventSource = \"organizations.amazonaws.com\") && (($.eventName = \"CreatePolicy\") || ($.eventName = \"UpdatePolicy\") || ($.eventName = \"DeletePolicy\") || ($.eventName = \"AttachPolicy\") || ($.eventName = \"DetachPolicy\") || ($.eventName = \"DisablePolicyType\")) }"
    }
    "cloudtrail-tampering" = {
      description = "Trail stopped, deleted or reconfigured (CIS v3.0 4.5)."
      pattern     = "{ ($.eventSource = \"cloudtrail.amazonaws.com\") && (($.eventName = \"StopLogging\") || ($.eventName = \"DeleteTrail\") || ($.eventName = \"UpdateTrail\") || ($.eventName = \"PutEventSelectors\")) }"
    }
    "security-tooling-disabled" = {
      description = "GuardDuty, Security Hub or Config switched off somewhere in the org."
      pattern     = "{ (($.eventSource = \"guardduty.amazonaws.com\") && (($.eventName = \"DeleteDetector\") || ($.eventName = \"DisassociateFromAdministratorAccount\"))) || (($.eventSource = \"securityhub.amazonaws.com\") && ($.eventName = \"DisableSecurityHub\")) || (($.eventSource = \"config.amazonaws.com\") && (($.eventName = \"StopConfigurationRecorder\") || ($.eventName = \"DeleteDeliveryChannel\") || ($.eventName = \"DeleteConfigurationRecorder\"))) }"
    }
    "break-glass-assumed" = {
      description = "The break-glass role was assumed. Expected only during a declared incident."
      pattern     = "{ ($.eventName = \"AssumeRole\") && ($.requestParameters.roleArn = \"*:role/${var.break_glass_role_name}\") }"
    }
    "console-login-without-mfa" = {
      description = "Console sign-in without MFA (CIS v3.0 4.2). Identity Center sign-ins do not appear here; this catches IAM users."
      pattern     = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") && ($.userIdentity.type = \"IAMUser\") && ($.responseElements.ConsoleLogin = \"Success\") }"
    }
  }

  sns_key_policy = {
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
        # The AWS managed key for SNS cannot be used by CloudWatch alarms,
        # which is why this topic needs its own CMK.
        Sid       = "CloudWatchAlarmsPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
      },
    ]
  }

  topic_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudWatchAlarmsPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:${var.partition}:cloudwatch:${var.region}:${var.account_id}:alarm:lz-*" }
        }
      },
      {
        Sid       = "DenyNonTLS"
        Effect    = "Deny"
        Principal = "*"
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  }
}

resource "aws_kms_key" "sns" {
  description             = "Security alert topic."
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = jsonencode(local.sns_key_policy)
  tags                    = var.tags
}

resource "aws_sns_topic" "alerts" {
  name              = "lz-security-alerts"
  kms_master_key_id = aws_kms_key.sns.arn
  tags              = var.tags
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = jsonencode(local.topic_policy)
}

resource "aws_sns_topic_subscription" "email" {
  for_each = toset(var.alert_emails)

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_log_metric_filter" "this" {
  for_each = local.filters

  name           = "lz-${each.key}"
  log_group_name = var.log_group_name
  pattern        = each.value.pattern

  metric_transformation {
    name          = each.key
    namespace     = local.namespace
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each = local.filters

  alarm_name          = "lz-${each.key}"
  alarm_description   = each.value.description
  namespace           = local.namespace
  metric_name         = aws_cloudwatch_log_metric_filter.this[each.key].metric_transformation[0].name
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  tags                = var.tags
}
