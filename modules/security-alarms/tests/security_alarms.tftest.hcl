mock_provider "aws" {
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:111111111111:lz-security-alerts" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111111111111:key/22222222-2222-2222-2222-222222222222" }
  }
}

variables {
  log_group_name      = "/lz/cloudtrail/lz-org-trail"
  region              = "us-east-1"
  account_id          = "111111111111"
  key_admin_role_arns = ["arn:aws:iam::111111111111:role/LZ-Terraform"]
  alert_emails        = ["security-oncall@example.com"]
}

run "required_alarms_exist_and_page" {
  command = apply

  assert {
    condition = alltrue([
      for k in ["root-account-usage", "scp-changes", "cloudtrail-tampering", "break-glass-assumed", "security-tooling-disabled"] :
      contains(keys(aws_cloudwatch_metric_alarm.this), k)
    ])
    error_message = "Alarms for root use, SCP changes, CloudTrail tampering, break-glass use and tooling disablement must exist."
  }

  assert {
    condition = alltrue([
      for a in aws_cloudwatch_metric_alarm.this :
      a.alarm_actions == toset([aws_sns_topic.alerts.arn]) && a.threshold == 1 && a.comparison_operator == "GreaterThanOrEqualToThreshold"
    ])
    error_message = "Every alarm must fire on a single event and notify the security topic."
  }

  assert {
    condition     = alltrue([for a in aws_cloudwatch_metric_alarm.this : a.treat_missing_data == "notBreaching"])
    error_message = "Missing data must not page anyone; no events is the normal state."
  }

  assert {
    condition     = strcontains(aws_cloudwatch_log_metric_filter.this["root-account-usage"].pattern, "$.userIdentity.type = \"Root\"")
    error_message = "Root filter must match userIdentity.type Root."
  }

  assert {
    condition     = strcontains(aws_cloudwatch_log_metric_filter.this["cloudtrail-tampering"].pattern, "StopLogging")
    error_message = "CloudTrail filter must match StopLogging."
  }

  assert {
    condition     = strcontains(aws_cloudwatch_log_metric_filter.this["scp-changes"].pattern, "organizations.amazonaws.com") && strcontains(aws_cloudwatch_log_metric_filter.this["scp-changes"].pattern, "DetachPolicy")
    error_message = "SCP filter must match policy changes in Organizations, including detach."
  }

  assert {
    condition     = alltrue([for f in aws_cloudwatch_log_metric_filter.this : f.log_group_name == var.log_group_name])
    error_message = "Filters must sit on the org trail's log group."
  }
}

run "topic_is_encrypted_and_scoped" {
  command = apply

  assert {
    condition     = aws_sns_topic.alerts.kms_master_key_id == aws_kms_key.sns.arn
    error_message = "Alert topic must use the module's CMK (the AWS managed SNS key does not work with alarms)."
  }

  assert {
    condition     = { for s in jsondecode(aws_sns_topic_policy.alerts.policy).Statement : s.Sid => s }["CloudWatchAlarmsPublish"].Condition.StringEquals["aws:SourceAccount"] == "111111111111"
    error_message = "Only CloudWatch in this account may publish."
  }

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 1
    error_message = "One email subscription expected."
  }
}
