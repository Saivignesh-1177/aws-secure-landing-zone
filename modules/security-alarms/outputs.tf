output "topic_arn" {
  description = "SNS topic for security alerts."
  value       = aws_sns_topic.alerts.arn
}

output "alarm_names" {
  description = "Alarm names."
  value       = [for a in aws_cloudwatch_metric_alarm.this : a.alarm_name]
}

output "policy_documents" {
  description = "Rendered policies, for cross-module assertions."
  value = {
    "security-alarms/kms-key" = jsonencode(local.sns_key_policy)
    "security-alarms/topic"   = jsonencode(local.topic_policy)
  }
}
