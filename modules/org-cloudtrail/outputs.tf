output "trail_arn" {
  description = "Org trail ARN."
  value       = aws_cloudtrail.org.arn
}

output "log_group_name" {
  description = "CloudWatch Logs group receiving the trail, for metric filters."
  value       = aws_cloudwatch_log_group.trail.name
}

output "policy_documents" {
  description = "Rendered policies, for cross-module assertions."
  value = {
    "org-cloudtrail/kms-key"         = jsonencode(local.cw_key_policy)
    "org-cloudtrail/cwl-role-trust"  = jsonencode(local.cloudtrail_assume)
    "org-cloudtrail/cwl-role-inline" = jsonencode(local.cloudtrail_to_cwl)
  }
}
