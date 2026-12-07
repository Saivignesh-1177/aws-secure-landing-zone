output "organization_id" {
  description = "Organization ID."
  value       = module.organization.organization_id
}

output "ou_ids" {
  description = "OU path to ID."
  value       = module.organization.ou_ids
}

output "workload_account_ids" {
  description = "Vended workload account IDs."
  value       = { for k, m in module.workload_accounts : k => m.account_id }
}

output "scp_json" {
  description = "SCP name to the JSON uploaded to Organizations."
  value       = module.scps.policy_json
}

output "log_bucket_name" {
  description = "Log Archive bucket."
  value       = module.log_archive.bucket_name
}

output "transit_gateway_id" {
  description = "Hub TGW, shared to the org through RAM."
  value       = module.network_hub.transit_gateway_id
}

output "security_alert_topic_arn" {
  description = "SNS topic for security alarms."
  value       = module.security_alarms.topic_arn
}

output "session_minutes" {
  description = "Permission set to session length in minutes."
  value       = module.identity_center.session_minutes
}

# Every IAM-style policy document this composition renders, keyed by origin.
# The env test walks this map to prove no Allow grants * on *.
output "policy_documents" {
  description = "Rendered IAM, key, bucket, topic and endpoint policies."
  value = merge(
    module.log_archive.policy_documents,
    module.org_cloudtrail.policy_documents,
    module.security_alarms.policy_documents,
    module.security_tooling.policy_documents,
    module.identity_center.policy_documents,
    { for k, v in module.baseline_security.policy_documents : "security/${k}" => v },
    { for k, v in module.baseline_log_archive.policy_documents : "log-archive/${k}" => v },
    { for k, v in module.baseline_network.policy_documents : "network/${k}" => v },
    module.shared_services_spoke.policy_documents,
  )
}

output "admin_policy_holders" {
  description = "Everything that carries AdministratorAccess."
  value = concat(
    [for n in module.identity_center.admin_policy_holders : "permission-set/${n}"],
    [for n in module.baseline_security.admin_policy_holders : "security/${n}"],
    [for n in module.baseline_log_archive.admin_policy_holders : "log-archive/${n}"],
    [for n in module.baseline_network.admin_policy_holders : "network/${n}"],
  )
}

output "assignment_keys" {
  description = "Identity Center assignment keys (permission set | account name)."
  value       = sort(keys(local.assignments))
}

output "scp_targets" {
  description = "Target to custom SCPs attached."
  value       = module.scps.policies_per_target
}
