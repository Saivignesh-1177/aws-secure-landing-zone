output "policy_ids" {
  description = "Policy name to SCP ID."
  value       = { for k, p in aws_organizations_policy.this : k => p.id }
}

output "policy_json" {
  description = "Policy name to the JSON that was uploaded."
  value       = { for k, p in aws_organizations_policy.this : k => p.content }
}

output "policy_sizes" {
  description = "Policy name to character count."
  value       = module.documents.sizes
}

output "policies_per_target" {
  description = "Target ID to the custom SCPs attached to it."
  value       = local.policies_per_target
}
