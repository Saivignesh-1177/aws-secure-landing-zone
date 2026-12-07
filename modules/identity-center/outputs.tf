output "permission_set_arns" {
  description = "Permission set name to ARN."
  value       = { for k, ps in aws_ssoadmin_permission_set.this : k => ps.arn }
}

output "session_minutes" {
  description = "Permission set name to session length in minutes."
  value       = local.session_minutes
}

output "admin_policy_holders" {
  description = "Permission sets that carry AdministratorAccess."
  value       = sort([for k, ps in var.permission_sets : k if contains(ps.managed_policy_arns, local.admin_policy_arn)])
}

output "policy_documents" {
  description = "Inline policies, for cross-module assertions."
  value       = { for k, p in local.inline_policies : "identity-center/${k}" => p }
}
