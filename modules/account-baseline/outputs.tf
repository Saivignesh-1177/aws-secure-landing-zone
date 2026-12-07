output "boundary_policy_arn" {
  description = "Developer boundary ARN in this account."
  value       = module.permission_boundary.policy_arn
}

output "break_glass_role_arn" {
  description = "Break-glass role ARN in this account."
  value       = module.break_glass.break_glass_role_arn
}

output "incident_response_role_arn" {
  description = "IR role ARN in this account."
  value       = module.break_glass.incident_response_role_arn
}

output "admin_policy_holders" {
  description = "Roles in this account with AdministratorAccess."
  value       = module.break_glass.admin_policy_holders
}

output "policy_documents" {
  description = "Every policy this baseline renders."
  value = merge(
    module.permission_boundary.policy_documents,
    module.break_glass.policy_documents,
    var.enable_config_recorder ? module.config_recorder[0].policy_documents : {},
  )
}
