output "break_glass_role_arn" {
  description = "Break-glass role ARN."
  value       = aws_iam_role.break_glass.arn
}

output "incident_response_role_arn" {
  description = "Incident response role ARN."
  value       = aws_iam_role.incident_response.arn
}

output "admin_policy_holders" {
  description = "Roles in this module that carry AdministratorAccess. Tests assert this is only break-glass."
  value       = [aws_iam_role.break_glass.name]
}

output "policy_documents" {
  description = "Rendered policies, for cross-module assertions."
  value = {
    "break-glass/trust"                 = jsonencode(local.break_glass_trust)
    "break-glass/ir-trust"              = jsonencode(local.ir_trust)
    "break-glass/ir-containment-inline" = jsonencode(local.ir_containment)
  }
}
