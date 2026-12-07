output "policy_arn" {
  description = "Boundary policy ARN."
  value       = local.boundary_arn
}

output "name" {
  description = "Boundary policy name, for Identity Center customer-managed policy references."
  value       = aws_iam_policy.boundary.name
}

output "path" {
  description = "Boundary policy path."
  value       = aws_iam_policy.boundary.path
}

output "policy_documents" {
  description = "Rendered policy, for cross-module assertions."
  value       = { "permission-boundary/${var.name}" = jsonencode(local.document) }
}
