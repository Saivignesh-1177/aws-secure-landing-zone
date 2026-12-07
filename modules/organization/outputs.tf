output "organization_id" {
  description = "Organization ID (o-xxxxxxxxxx)."
  value       = aws_organizations_organization.this.id
}

output "organization_arn" {
  description = "Organization ARN, used for RAM sharing."
  value       = aws_organizations_organization.this.arn
}

output "management_account_id" {
  description = "Management account ID."
  value       = aws_organizations_organization.this.master_account_id
}

output "root_id" {
  description = "ID of the organization root (r-xxxx)."
  value       = aws_organizations_organization.this.roots[0].id
}

output "ou_ids" {
  description = "OU path to OU ID. Nested OUs use Parent/Child, e.g. Workloads/Prod."
  value = merge(
    { for name, ou in aws_organizations_organizational_unit.top : name => ou.id },
    { for name, ou in aws_organizations_organizational_unit.workloads : "Workloads/${name}" => ou.id },
  )
}

output "enabled_policy_types" {
  description = "Policy types enabled on the organization."
  value       = aws_organizations_organization.this.enabled_policy_types
}
