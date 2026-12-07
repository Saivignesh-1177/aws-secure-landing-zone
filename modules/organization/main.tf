# AWS Organization with SCPs enabled and the OU tree the rest of the landing
# zone attaches policy to. Runs in the management account.

locals {
  # Top-level OUs. Workloads is a parent only; nothing is placed in it directly.
  top_level_ous = toset(["Security", "Infrastructure", "Workloads", "Sandbox", "Suspended"])

  # Children of Workloads. Prod and NonProd are split so SCPs and permission
  # set assignments can differ between them without per-account exceptions.
  workload_ous = toset(["Prod", "NonProd"])
}

resource "aws_organizations_organization" "this" {
  feature_set                   = "ALL"
  aws_service_access_principals = sort(var.service_access_principals)
  enabled_policy_types          = ["SERVICE_CONTROL_POLICY"]
}

resource "aws_organizations_organizational_unit" "top" {
  for_each = local.top_level_ous

  name      = each.key
  parent_id = aws_organizations_organization.this.roots[0].id
  tags      = merge(var.tags, { "lz:ou" = each.key })
}

resource "aws_organizations_organizational_unit" "workloads" {
  for_each = local.workload_ous

  name      = each.key
  parent_id = aws_organizations_organizational_unit.top["Workloads"].id
  tags      = merge(var.tags, { "lz:ou" = "Workloads/${each.key}" })
}
