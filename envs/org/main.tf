# Composition of the landing zone. Which account each block runs in is set by
# its providers argument; the README has the same mapping as a table.

locals {
  trail_name = "lz-org-trail"

  core_accounts = {
    security    = { ou = "Security", email = var.core_account_emails.security }
    log_archive = { ou = "Security", email = var.core_account_emails.log_archive }
    network     = { ou = "Infrastructure", email = var.core_account_emails.network }
  }

  member_deploy_role_arns = {
    for k, id in var.core_account_ids : k => "arn:aws:iam::${id}:role/${var.member_deploy_role_name}"
  }

  linked_regions = [for r in var.allowed_regions : r if r != var.home_region]
}

# ------------------------------------------------------------ organization (management)

module "organization" {
  source    = "../../modules/organization"
  providers = { aws = aws.management }
}

module "core_accounts" {
  source    = "../../modules/account-vending"
  for_each  = local.core_accounts
  providers = { aws = aws.management }

  name             = "lz-${replace(each.key, "_", "-")}"
  email            = each.value.email
  parent_id        = module.organization.ou_ids[each.value.ou]
  account_type     = "core"
  owner            = "platform-security"
  role_name        = var.member_deploy_role_name
  security_contact = var.security_contact
}

module "workload_accounts" {
  source    = "../../modules/account-vending"
  for_each  = var.workload_accounts
  providers = { aws = aws.management }

  name             = each.key
  email            = each.value.email
  parent_id        = module.organization.ou_ids[each.value.ou]
  account_type     = each.value.account_type
  owner            = each.value.owner
  role_name        = var.member_deploy_role_name
  security_contact = var.security_contact
}

# The core account IDs are inputs (the member providers need them before
# anything is created) and also outputs of account vending. If they ever
# disagree, the providers are pointed at the wrong accounts.
check "core_account_ids_match_vended_accounts" {
  assert {
    condition     = alltrue([for k, m in module.core_accounts : m.account_id == var.core_account_ids[k]])
    error_message = "var.core_account_ids does not match the accounts created by module.core_accounts."
  }
}

module "scps" {
  source    = "../../modules/scps"
  providers = { aws = aws.management }

  allowed_regions = var.allowed_regions

  targets = {
    root      = module.organization.root_id
    Suspended = module.organization.ou_ids["Suspended"]
  }

  attachments = {
    baseline        = ["root"]
    region          = ["root"]
    data_protection = ["root"]
    deny_all        = ["Suspended"]
  }
}

# ------------------------------------------------------------ logging

module "log_archive" {
  source    = "../../modules/log-archive"
  providers = { aws = aws.log_archive }

  bucket_name            = var.log_bucket_name
  region                 = var.home_region
  organization_id        = module.organization.organization_id
  management_account_id  = var.management_account_id
  log_archive_account_id = var.core_account_ids.log_archive
  trail_name             = local.trail_name
  key_admin_role_arns    = [local.member_deploy_role_arns.log_archive]
  reader_account_ids     = [var.core_account_ids.security]
}

module "org_cloudtrail" {
  source    = "../../modules/org-cloudtrail"
  providers = { aws = aws.management }

  trail_name          = local.trail_name
  region              = var.home_region
  account_id          = var.management_account_id
  s3_bucket_name      = module.log_archive.bucket_name
  kms_key_arn         = module.log_archive.kms_key_arn
  key_admin_role_arns = [var.management_deploy_role_arn]
}

module "security_alarms" {
  source    = "../../modules/security-alarms"
  providers = { aws = aws.management }

  log_group_name      = module.org_cloudtrail.log_group_name
  region              = var.home_region
  account_id          = var.management_account_id
  key_admin_role_arns = [var.management_deploy_role_arn]
  alert_emails        = var.alert_emails
}

# ------------------------------------------------------------ security tooling

module "security_tooling" {
  source = "../../modules/security-tooling"
  providers = {
    aws.management = aws.management
    aws.security   = aws.security
  }

  security_account_id  = var.core_account_ids.security
  organization_root_id = module.organization.root_id
  home_region          = var.home_region
  linked_regions       = local.linked_regions
}

# ------------------------------------------------------------ identity

module "identity_center" {
  source    = "../../modules/identity-center"
  providers = { aws = aws.management }

  instance_arn    = var.identity_center_instance_arn
  permission_sets = local.permission_sets
  assignments     = local.assignments
}

# Every core account gets the same baseline a workload account gets.
module "baseline_security" {
  source    = "../../modules/account-baseline"
  providers = { aws = aws.security }

  account_id                   = var.core_account_ids.security
  organization_id              = module.organization.organization_id
  break_glass_trusted_arns     = var.break_glass_trusted_arns
  incident_response_account_id = var.core_account_ids.security
  log_bucket_name              = module.log_archive.bucket_name
  log_kms_key_arn              = module.log_archive.kms_key_arn
}

module "baseline_log_archive" {
  source    = "../../modules/account-baseline"
  providers = { aws = aws.log_archive }

  account_id                   = var.core_account_ids.log_archive
  organization_id              = module.organization.organization_id
  break_glass_trusted_arns     = var.break_glass_trusted_arns
  incident_response_account_id = var.core_account_ids.security
  log_bucket_name              = module.log_archive.bucket_name
  log_kms_key_arn              = module.log_archive.kms_key_arn
}

module "baseline_network" {
  source    = "../../modules/account-baseline"
  providers = { aws = aws.network }

  account_id                   = var.core_account_ids.network
  organization_id              = module.organization.organization_id
  break_glass_trusted_arns     = var.break_glass_trusted_arns
  incident_response_account_id = var.core_account_ids.security
  log_bucket_name              = module.log_archive.bucket_name
  log_kms_key_arn              = module.log_archive.kms_key_arn
}

# ------------------------------------------------------------ network

module "network_hub" {
  source    = "../../modules/network-hub"
  providers = { aws = aws.network }

  azs                    = var.network.azs
  cidr                   = var.network.inspection_cidr
  spoke_supernet         = var.network.spoke_supernet
  organization_arn       = module.organization.organization_arn
  allowed_egress_domains = coalesce(var.network.allowed_egress_domains, [".amazonaws.com", "github.com", ".github.com", ".githubusercontent.com"])
  blocked_domains        = var.network.blocked_domains
  blocked_cidrs          = var.network.blocked_cidrs
  log_bucket_name        = module.log_archive.bucket_name
  log_bucket_arn         = module.log_archive.bucket_arn
}

# A first spoke in the Network account for shared services (CI runners,
# bastion-less SSM access). Workload spokes use the same module from
# envs/account-baseline with the workload account as default provider.
module "shared_services_spoke" {
  source = "../../modules/spoke-vpc"
  providers = {
    aws         = aws.network
    aws.network = aws.network
  }

  name                      = "shared-services"
  region                    = var.home_region
  cidr                      = var.network.shared_services_cidr
  azs                       = var.network.azs
  organization_id           = module.organization.organization_id
  transit_gateway_id        = module.network_hub.transit_gateway_id
  spokes_route_table_id     = module.network_hub.spokes_route_table_id
  inspection_route_table_id = module.network_hub.inspection_route_table_id
  log_bucket_arn            = module.log_archive.bucket_arn
}
