# Fixture for producing a real `terraform plan` JSON without an AWS account.
# Run it only through tools/offline_plan.py, which:
#   * sets placeholder credentials in the environment (never in a file),
#   * points HTTP(S)_PROXY at a closed local port so any API call fails
#     on the machine instead of reaching AWS,
#   * uses the skip_* flags below so the provider does not try STS or IMDS.
# Nothing here is ever applied.

terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.76"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

locals {
  org_id     = "o-abcde12345"
  management = "111111111111"
  log        = "222222222222"
  security   = "333333333333"
  bucket     = "lz-org-logs-222222222222-us-east-1"
}

module "log_archive" {
  source = "../../modules/log-archive"

  bucket_name            = local.bucket
  region                 = "us-east-1"
  organization_id        = local.org_id
  management_account_id  = local.management
  log_archive_account_id = local.log
  trail_name             = "lz-org-trail"
  key_admin_role_arns    = ["arn:aws:iam::${local.log}:role/OrganizationAccountAccessRole"]
  reader_account_ids     = [local.security]
}

module "org_cloudtrail" {
  source = "../../modules/org-cloudtrail"

  region              = "us-east-1"
  account_id          = local.management
  s3_bucket_name      = local.bucket
  kms_key_arn         = "arn:aws:kms:us-east-1:${local.log}:key/00000000-0000-0000-0000-000000000000"
  key_admin_role_arns = ["arn:aws:iam::${local.management}:role/LZ-Terraform"]
}

module "security_alarms" {
  source = "../../modules/security-alarms"

  log_group_name      = "/lz/cloudtrail/lz-org-trail"
  region              = "us-east-1"
  account_id          = local.management
  key_admin_role_arns = ["arn:aws:iam::${local.management}:role/LZ-Terraform"]
}

module "account_baseline" {
  source = "../../modules/account-baseline"

  account_id                   = "444444444444"
  organization_id              = local.org_id
  break_glass_trusted_arns     = ["arn:aws:iam::${local.management}:user/breakglass-1"]
  incident_response_account_id = local.security
  log_bucket_name              = local.bucket
  log_kms_key_arn              = "arn:aws:kms:us-east-1:${local.log}:key/00000000-0000-0000-0000-000000000000"
}

module "network_hub" {
  source = "../../modules/network-hub"

  organization_arn = "arn:aws:organizations::${local.management}:organization/${local.org_id}"
  log_bucket_name  = local.bucket
  log_bucket_arn   = "arn:aws:s3:::${local.bucket}"
}

module "spoke" {
  source    = "../../modules/spoke-vpc"
  providers = { aws = aws, aws.network = aws }

  name                      = "shared-services"
  region                    = "us-east-1"
  cidr                      = "10.10.0.0/16"
  azs                       = ["us-east-1a", "us-east-1b"]
  organization_id           = local.org_id
  transit_gateway_id        = module.network_hub.transit_gateway_id
  spokes_route_table_id     = module.network_hub.spokes_route_table_id
  inspection_route_table_id = module.network_hub.inspection_route_table_id
  log_bucket_arn            = "arn:aws:s3:::${local.bucket}"
}
