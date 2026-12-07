# Plans and "applies" the whole landing zone against four mocked AWS
# providers. Nothing leaves the machine: mock providers never configure the
# real provider, so the assume_role blocks in providers.tf are never used.
#
# What this proves: the modules compose, every cross-module reference
# resolves, and the security properties below hold for the rendered
# configuration. What it does not prove: that AWS accepts these calls.

mock_provider "aws" {
  alias = "management"

  mock_resource "aws_organizations_organization" {
    defaults = {
      id                = "o-abcde12345"
      arn               = "arn:aws:organizations::111111111111:organization/o-abcde12345"
      master_account_id = "111111111111"
      roots = [{
        id           = "r-ab12"
        arn          = "arn:aws:organizations::111111111111:root/o-abcde12345/r-ab12"
        name         = "Root"
        policy_types = [{ status = "ENABLED", type = "SERVICE_CONTROL_POLICY" }]
      }]
    }
  }
  mock_resource "aws_organizations_organizational_unit" {
    defaults = { id = "ou-ab12-11111111" }
  }
  mock_resource "aws_organizations_account" {
    defaults = { id = "999999999999" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111111111111:role/LZ-CloudTrailToCloudWatch" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111111111111:log-group:/lz/cloudtrail/lz-org-trail" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111111111111:key/11111111-1111-1111-1111-111111111111" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:111111111111:lz-security-alerts" }
  }
  mock_resource "aws_ssoadmin_permission_set" {
    defaults = { arn = "arn:aws:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000" }
  }
}

mock_provider "aws" {
  alias = "log_archive"

  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:222222222222:key/22222222-2222-2222-2222-222222222222" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = {
      id  = "lz-org-logs-222222222222-us-east-1"
      arn = "arn:aws:s3:::lz-org-logs-222222222222-us-east-1"
    }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::222222222222:role/LZ-ConfigRecorder" }
  }
}

mock_provider "aws" {
  alias = "security"

  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::333333333333:role/LZ-ConfigAggregator" }
  }
  mock_resource "aws_securityhub_configuration_policy" {
    defaults = { id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" }
  }
}

mock_provider "aws" {
  alias = "network"

  mock_resource "aws_networkfirewall_firewall" {
    defaults = {
      arn = "arn:aws:network-firewall:us-east-1:555555555555:firewall/lz-hub-firewall"
      firewall_status = [{
        sync_states = [
          { availability_zone = "us-east-1a", attachment = [{ endpoint_id = "vpce-0aaaaaaaaaaaaaaaa", subnet_id = "subnet-0aaaaaaaaaaaaaaaa" }] },
          { availability_zone = "us-east-1b", attachment = [{ endpoint_id = "vpce-0bbbbbbbbbbbbbbbb", subnet_id = "subnet-0bbbbbbbbbbbbbbbb" }] },
        ]
      }]
    }
  }
  mock_resource "aws_networkfirewall_rule_group" {
    defaults = { arn = "arn:aws:network-firewall:us-east-1:555555555555:stateful-rulegroup/mock" }
  }
  mock_resource "aws_networkfirewall_firewall_policy" {
    defaults = { arn = "arn:aws:network-firewall:us-east-1:555555555555:firewall-policy/lz-hub-policy" }
  }
  mock_resource "aws_ec2_transit_gateway" {
    defaults = { arn = "arn:aws:ec2:us-east-1:555555555555:transit-gateway/tgw-0123456789abcdef0", id = "tgw-0123456789abcdef0" }
  }
  mock_resource "aws_ram_resource_share" {
    defaults = { arn = "arn:aws:ram:us-east-1:555555555555:resource-share/11111111-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::555555555555:role/LZ-ConfigRecorder" }
  }
}

# Vended core accounts get the IDs the providers were configured with, so the
# check block that compares them passes.
override_resource {
  target = module.core_accounts["security"].aws_organizations_account.this
  values = { id = "333333333333" }
}

override_resource {
  target = module.core_accounts["log_archive"].aws_organizations_account.this
  values = { id = "222222222222" }
}

override_resource {
  target = module.core_accounts["network"].aws_organizations_account.this
  values = { id = "555555555555" }
}

variables {
  home_region           = "us-east-1"
  allowed_regions       = ["us-east-1", "us-west-2"]
  management_account_id = "111111111111"

  core_account_ids = {
    security    = "333333333333"
    log_archive = "222222222222"
    network     = "555555555555"
  }

  core_account_emails = {
    security    = "aws-security@example.com"
    log_archive = "aws-log-archive@example.com"
    network     = "aws-network@example.com"
  }

  workload_accounts = {
    "payments-prod"    = { email = "aws-payments-prod@example.com", ou = "Workloads/Prod", owner = "payments" }
    "payments-nonprod" = { email = "aws-payments-nonprod@example.com", ou = "Workloads/NonProd", owner = "payments" }
  }

  security_contact = {
    name  = "Security Operations"
    title = "Security on-call"
    email = "security@example.com"
    phone = "+10000000000"
  }

  management_deploy_role_arn   = "arn:aws:iam::111111111111:role/LZ-Terraform"
  log_bucket_name              = "lz-org-logs-222222222222-us-east-1"
  identity_center_instance_arn = "arn:aws:sso:::instance/ssoins-0000000000000000"

  identity_center_groups = {
    break_glass_admins  = "9067c3a1d2-00000000-0000-0000-0000-000000000001"
    security_auditors   = "9067c3a1d2-00000000-0000-0000-0000-000000000002"
    incident_responders = "9067c3a1d2-00000000-0000-0000-0000-000000000003"
    platform_engineers  = "9067c3a1d2-00000000-0000-0000-0000-000000000004"
    developers          = "9067c3a1d2-00000000-0000-0000-0000-000000000005"
  }

  break_glass_trusted_arns = ["arn:aws:iam::111111111111:user/breakglass-1"]
  alert_emails             = ["security-oncall@example.com"]

  network = {
    azs             = ["us-east-1a", "us-east-1b"]
    blocked_domains = [".known-bad.example"]
  }
}

run "landing_zone_composes" {
  command = apply

  assert {
    condition     = output.organization_id == "o-abcde12345"
    error_message = "Organization should be created."
  }

  assert {
    condition     = toset(output.scp_targets["root"]) == toset(["baseline", "data_protection", "region"])
    error_message = "Root should carry the three guardrail SCPs."
  }

  assert {
    condition     = toset(output.scp_targets["Suspended"]) == toset(["deny_all"])
    error_message = "Suspended OU should carry deny-all."
  }
}

run "no_policy_grants_star_on_star" {
  command = apply

  assert {
    condition = alltrue([
      for name, doc in output.policy_documents : !anytrue([
        for s in jsondecode(doc).Statement :
        s.Effect == "Allow" && contains(flatten([try(s.Action, [])]), "*") && contains(flatten([try(s.Resource, [])]), "*")
      ])
    ])
    error_message = "A rendered policy allows * on *. Only AdministratorAccess on break-glass may do that."
  }

  assert {
    condition     = toset(output.admin_policy_holders) == toset(["permission-set/BreakGlassAdmin", "security/LZ-BreakGlass", "log-archive/LZ-BreakGlass", "network/LZ-BreakGlass"])
    error_message = "AdministratorAccess must be held only by break-glass identities."
  }

  assert {
    condition = alltrue([
      for name, doc in output.policy_documents : alltrue([
        for s in jsondecode(doc).Statement :
        s.Effect == "Deny" || try(s.Principal, null) != "*" || strcontains(name, "s3-endpoint")
      ])
    ])
    error_message = "Allow to Principal * is only acceptable in a VPC endpoint policy, where the network path is the boundary."
  }

  assert {
    condition     = length(output.policy_documents) >= 15
    error_message = "Expected the policy inventory to cover every module; something stopped exporting its documents."
  }
}

run "identity_sessions_and_assignments" {
  command = apply

  assert {
    condition     = alltrue([for k, m in output.session_minutes : m <= 480])
    error_message = "No permission set may exceed 8 hours."
  }

  assert {
    condition     = output.session_minutes["BreakGlassAdmin"] <= 60
    error_message = "Break-glass admin must be capped at 1 hour."
  }

  assert {
    condition     = contains(output.assignment_keys, "Developer|payments-nonprod") && !contains(output.assignment_keys, "Developer|payments-prod")
    error_message = "Developers get console write access in non-prod only."
  }
}

run "core_account_mismatch_is_caught" {
  command = apply

  variables {
    core_account_ids = {
      security    = "333333333333"
      log_archive = "222222222222"
      network     = "666666666666"
    }
  }

  expect_failures = [check.core_account_ids_match_vended_accounts]
}

run "home_region_must_be_allowed" {
  command = plan

  variables {
    allowed_regions = ["eu-west-1"]
  }

  expect_failures = [var.allowed_regions]
}
