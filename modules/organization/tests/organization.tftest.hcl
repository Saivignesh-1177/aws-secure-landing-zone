mock_provider "aws" {
  mock_resource "aws_organizations_organization" {
    defaults = {
      id  = "o-abcde12345"
      arn = "arn:aws:organizations::111111111111:organization/o-abcde12345"
      roots = [{
        id           = "r-ab12"
        arn          = "arn:aws:organizations::111111111111:root/o-abcde12345/r-ab12"
        name         = "Root"
        policy_types = [{ status = "ENABLED", type = "SERVICE_CONTROL_POLICY" }]
      }]
    }
  }

  # Nested OUs validate parent_id, so OU IDs need the real format.
  mock_resource "aws_organizations_organizational_unit" {
    defaults = { id = "ou-ab12-11111111" }
  }
}

run "ou_tree_and_scps_enabled" {
  command = apply

  assert {
    condition     = toset(keys(output.ou_ids)) == toset(["Security", "Infrastructure", "Workloads", "Workloads/Prod", "Workloads/NonProd", "Sandbox", "Suspended"])
    error_message = "OU tree must be Security, Infrastructure, Workloads/{Prod,NonProd}, Sandbox, Suspended."
  }

  assert {
    condition     = contains(aws_organizations_organization.this.enabled_policy_types, "SERVICE_CONTROL_POLICY")
    error_message = "SCPs must be enabled."
  }

  assert {
    condition     = aws_organizations_organization.this.feature_set == "ALL"
    error_message = "All features must be on; consolidated billing only has no SCPs."
  }

  assert {
    condition     = alltrue([for ou in aws_organizations_organizational_unit.workloads : ou.parent_id == aws_organizations_organizational_unit.top["Workloads"].id])
    error_message = "Prod and NonProd must sit under Workloads."
  }

  assert {
    condition     = alltrue([for p in ["cloudtrail.amazonaws.com", "guardduty.amazonaws.com", "securityhub.amazonaws.com", "config.amazonaws.com", "access-analyzer.amazonaws.com", "sso.amazonaws.com"] : contains(aws_organizations_organization.this.aws_service_access_principals, p)])
    error_message = "Trusted access must be on for every org-wide security service."
  }
}

run "non_aws_principal_rejected" {
  command = plan

  variables {
    service_access_principals = ["evil.example.com"]
  }

  expect_failures = [var.service_access_principals]
}
