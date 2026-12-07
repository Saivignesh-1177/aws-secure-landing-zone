# Both provider aliases are mocked; neither has credentials.
mock_provider "aws" {
  alias = "management"
}

mock_provider "aws" {
  alias = "security"

  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::333333333333:role/LZ-ConfigAggregator" }
  }

  # The association resource validates that policy_id is a UUID.
  mock_resource "aws_securityhub_configuration_policy" {
    defaults = { id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" }
  }
}

variables {
  security_account_id  = "333333333333"
  organization_root_id = "r-ab12"
  home_region          = "us-east-1"
  linked_regions       = ["us-west-2"]
}

run "guardduty_org_auto_enable" {
  command = apply

  assert {
    condition     = aws_guardduty_organization_configuration.this.auto_enable_organization_members == "ALL"
    error_message = "GuardDuty must auto-enable for ALL members, including existing ones."
  }

  assert {
    condition     = aws_guardduty_organization_configuration_feature.this["S3_DATA_EVENTS"].auto_enable == "ALL"
    error_message = "S3 protection must be auto-enabled org-wide."
  }

  assert {
    condition     = aws_guardduty_organization_configuration_feature.this["EKS_AUDIT_LOGS"].auto_enable == "ALL"
    error_message = "EKS audit log monitoring must be auto-enabled org-wide."
  }

  assert {
    condition     = aws_guardduty_organization_admin_account.this.admin_account_id == "333333333333"
    error_message = "GuardDuty delegated admin must be the Security account."
  }
}

run "security_hub_central_config" {
  command = apply

  assert {
    condition     = one(aws_securityhub_organization_configuration.this.organization_configuration).configuration_type == "CENTRAL"
    error_message = "Security Hub must use central configuration."
  }

  assert {
    condition = (
      contains(one(aws_securityhub_configuration_policy.baseline.configuration_policy).enabled_standard_arns, "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0") &&
      contains(one(aws_securityhub_configuration_policy.baseline.configuration_policy).enabled_standard_arns, "arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/3.0.0")
    )
    error_message = "Configuration policy must enable FSBP and CIS AWS Foundations."
  }

  assert {
    condition     = aws_securityhub_configuration_policy_association.root.target_id == "r-ab12"
    error_message = "Configuration policy must be associated with the org root."
  }
}

run "config_and_access_analyzer" {
  command = apply

  assert {
    condition     = one(aws_config_configuration_aggregator.org.organization_aggregation_source).all_regions
    error_message = "Config aggregator must cover all regions of the organization."
  }

  assert {
    condition     = strcontains(aws_config_organization_conformance_pack.baseline.template_body, "CLOUD_TRAIL_ENABLED") && strcontains(aws_config_organization_conformance_pack.baseline.template_body, "EC2_IMDSV2_CHECK")
    error_message = "Conformance pack must include the CloudTrail and IMDSv2 rules."
  }

  assert {
    condition     = aws_accessanalyzer_analyzer.org.type == "ORGANIZATION"
    error_message = "Access Analyzer must use the organization as its zone of trust."
  }

  assert {
    condition     = length(aws_accessanalyzer_analyzer.unused) == 0
    error_message = "Paid unused-access analyzer must be off unless requested."
  }

  assert {
    condition     = toset(keys(aws_organizations_delegated_administrator.this)) == toset(["access-analyzer.amazonaws.com", "config-multiaccountsetup.amazonaws.com", "config.amazonaws.com"])
    error_message = "Config and Access Analyzer must be delegated to the Security account."
  }
}

run "bad_guardduty_mode_rejected" {
  command = plan

  variables {
    guardduty_features = { S3_DATA_EVENTS = "SOMETIMES" }
  }

  expect_failures = [var.guardduty_features]
}
