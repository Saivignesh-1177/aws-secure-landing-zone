# Org-wide detective controls, administered from the Security account.
#
# Two providers: aws.management registers the Security account as delegated
# administrator (only the management account can do that), and aws.security
# configures each service from the delegated admin. After this, nobody needs
# to log in to the management account to run security tooling. See ADR-0002.

locals {
  standards = {
    fsbp = "arn:${var.partition}:securityhub:${var.home_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
    cis  = "arn:${var.partition}:securityhub:${var.home_region}::standards/cis-aws-foundations-benchmark/v/${var.cis_version}"
  }

  delegated_services = toset([
    "access-analyzer.amazonaws.com",
    "config-multiaccountsetup.amazonaws.com",
    "config.amazonaws.com",
  ])

  # Config managed rule identifiers. Kept small on purpose: each rule is
  # evaluated in every account and region and billed per evaluation.
  conformance_rules = {
    "cloudtrail-enabled"                  = "CLOUD_TRAIL_ENABLED"
    "multi-region-cloudtrail-enabled"     = "MULTI_REGION_CLOUD_TRAIL_ENABLED"
    "cloudtrail-log-file-validation"      = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
    "s3-bucket-public-read-prohibited"    = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    "s3-bucket-ssl-requests-only"         = "S3_BUCKET_SSL_REQUESTS_ONLY"
    "ec2-imdsv2-check"                    = "EC2_IMDSV2_CHECK"
    "encrypted-volumes"                   = "ENCRYPTED_VOLUMES"
    "rds-storage-encrypted"               = "RDS_STORAGE_ENCRYPTED"
    "root-account-mfa-enabled"            = "ROOT_ACCOUNT_MFA_ENABLED"
    "iam-root-access-key-check"           = "IAM_ROOT_ACCESS_KEY_CHECK"
    "vpc-flow-logs-enabled"               = "VPC_FLOW_LOGS_ENABLED"
    "guardduty-enabled-centralized"       = "GUARDDUTY_ENABLED_CENTRALIZED"
    "eks-endpoint-no-public-access"       = "EKS_ENDPOINT_NO_PUBLIC_ACCESS"
    "restricted-ssh"                      = "INCOMING_SSH_DISABLED"
    "iam-policy-no-statements-with-admin" = "IAM_POLICY_NO_STATEMENTS_WITH_ADMIN_ACCESS"
  }

  conformance_template = yamlencode({
    Resources = {
      for name, id in local.conformance_rules :
      replace(title(replace(name, "-", " ")), " ", "") => {
        Type = "AWS::Config::ConfigRule"
        Properties = {
          ConfigRuleName = name
          Source         = { Owner = "AWS", SourceIdentifier = id }
        }
      }
    }
  })

  aggregator_assume = {
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.security_account_id } }
    }]
  }
}

# ------------------------------------------------- management account side

resource "aws_guardduty_organization_admin_account" "this" {
  provider         = aws.management
  admin_account_id = var.security_account_id
}

# Security Hub must be enabled in the management account before it can name
# a delegated admin.
resource "aws_securityhub_account" "management" {
  provider                 = aws.management
  enable_default_standards = false
}

resource "aws_securityhub_organization_admin_account" "this" {
  provider         = aws.management
  admin_account_id = var.security_account_id

  depends_on = [aws_securityhub_account.management]
}

resource "aws_organizations_delegated_administrator" "this" {
  for_each = local.delegated_services
  provider = aws.management

  account_id        = var.security_account_id
  service_principal = each.value
}

# ------------------------------------------------- GuardDuty (security account)

resource "aws_guardduty_detector" "this" {
  provider                     = aws.security
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                         = var.tags

  depends_on = [aws_guardduty_organization_admin_account.this]
}

resource "aws_guardduty_organization_configuration" "this" {
  provider                         = aws.security
  detector_id                      = aws_guardduty_detector.this.id
  auto_enable_organization_members = "ALL"
}

resource "aws_guardduty_organization_configuration_feature" "this" {
  for_each = var.guardduty_features
  provider = aws.security

  detector_id = aws_guardduty_detector.this.id
  name        = each.key
  auto_enable = each.value

  depends_on = [aws_guardduty_organization_configuration.this]
}

resource "aws_guardduty_detector_feature" "this" {
  for_each = var.guardduty_features
  provider = aws.security

  detector_id = aws_guardduty_detector.this.id
  name        = each.key
  status      = each.value == "NONE" ? "DISABLED" : "ENABLED"
}

# ------------------------------------------------- Security Hub (security account)

resource "aws_securityhub_account" "security" {
  provider                  = aws.security
  enable_default_standards  = false
  auto_enable_controls      = true
  control_finding_generator = "SECURITY_CONTROL"

  depends_on = [aws_securityhub_organization_admin_account.this]
}

resource "aws_securityhub_finding_aggregator" "this" {
  provider          = aws.security
  linking_mode      = "SPECIFIED_REGIONS"
  specified_regions = var.linked_regions

  depends_on = [aws_securityhub_account.security]
}

# Central configuration: one policy decides which standards run in every
# account, instead of each account enabling (or disabling) them itself.
resource "aws_securityhub_organization_configuration" "this" {
  provider              = aws.security
  auto_enable           = false
  auto_enable_standards = "NONE"

  organization_configuration {
    configuration_type = "CENTRAL"
  }

  depends_on = [aws_securityhub_finding_aggregator.this]
}

resource "aws_securityhub_configuration_policy" "baseline" {
  provider    = aws.security
  name        = "lz-baseline"
  description = "FSBP and CIS AWS Foundations in every account."

  configuration_policy {
    service_enabled       = true
    enabled_standard_arns = values(local.standards)

    security_controls_configuration {
      disabled_control_identifiers = var.disabled_security_hub_controls
    }
  }

  depends_on = [aws_securityhub_organization_configuration.this]
}

resource "aws_securityhub_configuration_policy_association" "root" {
  provider  = aws.security
  target_id = var.organization_root_id
  policy_id = aws_securityhub_configuration_policy.baseline.id
}

# ------------------------------------------------- AWS Config (security account)

resource "aws_iam_role" "config_aggregator" {
  provider             = aws.security
  name                 = "LZ-ConfigAggregator"
  assume_role_policy   = jsonencode(local.aggregator_assume)
  max_session_duration = 3600
  tags                 = var.tags
}

resource "aws_iam_role_policy_attachment" "config_aggregator" {
  provider   = aws.security
  role       = aws_iam_role.config_aggregator.name
  policy_arn = "arn:${var.partition}:iam::aws:policy/service-role/AWSConfigRoleForOrganizations"
}

resource "aws_config_configuration_aggregator" "org" {
  provider = aws.security
  name     = "lz-org-aggregator"

  organization_aggregation_source {
    all_regions = true
    role_arn    = aws_iam_role.config_aggregator.arn
  }

  tags = var.tags

  depends_on = [aws_organizations_delegated_administrator.this, aws_iam_role_policy_attachment.config_aggregator]
}

resource "aws_config_organization_conformance_pack" "baseline" {
  provider          = aws.security
  name              = "lz-baseline"
  template_body     = local.conformance_template
  excluded_accounts = var.conformance_excluded_accounts

  depends_on = [aws_organizations_delegated_administrator.this]
}

# ------------------------------------------------- IAM Access Analyzer

resource "aws_accessanalyzer_analyzer" "org" {
  provider      = aws.security
  analyzer_name = "lz-org-external-access"
  type          = "ORGANIZATION"
  tags          = var.tags

  depends_on = [aws_organizations_delegated_administrator.this]
}

# Unused-access analysis is billed per IAM role and user analysed per month,
# so it is opt-in.
resource "aws_accessanalyzer_analyzer" "unused" {
  count    = var.enable_unused_access_analyzer ? 1 : 0
  provider = aws.security

  analyzer_name = "lz-org-unused-access"
  type          = "ORGANIZATION_UNUSED_ACCESS"

  configuration {
    unused_access {
      unused_access_age = 90
    }
  }

  tags       = var.tags
  depends_on = [aws_organizations_delegated_administrator.this]
}
