# Builds the SCP documents as data. No resources, no providers.
#
# Statements are grouped into four policies instead of one per control because
# AWS allows at most 5 SCPs attached directly to a root, OU or account, and
# FullAWSAccess takes one of those slots. Each statement keeps its own Sid so a
# denial in CloudTrail (errorMessage names the policy, not the Sid) can still be
# traced back here by reading one document.

locals {
  security_admins = sort(var.security_admin_principal_arns)

  protected_role_arns = sort([for p in var.protected_role_name_patterns : "arn:${var.partition}:iam::*:role/${p}"])

  # Same condition block is reused by every "only the security team may do
  # this" statement, so an exemption is changed in exactly one place.
  unless_security_admin = {
    ArnNotLike = { "aws:PrincipalARN" = local.security_admins }
  }

  baseline_statements = [
    {
      Sid      = "DenyLeaveOrganization"
      Effect   = "Deny"
      Action   = ["organizations:LeaveOrganization"]
      Resource = "*"
    },
    {
      Sid      = "DenyRootUser"
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
      Condition = {
        StringLike = { "aws:PrincipalARN" = ["arn:${var.partition}:iam::*:root"] }
      }
    },
    {
      Sid    = "ProtectCloudTrail"
      Effect = "Deny"
      Action = [
        "cloudtrail:DeleteTrail",
        "cloudtrail:PutEventSelectors",
        "cloudtrail:StopLogging",
        "cloudtrail:UpdateTrail",
      ]
      Resource  = "*"
      Condition = local.unless_security_admin
    },
    {
      Sid    = "ProtectGuardDuty"
      Effect = "Deny"
      Action = [
        "guardduty:CreateFilter",
        "guardduty:CreateIPSet",
        "guardduty:DeleteDetector",
        "guardduty:DeleteMembers",
        "guardduty:DeletePublishingDestination",
        "guardduty:DisassociateFromAdministratorAccount",
        "guardduty:DisassociateFromMasterAccount",
        "guardduty:DisassociateMembers",
        "guardduty:StopMonitoringMembers",
        "guardduty:UpdateDetector",
        "guardduty:UpdateFilter",
        "guardduty:UpdateIPSet",
      ]
      Resource  = "*"
      Condition = local.unless_security_admin
    },
    {
      Sid    = "ProtectConfig"
      Effect = "Deny"
      Action = [
        "config:DeleteConfigurationAggregator",
        "config:DeleteConfigurationRecorder",
        "config:DeleteConformancePack",
        "config:DeleteDeliveryChannel",
        "config:DeleteOrganizationConformancePack",
        "config:PutConfigurationRecorder",
        "config:StopConfigurationRecorder",
      ]
      Resource  = "*"
      Condition = local.unless_security_admin
    },
    {
      Sid    = "ProtectSecurityHub"
      Effect = "Deny"
      Action = [
        "securityhub:BatchDisableStandards",
        "securityhub:DeleteMembers",
        "securityhub:DisableSecurityHub",
        "securityhub:DisassociateFromAdministratorAccount",
        "securityhub:DisassociateFromMasterAccount",
        "securityhub:DisassociateMembers",
      ]
      Resource  = "*"
      Condition = local.unless_security_admin
    },
    {
      Sid    = "ProtectAccessAnalyzer"
      Effect = "Deny"
      Action = [
        "access-analyzer:CreateArchiveRule",
        "access-analyzer:DeleteAnalyzer",
        "access-analyzer:UpdateArchiveRule",
      ]
      Resource  = "*"
      Condition = local.unless_security_admin
    },
    {
      Sid    = "ProtectSecurityRoles"
      Effect = "Deny"
      Action = [
        "iam:AttachRolePolicy",
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
      ]
      Resource  = local.protected_role_arns
      Condition = local.unless_security_admin
    },
  ]

  region_statements = [
    {
      Sid       = "DenyOutsideAllowedRegions"
      Effect    = "Deny"
      NotAction = sort(var.global_service_actions)
      Resource  = "*"
      Condition = merge(
        { StringNotEquals = { "aws:RequestedRegion" = sort(var.allowed_regions) } },
        length(var.region_exempt_principal_arns) == 0 ? {} : {
          ArnNotLike = { "aws:PrincipalARN" = sort(var.region_exempt_principal_arns) }
        },
      )
    },
  ]

  s3_header_statement = {
    Sid       = "DenyS3PutWithoutSSEHeader"
    Effect    = "Deny"
    Action    = ["s3:PutObject"]
    Resource  = "*"
    Condition = { Null = { "s3:x-amz-server-side-encryption" = "true" } }
  }

  data_protection_statements = concat(
    var.require_s3_sse_header ? [local.s3_header_statement] : [],
    [
      {
        # IfExists: a request with no header falls through to the bucket's
        # default encryption (or to the statement above, when enabled).
        Sid      = "DenyS3PutWithWeakSSE"
        Effect   = "Deny"
        Action   = ["s3:PutObject"]
        Resource = "*"
        Condition = {
          StringNotEqualsIfExists = { "s3:x-amz-server-side-encryption" = sort(var.allowed_s3_sse_algorithms) }
        }
      },
      {
        Sid    = "DenyS3PublicAcls"
        Effect = "Deny"
        Action = [
          "s3:CreateBucket",
          "s3:PutBucketAcl",
          "s3:PutObject",
          "s3:PutObjectAcl",
        ]
        Resource = "*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = ["authenticated-read", "public-read", "public-read-write"] }
        }
      },
      {
        Sid       = "DenyS3AccountPublicAccessBlockChanges"
        Effect    = "Deny"
        Action    = ["s3:PutAccountPublicAccessBlock"]
        Resource  = "*"
        Condition = local.unless_security_admin
      },
      {
        Sid      = "DenyRunInstancesWithoutIMDSv2"
        Effect   = "Deny"
        Action   = ["ec2:RunInstances"]
        Resource = "arn:${var.partition}:ec2:*:*:instance/*"
        Condition = {
          StringNotEquals = { "ec2:MetadataHttpTokens" = "required" }
        }
      },
      {
        Sid      = "DenyIMDSHopLimitAboveMax"
        Effect   = "Deny"
        Action   = ["ec2:RunInstances"]
        Resource = "arn:${var.partition}:ec2:*:*:instance/*"
        Condition = {
          NumericGreaterThan = { "ec2:MetadataHttpPutResponseHopLimit" = tostring(var.imds_max_hop_limit) }
        }
      },
      {
        Sid       = "DenyIMDSOptionChanges"
        Effect    = "Deny"
        Action    = ["ec2:ModifyInstanceMetadataOptions"]
        Resource  = "*"
        Condition = local.unless_security_admin
      },
      {
        # Credentials fetched over IMDSv1 carry ec2:RoleDelivery = 1.0. This
        # makes them useless even on an instance launched before the SCP.
        Sid      = "DenyIMDSv1Credentials"
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
        Condition = {
          NumericLessThan = { "ec2:RoleDelivery" = "2.0" }
        }
      },
    ],
  )

  deny_all_statements = [
    {
      Sid      = "DenyAllSuspended"
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    },
  ]

  documents = {
    baseline        = { Version = "2012-10-17", Statement = local.baseline_statements }
    region          = { Version = "2012-10-17", Statement = local.region_statements }
    data_protection = { Version = "2012-10-17", Statement = local.data_protection_statements }
    deny_all        = { Version = "2012-10-17", Statement = local.deny_all_statements }
  }

  descriptions = {
    baseline        = "Org integrity: no leaving the org, no root user, no tampering with security services or security roles."
    region          = "Deny regional API calls outside the approved regions."
    data_protection = "S3 encryption and public ACL guardrails, IMDSv2 enforcement."
    deny_all        = "Quarantine for suspended accounts. Denies everything."
  }
}
