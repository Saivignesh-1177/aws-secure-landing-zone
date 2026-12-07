# Two roles created in every account:
#
# LZ-BreakGlass: full admin, for when Identity Center itself is broken (IdP
#   outage, bad permission set push, home region down). Trusted only by a
#   short list of IAM principals in the management account whose credentials
#   are sealed, and only with recent MFA. Every use pages the security
#   channel through modules/security-alarms.
#
# LZ-IncidentResponse: read everything security-relevant plus a short list of
#   containment actions (isolate an instance, snapshot a disk, disable a key).
#   No data-plane reads, no admin. Trusted by the IncidentResponder
#   permission set in the Security account.

locals {
  break_glass_trust = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "SealedPrincipalsWithRecentMfa"
      Effect    = "Allow"
      Principal = { AWS = sort(var.break_glass_trusted_arns) }
      Action    = "sts:AssumeRole"
      Condition = {
        Bool            = { "aws:MultiFactorAuthPresent" = "true" }
        NumericLessThan = { "aws:MultiFactorAuthAge" = tostring(var.mfa_max_age_seconds) }
      }
    }]
  }

  # Identity Center role names carry a random suffix, so the trust names the
  # Security account and narrows to the responder permission set by pattern.
  ir_trust = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "SecurityAccountResponders"
      Effect    = "Allow"
      Principal = { AWS = "arn:${var.partition}:iam::${var.incident_response_account_id}:root" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:PrincipalOrgID" = var.organization_id }
        ArnLike      = { "aws:PrincipalArn" = sort(var.incident_response_principal_patterns) }
      }
    }]
  }

  ir_containment = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "IsolateAndPreserveCompute"
        Effect = "Allow"
        Action = [
          "ec2:AuthorizeSecurityGroupEgress",
          "ec2:CreateSecurityGroup",
          "ec2:CreateSnapshot",
          "ec2:CreateSnapshots",
          "ec2:CreateTags",
          "ec2:ModifyInstanceAttribute",
          "ec2:ModifyNetworkInterfaceAttribute",
          "ec2:RevokeSecurityGroupEgress",
          "ec2:RevokeSecurityGroupIngress",
          "ec2:StopInstances",
        ]
        Resource = "*"
      },
      {
        Sid      = "DisableCompromisedKeys"
        Effect   = "Allow"
        Action   = ["iam:UpdateAccessKey", "iam:DeleteLoginProfile"]
        Resource = "arn:${var.partition}:iam::*:user/*"
      },
      {
        # Quarantine by attaching AWS's deny policy, nothing else.
        Sid      = "AttachQuarantinePolicyOnly"
        Effect   = "Allow"
        Action   = ["iam:AttachRolePolicy", "iam:AttachUserPolicy"]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "iam:PolicyARN" = [
              "arn:${var.partition}:iam::aws:policy/AWSDenyAll",
              "arn:${var.partition}:iam::aws:policy/AWSCompromisedKeyQuarantineV2",
            ]
          }
        }
      },
      {
        Sid      = "BlockPublicBucket"
        Effect   = "Allow"
        Action   = ["s3:PutBucketPublicAccessBlock"]
        Resource = "*"
      },
    ]
  }

  admin_policy_arn = "arn:${var.partition}:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role" "break_glass" {
  name                 = var.break_glass_role_name
  description          = "Emergency admin. Use triggers a page. See docs/WALKTHROUGH.md."
  assume_role_policy   = jsonencode(local.break_glass_trust)
  max_session_duration = var.break_glass_session_seconds
  tags                 = merge(var.tags, { "lz:role-class" = "break-glass" })
}

resource "aws_iam_role_policy_attachment" "break_glass_admin" {
  #checkov:skip=CKV_AWS_274:Break-glass is the one role meant to hold admin. It needs MFA, names exact principals, lasts one hour and pages on use.
  role       = aws_iam_role.break_glass.name
  policy_arn = local.admin_policy_arn
}

resource "aws_iam_role" "incident_response" {
  name                 = var.incident_response_role_name
  description          = "Read for investigation plus containment actions. No admin, no data reads."
  assume_role_policy   = jsonencode(local.ir_trust)
  max_session_duration = 14400
  tags                 = merge(var.tags, { "lz:role-class" = "incident-response" })
}

resource "aws_iam_role_policy_attachment" "incident_response_audit" {
  role       = aws_iam_role.incident_response.name
  policy_arn = "arn:${var.partition}:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy" "incident_response_containment" {
  #checkov:skip=CKV_AWS_289:Containment must reach any instance or principal in the account during an incident. Attach is limited to the two AWS deny policies by iam:PolicyARN, and the ProtectSecurityRoles SCP blocks it on LZ- roles.
  #checkov:skip=CKV_AWS_290:Same reason: the write actions are isolation, snapshot and key disable only, on resources not known in advance.
  #checkov:skip=CKV_AWS_355:EC2 isolation actions take instance, ENI and security group IDs that do not exist when the role is created.
  name   = "containment"
  role   = aws_iam_role.incident_response.id
  policy = jsonencode(local.ir_containment)
}
