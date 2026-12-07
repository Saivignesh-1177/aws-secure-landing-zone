# Permission boundary for developer-created roles and for the Developer
# permission set. A boundary does not grant anything; it caps what the
# identity policy can grant. The effective permission is the intersection of
# identity policy, boundary and every SCP above the account.
#
# The one property that matters most: a principal under this boundary can
# create roles only if the new role carries the same boundary. Without that,
# a developer creates an unbounded role and assumes it.

locals {
  boundary_arn  = "arn:${var.partition}:iam::${var.account_id}:policy${var.path}${var.name}"
  app_role_arns = "arn:${var.partition}:iam::${var.account_id}:role${var.delegated_role_path}*"

  document = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowWorkloadServices"
        Effect   = "Allow"
        Action   = sort(var.allowed_actions)
        Resource = "*"
      },
      {
        Sid      = "AllowIamRead"
        Effect   = "Allow"
        Action   = ["iam:Get*", "iam:List*"]
        Resource = "*"
      },
      {
        Sid      = "AllowPassAppRoles"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = local.app_role_arns
      },
      {
        Sid    = "AllowAppRoleChangesOnlyWithThisBoundary"
        Effect = "Allow"
        Action = [
          "iam:AttachRolePolicy",
          "iam:CreateRole",
          "iam:DeleteRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "iam:PutRolePolicy",
        ]
        Resource  = local.app_role_arns
        Condition = { StringEquals = { "iam:PermissionsBoundary" = local.boundary_arn } }
      },
      {
        Sid      = "AllowAppRoleHousekeeping"
        Effect   = "Allow"
        Action   = ["iam:DeleteRole", "iam:TagRole", "iam:UntagRole", "iam:UpdateRoleDescription"]
        Resource = local.app_role_arns
      },
      {
        Sid    = "DenyBoundaryTampering"
        Effect = "Deny"
        Action = [
          "iam:CreatePolicyVersion",
          "iam:DeletePolicy",
          "iam:DeletePolicyVersion",
          "iam:SetDefaultPolicyVersion",
        ]
        Resource = local.boundary_arn
      },
      {
        Sid      = "DenyBoundaryRemoval"
        Effect   = "Deny"
        Action   = ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"]
        Resource = "*"
      },
      {
        Sid    = "DenyLongLivedCredentialsAndUsers"
        Effect = "Deny"
        Action = [
          "iam:CreateAccessKey",
          "iam:CreateLoginProfile",
          "iam:CreateUser",
        ]
        Resource = "*"
      },
      {
        # Network shape belongs to the platform team. Developers can still
        # manage security groups and their own ENIs.
        Sid    = "DenyNetworkTopologyChanges"
        Effect = "Deny"
        Action = [
          "ec2:AcceptTransitGatewayVpcAttachment",
          "ec2:AcceptVpcPeeringConnection",
          "ec2:AttachInternetGateway",
          "ec2:CreateEgressOnlyInternetGateway",
          "ec2:CreateInternetGateway",
          "ec2:CreateNatGateway",
          "ec2:CreateRoute",
          "ec2:CreateTransitGatewayVpcAttachment",
          "ec2:CreateVpc",
          "ec2:CreateVpcPeeringConnection",
          "ec2:CreateVpnGateway",
          "ec2:DeleteRoute",
          "ec2:ReplaceRoute",
        ]
        Resource = "*"
      },
      {
        Sid    = "DenySecurityServiceChanges"
        Effect = "Deny"
        Action = [
          "access-analyzer:*",
          "account:*",
          "cloudtrail:*",
          "config:*",
          "guardduty:*",
          "organizations:*",
          "securityhub:*",
        ]
        Resource = "*"
      },
    ]
  }
}

resource "aws_iam_policy" "boundary" {
  # A boundary grants nothing; it is a ceiling intersected with the identity
  # policy. The checks below read it as a grant. Role creation is limited to
  # role paths that carry this same boundary, and IAM users and access keys
  # are denied outright.
  #checkov:skip=CKV_AWS_286:Boundary, not a grant. Privilege escalation via role creation is closed by AllowAppRoleChangesOnlyWithThisBoundary.
  #checkov:skip=CKV_AWS_287:Boundary, not a grant. iam:CreateAccessKey and iam:CreateLoginProfile are explicitly denied.
  #checkov:skip=CKV_AWS_288:Boundary, not a grant. Data access is decided by the identity policy and resource policies.
  #checkov:skip=CKV_AWS_289:Boundary, not a grant. IAM writes are scoped to the delegated role path with the boundary condition.
  #checkov:skip=CKV_AWS_290:Boundary, not a grant. The workload action list is an input, intersected with the permission set.
  #checkov:skip=CKV_AWS_355:Boundary, not a grant. Resource "*" here means the ceiling does not narrow by resource.
  name        = var.name
  path        = var.path
  description = "Caps developer and developer-created roles. Do not edit by hand: managed by the landing zone."
  policy      = jsonencode(local.document)
  tags        = var.tags
}
