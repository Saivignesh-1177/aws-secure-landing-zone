mock_provider "aws" {}

variables {
  account_id = "444444444444"
}

run "boundary_cannot_be_escaped" {
  command = apply

  assert {
    condition     = { for s in jsondecode(aws_iam_policy.boundary.policy).Statement : s.Sid => s }["AllowAppRoleChangesOnlyWithThisBoundary"].Condition.StringEquals["iam:PermissionsBoundary"] == "arn:aws:iam::444444444444:policy/LZ-DeveloperBoundary"
    error_message = "Role creation must require this same boundary on the new role."
  }

  assert {
    condition     = contains({ for s in jsondecode(aws_iam_policy.boundary.policy).Statement : s.Sid => s }["AllowAppRoleChangesOnlyWithThisBoundary"].Action, "iam:CreateRole")
    error_message = "CreateRole must be in the boundary-conditioned statement."
  }

  assert {
    condition = (
      { for s in jsondecode(aws_iam_policy.boundary.policy).Statement : s.Sid => s }["DenyBoundaryTampering"].Effect == "Deny" &&
      { for s in jsondecode(aws_iam_policy.boundary.policy).Statement : s.Sid => s }["DenyBoundaryTampering"].Resource == "arn:aws:iam::444444444444:policy/LZ-DeveloperBoundary"
    )
    error_message = "Bounded principals must not be able to edit the boundary itself."
  }

  assert {
    condition     = contains({ for s in jsondecode(aws_iam_policy.boundary.policy).Statement : s.Sid => s }["DenyBoundaryRemoval"].Action, "iam:DeleteRolePermissionsBoundary")
    error_message = "Bounded principals must not be able to remove boundaries."
  }

  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_policy.boundary.policy).Statement :
      s.Effect == "Allow" && contains(flatten([s.Action]), "iam:*")
    ])
    error_message = "Boundary must never allow iam:*."
  }

  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_policy.boundary.policy).Statement :
      s.Effect == "Allow" && contains(flatten([s.Action]), "*")
    ])
    error_message = "Boundary must never allow *."
  }

  assert {
    condition     = contains({ for s in jsondecode(aws_iam_policy.boundary.policy).Statement : s.Sid => s }["DenyNetworkTopologyChanges"].Action, "ec2:CreateInternetGateway")
    error_message = "Developers must not be able to create internet gateways (bypasses centralized egress)."
  }
}

run "star_in_allowed_actions_rejected" {
  command = plan

  variables {
    allowed_actions = ["*"]
  }

  expect_failures = [var.allowed_actions]
}

run "root_role_path_rejected" {
  command = plan

  variables {
    delegated_role_path = "/"
  }

  expect_failures = [var.delegated_role_path]
}
