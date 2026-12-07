mock_provider "aws" {}

variables {
  organization_id              = "o-abcde12345"
  break_glass_trusted_arns     = ["arn:aws:iam::111111111111:user/breakglass-1", "arn:aws:iam::111111111111:user/breakglass-2"]
  incident_response_account_id = "333333333333"
}

run "break_glass_requires_mfa_and_short_sessions" {
  command = apply

  assert {
    condition     = jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement[0].Condition.Bool["aws:MultiFactorAuthPresent"] == "true"
    error_message = "Break-glass trust must require MFA."
  }

  assert {
    condition     = tonumber(jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement[0].Condition.NumericLessThan["aws:MultiFactorAuthAge"]) <= 3600
    error_message = "Break-glass trust must require recent MFA."
  }

  assert {
    condition     = aws_iam_role.break_glass.max_session_duration <= 3600
    error_message = "Break-glass sessions must be one hour or less."
  }

  assert {
    condition     = !contains(flatten([jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement[0].Principal.AWS]), "*")
    error_message = "Break-glass must not trust a wildcard principal."
  }
}

run "incident_response_is_not_admin" {
  command = apply

  assert {
    condition     = aws_iam_role_policy_attachment.incident_response_audit.policy_arn == "arn:aws:iam::aws:policy/SecurityAudit"
    error_message = "IR role reads through SecurityAudit."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.incident_response_containment.policy).Statement :
      !contains(flatten([s.Action]), "*") && alltrue([for a in flatten([s.Action]) : !endswith(a, ":*")])
    ])
    error_message = "IR containment policy must list actions, not service wildcards."
  }

  assert {
    condition     = output.admin_policy_holders == ["LZ-BreakGlass"]
    error_message = "Only the break-glass role may hold AdministratorAccess."
  }

  assert {
    condition     = jsondecode(aws_iam_role.incident_response.assume_role_policy).Statement[0].Condition.StringEquals["aws:PrincipalOrgID"] == "o-abcde12345"
    error_message = "IR trust must be limited to the organization."
  }

  assert {
    condition     = jsondecode(aws_iam_role.incident_response.assume_role_policy).Statement[0].Principal.AWS == "arn:aws:iam::333333333333:root" && length(jsondecode(aws_iam_role.incident_response.assume_role_policy).Statement[0].Condition.ArnLike["aws:PrincipalArn"]) > 0
    error_message = "IR trust must name the Security account and narrow by principal pattern."
  }
}

run "account_root_cannot_be_trusted" {
  command = plan

  variables {
    break_glass_trusted_arns = ["arn:aws:iam::111111111111:root"]
  }

  expect_failures = [var.break_glass_trusted_arns]
}

run "bare_star_ir_pattern_rejected" {
  command = plan

  variables {
    incident_response_principal_patterns = ["*"]
  }

  expect_failures = [var.incident_response_principal_patterns]
}

run "long_sessions_rejected" {
  command = plan

  variables {
    break_glass_session_seconds = 43200
  }

  expect_failures = [var.break_glass_session_seconds]
}
