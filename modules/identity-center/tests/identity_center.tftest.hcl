mock_provider "aws" {
  mock_resource "aws_ssoadmin_permission_set" {
    defaults = { arn = "arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111" }
  }
}

variables {
  instance_arn = "arn:aws:sso:::instance/ssoins-1111111111111111"

  permission_sets = {
    BreakGlassAdmin = {
      description         = "Emergency admin"
      session_duration    = "PT1H"
      managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
    }
    SecurityAudit = {
      description         = "Read-only security review"
      session_duration    = "PT8H"
      managed_policy_arns = ["arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"]
    }
    Developer = {
      description          = "Workload developer"
      session_duration     = "PT8H"
      managed_policy_arns  = ["arn:aws:iam::aws:policy/PowerUserAccess"]
      boundary_policy_name = "LZ-DeveloperBoundary"
    }
  }

  assignments = {
    "auditors-workload" = { permission_set = "SecurityAudit", principal_type = "GROUP", principal_id = "9067c3a1d2-11111111-2222-3333-4444-555555555555", account_id = "444444444444" }
  }
}

run "sessions_are_capped" {
  command = apply

  assert {
    condition     = alltrue([for k, m in output.session_minutes : m <= 480])
    error_message = "No permission set may exceed 8 hours."
  }

  assert {
    condition     = output.session_minutes["BreakGlassAdmin"] <= 60
    error_message = "Admin permission set must be capped at 1 hour."
  }

  assert {
    condition     = output.admin_policy_holders == tolist(["BreakGlassAdmin"])
    error_message = "Only the break-glass set may carry AdministratorAccess."
  }

  assert {
    condition     = one(one(aws_ssoadmin_permissions_boundary_attachment.this["Developer"].permissions_boundary).customer_managed_policy_reference).name == "LZ-DeveloperBoundary"
    error_message = "Developer must carry the developer permission boundary."
  }

  assert {
    condition     = length(aws_ssoadmin_account_assignment.this) == 1
    error_message = "One assignment expected."
  }
}

run "admin_with_long_session_fails" {
  command = plan

  variables {
    permission_sets = {
      SneakyAdmin = {
        description         = "Admin with a workday session"
        session_duration    = "PT8H"
        managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
      }
    }
    assignments = {}
  }

  expect_failures = [aws_ssoadmin_permission_set.this["SneakyAdmin"]]
}

run "twelve_hour_session_over_ceiling_fails" {
  command = plan

  variables {
    permission_sets = {
      Marathon = {
        description      = "Too long"
        session_duration = "PT12H"
      }
    }
    assignments = {}
  }

  expect_failures = [var.permission_sets]
}

run "star_star_inline_policy_fails" {
  command = plan

  variables {
    permission_sets = {
      Sneaky = {
        description      = "Inline admin"
        session_duration = "PT1H"
        inline_policy    = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
      }
    }
    assignments = {}
  }

  expect_failures = [var.permission_sets]
}

run "assignment_to_unknown_set_fails" {
  command = plan

  variables {
    assignments = {
      "bad" = { permission_set = "DoesNotExist", principal_type = "GROUP", principal_id = "9067c3a1d2-11111111-2222-3333-4444-555555555555", account_id = "444444444444" }
    }
  }

  expect_failures = [var.assignments]
}
