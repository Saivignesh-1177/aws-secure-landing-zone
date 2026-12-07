mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::444444444444:role/LZ-ConfigRecorder" }
  }
}

variables {
  account_id                   = "444444444444"
  organization_id              = "o-abcde12345"
  break_glass_trusted_arns     = ["arn:aws:iam::111111111111:user/breakglass-1"]
  incident_response_account_id = "333333333333"
  log_bucket_name              = "lz-org-logs-222222222222-us-east-1"
  log_kms_key_arn              = "arn:aws:kms:us-east-1:222222222222:key/00000000-0000-0000-0000-000000000000"
}

run "baseline_has_all_parts" {
  command = apply

  assert {
    condition     = output.boundary_policy_arn == "arn:aws:iam::444444444444:policy/LZ-DeveloperBoundary"
    error_message = "Boundary must be created at the name Identity Center expects."
  }

  assert {
    condition     = length(module.config_recorder) == 1
    error_message = "Config recorder must be on by default."
  }

  assert {
    condition     = output.admin_policy_holders == ["LZ-BreakGlass"]
    error_message = "Only break-glass holds admin in a baselined account."
  }

  assert {
    condition = alltrue([
      for name, doc in output.policy_documents : !anytrue([
        for s in jsondecode(doc).Statement :
        s.Effect == "Allow" && contains(flatten([s.Action]), "*") && contains(flatten([try(s.Resource, [])]), "*")
      ])
    ])
    error_message = "No policy in the baseline may allow * on *."
  }
}
