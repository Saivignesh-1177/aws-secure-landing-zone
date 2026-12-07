# Runs entirely against a mocked AWS provider: no credentials, no API calls.
# The assertions parse the JSON that would be uploaded and check that each
# statement denies what its name claims.

mock_provider "aws" {}

variables {
  targets = {
    root      = "r-ab12"
    Suspended = "ou-ab12-11111111"
  }
  attachments = {
    baseline        = ["root"]
    region          = ["root"]
    data_protection = ["root"]
    deny_all        = ["Suspended"]
  }
}

run "baseline_policy_denies_what_it_claims" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(output.policy_json["baseline"]).Statement :
      s.Effect == "Deny" && contains(flatten([s.Action]), "organizations:LeaveOrganization")
    ])
    error_message = "baseline SCP must deny organizations:LeaveOrganization."
  }

  # HCL's && does not short-circuit, so statements are looked up by Sid first
  # instead of filtering with a compound condition.
  assert {
    condition = (
      { for s in jsondecode(output.policy_json["baseline"]).Statement : s.Sid => s }["DenyRootUser"].Action == "*" &&
      contains({ for s in jsondecode(output.policy_json["baseline"]).Statement : s.Sid => s }["DenyRootUser"].Condition.StringLike["aws:PrincipalARN"], "arn:aws:iam::*:root")
    )
    error_message = "baseline SCP must deny every action to the root user."
  }

  assert {
    condition = alltrue([
      for a in ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "guardduty:DeleteDetector", "config:StopConfigurationRecorder", "securityhub:DisableSecurityHub", "access-analyzer:DeleteAnalyzer"] :
      anytrue([for s in jsondecode(output.policy_json["baseline"]).Statement : s.Effect == "Deny" && contains(flatten([s.Action]), a)])
    ])
    error_message = "baseline SCP must deny disabling CloudTrail, GuardDuty, Config, Security Hub and Access Analyzer."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(output.policy_json["baseline"]).Statement :
      s.Effect == "Deny"
    ])
    error_message = "SCPs in this landing zone are deny-only; an Allow statement here would be a mistake."
  }

  assert {
    condition = (
      contains({ for s in jsondecode(output.policy_json["baseline"]).Statement : s.Sid => s }["ProtectSecurityRoles"].Resource, "arn:aws:iam::*:role/LZ-*") &&
      contains({ for s in jsondecode(output.policy_json["baseline"]).Statement : s.Sid => s }["ProtectSecurityRoles"].Action, "iam:UpdateAssumeRolePolicy")
    )
    error_message = "baseline SCP must stop trust-policy edits on LZ-* roles."
  }
}

run "region_and_data_protection" {
  command = apply

  assert {
    condition     = jsondecode(output.policy_json["region"]).Statement[0].Condition.StringNotEquals["aws:RequestedRegion"] == ["us-east-1", "us-west-2"]
    error_message = "region SCP must deny every region except the allow-list."
  }

  assert {
    condition     = contains(jsondecode(output.policy_json["region"]).Statement[0].NotAction, "iam:*")
    error_message = "region SCP must exempt global services such as IAM, or IAM breaks everywhere."
  }

  assert {
    condition     = { for s in jsondecode(output.policy_json["data_protection"]).Statement : s.Sid => s }["DenyRunInstancesWithoutIMDSv2"].Condition.StringNotEquals["ec2:MetadataHttpTokens"] == "required"
    error_message = "data_protection SCP must deny RunInstances without IMDSv2."
  }

  assert {
    condition     = { for s in jsondecode(output.policy_json["data_protection"]).Statement : s.Sid => s }["DenyS3PutWithoutSSEHeader"].Condition.Null["s3:x-amz-server-side-encryption"] == "true"
    error_message = "data_protection SCP must deny PutObject without an SSE header when require_s3_sse_header is true."
  }

  assert {
    condition     = contains({ for s in jsondecode(output.policy_json["data_protection"]).Statement : s.Sid => s }["DenyS3PublicAcls"].Condition.StringEquals["s3:x-amz-acl"], "public-read")
    error_message = "data_protection SCP must deny public canned ACLs."
  }
}

run "size_and_attachment_limits" {
  command = apply

  assert {
    condition     = alltrue([for k, n in output.policy_sizes : n <= 5120])
    error_message = "Every SCP must fit in 5,120 characters."
  }

  assert {
    condition     = alltrue([for t, ps in output.policies_per_target : length(ps) <= 4])
    error_message = "No target may get more than 4 custom SCPs (5 with FullAWSAccess)."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.this) == 4
    error_message = "Expected 3 policies on the root and 1 on Suspended."
  }

  assert {
    condition     = jsondecode(output.policy_json["deny_all"]).Statement[0].Action == "*"
    error_message = "Suspended OU must deny everything."
  }
}

run "header_requirement_can_be_turned_off" {
  command = apply

  variables {
    require_s3_sse_header = false
  }

  assert {
    condition = !anytrue([
      for s in jsondecode(output.policy_json["data_protection"]).Statement : s.Sid == "DenyS3PutWithoutSSEHeader"
    ])
    error_message = "The header statement must be omitted when require_s3_sse_header is false."
  }
}

run "four_policies_on_one_target_is_the_limit" {
  command = plan

  variables {
    targets = { root = "r-ab12" }
    attachments = {
      baseline        = ["root"]
      region          = ["root"]
      data_protection = ["root"]
      deny_all        = ["root"]
    }
  }

  # Four custom SCPs is the most a target can take; this is exactly at the
  # limit, so the plan must succeed. The failure case is the unknown target.
  assert {
    condition     = length(output.policies_per_target["root"]) == 4
    error_message = "Four custom SCPs on one target should still be accepted."
  }
}

run "unknown_attachment_target_is_rejected" {
  command = plan

  variables {
    attachments = { baseline = ["NoSuchOU"] }
  }

  expect_failures = [var.attachments]
}

run "empty_region_list_is_rejected" {
  command = plan

  variables {
    allowed_regions = []
  }

  expect_failures = [var.allowed_regions]
}
