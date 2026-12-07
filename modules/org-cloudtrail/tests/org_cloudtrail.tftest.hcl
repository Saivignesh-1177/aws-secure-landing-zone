# Mocked resources get random strings for computed attributes. The provider
# still validates ARN-typed arguments, so ARNs that feed other resources are
# given realistic shapes here.
mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111111111111:role/LZ-CloudTrailToCloudWatch" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111111111111:log-group:/lz/cloudtrail/lz-org-trail" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111111111111:key/11111111-1111-1111-1111-111111111111" }
  }
}

variables {
  region              = "us-east-1"
  account_id          = "111111111111"
  s3_bucket_name      = "lz-org-logs-222222222222-us-east-1"
  kms_key_arn         = "arn:aws:kms:us-east-1:222222222222:key/00000000-0000-0000-0000-000000000000"
  key_admin_role_arns = ["arn:aws:iam::111111111111:role/LZ-Terraform"]
}

run "trail_is_org_wide_validated_and_encrypted" {
  command = apply

  assert {
    condition     = aws_cloudtrail.org.is_multi_region_trail
    error_message = "Trail must be multi-region."
  }

  assert {
    condition     = aws_cloudtrail.org.is_organization_trail
    error_message = "Trail must be an organization trail."
  }

  assert {
    condition     = aws_cloudtrail.org.enable_log_file_validation
    error_message = "Log file validation (digest files) must be on."
  }

  assert {
    condition     = aws_cloudtrail.org.include_global_service_events
    error_message = "Global service events (IAM, STS, Organizations) must be captured."
  }

  assert {
    condition     = aws_cloudtrail.org.kms_key_id == var.kms_key_arn
    error_message = "Trail must encrypt with the Log Archive CMK."
  }

  assert {
    condition     = aws_cloudtrail.org.event_selector[0].read_write_type == "All" && aws_cloudtrail.org.event_selector[0].include_management_events
    error_message = "Trail must record read and write management events."
  }

  assert {
    condition     = aws_cloudwatch_log_group.trail.kms_key_id == aws_kms_key.cloudwatch.arn && aws_cloudwatch_log_group.trail.retention_in_days >= 365
    error_message = "CloudWatch copy must be encrypted and kept at least a year."
  }
}

run "cloudtrail_role_is_scoped" {
  command = apply

  assert {
    condition     = jsondecode(aws_iam_role.cloudtrail_to_cwl.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceArn"] == "arn:aws:cloudtrail:us-east-1:111111111111:trail/lz-org-trail"
    error_message = "Only this trail may assume the delivery role."
  }

  assert {
    condition     = jsondecode(aws_iam_role_policy.cloudtrail_to_cwl.policy).Statement[0].Resource == "arn:aws:logs:us-east-1:111111111111:log-group:/lz/cloudtrail/lz-org-trail:log-stream:*"
    error_message = "Delivery role may only write to the trail's own log group."
  }
}

run "missing_cmk_rejected" {
  command = plan

  variables {
    kms_key_arn = ""
  }

  expect_failures = [var.kms_key_arn]
}
