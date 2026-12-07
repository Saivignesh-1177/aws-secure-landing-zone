mock_provider "aws" {
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111111111111:key/33333333-3333-3333-3333-333333333333" }
  }
}

variables {
  account_id            = "111111111111"
  state_admin_role_arns = ["arn:aws:iam::111111111111:role/LZ-Terraform", "arn:aws:iam::111111111111:role/LZ-BreakGlass"]
}

run "state_backend_is_locked_down" {
  command = apply

  assert {
    condition     = aws_s3_bucket_versioning.state.versioning_configuration[0].status == "Enabled"
    error_message = "State bucket must be versioned."
  }

  assert {
    condition     = aws_dynamodb_table.lock.hash_key == "LockID" && aws_dynamodb_table.lock.point_in_time_recovery[0].enabled
    error_message = "Lock table must key on LockID and have PITR."
  }

  assert {
    condition     = aws_dynamodb_table.lock.server_side_encryption[0].kms_key_arn == aws_kms_key.state.arn
    error_message = "Lock table must use the state CMK."
  }

  assert {
    condition     = { for s in jsondecode(aws_s3_bucket_policy.state.policy).Statement : s.Sid => s }["DenyEveryoneButStateAdmins"].Effect == "Deny"
    error_message = "Only state admins may touch the state bucket."
  }
}
