mock_provider "aws" {}

variables {
  bucket_name            = "lz-org-logs-222222222222-us-east-1"
  region                 = "us-east-1"
  organization_id        = "o-abcde12345"
  management_account_id  = "111111111111"
  log_archive_account_id = "222222222222"
  trail_name             = "lz-org-trail"
  key_admin_role_arns    = ["arn:aws:iam::222222222222:role/OrganizationAccountAccessRole"]
  reader_account_ids     = ["333333333333"]
}

run "bucket_is_immutable_and_encrypted" {
  command = apply

  assert {
    condition     = aws_s3_bucket.logs.object_lock_enabled == true
    error_message = "Object Lock must be enabled at bucket creation."
  }

  assert {
    condition     = aws_s3_bucket_object_lock_configuration.logs.rule[0].default_retention[0].mode == "COMPLIANCE"
    error_message = "Object Lock must use COMPLIANCE mode, not GOVERNANCE."
  }

  assert {
    condition     = aws_s3_bucket_object_lock_configuration.logs.rule[0].default_retention[0].days >= 365
    error_message = "Retention must be at least a year."
  }

  assert {
    condition     = aws_s3_bucket_versioning.logs.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning must be on (Object Lock requires it)."
  }

  assert {
    condition = (
      one(aws_s3_bucket_server_side_encryption_configuration.logs.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" &&
      one(aws_s3_bucket_server_side_encryption_configuration.logs.rule).apply_server_side_encryption_by_default[0].kms_master_key_id == aws_kms_key.logs.arn
    )
    error_message = "Log bucket must default to SSE-KMS with the module's CMK."
  }

  assert {
    condition     = aws_kms_key.logs.enable_key_rotation && aws_kms_key.logs.deletion_window_in_days == 30
    error_message = "CMK must rotate and keep the maximum deletion window."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.logs.block_public_acls,
      aws_s3_bucket_public_access_block.logs.block_public_policy,
      aws_s3_bucket_public_access_block.logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets,
    ])
    error_message = "All four public access block settings must be on."
  }

  assert {
    condition     = aws_s3_bucket_logging.logs.target_bucket == aws_s3_bucket.access_logs.id
    error_message = "Server access logging must go to the access-log bucket."
  }

  assert {
    condition     = one(one(aws_s3_bucket_lifecycle_configuration.logs.rule).transition).storage_class == "GLACIER"
    error_message = "Logs must transition to Glacier."
  }
}

run "bucket_policy_denies_non_tls_and_pins_cloudtrail" {
  command = apply

  assert {
    condition     = { for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Sid => s }["DenyNonTLS"].Condition.Bool["aws:SecureTransport"] == "false"
    error_message = "Bucket policy must deny requests without TLS."
  }

  assert {
    condition     = { for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Sid => s }["DenyNonTLS"].Effect == "Deny"
    error_message = "DenyNonTLS must be a Deny."
  }

  assert {
    condition     = { for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Sid => s }["CloudTrailWrite"].Condition.StringEquals["aws:SourceArn"] == "arn:aws:cloudtrail:us-east-1:111111111111:trail/lz-org-trail"
    error_message = "CloudTrail writes must be pinned to the org trail ARN (confused deputy)."
  }

  assert {
    condition     = { for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Sid => s }["LogDeliveryWrite"].Condition.StringEquals["aws:SourceOrgID"] == "o-abcde12345"
    error_message = "Log delivery must be limited to this organization."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny" || can(s.Principal.Service)
    ])
    error_message = "Only AWS service principals may be granted access in the log bucket policy; humans read through roles in reader accounts."
  }
}

run "key_policy_is_tight" {
  command = apply

  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.logs.policy).Statement :
      !contains(flatten([s.Action]), "kms:*") && !contains(flatten([s.Action]), "*")
    ])
    error_message = "No key policy statement may grant kms:* or *."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Principal != "*"
    ])
    error_message = "No key policy statement may use Principal *."
  }

  assert {
    condition = !anytrue([
      for a in { for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Sid => s }["KeyAdministration"].Action :
      contains(["kms:Decrypt", "kms:Encrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"], a)
    ])
    error_message = "Key administrators must not be able to decrypt the logs."
  }

  assert {
    condition     = { for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Sid => s }["LogReadersDecryptViaS3"].Condition.StringEquals["kms:ViaService"] == "s3.us-east-1.amazonaws.com"
    error_message = "Readers may only decrypt through S3."
  }
}

run "access_log_bucket_uses_sse_s3" {
  command = apply

  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.access_logs.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    error_message = "S3 server access logging only delivers to SSE-S3 buckets."
  }
}

run "short_retention_rejected" {
  command = plan

  variables {
    object_lock_days = 30
  }

  expect_failures = [var.object_lock_days]
}

run "expiry_before_lock_rejected" {
  command = plan

  variables {
    expiration_days  = 400
    object_lock_days = 730
  }

  expect_failures = [var.expiration_days]
}

run "wildcard_key_admin_rejected" {
  command = plan

  variables {
    key_admin_role_arns = ["arn:aws:iam::222222222222:root"]
  }

  expect_failures = [var.key_admin_role_arns]
}
