output "bucket_name" {
  description = "Log bucket name. Depends on the bucket policy so a trail is never pointed at a bucket that would reject it."
  value       = aws_s3_bucket.logs.id
  depends_on  = [aws_s3_bucket_policy.logs, aws_s3_bucket_server_side_encryption_configuration.logs]
}

output "bucket_arn" {
  description = "Log bucket ARN."
  value       = aws_s3_bucket.logs.arn
  depends_on  = [aws_s3_bucket_policy.logs]
}

output "kms_key_arn" {
  description = "CMK protecting the log bucket."
  value       = aws_kms_key.logs.arn
}

output "trail_arn" {
  description = "Trail ARN the policies were pinned to."
  value       = local.trail_arn
}

output "policy_documents" {
  description = "Rendered resource policies, for cross-module assertions."
  value = {
    "log-archive/kms-key"           = jsonencode(local.key_policy)
    "log-archive/bucket"            = jsonencode(local.bucket_policy)
    "log-archive/access-log-bucket" = jsonencode(local.access_log_bucket_policy)
  }
}
