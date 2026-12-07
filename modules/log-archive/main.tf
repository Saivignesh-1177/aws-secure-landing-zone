# Central log bucket in the Log Archive account. Receives the org CloudTrail,
# VPC flow logs, Network Firewall logs and AWS Config snapshots.
#
# Policies are built with jsonencode rather than the aws_iam_policy_document
# data source. A mocked provider returns random strings for data sources, so
# the data source would make the policy untestable offline. See ADR-0003.

locals {
  bucket_arn            = "arn:${var.partition}:s3:::${var.bucket_name}"
  access_log_bucket     = "${var.bucket_name}-access"
  access_log_bucket_arn = "arn:${var.partition}:s3:::${local.access_log_bucket}"
  trail_arn             = "arn:${var.partition}:cloudtrail:${var.region}:${var.management_account_id}:trail/${var.trail_name}"

  key_admin_actions = [
    "kms:CancelKeyDeletion",
    "kms:Create*",
    "kms:Delete*",
    "kms:Describe*",
    "kms:Disable*",
    "kms:Enable*",
    "kms:Get*",
    "kms:List*",
    "kms:Put*",
    "kms:Revoke*",
    "kms:RotateKeyOnDemand",
    "kms:ScheduleKeyDeletion",
    "kms:TagResource",
    "kms:UntagResource",
    "kms:Update*",
  ]

  # Who may change the bucket's own protections. Same people who administer
  # the key; nobody else, including other admins in this account.
  protection_admins = sort(var.key_admin_role_arns)

  key_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        # Administration only. No Encrypt/Decrypt here on purpose: an admin
        # of the key cannot read the logs it protects.
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = local.protection_admins }
        Action    = local.key_admin_actions
        Resource  = "*"
      },
      {
        Sid       = "CloudTrailEncrypt"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:GenerateDataKey*"
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceArn" = local.trail_arn }
          StringLike   = { "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:${var.partition}:cloudtrail:*:${var.management_account_id}:trail/*" }
        }
      },
      {
        Sid       = "CloudTrailDescribeKey"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:DescribeKey"
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "LogDeliveryEncrypt"
        Effect    = "Allow"
        Principal = { Service = ["config.amazonaws.com", "delivery.logs.amazonaws.com"] }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceOrgID" = var.organization_id } }
      },
      {
        # Readers decrypt only through S3 in the log region. A stolen role
        # credential cannot call kms:Decrypt directly on exported ciphertext.
        Sid       = "LogReadersDecryptViaS3"
        Effect    = "Allow"
        Principal = { AWS = [for a in sort(var.reader_account_ids) : "arn:${var.partition}:iam::${a}:root"] }
        Action    = ["kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = sort(var.reader_account_ids)
            "kms:ViaService"    = "s3.${var.region}.amazonaws.com"
          }
        }
      },
    ]
  }

  deny_insecure_transport = [
    {
      Sid       = "DenyNonTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    },
    {
      Sid       = "DenyTLSBelow12"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
      Condition = { NumericLessThan = { "s3:TlsVersion" = "1.2" } }
    },
  ]

  bucket_policy = {
    Version = "2012-10-17"
    Statement = concat(local.deny_insecure_transport, [
      {
        Sid       = "DenyProtectionChangesExceptAdmins"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "s3:DeleteBucketPolicy",
          "s3:PutBucketObjectLockConfiguration",
          "s3:PutBucketPolicy",
          "s3:PutBucketVersioning",
          "s3:PutEncryptionConfiguration",
          "s3:PutLifecycleConfiguration",
        ]
        Resource  = local.bucket_arn
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.protection_admins } }
      },
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource = [
          "${local.bucket_arn}/AWSLogs/${var.management_account_id}/*",
          "${local.bucket_arn}/AWSLogs/${var.organization_id}/*",
        ]
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
            "s3:x-amz-acl"  = "bucket-owner-full-control"
          }
        }
      },
      {
        Sid       = "LogDeliveryAclCheck"
        Effect    = "Allow"
        Principal = { Service = ["config.amazonaws.com", "delivery.logs.amazonaws.com"] }
        Action    = ["s3:GetBucketAcl", "s3:ListBucket"]
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "aws:SourceOrgID" = var.organization_id } }
      },
      {
        Sid       = "LogDeliveryWrite"
        Effect    = "Allow"
        Principal = { Service = ["config.amazonaws.com", "delivery.logs.amazonaws.com"] }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/AWSLogs/*"
        Condition = {
          StringEquals = {
            "aws:SourceOrgID" = var.organization_id
            "s3:x-amz-acl"    = "bucket-owner-full-control"
          }
        }
      },
    ])
  }

  access_log_bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyNonTLS"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.access_log_bucket_arn, "${local.access_log_bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "S3ServerAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.access_log_bucket_arn}/*"
        Condition = {
          ArnLike      = { "aws:SourceArn" = local.bucket_arn }
          StringEquals = { "aws:SourceAccount" = var.log_archive_account_id }
        }
      },
    ]
  }
}

# ---------------------------------------------------------------- KMS key

resource "aws_kms_key" "logs" {
  description             = "Org log archive: CloudTrail, flow logs, firewall logs, Config."
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy                  = jsonencode(local.key_policy)
  tags                    = var.tags
}

resource "aws_kms_alias" "logs" {
  name          = "alias/lz-log-archive"
  target_key_id = aws_kms_key.logs.key_id
}

# ---------------------------------------------------------------- log bucket

resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_144:Single-region design; cross-region replication of the archive is listed under README Limitations.
  #checkov:skip=CKV2_AWS_62:Log consumers (SIEM, Athena) read on a schedule; event notifications are left to whoever adds a consumer.
  bucket = var.bucket_name

  # Object Lock can only be turned on at creation, so it is set here even if
  # the retention rule below is ever relaxed.
  object_lock_enabled = true
  force_destroy       = false
  tags                = var.tags
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    default_retention {
      # COMPLIANCE: nobody, including the root user of this account, can
      # shorten retention or delete a locked version until it expires.
      mode = "COMPLIANCE"
      days = var.object_lock_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.logs]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.logs.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_logging" "logs" {
  bucket        = aws_s3_bucket.logs.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "s3-access/${var.bucket_name}/"
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "archive-then-expire"
    status = "Enabled"
    filter {}

    transition {
      days          = var.glacier_transition_days
      storage_class = "GLACIER"
    }

    expiration {
      days = var.expiration_days
    }

    noncurrent_version_transition {
      noncurrent_days = var.glacier_transition_days
      storage_class   = "GLACIER"
    }

    noncurrent_version_expiration {
      noncurrent_days = var.expiration_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.logs]
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode(local.bucket_policy)

  depends_on = [aws_s3_bucket_public_access_block.logs]
}

# ---------------------------------------------------------------- access log bucket

resource "aws_s3_bucket" "access_logs" {
  #checkov:skip=CKV_AWS_145:Server access logging only delivers to SSE-S3 target buckets, so this bucket cannot use the CMK.
  #checkov:skip=CKV_AWS_144:Single-region design; cross-region replication is listed under README Limitations.
  #checkov:skip=CKV2_AWS_62:Nothing consumes events from the access-log bucket; notifications would add cost without a reader.
  bucket        = local.access_log_bucket
  force_destroy = false
  tags          = var.tags
}

resource "aws_s3_bucket_ownership_controls" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Server access logging can only deliver to a bucket encrypted with SSE-S3,
# so this bucket cannot use the CMK.
resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    id     = "expire"
    status = "Enabled"
    filter {}

    expiration {
      days = var.access_log_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.access_logs]
}

resource "aws_s3_bucket_policy" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  policy = jsonencode(local.access_log_bucket_policy)

  depends_on = [aws_s3_bucket_public_access_block.access_logs]
}
