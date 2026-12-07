# Run once, from the management account, with local state. Creates the S3
# bucket and DynamoDB table every other root module uses as its backend.
# After it exists, migrate this root's own state into it with
# `terraform init -migrate-state` so nothing lives on a laptop.

terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.76"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
}

variable "region" {
  description = "Region for the state bucket and lock table."
  type        = string
  default     = "us-east-1"
}

variable "account_id" {
  description = "Management account ID."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "state_admin_role_arns" {
  description = "Roles allowed to read and write state: the pipeline role and break-glass. State holds secrets in plain text, so keep this short."
  type        = list(string)
}

locals {
  bucket_name = "lz-tfstate-${var.account_id}-${var.region}"
  bucket_arn  = "arn:aws:s3:::${local.bucket_name}"

  key_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "StateAdminsOnly"
      Effect    = "Allow"
      Principal = { AWS = sort(var.state_admin_role_arns) }
      Action = [
        "kms:CancelKeyDeletion", "kms:Create*", "kms:Decrypt", "kms:Delete*", "kms:Describe*",
        "kms:Disable*", "kms:Enable*", "kms:Encrypt", "kms:GenerateDataKey*", "kms:Get*", "kms:List*",
        "kms:Put*", "kms:ReEncrypt*", "kms:Revoke*", "kms:ScheduleKeyDeletion", "kms:TagResource",
        "kms:UntagResource", "kms:Update*",
      ]
      Resource = "*"
    }]
  }

  bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyNonTLS"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "DenyEveryoneButStateAdmins"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = sort(var.state_admin_role_arns) } }
      },
    ]
  }
}

resource "aws_kms_key" "state" {
  description             = "Terraform state for the landing zone."
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = jsonencode(local.key_policy)
}

resource "aws_kms_alias" "state" {
  name          = "alias/lz-tfstate"
  target_key_id = aws_kms_key.state.key_id
}

resource "aws_s3_bucket" "state" {
  #checkov:skip=CKV_AWS_18:Bootstrap runs before any log bucket exists. Access to state is limited to two roles by the bucket policy; object-level logging of state reads is a known gap (README Limitations).
  #checkov:skip=CKV_AWS_144:State is small and versioned; a replica in a second region is an exercise, not part of the bootstrap.
  #checkov:skip=CKV2_AWS_62:No consumer for state-bucket events.
  bucket = local.bucket_name
}

# Old state versions are kept for 90 days, which covers any realistic
# "roll back the state file" window without keeping every version forever.
resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    id     = "noncurrent-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.state]
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Versioning is the undo button for a corrupted or deleted state file.
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode(local.bucket_policy)

  depends_on = [aws_s3_bucket_public_access_block.state]
}

resource "aws_dynamodb_table" "lock" {
  name         = "lz-tfstate-lock"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "LockID"

  attribute {
    name = "LockID"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.state.arn
  }

  deletion_protection_enabled = true
}

output "backend_config" {
  description = "Values for backend.hcl in the other root modules."
  value = {
    bucket         = aws_s3_bucket.state.id
    dynamodb_table = aws_dynamodb_table.lock.name
    region         = var.region
    kms_key_id     = aws_kms_alias.state.name
  }
}
