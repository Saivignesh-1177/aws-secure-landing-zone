variable "bucket_name" {
  description = "Globally unique name for the log bucket. The access-log bucket is this name plus -access."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,53}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must be 3-55 characters (room for the -access suffix) of lowercase letters, digits, dots and hyphens."
  }
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "region" {
  description = "Region of the bucket and the org trail's home region."
  type        = string
}

variable "organization_id" {
  description = "Organization ID. Service principals writing logs must come from this org (aws:SourceOrgID)."
  type        = string

  validation {
    condition     = can(regex("^o-[a-z0-9]{10,32}$", var.organization_id))
    error_message = "organization_id must look like o-xxxxxxxxxx."
  }
}

variable "management_account_id" {
  description = "Account that owns the org trail."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id must be 12 digits."
  }
}

variable "log_archive_account_id" {
  description = "This account. Passed in rather than read from aws_caller_identity so the module plans offline."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.log_archive_account_id))
    error_message = "log_archive_account_id must be 12 digits."
  }
}

variable "trail_name" {
  description = "Name of the org trail. The trail ARN is built from it so the bucket and key policies can pin aws:SourceArn before the trail exists."
  type        = string
}

variable "key_admin_role_arns" {
  description = "Roles that administer the CMK and may change the bucket's protections. Must include the role Terraform runs as here, or the next apply locks itself out."
  type        = list(string)

  validation {
    condition     = length(var.key_admin_role_arns) > 0 && alltrue([for a in var.key_admin_role_arns : can(regex("^arn:[a-z-]+:iam::[0-9]{12}:role/", a))])
    error_message = "key_admin_role_arns must be a non-empty list of IAM role ARNs (no wildcards, no account roots)."
  }
}

variable "reader_account_ids" {
  description = "Accounts whose principals may decrypt logs through S3, typically the Security account."
  type        = list(string)

  validation {
    condition     = alltrue([for a in var.reader_account_ids : can(regex("^[0-9]{12}$", a))])
    error_message = "reader_account_ids must be 12-digit account IDs."
  }
}

variable "object_lock_days" {
  description = "Default COMPLIANCE retention. Cannot be shortened for objects already written."
  type        = number
  default     = 365

  validation {
    condition     = var.object_lock_days >= 365
    error_message = "object_lock_days must be at least 365. Shorter than a year misses most audit look-back windows."
  }
}

variable "glacier_transition_days" {
  description = "Days before objects move to S3 Glacier Flexible Retrieval."
  type        = number
  default     = 90
}

variable "expiration_days" {
  description = "Days before objects expire. Must be at or after the Object Lock period, or expiry silently fails on locked versions."
  type        = number
  default     = 2557

  validation {
    condition     = var.expiration_days >= var.object_lock_days && var.expiration_days > var.glacier_transition_days
    error_message = "expiration_days must be >= object_lock_days and > glacier_transition_days."
  }
}

variable "access_log_expiration_days" {
  description = "Retention for S3 server access logs."
  type        = number
  default     = 365
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
