variable "trail_name" {
  description = "Org trail name. Must match the name given to modules/log-archive, which pins its policies to this ARN."
  type        = string
  default     = "lz-org-trail"
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "region" {
  description = "Home region of the trail."
  type        = string
}

variable "account_id" {
  description = "Management account ID."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "s3_bucket_name" {
  description = "Log Archive bucket."
  type        = string
}

variable "kms_key_arn" {
  description = "CMK in the Log Archive account that encrypts trail files."
  type        = string

  validation {
    condition     = can(regex("^arn:[a-z-]+:kms:[a-z0-9-]+:[0-9]{12}:key/", var.kms_key_arn))
    error_message = "kms_key_arn must be a KMS key ARN. Without a CMK the trail falls back to SSE-S3."
  }
}

variable "key_admin_role_arns" {
  description = "Roles that administer the CloudWatch Logs CMK in the management account."
  type        = list(string)
}

variable "cloudwatch_retention_days" {
  description = "Retention for the trail's CloudWatch copy. S3 is the system of record; this copy only feeds the alarms."
  type        = number
  default     = 365

  validation {
    condition     = contains([90, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.cloudwatch_retention_days)
    error_message = "cloudwatch_retention_days must be a CloudWatch Logs retention value of at least 90."
  }
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
