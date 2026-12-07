variable "security_account_id" {
  description = "Delegated administrator for GuardDuty, Security Hub, Config and Access Analyzer."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.security_account_id))
    error_message = "security_account_id must be 12 digits."
  }
}

variable "organization_root_id" {
  description = "Root ID the Security Hub configuration policy is associated with."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "home_region" {
  description = "Region where Security Hub aggregates findings."
  type        = string
}

variable "linked_regions" {
  description = "Other allowed regions whose Security Hub findings are aggregated into the home region."
  type        = list(string)
  default     = ["us-west-2"]

  validation {
    condition     = length(var.linked_regions) > 0
    error_message = "linked_regions must name at least one region. With one region only, drop the aggregator rather than pass an empty list."
  }
}

variable "cis_version" {
  description = "CIS AWS Foundations Benchmark version enabled in Security Hub."
  type        = string
  default     = "3.0.0"

  validation {
    condition     = contains(["1.4.0", "3.0.0"], var.cis_version)
    error_message = "cis_version must be a version Security Hub publishes as a standard ARN (1.4.0 or 3.0.0)."
  }
}

variable "guardduty_features" {
  description = "GuardDuty feature name to auto-enable mode (ALL, NEW, NONE) for org members, also applied to the admin's own detector."
  type        = map(string)
  default = {
    S3_DATA_EVENTS         = "ALL"
    EKS_AUDIT_LOGS         = "ALL"
    EBS_MALWARE_PROTECTION = "ALL"
    RDS_LOGIN_EVENTS       = "ALL"
  }

  validation {
    condition     = alltrue([for v in values(var.guardduty_features) : contains(["ALL", "NEW", "NONE"], v)])
    error_message = "guardduty_features values must be ALL, NEW or NONE."
  }
}

variable "disabled_security_hub_controls" {
  description = "Security Hub control IDs turned off org-wide. Each entry should have a reason in the README exceptions table."
  type        = list(string)
  default     = []
}

variable "conformance_excluded_accounts" {
  description = "Accounts excluded from the conformance pack (for example a sandbox being torn down)."
  type        = list(string)
  default     = []
}

variable "enable_unused_access_analyzer" {
  description = "Turn on the paid unused-access analyzer."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
