variable "name_prefix" {
  description = "Prefix for policy names."
  type        = string
  default     = "lz"
}

variable "targets" {
  description = "Logical target name (for example root, Suspended, Workloads/Prod) to root, OU or account ID."
  type        = map(string)
}

variable "attachments" {
  description = "Policy name (baseline, region, data_protection, deny_all) to the list of logical target names from var.targets."
  type        = map(list(string))

  validation {
    condition     = alltrue([for k in keys(var.attachments) : contains(["baseline", "region", "data_protection", "deny_all"], k)])
    error_message = "attachments keys must be baseline, region, data_protection or deny_all."
  }

  validation {
    condition     = alltrue(flatten([for _, ts in var.attachments : [for t in ts : contains(keys(var.targets), t)]]))
    error_message = "Every attachment target must be a key of var.targets."
  }
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "allowed_regions" {
  description = "See modules/scp-documents. Validated here too so a caller gets the error at its own input."
  type        = list(string)
  default     = ["us-east-1", "us-west-2"]

  validation {
    condition     = length(var.allowed_regions) > 0
    error_message = "allowed_regions must not be empty: an empty allow-list denies every regional API in every account."
  }
}

variable "security_admin_principal_arns" {
  description = "See modules/scp-documents."
  type        = list(string)
  default = [
    "arn:aws:iam::*:role/LZ-BreakGlass",
    "arn:aws:iam::*:role/LZ-SecurityAutomation",
    "arn:aws:iam::*:role/OrganizationAccountAccessRole",
  ]
}

variable "region_exempt_principal_arns" {
  description = "See modules/scp-documents."
  type        = list(string)
  default     = ["arn:aws:iam::*:role/LZ-BreakGlass"]
}

variable "protected_role_name_patterns" {
  description = "See modules/scp-documents."
  type        = list(string)
  default     = ["LZ-*", "OrganizationAccountAccessRole"]
}

variable "require_s3_sse_header" {
  description = "See modules/scp-documents."
  type        = bool
  default     = true
}

variable "allowed_s3_sse_algorithms" {
  description = "See modules/scp-documents."
  type        = list(string)
  default     = ["aws:kms", "aws:kms:dsse"]
}

variable "imds_max_hop_limit" {
  description = "See modules/scp-documents."
  type        = number
  default     = 2
}

variable "tags" {
  description = "Tags for the policies."
  type        = map(string)
  default     = {}
}
