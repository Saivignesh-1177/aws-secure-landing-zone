variable "partition" {
  description = "AWS partition used in ARNs."
  type        = string
  default     = "aws"
}

variable "allowed_regions" {
  description = "Regions where regional APIs may be called. Keep the home region of Identity Center and the org trail in this list."
  type        = list(string)
  default     = ["us-east-1", "us-west-2"]

  validation {
    condition     = length(var.allowed_regions) > 0 && alltrue([for r in var.allowed_regions : can(regex("^[a-z]{2}(-gov)?-[a-z]+-[0-9]$", r))])
    error_message = "allowed_regions must be a non-empty list of region codes such as us-east-1."
  }
}

variable "global_service_actions" {
  description = "Actions exempt from the region deny because the service is global or is always served from us-east-1."
  type        = list(string)
  default = [
    "account:*",
    "aws-portal:*",
    "budgets:*",
    "ce:*",
    "cloudfront:*",
    "cur:*",
    "globalaccelerator:*",
    "health:*",
    "iam:*",
    "organizations:*",
    "pricing:*",
    "route53:*",
    "route53domains:*",
    "s3:GetAccountPublicAccessBlock",
    "s3:ListAllMyBuckets",
    "shield:*",
    "sso:*",
    "sts:*",
    "support:*",
    "trustedadvisor:*",
    "waf:*",
    "wafv2:*",
  ]
}

variable "security_admin_principal_arns" {
  description = "Principals allowed to change security tooling and protected roles. Wildcards in account ID are expected."
  type        = list(string)
  default = [
    "arn:aws:iam::*:role/LZ-BreakGlass",
    "arn:aws:iam::*:role/LZ-SecurityAutomation",
    "arn:aws:iam::*:role/OrganizationAccountAccessRole",
  ]

  validation {
    condition     = length(var.security_admin_principal_arns) > 0 && alltrue([for a in var.security_admin_principal_arns : startswith(a, "arn:")])
    error_message = "security_admin_principal_arns must be a non-empty list of ARNs or ARN patterns."
  }
}

variable "region_exempt_principal_arns" {
  description = "Principals exempt from the region allow-list. Break-glass only: an incident in another region still needs a responder."
  type        = list(string)
  default     = ["arn:aws:iam::*:role/LZ-BreakGlass"]
}

variable "protected_role_name_patterns" {
  description = "Role name patterns that only security admins may modify."
  type        = list(string)
  default     = ["LZ-*", "OrganizationAccountAccessRole"]
}

variable "require_s3_sse_header" {
  description = "Deny s3:PutObject with no x-amz-server-side-encryption header. Strict, and the statement most likely to break existing tooling. See README."
  type        = bool
  default     = true
}

variable "allowed_s3_sse_algorithms" {
  description = "Values of x-amz-server-side-encryption that are accepted when the header is present."
  type        = list(string)
  default     = ["aws:kms", "aws:kms:dsse"]

  validation {
    condition     = length(var.allowed_s3_sse_algorithms) > 0 && alltrue([for a in var.allowed_s3_sse_algorithms : contains(["AES256", "aws:kms", "aws:kms:dsse"], a)])
    error_message = "allowed_s3_sse_algorithms may only contain AES256, aws:kms and aws:kms:dsse."
  }
}

variable "imds_max_hop_limit" {
  description = "Highest IMDS PUT response hop limit allowed at launch. 2 lets containers on the host reach IMDSv2; 1 blocks them."
  type        = number
  default     = 2

  validation {
    condition     = var.imds_max_hop_limit >= 1 && var.imds_max_hop_limit <= 64
    error_message = "imds_max_hop_limit must be between 1 and 64."
  }
}
