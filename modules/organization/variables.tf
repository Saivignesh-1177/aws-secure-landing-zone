variable "service_access_principals" {
  description = "Service principals granted trusted access to the organization. Each one is a service that can act across member accounts."
  type        = list(string)
  default = [
    "access-analyzer.amazonaws.com",
    "account.amazonaws.com",
    "cloudtrail.amazonaws.com",
    "config-multiaccountsetup.amazonaws.com",
    "config.amazonaws.com",
    "guardduty.amazonaws.com",
    "malware-protection.guardduty.amazonaws.com",
    "ram.amazonaws.com",
    "securityhub.amazonaws.com",
    "sso.amazonaws.com",
  ]

  validation {
    condition     = alltrue([for p in var.service_access_principals : endswith(p, ".amazonaws.com")])
    error_message = "Every service access principal must be an AWS service principal ending in .amazonaws.com."
  }
}

variable "tags" {
  description = "Tags applied to every OU."
  type        = map(string)
  default     = {}
}
