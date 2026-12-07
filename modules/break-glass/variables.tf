variable "organization_id" {
  description = "Organization ID; responders must come from inside it."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "break_glass_role_name" {
  description = "Name of the break-glass role. The LZ- prefix puts it under the protect-security-roles SCP."
  type        = string
  default     = "LZ-BreakGlass"

  validation {
    condition     = startswith(var.break_glass_role_name, "LZ-")
    error_message = "break_glass_role_name must start with LZ- so the SCP protects it."
  }
}

variable "incident_response_role_name" {
  description = "Name of the incident response role."
  type        = string
  default     = "LZ-IncidentResponse"

  validation {
    condition     = startswith(var.incident_response_role_name, "LZ-")
    error_message = "incident_response_role_name must start with LZ- so the SCP protects it."
  }
}

variable "break_glass_trusted_arns" {
  description = "Exact IAM user or role ARNs (no wildcards, no account roots) allowed to assume break-glass."
  type        = list(string)

  validation {
    condition = length(var.break_glass_trusted_arns) > 0 && alltrue([
      for a in var.break_glass_trusted_arns :
      can(regex("^arn:[a-z-]+:iam::[0-9]{12}:(user|role)/[A-Za-z0-9+=,.@_/-]+$", a)) && !strcontains(a, "*")
    ])
    error_message = "break_glass_trusted_arns must be exact IAM user or role ARNs. Account roots and wildcards would let any admin in that account become break-glass."
  }
}

variable "incident_response_account_id" {
  description = "Security account, where responders sign in."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.incident_response_account_id))
    error_message = "incident_response_account_id must be 12 digits."
  }
}

variable "incident_response_principal_patterns" {
  description = "aws:PrincipalArn patterns, inside the Security account, allowed to assume the IR role."
  type        = list(string)
  default     = ["arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_IncidentResponder_*"]

  validation {
    condition     = length(var.incident_response_principal_patterns) > 0 && alltrue([for p in var.incident_response_principal_patterns : p != "*" && startswith(p, "arn:")])
    error_message = "incident_response_principal_patterns must be ARN patterns, not a bare *."
  }
}

variable "break_glass_session_seconds" {
  description = "Max session length for break-glass. One hour forces a fresh MFA assume for long incidents, which leaves a trail."
  type        = number
  default     = 3600

  validation {
    condition     = var.break_glass_session_seconds >= 900 && var.break_glass_session_seconds <= 3600
    error_message = "break_glass_session_seconds must be between 900 and 3600."
  }
}

variable "mfa_max_age_seconds" {
  description = "How old the MFA authentication may be when break-glass is assumed."
  type        = number
  default     = 900
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
