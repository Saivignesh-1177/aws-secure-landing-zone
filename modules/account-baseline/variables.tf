variable "account_id" {
  description = "Account being baselined."
  type        = string
}

variable "organization_id" {
  description = "Organization ID."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "break_glass_trusted_arns" {
  description = "Sealed principals in the management account allowed to assume break-glass."
  type        = list(string)
}

variable "incident_response_account_id" {
  description = "Security account, where responders sign in."
  type        = string
}

variable "enable_config_recorder" {
  description = "Create the Config recorder. Off if Control Tower or a StackSet already manages it."
  type        = bool
  default     = true
}

variable "config_recording_frequency" {
  description = "CONTINUOUS or DAILY."
  type        = string
  default     = "CONTINUOUS"
}

variable "log_bucket_name" {
  description = "Log Archive bucket for Config delivery."
  type        = string
}

variable "log_kms_key_arn" {
  description = "Log Archive CMK."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
