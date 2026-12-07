variable "log_group_name" {
  description = "CloudWatch Logs group that receives the org trail."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "region" {
  description = "Region of the log group."
  type        = string
}

variable "account_id" {
  description = "Account holding the log group."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "break_glass_role_name" {
  description = "Break-glass role name to watch for."
  type        = string
  default     = "LZ-BreakGlass"
}

variable "key_admin_role_arns" {
  description = "Roles that administer the SNS CMK."
  type        = list(string)
}

variable "alert_emails" {
  description = "Addresses subscribed to the topic. Each has to confirm the subscription by email; Terraform cannot."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
