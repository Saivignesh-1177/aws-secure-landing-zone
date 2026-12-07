variable "name" {
  description = "Account name as shown in Organizations."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$", var.name))
    error_message = "Account name must be 3-50 characters of lowercase letters, digits and hyphens."
  }
}

variable "email" {
  description = "Root email for the account. Use a distribution list the security team can read, never a personal mailbox."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.email))
    error_message = "email must be a valid address."
  }
}

variable "parent_id" {
  description = "OU ID the account is placed in."
  type        = string

  validation {
    condition     = can(regex("^ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}$", var.parent_id)) || can(regex("^r-[0-9a-z]{4,32}$", var.parent_id))
    error_message = "parent_id must be an OU ID (ou-...) or a root ID (r-...)."
  }
}

variable "account_type" {
  description = "core, workload or sandbox. Used in tags and by automation that decides which baseline to apply."
  type        = string

  validation {
    condition     = contains(["core", "workload", "sandbox"], var.account_type)
    error_message = "account_type must be core, workload or sandbox."
  }
}

variable "owner" {
  description = "Owning team, recorded as a tag."
  type        = string
}

variable "role_name" {
  description = "Role Organizations creates in the new account, trusted by the management account."
  type        = string
  default     = "OrganizationAccountAccessRole"
}

variable "iam_user_access_to_billing" {
  description = "Whether IAM users in the account can see billing. Humans come in through Identity Center, so this stays DENY."
  type        = string
  default     = "DENY"

  validation {
    condition     = contains(["ALLOW", "DENY"], var.iam_user_access_to_billing)
    error_message = "iam_user_access_to_billing must be ALLOW or DENY."
  }
}

variable "close_on_deletion" {
  description = "Close the account when the resource is destroyed. Leave false."
  type        = bool
  default     = false
}

variable "security_contact" {
  description = "Security alternate contact. null skips it."
  type = object({
    name  = string
    title = string
    email = string
    phone = string
  })
  default = null
}

variable "tags" {
  description = "Extra tags for the account."
  type        = map(string)
  default     = {}
}
