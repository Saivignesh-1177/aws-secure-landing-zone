variable "instance_arn" {
  description = "Identity Center instance ARN. Passed in rather than read with data.aws_ssoadmin_instances so the module plans offline."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "max_session_hours" {
  description = "Ceiling for any permission set session."
  type        = number
  default     = 8

  validation {
    condition     = var.max_session_hours >= 1 && var.max_session_hours <= 12
    error_message = "max_session_hours must be between 1 and 12 (the Identity Center maximum)."
  }
}

variable "permission_sets" {
  description = "Permission set name to definition."
  type = map(object({
    description          = string
    session_duration     = string
    managed_policy_arns  = optional(list(string), [])
    inline_policy        = optional(string)
    boundary_policy_name = optional(string)
    relay_state          = optional(string)
  }))

  validation {
    condition     = alltrue([for ps in values(var.permission_sets) : can(regex("^PT([1-9]|1[0-2])H([1-5][0-9]M)?$", ps.session_duration))])
    error_message = "session_duration must be ISO 8601 between PT1H and PT12H, e.g. PT4H or PT1H30M."
  }

  # Cross-variable validation needs Terraform 1.9+.
  validation {
    condition     = alltrue([for ps in values(var.permission_sets) : tonumber(regex("^PT(\\d+)H", ps.session_duration)[0]) <= var.max_session_hours])
    error_message = "A permission set exceeds max_session_hours."
  }

  validation {
    condition = alltrue([
      for ps in values(var.permission_sets) : ps.inline_policy == null ? true : !anytrue([
        for s in jsondecode(ps.inline_policy).Statement :
        s.Effect == "Allow" && contains(flatten([s.Action]), "*") && contains(flatten([try(s.Resource, [])]), "*")
      ])
    ])
    error_message = "Inline policies must not allow * on *. Use AdministratorAccess on a break-glass set instead, where the session cap applies."
  }
}

variable "assignments" {
  description = "Stable key to assignment: who gets which permission set in which account. principal_id is the Identity Store group or user ID."
  type = map(object({
    permission_set = string
    principal_type = string
    principal_id   = string
    account_id     = string
  }))
  default = {}

  validation {
    condition     = alltrue([for a in var.assignments : contains(["GROUP", "USER"], a.principal_type)])
    error_message = "principal_type must be GROUP or USER. Prefer GROUP."
  }

  validation {
    condition     = alltrue([for a in var.assignments : contains(keys(var.permission_sets), a.permission_set)])
    error_message = "Every assignment must reference a defined permission set."
  }
}

variable "tags" {
  description = "Tags for permission sets."
  type        = map(string)
  default     = {}
}
