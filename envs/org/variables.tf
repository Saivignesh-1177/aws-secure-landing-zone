variable "home_region" {
  description = "Region for the org trail, Identity Center, Security Hub aggregation and the hub network."
  type        = string
  default     = "us-east-1"
}

variable "allowed_regions" {
  description = "Regions allowed by the region SCP. Must include home_region."
  type        = list(string)
  default     = ["us-east-1", "us-west-2"]

  validation {
    condition     = contains(var.allowed_regions, var.home_region)
    error_message = "allowed_regions must include home_region, or the SCP blocks the landing zone's own home region."
  }
}

variable "management_account_id" {
  description = "Management account ID."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id must be 12 digits."
  }
}

variable "core_account_ids" {
  description = "IDs of the core accounts. On the very first run these accounts do not exist yet; see the bootstrap order in the README."
  type = object({
    security    = string
    log_archive = string
    network     = string
  })

  validation {
    condition     = alltrue([for id in values(var.core_account_ids) : can(regex("^[0-9]{12}$", id))])
    error_message = "core_account_ids values must be 12 digits."
  }

  validation {
    condition     = length(distinct(values(var.core_account_ids))) == 3
    error_message = "Security, Log Archive and Network must be three different accounts."
  }
}

variable "core_account_emails" {
  description = "Root email for each core account."
  type = object({
    security    = string
    log_archive = string
    network     = string
  })
}

variable "workload_accounts" {
  description = "Workload and sandbox accounts to vend. ou is a key of the organization module's ou_ids output."
  type = map(object({
    email        = string
    ou           = string
    owner        = string
    account_type = optional(string, "workload")
  }))
  default = {}

  validation {
    condition     = alltrue([for a in values(var.workload_accounts) : contains(["Workloads/Prod", "Workloads/NonProd", "Sandbox", "Suspended"], a.ou)])
    error_message = "Workload accounts go in Workloads/Prod, Workloads/NonProd, Sandbox or Suspended."
  }
}

variable "security_contact" {
  description = "Security alternate contact for every vended account."
  type = object({
    name  = string
    title = string
    email = string
    phone = string
  })
}

variable "member_deploy_role_name" {
  description = "Role Terraform assumes in member accounts."
  type        = string
  default     = "OrganizationAccountAccessRole"
}

variable "management_deploy_role_arn" {
  description = "Role the pipeline uses in the management account. Administers the management-account CMKs."
  type        = string
}

variable "log_bucket_name" {
  description = "Globally unique Log Archive bucket name."
  type        = string
}

variable "identity_center_instance_arn" {
  description = "Identity Center instance ARN (enable Identity Center in the console first; there is no API to create the instance)."
  type        = string
}

variable "identity_center_groups" {
  description = "Identity Store group IDs for each role."
  type = object({
    break_glass_admins  = string
    security_auditors   = string
    incident_responders = string
    platform_engineers  = string
    developers          = string
  })
}

variable "break_glass_trusted_arns" {
  description = "Sealed IAM users in the management account allowed to assume LZ-BreakGlass."
  type        = list(string)
}

variable "alert_emails" {
  description = "Security on-call addresses for the alert topic."
  type        = list(string)
  default     = []
}

variable "network" {
  description = "Hub network settings."
  type = object({
    azs                    = list(string)
    inspection_cidr        = optional(string, "100.64.0.0/20")
    spoke_supernet         = optional(string, "10.0.0.0/8")
    shared_services_cidr   = optional(string, "10.10.0.0/16")
    allowed_egress_domains = optional(list(string))
    blocked_domains        = optional(list(string), [])
    blocked_cidrs          = optional(list(string), [])
  })
}
