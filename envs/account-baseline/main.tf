# Applied once per workload account by the account pipeline, after the
# account is vended in envs/org. One state file per account:
#   terraform init -backend-config=backend.hcl -backend-config="key=accounts/<name>/terraform.tfstate"

terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.76"
    }
  }

  backend "s3" {}
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]

  assume_role {
    role_arn     = "arn:aws:iam::${var.account_id}:role/${var.deploy_role_name}"
    session_name = "lz-account-baseline"
  }
}

variable "region" {
  description = "Home region."
  type        = string
  default     = "us-east-1"
}

variable "account_id" {
  description = "Workload account being baselined."
  type        = string
}

variable "deploy_role_name" {
  description = "Role assumed in the account."
  type        = string
  default     = "OrganizationAccountAccessRole"
}

variable "organization_id" {
  description = "Organization ID."
  type        = string
}

variable "security_account_id" {
  description = "Security account (incident responders)."
  type        = string
}

variable "break_glass_trusted_arns" {
  description = "Sealed break-glass principals in the management account."
  type        = list(string)
}

variable "log_bucket_name" {
  description = "Log Archive bucket."
  type        = string
}

variable "log_kms_key_arn" {
  description = "Log Archive CMK."
  type        = string
}

variable "config_recording_frequency" {
  description = "CONTINUOUS for prod, DAILY is acceptable for sandboxes."
  type        = string
  default     = "CONTINUOUS"
}

module "baseline" {
  source = "../../modules/account-baseline"

  account_id                   = var.account_id
  organization_id              = var.organization_id
  break_glass_trusted_arns     = var.break_glass_trusted_arns
  incident_response_account_id = var.security_account_id
  log_bucket_name              = var.log_bucket_name
  log_kms_key_arn              = var.log_kms_key_arn
  config_recording_frequency   = var.config_recording_frequency
}

output "boundary_policy_arn" {
  description = "Developer boundary in this account."
  value       = module.baseline.boundary_policy_arn
}
