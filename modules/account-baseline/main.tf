# What every member account gets, whatever OU it lands in: the developer
# permission boundary (Identity Center refers to it by name), the break-glass
# and incident-response roles, and an AWS Config recorder.

module "permission_boundary" {
  source = "../permission-boundary"

  account_id = var.account_id
  partition  = var.partition
  tags       = var.tags
}

module "break_glass" {
  source = "../break-glass"

  organization_id              = var.organization_id
  partition                    = var.partition
  break_glass_trusted_arns     = var.break_glass_trusted_arns
  incident_response_account_id = var.incident_response_account_id
  tags                         = var.tags
}

module "config_recorder" {
  source = "../config-recorder"
  count  = var.enable_config_recorder ? 1 : 0

  account_id           = var.account_id
  partition            = var.partition
  delivery_bucket_name = var.log_bucket_name
  delivery_kms_key_arn = var.log_kms_key_arn
  recording_frequency  = var.config_recording_frequency
  tags                 = var.tags
}
