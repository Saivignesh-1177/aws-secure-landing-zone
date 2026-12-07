# Creates the SCPs from modules/scp-documents and attaches them to targets.
# Runs in the management account (SCPs never apply to the management account
# itself, which is one reason nothing else runs there).
#
# Attachments are keyed by logical target names (root, Suspended, ...) and not
# by IDs, because IDs are unknown until the OUs exist and for_each keys must be
# known at plan time.

module "documents" {
  source = "../scp-documents"

  partition                     = var.partition
  allowed_regions               = var.allowed_regions
  security_admin_principal_arns = var.security_admin_principal_arns
  region_exempt_principal_arns  = var.region_exempt_principal_arns
  protected_role_name_patterns  = var.protected_role_name_patterns
  require_s3_sse_header         = var.require_s3_sse_header
  allowed_s3_sse_algorithms     = var.allowed_s3_sse_algorithms
  imds_max_hop_limit            = var.imds_max_hop_limit
}

locals {
  # AWS limits: 5,120 characters per SCP, 5 SCPs attached directly per target.
  # FullAWSAccess is attached by default and occupies one of the 5 slots.
  max_policy_chars        = 5120
  max_custom_per_target   = 4
  policy_attachment_pairs = flatten([for policy, targets in var.attachments : [for t in targets : { policy = policy, target = t }]])
  attachments             = { for p in local.policy_attachment_pairs : "${p.policy}:${p.target}" => p }

  policies_per_target = {
    for t in distinct([for p in local.policy_attachment_pairs : p.target]) :
    t => [for p in local.policy_attachment_pairs : p.policy if p.target == t]
  }
}

resource "aws_organizations_policy" "this" {
  for_each = module.documents.documents

  name        = "${var.name_prefix}-${replace(each.key, "_", "-")}"
  description = module.documents.descriptions[each.key]
  type        = "SERVICE_CONTROL_POLICY"
  content     = each.value
  tags        = var.tags

  lifecycle {
    precondition {
      condition     = length(each.value) <= local.max_policy_chars
      error_message = "SCP ${each.key} is ${length(each.value)} characters; the limit is ${local.max_policy_chars}."
    }
  }
}

resource "aws_organizations_policy_attachment" "this" {
  for_each = local.attachments

  policy_id = aws_organizations_policy.this[each.value.policy].id
  target_id = var.targets[each.value.target]

  lifecycle {
    precondition {
      condition     = length(local.policies_per_target[each.value.target]) <= local.max_custom_per_target
      error_message = "Target ${each.value.target} would get ${length(local.policies_per_target[each.value.target])} custom SCPs; with FullAWSAccess the AWS limit of 5 allows ${local.max_custom_per_target}."
    }
  }
}
