# IAM Identity Center permission sets and account assignments.
#
# Session length is part of the access decision, not a usability setting:
# the more powerful the set, the shorter the session. Validation in
# variables.tf enforces the ceiling; a precondition below enforces that any
# set carrying AdministratorAccess is capped at one hour.

locals {
  admin_policy_arn = "arn:${var.partition}:iam::aws:policy/AdministratorAccess"

  managed_attachments = {
    for pair in flatten([
      for ps_name, ps in var.permission_sets : [
        for arn in ps.managed_policy_arns : { key = "${ps_name}|${arn}", ps = ps_name, arn = arn }
      ]
    ]) : pair.key => pair
  }

  inline_policies = { for k, ps in var.permission_sets : k => ps.inline_policy if ps.inline_policy != null }
  boundaries      = { for k, ps in var.permission_sets : k => ps.boundary_policy_name if ps.boundary_policy_name != null }

  # ISO 8601 PTnH or PTnHmM, converted to minutes for comparisons.
  session_minutes = {
    for k, ps in var.permission_sets : k => (
      tonumber(regex("^PT(\\d+)H", ps.session_duration)[0]) * 60 +
      try(tonumber(regex("H(\\d+)M$", ps.session_duration)[0]), 0)
    )
  }
}

resource "aws_ssoadmin_permission_set" "this" {
  for_each = var.permission_sets

  instance_arn     = var.instance_arn
  name             = each.key
  description      = each.value.description
  session_duration = each.value.session_duration
  relay_state      = each.value.relay_state
  tags             = var.tags

  lifecycle {
    precondition {
      condition     = !contains(each.value.managed_policy_arns, local.admin_policy_arn) || local.session_minutes[each.key] <= 60
      error_message = "Permission set ${each.key} carries AdministratorAccess, so its session must be one hour or less."
    }
  }
}

resource "aws_ssoadmin_managed_policy_attachment" "this" {
  for_each = local.managed_attachments

  instance_arn       = var.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.this[each.value.ps].arn
  managed_policy_arn = each.value.arn
}

resource "aws_ssoadmin_permission_set_inline_policy" "this" {
  for_each = local.inline_policies

  instance_arn       = var.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.this[each.key].arn
  inline_policy      = each.value
}

resource "aws_ssoadmin_permissions_boundary_attachment" "this" {
  for_each = local.boundaries

  instance_arn       = var.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.this[each.key].arn

  permissions_boundary {
    customer_managed_policy_reference {
      name = each.value
      path = "/"
    }
  }
}

resource "aws_ssoadmin_account_assignment" "this" {
  # Keys come from the caller so they are known at plan time even when the
  # account ID is not (an account vended in the same apply).
  for_each = var.assignments

  instance_arn       = var.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.this[each.value.permission_set].arn
  principal_type     = each.value.principal_type
  principal_id       = each.value.principal_id
  target_type        = "AWS_ACCOUNT"
  target_id          = each.value.account_id
}
