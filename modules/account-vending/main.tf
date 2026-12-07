# One member account, placed in an OU, with a security alternate contact so
# AWS abuse and security notices reach the security team and not whoever
# happened to own the root email.

resource "aws_organizations_account" "this" {
  name                       = var.name
  email                      = var.email
  parent_id                  = var.parent_id
  role_name                  = var.role_name
  iam_user_access_to_billing = var.iam_user_access_to_billing

  # Closing an account by accident is far worse than leaving one open, so a
  # destroy only removes it from the organization unless this is set.
  close_on_deletion = var.close_on_deletion

  tags = merge(var.tags, {
    "lz:account-type" = var.account_type
    "lz:owner"        = var.owner
  })

  lifecycle {
    # Neither value can be read back from the API after creation, so any
    # difference would show up as a permanent diff that forces replacement.
    ignore_changes = [role_name, iam_user_access_to_billing]
  }
}

resource "aws_account_alternate_contact" "security" {
  count = var.security_contact == null ? 0 : 1

  account_id             = aws_organizations_account.this.id
  alternate_contact_type = "SECURITY"
  name                   = var.security_contact.name
  title                  = var.security_contact.title
  email_address          = var.security_contact.email
  phone_number           = var.security_contact.phone
}
