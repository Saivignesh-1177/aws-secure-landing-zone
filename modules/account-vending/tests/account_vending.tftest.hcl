mock_provider "aws" {
  mock_resource "aws_organizations_account" {
    defaults = { id = "444444444444", arn = "arn:aws:organizations::111111111111:account/o-abcde12345/444444444444" }
  }
}

variables {
  name         = "workload-payments-prod"
  email        = "aws-payments-prod@example.com"
  parent_id    = "ou-ab12-11111111"
  account_type = "workload"
  owner        = "payments"
  security_contact = {
    name  = "Security Operations"
    title = "Security on-call"
    email = "security@example.com"
    phone = "+10000000000"
  }
}

run "account_defaults_are_safe" {
  command = apply

  assert {
    condition     = aws_organizations_account.this.close_on_deletion == false
    error_message = "Destroying the resource must not close the account."
  }

  assert {
    condition     = aws_organizations_account.this.iam_user_access_to_billing == "DENY"
    error_message = "IAM users must not see billing by default."
  }

  assert {
    condition     = aws_account_alternate_contact.security[0].alternate_contact_type == "SECURITY"
    error_message = "Security alternate contact must be set when provided."
  }

  assert {
    condition     = aws_organizations_account.this.tags["lz:account-type"] == "workload"
    error_message = "Account type tag drives baseline automation."
  }
}

run "bad_email_rejected" {
  command = plan

  variables {
    email = "not-an-email"
  }

  expect_failures = [var.email]
}

run "bad_parent_rejected" {
  command = plan

  variables {
    parent_id = "Workloads"
  }

  expect_failures = [var.parent_id]
}
