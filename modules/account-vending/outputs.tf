output "account_id" {
  description = "New account ID."
  value       = aws_organizations_account.this.id
}

output "account_arn" {
  description = "New account ARN."
  value       = aws_organizations_account.this.arn
}

output "access_role_arn" {
  description = "ARN of the role Organizations created, for the first bootstrap run only."
  value       = "arn:aws:iam::${aws_organizations_account.this.id}:role/${var.role_name}"
}
