output "documents" {
  description = "Policy name to minified JSON. jsonencode output has no whitespace, which matters because whitespace counts toward the 5,120 character SCP limit."
  value       = { for k, d in local.documents : k => jsonencode(d) }
}

output "descriptions" {
  description = "Policy name to description."
  value       = local.descriptions
}

output "sizes" {
  description = "Policy name to character count, for the 5,120 limit."
  value       = { for k, d in local.documents : k => length(jsonencode(d)) }
}
