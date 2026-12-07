output "recorder_name" {
  description = "Config recorder name."
  value       = aws_config_configuration_recorder.this.name
}

output "policy_documents" {
  description = "Rendered policies, for cross-module assertions."
  value       = { "config-recorder/trust" = jsonencode(local.assume) }
}
