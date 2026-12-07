output "guardduty_detector_id" {
  description = "Detector ID in the Security account."
  value       = aws_guardduty_detector.this.id
}

output "guardduty_auto_enable" {
  description = "Org auto-enable setting for GuardDuty."
  value       = aws_guardduty_organization_configuration.this.auto_enable_organization_members
}

output "enabled_standard_arns" {
  description = "Security Hub standards in the central configuration policy."
  value       = values(local.standards)
}

output "access_analyzer_type" {
  description = "Analyzer type (ORGANIZATION means zone of trust is the whole org)."
  value       = aws_accessanalyzer_analyzer.org.type
}

output "conformance_pack_rules" {
  description = "Config rule identifiers in the org conformance pack."
  value       = values(local.conformance_rules)
}

output "policy_documents" {
  description = "Rendered policies, for cross-module assertions."
  value = {
    "security-tooling/config-aggregator-trust" = jsonencode(local.aggregator_assume)
  }
}
