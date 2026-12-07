output "vpc_id" {
  description = "VPC ID."
  value       = aws_vpc.this.id
}

output "private_subnet_ids" {
  description = "AZ to private subnet ID."
  value       = { for az, s in aws_subnet.private : az => s.id }
}

output "attachment_id" {
  description = "TGW attachment ID."
  value       = aws_ec2_transit_gateway_vpc_attachment.this.id
}

output "policy_documents" {
  description = "Rendered policies, for cross-module assertions."
  value       = { "spoke-vpc/${var.name}/s3-endpoint" = jsonencode(local.s3_endpoint_policy) }
}
