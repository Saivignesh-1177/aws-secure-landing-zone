output "transit_gateway_id" {
  description = "Transit Gateway ID."
  value       = aws_ec2_transit_gateway.this.id
}

output "spokes_route_table_id" {
  description = "TGW route table that spoke attachments associate with."
  value       = aws_ec2_transit_gateway_route_table.spokes.id
}

output "inspection_route_table_id" {
  description = "TGW route table that spoke attachments propagate into."
  value       = aws_ec2_transit_gateway_route_table.inspection.id
}

output "firewall_arn" {
  description = "Network Firewall ARN."
  value       = aws_networkfirewall_firewall.this.arn
}

output "firewall_endpoints" {
  description = "AZ to firewall endpoint ID."
  value       = local.firewall_endpoints
}

output "nat_gateway_ids" {
  description = "AZ to NAT gateway ID."
  value       = { for az, n in aws_nat_gateway.this : az => n.id }
}
