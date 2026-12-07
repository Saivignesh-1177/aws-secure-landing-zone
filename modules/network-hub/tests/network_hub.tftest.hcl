mock_provider "aws" {
  # Network Firewall reports one endpoint per AZ after creation. The mock
  # returns the same shape so the per-AZ routes can be checked.
  mock_resource "aws_networkfirewall_firewall" {
    defaults = {
      arn = "arn:aws:network-firewall:us-east-1:555555555555:firewall/lz-hub-firewall"
      firewall_status = [{
        sync_states = [
          { availability_zone = "us-east-1a", attachment = [{ endpoint_id = "vpce-0aaaaaaaaaaaaaaaa", subnet_id = "subnet-0aaaaaaaaaaaaaaaa" }] },
          { availability_zone = "us-east-1b", attachment = [{ endpoint_id = "vpce-0bbbbbbbbbbbbbbbb", subnet_id = "subnet-0bbbbbbbbbbbbbbbb" }] },
        ]
      }]
    }
  }
  mock_resource "aws_networkfirewall_rule_group" {
    defaults = { arn = "arn:aws:network-firewall:us-east-1:555555555555:stateful-rulegroup/mock" }
  }
  mock_resource "aws_networkfirewall_firewall_policy" {
    defaults = { arn = "arn:aws:network-firewall:us-east-1:555555555555:firewall-policy/lz-hub-policy" }
  }
  mock_resource "aws_ec2_transit_gateway" {
    defaults = { arn = "arn:aws:ec2:us-east-1:555555555555:transit-gateway/tgw-0123456789abcdef0", id = "tgw-0123456789abcdef0" }
  }
  mock_resource "aws_ram_resource_share" {
    defaults = { arn = "arn:aws:ram:us-east-1:555555555555:resource-share/11111111-2222-3333-4444-555555555555" }
  }
}

variables {
  log_bucket_name  = "lz-org-logs-222222222222-us-east-1"
  log_bucket_arn   = "arn:aws:s3:::lz-org-logs-222222222222-us-east-1"
  organization_arn = "arn:aws:organizations::111111111111:organization/o-abcde12345"
  blocked_domains  = [".evil.example"]
  blocked_cidrs    = ["203.0.113.0/24"]
}

run "firewall_drops_unmatched_egress" {
  command = apply

  assert {
    condition     = contains(one(aws_networkfirewall_firewall_policy.this.firewall_policy).stateful_default_actions, "aws:drop_established")
    error_message = "Unmatched established traffic must be dropped by default."
  }

  assert {
    condition     = one(one(aws_networkfirewall_firewall_policy.this.firewall_policy).stateful_engine_options).rule_order == "STRICT_ORDER"
    error_message = "Firewall must evaluate rule groups in strict order."
  }

  assert {
    condition     = one(aws_networkfirewall_firewall_policy.this.firewall_policy).stateless_default_actions == toset(["aws:forward_to_sfe"])
    error_message = "Stateless engine must hand everything to the stateful engine."
  }

  assert {
    condition     = one(one(one(aws_networkfirewall_rule_group.egress_allowlist.rule_group).rules_source).rules_source_list).generated_rules_type == "ALLOWLIST"
    error_message = "Egress rule group must be an allow-list."
  }

  assert {
    condition     = one(one(one(aws_networkfirewall_rule_group.blocked_domains[0].rule_group).rules_source).rules_source_list).generated_rules_type == "DENYLIST"
    error_message = "Known-bad domain group must be a deny-list."
  }

  assert {
    condition     = one(one(one(aws_networkfirewall_rule_group.blocked_ips[0].rule_group).rules_source).stateful_rule).action == "DROP"
    error_message = "Known-bad IPs must be dropped."
  }

  assert {
    # 100 = blocked domains, 200 = blocked IPs, 400 = allow-list. Lower runs first.
    condition     = toset([for r in one(aws_networkfirewall_firewall_policy.this.firewall_policy).stateful_rule_group_reference : r.priority]) == toset([100, 200, 400])
    error_message = "Deny groups must be evaluated before the allow-list (lower priority number first)."
  }

  assert {
    condition     = aws_networkfirewall_firewall.this.delete_protection && aws_networkfirewall_firewall.this.firewall_policy_change_protection && aws_networkfirewall_firewall.this.subnet_change_protection
    error_message = "Firewall must have delete, policy-change and subnet-change protection."
  }

  assert {
    condition     = length(aws_networkfirewall_rule_group.east_west) == 0
    error_message = "No east-west pass rules unless asked for; spoke-to-spoke is denied by default."
  }
}

run "routing_is_symmetric_per_az" {
  command = apply

  assert {
    condition     = aws_route.tgw_to_firewall["us-east-1a"].vpc_endpoint_id == "vpce-0aaaaaaaaaaaaaaaa" && aws_route.tgw_to_firewall["us-east-1b"].vpc_endpoint_id == "vpce-0bbbbbbbbbbbbbbbb"
    error_message = "TGW subnets must route to the firewall endpoint in their own AZ."
  }

  assert {
    condition     = aws_route.public_to_spokes_via_firewall["us-east-1a"].vpc_endpoint_id == "vpce-0aaaaaaaaaaaaaaaa"
    error_message = "Return traffic must go back through the same AZ's firewall endpoint."
  }

  assert {
    condition     = length(aws_nat_gateway.this) == 2
    error_message = "One NAT gateway per AZ."
  }

  assert {
    condition     = aws_ec2_transit_gateway_vpc_attachment.inspection.appliance_mode_support == "enable"
    error_message = "Appliance mode must be on for the inspection attachment."
  }

  assert {
    condition     = aws_ec2_transit_gateway.this.default_route_table_association == "disable" && aws_ec2_transit_gateway.this.default_route_table_propagation == "disable"
    error_message = "TGW default route table must be off; every attachment is placed explicitly."
  }

  assert {
    condition     = aws_ec2_transit_gateway.this.auto_accept_shared_attachments == "disable"
    error_message = "Shared attachments must not be auto-accepted."
  }

  assert {
    condition     = aws_ec2_transit_gateway_route.spokes_default.destination_cidr_block == "0.0.0.0/0" && aws_ec2_transit_gateway_route.spokes_default.transit_gateway_attachment_id == aws_ec2_transit_gateway_vpc_attachment.inspection.id
    error_message = "Spokes route table must send everything to inspection."
  }

  assert {
    condition     = aws_ram_resource_share.tgw[0].allow_external_principals == false
    error_message = "TGW share must stay inside the organization."
  }
}

run "logs_go_to_the_archive" {
  command = apply

  assert {
    condition     = aws_flow_log.inspection.traffic_type == "ALL" && aws_flow_log.inspection.log_destination_type == "s3"
    error_message = "Inspection VPC must log ALL traffic to S3."
  }

  assert {
    condition     = startswith(aws_flow_log.inspection.log_destination, var.log_bucket_arn)
    error_message = "Flow logs must go to the Log Archive bucket."
  }

  assert {
    condition = toset([
      for c in one(aws_networkfirewall_logging_configuration.this.logging_configuration).log_destination_config : c.log_type
    ]) == toset(["ALERT", "FLOW"])
    error_message = "Firewall must log both ALERT and FLOW."
  }
}

run "single_az_rejected" {
  command = plan

  variables {
    azs = ["us-east-1a"]
  }

  expect_failures = [var.azs]
}

run "wildcard_domain_rejected" {
  command = plan

  variables {
    allowed_egress_domains = ["*.example.com"]
  }

  expect_failures = [var.allowed_egress_domains]
}
