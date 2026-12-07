mock_provider "aws" {}

mock_provider "aws" {
  alias = "network"
}

variables {
  name                      = "shared-services"
  region                    = "us-east-1"
  cidr                      = "10.10.0.0/16"
  azs                       = ["us-east-1a", "us-east-1b"]
  organization_id           = "o-abcde12345"
  transit_gateway_id        = "tgw-0123456789abcdef0"
  spokes_route_table_id     = "tgw-rtb-0aaaaaaaaaaaaaaaa"
  inspection_route_table_id = "tgw-rtb-0bbbbbbbbbbbbbbbb"
  log_bucket_arn            = "arn:aws:s3:::lz-org-logs-222222222222-us-east-1"
}

run "only_way_out_is_the_tgw" {
  command = apply

  assert {
    condition     = aws_route.default_to_tgw.destination_cidr_block == "0.0.0.0/0" && aws_route.default_to_tgw.transit_gateway_id == var.transit_gateway_id
    error_message = "Default route must point at the TGW."
  }

  assert {
    condition     = aws_ec2_transit_gateway_route_table_association.this.transit_gateway_route_table_id == var.spokes_route_table_id
    error_message = "Spoke must associate with the spokes route table (which forces inspection)."
  }

  assert {
    condition     = aws_ec2_transit_gateway_route_table_propagation.this.transit_gateway_route_table_id == var.inspection_route_table_id
    error_message = "Spoke must propagate into the inspection route table only."
  }

  assert {
    condition     = alltrue([for s in aws_subnet.private : s.map_public_ip_on_launch == false])
    error_message = "Private subnets must not assign public IPs."
  }
}

run "endpoints_present_and_private" {
  command = apply

  assert {
    condition     = aws_vpc_endpoint.s3.vpc_endpoint_type == "Gateway"
    error_message = "S3 must use a gateway endpoint in the spoke (gateway endpoints are not reachable over TGW)."
  }

  assert {
    condition     = alltrue([for svc in ["sts", "ssm", "kms"] : contains(keys(aws_vpc_endpoint.interface), svc)])
    error_message = "STS, SSM and KMS interface endpoints are required."
  }

  assert {
    condition     = alltrue([for e in aws_vpc_endpoint.interface : e.private_dns_enabled])
    error_message = "Interface endpoints must use private DNS so SDKs pick them up without config."
  }

  assert {
    condition     = { for s in jsondecode(aws_vpc_endpoint.s3.policy).Statement : s.Sid => s }["OrgBucketsOnly"].Condition.StringEquals["aws:ResourceOrgID"] == "o-abcde12345"
    error_message = "S3 endpoint policy must restrict to buckets owned by the organization."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.endpoints_https.cidr_ipv4 == var.cidr && aws_vpc_security_group_ingress_rule.endpoints_https.from_port == 443
    error_message = "Endpoint SG must allow only HTTPS from the VPC."
  }

  assert {
    condition     = aws_flow_log.this.traffic_type == "ALL" && startswith(aws_flow_log.this.log_destination, var.log_bucket_arn)
    error_message = "Spoke flow logs must capture ALL traffic to the Log Archive."
  }
}

run "subnets_fit_inside_the_vpc" {
  command = apply

  assert {
    condition     = aws_subnet.private["us-east-1a"].cidr_block == "10.10.0.0/18" && aws_subnet.tgw["us-east-1a"].cidr_block == "10.10.192.0/28"
    error_message = "Subnet layout changed; update the README if this is intended."
  }
}
