# Hub of a hub-and-spoke network in the Network account:
#
#   spoke VPC --TGW--> [spokes RT: 0/0 -> inspection] --> inspection VPC
#     TGW subnet --> Network Firewall endpoint (same AZ) --> NAT GW --> IGW
#   return path:
#     IGW --> NAT GW --> public RT: spoke CIDRs -> firewall endpoint --> TGW
#
# Egress and east-west traffic both cross the firewall. The firewall policy
# uses strict rule order and drops anything established that no rule passed,
# so an empty allow-list means no egress, not open egress.

locals {
  az_index = { for i, az in var.azs : az => i }

  # Inside var.cidr (a /20 or larger): /28s for TGW and firewall subnets in
  # the first /24, then a /24 public subnet per AZ.
  tgw_subnets      = { for az, i in local.az_index : az => cidrsubnet(var.cidr, 28 - tonumber(split("/", var.cidr)[1]), i) }
  firewall_subnets = { for az, i in local.az_index : az => cidrsubnet(var.cidr, 28 - tonumber(split("/", var.cidr)[1]), 4 + i) }
  public_subnets   = { for az, i in local.az_index : az => cidrsubnet(var.cidr, 24 - tonumber(split("/", var.cidr)[1]), 1 + i) }

  # Network Firewall exposes one endpoint per AZ. Routes must use the endpoint
  # in the same AZ, or traffic crosses AZs and breaks on AZ failure.
  firewall_endpoints = {
    for s in flatten(aws_networkfirewall_firewall.this.firewall_status[*].sync_states[*]) :
    s.availability_zone => s.attachment[0].endpoint_id
  }

  home_net = distinct(concat([var.spoke_supernet], [var.cidr]))
}

# ------------------------------------------------------------------ VPC

resource "aws_vpc" "inspection" {
  cidr_block           = var.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(var.tags, { Name = "${var.name}-inspection" })
}

# Nothing should use the default security group; strip its rules.
resource "aws_default_security_group" "inspection" {
  vpc_id = aws_vpc.inspection.id
  tags   = merge(var.tags, { Name = "${var.name}-default-do-not-use" })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.inspection.id
  tags   = merge(var.tags, { Name = "${var.name}-igw" })
}

resource "aws_subnet" "tgw" {
  for_each = local.tgw_subnets

  vpc_id            = aws_vpc.inspection.id
  availability_zone = each.key
  cidr_block        = each.value
  tags              = merge(var.tags, { Name = "${var.name}-tgw-${each.key}", "lz:tier" = "tgw" })
}

resource "aws_subnet" "firewall" {
  for_each = local.firewall_subnets

  vpc_id            = aws_vpc.inspection.id
  availability_zone = each.key
  cidr_block        = each.value
  tags              = merge(var.tags, { Name = "${var.name}-firewall-${each.key}", "lz:tier" = "firewall" })
}

resource "aws_subnet" "public" {
  for_each = local.public_subnets

  vpc_id                  = aws_vpc.inspection.id
  availability_zone       = each.key
  cidr_block              = each.value
  map_public_ip_on_launch = false
  tags                    = merge(var.tags, { Name = "${var.name}-public-${each.key}", "lz:tier" = "public" })
}

resource "aws_eip" "nat" {
  for_each = local.public_subnets

  domain = "vpc"
  tags   = merge(var.tags, { Name = "${var.name}-nat-${each.key}" })
}

resource "aws_nat_gateway" "this" {
  for_each = local.public_subnets

  allocation_id = aws_eip.nat[each.key].id
  subnet_id     = aws_subnet.public[each.key].id
  tags          = merge(var.tags, { Name = "${var.name}-nat-${each.key}" })

  depends_on = [aws_internet_gateway.this]
}

# ------------------------------------------------------------------ routes

resource "aws_route_table" "tgw" {
  for_each = local.tgw_subnets

  vpc_id = aws_vpc.inspection.id
  tags   = merge(var.tags, { Name = "${var.name}-tgw-${each.key}" })
}

resource "aws_route" "tgw_to_firewall" {
  for_each = local.tgw_subnets

  route_table_id         = aws_route_table.tgw[each.key].id
  destination_cidr_block = "0.0.0.0/0"
  vpc_endpoint_id        = local.firewall_endpoints[each.key]
}

resource "aws_route_table_association" "tgw" {
  for_each = local.tgw_subnets

  subnet_id      = aws_subnet.tgw[each.key].id
  route_table_id = aws_route_table.tgw[each.key].id
}

resource "aws_route_table" "firewall" {
  for_each = local.firewall_subnets

  vpc_id = aws_vpc.inspection.id
  tags   = merge(var.tags, { Name = "${var.name}-firewall-${each.key}" })
}

resource "aws_route" "firewall_to_nat" {
  for_each = local.firewall_subnets

  route_table_id         = aws_route_table.firewall[each.key].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[each.key].id
}

resource "aws_route" "firewall_to_spokes" {
  for_each = local.firewall_subnets

  route_table_id         = aws_route_table.firewall[each.key].id
  destination_cidr_block = var.spoke_supernet
  transit_gateway_id     = aws_ec2_transit_gateway.this.id

  depends_on = [aws_ec2_transit_gateway_vpc_attachment.inspection]
}

resource "aws_route_table_association" "firewall" {
  for_each = local.firewall_subnets

  subnet_id      = aws_subnet.firewall[each.key].id
  route_table_id = aws_route_table.firewall[each.key].id
}

resource "aws_route_table" "public" {
  for_each = local.public_subnets

  vpc_id = aws_vpc.inspection.id
  tags   = merge(var.tags, { Name = "${var.name}-public-${each.key}" })
}

resource "aws_route" "public_to_igw" {
  for_each = local.public_subnets

  route_table_id         = aws_route_table.public[each.key].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

# Return traffic for spokes must come back through the firewall in the same
# AZ, or the stateful engine sees half a flow and drops it.
resource "aws_route" "public_to_spokes_via_firewall" {
  for_each = local.public_subnets

  route_table_id         = aws_route_table.public[each.key].id
  destination_cidr_block = var.spoke_supernet
  vpc_endpoint_id        = local.firewall_endpoints[each.key]
}

resource "aws_route_table_association" "public" {
  for_each = local.public_subnets

  subnet_id      = aws_subnet.public[each.key].id
  route_table_id = aws_route_table.public[each.key].id
}

# ------------------------------------------------------------------ Transit Gateway

resource "aws_ec2_transit_gateway" "this" {
  description                     = "${var.name} hub"
  amazon_side_asn                 = var.amazon_side_asn
  auto_accept_shared_attachments  = "disable"
  default_route_table_association = "disable"
  default_route_table_propagation = "disable"
  dns_support                     = "enable"
  vpn_ecmp_support                = "enable"
  tags                            = merge(var.tags, { Name = "${var.name}-tgw" })
}

resource "aws_ec2_transit_gateway_vpc_attachment" "inspection" {
  transit_gateway_id = aws_ec2_transit_gateway.this.id
  vpc_id             = aws_vpc.inspection.id
  subnet_ids         = [for az in var.azs : aws_subnet.tgw[az].id]

  # Keeps both directions of a flow on the same AZ's firewall endpoint.
  appliance_mode_support = "enable"

  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false
  tags                                            = merge(var.tags, { Name = "${var.name}-inspection" })
}

# Spokes are associated here. Its only route sends everything to inspection,
# so spoke-to-spoke traffic is inspected too.
resource "aws_ec2_transit_gateway_route_table" "spokes" {
  transit_gateway_id = aws_ec2_transit_gateway.this.id
  tags               = merge(var.tags, { Name = "${var.name}-spokes" })
}

resource "aws_ec2_transit_gateway_route" "spokes_default" {
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.spokes.id
  destination_cidr_block         = "0.0.0.0/0"
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.inspection.id
}

# The inspection attachment is associated here. Spokes propagate into it so
# inspected traffic can find its way back.
resource "aws_ec2_transit_gateway_route_table" "inspection" {
  transit_gateway_id = aws_ec2_transit_gateway.this.id
  tags               = merge(var.tags, { Name = "${var.name}-inspection" })
}

resource "aws_ec2_transit_gateway_route_table_association" "inspection" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.inspection.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.inspection.id
}

# count is driven by a plain bool, not by organization_arn being null: the
# ARN is unknown at plan time when the org is created in the same apply.
resource "aws_ram_resource_share" "tgw" {
  count = var.share_with_organization ? 1 : 0

  name                      = "${var.name}-tgw"
  allow_external_principals = false
  tags                      = var.tags
}

resource "aws_ram_resource_association" "tgw" {
  count = var.share_with_organization ? 1 : 0

  resource_arn       = aws_ec2_transit_gateway.this.arn
  resource_share_arn = aws_ram_resource_share.tgw[0].arn
}

resource "aws_ram_principal_association" "org" {
  count = var.share_with_organization ? 1 : 0

  principal          = var.organization_arn
  resource_share_arn = aws_ram_resource_share.tgw[0].arn
}

# ------------------------------------------------------------------ Network Firewall

resource "aws_networkfirewall_rule_group" "blocked_domains" {
  #checkov:skip=CKV_AWS_345:Network Firewall encrypts config at rest with an AWS owned key by default. A CMK adds a key policy for the firewall service that I cannot test without AWS; listed under README Limitations.
  count = length(var.blocked_domains) > 0 ? 1 : 0

  name     = "${var.name}-blocked-domains"
  type     = "STATEFUL"
  capacity = 100

  rule_group {
    rule_variables {
      ip_sets {
        key = "HOME_NET"
        ip_set {
          definition = local.home_net
        }
      }
    }

    rules_source {
      rules_source_list {
        generated_rules_type = "DENYLIST"
        target_types         = ["HTTP_HOST", "TLS_SNI"]
        targets              = sort(var.blocked_domains)
      }
    }

    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_rule_group" "blocked_ips" {
  #checkov:skip=CKV_AWS_345:Network Firewall encrypts config at rest with an AWS owned key by default. A CMK adds a key policy for the firewall service that I cannot test without AWS; listed under README Limitations.
  count = length(var.blocked_cidrs) > 0 ? 1 : 0

  name     = "${var.name}-blocked-ips"
  type     = "STATEFUL"
  capacity = 100

  rule_group {
    rules_source {
      dynamic "stateful_rule" {
        for_each = { for i, c in sort(var.blocked_cidrs) : i => c }
        content {
          action = "DROP"
          header {
            protocol         = "IP"
            source           = "ANY"
            source_port      = "ANY"
            direction        = "ANY"
            destination      = stateful_rule.value
            destination_port = "ANY"
          }
          rule_option {
            keyword  = "sid"
            settings = [tostring(1000000 + stateful_rule.key)]
          }
        }
      }
    }

    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_rule_group" "east_west" {
  #checkov:skip=CKV_AWS_345:Network Firewall encrypts config at rest with an AWS owned key by default. A CMK adds a key policy for the firewall service that I cannot test without AWS; listed under README Limitations.
  count = length(var.allowed_east_west) > 0 ? 1 : 0

  name     = "${var.name}-east-west"
  type     = "STATEFUL"
  capacity = 100

  rule_group {
    rules_source {
      dynamic "stateful_rule" {
        for_each = { for i, r in var.allowed_east_west : i => r }
        content {
          action = "PASS"
          header {
            protocol         = stateful_rule.value.protocol
            source           = stateful_rule.value.source
            source_port      = "ANY"
            direction        = "FORWARD"
            destination      = stateful_rule.value.destination
            destination_port = stateful_rule.value.port
          }
          rule_option {
            keyword  = "sid"
            settings = [tostring(2000000 + stateful_rule.key)]
          }
        }
      }
    }

    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_rule_group" "egress_allowlist" {
  #checkov:skip=CKV_AWS_345:Network Firewall encrypts config at rest with an AWS owned key by default. A CMK adds a key policy for the firewall service that I cannot test without AWS; listed under README Limitations.
  name     = "${var.name}-egress-allowlist"
  type     = "STATEFUL"
  capacity = 200

  rule_group {
    rule_variables {
      ip_sets {
        key = "HOME_NET"
        ip_set {
          definition = local.home_net
        }
      }
    }

    rules_source {
      rules_source_list {
        generated_rules_type = "ALLOWLIST"
        target_types         = ["HTTP_HOST", "TLS_SNI"]
        targets              = sort(var.allowed_egress_domains)
      }
    }

    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = var.tags
}

locals {
  # Lower priority number is evaluated first. Deny lists go before the
  # allow-list so a domain on both lists is blocked.
  rule_group_refs = concat(
    [for g in aws_networkfirewall_rule_group.blocked_domains : { arn = g.arn, priority = 100 }],
    [for g in aws_networkfirewall_rule_group.blocked_ips : { arn = g.arn, priority = 200 }],
    [for g in aws_networkfirewall_rule_group.east_west : { arn = g.arn, priority = 300 }],
    [{ arn = aws_networkfirewall_rule_group.egress_allowlist.arn, priority = 400 }],
  )
}

resource "aws_networkfirewall_firewall_policy" "this" {
  #checkov:skip=CKV_AWS_346:Network Firewall encrypts config at rest with an AWS owned key by default. A CMK adds a key policy for the firewall service that I cannot test without AWS; listed under README Limitations.
  name = "${var.name}-policy"

  firewall_policy {
    # Everything goes to the stateful engine; nothing is decided statelessly.
    stateless_default_actions          = ["aws:forward_to_sfe"]
    stateless_fragment_default_actions = ["aws:forward_to_sfe"]

    stateful_engine_options {
      rule_order              = "STRICT_ORDER"
      stream_exception_policy = "REJECT"
    }

    # drop_established rather than drop_strict: the TCP handshake has to
    # complete before the firewall can read the TLS SNI or HTTP Host header.
    stateful_default_actions = ["aws:alert_established", "aws:drop_established"]

    dynamic "stateful_rule_group_reference" {
      for_each = { for r in local.rule_group_refs : tostring(r.priority) => r }
      content {
        resource_arn = stateful_rule_group_reference.value.arn
        priority     = stateful_rule_group_reference.value.priority
      }
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_firewall" "this" {
  #checkov:skip=CKV_AWS_345:Network Firewall encrypts config at rest with an AWS owned key by default. A CMK adds a key policy for the firewall service that I cannot test without AWS; listed under README Limitations.
  name                = "${var.name}-firewall"
  firewall_policy_arn = aws_networkfirewall_firewall_policy.this.arn
  vpc_id              = aws_vpc.inspection.id

  delete_protection                 = true
  firewall_policy_change_protection = true
  subnet_change_protection          = true

  dynamic "subnet_mapping" {
    for_each = aws_subnet.firewall
    content {
      subnet_id = subnet_mapping.value.id
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_logging_configuration" "this" {
  firewall_arn = aws_networkfirewall_firewall.this.arn

  logging_configuration {
    log_destination_config {
      log_type             = "ALERT"
      log_destination_type = "S3"
      log_destination = {
        bucketName = var.log_bucket_name
        prefix     = "network-firewall/alert"
      }
    }

    log_destination_config {
      log_type             = "FLOW"
      log_destination_type = "S3"
      log_destination = {
        bucketName = var.log_bucket_name
        prefix     = "network-firewall/flow"
      }
    }
  }
}

# ------------------------------------------------------------------ flow logs

resource "aws_flow_log" "inspection" {
  vpc_id                   = aws_vpc.inspection.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${var.log_bucket_arn}/vpc-flow-logs/"
  max_aggregation_interval = 60

  destination_options {
    file_format                = "parquet"
    hive_compatible_partitions = true
    per_hour_partition         = true
  }

  tags = var.tags
}
