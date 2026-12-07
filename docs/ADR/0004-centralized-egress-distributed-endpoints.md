# ADR-0004: Centralized inspected egress, VPC endpoints in each spoke

Status: accepted

## Context

Spoke VPCs need to reach the internet (package mirrors, SaaS APIs) and AWS APIs. Options for egress:

1. A NAT gateway in every spoke (distributed egress).
2. One inspection VPC with AWS Network Firewall and NAT gateways, reached over Transit Gateway
   (centralized egress).

Options for AWS API access: interface endpoints in every spoke, or one shared-endpoints VPC with Route 53
private hosted zones associated to every spoke.

## Decision

- Centralized egress through `modules/network-hub`. Spokes have no internet gateway. The spokes TGW route
  table has one route, `0.0.0.0/0` to the inspection attachment, so spoke-to-spoke traffic is inspected as
  well. The firewall default action is `aws:drop_established`, so traffic that no rule passes is dropped.
- Endpoints in each spoke (`modules/spoke-vpc`): an S3 gateway endpoint (free, and gateway endpoints cannot
  be used across a TGW at all) and interface endpoints for STS, SSM, SSM messages, EC2 messages and KMS.

## Consequences

- One place to enforce an egress allow-list and log every flow. Developers cannot open a path to the
  internet without an internet gateway, which the permission boundary denies.
- Network Firewall is billed per endpoint-hour per AZ plus per GB. That is the largest fixed cost in this
  repo (see README cost notes). For a handful of accounts, per-spoke NAT with no inspection is far cheaper;
  I would only accept that if egress filtering were not a requirement.
- The inspection VPC is a shared fault domain. Two or more AZs are enforced, and appliance mode keeps each
  flow on one AZ's firewall endpoint, but a bad firewall policy push affects every spoke at once.
- Per-spoke interface endpoints cost roughly USD 7 per endpoint per AZ per month each. With 5 endpoints and 2
  AZs that is about USD 73 per spoke per month. At around 15 or more spokes a shared-endpoints VPC becomes
  cheaper, at the price of Route 53 profile or PHZ association plumbing. That is extension exercise 2 in the
  walkthrough.
- SNI-based domain filtering can be bypassed by a client that lies in the SNI or uses domain fronting. It
  raises the cost of exfiltration; it does not stop a determined attacker. TLS inspection would, with its own
  privacy and certificate-management costs.
