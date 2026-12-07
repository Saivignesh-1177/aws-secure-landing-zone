variable "name" {
  description = "Name prefix."
  type        = string
  default     = "lz-hub"
}

variable "cidr" {
  description = "Inspection VPC CIDR, /20 or larger. Must not overlap spoke_supernet."
  type        = string
  default     = "100.64.0.0/20"

  validation {
    condition     = can(cidrhost(var.cidr, 0)) && tonumber(split("/", var.cidr)[1]) <= 20
    error_message = "cidr must be a valid IPv4 CIDR of /20 or larger."
  }
}

variable "azs" {
  description = "Availability zones. One firewall endpoint, NAT gateway and TGW ENI per AZ."
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]

  validation {
    condition     = length(var.azs) >= 2 && length(var.azs) <= 4
    error_message = "Use 2 to 4 AZs. One AZ is a single point of failure for every account's egress."
  }
}

variable "spoke_supernet" {
  description = "Summary route covering every spoke VPC."
  type        = string
  default     = "10.0.0.0/8"
}

variable "amazon_side_asn" {
  description = "Private ASN for the TGW."
  type        = number
  default     = 64512
}

variable "share_with_organization" {
  description = "Share the TGW with the whole org through RAM."
  type        = bool
  default     = true
}

variable "organization_arn" {
  description = "Organization ARN, required when share_with_organization is true."
  type        = string
  default     = null

  validation {
    condition     = !var.share_with_organization || var.organization_arn != null
    error_message = "organization_arn is required when share_with_organization is true."
  }
}

variable "allowed_egress_domains" {
  description = "Domains spokes may reach over HTTP/TLS. A leading dot matches subdomains. Everything else is dropped."
  type        = list(string)
  default = [
    ".amazonaws.com",
    ".github.com",
    ".githubusercontent.com",
    ".pypi.org",
    ".pythonhosted.org",
    ".ubuntu.com",
    "github.com",
  ]

  validation {
    condition     = length(var.allowed_egress_domains) > 0 && alltrue([for d in var.allowed_egress_domains : !strcontains(d, "*") && d != "."])
    error_message = "allowed_egress_domains must be non-empty and must not contain wildcards; use a leading dot for subdomains."
  }
}

variable "blocked_domains" {
  description = "Known-bad domains, dropped before the allow-list is consulted. Feed from threat intel."
  type        = list(string)
  default     = []
}

variable "blocked_cidrs" {
  description = "Known-bad destination CIDRs, dropped in either direction."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.blocked_cidrs : can(cidrhost(c, 0))])
    error_message = "blocked_cidrs must be valid CIDRs."
  }
}

variable "allowed_east_west" {
  description = "Spoke-to-spoke flows to pass. Everything else between spokes is dropped by the default action."
  type = list(object({
    source      = string
    destination = string
    port        = string
    protocol    = string
  }))
  default = []

  validation {
    condition     = alltrue([for r in var.allowed_east_west : contains(["TCP", "UDP", "ICMP", "IP"], r.protocol) && r.source != "ANY" && r.destination != "ANY"])
    error_message = "east-west rules need an explicit source and destination and a protocol of TCP, UDP, ICMP or IP."
  }
}

variable "log_bucket_name" {
  description = "Log Archive bucket for firewall logs."
  type        = string
}

variable "log_bucket_arn" {
  description = "Log Archive bucket ARN for VPC flow logs."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
