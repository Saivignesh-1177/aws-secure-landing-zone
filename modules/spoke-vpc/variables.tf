variable "name" {
  description = "VPC name."
  type        = string
}

variable "region" {
  description = "Region, for endpoint service names."
  type        = string
}

variable "cidr" {
  description = "VPC CIDR, /16 to /22, inside the hub's spoke_supernet."
  type        = string

  validation {
    condition     = can(cidrhost(var.cidr, 0)) && tonumber(split("/", var.cidr)[1]) >= 16 && tonumber(split("/", var.cidr)[1]) <= 22
    error_message = "cidr must be a valid IPv4 CIDR between /16 and /22."
  }
}

variable "azs" {
  description = "Availability zones, 2 or 3."
  type        = list(string)

  validation {
    condition     = length(var.azs) >= 2 && length(var.azs) <= 3
    error_message = "Use 2 or 3 AZs."
  }
}

variable "organization_id" {
  description = "Org ID for the S3 endpoint data perimeter."
  type        = string
}

variable "transit_gateway_id" {
  description = "TGW shared from the Network account."
  type        = string
}

variable "spokes_route_table_id" {
  description = "TGW route table the attachment associates with."
  type        = string
}

variable "inspection_route_table_id" {
  description = "TGW route table the attachment propagates into."
  type        = string
}

variable "interface_endpoints" {
  description = "Interface endpoint services. Each costs per AZ-hour plus per GB."
  type        = list(string)
  default     = ["ec2messages", "kms", "ssm", "ssmmessages", "sts"]
}

variable "s3_endpoint_extra_object_arns" {
  description = "AWS-owned S3 objects outside the org that workloads need (OS repos, ECR layers). Adjust per region."
  type        = list(string)
  default = [
    "arn:aws:s3:::al2023-repos-*/*",
    "arn:aws:s3:::amazonlinux-2-repos-*/*",
    "arn:aws:s3:::prod-*-starport-layer-bucket/*",
  ]
}

variable "log_bucket_arn" {
  description = "Log Archive bucket ARN for flow logs."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
