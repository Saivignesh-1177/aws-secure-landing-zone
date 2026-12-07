variable "account_id" {
  description = "Account the boundary is created in. The boundary refers to its own ARN."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "name" {
  description = "Policy name. Identity Center refers to it by name and path, so it must be the same in every account."
  type        = string
  default     = "LZ-DeveloperBoundary"
}

variable "path" {
  description = "Policy path."
  type        = string
  default     = "/"

  validation {
    condition     = startswith(var.path, "/") && endswith(var.path, "/")
    error_message = "path must start and end with /."
  }
}

variable "delegated_role_path" {
  description = "Path under which bounded principals may create and pass roles."
  type        = string
  default     = "/app/"

  validation {
    condition     = startswith(var.delegated_role_path, "/") && endswith(var.delegated_role_path, "/") && var.delegated_role_path != "/"
    error_message = "delegated_role_path must be a non-root path like /app/. Root path would let developers touch LZ- roles."
  }
}

variable "allowed_actions" {
  description = "Service actions a bounded principal may ever have. Wildcards per service are expected; a bare * is rejected."
  type        = list(string)
  default = [
    "apigateway:*",
    "autoscaling:*",
    "cloudwatch:*",
    "dynamodb:*",
    "ec2:*",
    "ecr:*",
    "ecs:*",
    "eks:*",
    "elasticloadbalancing:*",
    "events:*",
    "kms:Decrypt",
    "kms:DescribeKey",
    "kms:Encrypt",
    "kms:GenerateDataKey*",
    "lambda:*",
    "logs:*",
    "rds:*",
    "s3:*",
    "secretsmanager:DescribeSecret",
    "secretsmanager:GetSecretValue",
    "sns:*",
    "sqs:*",
    "ssm:Describe*",
    "ssm:Get*",
    "ssm:List*",
    "ssm:StartSession",
    "states:*",
    "sts:GetCallerIdentity",
    "xray:*",
  ]

  validation {
    condition     = !contains(var.allowed_actions, "*") && !contains(var.allowed_actions, "iam:*")
    error_message = "allowed_actions must not contain * or iam:*; IAM access is granted by the scoped statements in the module."
  }
}

variable "tags" {
  description = "Tags for the policy."
  type        = map(string)
  default     = {}
}
