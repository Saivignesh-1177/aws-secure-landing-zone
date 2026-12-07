variable "account_id" {
  description = "Account the recorder runs in."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
  default     = "aws"
}

variable "is_home_region" {
  description = "Record global resource types (IAM) here. True in exactly one region per account."
  type        = bool
  default     = true
}

variable "recording_frequency" {
  description = "CONTINUOUS or DAILY. DAILY is cheaper for noisy non-prod accounts."
  type        = string
  default     = "CONTINUOUS"

  validation {
    condition     = contains(["CONTINUOUS", "DAILY"], var.recording_frequency)
    error_message = "recording_frequency must be CONTINUOUS or DAILY."
  }
}

variable "delivery_bucket_name" {
  description = "Log Archive bucket."
  type        = string
}

variable "delivery_kms_key_arn" {
  description = "Log Archive CMK."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
