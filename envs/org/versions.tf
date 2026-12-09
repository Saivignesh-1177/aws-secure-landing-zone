terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.76"
    }
  }

  # Partial configuration: values come from backend.hcl at init time, so the
  # state bucket name never has to be committed. See backend.hcl.example.
  backend "s3" {}
}
