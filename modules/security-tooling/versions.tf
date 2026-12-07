terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source                = "hashicorp/aws"
      version               = ">= 5.80, < 6.76"
      configuration_aliases = [aws.management, aws.security]
    }
  }
}
