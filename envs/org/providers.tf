# Four accounts, one apply. The management provider uses whatever credentials
# the pipeline runs with in the management account. The others assume the
# deploy role in each core account.
#
# No provider here reads anything at plan time: every account ID is an input,
# which is what lets envs/org/tests plan with mocked providers.

locals {
  default_tags = {
    "lz:managed-by" = "terraform"
    "lz:repo"       = "aws-secure-landing-zone"
  }
}

provider "aws" {
  alias               = "management"
  region              = var.home_region
  allowed_account_ids = [var.management_account_id]

  default_tags {
    tags = local.default_tags
  }
}

provider "aws" {
  alias               = "log_archive"
  region              = var.home_region
  allowed_account_ids = [var.core_account_ids.log_archive]

  assume_role {
    role_arn     = "arn:aws:iam::${var.core_account_ids.log_archive}:role/${var.member_deploy_role_name}"
    session_name = "lz-terraform"
  }

  default_tags {
    tags = local.default_tags
  }
}

provider "aws" {
  alias               = "security"
  region              = var.home_region
  allowed_account_ids = [var.core_account_ids.security]

  assume_role {
    role_arn     = "arn:aws:iam::${var.core_account_ids.security}:role/${var.member_deploy_role_name}"
    session_name = "lz-terraform"
  }

  default_tags {
    tags = local.default_tags
  }
}

provider "aws" {
  alias               = "network"
  region              = var.home_region
  allowed_account_ids = [var.core_account_ids.network]

  assume_role {
    role_arn     = "arn:aws:iam::${var.core_account_ids.network}:role/${var.member_deploy_role_name}"
    session_name = "lz-terraform"
  }

  default_tags {
    tags = local.default_tags
  }
}
