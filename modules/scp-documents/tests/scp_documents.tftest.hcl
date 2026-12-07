# No provider at all: this module is pure HCL, so the documents can be
# rendered and checked with nothing but the Terraform binary.

run "documents_render_and_fit" {
  command = plan

  assert {
    condition     = toset(keys(output.documents)) == toset(["baseline", "region", "data_protection", "deny_all"])
    error_message = "Four SCP documents expected."
  }

  assert {
    condition     = alltrue([for k, n in output.sizes : n <= 5120])
    error_message = "Every SCP must fit in 5,120 characters."
  }

  assert {
    condition     = alltrue([for k, d in output.documents : alltrue([for s in jsondecode(d).Statement : s.Effect == "Deny"])])
    error_message = "All landing zone SCPs are deny lists."
  }

  assert {
    condition     = length(distinct(flatten([for k, d in output.documents : [for s in jsondecode(d).Statement : s.Sid]]))) == length(flatten([for k, d in output.documents : [for s in jsondecode(d).Statement : s.Sid]]))
    error_message = "Sids must be unique across all SCPs so a denial can be traced to one statement."
  }
}

run "region_exemption_can_be_dropped" {
  command = plan

  variables {
    region_exempt_principal_arns = []
  }

  assert {
    condition     = !can(jsondecode(output.documents["region"]).Statement[0].Condition.ArnNotLike)
    error_message = "With no exempt principals the ArnNotLike block must be omitted, not left empty."
  }
}

run "aes256_not_allowed_by_default" {
  command = plan

  assert {
    condition     = !contains({ for s in jsondecode(output.documents["data_protection"]).Statement : s.Sid => s }["DenyS3PutWithWeakSSE"].Condition.StringNotEqualsIfExists["s3:x-amz-server-side-encryption"], "AES256")
    error_message = "SSE-S3 must not count as acceptable by default; logs and data use KMS."
  }
}
