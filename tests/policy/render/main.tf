# Renders the SCP documents with the module defaults, so the Python harness
# can evaluate exactly what Terraform would upload. No providers, no state of
# value: run through tests/policy/render_scps.py.

terraform {
  required_version = ">= 1.9.0"
}

module "scps" {
  source = "../../../modules/scp-documents"
}

output "documents" {
  value = module.scps.documents
}

output "sizes" {
  value = module.scps.sizes
}
