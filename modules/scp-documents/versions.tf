# Pure module: no providers. It only builds policy JSON, so it can be rendered
# and tested without any AWS provider at all (see tests/policy/render).
terraform {
  required_version = ">= 1.9.0"
}
