# Credentials come from the environment (AWS_PROFILE, SSO, or an OIDC role in CI). Nothing here
# or in any tfvars file holds a key.

provider "aws" {
  region = var.region

  default_tags {
    tags = local.tags
  }
}

provider "awscc" {
  region = var.region
}
