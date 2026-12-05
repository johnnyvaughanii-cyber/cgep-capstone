# Remote state in the bootstrap bucket, so the pipeline and a laptop share one state.
# S3-native locking (use_lockfile) needs Terraform 1.10 or later.
terraform {
  backend "s3" {
    bucket       = "acme-health-intake-tfstate-a7279451"
    key          = "capstone/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
