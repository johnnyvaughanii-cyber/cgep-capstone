# Bootstrap: what the pipeline depends on but must not be able to change.
# An administrator applies this by hand. The pipeline's apply role has no IAM
# permissions over these roles, so the pipeline can't widen its own access.
# State for this folder stays local and out of Git.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.0" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      Project   = "acme-health-intake"
      ManagedBy = "terraform"
      Layer     = "bootstrap"
    }
  }
}

variable "github_org" {
  type    = string
  default = "johnnyvaughanii-cyber"
}

variable "github_repo" {
  type    = string
  default = "cgep-capstone"
}

data "aws_caller_identity" "current" {}

# Reuses the GitHub OIDC provider created in Lab 4.3. An account holds 1 per URL.
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  prefix     = "acme-health-intake"
  account_id = data.aws_caller_identity.current.account_id

  # Both GitHub subject formats (repos created after July 15, 2026 add IDs).
  repo_any = [
    "repo:${var.github_org}/${var.github_repo}:*",
    "repo:${var.github_org}@*/${var.github_repo}@*:*",
  ]
  repo_main = [
    "repo:${var.github_org}/${var.github_repo}:ref:refs/heads/main",
    "repo:${var.github_org}@*/${var.github_repo}@*:ref:refs/heads/main",
  ]

  # PHI data stores. Neither pipeline role may read their contents.
  phi_data = [
    "arn:aws:s3:::${local.prefix}-uploads-*/*",
    "arn:aws:dynamodb:*:${local.account_id}:table/${local.prefix}-submissions-*",
  ]
}

######################################################################
# Remote state bucket
######################################################################

resource "aws_s3_bucket" "tfstate" {
  bucket = "${local.prefix}-tfstate-${random_id.suffix.hex}"
}

resource "aws_s3_bucket_versioning" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.tfstate.arn, "${aws_s3_bucket.tfstate.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })

  depends_on = [aws_s3_bucket_public_access_block.tfstate]
}

######################################################################
# Plan role: any branch or pull request in this repo. Read-only.
######################################################################

resource "aws_iam_role" "plan" {
  name = "${local.prefix}-gh-plan"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = local.repo_any }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "plan_no_phi" {
  name = "deny-phi-reads"
  role = aws_iam_role.plan.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "DenyPhiReads"
      Effect   = "Deny"
      Action   = ["s3:GetObject*", "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"]
      Resource = local.phi_data
    }]
  })
}

######################################################################
# Apply role: main branch only. Deploys the workload.
######################################################################

resource "aws_iam_role" "apply" {
  name = "${local.prefix}-gh-apply"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = local.repo_main }
      }
    }]
  })
}

# Every service except IAM, Organizations, and Account.
resource "aws_iam_role_policy_attachment" "apply_poweruser" {
  role       = aws_iam_role.apply.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
}

resource "aws_iam_role_policy" "apply_scoped" {
  name = "lambda-role-management-and-guardrails"
  role = aws_iam_role.apply.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ManageLambdaRoleOnly"
        Effect = "Allow"
        Action = [
          "iam:GetRole", "iam:CreateRole", "iam:DeleteRole", "iam:UpdateAssumeRolePolicy",
          "iam:TagRole", "iam:UntagRole", "iam:ListRolePolicies", "iam:GetRolePolicy",
          "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:ListAttachedRolePolicies",
          "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:ListInstanceProfilesForRole",
        ]
        Resource = "arn:aws:iam::${local.account_id}:role/${local.prefix}-lambda-*"
      },
      {
        Sid      = "PassLambdaRoleToLambda"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "arn:aws:iam::${local.account_id}:role/${local.prefix}-lambda-*"
        Condition = { StringEquals = { "iam:PassedToService" = "lambda.amazonaws.com" } }
      },
      {
        Sid      = "DenyPhiReads"
        Effect   = "Deny"
        Action   = ["s3:GetObject*", "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"]
        Resource = local.phi_data
      },
      {
        Sid      = "DenyEvidenceLockBypass"
        Effect   = "Deny"
        Action   = "s3:BypassGovernanceRetention"
        Resource = "*"
      }
    ]
  })
}

output "state_bucket" {
  value = aws_s3_bucket.tfstate.id
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  value = aws_iam_role.apply.arn
}
