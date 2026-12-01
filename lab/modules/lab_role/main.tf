# One lab role: an IAM role with its trust policy and inline identity policy. Scenario
# roles also get a private S3 bucket that the role can list. The identity policy has to
# match identity_policy in pathfinder/labspec.py exactly.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

variable "name" { type = string }
variable "account_id" { type = string }
variable "trust_json" { type = string }
variable "assume_json" { type = string }
variable "tags_json" { type = string }
variable "scenario" { type = string }

locals {
  assume = jsondecode(var.assume_json)
  bucket = var.scenario == "" ? "" : "pf-${var.account_id}-${var.scenario}"
  candidates = [
    { Sid = "Assume", Effect = "Allow", Action = ["sts:AssumeRole"], Resource = local.assume },
    { Sid = "Bucket", Effect = "Allow", Action = ["s3:ListBucket"], Resource = ["arn:aws:s3:::${local.bucket}"] },
  ]
  statements = [for s in local.candidates : s if(s.Sid == "Assume" ? length(local.assume) > 0 : local.bucket != "")]
}

resource "aws_iam_role" "this" {
  name                 = var.name
  assume_role_policy   = var.trust_json
  max_session_duration = 3600
  tags                 = jsondecode(var.tags_json)
}

resource "aws_iam_role_policy" "this" {
  count  = length(local.statements) > 0 ? 1 : 0
  name   = "pathfinder"
  role   = aws_iam_role.this.id
  policy = jsonencode({ Version = "2012-10-17", Statement = local.statements })
}

resource "aws_s3_bucket" "this" {
  count         = local.bucket != "" ? 1 : 0
  bucket        = local.bucket
  force_destroy = true
  tags          = { "pathfinder:lab" = "true", "pathfinder:scenario" = var.scenario }
}

resource "aws_s3_bucket_public_access_block" "this" {
  count                   = local.bucket != "" ? 1 : 0
  bucket                  = aws_s3_bucket.this[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

output "arn" { value = aws_iam_role.this.arn }
output "bucket" { value = local.bucket }
