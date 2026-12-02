# T19 - Terraform plan deep scan.
# Values that a static .tf scan cannot resolve, but tfplan.json can:
#   * variables supplied only at plan time (-var-file=prod.tfvars is NOT auto-loaded)
#   * for_each expansions driven by those variables
#   * conditionals (prod vs non-prod)
#   * provider-level defaults (default_tags -> tags_all)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = "ca-central-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true

  default_tags {
    tags = {
      Owner      = "platform-team"
      CostCenter = "cc-1234"
    }
  }
}

locals {
  name_prefix       = "t19-${var.environment}"
  versioning_status = var.environment == "prod" ? "Enabled" : "Suspended"
}

resource "aws_s3_bucket" "this" {
  for_each = var.buckets
  bucket   = "${local.name_prefix}-${each.key}"
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = var.buckets
  bucket   = aws_s3_bucket.this[each.key].id

  versioning_configuration {
    status = local.versioning_status
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each                = var.buckets
  bucket                  = aws_s3_bucket.this[each.key].id
  block_public_acls       = !each.value.public
  block_public_policy     = !each.value.public
  ignore_public_acls      = !each.value.public
  restrict_public_buckets = !each.value.public
}
