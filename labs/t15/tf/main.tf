# T15 - CLI flag parity (production gate).
# Mock credentials: "terraform plan" for brand-new AWS resources makes no AWS API calls when
# credential validation / account lookup are skipped. The pipeline exports dummy AWS_* keys.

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
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

# Compliant with the custom "rotation period" rule, but rotation_period_in_days is computed by AWS
# (365 days when rotation is enabled) -> "known after apply" / after_unknown in tfplan.json.
resource "aws_kms_key" "s3" {
  description         = "CMK for production buckets"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "payments" {
  bucket = "t15-payments-prod"
  tags = {
    DataClassification = "confidential"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "payments" {
  bucket = aws_s3_bucket.payments.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.s3.arn
    }
  }
}

# Violates the custom "DataClassification tag" rule -> must BLOCK the production gate.
resource "aws_s3_bucket" "scratch" {
  bucket = "t15-scratch-prod"
  tags = {
    Team = "platform"
  }
}
