# T29 - Soft-fail vs hard-fail by rule label.
#   canada_sf (soft-fail / advisory) rules: S3 tagging & residency metadata
#   canada_hf (hard-fail / blocking) rules: encryption at rest for databases and buckets

resource "aws_s3_bucket" "reports" {
  bucket = "t29-canada-reports"
  tags = {
    Team = "finance" # missing CostCenter and DataResidency -> canada_sf findings
  }
}

resource "aws_db_instance" "ledger" {
  identifier          = "t29-ledger"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "ledger_admin"
  manage_master_user_password = true
  storage_encrypted   = false # -> canada_hf finding (blocks the pipeline)
  skip_final_snapshot = true
}

resource "aws_ebs_volume" "scratch" {
  availability_zone = "ca-central-1a"
  size              = 10
  encrypted         = false # -> canada_hf finding (blocks the pipeline)
}
