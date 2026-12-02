# T29 - same workload after the hard-fail (canada_hf) violations were fixed.
# The soft-fail (canada_sf) tagging findings remain on purpose: they must be reported but not block.

resource "aws_s3_bucket" "reports" {
  bucket = "t29-canada-reports"
  tags = {
    Team = "finance" # still missing CostCenter and DataResidency -> canada_sf findings (advisory)
  }
}

resource "aws_db_instance" "ledger" {
  identifier          = "t29-ledger"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "ledger_admin"
  manage_master_user_password = true
  storage_encrypted   = true
  skip_final_snapshot = true
}

resource "aws_ebs_volume" "scratch" {
  availability_zone = "ca-central-1a"
  size              = 10
  encrypted         = true
}
