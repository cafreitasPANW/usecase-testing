# Production values - only applied at plan time with -var-file=prod.tfvars
environment = "prod"

buckets = {
  logs   = { public = false }
  data   = { public = false }
  assets = { public = true } # public website assets -> must be caught by the plan scan
}
