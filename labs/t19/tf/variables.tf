variable "environment" {
  type    = string
  default = "dev"
}

variable "buckets" {
  description = "Buckets to create, keyed by purpose"
  type = map(object({
    public = bool
  }))
  default = {
    logs = { public = false }
  }
}
