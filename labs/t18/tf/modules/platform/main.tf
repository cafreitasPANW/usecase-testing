variable "resource_group_name" { type = string }
variable "location" { type = string }
variable "log_analytics_workspace_id" { type = string }

# Compliant: Redis cache whose diagnostic setting is defined in a sibling nested module.
module "redis_monitored" {
  source                = "../redis"
  name                  = "redis-t18-session"
  resource_group_name   = var.resource_group_name
  location              = var.location
  public_network_access = false
}

module "redis_diagnostics" {
  source                     = "../diagnostics"
  name                       = "diag-redis-t18-session"
  target_resource_id         = module.redis_monitored.id
  log_analytics_workspace_id = var.log_analytics_workspace_id
}

# Non-compliant: Redis cache with no diagnostic setting and public network access enabled.
module "redis_unmonitored" {
  source                = "../redis"
  name                  = "redis-t18-orders"
  resource_group_name   = var.resource_group_name
  location              = var.location
  public_network_access = true
}
