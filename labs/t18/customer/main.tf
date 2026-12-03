terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.0"
    }
  }
}

provider "azurerm" {
  features {}
  resource_provider_registrations = "none"
}

resource "azurerm_redis_cache" "control" {
  name                          = "redis-t18-control"
  location                      = "eastus"
  resource_group_name           = "rg-t18"
  capacity                      = 1
  family                        = "C"
  sku_name                      = "Standard"
  non_ssl_port_enabled          = false
  minimum_tls_version           = "1.2"
  public_network_access_enabled = true
}

resource "azurerm_monitor_diagnostic_setting" "control" {
  name                       = "diag-t18-control"
  target_resource_id         = azurerm_redis_cache.control.id
  log_analytics_workspace_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-t18/providers/Microsoft.OperationalInsights/workspaces/law-t18"

  enabled_log {
    category_group = "allLogs"
  }
}

module "monitored" {
  source = "./redis"
  name   = "redis-t18-monitored"
}

module "unmonitored" {
  source = "./redis"
  name   = "redis-t18-unmonitored"
}

module "diagnostics" {
  source  = "claranet/diagnostic-settings/azurerm"
  version = "9.0.1"

  resource_id = module.monitored.id
  logs_destinations_ids = [
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-t18/providers/Microsoft.OperationalInsights/workspaces/law-t18",
  ]
}
