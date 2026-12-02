# T18 - Connected Terraform resources across nested modules.
# Root -> module.platform -> { module.redis_monitored, module.redis_diagnostics, module.redis_unmonitored }
# The diagnostic setting lives in a *sibling* module and references the Redis cache only through
# module outputs/variables, which is the pattern that produced false negatives in TAC 04186936.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

# Authentication comes from ARM_* environment variables. The lab pipeline (t18.py) points
# ARM_MSI_ENDPOINT at a local mock token server, so "terraform plan" runs without an Azure
# account: brand-new resources and no data sources means no Azure Resource Manager calls are made.
provider "azurerm" {
  features {}
  resource_provider_registrations = "none"
}

resource "azurerm_resource_group" "rg" {
  name     = "rg-t18-connected-resources"
  location = "eastus"
}

resource "azurerm_log_analytics_workspace" "law" {
  name                = "law-t18-connected-resources"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

module "platform" {
  source                     = "./modules/platform"
  resource_group_name        = azurerm_resource_group.rg.name
  location                   = azurerm_resource_group.rg.location
  log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id
}

# Control case: Redis cache + diagnostic setting in the SAME module with a direct reference.
# Proves the custom connection rule itself is correct, isolating the nested-module behaviour.
resource "azurerm_redis_cache" "control" {
  name                          = "redis-t18-control"
  location                      = azurerm_resource_group.rg.location
  resource_group_name           = azurerm_resource_group.rg.name
  capacity                      = 1
  family                        = "C"
  sku_name                      = "Standard"
  non_ssl_port_enabled          = false
  minimum_tls_version           = "1.2"
  public_network_access_enabled = false
}

resource "azurerm_monitor_diagnostic_setting" "control" {
  name                       = "diag-redis-t18-control"
  target_resource_id         = azurerm_redis_cache.control.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id

  enabled_log {
    category_group = "allLogs"
  }

  enabled_metric {
    category = "AllMetrics"
  }
}

# Topology: Redis in a child module, diagnostic setting in the PARENT (root) via module output.
module "redis_parent_diag" {
  source                = "./modules/redis"
  name                  = "redis-t18-parentdiag"
  resource_group_name   = azurerm_resource_group.rg.name
  location              = azurerm_resource_group.rg.location
  public_network_access = false
}

resource "azurerm_monitor_diagnostic_setting" "parent" {
  name                       = "diag-redis-t18-parentdiag"
  target_resource_id         = module.redis_parent_diag.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id

  enabled_log {
    category_group = "allLogs"
  }

  enabled_metric {
    category = "AllMetrics"
  }
}

# Topology: Redis + diagnostic setting together inside ONE child module.
module "redis_bundle" {
  source                     = "./modules/redis_with_diag"
  name                       = "redis-t18-bundle"
  resource_group_name        = azurerm_resource_group.rg.name
  location                   = azurerm_resource_group.rg.location
  log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id
}
