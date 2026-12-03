variable "name" { type = string }

resource "azurerm_redis_cache" "this" {
  name                          = var.name
  location                      = "eastus"
  resource_group_name           = "rg-t18"
  capacity                      = 1
  family                        = "C"
  sku_name                      = "Standard"
  non_ssl_port_enabled          = false
  minimum_tls_version           = "1.2"
  public_network_access_enabled = true
}

output "id" {
  value = azurerm_redis_cache.this.id
}
