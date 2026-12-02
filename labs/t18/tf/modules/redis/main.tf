variable "name" { type = string }
variable "resource_group_name" { type = string }
variable "location" { type = string }
variable "public_network_access" { type = bool }

resource "azurerm_redis_cache" "this" {
  name                          = var.name
  location                      = var.location
  resource_group_name           = var.resource_group_name
  capacity                      = 1
  family                        = "C"
  sku_name                      = "Standard"
  non_ssl_port_enabled          = false
  minimum_tls_version           = "1.2"
  public_network_access_enabled = var.public_network_access
}

output "id" {
  value = azurerm_redis_cache.this.id
}
