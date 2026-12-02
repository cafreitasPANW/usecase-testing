# T18 - external (registry) module scenario for --download-external-modules.
# claranet/redis/azurerm creates the Redis cache and wires its diagnostic settings through a second,
# nested external module (claranet/diagnostic-settings/azurerm). Neither module exists locally, so a
# directory scan only sees them when cortexcli downloads them (--download-external-modules).

module "redis_external" {
  source  = "claranet/redis/azurerm"
  version = "9.0.0"

  client_name         = "acme"
  environment         = "prod"
  stack               = "t18"
  location            = "eastus"
  location_short      = "eus"
  resource_group_name = "rg-t18-connected-resources"

  # No RDB persistence: avoids the module's storage account, which requires a real subnet id
  # (only needed so `terraform plan` works without a network; irrelevant to the scan behaviour).
  data_persistence_enabled = false

  logs_destinations_ids = [
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-t18-connected-resources/providers/Microsoft.OperationalInsights/workspaces/law-t18-connected-resources",
  ]
}
