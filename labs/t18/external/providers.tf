# Provider + auth config so `terraform plan` also works in this scenario (mock MSI, no Azure account).
# Used by the external-plan jobs; the directory-scan variant of this scenario ignores it.
terraform {
  required_version = ">= 1.5.0"
}

provider "azurerm" {
  features {}
  resource_provider_registrations = "none"
}
