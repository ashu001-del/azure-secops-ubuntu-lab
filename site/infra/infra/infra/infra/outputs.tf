output "vm_public_ip" { value = azurerm_public_ip.vm.ip_address }
output "resource_group" { value = azurerm_resource_group.lab.name }
output "law_workspace"  { value = azurerm_log_analytics_workspace.lab.name }
