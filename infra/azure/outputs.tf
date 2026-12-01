output "public_ip" {
  description = "Publiczny adres IP maszyny Azure Cobalt"
  value       = azurerm_public_ip.pip.ip_address
}

output "ssh_command" {
  description = "Gotowa komenda do zalogowania sie przez SSH"
  value       = "ssh -i id_cobalt_rsa -o StrictHostKeyChecking=no ${var.admin_username}@${azurerm_public_ip.pip.ip_address}"
}

output "verify_cpu_command" {
  description = "Komenda sprawdzajaca dostepne rozszerzenia ARM64 (PAC, BTI, MTE) w procesorze"
  value       = "ssh -i id_cobalt_rsa -o StrictHostKeyChecking=no ${var.admin_username}@${azurerm_public_ip.pip.ip_address} \"lscpu && grep -E '(mte|paca|pacg|bti)' /proc/cpuinfo\""
}
