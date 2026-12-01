output "public_ip" {
  description = "Publiczny adres IP maszyny Graviton4"
  value       = aws_instance.vm.public_ip
}

output "ssh_command" {
  description = "Gotowa komenda do zalogowania sie przez SSH"
  value       = "ssh -i id_aws_rsa -o StrictHostKeyChecking=no ${var.admin_username}@${aws_instance.vm.public_ip}"
}

output "verify_cpu_command" {
  description = "Komenda sprawdzajaca dostepne rozszerzenia ARM64 (PAC, BTI, MTE) w procesorze"
  value       = "ssh -i id_aws_rsa -o StrictHostKeyChecking=no ${var.admin_username}@${aws_instance.vm.public_ip} \"lscpu && grep -E '(mte|paca|pacg|bti)' /proc/cpuinfo\""
}
