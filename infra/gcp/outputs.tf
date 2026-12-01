output "public_ip" {
  description = "Publiczny adres IP maszyny ARM64 w GCP"
  value       = google_compute_instance.vm.network_interface[0].access_config[0].nat_ip
}

output "ssh_command" {
  description = "Gotowa komenda do zalogowania sie przez SSH"
  value       = "ssh -i id_gcp_rsa -o StrictHostKeyChecking=no ${var.admin_username}@${google_compute_instance.vm.network_interface[0].access_config[0].nat_ip}"
}

output "verify_cpu_command" {
  description = "Komenda sprawdzajaca dostepne rozszerzenia ARM64 (PAC, BTI, MTE) w procesorze"
  value       = "ssh -i id_gcp_rsa -o StrictHostKeyChecking=no ${var.admin_username}@${google_compute_instance.vm.network_interface[0].access_config[0].nat_ip} \"lscpu && grep -E '(mte|paca|pacg|bti)' /proc/cpuinfo\""
}
