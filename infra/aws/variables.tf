variable "region" {
  description = "Region AWS (domyslnie eu-central-1, czyli Frankfurt)"
  type        = string
  default     = "eu-central-1"
}

variable "instance_type" {
  description = "Typ maszyny ARM64: m8g.large to AWS Graviton4 (Neoverse-V2, 2 vCPU, 8 GB RAM)"
  type        = string
  default     = "m8g.large"
}

variable "admin_username" {
  description = "Domyslny uzytkownik na obrazach Ubuntu w AWS"
  type        = string
  default     = "ubuntu"
}

variable "boot_disk_size_gb" {
  description = "Rozmiar dysku systemowego EBS (gp3) w GB"
  type        = number
  default     = 30
}
