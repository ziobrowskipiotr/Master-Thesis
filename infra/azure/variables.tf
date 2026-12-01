variable "location" {
  description = "Region Azure z dostepem do procesorow ARM64 Cobalt (np. swedencentral)"
  type        = string
  default     = "swedencentral"
}

variable "resource_group_name" {
  description = "Nazwa grupy zasobow w Azure"
  type        = string
  default     = "rg-thesis-arm64-cobalt"
}

variable "vm_size" {
  description = "Rozmiar maszyny ARM64: Standard_D2ps_v6 (Cobalt 100) lub Standard_D2ps_v7 (Cobalt 200), 2 vCPU i 8 GB RAM"
  type        = string
  default     = "Standard_D2ps_v6"
}

variable "admin_username" {
  description = "Nazwa uzytkownika do logowania przez SSH"
  type        = string
  default     = "piotr"
}
