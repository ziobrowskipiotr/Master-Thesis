variable "project_id" {
  description = "Identyfikator projektu w Google Cloud Platform (GCP Project ID)"
  type        = string
  default     = "thesis-arm64"
}

variable "region" {
  description = "Region GCP z procesorami ARMv9 (domyslnie europe-west4 w Holandii)"
  type        = string
  default     = "europe-west4"
}

variable "zone" {
  description = "Strefa uruchomienia maszyny w wybranym regionie"
  type        = string
  default     = "europe-west4-b"
}

variable "machine_type" {
  description = "Typ maszyny ARM64 (2 vCPU, 8 GB RAM): n4a-standard-2 (Neoverse-N3) lub c4a-standard-2 (Google Axion / Neoverse-V2)"
  type        = string
  default     = "n4a-standard-2"
}

variable "boot_disk_type" {
  description = "Typ dysku (serie N4A i C4A wymagaja dysku hyperdisk-balanced)"
  type        = string
  default     = "hyperdisk-balanced"
}

variable "admin_username" {
  description = "Nazwa uzytkownika do polaczenia przez SSH"
  type        = string
  default     = "piotr"
}

variable "boot_disk_size_gb" {
  description = "Rozmiar dysku startowego w GB"
  type        = number
  default     = 30
}
