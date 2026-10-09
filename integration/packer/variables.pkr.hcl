variable "ubuntu_iso_url" {
  type        = string
  description = "URL to Ubuntu cloud image"
  default     = "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img"
}

variable "ubuntu_iso_checksum" {
  type        = string
  description = "Checksum for Ubuntu cloud image"
  default     = "file:https://cloud-images.ubuntu.com/releases/24.04/release/SHA256SUMS"
}

variable "output_directory" {
  type        = string
  description = "Directory for output image"
  default     = "output"
}

variable "image_name" {
  type        = string
  description = "Name of the output image"
  default     = "base-ubuntu-zfs-ctrl"
}

variable "disk_size" {
  type        = string
  description = "Size of the root disk"
  default     = "10G"
}

variable "memory" {
  type        = number
  description = "Memory in MB for build VM"
  default     = 2048
}

variable "cpus" {
  type        = number
  description = "Number of CPUs for build VM"
  default     = 2
}
