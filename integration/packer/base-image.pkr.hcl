packer {
  required_plugins {
    qemu = {
      version = ">= 1.0.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

source "qemu" "ubuntu-base" {
  # Use Ubuntu cloud image as base
  iso_url      = var.ubuntu_iso_url
  iso_checksum = var.ubuntu_iso_checksum
  disk_image   = true

  # Output settings
  output_directory = var.output_directory
  vm_name          = "${var.image_name}.qcow2"

  # VM settings for build
  memory   = var.memory
  cpus     = var.cpus
  disk_size = var.disk_size

  # Headless build with KVM acceleration
  headless         = true
  accelerator      = "kvm"
  disk_interface   = "virtio"
  net_device       = "virtio-net"
  format           = "qcow2"
  disk_compression = true

  # SSH settings for provisioning
  ssh_username           = "ubuntu"
  ssh_password           = "ubuntu"
  ssh_timeout            = "10m"
  ssh_handshake_attempts = 100

  # Cloud-init for initial access (Packer build-time only)
  cd_files = ["${path.root}/cidata/*"]
  cd_label = "cidata"

  # QEMU settings
  qemuargs = [
    ["-cpu", "host"],
    ["-machine", "type=q35,accel=kvm"],
  ]

  # Shutdown command
  shutdown_command = "echo 'ubuntu' | sudo -S shutdown -P now"
}

build {
  sources = ["source.qemu.ubuntu-base"]

  # Copy Docker auth config for image pulls (will be removed in cleanup)
  provisioner "file" {
    source      = pathexpand("~/.docker/config.json")
    destination = "/tmp/docker-config.json"
  }

  # Install Docker, ZFS, btrfs, deployer user, pre-pull test images
  provisioner "shell" {
    script          = "${path.root}/scripts/provision.sh"
    execute_command = "echo 'ubuntu' | sudo -S bash '{{.Path}}'"
  }

  # Minimize image size
  provisioner "shell" {
    script          = "${path.root}/scripts/cleanup.sh"
    execute_command = "echo 'ubuntu' | sudo -S bash '{{.Path}}'"
  }
}
