#!/bin/bash
# provision.sh - Install packages into base VM image
#
# This runs ONCE during Packer build, not at every test run.
# Heavy operations (apt install, DKMS compile) happen here so tests start fast.

set -euo pipefail

echo "==> Waiting for cloud-init to complete..."
cloud-init status --wait

echo "==> Updating package lists..."
apt-get update

echo "==> Installing ZFS..."
# ZFS is in Ubuntu's universe repo, included by default in cloud images
# This triggers DKMS kernel module build - slow, but only happens at image build
apt-get install -y zfsutils-linux

echo "==> Installing btrfs tools..."
# btrfs is in-kernel, we just need userspace tools
apt-get install -y btrfs-progs

echo "==> Installing Docker..."
# Using Docker's official repo for latest stable version
apt-get install -y ca-certificates curl gnupg

install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
chmod a+r /etc/apt/keyrings/docker.gpg

echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list

apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

echo "==> Installing additional tools..."
apt-get install -y \
    openssh-server \
    qemu-guest-agent \
    rsync \
    git \
    python3

echo "==> Creating deploy user..."
# This is the user our tests will SSH in as
useradd -m -s /bin/bash deploy
echo "deploy ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/deploy
usermod -aG docker deploy

echo "==> Enabling services..."
systemctl enable docker
systemctl enable qemu-guest-agent
systemctl enable ssh

echo "==> Provisioning complete!"
