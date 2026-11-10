#!/bin/bash
# provision.sh - Install packages into base VM image (base-ubuntu-zfs-ctrl)
#
# Runs ONCE during Packer build, not at every test run.
# Heavy operations (apt install, DKMS compile) happen here so tests start fast.
#
# The resulting image provides:
#   - Docker Engine + compose plugin
#   - ZFS (zfsutils-linux) -- triggers DKMS kernel module compile
#   - btrfs userspace tools (btrfs-progs)
#   - NFS server (nfs-kernel-server) and sanoid, for the helper suite's share and sanoid cases
#   - deployer user (docker group, passwordless sudo, pre-seeded .ssh dir)
#   - Pre-pulled test container images
#   - Dual-NIC netplan config (eth-internal + eth-lan, MAC-based)

set -euo pipefail

echo "==> Waiting for cloud-init to complete..."
cloud-init status --wait

echo "==> Updating package lists..."
apt-get update

echo "==> Installing ZFS..."
# ZFS is in Ubuntu's universe repo, included by default in cloud images.
# This triggers DKMS kernel module build -- slow, but only happens at image build.
apt-get install -y zfsutils-linux

echo "==> Installing btrfs tools..."
# btrfs is in-kernel; we just need the userspace tools.
apt-get install -y btrfs-progs

echo "==> Installing Docker..."
apt-get install -y ca-certificates curl gnupg

install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
chmod a+r /etc/apt/keyrings/docker.gpg

echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" >/etc/apt/sources.list.d/docker.list

apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

echo "==> Installing additional tools..."
apt-get install -y \
  openssh-server \
  qemu-guest-agent \
  rsync \
  git \
  python3 \
  nfs-kernel-server \
  sanoid

echo "==> Creating deployer user..."
# This is the user all tests SSH in as.
useradd -m -s /bin/bash deployer
echo "deployer ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/deployer
usermod -aG docker deployer

# Pre-create .ssh dir so cloud-init can add authorized_keys
mkdir -p /home/deployer/.ssh
chmod 700 /home/deployer/.ssh
touch /home/deployer/.ssh/authorized_keys
chmod 600 /home/deployer/.ssh/authorized_keys
chown -R deployer:deployer /home/deployer/.ssh

echo "==> Enabling services..."
systemctl enable docker
systemctl enable qemu-guest-agent
systemctl enable ssh

echo "==> Starting Docker to pre-pull test images..."
systemctl start docker

# Use Docker Hub credentials if provided (copied by packer file provisioner)
if [[ -f /tmp/docker-config.json ]]; then
  echo "==> Using Docker Hub credentials for authenticated pulls..."
  mkdir -p /root/.docker
  cp /tmp/docker-config.json /root/.docker/config.json
fi

echo "==> Pre-pulling test images..."
# These images are used by integration test fixtures.
# Pre-pulling them into the base image avoids Docker Hub rate limit issues
# during tests. Add new images here whenever test fixtures reference new ones.
# IMPORTANT: Use pinned versions only -- :latest tags defeat caching.
TEST_IMAGES=(
  "alpine:3.21"
  "busybox:1.37"
  "nginx:1.25-alpine"
  "nginx:1.26-alpine"
  "redis:7-alpine"
  "python:3.11-alpine"
  "curlimages/curl:8.11.0"
)

for image in "${TEST_IMAGES[@]}"; do
  echo "  Pulling $image..."
  docker pull "$image"
done

echo "==> Pre-pulled ${#TEST_IMAGES[@]} images"
docker images

echo "==> Configuring systemd-networkd-wait-online for multi-NIC..."
# By default, systemd-networkd-wait-online waits for ALL interfaces to be ready.
# With NIC1 (user-mode) + optional NIC2 (bridge+tap), this can cause boot hangs.
# Override to wait for ANY interface instead.
mkdir -p /etc/systemd/system/systemd-networkd-wait-online.service.d
cat >/etc/systemd/system/systemd-networkd-wait-online.service.d/override.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/lib/systemd/systemd-networkd-wait-online --any
EOF

echo "==> Configuring netplan for dual-NIC setup..."
# Remove cloud-init's default network config
rm -f /etc/netplan/50-cloud-init.yaml

# Create netplan config with explicit MAC-based interface naming:
#   eth-internal (MAC 52:54:00:00:00:01): user-mode NIC, QEMU internal DHCP
#   eth-lan (MAC 52:54:00:00:00:02): tap+bridge, external LAN DHCP (optional)
# MACs are hardcoded here and in qemu/launch-vm.sh / vm-test.sh QEMU args.
# Route metrics: lower = preferred. eth-lan (200) wins over eth-internal (300)
# when both are up (local/interactive mode with bridge).
cat >/etc/netplan/99-vm-network.yaml <<'EOF'
network:
  version: 2
  ethernets:
    eth-internal:
      match:
        macaddress: "52:54:00:00:00:01"
      set-name: eth-internal
      dhcp4: true
      dhcp-identifier: mac
      dhcp4-overrides:
        route-metric: 300
      dhcp6-overrides:
        route-metric: 300
    eth-lan:
      match:
        macaddress: "52:54:00:00:00:02"
      set-name: eth-lan
      dhcp4: true
      dhcp-identifier: mac
      dhcp4-overrides:
        route-metric: 200
      dhcp6-overrides:
        route-metric: 200
      optional: true
EOF

netplan generate

echo "==> Cleaning up cloud-init for fresh run..."
# Reset cloud-init so it runs fresh on next boot with new instance-id
cloud-init clean --logs

echo "==> Provisioning complete!"
