#!/bin/bash
# provision.sh - Install packages into base VM image for hlctl integration tests
#
# This runs ONCE during Packer build, not at every test run.
# Heavy operations (apt install, docker pull) happen here so tests start fast.
#
# Guest requirement: Docker Engine + docker compose plugin.
# The deploy user is added to the docker group so hlctl can run docker commands
# over SSH without sudo.
#
# NOTE: No ZFS, no btrfs — hlctl-compose is a docker-compose orchestrator and
# only needs a working Docker daemon on the guest.

set -euo pipefail

echo "==> Waiting for cloud-init to complete..."
cloud-init status --wait

echo "==> Updating package lists..."
apt-get update

echo "==> Installing Docker Engine + compose plugin..."
# Using Docker's official repo for latest stable version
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
  python3

echo "==> Creating deploy user..."
# This is the user hlctl tests SSH in as and run docker commands as.
# docker group membership means `docker` works without sudo over SSH.
useradd -m -s /bin/bash deploy
echo "deploy ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/deploy
usermod -aG docker deploy

# Create .ssh directory for deploy user so cloud-init can add authorized_keys
mkdir -p /home/deploy/.ssh
chmod 700 /home/deploy/.ssh
touch /home/deploy/.ssh/authorized_keys
chmod 600 /home/deploy/.ssh/authorized_keys
chown -R deploy:deploy /home/deploy/.ssh

echo "==> Enabling services..."
systemctl enable docker
systemctl enable qemu-guest-agent
systemctl enable ssh

echo "==> Starting Docker to pre-pull test images..."
# Start Docker now so we can pre-pull images that tests need.
# This eliminates Docker Hub rate limit issues during test runs.
systemctl start docker

# Use Docker Hub credentials if provided (copied by packer file provisioner)
if [[ -f /tmp/docker-config.json ]]; then
  echo "==> Using Docker Hub credentials for authenticated pulls..."
  mkdir -p /root/.docker
  cp /tmp/docker-config.json /root/.docker/config.json
fi

echo "==> Pre-pulling test images..."
# These images are used by integration test fixtures.
# Pre-pulling them into the base image means zero network pulls during tests.
# If you add new images to test fixtures, add them here too.
# IMPORTANT: Use pinned versions only - :latest tags defeat caching.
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
# With multiple NICs (bridge tap + user-mode), this causes boot hangs.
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
#   eth-internal (MAC 52:54:00:00:00:01): user-mode, QEMU internal DHCP - reliable primary path
#   eth-lan (MAC 52:54:00:00:00:02): tap+bridge, external LAN DHCP - optional, for debugging
# MACs are hardcoded in vm-test.sh / launch-vm.sh QEMU args.
# Route metrics: lower = preferred. eth-lan (200) wins over eth-internal (300).
# Note: networkd requires route-metric in both dhcp4 and dhcp6 overrides.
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

# Generate netplan config
netplan generate

echo "==> Cleaning up cloud-init for fresh run..."
# Reset cloud-init so it runs fresh on next boot with new instance-id
cloud-init clean --logs

echo "==> Provisioning complete!"
