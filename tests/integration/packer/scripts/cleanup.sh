#!/bin/bash
# cleanup.sh - Minimize image size before Packer finalizes it
#
# Removes caches, logs, and temporary files so the qcow2 compresses smaller.
# These would just be recreated at runtime anyway.
#
# NOTE: We intentionally do NOT prune Docker images - they were pre-pulled
# in provision.sh to avoid Docker Hub rate limits during tests.

set -euo pipefail

echo "==> Cleaning apt caches..."
apt-get clean
rm -rf /var/lib/apt/lists/*

echo "==> Removing cloud-init artifacts..."
# cloud-init will re-run with new instance-id at test time
cloud-init clean --logs

echo "==> Clearing logs..."
find /var/log -type f -exec truncate -s 0 {} \;
rm -rf /var/log/*.gz /var/log/*.1

echo "==> Removing temp files..."
rm -rf /tmp/* /var/tmp/*

echo "==> Clearing bash history..."
rm -f /root/.bash_history /home/*/.bash_history

echo "==> Removing Docker credentials..."
# CRITICAL: Remove any Docker Hub credentials used during build
# These were only needed for authenticated image pulls
rm -f /tmp/docker-config.json
rm -rf /root/.docker

echo "==> Zeroing free space for better compression..."
# Write zeros to free space, then delete - helps qcow2 compression
dd if=/dev/zero of=/zero bs=1M 2>/dev/null || true
rm -f /zero
sync

echo "==> Cleanup complete!"
