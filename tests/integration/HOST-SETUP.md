# VM Host Setup Guide

This document describes how to set up the `deployer` user on the VM_HOST (the hypervisor that runs QEMU).

## Overview

The CI pipeline SSHes to VM_HOST as the `deployer` user to:
1. Create/manage tap network devices (requires sudo)
2. Run QEMU with KVM acceleration (requires kvm group)
3. Manage disk images and ephemeral files

## 1. Create User

```bash
sudo useradd -m -s /bin/bash deployer
```

## 2. Required Groups

### kvm group (for KVM acceleration)

```bash
sudo usermod -aG kvm deployer
```

This provides access to `/dev/kvm` for hardware virtualization.

Verify:
```bash
ls -la /dev/kvm
# Should show: crw-rw---- 1 root kvm ...
```

## 3. Sudo Configuration (Restricted Commands)

The deployer user needs passwordless sudo for **only** the following network commands:

Create `/etc/sudoers.d/deployer`:

```bash
sudo visudo -f /etc/sudoers.d/deployer
```

Contents:
```
# VM Integration Test - Network device management
# Allows tap device operations on tap-vm-* devices (namespaced for parallel runs)
# Examples: tap-vm-local, tap-vm-ci-12345

deployer ALL=(root) NOPASSWD: /usr/bin/ip tuntap add dev tap-vm-* mode tap user deployer
deployer ALL=(root) NOPASSWD: /usr/bin/ip link delete tap-vm-*
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* master *
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* up
```

This restricts sudo to:
- Creating tap devices named `tap-vm-*` owned by `deployer`
- Deleting `tap-vm-*` devices
- Attaching `tap-vm-*` to any bridge
- Bringing `tap-vm-*` up

**Security note**: The wildcard in `master *` allows attaching to any bridge. To restrict to a specific bridge (e.g., `br-ci0`), use:
```
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* master br-ci0
```

## 4. Directory Setup

Create the required directories with kvm group ownership (allows any kvm group member to use them):

```bash
# Image directory (base images, persistent)
sudo mkdir -p /var/lib/qemu/images
sudo chgrp kvm /var/lib/qemu/images
sudo chmod g+w /var/lib/qemu/images

# Transient directory (ephemeral disks, can be on tmpfs for speed)
sudo mkdir -p /var/lib/qemu/transient
sudo chgrp kvm /var/lib/qemu/transient
sudo chmod g+w /var/lib/qemu/transient
```

Or configure different paths via Gitea variables:
- `VM_IMAGE_DIR` - where base images are stored
- `VM_RUN_DIR` - where ephemeral disks go (overlay, ZFS disk, btrfs disk, cloud-init ISO)

**Note**: Using kvm group ownership means any user in the kvm group (including deployer) can read/write these directories.

## 5. SSH Key Authorization

Add the CI runner's public key to the deployer user:

```bash
sudo mkdir -p ~deployer/.ssh
sudo chmod 700 ~deployer/.ssh
echo "YOUR_PUBLIC_KEY_HERE" | sudo tee ~deployer/.ssh/authorized_keys
sudo chmod 600 ~deployer/.ssh/authorized_keys
sudo chown -R deployer:deployer ~deployer/.ssh
```

The corresponding private key should be stored in Gitea as secret `VM_HOST_SSH_KEY`.

## 6. Required Packages

The VM_HOST needs these packages installed:

```bash
# Debian/Ubuntu
sudo apt install qemu-system-x86 qemu-utils cloud-image-utils packer

# Arch Linux
sudo pacman -S qemu-full cloud-utils packer
```

## 7. Bridge Configuration

The host needs a bridge for VM LAN access. This is typically pre-configured on the hypervisor.

Example bridge setup (for reference only - usually done during host setup):
```bash
# Create bridge (DO NOT run on production systems without understanding impact)
sudo ip link add br0 type bridge
sudo ip link set br0 up
# ... additional configuration for your network
```

**WARNING**: Do not modify production network interfaces. See CLAUDE.md for critical warnings.

## 8. Verification Checklist

Run these as the `deployer` user to verify setup:

```bash
# 1. Check kvm access
ls -la /dev/kvm
# Expected: readable/writable

# 2. Check sudo commands work (using namespaced device name)
sudo /usr/bin/ip tuntap add dev tap-vm-test mode tap user deployer
sudo /usr/bin/ip link set tap-vm-test up
sudo /usr/bin/ip link delete tap-vm-test
# Expected: all succeed without password prompt

# 3. Check directory access
touch /var/lib/qemu/images/test && rm /var/lib/qemu/images/test
touch /var/lib/qemu/transient/test && rm /var/lib/qemu/transient/test
# Expected: both succeed

# 4. Check required binaries
which qemu-system-x86_64 qemu-img cloud-localds
# Expected: all found

# 5. Check bridge exists
ip link show br0
# Expected: bridge interface shown
```

## Summary

| Requirement | Configuration |
|-------------|---------------|
| User | `deployer` with home directory |
| Groups | `kvm` |
| Sudo | Passwordless for specific `ip` commands only |
| Directories | `VM_IMAGE_DIR`, `VM_RUN_DIR` owned by deployer |
| SSH | Public key in `~deployer/.ssh/authorized_keys` |
| Packages | qemu-system-x86, qemu-utils, cloud-image-utils |

## Gitea Configuration

After setting up the user, configure these in Gitea:

**Secrets:**
- `VM_HOST_SSH_KEY` - Private key for SSH to deployer@VM_HOST

**Variables (optional, have defaults):**
- `VM_HOST_ADDR` - Hostname (default: `localhost`)
- `VM_HOST_USER` - Username (default: `deployer`)
- `VM_IMAGE_DIR` - Image path (default: `/var/lib/qemu/images`)
- `VM_RUN_DIR` - Transient path (default: `/var/lib/qemu/transient`)
- `VM_BRIDGE` - Bridge name (default: `br0`)
- `VM_EXTRA_SSH_KEY` - Additional SSH key to inject into VM (for debugging)
