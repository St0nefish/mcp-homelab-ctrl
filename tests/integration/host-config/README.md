# VM Host Configuration

Configuration files for the QEMU host machine (e.g., charlie) that runs VM integration tests.

## Directory Structure

```text
host-config/
├── README.md           # This file
└── sudoers.d/
    └── deployer        # Sudo permissions for deployer user
```

## Installation

### sudoers.d/deployer

Grants the `deployer` user passwordless sudo for specific commands needed by VM tests:

- Network device management (namespaced tap devices: `tap-vm-*`)
- ZFS operations for deployment testing
- Filesystem operations (chown, chmod, mkdir)

**Install:**

```bash
sudo cp sudoers.d/deployer /etc/sudoers.d/deployer
sudo chmod 440 /etc/sudoers.d/deployer
sudo visudo -c  # Verify syntax
```

**Or via SSH:**

```bash
scp sudoers.d/deployer charlie:/tmp/
ssh charlie "sudo mv /tmp/deployer /etc/sudoers.d/ && sudo chmod 440 /etc/sudoers.d/deployer"
```

## Prerequisites

The host machine needs:

1. `deployer` user with SSH key access
2. QEMU/KVM installed (`qemu-system-x86_64`, `qemu-img`)
3. `cloud-localds` for cloud-init ISO generation
4. Network bridge configured (e.g., `br-ci0`)
5. Directories for images and transient files:
   - `VM_IMAGE_DIR` (e.g., `/scratch/vms/images`) - persistent base images
   - `VM_RUN_DIR` (e.g., `/fast/vms/transient`) - ephemeral test disks

## Namespace Support

The sudoers config uses wildcards (`tap-vm-*`) to support namespaced resources:

- `tap-vm-ci` - CI test runs
- `tap-vm-local` - Local development runs
- `tap-vm-ci-12345` - Future parallel CI runs

This allows CI and local tests to run simultaneously without conflicts.
