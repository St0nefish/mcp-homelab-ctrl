# VM-Based Integration Testing Infrastructure

## Goal

Replace DinD (Docker-in-Docker) with real VMs for integration testing to enable:
- ZFS snapshot/rollback testing
- Btrfs snapshot/rollback testing
- LVM snapshot testing
- Git-based rollback testing
- Full healthcheck → failure → rollback flow testing

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Build Time (Packer)                      │
├─────────────────────────────────────────────────────────────────┤
│  Packer template + provision scripts                            │
│       ↓                                                         │
│  Base qcow2 image stored on charlie                               │
│  (Ubuntu + ZFS + btrfs + LVM + Docker + cloud-init)             │
└─────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────┐
│                      Test Time (QEMU)                           │
├─────────────────────────────────────────────────────────────────┤
│  1. Create overlay qcow2 (backed by base image)                 │
│  2. Generate cloud-init ISO (SSH keys, test config)             │
│  3. Boot VM with QEMU (KVM acceleration)                        │
│  4. Wait for SSH ready                                          │
│  5. pytest runs tests via SSH (same interface as DinD)          │
│  6. Kill VM                                                     │
│  7. Delete overlay + ISO (clean slate)                          │
└─────────────────────────────────────────────────────────────────┘
```

## Components

### 1. Base VM Image (Packer)

**Template**: `base-image.pkr.hcl`

**Base OS**: Ubuntu 24.04 LTS (or Debian 12)
- Minimal server install
- No GUI/desktop packages

**Pre-installed packages**:
- `zfsutils-linux` - ZFS userspace tools
- `btrfs-progs` - Btrfs tools
- `lvm2` - LVM tools
- `docker-ce`, `docker-compose-plugin` - Container runtime
- `openssh-server` - SSH access
- `cloud-init` - First-boot configuration
- `qemu-guest-agent` - VM integration
- `python3` - For test helpers if needed
- `rsync`, `git` - Deployment tools

**Storage layout inside VM**:
```
/dev/vda     - Root filesystem (ext4, ~10GB)
/dev/vdb     - ZFS test pool (raw, ~5GB)
/dev/vdc     - Btrfs test volume (~5GB)
/dev/vdd     - LVM test PV (~5GB)
```

Multiple virtual disks allow testing each filesystem type independently.

**Image size target**: ~2-3GB compressed

### 2. cloud-init Configuration

**meta-data**: Instance identity
```yaml
instance-id: test-vm-${RUN_ID}
local-hostname: test-node
```

**user-data**: Per-run configuration
```yaml
#cloud-config
users:
  - name: deploy
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ${SSH_PUBLIC_KEY}

# Ensure services are ready
runcmd:
  - systemctl enable --now docker
  - zpool create testpool /dev/vdb || true
  - mkfs.btrfs /dev/vdc || true
  - pvcreate /dev/vdd && vgcreate testvg /dev/vdd || true
```

Generated as ISO for NoCloud datasource:
```bash
cloud-localds cloud-init.iso user-data meta-data
```

### 3. QEMU Launch Script

```bash
qemu-system-x86_64 \
  -name test-node \
  -machine type=q35,accel=kvm \
  -cpu host \
  -m 4096 \
  -smp 2 \
  -nographic \
  -serial mon:stdio \
  \
  # Root disk (overlay backed by base image)
  -drive file=overlay.qcow2,format=qcow2,if=virtio \
  \
  # Additional disks for filesystem testing
  -drive file=zfs-disk.qcow2,format=qcow2,if=virtio \
  -drive file=btrfs-disk.qcow2,format=qcow2,if=virtio \
  -drive file=lvm-disk.qcow2,format=qcow2,if=virtio \
  \
  # cloud-init config
  -drive file=cloud-init.iso,format=raw,if=virtio,readonly=on \
  \
  # Networking - user mode with port forward
  -netdev user,id=net0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=net0
```

### 4. Test Harness (pytest fixtures)

**New fixture**: `vm_test_node` (alternative to `test_node`)

```python
@pytest.fixture(scope="session")
def vm_test_node() -> Iterator[NodeInfo]:
    """Boot a real VM for integration testing."""

    # Create overlay from base image
    overlay = create_overlay_disk(BASE_IMAGE_PATH)

    # Create additional test disks
    zfs_disk = create_empty_disk("zfs-disk.qcow2", "5G")
    btrfs_disk = create_empty_disk("btrfs-disk.qcow2", "5G")
    lvm_disk = create_empty_disk("lvm-disk.qcow2", "5G")

    # Generate cloud-init ISO with SSH key
    cloud_init_iso = generate_cloud_init_iso(SSH_PUBLIC_KEY)

    # Boot VM
    vm_process = start_qemu_vm(
        overlay=overlay,
        extra_disks=[zfs_disk, btrfs_disk, lvm_disk],
        cloud_init=cloud_init_iso,
        ssh_port=2222,
    )

    # Wait for SSH
    wait_for_ssh("localhost", 2222, timeout=60)

    yield NodeInfo(
        host="localhost",
        user="deploy",
        port=2222,
        ssh_key_path=SSH_PRIVATE_KEY,
    )

    # Cleanup
    vm_process.terminate()
    cleanup_disks([overlay, zfs_disk, btrfs_disk, lvm_disk, cloud_init_iso])
```

**Fixture selection**: Environment variable or pytest marker
```python
@pytest.fixture(scope="session")
def test_node(request) -> Iterator[NodeInfo]:
    """Select DinD or VM based on environment."""
    if os.environ.get("USE_VM_TESTS"):
        yield from vm_test_node()
    else:
        yield from dind_test_node()
```

### 5. Directory Structure

```
deployer/tests/integration/
├── vm/
│   ├── PLAN.md                    # This document
│   ├── Makefile                   # Build/run targets
│   ├── packer/
│   │   ├── base-image.pkr.hcl     # Packer template
│   │   ├── variables.pkr.hcl      # Variables (paths, versions)
│   │   └── scripts/
│   │       ├── provision.sh       # Install packages
│   │       ├── setup-zfs.sh       # ZFS-specific setup
│   │       └── cleanup.sh         # Minimize image size
│   ├── cloud-init/
│   │   ├── user-data.yaml.j2      # Jinja2 template
│   │   └── meta-data.yaml
│   ├── qemu/
│   │   ├── launch-vm.sh           # QEMU launch script
│   │   └── wait-for-ssh.sh        # SSH readiness check
│   └── .gitignore                 # *.qcow2, *.iso
├── conftest.py                    # Updated with VM fixtures
├── test_integration_*.py          # Existing tests (work with both)
└── ...
```

### 6. Makefile Targets

```makefile
# Image management
vm-build-base:        # Build base image with Packer (slow, occasional)
vm-rebuild-base:      # Force rebuild base image

# Testing
vm-test:              # Run integration tests against VM
vm-test-zfs:          # Run only ZFS-related tests
vm-test-btrfs:        # Run only btrfs-related tests

# Development
vm-shell:             # Boot VM and drop into SSH shell
vm-start:             # Start VM in background
vm-stop:              # Stop running VM
vm-status:            # Show VM status

# Cleanup
vm-clean:             # Remove overlay disks and ISOs
vm-clean-all:         # Also remove base image
```

### 7. CI Integration (Gitea Actions)

```yaml
# .gitea/workflows/test.yml
name: Tests

on: [push, pull_request]

jobs:
  unit-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make test-unit

  integration-tests-dind:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make test-integration  # Existing DinD tests

  integration-tests-vm:
    runs-on: [self-hosted, charlie]  # Runs on charlie with KVM
    steps:
      - uses: actions/checkout@v4
      - name: Check base image exists
        run: |
          if [ ! -f /var/lib/homelab-test/base-ubuntu-zfs.qcow2 ]; then
            make vm-build-base
          fi
      - name: Run VM integration tests
        run: USE_VM_TESTS=1 make test-integration
```

### 8. Storage on Charlie

**Base image location**: `/var/lib/homelab-test/images/`
```
/var/lib/homelab-test/
├── images/
│   ├── base-ubuntu-zfs-20250127.qcow2      # Built images
│   ├── base-ubuntu-zfs-20250127.qcow2.sha256
│   └── latest -> base-ubuntu-zfs-20250127.qcow2
└── tmp/
    └── ...                                  # Ephemeral test disks
```

**Cleanup policy**: Keep last 3 base images, delete older

### 9. cockpit-machines Setup

For manual debugging/inspection:

```bash
# Install (if not already)
apt install cockpit-machines

# Access at https://charlie:9090
# Can view/manage test VMs if started via libvirt
# For QEMU-direct VMs, use for system monitoring
```

---

## Implementation Phases

### Phase 1: Foundation
- [ ] Create directory structure
- [ ] Write Packer template for base image
- [ ] Write provisioning scripts (ZFS, btrfs, Docker)
- [ ] Test manual image build on charlie

### Phase 2: Test Harness
- [ ] Write QEMU launch script
- [ ] Write cloud-init templates
- [ ] Create `vm_test_node` pytest fixture
- [ ] Verify existing tests work against VM

### Phase 3: Filesystem Tests
- [ ] Write ZFS snapshot/rollback integration tests
- [ ] Write btrfs snapshot/rollback integration tests
- [ ] Write LVM snapshot integration tests (if desired)
- [ ] Write git-based rollback integration tests

### Phase 4: CI Integration
- [ ] Set up self-hosted runner on charlie
- [ ] Create Gitea Actions workflow
- [ ] Test full CI pipeline

### Phase 5: Rollback Implementation
- [ ] Implement git-based rollback (default strategy)
- [ ] Implement btrfs snapshot support
- [ ] Update deployment.py with strategy selection
- [ ] Full end-to-end rollback tests

---

## Design Decisions

1. **Single VM target**: One VM for all VM-based tests. KISS principle - no parallel VMs or complex orchestration.

2. **No parallel tests**: Keep infrastructure lightweight. Tests run sequentially within the VM.

3. **Base image updates**: On-demand only. Rebuild when dependencies change, not on a schedule.

4. **DinD coexistence**: Keep DinD for tests without filesystem dependencies. Slow migration - VM only for tests that actually need ZFS/btrfs.

5. **Test markers**: Use `@pytest.mark.zfs` and `@pytest.mark.btrfs` to tag tests requiring real filesystems. Unmarked tests run on DinD (faster CI feedback).

---

## Dependencies

**On charlie (test host)**:
- QEMU/KVM: `apt install qemu-system-x86 qemu-utils`
- cloud-utils: `apt install cloud-image-utils`
- Packer: Download from hashicorp.com
- cockpit-machines: `apt install cockpit-machines`

**In repository**:
- Packer templates (HCL)
- cloud-init configs
- pytest fixtures
- Makefile

---

## Success Criteria

1. Can build base VM image from scratch with `make vm-build-base`
2. Can run existing integration tests against VM with `USE_VM_TESTS=1 make test-integration`
3. Can test ZFS snapshot → deploy → healthcheck fail → rollback → verify restored state
4. Can test btrfs snapshot → deploy → healthcheck fail → rollback → verify restored state
5. CI runs VM tests on charlie automatically
6. Clean system every test run (no state leakage between tests)
