# VM Integration Tests - Claude Notes

## Related Docs

- @ARCHITECTURE.md - Container architecture, CI pipeline, test design
- @/TODO.md - Implementation tasks and roadmap

## CRITICAL: DO NOT TOUCH PRIMARY NETWORK INTERFACES

**NEVER** run commands that modify the host's primary network interfaces:

- **DO NOT** enable promiscuous mode on production interfaces
- **DO NOT** create bridges using production interfaces as bridge ports
- **DO NOT** change IP configuration on interfaces the host uses for connectivity
- **DO NOT** run `brctl addif` or `ip link set master` on production interfaces

These interfaces provide SSH access to the host. Breaking them requires physical console access to fix.

The ONLY interface you may modify is the tap device itself (tap-vm). If networking doesn't work, document the issue and ask the user - DO NOT attempt workarounds that touch primary interfaces.

## Environment Variables

There are two SSH targets with separate configuration:

### VM_HOST_* - The hypervisor running QEMU

Where we SSH to execute QEMU commands (boot/stop VM):

- `VM_HOST_ADDR` - Hostname of QEMU host (default: `localhost`)
- `VM_HOST_USER` - SSH user for QEMU host (default: `deployer`)

### VM_GUEST_* - The test VM guest

Where the deployer SSHes to deploy test projects:

- `VM_GUEST_ADDR` - Hostname to reach VM (default: `localhost` via port forward)
- `VM_GUEST_PORT` - SSH port (default: `2222`)
- `VM_GUEST_USER` - SSH user inside VM (default: `deploy`)

## Localhost Mode with Host Networking

When `VM_HOST_ADDR=localhost` (the default), the CI container uses `--network=host` so that:

1. SSH to `localhost` reaches the Docker host's sshd (not the container)
2. The ci-test container can reach `localhost:2222` (QEMU's port forward)

This is handled automatically by:

- CI workflow: `options: --network=host` on the container
- vm-test.sh: Adds `-f docker-compose.vm-local.yml` when `VM_GUEST_ADDR=localhost`

## Running Tests Locally

For local development against a remote QEMU host (e.g., charlie), use the convenience wrapper:

```bash
# Run all VM tests (boots fresh VM, runs tests, cleans up)
make vm-local

# Or directly:
./tests/integration/vm-local-test.sh

# Run specific integration test
./tests/integration/vm-local-test.sh test_btrfs

# Boot VM and get shell access (for debugging)
./tests/integration/vm-local-test.sh --shell

# Keep VM running after tests (skip cleanup)
./tests/integration/vm-local-test.sh --no-cleanup
```

**Prerequisites:**

1. Create `vm.conf.local` with your environment settings (see vm.conf for template)
2. SSH access to VM_HOST_ADDR as VM_HOST_USER
3. Docker running locally

**Example vm.conf.local for charlie:**

```bash
VM_HOST_ADDR="charlie-deployer"
VM_HOST_USER="deployer"
VM_IMAGE_DIR="/scratch/qemu/images"
VM_RUN_DIR="/fast/qemu/transient"
VM_BRIDGE="br-ci0"
VM_GUEST_ADDR="deployer-vm.local.example.org"
VM_GUEST_PORT="22"
VM_EXTRA_SSH_KEY="ssh-ed25519 AAAA... your-key"
```

The script automatically:

- Generates ephemeral SSH keys in `.vm_ssh_keys/`
- Boots a fresh VM with clean ZFS/btrfs disks
- Waits for SSH to be ready
- Runs integration tests via docker (uses vm-test service)
- Stops VM and cleans up on exit (or Ctrl+C)

To run integration tests directly (without docker):

```bash
cargo test --test integration -- --ignored --test-threads=1
```

See @ARCHITECTURE.md for full details on container architecture and CI pipeline.

## Dual-NIC Network Architecture

The VM has two network interfaces for different access patterns:

### NIC 1: User-mode (localhost access)

- **Interface**: `eth-internal`
- **MAC**: `52:54:00:00:00:01`
- **Purpose**: Reliable SSH access via port forwarding
- **Access**: `localhost:2222` from the QEMU host
- **DHCP**: QEMU's internal DHCP (always works)
- **Use case**: CI/CD, tests, primary access path

### NIC 2: Bridge+tap (LAN access)

- **Interface**: `eth-lan`
- **MAC**: `52:54:00:00:00:02`
- **Purpose**: Direct LAN access via host bridge
- **Access**: Via DHCP-assigned hostname
- **DHCP**: External network DHCP server (via bridge)
- **Use case**: Interactive debugging, accessing from other machines

### Why Two NICs?

1. **User-mode is reliable** - QEMU's internal DHCP always works, no external dependencies
2. **Bridge+tap enables LAN access** - VM gets a real IP on the network, accessible from anywhere
3. **Fallback strategy** - If bridge/DHCP fails, user-mode still works

### Key Configuration Details

**systemd-networkd-wait-online**: Must use `--any` flag (baked into base image) so boot doesn't hang waiting for all interfaces. See `packer/scripts/provision.sh`.

**Netplan**: Uses MAC-based matching with `set-name` to assign predictable interface names (`eth-internal`, `eth-lan`). The `eth-lan` interface is marked `optional: true` so boot doesn't hang if external DHCP is unavailable. See `packer/scripts/provision.sh`.

**Hardcoded MACs**: The MAC addresses are hardcoded in both `launch-vm.sh` (QEMU args) and the base image netplan config. If you change them, update both places.

## Cloud-init SSH Key Configuration

SSH keys are added to the existing `deploy` user via cloud-init's `users:` module:

```yaml
users:
  - name: deploy
    ssh_authorized_keys:
      - {{ ssh_public_key }}
      - {{ extra_ssh_key }}
```

**Important**: The `ssh_authorized_keys` option works for existing users (unlike most other user options). Don't use `write_files` for SSH keys - it's fragile and can break cloud-init's SSH management.

See `cloud-init/user-data.yaml.j2` for the template.
