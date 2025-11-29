# VM Integration Tests - Architecture Notes

## CRITICAL: DO NOT TOUCH PRIMARY NETWORK INTERFACES

**NEVER** run commands that modify the host's primary network interfaces:
- **DO NOT** enable promiscuous mode on eth1 or eth1.2
- **DO NOT** create bridges using eth1 or eth1.2 as bridge ports
- **DO NOT** change IP configuration on eth1, eth1.2, or any interface the host uses for connectivity
- **DO NOT** run `brctl addif` or `ip link set master` on production interfaces

These interfaces provide SSH access to charlie. Breaking them requires physical console access to fix.

The ONLY interface you may modify is the tap device itself (tap-vm). If networking doesn't work, document the issue and ask the user - DO NOT attempt workarounds that touch primary interfaces.

The bridge (br-ci0) was set up manually by the user and must not be modified.

## Critical: No "Local Mode" - Always Use VM_HOST

**DO NOT** create special handling for "local" vs "remote" execution. There is ONE code path:

1. Set `VM_HOST` to a resolvable hostname (e.g., `charlie.local.example.org`)
2. SSH to `VM_HOST` to run QEMU commands
3. Test container connects to `VM_HOST:2222` for the VM

This works identically whether:
- You're running tests from charlie itself (VM_HOST=charlie.local.example.org)
- You're running tests from CI on charlie (VM_HOST=charlie.local.example.org)
- You're running tests from a different machine (VM_HOST=charlie.local.example.org)

## Why No Local Mode?

Previous attempts to add "local mode" optimizations have failed repeatedly:

1. **`localhost` from a container means the container, not the host** - This is the fundamental problem. Any code that tries to use `localhost` for "local" execution will break when running in Docker.

2. **`host.docker.internal` is fragile** - It requires `extra_hosts` configuration, doesn't work consistently across Docker versions/platforms, and adds complexity for zero benefit.

3. **SSH to yourself works fine** - SSHing to `charlie.local.example.org` from charlie has negligible overhead and uses the exact same code path as remote execution.

4. **One code path = fewer bugs** - Every "optimization" for local mode doubles the test surface and creates edge cases.

## Environment Variables

Required:
- `VM_HOST` - The resolvable hostname where QEMU runs (e.g., `charlie.local.example.org`)

Optional:
- `VM_USER` - SSH user for VM_HOST (default: current user)
- `VM_SSH_KEY` - SSH key for VM_HOST (default: `~/.ssh/id_rsa`)

## How It Works

```
┌─────────────────┐     SSH      ┌─────────────────┐
│  Test Runner    │─────────────▶│    VM_HOST      │
│  (container)    │              │  (runs QEMU)    │
└─────────────────┘              └─────────────────┘
        │                               │
        │ SSH to VM_HOST:2222           │ QEMU VM
        ▼                               ▼
┌─────────────────────────────────────────────────┐
│                    Test VM                       │
│  (Docker, ZFS, btrfs available for testing)     │
└─────────────────────────────────────────────────┘
```

The test container SSHes to VM_HOST:2222 (the VM's forwarded SSH port). The VM_HOST machine runs QEMU with port forwarding from 2222 to the VM's port 22.

## Running Tests

```bash
# Local development (from charlie or anywhere)
VM_HOST=charlie.local.example.org make test-vm

# CI sets VM_HOST via repository variables
# Same code path, same behavior
```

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
- **Access**: Via DHCP-assigned hostname (e.g., `deployer-vm.local.example.org`)
- **DHCP**: External network DHCP server (via br-ci0 bridge)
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
