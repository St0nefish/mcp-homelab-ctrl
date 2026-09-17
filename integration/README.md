# Workspace VM Integration Test Harness

This directory is the **canonical home** for the shared KVM-based integration
test infrastructure used by both the `hlctrl-deploy` test suite and the
forthcoming `hlctrl-mcp` test suite.

The VM is a 2-disk Ubuntu 24.04 guest with Docker, ZFS, and btrfs:

| Device | Role |
|--------|------|
| `/dev/vda` | Root disk (qcow2 overlay over the base image) |
| `/dev/vdb` | ZFS test disk (5 GiB sparse, `testpool` created by cloud-init) |
| `/dev/vdc` | btrfs test disk (5 GiB sparse, formatted + mounted at `/testbtrfs` by cloud-init) |

All test suites use the same four env vars to reach the VM:

| Variable | Description |
|----------|-------------|
| `VM_GUEST_ADDR` | Hostname or IP of the guest (usually the QEMU host addr) |
| `VM_GUEST_PORT` | SSH port (QEMU user-mode port-forward) |
| `VM_GUEST_USER` | SSH login user inside the VM (`deployer`) |
| `VM_GUEST_SSH_KEY` | Path to the private SSH key authorised in the VM |

---

## Directory layout

```text
integration/
  vm-test.sh              Lifecycle driver (boot / wait-ssh / test-local / stop / clean)
  vm-local-test.sh        Local dev convenience wrapper (keys + boot + cargo test + cleanup)
  vm-build-base.sh        One-time base image build (runs packer remotely)
  vm.conf                 Default configuration (committed)
  vm.conf.local.example   Template for your local overrides (copy to vm.conf.local)
  vm.conf.local           Your local overrides (gitignored)
  VERSION                 major.minor version for base image naming
  qemu/
    launch-vm.sh          Low-level QEMU launcher (local/interactive helper)
    wait-for-ssh.sh       Polls SSH until cloud-init-complete marker appears
  packer/
    base-image.pkr.hcl    Packer build definition (base-ubuntu-zfs)
    variables.pkr.hcl     Packer variable definitions
    cidata/               Packer-time cloud-init (enables ubuntu user for build)
      meta-data
      user-data
    scripts/
      provision.sh        Installs Docker + ZFS + btrfs + deployer user + pre-pulled images
      cleanup.sh          Minimises image size (apt cache, logs, Docker credentials)
  cloud-init/             Per-run cloud-init (generates testpool, btrfs, SSH keys)
    user-data.yaml.j2     Template (variables: {{ ssh_public_key }}, {{ extra_ssh_key }})
    meta-data.yaml        Static meta-data reference (vm-test.sh generates the real one)
  scripts/
    version.sh            Computes next/latest image version from VERSION + VM_IMAGE_DIR
    check-deps.sh         Validates host prerequisites (run on the KVM host)
```

---

## Host prerequisites

The KVM host (`VM_HOST_ADDR`, default `charlie` / `charlie-deployer`) needs:

### Required packages

```bash
sudo apt install qemu-system-x86 qemu-utils cloud-image-utils
# packer: https://developer.hashicorp.com/packer/install
```

### KVM access

```bash
# User must be in the kvm group
sudo usermod -aG kvm deployer
```

### Directories

```bash
sudo mkdir -p /var/lib/qemu/images /var/lib/qemu/transient
sudo chgrp kvm /var/lib/qemu/images /var/lib/qemu/transient
sudo chmod g+w  /var/lib/qemu/images /var/lib/qemu/transient
```

The `deployer` user (or whatever `VM_HOST_USER` is) must be able to write both.
Override paths via `VM_IMAGE_DIR` / `VM_RUN_DIR`.

### Passwordless sudo (tap devices — bridge mode only)

Only needed when `VM_BRIDGE` is set (local interactive debugging, not CI):

```text
# /etc/sudoers.d/deployer
deployer ALL=(root) NOPASSWD: /usr/bin/ip tuntap add dev tap-vm-* mode tap user deployer
deployer ALL=(root) NOPASSWD: /usr/bin/ip link delete tap-vm-*
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* master *
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* up
```

CI always runs with `VM_BRIDGE` empty (user-mode-only networking) — tap sudo
rules are NOT exercised by CI.

### Disk space

- Base image (once): ~3–5 GiB after compression
- Per-run ephemeral disks: 1× qcow2 overlay (~50–200 MiB + writes) + 2× 5 GiB
  sparse qcow2 (actual allocation tiny until data is written)

---

## One-time: build the base image

The base image (`base-ubuntu-zfs-<version>.qcow2`) must exist on `VM_IMAGE_DIR`
before any tests can run. Build it once (and rebuild whenever `packer/` changes):

```bash
# From your dev machine (needs SSH access to the KVM host):
./integration/vm-build-base.sh

# Dry-run to preview what version would be built:
./integration/vm-build-base.sh --dry-run
```

The script:

1. Computes the next patch version from existing images in `VM_IMAGE_DIR`
2. SCPs `integration/packer/` to a temp dir on the KVM host
3. Runs `packer init && packer build` remotely (takes ~10–20 min for DKMS)
4. Moves the output `.qcow2` to `VM_IMAGE_DIR`

---

## Full run sequence

### Step 1 — Generate an ephemeral SSH key pair

```bash
# CI generates a fresh key per run; locally vm-local-test.sh does it automatically.
ssh-keygen -t ed25519 -f /tmp/vm-test-key -N "" -C "vm-test"
export VM_SSH_PUBKEY="$(cat /tmp/vm-test-key.pub)"
export VM_SSH_PRIVATE_KEY="/tmp/vm-test-key"
```

### Step 2 — Boot the 2-disk VM

```bash
./integration/vm-test.sh --boot
```

The script:

- SSHes to `VM_HOST_ADDR` as `VM_HOST_USER`
- Creates three ephemeral qcow2 disks (overlay + zfs-disk + btrfs-disk)
- Renders `cloud-init/user-data.yaml.j2` with the generated SSH public key
- Generates a cloud-init ISO with `cloud-localds`
- Launches QEMU (KVM, q35, `VM_QEMU_MEMORY` / `VM_QEMU_CPUS`, 3 virtio drives,
  user-mode NIC with port-forward on `VM_QEMU_FWD_PORT`)
- Writes a `.run_id_<namespace>` file so `--stop` can clean up the exact disks

### Step 3 — Wait for SSH and cloud-init

```bash
./integration/vm-test.sh --wait-ssh
```

Polls `VM_GUEST_ADDR:VM_GUEST_PORT` with the private key until
`/run/cloud-init-complete` appears (written by the `runcmd` in `user-data.yaml.j2`
after ZFS pool and btrfs mount are ready).

### Step 4 — Run the deploy integration tests

```bash
export VM_GUEST_ADDR="<kvm-host>"   # already set via vm.conf / env
export VM_GUEST_PORT="2222"          # already set via vm.conf / env
export VM_GUEST_USER="deployer"
export VM_GUEST_SSH_KEY="/tmp/vm-test-key"

cargo test -p hlctrl-deploy --test integration -- --ignored --test-threads=1 --nocapture
```

Run a specific module or test:

```bash
cargo test -p hlctrl-deploy --test integration -- --ignored --test-threads=1 zfs
cargo test -p hlctrl-deploy --test integration -- --ignored --test-threads=1 deployment::test_lifecycle_zfs
```

### Step 4 (future) — Run the MCP integration tests

The same four env vars are sufficient:

```bash
# placeholder -- hlctrl-mcp test suite is not yet wired up
cargo test -p hlctrl-mcp --test integration -- --ignored --test-threads=1 --nocapture
```

### Step 5 — Tear down

```bash
./integration/vm-test.sh --stop
```

Kills the QEMU process on the host, removes the three ephemeral qcow2 disks and
cloud-init ISO by their exact RUN_ID, and removes the tap device if one was
created.

---

## Local development shortcut

`vm-local-test.sh` wraps all of the above:

```bash
# Run all deploy tests (generates keys, boots VM, runs cargo test, tears down):
./integration/vm-local-test.sh

# Run a specific module:
./integration/vm-local-test.sh zfs

# Boot and get a shell instead of running tests:
./integration/vm-local-test.sh --shell

# Keep the VM running after tests (for debugging):
./integration/vm-local-test.sh --no-cleanup
```

Prerequisites: `vm.conf.local` must exist with at minimum `VM_HOST_ADDR`,
`VM_HOST_USER`, `VM_IMAGE_DIR`, `VM_RUN_DIR`, and appropriate `VM_GUEST_ADDR` /
`VM_QEMU_FWD_PORT` / `VM_GUEST_PORT`. See `vm.conf.local.example`.

---

## Configuration reference

All variables are set in `vm.conf` (defaults) and overridden by `vm.conf.local`
or environment variables.

| Variable | Default | Description |
|----------|---------|-------------|
| `VM_NAMESPACE` | `ci` | Namespaces tap device, VM name, run-ID file |
| `VM_HOST_ADDR` | `localhost` | Hostname of the KVM hypervisor |
| `VM_HOST_USER` | `deployer` | SSH user on the hypervisor |
| `VM_HOST_SSH_KEY` | _(empty)_ | Path to SSH key for hypervisor access (empty = agent) |
| `VM_GUEST_ADDR` | `localhost` | How to reach the VM guest (usually = VM_HOST_ADDR) |
| `VM_GUEST_PORT` | `2222` | SSH port on the VM guest (port-forward target) |
| `VM_GUEST_USER` | `deployer` | SSH login user inside the VM |
| `VM_QEMU_FWD_PORT` | _(empty)_ | Host port QEMU forwards to VM:22 (empty = no forward) |
| `VM_IMAGE_DIR` | `/var/lib/qemu/images` | Base image storage on hypervisor |
| `VM_RUN_DIR` | `/var/lib/qemu/transient` | Ephemeral disk storage on hypervisor |
| `VM_QEMU_MEMORY` | `4096` | VM RAM in MiB |
| `VM_QEMU_CPUS` | `2` | VM vCPU count |
| `VM_BRIDGE` | `br0` | Bridge for optional NIC2 (empty = user-mode-only, correct for CI) |
| `VM_HOSTNAME` | `hlctrl-testvm` | VM hostname (DHCP registration) |
| `VM_EXTRA_SSH_KEY` | _(empty)_ | Additional SSH public key to inject (local debugging) |
| `VM_BASE_IMAGE_NAME` | `base-ubuntu-zfs` | Image name prefix |
| `VM_BASE_IMAGE` | _(empty)_ | Pin a specific image path (empty = auto-pick latest) |

---

## CI model

The proven CI pattern (from homelab-deployer, adapted here):

```text
ubuntu-latest runner  --SSH-->  charlie (KVM host, user: deployer)
                                   runs: vm-test.sh --boot
                                         vm-test.sh --wait-ssh
                                   then test binary connects back:
                                         VM_GUEST_ADDR=charlie-deployer
                                         VM_GUEST_PORT=<unique high port>
```

### Gitea CI secrets

| Secret | Description |
|--------|-------------|
| `VM_HOST_SSH_KEY` | Private key for `deployer@charlie` (added by CI runner to `ssh-agent`) |

### Gitea CI variables

| Variable | Description |
|----------|-------------|
| `VM_HOST_ADDR` | Hostname of the KVM host (e.g. `charlie-deployer`) |
| `VM_HOST_USER` | SSH user on KVM host (e.g. `deployer`) |
| `VM_IMAGE_DIR` | Base image directory on host (e.g. `/scratch/vms/images`) |
| `VM_RUN_DIR` | Ephemeral disk directory on host (e.g. `/fast/vms/transient`) |

In the workflow, set these additional vars per-run:

```yaml
- name: Compute unique port
  run: |
    PORT=$(( 20000 + (RANDOM % 19999) ))
    echo "VM_QEMU_FWD_PORT=$PORT" >> "$GITHUB_ENV"
    echo "VM_GUEST_PORT=$PORT"    >> "$GITHUB_ENV"

- name: Boot VM
  env:
    VM_GUEST_ADDR: ${{ vars.VM_HOST_ADDR }}   # reach guest via host port-forward
    VM_BRIDGE: ""                              # user-mode-only in CI (critical!)
  run: ./integration/vm-test.sh --boot

- name: Wait for SSH
  run: ./integration/vm-test.sh --wait-ssh

- name: Run deploy tests
  env:
    VM_GUEST_SSH_KEY: ${{ env.VM_SSH_PRIVATE_KEY }}
  run: |
    cargo test -p hlctrl-deploy --test integration \
      -- --ignored --test-threads=1 --nocapture

- name: Stop VM (always)
  if: always()
  run: ./integration/vm-test.sh --stop
```

**Critical**: `VM_BRIDGE` must be empty in CI. A bridge NIC gives the guest a
second default route, causing SSH port-forward TCP connections to egress the
wrong interface (handshake completes, no data flows). One user-mode NIC = one
default route = reliable port-forward.

---

## Note on existing per-crate harnesses

- `crates/hlctrl-deploy/tests/integration/cloud-init/` — left in place; the
  `cloud-init/user-data.yaml.j2` there is identical to `integration/cloud-init/`
  here. `integration/` is now the canonical copy.

- `crates/hlctrl-cli/tests/integration/` — this is a separate, **single-disk**
  Docker-only harness for the hlctrl-cli crate. It is NOT sufficient for deploy
  or MCP tests (which need ZFS + btrfs). It is left untouched and is slated to
  be retired/redirected to this shared harness in a future cleanup.

---

## Networking notes

### Why `VM_BRIDGE=""` in CI

With `VM_BRIDGE` empty:

- Only NIC1 (user-mode, `eth-internal`, MAC `52:54:00:00:00:01`) is created.
- QEMU's internal DHCP serves NIC1; the VM gets a single default route.
- QEMU's user-mode port-forward (`hostfwd=tcp:0.0.0.0:<port>-:22`) is bound on
  all interfaces of the QEMU host so CI containers can reach it.

With `VM_BRIDGE` set (local debugging only):

- NIC2 (`eth-lan`, MAC `52:54:00:00:00:02`) is added via tap+bridge.
- The VM gets a real LAN IP from external DHCP.
- **Do not set this in CI** — the second default route breaks the port-forward.

### MAC addresses

The two MACs are hardcoded in both `packer/scripts/provision.sh` (netplan) and
in `vm-test.sh` / `qemu/launch-vm.sh` (QEMU `-device` args). If you change one,
update both.
