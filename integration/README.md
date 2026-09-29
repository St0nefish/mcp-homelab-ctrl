# Workspace VM Integration Test Harness

This directory is the **canonical home** for the shared KVM-based integration
test infrastructure used by the `hlctrl-deploy`, `hlctrl-mcp`, `hlctrl-compose`,
`hlctrl-core` and `hlctrl-cli` integration suites.

The VM is a 2-disk Ubuntu 24.04 guest with Docker, ZFS, and btrfs:

| Device | Role |
|--------|------|
| `/dev/vda` | Root disk (qcow2 overlay over the base image) |
| `/dev/vdb` | ZFS test disk (5 GiB sparse, `testpool` created by cloud-init) |
| `/dev/vdc` | btrfs test disk (5 GiB sparse, formatted + mounted at `/testbtrfs` by cloud-init) |

All test suites use the same four env vars to reach the VM:

| Variable | Description |
|----------|-------------|
| `VM_GUEST_ADDR` | Hostname or IP of the guest (the guest's LAN hostname in CI; the QEMU host addr with a port-forward locally) |
| `VM_GUEST_PORT` | SSH port (`22` in CI; the `VM_QEMU_FWD_PORT` port-forward locally) |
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

Only needed when `VM_BRIDGE` is set (CI sets `br-ci0`; locally, leave it
empty to skip this):

```text
# /etc/sudoers.d/deployer
deployer ALL=(root) NOPASSWD: /usr/bin/ip tuntap add dev tap-vm-* mode tap user deployer
deployer ALL=(root) NOPASSWD: /usr/bin/ip link delete tap-vm-*
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* master *
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* up
```

The release pipeline's `integration-tests` job runs with `VM_BRIDGE=br-ci0`,
so it exercises these rules.

### Disk space

- Base image (once): ~3–5 GiB after compression
- Per-run ephemeral disks: 1× qcow2 overlay (~50–200 MiB + writes) + 2× 5 GiB
  sparse qcow2 (actual allocation tiny until data is written)

---

## One-time: build the base image

The base image (`base-ubuntu-zfs-<version>.qcow2`) must exist on `VM_IMAGE_DIR`
before any tests can run. Build it once by hand; after that `dev.yaml` rebuilds it (with the next patch
version) on every push to `master` that changes `packer/`:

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
  user-mode NIC, with a port-forward on `VM_QEMU_FWD_PORT` if set, plus a
  tap NIC on `VM_BRIDGE` if set)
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

### Step 4b — Run the MCP integration tests

The same four env vars are sufficient:

```bash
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
| `VM_BRIDGE` | `br0` | Bridge for optional NIC2 (empty = user-mode-only; CI sets `br-ci0`) |
| `VM_HOSTNAME` | `hlctrl-testvm` | VM hostname (DHCP registration) |
| `VM_EXTRA_SSH_KEY` | _(empty)_ | Additional SSH public key to inject (local debugging) |
| `VM_BASE_IMAGE_NAME` | `base-ubuntu-zfs` | Image name prefix |
| `VM_BASE_IMAGE` | _(empty)_ | Pin a specific image path (empty = auto-pick latest) |

---

## CI model

CI boots the VM on the KVM host and runs the suites against it; the runner
never runs QEMU itself.

| Workflow | What it does with the VM suite |
|----------|--------------------------------|
| `ci.yaml` (pull requests) | Compile-checks the integration targets only (`cargo test --workspace --all-targets --no-run`). Never boots a VM; the `#[ignore]`d tests do not run. |
| `dev.yaml` (push to `master`) | Rebuilds the `ci-test` image when `integration/ci-test-image/` changes, and the VM base image when `integration/packer/` changes. Runs no tests. |
| `release.yaml` (`integration-tests` job) | Boots the VM and runs all five suites. Runs only when a release is published, at the tagged commit; never on a push to `master` or on a PR. `publish` needs it to pass. |

```text
ubuntu-latest runner  --SSH-->  charlie (KVM host, user: deployer)
                                   runs: vm-test.sh --boot
                                         (QEMU: NIC1 user-mode + NIC2 tap on br-ci0)
guest gets a DHCP lease on the LAN; pfSense Unbound registers
  hlctrl-testvm-ci-<run_id>.local.example.org
runner runs: vm-test.sh --wait-ssh, --compose-up, --compose-test
  ci-test container --SSH:22--> hlctrl-testvm-ci-<run_id>.local.example.org
```

### `integration-tests` job

Job-level environment:

| Variable | Value |
|----------|-------|
| `VM_HOST_ADDR` | `vars.VM_HOST_ADDR`, default `charlie.local.example.org` |
| `VM_HOST_USER` | `vars.VM_HOST_USER`, default `deployer` |
| `VM_IMAGE_DIR` / `VM_RUN_DIR` | `vars.VM_IMAGE_DIR` / `vars.VM_RUN_DIR` (no default in the workflow; `vm.conf` supplies one if unset) |
| `VM_BRIDGE` | `br-ci0` |
| `VM_EXTRA_SSH_KEY` | `vars.VM_EXTRA_SSH_KEY` |
| `VM_DEBUG` | `vars.VM_DEBUG`, default `1` |
| `VM_NAMESPACE` | `ci-<run_id>` |
| `VM_GUEST_ADDR` | `hlctrl-testvm-ci-<run_id>.local.example.org` (`VM_HOSTNAME` + `-` + `VM_NAMESPACE`) |
| `VM_GUEST_PORT` | `22` (no port-forward, `VM_QEMU_FWD_PORT` unset) |
| `GITEA_URL` / `GITEA_OWNER` / `GITEA_REPO` | `git.example.org` / repository owner / `homelab-ctrl` |
| `GITEA_TOKEN` | `secrets.GIT_PUSH_TOKEN` |

Secrets and variables the job reads:

| Name | Kind | Purpose |
|------|------|---------|
| `VM_HOST_SSH_KEY` | secret | Private key for `deployer@charlie`; the job fails if unset |
| `PACKAGE_REGISTRY_TOKEN` | secret | Registry login to pull the `ci-test` image |
| `GIT_PUSH_TOKEN` | secret | Becomes `GITEA_TOKEN` |
| `VM_HOST_ADDR`, `VM_HOST_USER`, `VM_IMAGE_DIR`, `VM_RUN_DIR`, `VM_EXTRA_SSH_KEY`, `VM_DEBUG` | variables | See above |

Steps, in order:

1. Check out the tagged commit; build the app binaries and the five stripped
   integration test binaries (`integration-deploy`, `-mcp`, `-compose`,
   `-core`, `-cli`).
2. Set up SSH to the KVM host; clean up any leftover compose project and VM
   for the namespace (`--compose-down`, `--stop`).
3. Generate an ephemeral ed25519 key; `vm-test.sh --boot` (3 min timeout).
4. `vm-test.sh --wait-ssh` while pulling
   `github.com/St0nefish/mcp-homelab-ctrl/ci-test:latest` (3 min timeout).
5. Resolve `DEPLOY_PREV_SHA` (below).
6. `vm-test.sh --compose-up` (copies the workspace into the namespaced
   `ci-workspace-<namespace>` volume), then `--compose-test` (70 min timeout):
   deploy, mcp, compose, core, cli run in that order inside the `ci-test`
   container; all five run even if an earlier one fails, and the step fails if
   any did.
7. Always: `--compose-down`, then `--stop`.

### `DEPLOY_PREV_SHA`

The `check` job takes the highest stable `v*` tag below the release tag as the
previous release and resolves it to a commit. The `Resolve DEPLOY_PREV_SHA`
step exports that commit (validated as 40-char lowercase hex) to the job
environment; for the first release there is no previous tag and it is left
unset. `hlctrl-deploy`'s `for_ci` reads it (falling back to `HEAD~1` when
unset, and rejecting a malformed value).

`docker-compose.vm-test.yml` does not forward `DEPLOY_PREV_SHA` (nor
`GITEA_*` or `VM_DEBUG`) into the `ci-test` container: the container's
environment is exactly the list in that file. So inside the suites the
exported value is not seen; the lifecycle tests that need it set
`DEPLOY_PREV_SHA` themselves on the `hlctrl-deploy` subprocess they spawn.

### Requirements

- `VM_BRIDGE=br-ci0` requires the tap sudoers rules on the KVM host (see
  Host prerequisites), and DHCP plus DNS registration of the guest hostname on
  that VLAN.
- The `ci-test:latest` image and a base image in `VM_IMAGE_DIR` must exist;
  `dev.yaml` maintains both.

---

## Per-crate test directories

- `crates/hlctrl-test-harness` — the shared Rust harness (`vm`, `ssh`,
  `compose` modules) that every integration suite depends on to reach the VM.
- `crates/hlctrl-cli/tests/integration/` — the CLI binary smoke suite; it uses
  the shared harness and runs as the fifth suite against this VM.
- `crates/hlctrl-deploy/tests/integration/cloud-init/` — a copy of the
  per-run cloud-init files, which differs from `integration/cloud-init/`;
  the VM boot uses `integration/cloud-init/`.

---

## Networking notes

### Bridge networking in CI

The release pipeline sets `VM_BRIDGE=br-ci0`:

- NIC1 (user-mode, `eth-internal`, MAC `52:54:00:00:00:01`) is always created.
- NIC2 (`eth-lan`, MAC `52:54:00:00:00:02`) is added via tap+bridge; the guest
  gets a real LAN IP from external DHCP and pfSense Unbound registers its
  hostname (`<VM_HOSTNAME>-<VM_NAMESPACE>.local.example.org`).
- The netplan route metrics make `eth-lan` (200) the preferred default route
  over `eth-internal` (300), so traffic to the guest uses the LAN NIC.
- No `VM_QEMU_FWD_PORT`, so no port-forward is bound; the suites reach the
  guest by hostname on port 22.

### User-mode only (`VM_BRIDGE=""`)

With `VM_BRIDGE` empty:

- Only NIC1 is created, served by QEMU's internal DHCP.
- If `VM_QEMU_FWD_PORT` is set, the port-forward (`hostfwd=tcp:0.0.0.0:<port>-:22`)
  is bound on all interfaces of the QEMU host, and `VM_GUEST_ADDR` /
  `VM_GUEST_PORT` point at that host and port.

### MAC addresses

The two MACs are hardcoded in both `packer/scripts/provision.sh` (netplan) and
in `vm-test.sh` / `qemu/launch-vm.sh` (QEMU `-device` args). If you change one,
update both.
