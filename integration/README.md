# Workspace VM Integration Test Harness

This directory is the **canonical home** for the shared KVM-based integration
test infrastructure used by the `hlctrl-core` (which holds the node-helper
suite), `hlctrl-mcp`, `hlctrl-compose` and `hlctrl-cli` integration suites.

Every controller operation on a node goes through the node helper,
`hlctrl-priv` (`docs/decisions/node-privileged-helper.md`), so a booted guest is
first **provisioned** with it: `scripts/provision-helper.sh` installs the static
helper, the units and sshd block from `packaging/`, the suite policy
(`helper/policy.yaml`) and the fixtures its tests name (`helper/guest-setup.sh`).
The suites then reach the guest two ways:

- **as `hlctrl`** (the helper's peer), through SSH session channels whose forced
  command is the relay to the helper socket, exactly as the controller does: every
  operation under test;
- **as the login user** (`deployer`, passwordless sudo): seeding fixtures and
  checking the guest after an operation, never the path under test.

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
| `VM_GUEST_USER` | SSH login user inside the VM (`deployer`), for setup and checks |
| `VM_GUEST_SSH_KEY` | Path to the private SSH key authorised in the VM (for both `deployer` and `hlctrl`) |

`VM_HELPER_USER` (default `hlctrl`) names the helper's account.

---

## Directory layout

```text
integration/
  vm-test.sh              Lifecycle driver (boot / wait-ssh / provision-helper / test-local / stop / clean)
  vm-local-test.sh        Local dev convenience wrapper (keys + boot + provision + cargo test + cleanup)
  vm-build-base.sh        One-time base image build (runs packer remotely)
  vm.conf                 Default configuration (committed)
  vm.conf.local.example   Template for your local overrides (copy to vm.conf.local)
  vm.conf.local           Your local overrides (gitignored)
  VERSION                 major.minor version for base image naming
  docker-compose.vm-test.yml  The ci-test container and workspace volume used by --compose-up / --compose-test
  ci-test-image/
    Dockerfile            The ci-test image the suites run in
  lib/
    bridge-net.sh         NIC2 MAC derivation and cloud-init network-config
  qemu/
    launch-vm.sh          Low-level QEMU launcher (local/interactive helper)
    wait-for-ssh.sh       Polls SSH until cloud-init-complete marker appears
  packer/
    base-image.pkr.hcl    Packer build definition (base-ubuntu-zfs-ctrl)
    variables.pkr.hcl     Packer variable definitions
    cidata/               Packer-time cloud-init (enables ubuntu user for build)
      meta-data
      user-data
    scripts/
      provision.sh        Installs Docker + ZFS + btrfs + NFS server + sanoid + deployer user + pre-pulled images
      cleanup.sh          Minimises image size (apt cache, logs, Docker credentials)
  cloud-init/             Per-run cloud-init (generates testpool, btrfs, SSH keys)
    user-data.yaml.j2     Template (variables: {{ ssh_public_key }}, {{ extra_ssh_key }})
    meta-data.yaml        Static meta-data reference (vm-test.sh generates the real one)
  helper/
    policy.yaml           The node policy the suites run under (/etc/hlctrl/policy.yaml)
    guest-setup.sh        Runs as root in the guest: helper, units, sshd block, policy, fixtures
  scripts/
    provision-helper.sh   Copies the helper and helper/ into the guest and runs guest-setup.sh
    version.sh            Computes next/latest image version from VERSION + VM_IMAGE_DIR
    check-deps.sh         Validates host prerequisites (run on the KVM host)
```

### The provisioned guest

| What | Where |
|------|-------|
| Helper binary | `/usr/local/libexec/hlctrl-priv` (static musl build; `HLCTRL_PRIV_BIN`, or built by the script) |
| Units, tmpfiles, sshd `Match User hlctrl` block | installed unchanged from `packaging/systemd/` and `packaging/sshd/` (socket `/run/hlctrl-priv.sock`; `ForceCommand /usr/local/libexec/hlctrl-priv relay`) |
| `hlctrl` account | uid/gid 970 (`peer_uid` in the policy), shell `/bin/sh`, the test key with `restrict,from="<this host's address as the guest sees it>/32"` |
| Policy roots | `apps` (`testpool/hl/apps`, projects `web`, `db`, `envdetail`, `oneshot`, `privshot`, `ratchet`, `etcbind`, `secbind`, `secforeign`, `bindnest`, `bindread`, `remoteinc`, `remotescp`, `keepinterp`, `envinterp`, `envinterpout`, `bindclass`, `proxylocal`, `capdeny`, `capok`), `files` (`testpool/hl/files`), `bt` (btrfs `/testbtrfs/hl`), `local` (`/srv/hlctrl-itest`, on the root filesystem, holding a hardlink to `/etc/shadow`), `itest` (`/srv/hlctrl-compose-itest`, the projects root of the compose, cli and mcp suites; a plain-directory projects root for the lifecycle suite too), `lcapps` (`/testbtrfs/lcapps`, a btrfs projects root whose subvolumes the lifecycle suite creates, renames and deletes) |
| `hlpeer` | a second local user in group `hlctrl`, for the wrong-peer-uid case |
| `fs.protected_hardlinks` | `1` |
| NFS server | from the base image; `guest-setup.sh` installs it when an older image lacks it |
| sanoid | from the base image; `guest-setup.sh` installs the Ubuntu package (three attempts) when an older image lacks it, and fails the provisioning when that does not succeed. It writes `/etc/sanoid/sanoid.conf` (a template and a recursive section for `testpool/hl/files`) only when the package ships none; the policy has `sanoid: {config: /etc/sanoid/sanoid.conf}`. The Ubuntu package installs its defaults at `/usr/share/sanoid/sanoid.defaults.conf`, not in `/etc/sanoid`, so the setup copies it to `/etc/sanoid/sanoid.defaults.conf` (root, `0644`) when `/etc/sanoid` has none, as managed nodes have it. It never changes the ownership or mode of an existing file, or of `/etc/sanoid`: the helper refuses a defaults file that is group- or other-writable (or not root's), and `helper_sanoid_get_set_remove_and_refusal` then fails on the `sanoid.get` note instead of the setup hiding it |

---

## Host prerequisites

The KVM host (`VM_HOST_ADDR`, user `VM_HOST_USER`) needs:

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

Only needed when `VM_BRIDGE` is set (CI sets it from the `VM_BRIDGE` repository
variable; locally, leave it empty to skip this):

```text
# /etc/sudoers.d/deployer
deployer ALL=(root) NOPASSWD: /usr/bin/ip tuntap add dev tap-vm-* mode tap user deployer
deployer ALL=(root) NOPASSWD: /usr/bin/ip link delete tap-vm-*
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* master *
deployer ALL=(root) NOPASSWD: /usr/bin/ip link set tap-vm-* up
```

CI's VM suite (`.gitea/scripts/vm-suite.sh`) runs with a bridge when the
`VM_BRIDGE` variable is set, and then exercises these rules.

### Disk space

- Base image (once): ~3–5 GiB after compression
- Per-run ephemeral disks: 1× qcow2 overlay (~50–200 MiB + writes) + 2× 5 GiB
  sparse qcow2 (actual allocation tiny until data is written)

---

## One-time: build the base image

The base image (`base-ubuntu-zfs-ctrl-<version>.qcow2`) must exist on `VM_IMAGE_DIR`
before any tests can run. Build it once by hand; after that `master.yml` rebuilds it (with the next patch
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

### Step 4 — Provision the node helper

```bash
export VM_SSH_PRIVATE_KEY="/tmp/vm-test-key"
# optional: a prebuilt static helper; otherwise the script runs
# cargo build --release -p hlctrl-priv --target x86_64-unknown-linux-musl
export HLCTRL_PRIV_BIN=target/x86_64-unknown-linux-musl/release/hlctrl-priv
./integration/vm-test.sh --provision-helper
```

It is safe to run again on the same guest (a changed policy or socket unit is
applied; the socket is restarted).

### Step 4b — Run the suites

```bash
export VM_GUEST_ADDR="<kvm-host>"   # already set via vm.conf / env
export VM_GUEST_PORT="2222"          # already set via vm.conf / env
export VM_GUEST_USER="deployer"
export VM_GUEST_SSH_KEY="/tmp/vm-test-key"

./integration/vm-test.sh --test-local          # core, mcp, compose, cli; VM_TEST_FILTER filters names
# or one suite, or one module:
cargo test -p hlctrl-core --test integration helper_ -- --ignored --test-threads=1 --nocapture
HLCTRL_BIN=target/debug/hlctrl cargo test -p hlctrl-cli --test integration -- --ignored --test-threads=1
```

The helper suite (`crates/hlctrl-core/tests/integration/helper_happy.rs`,
`helper_adversarial.rs`) covers §14.4 of the helper spec: file ownership, secrets,
compose up/down, ZFS create/snapshot/rollback/destroy, NFS share/unshare under the
unit's `RestrictAddressFamilies` filter, sanoid get/set/remove with the `recursive = zfs` refusal, btrfs snapshots, lock contention, and the
adversarial cases (escapes, a hardlink to `/etc/shadow`, setuid, chown outside
policy, secrets, a tenant's compose binds, capabilities and bind classes outside its
allowance against the admin's, the policy file, oversized payloads, version skew, a
wrong peer uid, and what the `hlctrl` key cannot do over SSH). The node policy holds
no compose content rules, so each tenant case carries its allowance in the request's
`role`, and the admin cases need no policy entry. Each refusal is checked against the
guest afterwards. `helper_baseline.rs` runs the baseline
ceiling on the `ratchet` fixture: an admin run records it, a tenant keeps it and may drop
an item and put it back, a changed definition loses a privileged item until it is
restored, and a project with no record is seeded from a container started over ssh. `hlctrl privileges --check` is in
the cli suite (`crates/hlctrl-cli/tests/integration/privileges.rs`).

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
# Every suite (generates keys, boots, provisions the helper, runs cargo test, tears down):
./integration/vm-local-test.sh

# Only tests whose name matches a filter, in every suite:
./integration/vm-local-test.sh helper_

# Boot and provision, then keep the VM up for a shell:
./integration/vm-local-test.sh --shell

# Keep the VM running after the tests (for debugging):
./integration/vm-local-test.sh --no-cleanup
```

Prerequisites: `vm.conf.local` must exist with at minimum `VM_HOST_ADDR`,
`VM_HOST_USER`, `VM_IMAGE_DIR`, `VM_RUN_DIR`, and appropriate `VM_GUEST_ADDR` /
`VM_QEMU_FWD_PORT` / `VM_GUEST_PORT`. See `vm.conf.local.example`. The local Rust
toolchain needs the `x86_64-unknown-linux-musl` target (the helper is built static).

---

## Configuration reference

All variables are set in `vm.conf` (defaults) and overridden by `vm.conf.local`
or environment variables.

| Variable | Default | Description |
|----------|---------|-------------|
| `VM_NAMESPACE` | `ci` | Namespaces tap device, VM name, run-ID file |
| `VM_HOST_ADDR` | `localhost` | Hostname of the KVM hypervisor |
| `VM_HOST_USER` | `deployer` | SSH user on the hypervisor |
| `VM_HOST_SSH_KEY` | _(empty)_ | Path to SSH key for hypervisor access (empty = agent). A path, never key material: CI receives the `VM_HOST_SSH_KEY` _secret_ as `VM_HOST_SSH_KEY_CONTENT`, writes it to a file in a temp dir that the script removes on exit, points this variable at that file and unsets the content (`.gitea/scripts/vm-suite.sh`, `.gitea/scripts/vm-host-ssh.sh`) |
| `VM_HOST_KNOWN_HOSTS_FILE` | _(empty)_ | known_hosts file with the hypervisor's host keys. The hypervisor's key is always checked (`StrictHostKeyChecking=yes`): against this file alone when set, else against your own `~/.ssh/known_hosts` (connect once by hand first). CI sets it to the pinned keys. The guest's key is never checked: it is a fresh VM with a new host key on every boot |
| `VM_GUEST_ADDR` | `localhost` | How to reach the VM guest (usually = VM_HOST_ADDR) |
| `VM_GUEST_PORT` | `2222` | SSH port on the VM guest (port-forward target) |
| `VM_GUEST_USER` | `deployer` | SSH login user inside the VM |
| `VM_QEMU_FWD_PORT` | _(empty)_ | Host port QEMU forwards to VM:22 (empty = no forward) |
| `VM_IMAGE_DIR` | `/var/lib/qemu/images` | Base image storage on hypervisor |
| `VM_RUN_DIR` | `/var/lib/qemu/transient` | Ephemeral disk storage on hypervisor |
| `VM_QEMU_MEMORY` | `4096` | VM RAM in MiB |
| `VM_QEMU_CPUS` | `2` | VM vCPU count |
| `VM_BRIDGE` | `br0` | Bridge for optional NIC2 (empty = user-mode-only; CI passes the `VM_BRIDGE` repository variable) |
| `VM_HOSTNAME` | `hlctrl-testvm` | VM hostname (DHCP registration) |
| `VM_EXTRA_SSH_KEY` | _(empty)_ | Additional SSH public key to inject (local debugging) |
| `VM_BASE_IMAGE_NAME` | `base-ubuntu-zfs-ctrl` | Image name prefix (repo-unique, so other projects can keep base images in the same dir) |
| `VM_BASE_IMAGE` | _(empty)_ | Pin a specific image path (empty = auto-pick latest) |

---

## CI model

CI boots the VM on the KVM host and runs the suites against it; the runner
never runs QEMU itself.

| Workflow | What it does with the VM suite |
|----------|--------------------------------|
| `ci.yml` `ci-fast` (every PR push) | Compile-checks the integration targets only (`cargo test --workspace --all-targets --no-run`). Never boots a VM. |
| `ci.yml` `vm` (one of the jobs `ci-slow` gates on; an armed PR whose diff touches a code path) | Boots the VM, provisions the helper and runs the four suites on the PR **merged onto master**. A PR merges only when it passes; the helper it installed is kept for the release (`stash-tested-priv.sh`) and the tree's image is tagged `:tree-<tree>` only after it. |
| `master.yml` | `test` (the fallback, for a merge commit whose tree `ci-slow` did not test) runs the same suite on that commit. `build-ci-test-image` / `build-vm-base-image` rebuild the `ci-test` image when `integration/ci-test-image/` changed and the VM base image when `integration/packer/` changed. |
| `release.yml` | Runs no suite: it promotes the tested tree's image and publishes the helper binary that suite tested. |

```text
heavy runner          --SSH-->  VM_HOST_ADDR (KVM host, user: VM_HOST_USER)
                                   runs: vm-test.sh --boot
                                         (QEMU: NIC1 user-mode + NIC2 tap on VM_BRIDGE)
guest gets a DHCP lease on the LAN; the LAN's DNS registers
  hlctrl-testvm-ci-<run_id><VM_GUEST_SUFFIX>
runner runs: vm-test.sh --wait-ssh, --provision-helper, --compose-up, --compose-test
  ci-test container --SSH:22--> hlctrl-testvm-ci-<run_id><VM_GUEST_SUFFIX>
```

### The VM suite step (`.gitea/scripts/vm-suite.sh`)

Step environment (identical in `ci.yml` `vm` and `master.yml` `test`):

| Variable | Value |
|----------|-------|
| `VM_HOST_ADDR` | `vars.VM_HOST_ADDR` (required: the step fails if unset) |
| `VM_HOST_USER` | `vars.VM_HOST_USER` (unset: `vm.conf`'s `deployer`) |
| `VM_IMAGE_DIR` / `VM_RUN_DIR` | `vars.VM_IMAGE_DIR` / `vars.VM_RUN_DIR` (no default in the workflow; `vm.conf` supplies one if unset) |
| `VM_BRIDGE` | `vars.VM_BRIDGE` (unset: user-mode only, which needs a reachable `VM_GUEST_ADDR` some other way) |
| `VM_EXTRA_SSH_KEY` | `vars.VM_EXTRA_SSH_KEY` |
| `VM_DEBUG` | `vars.VM_DEBUG`, default `1` |
| `VM_NAMESPACE` | `ci-<run_id>` |
| `VM_GUEST_ADDR` | `hlctrl-testvm-ci-<run_id>` + `vars.VM_GUEST_SUFFIX` (`VM_HOSTNAME` + `-` + `VM_NAMESPACE`, then the LAN domain with its leading dot, e.g. `.lan.example.org`) |
| `VM_GUEST_PORT` | `22` (no port-forward, `VM_QEMU_FWD_PORT` unset) |
| `CI_TEST_IMAGE_REPO` | `<vars.REGISTRY>/<vars.REGISTRY_OWNER or the repo owner>/homelab-ctrl/ci-test` |

Secrets and variables the job reads:

| Name | Kind | Purpose |
|------|------|---------|
| `VM_HOST_SSH_KEY` | secret | Private key for `VM_HOST_USER@VM_HOST_ADDR`; the step fails if unset |
| `VM_HOST_KNOWN_HOSTS` | variable | known_hosts lines for `VM_HOST_ADDR` (e.g. `ssh-keyscan <host>`, checked against the host's own keys); the host key every connection to the host is checked against. Required: unset, the VM suite and the base-image rebuild fail before touching the host |
| `PACKAGE_REGISTRY_TOKEN` | secret | Registry login to pull the `ci-test` image |
| `REGISTRY`, `REGISTRY_OWNER`, `VM_HOST_ADDR`, `VM_HOST_USER`, `VM_BRIDGE`, `VM_GUEST_SUFFIX`, `VM_IMAGE_DIR`, `VM_RUN_DIR`, `VM_EXTRA_SSH_KEY`, `VM_DEBUG` | variables | See above |

Steps, in order:

1. Before the step, the job built the static `hlctrl-priv`
   (`x86_64-unknown-linux-musl`, `.gitea/scripts/build-priv-binary.sh`).
   `vm-suite.sh` builds the app binaries and the four stripped integration test
   binaries (`integration-core`, `-mcp`, `-compose`, `-cli`).
2. The `ci-test` image: built from the tree into the local daemon when
   `integration/ci-test-image/` changed against the PR's base (or the commit's
   parent), otherwise `<CI_TEST_IMAGE_REPO>:latest` is pulled.
3. Set up SSH to the KVM host; clean up any leftover compose project and VM
   for the namespace (`--compose-down`, `--stop`).
4. Generate an ephemeral ed25519 key; `vm-test.sh --boot`, then
   `vm-test.sh --wait-ssh` (3 min timeout each).
5. `vm-test.sh --provision-helper` with the helper from step 1.
6. `vm-test.sh --compose-up` (copies the workspace into the namespaced
   `ci-workspace-<namespace>` volume), then `--compose-test` (70 min timeout):
   core, mcp, compose, cli run in that order inside the `ci-test` container;
   all four run even if an earlier one fails, and the step fails if any did.
7. Always: `--compose-down`, then `--stop`.

### Requirements

- A `VM_BRIDGE` requires the tap sudoers rules on the KVM host (see
  Host prerequisites), and DHCP plus DNS registration of the guest hostname on
  that VLAN.
- The `ci-test:latest` image and a base image in `VM_IMAGE_DIR` must exist;
  `master.yml` maintains both.

---

## Per-crate test directories

- `crates/hlctrl-test-harness` — the shared Rust harness (`vm`, `ssh`,
  `compose` modules) that every integration suite depends on to reach the VM.
- `crates/hlctrl-test-harness` `helper` module — the helper client as `hlctrl`,
  raw connections through the relay, and root-side guest checks.
- `crates/hlctrl-core/tests/integration/` — `helper_*` (the node-helper suite)
  and `connect_errors`.
- `crates/hlctrl-mcp/tests/integration/`, `crates/hlctrl-compose/tests/integration/`
  — the MCP and compose-engine suites, with projects under the `itest` root.
- `crates/hlctrl-cli/tests/integration/` — the CLI binary smoke suite and
  `privileges --check`.

---

## Networking notes

### Bridge networking in CI

With `VM_BRIDGE` set (CI: the `VM_BRIDGE` repository variable):

- NIC1 (user-mode, `eth-internal`, MAC `52:54:00:00:00:01`) is always created.
- NIC2 (`eth-lan`, a MAC derived from `VM_NAMESPACE`, see below) is added via
  tap+bridge; the guest gets a real LAN IP from external DHCP and the LAN's DNS
  (for example a DHCP server that registers leases) resolves its hostname
  (`<VM_HOSTNAME>-<VM_NAMESPACE><VM_GUEST_SUFFIX>`).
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

NIC1 (user-mode) keeps the fixed MAC `52:54:00:00:00:01`, hardcoded in
`packer/scripts/provision.sh` (netplan) and the QEMU args: user-mode networking
is private to each QEMU process, so it cannot collide.

NIC2 (bridge) must be unique per running VM: a DHCP server keys leases by MAC and
registers one hostname per lease, so two VMs on the bridge with the same
MAC share a lease and only one hostname resolves (the other waits in `--wait-ssh`
until it gives up). `vm-test.sh` and `qemu/launch-vm.sh` both derive it from
`VM_NAMESPACE` (`52:54:00:` plus three bytes of its md5) and tell the guest through
the cloud-init `network-config` (a `ci-lan` definition matching that MAC); both
live in `lib/bridge-net.sh`.
