# Node bootstrap (Ansible)

One-off provisioning to take a fresh node from "has Docker + SSH" to
"homelab-deployer can deploy to it." You run this **from your machine, as your
own admin login** — it creates the unprivileged `deploy` user the deployer uses
at runtime.

It is **not** part of the deploy flow and does **not** run in a container: it's
an admin task that needs your credentials and sudo on the target.

## What it does

For each host in the inventory it ensures (idempotently):

1. The `deploy` user exists, with a home dir and `/bin/bash` shell.
2. `deploy` is in the `docker` group (the deployer runs `docker compose` over
   SSH without sudo — socket access comes from group membership).
3. The deployer's **public** key is in `~deploy/.ssh/authorized_keys`.
4. A scoped passwordless sudoers drop-in at `/etc/sudoers.d/homelab-deploy`,
   validated with `visudo -cf` before install. Backend-gated — see below.
5. *(optional)* prerequisite packages installed and the docker daemon running.

## Two identities — don't confuse them

| | Used for | Set via |
|---|---|---|
| **Admin login** | how Ansible gets in + escalates | `ansible_user` in inventory + `--ask-become-pass` |
| **Deployer runtime key** | dropped into `deploy`'s `authorized_keys`; the deployer later uses its private half as `--ssh-key` | `deployer_pubkey_file` in `group_vars/all.yml` |

## Prerequisites

- Ansible on your machine (`ansible core` 2.x).
- The `ansible.posix` collection (provides `authorized_key`):

  ```text
  ansible-galaxy collection install ansible.posix
  ```

- Docker, an SSH server, and (per backend) `rsync` / `zfs` / `btrfs` already
  present on the target — these are prerequisites from `docs/getting-started.md`.
  Set `install_packages: true` + a `packages` list to have the playbook install
  them instead.

## Usage

```bash
cp inventory.yml.example inventory.yml             # edit: hosts + your admin login
cp group_vars/all.yml.example group_vars/all.yml   # edit: deployer_pubkey_file, backends

# Dry run first
./bootstrap.sh --ask-become-pass --check --diff

# Apply
./bootstrap.sh --ask-become-pass
```

`bootstrap.sh` is a thin wrapper: it preflight-checks that Ansible + the
`ansible.posix` collection are installed and that your real (non-`.example`)
configs exist, then forwards all arguments to `ansible-playbook bootstrap.yml`.
You can also call `ansible-playbook bootstrap.yml` directly if you prefer.

Re-running is safe and idempotent — a second run should report no changes.

The real `inventory.yml`, `group_vars/all.yml`, `host_vars/`, and `files/` are
git-ignored; only the `*.example` files are committed.

## Configuration

`group_vars/all.yml` applies to all hosts. Key vars:

- `deploy_user` — must match `user` in `nodes/<node>/deploy.json` (default `deploy`).
- `deployer_pubkey_file` — path to the deployer's `.pub` key (`~` is expanded).
- `backends` — list of `zfs` / `btrfs`. Controls which sudoers rules are
  granted. The directory backend needs neither (base rules cover it).
- `install_packages` / `packages` — optional package install (off by default;
  package names are distro-specific, so you supply them).
- `manage_docker_service` — enable + start dockerd (only if docker is installed).

### Per-host overrides

Different backends per node? Put `host_vars/<inventory_hostname>.yml`:

```yaml
backends: [btrfs]
```

### Distro binary paths

The sudoers rules pin absolute paths. Defaults assume `/usr/bin` (and
`/usr/sbin/zfs`). If `which zfs btrfs rsync chown chmod mkdir mv` differs on
your distro, override in `group_vars/all.yml`:

```yaml
sudo_bin_paths:
  zfs: /sbin/zfs
```

`templates/sudoers.j2` is the single source of truth for the drop-in — keep the
sudoers guidance in `docs/getting-started.md` in sync with it.
