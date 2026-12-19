# Packaging the node helper

How `hlctrl-priv` gets onto a managed node. The helper's socket is `/run/hlctrl-priv.sock`
(root:hlctrl 0660) on every platform. The `hlctrl` login reaches it only through the relay,
`hlctrl-priv relay`, which sshd runs as its `ForceCommand`: every session channel the
controller opens is one connection to the helper, and the login has no forwarding, TTY or
command of its own. The design is in `docs/decisions/node-privileged-helper.md`.

## What is where

| Path | Contents |
|---|---|
| `systemd/hlctrl-priv.socket`, `systemd/hlctrl-priv@.service` | The units. The single source: the Nix module and the Ansible role both install exactly these. The service's `ExecStart` is `/usr/local/libexec/hlctrl-priv serve`; the Nix module substitutes the store path. No mount namespace options, so ZFS mounts propagate. `LimitNOFILE=8192` covers a `lock.session` of the maximum 4096 keys, which holds one descriptor per key. |
| `systemd/hlctrl-priv.tmpfiles.conf` | Creates `/run/hlctrl-priv` and `/run/hlctrl-priv/{locks,holders}` (tmpfs, root 0700), and `/var/lib/hlctrl-priv` and `/var/lib/hlctrl-priv/baseline` (persistent, root 0700: each compose project's baseline record). The Nix module and the Ansible role both read this file. |
| `sshd/50-hlctrl.conf` | The `Match User hlctrl` block: `ForceCommand /usr/local/libexec/hlctrl-priv relay`, TCP and stream-local forwarding, tunnels, X11 and agent forwarding off, `PermitOpen none`, `PermitListen none`, no TTY, no user rc, public-key authentication only (`AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u`), keepalives. Nothing outside the block changes, so other users keep their forwarding. The Nix module and the Ansible role substitute the binary path. |
| `ansible/hlctrl-priv/` | The Ubuntu role. Variables: `ansible/hlctrl-priv/README.md`. |
| `ansible/deploy.yml`, `ansible/ansible.cfg` | The deployment of the role to the Ubuntu nodes of an inventory: a playbook that takes the registry credentials as plain (or vaulted) inventory values, or reads them from 1Password at run time. |
| `ansible/update-binary.yml`, `ansible/update-binary.sh` | Binary-only update of the helper on those nodes (see Updating the helper binary). |
| `../flake.nix` | `packages.x86_64-linux.hlctrl-priv` (built from source with the toolchain in `rust-toolchain.toml`) and `nixosModules.hlctrl-priv`. |

The per-node policy, the controller key and the Ansible inventory (with its settings in
`group_vars/hlctrl_nodes.yml`) live at the root of the `homelab-state` repo: `nodes/<node>/policy.yaml`,
`hlctrl_key.pub` and `ansible/inventory/` (`hlctrl state path` prints the CLI's clone of it).
Only the human admin writes these files: the server and the CLI commit to the repo only under
`changes/`, `baseline/` and `proposals/` (a guard in their code), and the nodes hold read-only tokens.
A node deployed with `hlctrl_priv_policy_repo_url` reads its policy straight from a
root-owned clone of `homelab-state` (`ansible/hlctrl-priv/README.md`, Policy-repo mode). A node
can additionally pin SSH signing keys (Ansible `hlctrl_priv_policy_signers`, NixOS
`policySigners`), so that it installs only policy a pinned key signed.

A NixOS node does not take `homelab-state` as a flake input: the key is copied into the
host's configuration, and the helper reads the policy at run time from a root-owned clone of
`homelab-state` (`policyPath`, below), which the helper creates itself when the module
is given `policyRepoUrl`.

## NixOS

Add the flake as an input and import the module:

```nix
{
  inputs.hlctrl.url = "github:St0nefish/mcp-homelab-ctrl";
  # ...
  modules = [
    hlctrl.nixosModules.hlctrl-priv
    {
      services.hlctrl-priv = {
        enable = true;
        uid = 990;
        authorizedKeys = [ "ssh-ed25519 AAAA... controller" ];
        allowedSourceRanges = [ "192.168.1.0/24" "100.64.0.0/10" ];  # your LAN and VPN ranges
        policyPath = "/var/lib/hlctrl-config/nodes/mynode/policy.yaml";
        registryAuthFile = "/run/secrets/hlctrl-docker-config.json"; # sops/agenix runtime path
      };
    }
  ];
}
```

The module creates the `hlctrl` user (shell `/bin/sh`: sshd runs `ForceCommand` through the
login shell) and group, installs each key as `restrict,from="<allowedSourceRanges>" <key>`,
installs the units, adds the sshd Match block with `ForceCommand
<package>/bin/hlctrl-priv relay`, defaults `fs.protected_hardlinks` to 1 (and asserts it is
not 0), and links `/root/.docker/config.json` to `registryAuthFile`, which is never copied
into the store.

The policy comes from exactly one of `policyPath` and `policy`; the module asserts that exactly
one is set. `policyRepoUrl` and `configDir` extend `policyPath`:

- `policyPath`: an absolute path the helper reads at run time, set as
  `Environment=HLCTRL_POLICY_PATH=<path>` in `hlctrl-priv@.service` (the setting the Ansible
  role's `20-policy-path.conf` drop-in makes). Nothing is installed or validated at build
  time. The module does not create or update the file: the file and every directory above
  it must be root-owned and not group- or other-writable, and the file must set `peer_uid`
  to `uid`. The helper refuses the policy otherwise. The module adds `git` to
  `environment.systemPackages`: the helper's `policy.sync` runs
  `/run/current-system/sw/bin/git` in that clone.
- `policyRepoUrl` (requires `policyPath`; optional `configDir`): an `https://`, `ssh://` or `file://` URL of the `homelab-state`
  repo, set as `Environment=HLCTRL_CONFIG_URL=<url>`. With it the helper creates the clone
  itself on the first `policy.sync` (shallow, sparse to `nodes/<host>/`, root-owned, 0755), so
  the node needs no clone step: the operator provides the URL and the git credentials file
  `/root/.config/git/credentials-hlctrl-config` (an agenix or sops-nix symlink is accepted), which holds a read-only token for the repo.
  `configDir` (`HLCTRL_CONFIG_DIR`, default `/var/lib/hlctrl-config`) moves the clone;
  `policyPath` must then be `<configDir>/nodes/<host>/policy.yaml`, since the host is read
  from it; an assertion refuses any other `policyPath` at build time. An existing clone is
  never touched. Setting `configRepoUrl` fails evaluation with a message naming `policyRepoUrl`.
- `policySigners` (a list of strings, default empty; requires `policyRepoUrl`, asserted):
  the SSH keys whose signed commits endorse the node policy, one `allowed_signers` line each,
  `<principal> namespaces="git" <key type> <base64 key>`. They are rendered to
  `/etc/hlctrl/allowed_signers` (root-owned, 0644, a regular file) and `pkgs.openssh` is added
  to `environment.systemPackages`, since the helper runs
  `/run/current-system/sw/bin/ssh-keygen`. With the file present, `policy.sync` installs a
  fetched commit only when its `nodes/<host>/` tree equals the installed one or the tree of
  a non-merge commit touching `nodes/<host>/` that a listed key signed (SSH signatures; the
  commit's `nodes/<host>/` content is what the signature endorses). Several lines let an old
  and a new key overlap during rotation; dropping the option removes the file and turns
  verification off. A refusal (`validation_failed`, reason `commit_signature`) binds every
  caller and is cleared by a signed commit touching `nodes/<host>/`, or by changing this list;
  no node-policy edit is needed. The admin's signing setup is in `docs/setup.md`, Stage 1.
- `policy`: the policy as a Nix attrset, rendered to `/etc/hlctrl/policy.yaml` (root-owned
  regular file, 0444, `peer_uid` set from `uid`) and validated with `hlctrl-priv
  check-policy` at build time, so an invalid policy fails the build.

### Example: a shared module in a NixOS configuration repo

A configuration repo with several NixOS hosts can pin the flake as an input, in its
`flake.nix`:

```nix
    homelab-ctrl.url = "github:St0nefish/mcp-homelab-ctrl/vX.Y.Z";
```

and keep one module, e.g. `modules/hlctrl-priv.nix`, that each host imports (`inputs` in
the hosts' `specialArgs`), in outline:

```nix
{ config, inputs, lib, ... }:
let
  host = config.networking.hostName;
in
{
  imports = [ inputs.homelab-ctrl.nixosModules.hlctrl-priv ];

  services.hlctrl-priv = {
    enable = true;
    uid = 950;
    allowedSourceRanges = [ "192.168.1.0/24" "100.64.0.0/10" ];
    # A copy of hlctrl_key.pub from homelab-state, committed beside the module.
    authorizedKeys = [ (lib.removeSuffix "\n" (builtins.readFile ./hlctrl-controller.pub)) ];
    policyPath = "/var/lib/hlctrl-config/nodes/${host}/policy.yaml";
    # The helper clones the homelab-state repo itself on its first policy.sync.
    policyRepoUrl = "https://git.example.org/acme/homelab-state.git";
    # Root's registry auth: an agenix secret holding the docker config.json, e.g.
    #   age.secrets.hlctrl-docker-config.file = ./secrets/hlctrl-docker-config.age;
    # registryAuthFile = config.age.secrets.hlctrl-docker-config.path;
  };
}
```

A policy change reaches the node when its clone is updated, with no rebuild. A new controller key
is a commit to the configuration repo and a rebuild; `nix flake update homelab-ctrl` picks up a
new module or helper. Bump the pinned tag by hand when you move to a new release.

## Source ranges

Both platforms require the addresses the controller connects from (`allowedSourceRanges`,
`hlctrl_priv_allowed_sources`), with no default; the module asserts and the role fails when
the list is empty. They become the `from=` option of every `hlctrl` key, so the key is
refused from any other address. Set them to the networks the controller connects from (for example the LAN plus a VPN range such as `100.64.0.0/10`).

## Ubuntu

Use the role in `ansible/hlctrl-priv/`. It downloads the pinned static binary from
`hlctrl_priv_url`. The release workflow uploads the binary, its `.sha256` and its Ed25519
`.sig` as assets of the GitHub release, so for a GitHub deployment set `hlctrl_priv_url` to
the asset; a mirror laid out like a Gitea generic package registry can be given as
`hlctrl_priv_registry_base` instead, from which the URL is derived:

```text
hlctrl_priv_url: https://github.com/St0nefish/mcp-homelab-ctrl/releases/download/vX.Y.Z/hlctrl-priv-x86_64-unknown-linux-musl
<hlctrl_priv_registry_base>/hlctrl-priv/<version>/hlctrl-priv-x86_64-unknown-linux-musl
```

The sibling `.sha256` file holds the checksum and `.sig` the signature. The role verifies the checksum given in `hlctrl_priv_sha256` and, on the node, the signature against
the release key (`hlctrl_priv_public_key`, or the templated policy's `update.public_key`;
`hlctrl-priv/files/verify-signature.sh`) before the binary is moved into place — a missing
key or a signature that does not verify fails the run and leaves the installed binary as it
was. It also installs the user, keys, units, sshd drop-in (checked with
`sshd -t`, and keyword by keyword with `sshd -T`), sysctl, policy and root's registry auth.

### Deploying with `deploy.yml`

`ansible/deploy.yml` applies the role to the `hlctrl_nodes` group of the inventory in
`homelab-state` (`ansible/inventory/`). The settings are in its
`group_vars/hlctrl_nodes.yml`, for example:

- `hlctrl_priv_version`: the pinned release `deploy.yml` installs (override with
  `-e hlctrl_priv_version=X.Y.Z`). `update-binary.sh` overrides it. The checksum
  (`hlctrl_priv_sha256`) can be read from the release's published `.sha256` file at run time.
- `hlctrl_priv_public_key`: the release key, the same value as the policy's
  `update.public_key` (base64 of the raw 32-byte Ed25519 public key). Required unless the
  templated policy carries `update.public_key`: the download's `.sig` must verify under it.
- `hlctrl_priv_registry_base` (or `hlctrl_priv_url`, for a GitHub release asset): the generic
  package base, e.g. `https://git.example.org/api/packages/acme/generic`.
- `hlctrl_priv_uid`: e.g. 950, the uid and gid of `hlctrl`, equal to `peer_uid` in each policy.
  The playbook refuses to run on a node where another account holds that number.
- `hlctrl_priv_allowed_sources`: the controller's addresses, e.g. the LAN and a VPN range.
- The keys from `hlctrl_key.pub` and the policy from `nodes/<node>/policy.yaml` in `homelab-state`.
- Registry credentials, all optional (without them the download is anonymous and root's
  docker config is left alone): `hlctrl_deploy_registry_host` (e.g. `git.example.org`),
  and the user and a `read:package` token either as plain or vaulted values
  (`hlctrl_deploy_registry_user`, `hlctrl_priv_registry_token`) or as 1Password references
  read with `op read` on the controller once per run (`hlctrl_deploy_op_registry_user`,
  `hlctrl_deploy_op_registry_token`, e.g. `op://vault/item/field`; the `op` CLI must then be
  signed in). The token downloads the binary and the checksum, and with the host and user
  it becomes root's `/root/.docker/config.json` (an `auths` entry for the host). The file is
  replaced, not merged.

From the repository root, preview first, then apply:

```bash
ansible-playbook -i "$(hlctrl state path)/ansible/inventory" packaging/ansible/deploy.yml --ask-become-pass --check --diff
ansible-playbook -i "$(hlctrl state path)/ansible/inventory" packaging/ansible/deploy.yml --ask-become-pass
```

`--limit host-1` deploys one node.

### Updating the helper: `helper.update`

A helper that has the `helper.update` op updates itself; no Ansible run is needed.
`hlctrl privileges --update [--version X.Y.Z] [--node X | --all-nodes]` asks each node's
helper to move to a release (default: the controller's own version), and `hlctrl-mcp` does
the same at startup for every helper older than itself. The node opts in with an `update`
section in its policy (`policy.example.yaml`, commented): `registry_url`, the generic
package base (e.g. `https://git.example.org/api/packages/acme/generic`; the helper builds
`<registry_url>/hlctrl-priv/<version>/hlctrl-priv-x86_64-unknown-linux-musl`, a layout GitHub
release URLs do not have, so a GitHub-only deployment mirrors the release assets into that
layout or updates through the role instead), and `public_key`,
the base64 of the raw 32-byte Ed25519 public key that releases are signed with (the release
workflow prints it when it signs; the secret is `HLCTRL_SIGNING_KEY`). Without the section
the op is `unavailable`. `helper.update_status` works without it.

On Ubuntu the helper downloads `hlctrl-priv/<version>/hlctrl-priv-x86_64-unknown-linux-musl`
and its `.sig` with `curl`, verifies the signature against the pinned key before running
anything, runs the release's `--version` and `check-policy` on the node's policy, keeps
`<binary>.prev`, and renames the new binary over its own. The next connection runs it; nothing is
restarted. The download is anonymous (public generic packages need no token) unless the root-only file
`/root/.config/hlctrl/registry-token` (mode 0600) exists, as it may for a registry that requires auth; it then supplies a bearer
token. Neither the update block nor the token file is placed by the Ansible role: the policy
text is the role's input, so the block can be part of it (or of the node's policy in the
homelab-state repo), and the token file is placed by the operator. On NixOS the op starts the
node's `nixos-upgrade.service`; the controller waits until the helper reports the version.
Spec: §11.2 of `docs/decisions/node-privileged-helper.md`.

### Updating the helper binary with Ansible

`ansible/update-binary.sh` bootstraps a helper that has no `helper.update` and is the
break-glass path when `helper.update` cannot run. It replaces the binary on the inventory's
Ubuntu nodes and touches nothing else (no policy, sshd, unit or key changes). It runs
`ansible/update-binary.yml`, which takes the registry token as `deploy.yml` does (a plain
value, a 1Password reference, or none). From the repository root:

```bash
packaging/ansible/update-binary.sh --check --diff   # preview
packaging/ansible/update-binary.sh                  # roll the latest published release
packaging/ansible/update-binary.sh --version X.Y.Z --limit host-1
packaging/ansible/update-binary.sh --no-become-pass   # nodes with passwordless sudo
```

The version is the highest `X.Y.Z` published as generic package `hlctrl-priv`, or
`--version`. Finding the latest needs `HLCTRL_REGISTRY_URL` (e.g. `https://git.example.org`)
and `HLCTRL_REGISTRY_OWNER`, plus `HLCTRL_REGISTRY_TOKEN` or the 1Password reference
`HLCTRL_REGISTRY_TOKEN_OP` when the packages are private. It is passed as `-e hlctrl_priv_version=`, so it overrides the pin in
`group_vars/hlctrl_nodes.yml`, which only `deploy.yml` uses. On each node the play downloads
the release next to the installed binary (checksum from the published `.sha256` file) and
its `.sig`, verifies the Ed25519 signature against the release key — the installed policy's
`update.public_key`, else `hlctrl_priv_public_key`; both set and different is refused, and
with neither, or a signature that does not verify, the node is left as it was — then runs
it with `--version` and `check-policy` against the node's installed policy
(`/etc/hlctrl/policy.yaml`, or the `HLCTRL_POLICY_PATH` of the role's drop-in), copies the current binary to `hlctrl-priv.prev` in the same directory, and renames
the new file over the old one. A node already at the version is skipped. The play prints
each node's version before and after. The relay is the same binary, so the checks run
before the rename: a binary that does not run or rejects the policy never replaces the
working one.

The helper is one process per connection, so the new binary serves the next connection;
nothing is restarted.

Afterwards the script runs `hlctrl privileges --check --all-nodes` (or prints it when
`hlctrl` is not on PATH), which shows each helper's version against the controller's.

**Rollback.** Re-run with the previous release (`--version X.Y.Z`), or on the node as root
`mv -f /usr/local/libexec/hlctrl-priv.prev /usr/local/libexec/hlctrl-priv`. If the
controller is locked out, log in over ssh as the node's admin user (not `hlctrl`)
and do the latter.

NixOS nodes are not covered: they update with `nix flake update homelab-ctrl` in their
configuration repo and a rebuild.

**Ship order.** A new server release rolls the helpers itself at startup (or run
`hlctrl privileges --update --all-nodes`); only a helper without `helper.update` needs
`update-binary.sh`. Then check `hlctrl privileges --check --all-nodes`; it lists the ops whose
schemas differ from the controller's, marking the ones the controller refuses (§4.6 of
`docs/decisions/node-privileged-helper.md`), and the helper version beside the controller's.
A running controller does not need a reconnect to pick up an updated helper: a call it
would refuse re-fetches `meta.hello` first (at most once per ten seconds per node). A lock
session already open keeps the hello it opened with, as its connection keeps the old helper
process; the next session picks up the new one.

## Binary

`.github/scripts/build-priv-binary.sh` builds `hlctrl-priv` for `x86_64-unknown-linux-musl`
from a fresh `CARGO_HOME` and target directory, checks that it is static, and checks that
`hlctrl-priv --version` prints the workspace version. The release workflow (`release.yml`,
`binaries`) signs it (`.github/scripts/sign-priv-binary.sh`: a raw Ed25519 signature with the
`HLCTRL_SIGNING_KEY` secret) and uploads it to the GitHub release with its `.sha256` and
`.sig`.
