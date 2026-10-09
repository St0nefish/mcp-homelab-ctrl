# Packaging the node helper

How `hlctrl-priv` gets onto a managed node. The helper's socket is `/run/hlctrl-priv.sock`
(root:hlctrl 0660) on every platform. The `hlctrl` login reaches it only through the relay,
`hlctrl-priv relay`, which sshd runs as its `ForceCommand`: every session channel the
controller opens is one connection to the helper, and the login has no forwarding, TTY or
command of its own. The design is in `docs/decisions/node-privileged-helper.md`.

## What is where

| Path | Contents |
|---|---|
| `systemd/hlctrl-priv.socket`, `systemd/hlctrl-priv@.service` | The units. The single source: the Nix module and the Ansible role both install exactly these. The service's `ExecStart` is `/usr/local/libexec/hlctrl-priv serve`; the Nix module substitutes the store path. No mount namespace options, so ZFS mounts propagate. |
| `systemd/hlctrl-priv.tmpfiles.conf` | Creates `/run/hlctrl-priv` and `/run/hlctrl-priv/{locks,holders}` (tmpfs, root 0700). |
| `sshd/50-hlctrl.conf` | The `Match User hlctrl` block: `ForceCommand /usr/local/libexec/hlctrl-priv relay`, TCP and stream-local forwarding, tunnels, X11 and agent forwarding off, `PermitOpen none`, `PermitListen none`, no TTY, no user rc. Nothing outside the block changes, so other users keep their forwarding. The Nix module and the Ansible role substitute the binary path. |
| `ansible/hlctrl-priv/` | The Ubuntu role. Variables: `ansible/hlctrl-priv/README.md`. |
| `ansible/deploy.yml`, `ansible/inventory/`, `ansible/ansible.cfg` | The deployment of the role to the owner's Ubuntu nodes (charlie, alpha): inventory, settings in `inventory/group_vars/hlctrl_nodes.yml`, and a playbook that reads the private values from 1Password at run time. |
| `nodes/<node>/policy.toml` | Each node's policy: its root, `fs` rules and redaction. `[bind]` carries no grants; `hlctrl policy audit` fills it. |
| `nodes/hlctrl_key.pub` | The controller's public key, installed for `hlctrl` on every node. |
| `../flake.nix` | `packages.x86_64-linux.hlctrl-priv` (built from source with the toolchain in `rust-toolchain.toml`) and `nixosModules.hlctrl-priv`. |

## NixOS

Add the flake as an input and import the module:

```nix
{
  inputs.hlctrl.url = "git+https://github.com/St0nefish/mcp-homelab-ctrl";
  # ...
  modules = [
    hlctrl.nixosModules.hlctrl-priv
    {
      services.hlctrl-priv = {
        enable = true;
        uid = 990;
        authorizedKeys = [ "ssh-ed25519 AAAA... controller" ];
        allowedSourceRanges = [ "192.168.1.0/24" "100.64.0.0/10" ]; # LAN + Tailnet
        policy = { version = 1; /* ... */ };
        registryAuthFile = "/run/secrets/hlctrl-docker-config.json"; # sops/agenix runtime path
      };
    }
  ];
}
```

The module creates the `hlctrl` user (shell `/bin/sh`: sshd runs `ForceCommand` through the
login shell) and group, installs each key as `restrict,from="<allowedSourceRanges>" <key>`,
installs the units, writes `/etc/hlctrl/policy.toml` (root-owned regular file, 0444,
`peer_uid` set from `uid`), adds the sshd Match block with `ForceCommand
<package>/bin/hlctrl-priv relay`, defaults `fs.protected_hardlinks` to 1 (and asserts it is
not 0), and links `/root/.docker/config.json` to `registryAuthFile`, which is never copied
into the store.

### delta

delta is configured from `nix-config`. The flake input, in `nix-config/flake.nix`:

```nix
    homelab-ctrl.url = "git+https://github.com/St0nefish/mcp-homelab-ctrl?ref=master";
```

`hosts/delta/hlctrl-priv.nix`, added to the `imports` of `hosts/delta/default.nix`
(`inputs` is in the hosts' `specialArgs`):

```nix
{ config, inputs, lib, ... }:
let
  src = inputs.homelab-ctrl;
  controllerKeys = lib.filter (l: l != "" && !lib.hasPrefix "#" l)
    (lib.splitString "\n" (builtins.readFile "${src}/packaging/nodes/hlctrl_key.pub"));
in
{
  imports = [ inputs.homelab-ctrl.nixosModules.hlctrl-priv ];

  services.hlctrl-priv = {
    enable = true;
    uid = 950;
    allowedSourceRanges = [ "198.18.0.0/16" "100.64.0.0/10" ];
    authorizedKeys = controllerKeys;
    policy = builtins.fromTOML (builtins.readFile "${src}/packaging/nodes/delta/policy.toml");
    # Root's registry auth: an agenix secret holding the docker config.json, e.g.
    #   age.secrets.hlctrl-docker-config.file = inputs.nix-secrets + "/delta/hlctrl-docker-config.age";
    # registryAuthFile = config.age.secrets.hlctrl-docker-config.path;
  };
}
```

The module renders the policy back to TOML, sets `peer_uid` from `uid`, and validates it with
`hlctrl-priv check-policy` at build time, so an invalid `policy.toml` fails the build.
`nix flake update homelab-ctrl` picks up a changed policy or key.

## Source ranges

Both platforms require the addresses the controller connects from (`allowedSourceRanges`,
`hlctrl_priv_allowed_sources`), with no default; the module asserts and the role fails when
the list is empty. They become the `from=` option of every `hlctrl` key, so the key is
refused from any other address. Set them to the LAN plus the Tailnet (`100.64.0.0/10`).

## Ubuntu

Use the role in `ansible/hlctrl-priv/`. It downloads the pinned static binary from the Gitea
generic package registry

```text
https://git.example.org/api/packages/stonefish/generic/hlctrl-priv/<version>/hlctrl-priv-x86_64-unknown-linux-musl
```

(with the sibling `.sha256` file holding its checksum), verifies the checksum given in
`hlctrl_priv_sha256`, and installs the user, keys, units, sshd drop-in (checked with
`sshd -t`, and keyword by keyword with `sshd -T`), sysctl, policy and root's registry auth.

### Deploying to charlie and alpha

`ansible/deploy.yml` applies the role to the `hlctrl_nodes` group of `ansible/inventory/`.
The settings are in `ansible/inventory/group_vars/hlctrl_nodes.yml`:

- `hlctrl_priv_version` (default `0.3.0`; override with `-e hlctrl_priv_version=X.Y.Z`). The
  checksum is read from the release's published `.sha256` file at run time.
- `hlctrl_priv_uid`: 950, the uid and gid of `hlctrl`, equal to `peer_uid` in each policy. The
  playbook refuses to run on a node where another account holds 950.
- `hlctrl_priv_allowed_sources`: `198.18.0.0/16` and `100.64.0.0/10`.
- The keys from `nodes/hlctrl_key.pub` and the policy from `nodes/<node>/policy.toml`.
- 1Password references, read with `op read` on the controller once per run:
  `op://vault/registry-user/username` and `op://vault/registry-user/registry-pull-token`
  (scoped `read:package`). The token downloads the binary and the checksum, and with the
  user name it becomes root's `/root/.docker/config.json` (an `auths` entry for
  `git.example.org`). The file is replaced, not merged.

The `op` CLI must be signed in. From the repository root, preview first, then apply:

```bash
ansible-playbook -i packaging/ansible/inventory packaging/ansible/deploy.yml --ask-become-pass --check --diff
ansible-playbook -i packaging/ansible/inventory packaging/ansible/deploy.yml --ask-become-pass
```

`--limit charlie` deploys one node.

## Binary

`.gitea/scripts/build-priv-binary.sh` builds `hlctrl-priv` for `x86_64-unknown-linux-musl`,
checks that it is static, and checks that `hlctrl-priv --version` prints the workspace
version. CI's `ci-slow` (or `master.yml`'s fallback) builds it on the merged tree, installs
it in the VM suite's guest, and after the suite passes keeps that exact file as generic
package `hlctrl-priv-tree/<tree>` (`.gitea/scripts/stash-tested-priv.sh`). An owner release
fetches the file tested for the released tree (`fetch-tested-priv.sh`, never a rebuild) and
publishes it and its `.sha256` as `hlctrl-priv/<X.Y.Z>`
(`.gitea/scripts/publish-priv-binary.sh`).
