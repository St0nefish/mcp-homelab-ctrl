# Packaging the node helper

How `hlctrl-priv` gets onto a managed node. The helper's socket is `/run/hlctrl-priv.sock`
(root:hlctrl 0660) on every platform. The `hlctrl` login reaches it only through the relay,
`hlctrl-priv relay`, which sshd runs as its `ForceCommand`: every session channel the
controller opens is one connection to the helper, and the login has no forwarding, TTY or
command of its own. The design is in `docs/node-privileged-helper.md`.

## What is where

| Path | Contents |
|---|---|
| `systemd/hlctrl-priv.socket`, `systemd/hlctrl-priv@.service` | The units. The single source: the Nix module and the Ansible role both install exactly these. The service's `ExecStart` is `/usr/local/libexec/hlctrl-priv serve`; the Nix module substitutes the store path. No mount namespace options, so ZFS mounts propagate. `LimitNOFILE=8192` covers a `lock.session` of the maximum 4096 keys, which holds one descriptor per key. |
| `systemd/hlctrl-priv.tmpfiles.conf` | Creates `/run/hlctrl-priv` and `/run/hlctrl-priv/{locks,holders}` (tmpfs, root 0700), and `/var/lib/hlctrl-priv` and `/var/lib/hlctrl-priv/baseline` (persistent, root 0700: each compose project's baseline record). The Nix module and the Ansible role both read this file. |
| `sshd/50-hlctrl.conf` | The `Match User hlctrl` block: `ForceCommand /usr/local/libexec/hlctrl-priv relay`, TCP and stream-local forwarding, tunnels, X11 and agent forwarding off, `PermitOpen none`, `PermitListen none`, no TTY, no user rc, public-key authentication only (`AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u`), keepalives. Nothing outside the block changes, so other users keep their forwarding. The Nix module and the Ansible role substitute the binary path. |
| `ansible/hlctrl-priv/` | The Ubuntu role. Variables: `ansible/hlctrl-priv/README.md`. |
| `ansible/deploy.yml`, `ansible/ansible.cfg` | The deployment of the role to the Ubuntu nodes of an inventory: a playbook that takes the registry credentials as plain (or vaulted) inventory values, or reads them from 1Password at run time. |
| `ansible/update-binary.yml`, `ansible/update-binary.sh` | Binary-only update of the helper on those nodes (see Updating the helper binary). |
| `k3s/hlctrl-read.yaml`, `k3s/renew-kubeconfig.sh`, `systemd/hlctrl-k3s-kubeconfig.{service,timer}` | The read-only credential of the helper's `kube.*` ops, and its renewal (see k3s nodes). |
| `k3s/hlctrl-deploy.yaml`, `k3s/allow-namespace.sh` | The credential of the ops that change k3s, and what opens a namespace to it. |
| `k3s/hlctrl-host-paths.yaml` | The admission policy that keeps pods off the node's own directories. |
| `tests/k3s-node.nix` | The NixOS VM test of a node with a real k3s (see k3s nodes). |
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
`hlctrl_priv_url`, by default the asset of the GitHub release `v<hlctrl_priv_version>` under
`hlctrl_priv_releases_url` (default `https://github.com/St0nefish/mcp-homelab-ctrl/releases/download`):

```text
<hlctrl_priv_releases_url>/v<version>/hlctrl-priv-x86_64-unknown-linux-musl
<hlctrl_priv_releases_url>/v<version>/hlctrl-priv-x86_64-unknown-linux-musl.sha256
<hlctrl_priv_releases_url>/v<version>/hlctrl-priv-x86_64-unknown-linux-musl.sig
<hlctrl_priv_releases_url>/v<version>/hlctrl-priv-release-key.pub
```

The release workflow uploads these four assets to every release: the binary, its checksum
(`sha256sum` format), its raw 64-byte Ed25519 signature, and the public half of the key that
signed it. The download sends no credentials. The role verifies the checksum given in
`hlctrl_priv_sha256` and, on the node, the signature against the release key
(`hlctrl_priv_public_key`, or the templated policy's `update.public_key`;
`hlctrl-priv/files/verify-signature.sh`) before the binary is moved into place — a missing
key or a signature that does not verify fails the run and leaves the installed binary as it
was. It also installs the user, keys, units, sshd drop-in (checked with
`sshd -t`, and keyword by keyword with `sshd -T`), sysctl, policy and root's registry auth.

### The release key

Every release is signed with one Ed25519 key, and `hlctrl-priv-release-key.pub` holds its
public half in the form `hlctrl_priv_public_key` and the policy's `update.public_key` take:
one line, the standard base64 of the raw 32-byte key. Pin that value in your inventory and
your node policies; it is the trust root of every later install and update.

A key served next to the binary cannot vouch for that binary: whoever could replace the one
could replace the other. So obtain the pin out of band, once, and check it before you trust
it: read it from the first release you install, then compare it with a copy you did not get
from the same download (for example the `signed ... with ed25519 public key` notice in that
release's public workflow run). From then on the pin protects every update, and a release
signed with any other key is refused.

```bash
curl -fsSL https://github.com/St0nefish/mcp-homelab-ctrl/releases/download/vX.Y.Z/hlctrl-priv-release-key.pub
```

To check a downloaded binary by hand with the pinned key:

```bash
packaging/ansible/hlctrl-priv/files/verify-signature.sh \
  hlctrl-priv-x86_64-unknown-linux-musl hlctrl-priv-x86_64-unknown-linux-musl.sig "<pinned key>"
```

### Deploying with `deploy.yml`

`ansible/deploy.yml` applies the role to the `hlctrl_nodes` group of the inventory in
`homelab-state` (`ansible/inventory/`). The settings are in its
`group_vars/hlctrl_nodes.yml`, for example:

- `hlctrl_priv_version`: the pinned release `deploy.yml` installs (override with
  `-e hlctrl_priv_version=X.Y.Z`). `update-binary.sh` overrides it. The checksum
  (`hlctrl_priv_sha256`) can be read from the release's published `.sha256` file at run time,
  e.g. `"{{ lookup('ansible.builtin.url', hlctrl_priv_url ~ '.sha256').split()[0] }}"`.
- `hlctrl_priv_public_key`: the pinned release key (see **The release key**), the same value
  as the policy's `update.public_key`. Required unless the templated policy carries
  `update.public_key`: the download's `.sig` must verify under it.
- `hlctrl_priv_releases_url`: only for a fork or a mirror; the default is this project's
  GitHub releases. `hlctrl_priv_url` overrides the whole binary URL (the signature is then
  `hlctrl_priv_url` plus `.sig`).
- `hlctrl_priv_uid`: e.g. 950, the uid and gid of `hlctrl`, equal to `peer_uid` in each policy.
  The playbook refuses to run on a node where another account holds that number.
- `hlctrl_priv_allowed_sources`: the controller's addresses, e.g. the LAN and a VPN range.
- The keys from `hlctrl_key.pub` and the policy from `nodes/<node>/policy.yaml` in `homelab-state`.
- Container registry credentials for root's docker config, all optional (without them root's
  docker config is left alone): `hlctrl_deploy_registry_host` (e.g. `ghcr.io`), and the user
  and a token either as plain or vaulted values (`hlctrl_deploy_registry_user`,
  `hlctrl_priv_registry_token`) or as 1Password references read with `op read` on the
  controller once per run (`hlctrl_deploy_op_registry_user`, `hlctrl_deploy_op_registry_token`,
  e.g. `op://vault/item/field`; the `op` CLI must then be signed in). With the host and user
  they become root's `/root/.docker/config.json` (an `auths` entry for the host). The file is
  replaced, not merged. The helper binary's download never uses them.

From the repository root, preview first, then apply:

```bash
ansible-playbook -i "$(hlctrl state path)/ansible/inventory" packaging/ansible/deploy.yml --ask-become-pass --check --diff
ansible-playbook -i "$(hlctrl state path)/ansible/inventory" packaging/ansible/deploy.yml --ask-become-pass
```

`--limit host-1` deploys one node.

### Updating the helper: `helper.update`

A helper that has the `helper.update` op updates itself; no Ansible run is needed. This is
an admin operation: `hlctrl privileges --update [--version X.Y.Z] [--node X | --all-nodes]`
asks each node's helper to move to a release (default: the controller's own version), and
`hlctrl-mcp` does the same at startup for every helper older than itself. The node opts in
with an `update` section in its policy (`policy.example.yaml`, commented):

```yaml
update:
  releases_url: https://github.com/St0nefish/mcp-homelab-ctrl/releases/download
  public_key: <the pinned release key>
```

`releases_url` is the releases download base (`https` only, no userinfo, query, fragment or
trailing `/`), and `public_key` the pinned release key (see **The release key**). Without the
section the op is `unavailable`. `helper.update_status` works without it.

On Ubuntu the helper downloads `<releases_url>/v<version>/hlctrl-priv-x86_64-unknown-linux-musl`
and its `.sig` with `curl`. GitHub answers each with a redirect to its asset storage; the
helper follows that one redirect itself, only from `github.com` and only to
`release-assets.githubusercontent.com` or `objects.githubusercontent.com` over `https`, and
the target must then answer with the file. Any other redirect is refused (`denied`, rule
`update_redirect`); a `releases_url` on another host must serve the file directly. The
helper verifies the signature against the pinned key before running anything, runs the
release's `--version` and `check-policy` on the node's policy, keeps `<binary>.prev`, and
renames the new binary over its own. The next connection runs it; nothing is restarted. The
download is anonymous unless the root-only file `/root/.config/hlctrl/registry-token` (mode
0600) exists, for a release server that requires a token; it is then sent as a bearer token
to `releases_url` only, never to the redirect target. A public GitHub release needs no token.
Neither the update block nor the token file is placed by the Ansible role: the policy text is
the role's input, so the block can be part of it (or of the node's policy in the
homelab-state repo), and the token file is placed by the operator. On NixOS the op starts the
node's `nixos-upgrade.service`; the controller waits until the helper reports the version.
Spec: §11.2 of `docs/node-privileged-helper.md`.

### Updating the helper binary with Ansible

`ansible/update-binary.sh` bootstraps a helper that has no `helper.update` and is the
break-glass path when `helper.update` cannot run. It replaces the binary on the inventory's
Ubuntu nodes and touches nothing else (no policy, sshd, unit or key changes). It runs
`ansible/update-binary.yml`, which downloads from the same release URL as `deploy.yml`. From
the repository root:

```bash
packaging/ansible/update-binary.sh --check --diff   # preview
packaging/ansible/update-binary.sh                  # roll the latest published release
packaging/ansible/update-binary.sh --version X.Y.Z --limit host-1
packaging/ansible/update-binary.sh --no-become-pass   # nodes with passwordless sudo
```

The version is `--version`, or else the latest GitHub release of `HLCTRL_GITHUB_REPO`
(`owner/repo`, default `St0nefish/mcp-homelab-ctrl`): the `vX.Y.Z` tag that
`https://github.com/<repo>/releases/latest` redirects to, read anonymously. It is passed as
`-e hlctrl_priv_version=`, so it overrides the pin in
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
`docs/node-privileged-helper.md`), and the helper version beside the controller's.
A running controller does not need a reconnect to pick up an updated helper: a call it
would refuse re-fetches `meta.hello` first (at most once per ten seconds per node). A lock
session already open keeps the hello it opened with, as its connection keeps the old helper
process; the next session picks up the new one.

## k3s nodes

On a node that runs k3s, beside Docker or alone, the helper can read its workloads
(`homelab_which`, `homelab_status`, `homelab_logs`, `homelab_inspect`,
`homelab_node_stats`) and, with steps 6 to 8, deploy to it (`homelab_k3s_*`). The admin uses
them as they are; a grant needs a `namespace` rule. In this order:

1. Update the helper: one that predates the `kubernetes` section refuses a policy that has it.
2. As a cluster admin, `kubectl apply -f packaging/k3s/hlctrl-read.yaml`: a service account
   that may get and list pods, pod logs, events, workloads, jobs, role bindings and pod
   metrics, and no Secret, no ConfigMap and no write.
3. Have the node mint and renew that account's kubeconfig,
   `/root/.config/hlctrl/k3s-read.kubeconfig` (mode 0600). The token lasts two hours and a
   timer replaces it every 30 minutes, so no long-lived credential exists.
   - NixOS: `services.hlctrl-priv.k3sCredentials = true`.

   - Elsewhere, as root:

     ```bash
     install -m 0755 packaging/k3s/renew-kubeconfig.sh /usr/local/libexec/hlctrl-k3s-kubeconfig
     install -m 0644 packaging/systemd/hlctrl-k3s-kubeconfig.* /etc/systemd/system/
     systemctl daemon-reload
     systemctl enable --now hlctrl-k3s-kubeconfig.service hlctrl-k3s-kubeconfig.timer
     ```

4. Add the `kubernetes` section to the node's policy (`policy.example.yaml`).
5. Set `kubernetes: true` on the node's entry in `inventory/nodes.yaml`. Reading works now.
6. To deploy: `kubectl apply -f packaging/k3s/hlctrl-deploy.yaml`, a second account that by
   itself may do nothing. The timer of step 3 mints its kubeconfig too, from its next run on
   (`systemctl start hlctrl-k3s-kubeconfig.service` for now).
7. As root on the node, `packaging/k3s/allow-namespace.sh <namespace>...` for each namespace
   the controller may deploy to: it makes the namespace if it is missing and binds the role
   there. Whoever may run a pod in a namespace can use its Secrets, so this is the step that
   decides what the controller reaches. `kube-system` is refused.
8. `kubectl apply -f packaging/k3s/hlctrl-host-paths.yaml`: the cluster then refuses a pod that
   mounts the node's own directories (`/proc`, `/root`, k3s's and docker's state, ...), whoever
   writes the workload. What is there already keeps running, makes its pods again after a
   reboot and may change, as long as its host paths do not. A monitoring agent that mounts
   `/proc` or `/sys` from the host can stay but not be installed anew: install it first, or
   leave this step out on a node that needs one.

Before step 8, this shows which host paths the pods have now:

```bash
k3s kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{range .spec.volumes[*]} {.hostPath.path}{end}{"\n"}{end}'
```

To revoke, delete the service account `hlctrl-read` or `hlctrl-deploy` in the namespace `hlctrl`:
its tokens stop working at once, and the timer has nothing to mint the next one from. To close
one namespace, delete its rolebinding `hlctrl-deploy`.
`homelab_node_stats` needs the metrics server, which k3s ships; without it only the k3s
figures are missing.

`docker/dev/nix-check.sh k3s-node` boots a NixOS VM with Docker and a real k3s and reads it with
`hlctrl` through ssh, the relay and the helper: names both engines have, a revoked token, what the
credentials may not do, a diff, apply, prune and removal, the lifecycle, exec, a job, the admission
policy, a stopped k3s. It needs `/dev/kvm`; CI does not run it.

## Binary

`.github/scripts/build-priv-binary.sh` builds `hlctrl-priv` for `x86_64-unknown-linux-musl`
from a fresh `CARGO_HOME` and target directory, checks that it is static, and checks that
`hlctrl-priv --version` prints the workspace version. CI's slow tier (`checks.yml`, `vm`) runs
it, installs that binary in the VM test guest and runs the VM suites against it, then keeps it
as an artifact. The release workflow (`release.yml`, `binaries`) does not build: it fetches the
artifact of the tree the promoted image was built from, so the published bytes are the ones the
suites tested, signs them (`.github/scripts/sign-priv-binary.sh`: a raw Ed25519 signature with
the `HLCTRL_SIGNING_KEY` secret) and uploads them to the GitHub release with the `.sha256`,
`.sig` and release public key. It fails closed when the artifact is gone. For a NixOS node, an
optional `nixbump` job of the release workflow opens a PR on the maintainer's configuration
repo that moves its `homelab-ctrl` flake input to the new tag.
