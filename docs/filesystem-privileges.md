# Node privileges

**Status:** Specification of what a managed node must provide for the ctrl surface
(`hlctrl-mcp`, `hlctrl`, `hlctrl-compose`).

Every privileged action the ctrl surface takes on a node is an operation served by
`hlctrl-priv`, a root helper installed on that node. The controller holds no sudo grant, no
`docker` group membership and no shell on the node. This document lists what the node must
provide for that to work. The operations themselves are in
[`node-privileged-helper.md`](node-privileged-helper.md) (build spec),
[`TOOLS.md`](TOOLS.md) (the MCP tools) and
[`operation-safety-architecture.md`](operation-safety-architecture.md) (the safety contract).
The artifacts that provide these requirements are in `packaging/` (see its `README.md`), and
`flake.nix` carries the NixOS module.

---

## 1. The model

- **The helper runs as root.** The operations it serves need it: `zfs` and `btrfs` mutations,
  `docker` and `docker compose`, reading root-owned files under an allowed path, `chown` to
  arbitrary ids, and reading `/proc/locks`, `/proc/<pid>/ns` and `/proc/fs/nfsd`.
- **The helper is the only privileged code.** The controller reaches it as the unprivileged
  `hlctrl` account (§3). That account has one command, the relay, and no group that confers
  privilege.
- **The helper serves a closed set of typed operations.** None runs a caller-chosen program or
  takes a caller-chosen flag. What it may touch on this node is set by the node policy (§2.4),
  which only root can edit.
- **The helper judges by the caller's role.** A request that judges or touches content carries
  the role the controller asserts: `admin` (operator sessions and the `hlctrl` CLI) or `tenant`
  (a grant token, with its projects and allowance). The helper trusts it: whoever holds the
  controller's SSH key is already root-equivalent on the node, so the ceiling for a compromised
  controller is the floor, not the node policy. An admin is refused only the floor (§4); a
  tenant is also held to its allowance and the project's baseline. The privileges below are the
  same for both roles, since the helper is root either way; what differs is what each role may
  ask it to do.

## 2. What the helper needs on a node

### 2.1 The binary

A static `x86_64-unknown-linux-musl` executable, installed root-owned and not writable by
others. The same binary serves four subcommands: `serve` (the helper), `relay` (§3.3),
`check-policy <path> [--no-owner-check] [--no-host-check]` (validates a policy file with the
helper's own startup checks) and `--version`. Install path: `/usr/local/libexec/hlctrl-priv`
on Ubuntu (`hlctrl_priv_binary_path`), the package's store path on NixOS. Only `x86_64-linux`
is supported.

On Ubuntu the helper can replace its own binary (`helper.update`, when the policy has an
`update` section). That needs, beyond the run-time rights above:

- the binary's directory root-owned and not group- or other-writable (otherwise `denied`,
  rule `update_dir`): the helper creates `<binary>.new`, `<binary>.new.sig` and
  `<binary>.prev` there and renames `<binary>.new` over the binary, as root;
- network egress (`https`) to the host named by `update.releases_url` and, when that host is
  `github.com`, to the asset storage host GitHub redirects a release download to
  (`release-assets.githubusercontent.com` or `objects.githubusercontent.com`), which the
  unit's `RestrictAddressFamilies` already allows (`AF_INET`, `AF_INET6`);
- optionally `/root/.config/hlctrl/registry-token`, a root-owned regular file with no group or
  other permission bit holding one download token, read only when it exists and sent only to
  `update.releases_url`. Without it the download is anonymous, which is all a public GitHub
  release needs. A file that exists and is not root-owned or is group- or other-accessible is
  refused (`denied`, rule `registry_token`) and the update does not proceed;
- the public key in the policy's `update.public_key`: a release is run only after its
  signature verifies under it (`update.channel`: default and only value `release`).

On NixOS the op runs `systemctl reset-failed nixos-upgrade.service` and then `systemctl start --no-block nixos-upgrade.service` and needs that unit
to be loaded; the binary on NixOS is in the store and is never replaced by the helper.

### 2.2 Units

The units are `packaging/systemd/hlctrl-priv.socket` and `hlctrl-priv@.service`; the Nix
module and the Ansible role install exactly these.

- **Socket.** `/run/hlctrl-priv.sock`, owner `root`, group `hlctrl`, mode 0660, `Accept=yes`,
  `MaxConnections=64`. The helper starts one process per connection.
- **Service.** Runs `hlctrl-priv serve` as root with the connection as stdin and stdout and
  the journal as stderr. Hardening is `NoNewPrivileges=yes`, a seccomp filter
  (`@system-service @mount`, minus `@clock @cpu-emulation @debug @module @obsolete @raw-io
  @reboot @swap`, errno `EPERM`), `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`
  (`policy.sync` runs `git fetch` over the network) and `LimitNOFILE=8192` (a lock session
  holds one descriptor per key).
- **No mount namespace.** The unit carries none of `ProtectSystem`, `ProtectHome`,
  `PrivateTmp`, `PrivateDevices`, `PrivateMounts`, `ProtectKernel*`, `ProtectControlGroups`,
  `ProtectProc`, `ProcSubset`, `ReadOnlyPaths`, `ReadWritePaths`, `InaccessiblePaths`,
  `TemporaryFileSystem`, `BindPaths`, `RootDirectory` or `MountFlags`. `zfs create`, `mount`
  and `rollback` change the host's mounts, and `proc.mounts`, `proc.mount_holders` and
  `nfsd.*` must see the host's mount table and `/proc/fs/nfsd`.
- **No `Requires=` on the socket.** A running instance outlives a socket restart, and a
  changed unit applies to the next connection (`X-StopIfChanged=false`,
  `X-RestartIfChanged=false`), so a reconfiguration does not kill a `zfs` or `docker` child
  mid-operation.
- **Address families.** `AF_UNIX` serves everything but `policy.sync`: the docker CLI talks
  to dockerd over its unix socket; image manifest checks run on the controller. `AF_INET`
  and `AF_INET6` are allowed because the `git fetch` of `policy.sync` needs them, but the
  filter is unit-wide: every child of every op (`zfs`, `docker`, `exportfs`, …) may open
  inet sockets too. Nothing narrows them to `git`. `zfs create`, `share` and `unshare` (which run
  `exportfs`) are exercised under the filter in the VM suite.

### 2.3 Run-time directories

`packaging/systemd/hlctrl-priv.tmpfiles.conf` creates, root 0700:

```text
/run/hlctrl-priv
/run/hlctrl-priv/locks
/run/hlctrl-priv/holders
```

`locks` holds the `flock` files and `holders` the holder records. The lock directory **must
be tmpfs**: `lock.status` matches `/proc/locks` entries to lock files by device and inode,
which only a tmpfs reports consistently. Each acquisition and `lock.status` checks the
filesystem type and refuses (`internal`, reason `locks_not_tmpfs`) otherwise. `/run` is tmpfs
on both supported platforms. `/run/hlctrl-priv` is also where `compose.config` makes its
short-lived candidate copies, which is why it stays root-only. No policy root may lie under
`/run`.

`compose.config` also reads, for the compose standards' healthcheck suggestion, whether an
image's overlay2 layer directories (`docker image inspect`'s `GraphDriver.Data`, under
dockerd's storage) hold a few fixed paths (`bin/sh`, `usr/bin/curl`, `usr/bin/wget`,
`bin/busybox` and their `/usr` twins): `openat2` beneath each layer with no symlink
followed, `fstat` and the overlay opaque xattr, existence only. It needs root's read access
to dockerd's storage and nothing else; no content is read and nothing is written there, and
no caller names a path.

### 2.3.1 State directory

The same file creates, root 0700, the one directory the helper keeps state in across
reboots:

```text
/var/lib/hlctrl-priv
/var/lib/hlctrl-priv/baseline
```

`baseline` holds one record per compose project (`<project>.json`, 0600): the out-of-scope
items an admin established, the ceiling a tenant may work up to (the baseline ceiling,
`docs/node-privileged-helper.md` §10.11). An admin's `up`, `rebuild` and
`compose.build` replace the entries of the services they deploy, and `compose.baseline_set`,
`_add` and `_remove` (admin only) replace a service's entry, add and drop items, and
`compose.baseline_forget` (admin only) deletes the whole record of a project that no longer
exists (an unlink and an `fsync` of the directory, under the EX lock of the project's
directory name, or of the project's own name for an orphan record); a tenant's
run never changes a record that exists (it writes one only to seed a project that has none). The helper writes it as root, under the
project's EX lock, by a temp file renamed over the record. It needs the directory to be
reached from `/` without a symlink, owned by root and not writable by group or others, and
refuses every read and write otherwise (`denied`, rule `baseline_dir_untrusted`); it
creates the directory (and `/var/lib/hlctrl-priv`) at 0700 on its first write when the
tmpfiles rule has not. It is not on tmpfs and needs no particular filesystem. Nothing else
reads or writes it; removing a record makes the project's next tenant run seed it again
from the containers.

### 2.4 The policy file

`/etc/hlctrl/policy.yaml` (YAML, no anchors, aliases or `<<` merge keys; read by the helper
for every role): written by the NixOS module (`services.hlctrl-priv.policy`) or the Ansible
role (`hlctrl_priv_policy`), never by the helper. It must be a regular file
(not a symlink) owned by root, not group- or other-writable, at most 1 MiB, in directories
(`/etc/hlctrl`, `/etc`) that are root-owned, not group/other-writable and not symlinks. Both
packagings install it root-owned, mode 0444. Its schema (`version`, `peer_uid`, `roots`,
`fs` allow and block lists and redact rules, and the optional
`update`, `snapshots`, `sanoid`, `kubernetes` and `btrfs` sections) and the rules each field must satisfy
are in `node-privileged-helper.md`. It holds the node's facts and the floor every caller
shares, nothing per caller: the compose content rules are compiled into the helper and
judged by the caller's role (an admin is refused only the floor; a tenant is held to its
project plus the allowance the server resolved for its grant). The per-project
allowlists `exec_into_privileged`, `bind`, `compose.grants` and `compose.networks` are unknown
keys: they fail the load, with an error naming where their content goes. Each helper process loads
and validates the file when it starts; an edit applies to the next connection.

The helper refuses to serve, answering a root peer with `internal` (reason `policy`) and any
other peer with `unauthorized`, when:

1. the policy file or its directories fail the ownership, mode, size or symlink rules above;
2. `/proc/sys/fs/protected_hardlinks` is not `1`;
3. `/run/hlctrl-priv/locks` or `/run/hlctrl-priv/holders` is missing, not root-owned 0700, a
   symlink, or (for `locks`) not on tmpfs;
4. a root is `/`, or equals, contains or lies inside `/etc`, `/usr`, `/boot`, `/root`, `/run`,
   `/proc`, `/sys` or `/dev`; or two roots overlap;
5. any other policy validation fails: an unknown key (a per-project allowlist key included), a `peer_uid`
   not in `/etc/passwd`, a root that is not a directory reachable without a symlink.

`hlctrl-priv check-policy <file>` runs the file checks and the policy validation without a
running node (the packagings use it at build and install time, with `--no-owner-check`).

**Clone mode.** With the Ansible role's `hlctrl_priv_policy_repo_url` (the NixOS module's
`policyRepoUrl`), the file is
`<hlctrl_priv_config_dir>/nodes/<host>/policy.yaml` (default directory
`/var/lib/hlctrl-config`) in a root-owned clone of the state repo `homelab-state`,
named by `HLCTRL_POLICY_PATH`. The clone is shallow (cloned with `--depth 1`, then holding
the commits fetched since) and sparse (that directory only), so the node never holds the
inventory, the server policy or other nodes' policy; it is root-owned, mode 0755, and the
same ownership rules apply to every directory above the file. The helper updates it itself
on `policy.sync`, holding an exclusive `flock` on the clone's `.git` for the whole sync. It
runs `git` (fixed argv, cleared environment) in the clone: `fetch` of the checked-out
branch, `rev-parse FETCH_HEAD^{commit}` once to pin the fetched commit, `merge-base
--is-ancestor` to require that commit to descend from the installed one, then, when
`/etc/hlctrl/allowed_signers` is present (see *Signed node policy* below), the signature
check, `cat-file blob <commit>:<policy path>` to validate the fetched policy, then, only
if it passed, `reset --hard <commit>`, after which the live file is read back and must
match the validated blob. The credentials are the file `/root/.config/git/credentials-hlctrl-config`
(root-owned, mode 0600 or 0400, placed by the operator, holding a read-only token or the
equivalent of a read-only deploy key for the state repo), read by a get-only credential
helper passed per command and never stored in the clone: git cannot rewrite or erase the
file, so a `401` leaves the token in place. The fetch needs the network, so the unit allows
`AF_INET` and `AF_INET6` as well as `AF_UNIX`.

**First clone.** With `HLCTRL_CONFIG_URL` set on the unit (an `https://`, `ssh://` or
`file://` URL), `policy.sync` on a node with no clone makes it, with the same credentials
file and credential helper: `git clone --depth 1 --filter=blob:none --sparse` and
`sparse-checkout set --no-cone /nodes/<host>/` in a sibling `<dir>.bootstrap`, `fchmod`
0755, then a no-replace rename onto the clone directory; the sync continues in it. The
directory is `HLCTRL_CONFIG_DIR` (default `/var/lib/hlctrl-config`); with the signers file
present the fresh clone is first deepened (`git fetch --unshallow`; the clone is blob-less, so
the cost is the commit history), because the commit that signed the tip may not be the
tip; `<host>` is read from
`HLCTRL_POLICY_PATH`, which must be `<dir>/nodes/<host>/policy.yaml`. The directory above
the clone must be root-owned and not group- or other-writable, and an exclusive `flock` on
it serialises bootstraps. The helper removes nothing but an empty directory: a clone
directory or `<dir>.bootstrap` holding anything else is refused (`denied`, rule
`config_clone`), except that a `<dir>.bootstrap` holding a root-owned clone (a bootstrap
that failed after its `git clone`) is finished, not cloned again. With `HLCTRL_CONFIG_URL` valid, a `.git` found anywhere but at the
configured directory is never adopted (`denied`, rule `config_clone`). An unusable
`HLCTRL_CONFIG_URL`, `HLCTRL_CONFIG_DIR` or policy path is `unavailable`, feature
`config_bootstrap`, only when a clone is missing. A fetched policy that fails validation
leaves the new clone in place for the next sync to repair. Without `HLCTRL_CONFIG_URL` a
missing clone is `unavailable`, feature `config_clone`.

**Signed node policy.** `/etc/hlctrl/allowed_signers` pins the SSH keys whose signatures a
node accepts on policy (OpenSSH `allowed_signers` format, `namespaces="git"` on each
line, several lines for a rotation overlap). It is root-owned, not group- or other-writable
(0644 is fine), at a compiled-in path; the helper never writes it, and no file op does
for any caller (`helper_integrity`). It is installed by the node's provisioning
(`hlctrl_priv_policy_signers` in the Ansible role, `policySigners` in the NixOS module). With
no file, `policy.sync` does not verify. With the file, `policy.sync` accepts the
fetched commit only if its `nodes/<host>/` tree equals the installed one, or equals the
`nodes/<host>/` tree of a non-merge commit in `installed..fetched` that touches
`nodes/<host>/` and carries an SSH signature from a pinned key, so the controller's own
unsigned `changes/`, `baseline/` and `proposals/` commits pass. Each check runs `ssh-keygen -Y
find-principals`, then `ssh-keygen -Y verify -n git`, as a resolved `exec::Cmd` program
(`Program::SshKeygen`, cleared environment). The commit's signature reaches `ssh-keygen` as
`/proc/self/fd/N` of a sealed, close-on-exec in-memory file, and the signers file as the
descriptor that passed the trust checks, so nothing is written to a filesystem; the signed
payload goes on stdin. The helper does not use `git verify-commit`. A key's `valid-before`
and `valid-after` options are judged at sync time, not at the commit's date. List each key
under one principal per line. The check precedes the policy validation and every change to
the live file and the work tree.

What the helper refuses, leaving the work tree and the live policy as they were:

- a fetched file that fails validation (`validation_failed`, reason `policy`);
- a fetched policy whose `peer_uid` differs from the one the running policy names
  (`validation_failed`, reason `peer_uid`), because applying it would refuse the
  controller, including its next `policy.sync`. A `peer_uid` change is installed by hand on
  the node (edit the clone as root, or re-run the packaging). In recovery, the reference is
  the uid of the `hlctrl` account; when that account does not exist, nothing is compared;
- a fetched commit that does not descend from the installed one, i.e. a rewound or
  force-pushed branch (`conflict`, reason `not_fast_forward`). Going back to an older policy
  is a new commit on top, or a manual `reset` in the clone as root;
- a checkout whose file does not read back as the validated blob, for example through a
  `.gitattributes` conversion (`validation_failed`, reason `checkout_differs`); the clone is
  reset to the installed commit;
- with the signers file present, a fetched `nodes/<host>/` tree that no pinned key signed
  (`validation_failed`, reason `commit_signature`, with `target`, `installed` and
  `fetched`): an unsigned or wrongly signed commit, a PGP signature, a key not in the file,
  or a merge whose result is a tree no pinned-key commit signed. The floor binds both
  roles (helper integrity). An admin clears it by pushing a commit that touches
  `nodes/<host>/`, signed by a key in the node's `allowed_signers`; no node-policy edit or
  ssh is needed. A signature endorses the whole `nodes/<host>/` tree at that commit, so a
  later signed commit also installs what an earlier unsigned commit changed there;
- a signers file that is empty, unreadable, not root-owned or group- or other-writable, or
  that sits below a directory (`/etc/hlctrl`, `/etc`) that is not root-owned or is group- or
  other-writable or a symlink (`denied`, rule `config_signers`; a missing directory is
  "no file"). Removing the file, or redeploying it through
  provisioning, is the recovery for a lost key; the helper cannot do either;
- a clone holding a git lock file (`index.lock`, `shallow.lock`, `HEAD.lock`,
  `packed-refs.lock`, `config.lock`, or the branch's ref lock), left by a killed git
  (`conflict`, reason `clone_locked`, `target` the lock file). Once no git runs in the clone,
  remove the file as root;
- a second sync while one holds the clone's lock for more than 10 s (`locked`, reason
  `policy_sync`);
- a policy file in no git work tree (`unavailable`, feature `config_clone`), or a work tree,
  `.git` or `.git/config` that is a symlink, not root-owned or group- or other-writable
  (`denied`, rule `config_clone`);
- a missing credentials file (`unavailable`, feature `config_credentials`), or one that is
  not a root-owned regular file or grants anything to group or other (`denied`, rule
  `config_credentials`). The path may be a symlink (agenix installs secrets as one): the
  checks then apply to the file it resolves to, every directory above that file must be
  root-owned and not group- or other-writable, and git is given the resolved path. A link
  to a file or directory that fails any of these is refused the same way (the error's
  `target` is the file or directory that failed), and a dangling link is a missing file. If
  the fetch fails and the link now resolves elsewhere (a secrets manager switched
  generations mid-sync), the fetch is run once more with the new target.

**The controller never writes node policy.** Validation is a syntax and host check, not an
authorization check: a node without `/etc/hlctrl/allowed_signers` applies any valid policy
that reaches its branch, and a node with it applies one only when a pinned key signed the
`nodes/<host>/` content (*Signed node policy* above). Node policy
is configuration in `homelab-state` (`nodes/<host>/policy.yaml`), which only the human
admin writes, by hand. The server's credential (`HL_STATE_TOKEN`) has write access to the
repo, because the server pushes the changelog (`changes/`) and the compose baselines
(`baseline/`); the boundary that keeps it off the configuration is the controller's write
guard (`GitRepo::land_tool_commit` in `hlctrl-core`, the only code that writes to the
repo, server and CLI alike): it refuses, as `write_refused` and before anything is pushed,
any change to a path outside `changes/`, `baseline/` and `proposals/`, and never force-pushes or rewrites
a human commit. The guard is a property of the controller's code, not of the token: a
process that holds `HL_STATE_TOKEN` and does not use the guard can push anywhere in the
repo, and a node that does not pin signing keys would apply a valid policy it pushed (one
that does would refuse it, since the process holds no pinned key). The nodes' credentials are
read-only. The helper does not and cannot check the guard; `docs/setup.md` is the setup
runbook.

### 2.5 Sysctl

`fs.protected_hardlinks=1`. It stops an unprivileged account on the node from hardlinking a
file it does not own into a writable tree, which is how a write could reach an inode outside
the policy roots under another name. The helper refuses to serve without it. The Ansible role
writes `/etc/sysctl.d/60-hlctrl-priv.conf` and applies it; the NixOS module sets it with
`lib.mkDefault` and asserts the configuration does not set it to 0.

### 2.6 Kernel

- **Linux 5.6 or later**: the path resolver is `openat2` with `RESOLVE_BENEATH`,
  `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS`. If the kernel answers `ENOSYS`, the
  helper's path operations fail; there is no fallback resolver.
- **Linux 5.11 or later**: child processes are started with `close_range(CLOSE_RANGE_CLOEXEC)`
  so no lock fd, socket or resolved fd leaks into them. Without it every program is
  unavailable and no child is started.
- `O_TMPFILE` support is optional; file creation falls back to a temporary name and rename
  where the filesystem lacks it.

### 2.7 Programs

Program paths are compiled in as ordered candidate lists, never taken from `PATH` or the
policy; the first candidate that passes the trust check is used.

| Program | Debian/Ubuntu | NixOS |
|---|---|---|
| `zfs` | `/usr/sbin/zfs`, `/sbin/zfs` | `/run/current-system/sw/bin/zfs` |
| `zpool` | `/usr/sbin/zpool`, `/sbin/zpool` | `/run/current-system/sw/bin/zpool` |
| `btrfs` | `/usr/bin/btrfs`, `/bin/btrfs`, `/usr/sbin/btrfs` | `/run/current-system/sw/bin/btrfs` |
| `docker` | `/usr/bin/docker` | `/run/current-system/sw/bin/docker` |
| `git` | `/usr/bin/git` | `/run/current-system/sw/bin/git` |
| `curl` (`helper.update`) | `/usr/bin/curl`, `/bin/curl` | `/run/current-system/sw/bin/curl` |
| `systemctl` (`helper.update`, `helper.update_status`) | `/usr/bin/systemctl`, `/bin/systemctl` | `/run/current-system/sw/bin/systemctl` |
| `sanoid` (`sanoid.set`, `sanoid.remove`) | `/usr/sbin/sanoid`, `/usr/bin/sanoid`, `/usr/local/sbin/sanoid` | `/run/current-system/sw/bin/sanoid` (the ops are refused on NixOS) |
| `nvidia-smi` (`system.stats`) | `/usr/bin/nvidia-smi` | `/run/current-system/sw/bin/nvidia-smi` |
| `k3s` (`kube.*`) | `/usr/local/bin/k3s`, `/usr/bin/k3s` | `/run/current-system/sw/bin/k3s` |

The platform is `nixos` when `/etc/NIXOS` exists, otherwise `debian`. The trust check: a
root-owned, non-group/other-writable regular executable whose every ancestor directory is
root-owned and not group/other-writable (the literal sticky `/nix/store` is the one
exception). `docker compose` is the docker CLI plugin; its plugin directories (the CLI's
system directories, `$DOCKER_CONFIG/cli-plugins` and `cliPluginsExtraDirs` from root's
`config.json`) must pass the same rules, or `docker` is unavailable. A missing program makes
only the operations that need it fail with `unavailable` (`feature`: `zfs`, `btrfs` or
`docker`); the rest of the helper works. `meta.hello` reports which features resolved. Without
`nvidia-smi`, `system.stats` still answers, with no NVIDIA figures.

**Unverified:** the candidate lists on live nodes (they are exercised on the
VM test guest only), and the docker compose plugin location for root on live nodes and on
NixOS.

### 2.8 ZFS, btrfs, NFS

- **k3s.** The `kube.*` ops are off until the node's policy has `kubernetes: {manifests: <absolute
  directory>}`. The helper then needs the `k3s` binary, the API on the node, and its own
  kubeconfig `/root/.config/hlctrl/k3s-read.kubeconfig` (root-owned, mode 0600, or a symlink to
  such a file): a service account that may get and list pods, pod logs, events, workloads, jobs,
  role bindings and pod metrics, and nothing else (`packaging/k3s/hlctrl-read.yaml`). The ops that change something
  (`kube.diff`, `.apply`, `.remove`, `.scale`, `.exec`, `.job_start`, `.job_remove`) use a second one,
  `k3s-deploy.kubeconfig`: the account `hlctrl-deploy`, which may act only in the namespaces that
  `packaging/k3s/allow-namespace.sh` bound it in and makes no role, binding or
  namespace. It may not `get` a Secret, yet the answer to a write shows one, so count the Secrets
  of those namespaces as known to it. kustomize runs in a network namespace of its own, which
  takes `CAP_SYS_ADMIN`. Without it those ops are `unavailable` and the reads go on. They also write
  `/var/lib/hlctrl-priv/kube/`, the record of what each application's applies made. Each token lasts two hours:
  `hlctrl-k3s-kubeconfig.timer` mints the next one as root, with k3s's own credential. The helper is never given, and never
  uses, k3s's cluster-admin kubeconfig. As root it reads the `secrets/` directories beneath
  `manifests` to scrub their values from what it returns, and writes them for the
  `kube.secret_*` ops, which return no value. `kube.image`, `kube.pull` and
  `kube.image_load` talk to k3s's containerd, whose socket is root's.
- **sanoid.** `sanoid.get`, `sanoid.set` and `sanoid.remove` are off until the node's policy
  has `sanoid: {config: <absolute path of sanoid.conf>}`. The helper, as root, needs: the
  config directory owned by root and not group/other-writable (else `sanoid_dir_untrusted`);
  write access beside `sanoid.conf` for a temporary file that is fsynced and renamed over it
  (owner, group and mode kept); a root-owned, non-group/other-writable `sanoid.defaults.conf`
  in that directory (else `sanoid_defaults_untrusted`); and a private `0700` scratch directory
  `/run/hlctrl-priv/sanoid-<id>` in which it runs `sanoid --readonly` (no action flag: configuration
  parse and check only, no snapshot listing) on the candidate, with sanoid's cache and run directories inside it. The ops serialise on the
  helper lock `.sanoid`. The target dataset must pass `fs.allow_datasets` for `sanoid.set` and
  `sanoid.remove`. NixOS generates sanoid's config, so the ops answer `unavailable`.
  The mutations need sanoid 2.1.0 or newer (`--cache-dir` and `--run-dir` exist from that
  release): the helper runs `sanoid --version` first and refuses an older or unreadable one
  (`unavailable`, `sanoid_too_old` or `sanoid_version_unknown`). The checks fail closed and are
  never relaxed: the `sanoid` binary must be root-owned and not group/other-writable (as every
  program the helper runs), and the config directory and `sanoid.defaults.conf` must be owned by
  root and not group/other-writable. `sanoid.get` still answers when the defaults file fails
  its check, but its `effective` note names the refusal (for instance its mode). Scratch
  directories a killed helper left in `/run/hlctrl-priv` are removed at the start of the next
  validation (real directories named `sanoid-<16 hex>` owned by the helper's user, never
  following a symlink).
- **ZFS** is the primary backend. The helper runs `zfs`/`zpool` as root, so no ZFS delegation
  is needed. Which datasets a **tenant** may change is `fs.allow_datasets` minus
  `fs.block_datasets` in the policy, outside the compiled-in floor. An **admin** may change any
  dataset outside `fs.block_datasets` and the floor (the controller asks the owner first); a
  snapshot or a hold, and `sanoid.set`/`sanoid.remove`, still need an `allow_datasets` entry
  for every caller.
- **btrfs** is the secondary backend: `filesystem show`, `usage`, `subvolume
  list/show/get-default`, read-only snapshots, and `subvolume create` and `subvolume delete`, all as root. `btrfs filesystem show` needs root to see anything. Which
  subvolumes it may create and delete (and which snapshots it may delete) is the policy's
  `btrfs.subvolumes`, on top of the path rules; without that section it creates and deletes
  none. The delete's holder scan reads `/proc` as `proc.mount_holders` does.
- **NFS.** The dataset-destroy sequence needs `/proc/fs/nfsd` (`nfsd.clients`,
  `nfsd.unlock_filesystem`) and `exportfs` on `PATH` for `zfs share`.
  A node without `/proc/fs/nfsd/unlock_filesystem` reports `nfsd_unlock: false` in
  `meta.hello`, and the operations that need it answer `unavailable`.
- **Mount units.** `proc.mounts` looks, for each mount point, for a systemd mount unit file by
  the name systemd derives from the path, in systemd's unit search directories (`/etc/systemd/system.control`,
  `/run/systemd/system.control`, `/run/systemd/transient`, `/run/systemd/generator.early`,
  `/etc/systemd/system`, `/run/systemd/system`, `/run/systemd/generator`,
  `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`, `/lib/systemd/system` and
  `/run/systemd/generator.late`). It
  `fstatat`s the name (a symlink counts; no unit file is opened or read) beneath the host's `/`
  in each directory: any entry is reported, a masked unit (a symlink to `/dev/null`, or an empty
  file) too, and an `fstatat` error other than "not found" counts as present. It needs root's read
  of those directories and starts no process. A search directory that is, or lies behind, a
  symlink (NixOS links `/etc/systemd/system` into `/etc/static`) is followed within the host's
  `/` (`openat2` with `RESOLVE_IN_ROOT` and `RESOLVE_NO_MAGICLINKS`, the lookup `storage.identify`
  uses): an absolute target and a `..` above the top stay in the host's `/`, and magic links are
  refused. It is a read-only existence probe of one escaped file name, run as root, so a link
  cannot lead the lookup to read, list or change anything; a wrong directory can at worst report
  a unit that does not hold, which refuses a destroy and so fails safe. A link that dangles,
  loops or ends at something that is not a directory, and a directory that cannot be opened, is
  skipped: the lookup is best effort and never fails `proc.mounts`.
- **Holder scan.** `proc.mount_holders` reads `/proc/<pid>/ns/mnt`, `cwd`, `root`, `exe` and
  each foreign namespace's mount table, which needs root and the host's `/proc`; it also runs
  `zfs list` and `zfs get mountpoint,canmount` on the tree (read-only) to place overlay
  mounts by the tree's mountpoints. Root can still be refused (`EACCES`) an entry of a process:
  by the ptrace check when `CAP_SYS_PTRACE` or a security module's rules do not cover it. A
  FUSE mount made in another user namespace can also refuse root a `stat`, so for `cwd`, `root`
  and `exe` only the device is asked for, which it answers. A process still refused fails the
  scan, or is listed as uninspected when the caller asked for that
  (`docs/node-privileged-helper.md` §11.8). It does not inspect open file descriptors or memory maps,
  nor a mount namespace with no process in it.

### 2.9 Registry authentication

`pull`, and the pull inside `up`, run as root with `HOME=/root`, so the docker CLI reads
`/root/.docker/config.json`. The packagings install it from an operator-supplied secret:
Ansible writes `hlctrl_priv_registry_auth_json` (vaulted) to that path, mode 0600, in a 0700
directory; NixOS links it to `services.hlctrl-priv.registryAuthFile`, a runtime path that is
never copied into the store. Unset, root's docker config is left alone. The helper never
reads the credentials: at start-up it decodes only `cliPluginsExtraDirs` from the file. The
controller's own image-staleness checks query registries from the controller, with
`HL_REGISTRY_AUTH_FILE`.

## 3. The `hlctrl` account

### 3.1 Account and keys

- A system user and group `hlctrl` with a fixed uid, which is the policy's `peer_uid`. Shell
  `/bin/sh` (sshd runs `ForceCommand` through the login shell), password locked, home
  `/var/lib/hlctrl`, and no membership of `docker`, `sudo`, `wheel` or any other group.
- The controller keys are in `/etc/ssh/authorized_keys.d/hlctrl`, root-owned, mode 0644 (the
  Match block's `AuthorizedKeysFile` names that file alone), so the account, which owns its
  home, cannot add a key without `from=`. Each controller key is
  `restrict,from="<ranges>" <key>`. `<ranges>` is required and has no default
  (`allowedSourceRanges` on NixOS, `hlctrl_priv_allowed_sources` in the role); the module
  and the role refuse an empty list. A key presented from any other address fails
  authentication.
- The controller connects as `HL_SSH_USER`, default `hlctrl`.

### 3.2 The sshd block

`packaging/sshd/50-hlctrl.conf` (Ubuntu: `/etc/ssh/sshd_config.d/50-hlctrl.conf`; NixOS:
`services.openssh.extraConfig`):

```text
Match User hlctrl
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ForceCommand /usr/local/libexec/hlctrl-priv relay
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTTY no
    PermitUserRC no
    GatewayPorts no
    PermitListen none
    PermitOpen none
    AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u
    ClientAliveInterval 15
    ClientAliveCountMax 4
```

`AuthorizedKeysFile` points at the root-owned key file (§3.1); `ClientAlive*` ends a dead
controller session within about a minute. `ForceCommand` runs the relay for every session channel, whatever the client asked for. The
packagings substitute the installed binary path. Every forwarding is off for this user, so
the key reaches no other unix socket (D-Bus, `systemd-userdb`) and opens no TCP connection
from the node. The block changes nothing for other users. There is no `ChrootDirectory`.
The Ansible role checks the whole configuration with `sshd -t`, asserts with `sshd -T` that
`hlctrl` gets the relay and no forwarding and that another user is unaffected, and restores
the previous drop-in on failure. **Unverified:** that a `Match` block in a
`sshd_config.d` drop-in scopes correctly on every Ubuntu node's OpenSSH (the role's `sshd -T`
assertion is the gate).

### 3.3 The relay

`hlctrl-priv relay` runs as `hlctrl`, takes no arguments, ignores `SSH_ORIGINAL_COMMAND`,
connects to `/run/hlctrl-priv.sock` and copies bytes both ways between its stdin/stdout and
the socket. It parses nothing and applies no policy. If it cannot connect it prints one line
to stderr and exits 69. The helper's peer check (`SO_PEERCRED`) then admits only uid
`peer_uid` and root.

## 4. Privilege model

- The controller holds no privilege on a node. The helper's operations have fixed argv shapes
  with typed holes, validated before exec; the `hlctrl` account is in no `docker`, `sudo` or
  `wheel` group. The operation set ships in one binary with one policy file per node.
- The controller never runs a command of its own choosing on the host, so no shell is
  opened for it: its only session channels are relay channels. The caller-supplied
  commands are two argvs the helper runs inside containers, never on the host:
  `docker.exec` (`homelab_docker_exec`) in a container it resolved, and
  `compose.oneshot` (`homelab_compose_run`) in a new container of a compose service it
  resolved (`docker compose run --rm`); `compose.job_start` starts the same container
  detached (`docker compose run -d`), for a job that outlives the call. Neither needs a
  privilege beyond the `docker`
  calls the helper already makes as root. What the command can reach is the container's: in a privileged
  container that is root on the node. The caller's role decides whether the helper execs
  into one: for an admin it does (the server asks the owner first, trigger
  `exec_privileged`), for a tenant only when its allowance carries
  `exec_privileged` (otherwise `denied`, rule `exec_into_privileged`). The helper
  judges a container privileged, from `docker inspect`, when it runs in privileged mode,
  with `pid: host` or `network_mode: host`, with an added `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_BOOT`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF` or `ALL`
  capability, with any mapped device, with any mount of a docker or containerd socket or a directory
  holding one, or with a writable bind mount (any mount but a docker volume, a
  mount of unreported type included) whose source is at, beneath or above one of `/etc`,
  `/root`, `/var/run`, `/run`, `/proc`, `/sys`, `/dev`, `/boot`, `/usr`,
  `/var/lib/docker`, `/var/lib/rancher` and `/var/lib/kubelet`, has a `.ssh` component, or is `/home` or a home directory directly
  beneath it (`docs/operation-safety-architecture.md` §8,
  `docker::parse::container_inspect_with`). The judgement is the node's helper's: a node
  applies the rule of the `hlctrl-priv` it runs. To scrub known secret values from the
  command's output, the helper also reads, as root, every regular file in the
  container's compose project's `secrets/` directory and its subdirectories
  (`ops::secret::scan_project_secrets`, one walk that also yields the env names
  `docker.container_detail` withholds). An entry directly in `secrets/` that it cannot read
  (a symlink, a special file, a file over 1 MiB, an unreadable one) or a `secrets/` directory
  it cannot list refuses the exec. In a subdirectory such an entry, and anything past the
  depth (16) or file (4096) caps, is skipped with a warning and not scrubbed; a skipped
  `*.env` entry, or a cap hit, only makes `docker.container_detail` withhold every env value. Scrub values past 16 MiB in all refuse the exec (`limit_exceeded`).
  It reads no other file for this. The same walk, of the op's project (or of every
  project a filesystem probe of each `projects = true` root finds, for the node-wide set),
  feeds the scrub of every other op's output: `docker.logs`, `docker.container_detail`,
  the compose ops, `file.read` and `secret.scrub` (`ops::scrub::Secrets`,
  `docs/node-privileged-helper.md` §8.2). No privilege beyond the reads the
  secret ops already make.
- `compose.oneshot` runs as `up` does: the helper reads the project's compose files and
  renders them as root under the project's EX lock, the bind and capability checks judge
  the service, and for a tenant without `exec_privileged` the rendered service is judged as
  `docker.exec` judges a container (`ops::compose::refuse_privileged_service`). Its output
  scrub reads the same `secrets/` files as `docker.exec`'s, and takes the values of the
  variables they assign from the rendered service. After a run it killed, the helper
  removes the one-off container by the name it gave it (`docker rm -f`).
- `compose.job_start` is that one-shot detached (`docker compose run -d`): the same reads,
  the same judgements and the same lock, plus a count of the project's job containers
  (`docker ps -a` of its one-offs, at most 16) taken under that lock before the run. It
  streams nothing — the call ends once the container is created and started — and leaves the
  container behind, so its logs and exit code are read afterwards and `docker.container_remove`
  removes it. A refusal of the render runs nothing, as for the one-shot.
- `docker.copy_in` writes one caller-supplied file into a running container. It needs no
  privilege beyond the `docker` calls the helper already makes as root: the bytes travel as
  the op's input stream (capped at `STREAM_IN_COPY`), are held in memory only for the call,
  and reach the container through `docker cp` of a one-entry tar the helper builds itself.
  Nothing is written on the host, and no path the caller names is ever opened here: the
  container is a lookup key the helper resolved, and the path is used only as docker's own
  operand. The container must be running, and the same judgement `docker.exec` makes of the
  container it execs into is made of it (`exec_into_privileged`), because a file the
  container may read is the same reach as a command run in it. The helper reads the file
  back after writing it, so `verified` says the container really holds those bytes; the
  bytes themselves are never written to a log, an error or the audit record.
- `docker.networks`, `docker.volumes` and `docker.container_labels` are `docker network
  ls|inspect`, `docker volume ls|inspect` and `docker ps` with fixed templates, run as root
  like every other docker call; they need no privilege beyond it. `docker.networks` is the
  admin's alone, and `docker.container_labels` reads a closed set of well-known labels, never a
  container's other labels or env.
- `zfs.rename` is `zfs rename -- <from> <to>` as root, the `zfs` privilege the other
  dataset ops use; no flag is passed. It also reads `/proc` (each process's mount namespace,
  as `proc.mount_holders` does) to refuse a tree in real use: an open cwd, root or
  executable on it, a namespace mount the host's unmount does not remove, or an overlay.
- `dir.rename` is a native `renameat2(RENAME_NOREPLACE)` as root of a first-level
  directory of a projects root to another name in the same root, for the admin only: no
  program, no capability beyond root's write on the root directory. It reads
  `/proc/self/mountinfo`, each process's `ns/mnt` and `mountinfo`, and its `cwd`, `root` and
  `exe` links (`readlink`), to refuse a directory in use; as root none of those reads is
  refused, and one that is fails the call.
- `dir.remove_tree` is, for the admin only, native `getdents64`, `statx`,
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and `unlinkat` as root beneath the
  resolved target's fd: no program, no capability beyond root's write on the directories
  it empties. `statx` with `STATX_MNT_ID` (and `st_dev`) keeps it on the target's own
  mount; a kernel that does not report the mount id leaves `st_dev` alone to decide.
- `host.ref_scan` reads, as root and for the admin only, files in a fixed set of places
  outside every policy root: `/etc/systemd/system`, `/usr/local/lib/systemd/system`, the
  files their units name in `Exec*=` and `EnvironmentFile=`, `/etc/systemd/network`,
  `/etc/crontab`, `/etc/cron.d`, `/var/spool/cron/crontabs`, `/usr/local/{bin,sbin}`, the
  policy's `sanoid.conf` and `/etc/ssh/authorized_keys.d`, and `/nix/store` where a symlink
  there leads. It returns only the lines that name a requested path or address, scrubbed;
  the floor's and the path policy's read refusals (the helper's own credentials among them)
  keep a file unread. No privilege beyond root's read.
- `compose.drift` runs `docker compose config --services`, `config --hash <service>` (one call
  per service) and `docker ps` as the other compose
  reads do; `secret.dir_ensure` creates a project's `secrets/` as `secret.set` does before
  its first write.
- `docker.network_remove` is `docker network rm -- <id>` of a network the helper resolved
  from `docker network ls`, run as root like the other docker calls, under the labelled
  project's lock; nothing beyond that privilege. Docker's own networks and any network with
  a container attached are refused.
- `docker.volume_ls` runs `docker volume ls`, `docker volume inspect`, `docker ps -a` (the
  containers' mounts) and, when asked for sizes, `docker system df -v`; `docker.volume_remove`
  is `docker volume rm -- <name>` of a volume the helper resolved from `docker volume ls`,
  under the labelled project's lock. Both are root's docker, nothing beyond that privilege.
  A volume any container mounts is refused, and the listing is the admin's.
- `docker.container_remove` is `docker rm -- <id>` of a container the helper resolved from
  `docker ps -a`, under the labelled project's lock, and with `stop` also `docker stop -t 10
  -- <id>` of that same id first; the orphan check runs `docker compose config --profiles`
  and `config --hash <service>` as the other compose reads do, and the job check one `docker inspect`.
  All are root's docker, nothing beyond that privilege. It removes a container docker itself
  lists, never forces one, and never removes a volume.
- `secret.copy` reads, as root, one secret in a project's `secrets/` directory (a whole
  file, or one env file whose one key it reads) and writes its value to a secret of
  another project (or the same one) on the node; `secret.generate` draws its value from
  `getrandom`. Both run with the root the other secret ops already have (reading and
  writing beneath a policy root through the resolved fds, the floor's write-only rule
  applied), and need no other privilege. The value read never leaves the helper.
- `secret.list` reads, as root, each regular file directly in a project's `secrets/` (at
  most 1 MiB each) to report its kind and value lengths, and stats every entry; nothing
  read leaves the helper. `secret.delete` unlinks one secret file, or rewrites one env
  file in place without a key's line, through the resolved fds, under the project lock;
  it refuses a symlink, a directory and a hardlinked file, so it never removes a name
  another path shares. Both need only the root the other secret ops have; a tenant is
  confined to its projects.
- The file ops judge a private key by its content, for every caller role: `file.read`,
  and the `file.write`, `file.remove` (with a read token) and `file.rename` that could
  disclose a file's hash or move it, read the file as root through the resolved fd (at
  most 1 MiB, the largest file any op returns whole) and refuse one holding a PEM
  private-key block (`secret_content`). `file.write` and `file.remove` read the content
  they compare against anyway; `file.rename` reads its source for the sniff, under the
  project lock, and nothing else. No privilege beyond the file ops' own is needed.
- The path ops (`path.*`, `dir.*`, `file.*`) read as root, so the caller's role decides
  what they may read inside the policy roots (`hlctrl_priv::floor::refuses`). A tenant reads
  only what `fs.allow_paths` admits, never inside a snapshot directory (`.zfs`,
  `.snapshots`) or dockerd's `docker/system` tree. An admin reads anywhere inside the
  roots outside `fs.block_paths`, snapshot directories and `docker/system` included
  (its storage identity lookups, `path.stat`, `path.resolve`, `zfs.resolve_path` and
  `btrfs.subvolume_show`, are not refused by `fs.block_paths` or `fs.block_datasets`
  either: they say what a path is, never what it holds; a tenant's are held to both):
  reading a ZFS snapshot through `.zfs/snapshot` or dockerd's layer store needs no
  privilege beyond the root the helper already has, and changes nothing. Writes there are
  refused for every caller (a `mkdir` or `rmdir` under `.zfs/snapshot` creates or destroys a
  snapshot), and so is every op on `/run/secrets` and every read of secret content
  (`secret_dir`, `secret_name`, `secret_content`). A tenant never changes a policy root
  itself (`root_itself`); an admin may set its owner, group or mode, and no op creates,
  renames or removes one. A tenant's write needs an `fs.allow_paths` entry; an admin's
  does not (`hlctrl_priv::guard::RuleSet::evaluate_admin`): beneath a root the entries
  leave out (a `projects: false` data root, say) it is refused only by `fs.block_paths`,
  the compiled-in blocks, the floor and the project rules, and the server asks the user
  before it (trigger `write_unlisted_path`). No privilege beyond the root the helper
  already has is involved: the entry scopes what the server lets through unasked.
- `storage.identify` answers how any absolute path on the node is stored (whether it
  exists, its canonical path, its kind, its ZFS dataset or btrfs subvolume) and takes no
  node policy: no root, allow or block entry and no floor rule applies, for any caller,
  and its params carry no role; which caller may ask about which path is the controller's
  decision (the discovery and definition reads, `homelab_which`, `homelab_describe` and
  `homelab_service_list`, send it for every storage answer; a tenant's only for paths
  inside its project directories, and the answer is kept only when the canonical path
  stays inside). It needs root only to see every path
  and to read `/proc/self/mountinfo`: it
  follows symlinks with `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` from `/` into
  an `O_PATH` fd, which no read or listing accepts, takes the filesystem type from
  `fstatfs`, and runs only `btrfs subvolume show` on a btrfs directory. It never reads a
  file's content, lists a directory or runs `zfs`.
- `system.stats` reports the node's CPU, memory and GPU use, and changes nothing. It reads
  `/proc/{stat,meminfo,loadavg}`, the ZFS `arcstats`, and under `/sys` the hwmon sensors,
  the GPUs on the PCI bus with amdgpu's figures and amdkfd's per-process memory; on an
  NVIDIA node it runs `nvidia-smi`. For an admin's process list it also reads each
  process's `status` and `cgroup`, on a node with an AMD GPU its `fd` links and `fdinfo`
  (GPU memory), and runs `docker ps` for container names. A tenant gets the totals only,
  and no process is looked at. The command line is never read. The kernel guards
  `/proc/<pid>/fd` and `fdinfo` with the ptrace check, so a process may be refused even to
  root; such processes are counted in `unavailable`.
- The path ops also take an absolute path outside the roots, from an admin only (a
  tenant's is `denied`, rule `abs_path`): host files such as `/etc/nginx/nginx.conf`. The
  helper resolves it beneath `/` with the same `openat2(RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` lookup as a root's, so it follows no
  symlink and changes no hardlinked or set-id file, and it needs no privilege beyond the
  root it already runs as. A read needs no `fs.allow_paths` entry; a write is refused by
  `fs.block_paths`, the compiled-in blocks and the floor, and the server asks the user
  before it (trigger `write_unlisted_path`). Every op under `/proc`, `/sys` and `/dev` is
  refused for every caller (`pseudo_fs`): a read there can have side effects or block. A
  path inside a root sent this way is judged as that root's path.
- The helper's own files are floor for every caller, approved or not (`helper_integrity`):
  the helper's binary (its resolved `/proc/self/exe` path and the packaged
  `/usr/local/libexec/hlctrl-priv`) and the directory it is installed in (which holds the
  `helper.update` staging files); the policy file and its directory (`/etc/hlctrl/policy.yaml`
  and the loaded `HLCTRL_POLICY_PATH`), which carries the `update.public_key`, and the policy
  signers file `/etc/hlctrl/allowed_signers` in the same directory; the config
  clone (`HLCTRL_CONFIG_DIR`, default `/var/lib/hlctrl-config`, and its `.bootstrap`
  sibling); `/var/lib/hlctrl-priv` (baseline store) and `/run/hlctrl-priv` (locks); the socket,
  the units and their drop-in directory, the tmpfiles entry, the sysctl file and the sshd
  drop-in the packaging installs; the `hlctrl` login's `/etc/ssh/authorized_keys.d/hlctrl`; and
  the credentials the helper fetches with (`/root/.config/hlctrl/registry-token`,
  `/root/.config/git/credentials-hlctrl-config`).
  No mutating op changes them, nor a directory above them (renaming or re-owning it would
  move them); an admin still reads them, except the two credentials. They change through
  the state repo (`policy.sync`), `helper.update` and the node's own provisioning. The
  rule is judged on the path the resolver reached, so a root that happens to cover one of
  them does not lift it.

A host administrator still uses sudo and root for their own work. Any other account on the
node, and what it may do, is outside the ctrl surface and this document does not specify it.

## 5. `hlctrl privileges`

`hlctrl privileges` has three forms, exactly one of which is required: `--check`,
`--update` and `--status` (they conflict). In all, `--node` excludes `--all-nodes` and with
neither every enabled node is addressed. `--status` reads each helper's version (fetched
live), its plan against this build (`behind`, `current`, `ahead`, `unparseable`), platform and
update state (`helper.update_status`), the same as `homelab_helper_status`; it needs no
`update` section and exits 1 when any node failed. `--update [--version X.Y.Z] [--reason R]` (no confirmation; `--yes` is accepted and ignored) runs `helper.update` on each node
whose helper is behind the version (`docs/node-privileged-helper.md` §11.2, §12.5): it needs the node's policy to have
an `update` section, downloads and installs as in §2.1 (Debian) or starts the upgrade unit
(NixOS), waits up to 20 minutes for a started update, writes the changelog entry of each
node changed when `--reason` is given, prints one line per node (or `-o json`) and exits 1
when any node failed, timed out, was left unverified or reports a version that is not
`X.Y.Z`.

### 5.1 `--check`

`hlctrl privileges --check [--node <n> | --all-nodes]`: for each enabled node with a helper it calls `meta.hello` through the pooled SSH session
(one relay channel) as `HL_SSH_USER`. A node's check passes when the helper answers. An
enabled node marked `helper: false` in the inventory (a firewall) carries no helper: it is
not contacted and is reported `skipped`. A missing `docker_root` does not skip a node.

Table output, one line per node:

```text
<node> (<host>): helper <version>[ (client <version>)], protocol <min>-<max>, <n> ops, policy sha256:<hex>
  warning: <incompatibility: protocol out of range, the ops the helper does not serve, no op schema digests, or the ops whose schemas differ>
<node> (<host>): <error code>: <message>
<node> (<host>): skipped: helper: false
```

`(client <version>)` appears only when the helper was built from another version; that
difference is informational, not a warning.

`-o json` prints `{user, nodes: [...]}`: for an answering node `{node, host, status: "ok",
helper_version, client_version, protocol: {min, max}, ops: <count>, policy_digest,
op_digests: <bool>, schema_mismatch: [{op, params, result, refused}], refused_ops: [...],
warnings: [...]}`, where `warnings` holds only the incompatibilities, `op_digests` is whether
the helper's `meta.hello` reports op schema digests, `schema_mismatch` lists the ops whose
params and/or result schema digests differ from this client's, and `refused_ops` names those
the client refuses to call on that node (every call to one fails with
`helper_schema_mismatch` before anything is sent; §4.6 of
`docs/node-privileged-helper.md`); for one that did not,
`{node, host, status: <error code>, message}`; for a node marked `helper: false` `{node,
host, status: "skipped", reason: "helper: false"}`.

Exit status 1 when any node fails to answer (`unreachable`, or `helper_unavailable` when the
helper is not installed or not listening), and when no node was checked (no enabled node
with a helper; a message on stderr says so). Naming an unknown or disabled node is an
error before any call; naming a node marked `helper: false` reports it skipped. A warning, a version
difference and a skipped node do not affect the exit status.

It verifies, end to end, the SSH path, the forced command, the socket, the peer check and
the policy load (a helper that refuses to start on a bad policy cannot answer), and it
reports the policy digest. It does not verify: the sshd block's keywords, the
`authorized_keys` options, the kernel version or sysctl (other than through the helper's
startup refusals), program availability or the `meta.hello` feature flags (not printed), or
the `/root/.docker/config.json` credentials. It compares the helper's `ops` with the
client's catalogue and warns, by name, about any op the helper does not list, and compares
each op's params and result schema digests with the client's and warns, by name, about each
op that differs, marking the ones the client refuses (`nfsd.clients (params; refused)`); a
refused op does not affect the exit status. Whether a listed op succeeds on the node is not
checked. The Ansible role asserts the sshd keywords with
`sshd -T` at install time.
