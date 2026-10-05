# Filesystem tooling — privilege requirements

**Status:** Requirements record
**Referenced by:** [`operation-safety-architecture.md`](operation-safety-architecture.md) §10

This is the input to issues filed against the infrastructure repositories that
provision node accounts (Ansible today, moving to NixOS). It states what
privileges hl-ctrl's tooling needs on a node and why, grounded in the commands
the code issues.

**The code is the source of truth for what runs under `sudo`.** Every elevated
command is a declared pattern in `hlctrl_core::privileges` (§2.6 lists them,
generated from the registry). Static command text naming `sudo` fails the
build and a runtime value that would run it is refused, so a `sudo` command is
built from a pattern; a runtime string handed to a program that executes it is
the one gap, closed by the command-construction rules
(`operation-safety-architecture.md` §10). From that registry:

- `hlctrl privileges --format sudoers|nix [--platform debian|nixos] [--user
  <name>]` renders the grant as a sudoers fragment or as the value of NixOS's
  `security.sudo.extraRules` (`--user` defaults to `HL_SSH_USER`, else
  `deployer`);
- `hlctrl privileges --check [--node <name>]` and the `homelab_privileges` MCP
  tool ask each node's sudo whether every pattern in scope for its
  filesystem backend is granted (§2.7).

Which mechanism applies the grant to a node — an Ansible task, a NixOS module
— is a deployment decision left to the infra repos, per the
operation-safety-architecture.md threat model ("the runtime privilege model is
an input, not a threat surface").

**The grant is an enumerated list of programs and subcommands, not a
confinement of the account.** It covers what hl-ctrl needs to function — every
pattern in the registry, and nothing else — and is never a blanket
`NOPASSWD: ALL`. Its content is generated from the registry
(`hlctrl privileges`), not maintained by hand here or in the infra repos: a
change to what the code runs under `sudo` changes the rendered grant, and
`hlctrl privileges --check` reports a node whose grant has fallen behind. The
sections below explain why each feature needs its elevation; §2.6 is the
generated list.

Two facts about such a list hold together:

- **The `deployer` account can do more than hl-ctrl does.** sudoers can
  constrain the program and its subcommand words, but not the flags or
  operands after them (§4). A pattern granted with a trailing `*` — `rsync`,
  `tee`, `mv`, `chown`, `chmod`, `install`, `rm` among them — admits any
  arguments, so whoever uses the account directly over SSH can run those
  programs as root with any flags, on any path. That is far more than
  hl-ctrl itself ever runs.
- **hl-ctrl and its MCP callers are confined by the binary, not by the
  grant.** Every elevated command is a fixed command shape constructed in
  code (§2.6), its runtime values fill validated typed holes, every path is
  checked by the path guard, and no tool passes a command through.

Narrowing what the account itself can do takes controls on the provisioning
side — who holds the account's credentials and where it may log in from —
not a change to this grant.

---

## 1. Operations needing no elevation

**This section applies to ZFS only. btrfs enumeration is different — see §1.1.**

`zpool list`, `zfs list`, `zfs get`, `zfs holds`, `du`, `find`, and `stat` of
ordinary filesystem paths are unprivileged Linux commands: they read
pool/dataset metadata and filesystem metadata, none of which requires a write
capability or a privileged syscall (`stat -L` of another user's `/proc/<pid>`
links is the exception, §3). Two examples already run this way, unprivileged,
in this codebase:

- `find` for compose-file discovery — `crates/hlctrl-compose/src/discovery.rs:95`
- `stat --printf` for ownership checks — `crates/hlctrl-core/src/fs/zfs.rs`,
  `crates/hlctrl-core/src/fs/btrfs.rs`, `crates/hlctrl-deploy/src/ssh_push.rs:239`

**Consequence:** read-only ZFS enumeration — the `storage` CLI command, the
`dataset_list` MCP tool, and the `zpool`/`zfs` inventory reads in
`operation-safety-architecture.md` §9.1 — needs **no permission changes
whatsoever** on a ZFS node. That work is unblocked regardless of what the
elevation story for mutating operations ends up being.

**Verified on charlie, as the `deployer` identity itself** (uid 1002, groups
`deployer kvm docker data` — **not** in `sudo`). Every read succeeded with no
elevation:

```text
zpool list -Hp -o name,health              → rc=0
zfs   list -Hp -d 1 -o name,used zpool     → rc=0
zfs   get  -Hp -o property,value mountpoint zpool → rc=0
zfs   holds -H <snapshot>                  → rc=0
```

The mechanism is the device node: `/dev/zfs` is `crw-rw-rw- root root`, so the
ioctls are open to any user and only operations carrying their own privilege
check are gated. That mode is a **per-node** property — some OpenZFS packagings
ship `/dev/zfs` as `root:root 0660`, which would make even read-only `zfs`
commands fail for a non-root user. Confirm with `ls -l /dev/zfs` when adding a
node; the VM integration suite asserts it for the test guest.

### 1.1 btrfs enumeration: only `filesystem usage` is free

**One** btrfs enumeration command runs unprivileged. Measured, not asserted —
and measured on *output*, not on exit status:

| Command | Unprivileged | With `sudo` |
|---|---|---|
| `btrfs filesystem show --raw` | `rc=0`, **empty output** — needs elevation | `rc=0`, lists devices |
| `btrfs filesystem usage --raw <mount>` | `rc=0` — **succeeds** | `rc=0` |
| `btrfs subvolume list -o <mount>` | `rc=1` — **needs elevation** | `rc=0` |
| `btrfs subvolume show <path>` | `rc=1` — **needs elevation** | `rc=0` |

**`filesystem show` exits 0 and prints nothing when it cannot see the devices.**
It enumerates by scanning block devices, so an unprivileged caller finds no
filesystems — which is not an error condition, and is reported as success. An
exit code is therefore not evidence that this command worked; only non-empty
output is. Everything else in this table can be read from `rc` alone.

`filesystem usage` is the genuine unprivileged case: it reads a filesystem
already mounted at a path rather than scanning for devices. The two subvolume
commands go through ioctls carrying their own privilege check and fail loudly.

The implementation matches (`crates/hlctrl-core/src/fs/btrfs.rs`):
`filesystem_usage` is emitted with **no** `sudo` prefix; `filesystem_show`,
`list_subvolumes` and `subvolume_show` all keep theirs.

`crates/hlctrl-deploy/tests/integration/fs_privileges.rs` pins this. Each probe
declares what empty output means for its own command (`Empty::MeansBlind` vs
`Empty::IsAnAnswer`), and a `MeansBlind` probe needs non-empty stdout alongside
`rc=0` to count as usable.

Both halves of that are load-bearing, and each was learned from a failure:

- An **exit-code-only** probe reports `btrfs filesystem show` as working
  unprivileged, which is how its `sudo` prefix was once dropped and the
  production parser left receiving an empty string on every real run.
- A **blanket** non-empty requirement is wrong in the other direction:
  `zfs holds -H` on a snapshot with no holds prints nothing and exits 0, and
  "there are no holds" is the correct answer. Requiring output there reported a
  working unprivileged ZFS read as needing elevation.

So the rule belongs to the command, not to the harness — set by whether the
test's own fixtures guarantee that command has something to report.

**Consequence:** on a btrfs node, read-only enumeration needs an elevation grant
for three of the four commands. Whole-filesystem capacity and device
reporting for an already-mounted filesystem — the part a `storage` listing needs
first — is unblocked with no permission changes. Device-level enumeration is
not. "Read-only work needs no permissions" is **not** true on a btrfs node.

**Verification status: verified.** Measured on the VM integration guest, kernel
`6.8.0-137-generic`, btrfs-progs `v6.6.3`, as uid 1001 `deployer` (groups
`deployer docker`, **not** in `sudo`).

**This split is a per-version property, not a fixed property of btrfs.** `btrfs
subvolume show` gained an unprivileged path (`BTRFS_IOC_INO_LOOKUP_USER`) in
Linux 4.18, so a different kernel / btrfs-progs pair can move a command in
either direction; re-check it when adding a btrfs node on a different distro or
kernel series. The VM suite now pins it in both directions —
`btrfs_enumeration_privileges_match_the_measured_split` in
`crates/hlctrl-deploy/tests/integration/fs_privileges.rs` fails CI if a command
that needed no elevation starts failing, *or* if a command that needed
elevation starts succeeding, and names which one moved. When it does move, §1.1
and the `sudo` prefixes in `crates/hlctrl-core/src/fs/btrfs.rs` change together.

**Existing inconsistency to resolve, not a reason to require sudo elsewhere:**
`dataset_exists` in `crates/hlctrl-core/src/fs/zfs.rs` runs `sudo zfs list -H -o
name <dataset> 2>/dev/null` for a pure existence check, and the same file's `zfs
get` call in `validate_dataset` and the `zfs list -t snapshot` calls in
`rollback_one` and `list_own_snapshots` are likewise prefixed `sudo` for what are
read-only operations. This is legacy
behavior carried over from `homelab-deployer` (see the file's header comment)
rather than a demonstrated requirement — nothing about `zfs list`/`zfs get`
needs root. Flagged here so the infra-repo issue doesn't inherit it as a
requirement.

### 1.2 Compose project reads: plain read permission on the project's files

The image-staleness check (`homelab_check`, `hlctrl compose check`) runs
`docker compose -f <compose_path> ps --format json` as the SSH login user, with
no `sudo` (`cmd_ps` in `crates/hlctrl-compose/src/checker.rs`). No elevation is
used and none is needed beyond `docker` group membership — but compose opens
the project's files itself, as that user, so the user needs **ordinary read
permission** on:

- the compose file (`compose_path`);
- the project's `.env` beside it, when one exists;
- every file named by an `env_file:` entry in the compose file.

This is a file-mode requirement on the node, not a grant: provisioning (or
whatever writes these files) must leave them readable by the SSH login user —
e.g. owned by, or group-readable to, a group it belongs to. A `.env` that
exists but is unreadable is not skipped: compose fails with `open <path>:
permission denied`, and the check reports that project as `unreadable`, naming
the file and the user (see `homelab_check` in `TOOLS.md`). Skipping it would
let compose interpolate empty values and report on a different project than
the one deployed.

---

## 2. Operations needing elevation, by feature

### 2.1 Pre-operation snapshots, holds

`zfs snapshot` and `zfs release` are registry patterns (`ZFS_SNAPSHOT`,
`ZFS_RELEASE`), so both are in the generated grant. `zfs release` is issued
only by the dataset destroy (§2.2), for a hold the caller named. `zfs hold` is
not a pattern: nothing issues it.

- `zfs snapshot` is issued, with `sudo`, by `FsSnapshots::snapshot` in
  `crates/hlctrl-core/src/fs/zfs.rs`, and is needed for the pre-operation
  snapshots `operation-safety-architecture.md` §5 requires before a
  `Reversible` operation.
- `zfs release -- <tag> <snapshot>` (`ZFS_RELEASE`, declared in
  `crates/hlctrl-core/src/fs/zfs.rs`) is issued by `destroy_dataset` in
  `crates/hlctrl-core/src/fs/destroy.rs`, once for each hold the caller names
  in `release_holds`. A named hold must match a row of the destroy's own fresh
  `zfs holds` listing, and the snapshot goes through the path guard for
  `Destroy`. The release is the last step before `zfs destroy -r` (§2.2), so a
  run that stops earlier leaves every hold in place.
- `zfs hold` is **not implemented**: no code path issues it and the registry
  has no pattern for it, so a node needs no grant for it.
  `operation-safety-architecture.md` §5 notes that `zfs hold` pins a snapshot
  against expiry (the `dredge:ttl` reap window); issuing it under `sudo` would
  first need a registry pattern.

### 2.2 Dataset destruction

Two scopes of `zfs destroy`, plus the commands around a dataset destroy. Every
elevated command of the destroy is a registry pattern (§2.6).

- **Snapshots** (`ZFS_DESTROY`): `sudo zfs destroy <dataset>@<snapshot>`, the
  retention cleanup, issued by `cleanup` in
  `crates/hlctrl-core/src/fs/zfs.rs`.
- **Datasets** (`ZFS_DESTROY_RECURSIVE`): `sudo zfs destroy -r -- <dataset>`,
  issued by `crates/hlctrl-core/src/fs/destroy.rs` for the
  `homelab_dataset_destroy` MCP tool and `hlctrl dataset-destroy`. `-r` is a
  fixed word of the pattern, so the recursive form is a row of its own in §2.6,
  and `destroy.rs` holds the pattern's only call sites. `-R` (which also
  destroys clones outside the hierarchy) is never emitted. The same pattern
  runs the preflight's dry run, `sudo zfs destroy -r -nv -- <dataset>` (for a
  dataset the path guard allows to be destroyed), which changes nothing but is
  the same command and needs the same grant. The read-only preflight
  (`homelab_dataset_destroy_preflight`, `hlctrl dataset-destroy --dry-run`) is
  therefore not elevation-free; its NFSv4 and holder reads need `GREP` and
  `STAT` as well (§3).
- **`ZFS_UNMOUNT`**: `sudo zfs unmount -- <dataset>`, once for every mounted
  filesystem of the hierarchy (`mountpoint=legacy` aside, which is a blocker),
  deepest mount point first and ties by dataset name, each as a step of its
  own before the destroy. Each is named because a parent's unmount is not
  relied on to take a descendant down (one with a locally set `mountpoint` can
  stay mounted); one an earlier command did take down answers "not currently
  mounted", which is accepted. The mount tables are read again afterwards to
  confirm. A busy dataset fails here, before `zfs destroy -r` has destroyed
  anything.
- **`ZFS_UNSHARE`**: `sudo zfs unshare -- <dataset>`, only when the caller asks
  for `unshare_nfs` or names clients in `expire_nfs_clients`, for each mounted
  filesystem of the hierarchy whose `sharenfs` is set. A dataset an earlier
  unshare withdrew is accepted only on `zfs` exiting 1 with exactly the line
  `cannot unshare '<dataset>': not currently shared`. It withdraws that dataset's NFS export before the clients
  are expired, so that they cannot re-acquire state through it before the
  unmount. The `sharenfs` property is not changed.
- **`ZFS_RELEASE`**: see §2.1.
- **NFSv4 client state** uses two shared patterns: `GREP` reads every client's
  `info` and `states` under `/proc/fs/nfsd/clients` (§3), and `TEE` writes
  `expire` to the `ctl` file of each client the caller names for expiry
  (`sudo tee /proc/fs/nfsd/clients/<id>/ctl >/dev/null`, `expire` on stdin).
  `TEE` also writes a mount point to nfsd's `unlock_filesystem`
  (`sudo tee /proc/fs/nfsd/unlock_filesystem >/dev/null`, the mount point on
  stdin with space, tab, newline and backslash octal-escaped, as nfsd's word
  syntax requires), which releases nfsd's state on that one filesystem. The
  mount point is the preflight's own mountinfo row, never the request's. An
  unprivileged `test -e /proc/fs/nfsd/unlock_filesystem` runs first: a node's
  nfsd need not have the file (charlie's does, verified, §5), its exit 1 means
  "skip the unlock", and the write could not say so itself — `tee` opens with
  `O_CREAT`, and on nfsd's filesystem a missing file then fails "Permission
  denied" (kernel source; not observed), the same as a real refusal. While a
  dataset is still exported, the write alone does not release a delegation
  (verified on charlie, §5); the destroy therefore unshares before the unlock
  whenever either NFS remediation is requested.

The reads around these run without `sudo`: `zfs list` and `zfs holds` (§1), the
final `zfs list -H -o name -- <dataset>` that checks the dataset is gone, and
the mount-table reads of §3.

The destroy runs, in order:

1. The path guard is asked for `Destroy` on the dataset before any command
   runs; a refusal costs no command.
2. A fresh preflight, elevated reads included. Every remediation the caller
   names (a hold, an NFS client id) must match something it found, and every
   blocker must be covered by a named remediation, or the destroy is refused.
3. `zfs unshare` for each shared filesystem, when `unshare_nfs` is set or
   `expire_nfs_clients` names any client.
4. When `unshare_nfs` or `expire_nfs_clients` was given and the
   preflight found NFS state: the `test -e` probe, then the `unlock_filesystem`
   write for one uncovered mount point of each filesystem carrying state (the
   write is skipped when the probe finds no file), and always an nfsd read. A
   named client whose id now belongs to a different client refuses the run as
   stale. A client still holding state that `expire_nfs_clients` does not name
   stops the run before anything is expired or unmounted. Otherwise the
   `expire` write for each named client that still holds state, and another
   nfsd read; a client still holding state on the dataset stops the run. So
   `unshare_nfs` alone can clear NFS holders, provisionally.
5. `zfs unmount` for every mounted filesystem, deepest mount point first;
   "not currently mounted" is accepted only as `zfs` exiting 1 with exactly the
   line `cannot unmount '<dataset or mount point>': not currently mounted`; any
   other failure stops the run.
6. A second read of the host's mount table and a second namespace scan (§3).
   A mount of the hierarchy still there, in the host's namespace or another,
   stops the run, whether or not the preflight counted it as a blocker; ZFS's
   own `.zfs/snapshot` automounts in the host's table are ignored.
7. `zfs release` for each named hold: the last step that can still be undone.
8. `zfs destroy -r`.
9. `zfs list -H -o name -- <dataset>` must report that the dataset is gone.

No pre-operation snapshot is taken (it would be destroyed with the dataset).
The preflight facts this rests on are `operation-safety-architecture.md` §6 and
§9.4.

The snapshot and dataset forms are separate rows in §2.6 with separate globs.
The snapshot grant (`zfs destroy *@*`) cannot match a bare dataset name. The
dataset grant (`zfs destroy -r *`) admits any operand and sudoers cannot narrow
it (§4), so the path guard, evaluated for `Destroy` on every dataset an
elevated command names, is what confines it. The other destroy rows are the
fixed words plus a glob (`zfs unmount *`, `zfs unshare *`, `zfs release *@*`);
the glob also matches the `--` and the flags the command line carries, since
sudo matches it against the joined arguments (§4).

`charlie` carries a sudoers rule of the snapshot-scoped shape, `zfs destroy
*@deploy-*`, not a bare `zfs destroy` (a node configuration this document
records but does not verify; see §5).

### 2.3 Already in use by the existing deploy and lock paths

- `zfs create` — `prepare_single_dataset` in `crates/hlctrl-core/src/fs/zfs.rs`
  (`sudo zfs create -o mountpoint=... [-o key=value ...] <dataset>`).
- `zfs rollback` — `rollback_one` in `crates/hlctrl-core/src/fs/zfs.rs` (`sudo zfs
  rollback -r <snapshot>`).
- `zfs set` — **not found as a standalone invocation anywhere in this repo.**
  Dataset properties are currently applied only at creation time, via `-o
  key=value` flags on `zfs create` (`prepare_single_dataset`).
  `validate_dataset` (same file) detects property drift on an existing dataset
  but only logs a warning — it never issues `zfs set` to reconcile. If
  planned tooling is meant to correct drift in place, `zfs set` is a new
  privilege requirement, not an existing one; this document does not assume
  that feature is scoped yet.
- The deploy lock (`<docker_root>/.deployer/locks/<project>.lock`, in
  `crates/hlctrl-core/src/lock.rs`, plus `hlctrl-deploy`'s lock inspection
  and clearing in `crates/hlctrl-deploy/src/cli.rs`). Every command that
  touches the locks directory runs under `sudo`:
  - acquire: `mkdir` (the atomic mutex) and `chown`;
  - metadata: `install` writes `meta.json`; `tee` then `mv` rewrite the
    `expires` file atomically;
  - probes: `test` (does the lock / `meta.json` exist), `cat` (read
    `meta.json` and `expires`), `stat` (the lock directory's mtime for the
    lock-held message);
  - the TTL watchdog: `cat` and `grep` (does the lock still carry its
    holder's nonce) before reclaiming;
  - release, reclaim and clear: `rm` and `rmdir`.

### 2.4 btrfs snapshot surface

`btrfs subvolume snapshot`, `btrfs subvolume delete`. Elevation is required
for the same ioctl-level reason §1.1 gives for the two btrfs enumeration
commands that need it (`subvolume list`, `subvolume show`) — these two carry
the identical privilege check, on top of `filesystem show`, so three of the
four enumeration commands plus both mutating ones sit behind the same gate.

- `btrfs subvolume snapshot` — `snapshot_one` in
  `crates/hlctrl-core/src/fs/btrfs.rs` (`sudo btrfs subvolume snapshot -r <src>
  <dst>`), used for both the deploy path's rollback anchors and, once built,
  the general pre-operation snapshot.
- `btrfs subvolume delete` — `rollback_one` and `delete_subvolume_tree` in the
  same file (`sudo btrfs subvolume delete <path>`), used for retention
  cleanup and the rollback swap's staging-directory teardown.

---

### 2.5 File management under `docker_root`

The `homelab_file_*` and `homelab_secret_*` tools read and write files that
belong to container users and to root — a compose file owned `root:docker`, a
config file owned by the service's own uid. The reads need nothing; the writes
need elevation, and they need it for ordinary file operations rather than for
any filesystem-specific verb.

**No elevation** — these run as the SSH login user:

- `realpath -e` — resolving a caller's path to a real one before the guard
  evaluates it (`crates/hlctrl-core/src/files/target.rs`).
- `find -P … -printf` — directory listing (`files/list.rs`) and the secret
  listing (`files/secrets.rs`).
- `stat` — file metadata for reads and after writes (`files/read.rs`,
  `files/write.rs`).
- `head -c` — every file read (`files/read.rs`). Reads are never elevated: a
  file whose mode excludes the login user cannot be read through these tools.
  This includes the read of an env file under `secrets/` that `homelab_secret_list`
  does to list its key names and that `homelab_secret_set` does with `key` to
  find the line to replace: both run as the login user, so an env file the login
  user cannot read reports `keys_error` on list and fails the set, and neither
  adds an elevated pattern. The write of a key goes through the same `tee`,
  `install` and `chown`/`chmod` below.
- `mkdir -p -m 0700` — creating a service's `secrets/` directory on first
  use (`files/secrets.rs`). The login user therefore needs write permission on
  the service directory for the first secret written there. An existing
  directory is left untouched: a chmod there would reset a POSIX ACL mask and
  revoke `deployer`'s own access.

**Elevation required** — every mutating file operation the MCP write tools and
`homelab_secret_set` perform, because the target is usually not owned by the
login user (`files/write.rs`):

- `tee -- <path>` — the in-place write. Content arrives on stdin; it is never
  part of the command. `tee` opens the path `O_WRONLY|O_CREAT|O_TRUNC`, the
  same open a shell `>` performs, so the inode, owner, group, mode and ACLs
  survive and a single-file bind mount into a running container keeps working.
- `install -T -m 600 -- /dev/null <path>` — creating a new file with no group
  or other permissions before its content is written, so a new secret is never
  readable at the umask default.
- `chown` / `chmod` — applying ownership and mode on create, applying an
  explicitly requested owner, group or mode on a write, restoring one a write
  changed unasked (`files/apply.rs`), and the whole of `homelab_file_attrs`.
  The values are validated types (`files/attrs.rs`): a requested mode never
  carries the setuid, setgid or sticky bit.

**Consequence:** the file tools need a grant covering `tee`, `install`,
`chown` and `chmod`. Per §4, sudoers can scope which verbs are reachable but
cannot constrain their arguments, so the confinement to `docker_root` — and the
refusal to touch secret paths, for every operation — lives in this codebase's
path guard, not in the permissions file. A grant for these four verbs is
broader than what the tools use; that gap is closed by the guard, and only by
the guard. No write runs a shell under `sudo`: a `sh` grant would be arbitrary
root execution.

### 2.6 Every elevated command

Generated from `hlctrl_core::privileges::ELEVATED_PATTERNS`; a test in
`crates/hlctrl-core/src/privileges/grant.rs` fails when this table and the
registry disagree. One row is one grant: a program plus its fixed subcommand
words. *Arguments* are what the call site appends — fixed flags chosen in code
and values validated before they reach the command. *Nodes* is the pattern's
scope: `zfs` and `btrfs` patterns are needed only on nodes with that
filesystem backend, `any` on every node.

`hlctrl privileges` renders each row as a rule ending in a glob chosen by the
kind of the last argument: `*@*` where it is a ZFS snapshot (`zfs snapshot`,
`zfs rollback`, `zfs release` and the snapshot form of `zfs destroy`), so the
rule cannot match a bare dataset name; `*` everywhere else, `zfs destroy -r *`
included. Neither glob constrains flags (§4): `zfs destroy *@*` still admits
`zfs destroy -r pool/app@x`, which is why the flags are fixed in code. A glob
does not match an empty argument list, so a pattern with arguments always has a
value the call site passes; a command the tooling runs only one exact way is a
pattern with no arguments (`btrfs filesystem show --raw`), rendered without a
glob, and its rule matches exactly that command line. `--user` defaults to
`HL_SSH_USER`, else `deployer` — the account the tooling connects as — and
rendering reads nothing else: no inventory, no other configuration.

<!-- BEGIN GENERATED privileges -->

| Pattern | Command | Arguments | Nodes | Declared in | Purpose |
|---|---|---|---|---|---|
| `BTRFS_FILESYSTEM_SHOW` | `btrfs filesystem show --raw` | none | btrfs | `hlctrl_core::fs::btrfs` | enumerate btrfs filesystems on a node |
| `BTRFS_SUBVOLUME_CREATE` | `btrfs subvolume create` | path | btrfs | `hlctrl_core::fs::btrfs` | create a configured subvolume |
| `BTRFS_SUBVOLUME_DELETE` | `btrfs subvolume delete` | path | btrfs | `hlctrl_core::fs::btrfs` | delete snapshots past retention and the subvolume a restore swapped out |
| `BTRFS_SUBVOLUME_LIST` | `btrfs subvolume list` | flags, path | btrfs | `hlctrl_core::fs::btrfs` | enumerate snapshots for rollback/retention and nested subvolumes before a delete |
| `BTRFS_SUBVOLUME_SHOW` | `btrfs subvolume show` | path | btrfs | `hlctrl_core::fs::btrfs` | subvolume existence checks before create, snapshot and restore |
| `BTRFS_SUBVOLUME_SNAPSHOT` | `btrfs subvolume snapshot` | flags, path, path | btrfs | `hlctrl_core::fs::btrfs` | read-only deploy / pre-operation snapshots and writable restore staging copies |
| `CAT` | `cat` | path | any | `hlctrl_core::privileges` | read the deploy lock's meta.json and expires file |
| `CHMOD` | `chmod` | flags, mode, path | any | `hlctrl_core::privileges` | set the mode of created directories and edited files |
| `CHOWN` | `chown` | flags, owner, path | any | `hlctrl_core::privileges` | set owner/group on created datasets, subvolumes, directories, files and the deploy lock |
| `GREP` | `grep` | flags, needle, path | any | `hlctrl_core::privileges` | lock watchdog nonce check; read every NFSv4 client's info and states under /proc/fs/nfsd/clients for the dataset-destroy preflight |
| `INSTALL` | `install` | flags, mode, path, path | any | `hlctrl_core::privileges` | create a new file private (mode 600) before writing it; write the lock's meta.json |
| `MKDIR` | `mkdir` | flags, path | any | `hlctrl_core::privileges` | create btrfs/directory storage parents, the locks dir and the deploy lock |
| `MV` | `mv` | flags, path, path | any | `hlctrl_core::privileges` | btrfs subvolume swap during restore; atomic rename of the lock's expires file |
| `RM` | `rm` | flags, path | any | `hlctrl_core::privileges` | remove deploy-lock metadata files on release, reclaim and clear |
| `RMDIR` | `rmdir` | flags, path | any | `hlctrl_core::privileges` | remove the deploy lock directory on release, reclaim and clear |
| `RSYNC` | `rsync` | rsync-server-args | any | `hlctrl_core::privileges` | receive a pushed tree whose files are chowned to a configured owner/group |
| `STAT` | `stat` | flags, path | any | `hlctrl_core::privileges` | read the deploy lock directory's mtime; read mount-namespace ids and cwd/root/exe devices for the dataset-destroy holder scan |
| `TEE` | `tee` | flags, path | any | `hlctrl_core::privileges` | in-place file writes (inode, owner, mode and ACLs kept); the lock's expires file; expire a named NFSv4 client via its ctl file; release nfsd state on a filesystem via unlock_filesystem |
| `TEST` | `test` | flags, path | any | `hlctrl_core::privileges` | probe whether the deploy lock directory / meta.json exists |
| `ZFS_CREATE` | `zfs create` | flags, property, dataset | zfs | `hlctrl_core::fs::zfs` | create a configured dataset with its mountpoint and properties |
| `ZFS_DESTROY` | `zfs destroy` | snapshot | zfs | `hlctrl_core::fs::zfs` | destroy deploy snapshots past retention |
| `ZFS_DESTROY_RECURSIVE` | `zfs destroy -r` | flags, dataset | zfs | `hlctrl_core::fs::zfs` | dataset destroy: zfs destroy -r of a dataset and its descendants, and its -nv dry run |
| `ZFS_GET` | `zfs get` | flags, property, dataset | zfs | `hlctrl_core::fs::zfs` | verify a dataset's mountpoint and properties |
| `ZFS_LIST` | `zfs list` | flags, dataset | zfs | `hlctrl_core::fs::zfs` | dataset existence checks and snapshot enumeration for rollback and retention |
| `ZFS_RELEASE` | `zfs release` | tag, snapshot | zfs | `hlctrl_core::fs::zfs` | dataset destroy: release a snapshot hold the operator explicitly named |
| `ZFS_ROLLBACK` | `zfs rollback` | flags, snapshot | zfs | `hlctrl_core::fs::zfs` | roll a dataset back to a deploy snapshot |
| `ZFS_SNAPSHOT` | `zfs snapshot` | snapshot | zfs | `hlctrl_core::fs::zfs` | deploy and pre-operation snapshots |
| `ZFS_UNMOUNT` | `zfs unmount` | dataset | zfs | `hlctrl_core::fs::zfs` | dataset destroy: unmount the dataset and its mounted descendants before zfs destroy -r |
| `ZFS_UNSHARE` | `zfs unshare` | dataset | zfs | `hlctrl_core::fs::zfs` | dataset destroy: unshare a dataset's NFS export before expiring its clients |

<!-- END GENERATED privileges -->

The rendered rules name each program by absolute path:

| Platform | Paths |
|---|---|
| `debian` (Debian and Ubuntu, merged `/usr`) | `zfs` in `/usr/sbin`; every other program in `/usr/bin` |
| `nixos` | every program in `/run/current-system/sw/bin` |

**These paths are asserted, not read from a node.** They are each
distribution's standard install locations; confirm them on a node with §2.7's
check before relying on a rendered grant.

### 2.7 Checking a node's grant

`hlctrl privileges --check [--node <name>]` and the `homelab_privileges` MCP
tool run, as the SSH user, one probe per pattern in scope for the node's
filesystem backend (the inventory's `filesystem`, or `zfs: true`):

```text
sudo -n -l <program> <fixed words> <one placeholder per value argument>
```

`sudo -l` with a command only reports whether the policy permits that command
line; it runs nothing. `-n` makes it fail instead of prompting for a password.
The program is named bare, as the tooling's own `sudo` invocations name it, so
sudo resolves it exactly as it will at run time and prints the absolute path
it matched. A node's probes run in one remote command, which prints each
probe's exit code and output between markers, so a node costs one SSH round
trip. Results per pattern:

- `granted` — exit 0; sudo's resolved command line is reported.
- `not_granted` — exit 1: no rule permits the command, listing it would need a
  password, or the program is not installed on the node (sudo cannot resolve
  it: `<program>: command not found`).
- `skipped` — not probed: the pattern's scope is the other filesystem backend
  (a ZFS node is not asked about `btrfs`, a btrfs node about `zfs`), or the
  node has neither backend and the pattern is not `any`. The node runs no such
  command, so it needs no grant; `--check` passes with skipped patterns.
- `failed` — any other outcome (sudo absent, an unexpected exit code, or no
  result for the pattern in the batched output).

A node that cannot be reached is reported `unreachable` and probed no further.

Each placeholder is shaped like the values the tooling passes in that
position, flags excepted (sudo cannot constrain them, so the probe sends
none):

| Argument | Placeholder |
|---|---|
| path | `/hlctrl-privilege-probe` |
| dataset | `pool/hlctrl-probe` |
| snapshot | `pool/hlctrl-probe@deploy-probe` |
| property | `name` |
| tag | `hlctrl-probe` |
| owner | `root:root` |
| mode | `0600` |
| needle | `hlctrl-privilege-probe` |
| rsync-server-args | `--server` |

The placeholders match the rules `hlctrl privileges` renders, and also a rule
that scopes only the operand's shape: charlie's `zfs destroy *@deploy-*` (§2.2)
reports `granted`. A rule narrower than the placeholder — a specific dataset or
directory, specific flags — reports `not_granted` even where the operands the
tooling actually passes are permitted.

## 3. The holder scan

Before destroying a dataset, the tooling must know nothing still holds it. A
dataset can be held from outside the host's view: a container has its own mount
namespace, so a dataset bind-mounted into it appears at a different path there,
and a check keyed on the host's mountpoint (`fuser`, `lsof`) never looks there.
A bind mount with Docker's default `rprivate` propagation also survives the
host's `zfs unmount`, so `zfs destroy -r` would then fail busy after having
destroyed snapshots (unverified, see §5). The preflight therefore reads three
things: host mounts, NFSv4 server state, and per-namespace mounts
(`crates/hlctrl-core/src/fs/{mountinfo,nfsd,holders}.rs`).

**Host mounts.** `cat /proc/self/mountinfo`, unprivileged. A mount counts when
its type is `zfs` and its source is the dataset, a descendant, or a snapshot of
either. The mounts' device numbers (`major:minor`) are what the NFSv4 scan
matches against; the namespace scan adds the devices of the mounts it finds in
other namespaces.

**NFSv4 server state.** A client holding NFSv4 state on a file in the dataset (a
read delegation is the common case; opens and locks are state too) keeps the
dataset's superblock busy: `zfs unmount` fails and `zfs destroy -r` fails
part-way (unverified, see §5). `/proc/fs/nfsd/clients` is **readable only by
root** (`drw-------`, verified on charlie, §5), and the remote shell expands a glob as the
unprivileged SSH user, so the client directories cannot be named by a glob. One
command reads them all:

```text
sudo grep -r -a -H --include=info --include=states -e '' -- /proc/fs/nfsd/clients
```

(`GREP`; `grep` walks the directory as root, and each row is prefixed with the
file it came from, which attributes it to a client.) A client's `states` rows
carry a `superblock:` device; the scan reports every client with state on one
of the dataset's devices, together with everything else that client holds,
because expiring it (`TEE`: `expire` written to
`/proc/fs/nfsd/clients/<id>/ctl`) drops **all** of its state on the server
(unverified, see §5). A client id reaches that path only if the same run's walk
found the client holding state on the dataset: the caller selects among the ids
the scan reported. A refusal by sudo is an error, never "no clients".

**Mount namespaces.** For the dataset name:

1. `grep -l -s -F -e <dataset> -- /proc/[0-9]*/mountinfo`, unprivileged
   (mountinfo is world-readable; unverified, see §5): candidate pids whose
   mountinfo mentions the dataset, as a substring in mountinfo's own spelling
   (a space is `\040`). The same command ends with `test -r /proc/1/mountinfo`:
   on a node whose `/proc` hides other users' processes from the SSH user
   (`hidepid`; unverified, see §5) the glob would cover only that user's own
   and "no candidates" would mean "could not look", so the scan fails instead.
2. `docker ps -q --no-trunc` and `docker inspect`, as the SSH user: running
   containers' init pids, to name a namespace by its container. Where that user
   cannot use Docker, namespaces go unattributed; what blocks the destroy does
   not depend on attribution.
3. `sudo stat -L --printf '%n\t%i\n' -- /proc/self/ns/mnt /proc/<pid>/ns/mnt …`
   (`STAT`): each pid's mount-namespace id. Reading another user's `ns/mnt`
   link needs ptrace access, hence `sudo` (unverified, see §5). This step runs
   only when step 1 found candidates; without the `STAT` grant the scan fails
   (the host's own namespace cannot be read) and never reports no holders.
4. `tail -v -n +1 -- /proc/<pid>/mountinfo …`, unprivileged, one representative
   per namespace: which namespaces carry a real mount of the dataset, and
   whether that mount is independent or follows the host's by propagation
   (`master:N`). A representative that has exited is replaced by the
   namespace's next process; a namespace that cannot be read at all is an
   error, never "no mount".
5. `sudo stat -L --printf '%n\t%d\n' -- /proc/<pid>/cwd /proc/<pid>/root
   /proc/<pid>/exe …` (`STAT`): a process whose cwd, root or executable is on
   one of the dataset's devices holds a reference.

Steps 3 to 5 name every path explicitly, in batches of 128 pids (the remote
shell expands a glob as the unprivileged SSH user); only step 1 globs, over
files any user can read. A namespace blocks the destroy when its mount of the
dataset is independent (it has no `master:N` tag) or a process in it holds a
reference; whether the namespace is a container's only labels it in the
report. A namespace whose mount follows the host's by propagation (`master:N`)
is reported but does not block the preflight. The host's own namespace is
reported only when a process in it holds a reference. After the unmount step
the destroy reads the host's mount table and runs the namespace scan again; a
mount of the hierarchy still there, in any namespace, stops the run before
`zfs destroy -r`, because the tag is a hint, not a guarantee.

**Limits.** Open file descriptors and memory maps are not inspected: listing
`/proc/<pid>/fd` needs a root-side directory walk that no declared elevated
pattern provides, and the scan stops at cwd/root/exe. A host process holding an
open file is therefore not reported up front; it makes `zfs unmount` fail
(unverified, see §5). That is why the destroy unmounts as its own step and
aborts before `zfs destroy -r` on a failed unmount, so that a missed holder of
a mounted filesystem costs an aborted run, not a lost snapshot (unverified, see
§5). A volume held open (a VM disk, an iSCSI LUN, swap) is not
detected: no mount and no process reference names it, and the unmount step
never involves it. A mount namespace with no process in it is not scanned:
namespaces are found through `/proc/<pid>`, and one kept alive only by an nsfs
bind mount (`unshare --mount=<file>`, snapd's `/run/snapd/ns/*.mnt`) has no pid
to find it by. If such a namespace holds its own copy of a dataset's mount, the
host's unmount succeeds, the re-scan after it finds nothing, and `zfs destroy
-r` fails busy after it has destroyed snapshots.

**What runs as root.** The scan and the NFS expiry use three declared patterns
(§2.6): `GREP` (the nfsd walk), `STAT` (`stat -L` over the `ns/mnt` links in
step 3 and over the `cwd`, `root` and `exe` links in step 5: two command
shapes, one pattern) and `TEE` (the `expire` write to a client's `ctl`, and the
write of a mount point to nfsd's `unlock_filesystem`).
Everything else the scan reads runs as the SSH user: the mount tables (`cat`,
`grep`, `tail`) and `docker`. The SSH user therefore needs a `/proc` that shows
it every process, and Docker access (§1.2) only to attribute namespaces to
containers.

---

## 4. What sudoers can and cannot express

This section is the reason the filesystem tooling's flag-level safety
guarantees are enforced in code, not in the permissions file, and it should be
read before anyone drafts a sudoers rule from this document.

- **A bare command rule permits only that exact invocation with no
  arguments.** A rule naming `zfs snapshot` and nothing else does not permit
  `zfs snapshot tank/foo@bar` — it permits running `zfs snapshot` with zero
  arguments. Anything that takes an operand (a dataset name, a snapshot name)
  needs a wildcard.
- **A wildcard does not match an empty argument list.** `btrfs filesystem
  show *` does not permit `btrfs filesystem show` with nothing after it; a
  command run with no further arguments needs a rule that names it exactly.
- **A wildcard added to permit an operand also matches across argument
  boundaries**, because sudo joins the command's arguments into a single
  string before matching the pattern against it. A rule intended to mean
  "`zfs snapshot <dataset>@pre-<something>`, and nothing else" — written as
  `zfs snapshot *@pre-*` — is equally satisfied by `zfs snapshot -r
  tank/foo@pre-x`, because `-r tank/foo@pre-x` still matches `*@pre-*` once
  the arguments are joined.
- **Consequence: sudoers can scope which verbs are reachable, but cannot
  constrain their flags.** It can restrict the grant to `zfs snapshot`, `zfs
  destroy`, etc. as opposed to arbitrary commands. It cannot express "no `-r`
  on this verb."
- Flag-level guarantees therefore live in the `hlctrl` codebase instead. The
  concrete example: `operation-safety-architecture.md` §9.3 states "no code
  path emits `zfs snapshot -r`" as the mechanism preventing a recursive
  snapshot fan-out near a pool root — the current `FsSnapshots::snapshot`
  implementation in `crates/hlctrl-core/src/fs/zfs.rs` does not construct the
  command with `-r`, and that absence, not a permissions-file rule, is what
  makes the prohibition hold. (`zfs rollback -r` in `rollback_one` is a
  different, deliberately-recursive operation per that same section and is
  unaffected.)

**This section is asserted from general knowledge of sudo's argument-matching
behavior, not verified against a real sudoers file in this environment.**
Before any permissions file is written from this document, confirm the actual
matching behavior with `sudo -l` (or a scratch rule and test invocations) on a
representative node.

---

## 5. Evidence quality

**Verified against this repository's code** (cited above by file and function;
function names rather than line numbers, so the citations survive edits):

- `zfs list`/`zfs get` currently run under `sudo` for reads — `dataset_exists`,
  `validate_dataset`, `rollback_one` and `list_own_snapshots` in
  `crates/hlctrl-core/src/fs/zfs.rs`.
- `zfs snapshot`, `zfs destroy`, `zfs create`, `zfs rollback` are issued today
  under `sudo` — `snapshot`, `cleanup`, `prepare_single_dataset` and
  `rollback_one` in the same file.
- `zfs set` has no standalone call site in this repo; property configuration
  happens only via `zfs create -o`.
- Every command run under `sudo` is a registered pattern (§2.6): a `sudo`
  command can only be built through `ElevatedPattern::cmd`; a `sudo` word in
  static command text fails the build, a runtime value that would run `sudo`
  is refused when the command is built, and the registry's tests fail on any
  other. A runtime string handed to a program that executes it is beyond
  those checks and is closed by the command-construction rules.
- The deploy lock runs `mkdir`, `chown`, `install`, `tee`, `mv`, `test`,
  `cat`, `stat`, `grep`, `rm` and `rmdir` under `sudo` —
  `crates/hlctrl-core/src/lock.rs`, and `crates/hlctrl-deploy/src/cli.rs` for
  lock inspection and clearing.
- File reads (`head -c`) and the secret directory's `mkdir` run as the login
  user; file writes use `tee` and `install` under `sudo`, never a shell —
  `crates/hlctrl-core/src/files/`.
- `find` and `stat --printf` already run unprivileged elsewhere in this repo
  for non-ZFS reads — `crates/hlctrl-compose/src/discovery.rs:95`, and
  `validate_dataset` in `crates/hlctrl-core/src/fs/zfs.rs`.
- No code path constructs `zfs snapshot` with `-r`.
- `zpool list`, `zfs list`, `zfs get` and `zfs holds` succeed for an
  unprivileged user, with `/dev/zfs` at mode `0666` as the mechanism: asserted
  for the VM test guest by `zfs_reads_succeed_without_sudo` and
  `dev_zfs_is_world_accessible` in
  `crates/hlctrl-deploy/tests/integration/fs_privileges.rs`, and measured on
  charlie (§1). The mode is a per-node property; a packaging change that
  tightens it fails CI, not a deploy.
- The dataset destroy issues `zfs destroy -r` (and its `-nv` dry run),
  `zfs unmount`, `zfs release` and `zfs unshare` under `sudo`, each through its
  registry pattern, and the nfsd read, unlock and expiry (`grep`, `tee`) and the holder
  scan's `stat -L` through the shared `GREP`, `TEE` and `STAT` patterns —
  `crates/hlctrl-core/src/fs/{destroy,nfsd,holders}.rs`. Its other reads
  (`zfs list`, `zfs holds`, the mount tables, `docker`, the `test -e` probe
  for `unlock_filesystem`) run as the SSH user.
  `-R` is never emitted; the unmount is its own step and a failure aborts before
  `zfs destroy -r`. Unit tests pin the command sequence of a destroy, step
  order included, against scripted output, and the VM integration suite asserts
  the output shape of `zfs destroy -nv` and `-nvr` against a real ZFS guest
  (`zfs_destroy_dry_run_output_shape` in
  `crates/hlctrl-deploy/tests/integration/fs_real_output.rs`).

**Asserted from general knowledge of Linux/ZFS/sudo, not verified in this
environment — confirm against a live node before filing infra issues or
writing a permissions file:**

- sudo's cross-argument wildcard matching (§4) — this is standard documented
  sudoers behavior but has not been exercised against a real sudoers file
  here.
- The per-platform binary paths a rendered grant names (§2.6) — the
  distributions' standard install locations, not read from a node.
- That `sudo -n -l <bare program> …` resolves the program the same way the
  tooling's own `sudo <program> …` does, and exits 1 when the command is not
  permitted (§2.7) — documented sudo behavior, not exercised against a node
  here.
- That `/proc/<pid>/ns/mnt` and `/proc/<pid>/{cwd,root,exe}` are unreadable
  for a PID owned by a different UID without root or an equivalent capability
  (the reason the holder scan reads them under `sudo stat -L`), that
  `/proc/<pid>/mountinfo` is world-readable (the reason it does not), and that
  a `/proc` mounted with `hidepid` hides other users' `/proc/<pid>` entries
  from an unprivileged user (the case the scan's `test -r /proc/1/mountinfo`
  check fails on) — standard Linux `/proc` access-control behavior, not
  exercised in this environment.
- `find` and `stat` needing no elevation on ordinary filesystem paths assumes
  normal directory read/traverse permissions on the target mountpoints; this
  has not been checked against actual mountpoint permission bits on any
  administered node. (`du` is not issued anywhere in this repository. The
  holder scan uses neither `du` nor `find`; its `stat -L` of other users'
  `/proc/<pid>` links runs under `sudo`, §3.)
- That charlie's sudoers carries a rule scoped to `zfs destroy *@deploy-*`
  (§2.2, §2.7) — a node's configuration, not read from the node by anything in
  this repository.

**Verified on charlie — the dataset destroy's NFSv4 and holder logic.** Run for
real against charlie (Ubuntu 24.04, kernel 7.0.0-34-generic, `nfs-server` active,
bravo as an NFSv4.2 client). No automated test in this repository exercises the
kernel behavior behind these; the unit tests run against scripted command
output (the `states` rows below are pinned verbatim in `nfsd.rs`'s tests), and
no VM integration test drives the destroy.

- **The nfsd `states` row format**, captured with
  `sudo grep -r -a -H --include=info --include=states -e '' -- /proc/fs/nfsd/clients`.
  Rows seen: `- 0x…: { type: deleg, access: r, superblock: "00:2c:34", filename: "/" }`;
  a relative `filename` (`"shadercache/8870"`); a three-hex-digit superblock
  minor (`"00:14b:1028"`); `access: ra`; `type: open, access: r-, deny: --`
  rows with an `owner: "open id:\x00…"` whose `\x00` escapes are literal
  backslash text; and rows with **no superblock** — `{ type: deleg, access: r,
  admin-revoked }` and a bare `{ type: deleg, access: ra }`. The parser keeps
  the superblock-less rows without a device, so they are attributed to no
  dataset. `layout` and `lock` rows were not seen; their shape is from kernel
  source.
- **`/proc/fs/nfsd/clients` is readable only by root**: it is `drw-------`
  root and unreadable to the unprivileged SSH user, which is why the nfsd read
  is a `sudo grep` and the expiry a `sudo tee`.
- **`/proc/fs/nfsd/unlock_filesystem` exists on charlie**, and an unprivileged
  `test -e` on it works (nfsd's root directory is searchable by the SSH user).
- **Writing a mount point to `unlock_filesystem` alone did not release a
  read delegation while the dataset was still exported.** After `zfs unshare`
  of the dataset, the same write released it: the client then held 0 states
  on the dataset. The destroy's order is therefore unshare, unlock, re-scan,
  and expire only a named client that still holds state on the dataset; on
  charlie this destroyed a dataset whose client held thousands of states
  elsewhere without expiring it.
- **Deployment prerequisite.** The nfsd read, the unlock and the expiry are
  `sudo grep`/`sudo tee`, and the holder scan `sudo stat`, so the node's sudo
  grant for the SSH user must include `grep`, `stat` and `tee` as well as
  `zfs`. The host mount table is read with an unprivileged `cat` and needs no
  grant. Observed failure mode, on charlie: with `grep`, `stat` and `tee` not
  granted, the preflight fails closed with `sudo: a password is required`.
- **A container bind-mounting the dataset** was found by the holder scan (the
  blocker names the container and pid) and was cleared by removing the
  container; a child dataset with a locally set `mountpoint` was unmounted
  correctly, its "already unmounted" tolerated when the parent's unmount had
  taken it down; a snapshot with a user hold blocked the destroy until
  `release_holds`; and a pool other than `docker_root`'s (`scratch`) worked with
  `--node` and an `fs_rules` `allow_datasets` entry (denied by default).
- **`zfs destroy -nv` on filesystems alone prints no reclaim figure**, so
  `dry_run.would_reclaim` is absent and the CLI omits the figure.

**Unverified — the dataset destroy's NFSv4 and holder logic.** This is the one
list; `TOOLS.md` and `operation-safety-architecture.md` §12 repeat it. These come from
kernel source and manual observation, not from output captured on a live node,
and no automated test in this repository exercises the kernel behavior behind
them. Confirm them on a node with an NFSv4 client holding a delegation before
relying on the preflight:

- **That NFSv4 state a client holds on a file keeps the file's superblock
  busy**, so `zfs unmount` fails and `zfs destroy -r` fails part-way (§3).
  Observed by hand in manual destroys on a node, without
  captured output; not covered by an automated test.
- **Row formats beyond those captured.** The parser is strict where it
  matters: a row that mentions `superblock` and does not parse is an error,
  never skipped, so a format difference fails the preflight loudly and cannot
  hide a delegation. `layout` and `lock` rows, and rows from other kernels,
  have not been captured.
- **That nfsd's hex superblock device matches mountinfo's decimal device** for
  a ZFS dataset (the scan compares mountinfo's `0:217` with nfsd's `00:d9`).
  The charlie preflight attributed a held delegation to the right dataset, so the
  match worked there, but no capture of the two spellings side by side was
  kept.
- **`grep`'s exit status and messages as the nfsd signal.** The classification
  is pinned against scripted output only. Exit 1 with empty stderr is read as
  "nfsd running, no clients with a row"; exit 2 whose only complaint is that
  `/proc/fs/nfsd/clients` itself does not exist, as "nfsd not running"
  (`nfs.available: false`); exit 2 complaining of paths under that directory (a
  client expired mid-walk) discards the partial output and reads the table
  again, three attempts in all; anything else, sudo's own refusal included, is
  an error.
- **The independent-versus-propagated classification beyond the verified
  case.** A mount tagged `master:N` is treated as following the host's unmount
  and not blocking the preflight; one without it as independent and blocking,
  on the premise that a Docker `rprivate` bind survives the host's unmount.
  Verified on charlie for one case: a container bind-mounting the dataset was
  found by the holder scan (the blocker names the container and pid) and the
  destroy went through after the container was removed. Other propagation
  setups (`master:N` mounts, `shared`/`slave` binds) are documented
  mount-propagation behavior, not exercised here.
  The destroy does not rely on the tag: it reads the mount tables again after
  the unmount and stops if any mount of the hierarchy is left.
- **That a holder the scan misses makes `zfs unmount` fail** (an open file
  descriptor, or a propagated mount with an open file), and that `zfs destroy
  -r` on a busy dataset fails only after it has destroyed snapshots. Together
  they are why the unmount is a step of its own and the destroy aborts before
  `zfs destroy -r` when it fails.
- **That writing `expire` to a client's `ctl` drops all of that client's state
  on the server**, promptly enough for the immediate re-scan to see it gone.
  The destroy re-scans and refuses to go on if a client still holds state.
- **What `unlock_filesystem` releases on other kernels.** On charlie's kernel
  the write released a read delegation once the dataset was unshared; older
  kernels may release only NLM (NFSv3) locks through it (not checked against
  a kernel's source or changelog here). The code does not assume either: the
  destroy re-scans after the write, and a named client still holding state is
  expired (an unnamed one stops the run). Whether the write releases `open` or `lock` state, as opposed to
  delegations, was not tested. The `qword` octal escaping of a mount point
  with whitespace in it comes from the kernel's `qword_get`, not from a live
  node.
- **That an unlock releases state on a dataset that is not exported** (a
  client holding state through another export of the same filesystem is not
  covered either). Only the exported-dataset case was observed, and there the
  unshare was needed, which is why the destroy always unshares first.
- **How `mount_covered` behaves on a real host mount table** (false positives
  and negatives of the covering test over stacked, bind and overmounted
  entries). Pinned against scripted tables only.
- **That the `tee` of `expire` to a `ctl` file fails for a client whose lease
  has lapsed.** The destroy treats a client whose write failed and who is gone
  on a re-scan as already expired; the failure itself was not observed.
- **That OpenZFS's "not currently mounted" and "not currently shared" messages
  are the single stderr lines the tolerances match** (`cannot unmount '<name>':
  not currently mounted`, `cannot unshare '<name>': not currently shared`, exit
  1). The "already unmounted" case on charlie was tolerated, but the wording is
  not pinned against OpenZFS's source here.

**Operator notes — what the destroy cannot see.** These come from manual
cleanups on the nodes:

- A dataset can stay busy with no visible holder — no process, mount, hold,
  clone, nfsd client state or export-cache entry. A kernel reference held by
  nfsd is suspected (unverified). The destroy then fails at `zfs destroy -r`,
  after the unmount, with snapshots possibly already gone. Restart
  `nfs-server` or reboot, and run the destroy again: a fresh preflight
  proceeds from the current state.
- A client mount of the share on a workstation (e.g. bravo) must be unmounted
  on that client first. A plain client mount with no open state leaves no
  entry under `/proc/fs/nfsd/clients`, so the server-side scan cannot see it.
- Do not put both the IP address and the hostname of one client in
  `sharenfs`: the duplicate-export warnings make unsharing unreliable.
- A syncoid replica is not pruned when its source is destroyed. Destroy it
  separately, on the node's other pool, with the same tool; it needs an
  `fs_rules` `allow_datasets` entry there.
- After destroying a dataset that had a `zfs-mount-generator` systemd mount
  unit, run `systemctl daemon-reload` on the node; the destroy does not.
- A dataset reported orphaned may still be bind-mounted by another compose
  project by absolute path. Compose files are not scanned; check before
  destroying.
