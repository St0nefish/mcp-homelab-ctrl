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

`zpool list`, `zfs list`, `zfs get`, `zfs holds`, `du`, `find`, and `stat` are
ordinary unprivileged Linux commands: they read pool/dataset metadata and
filesystem metadata, none of which requires a write capability or a privileged
syscall. Two examples already run this way, unprivileged, in this codebase:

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

### 2.1 Pre-operation snapshots

`zfs snapshot`, `zfs hold`, `zfs release`. `zfs snapshot` is a registry
pattern (`ZFS_SNAPSHOT`), so it is in the generated grant; `zfs hold` and
`zfs release` are not, because nothing issues them yet.

- `zfs snapshot` is issued today, with `sudo`, by `FsSnapshots::snapshot` in
  `crates/hlctrl-core/src/fs/zfs.rs`, and is needed for the pre-operation
  snapshots `operation-safety-architecture.md` §5 requires before a
  `Reversible` operation.
- `zfs hold` / `zfs release` are **not yet implemented** in this repo. They
  are named in `operation-safety-architecture.md` §5 ("`zfs hold` pins a
  snapshot against expiry") as the planned mechanism for keeping a
  pre-operation snapshot alive past the `dredge:ttl` reap window. No code
  path issues either verb yet; the requirement is forward-looking.

### 2.2 Dataset destruction

`zfs destroy`, scoped to snapshot names — needed for retention cleanup.

- Issued today, with `sudo`, by `cleanup` in `crates/hlctrl-core/src/fs/zfs.rs`,
  currently scoped to snapshot cleanup (`zfs destroy <dataset>@<snapshot>`)
  during retention pruning. Planned dataset-level destruction (§9,
  `operation-safety-architecture.md`) uses the same verb against a dataset
  operand rather than a snapshot operand — same privilege requirement, wider
  blast radius, which is why §6's preflight/approval gate exists around it.
- `charlie` already carries a precedent for this exact shape of grant: a
  sudoers rule scoped to `zfs destroy *@deploy-*`, not a bare `zfs destroy`.
  The snapshot-name-scoped grant this section asks for follows the same
  pattern, widened only to the snapshot names the retention and pre-operation
  paths actually produce.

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
`zfs rollback`, `zfs destroy`), so the rule cannot match a bare dataset name;
`*` everywhere else. Neither glob constrains flags (§4): `zfs destroy *@*`
still admits `zfs destroy -r pool/app@x`, which is why the flags are fixed in
code. A glob does not match an empty argument list, so a pattern with
arguments always has a value the call site passes; a command the tooling runs
only one exact way is a pattern with no arguments (`btrfs filesystem show
--raw`), rendered without a glob, and its rule matches exactly that command
line. `--user` defaults to `HL_SSH_USER`, else `deployer` — the account the
tooling connects as — and rendering reads nothing else: no inventory, no other
configuration.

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
| `GREP` | `grep` | flags, needle, path | any | `hlctrl_core::privileges` | lock watchdog: confirm the lock still carries its holder's nonce before reclaiming |
| `INSTALL` | `install` | flags, mode, path, path | any | `hlctrl_core::privileges` | create a new file private (mode 600) before writing it; write the lock's meta.json |
| `MKDIR` | `mkdir` | flags, path | any | `hlctrl_core::privileges` | create btrfs/directory storage parents, the locks dir and the deploy lock |
| `MV` | `mv` | flags, path, path | any | `hlctrl_core::privileges` | btrfs subvolume swap during restore; atomic rename of the lock's expires file |
| `RM` | `rm` | flags, path | any | `hlctrl_core::privileges` | remove deploy-lock metadata files on release, reclaim and clear |
| `RMDIR` | `rmdir` | flags, path | any | `hlctrl_core::privileges` | remove the deploy lock directory on release, reclaim and clear |
| `RSYNC` | `rsync` | rsync-server-args | any | `hlctrl_core::privileges` | receive a pushed tree whose files are chowned to a configured owner/group |
| `STAT` | `stat` | flags, path | any | `hlctrl_core::privileges` | read the deploy lock directory's mtime for the lock-held message |
| `TEE` | `tee` | flags, path | any | `hlctrl_core::privileges` | in-place file writes (inode, owner, mode and ACLs kept); the lock's expires file |
| `TEST` | `test` | flags, path | any | `hlctrl_core::privileges` | probe whether the deploy lock directory / meta.json exists |
| `ZFS_CREATE` | `zfs create` | flags, property, dataset | zfs | `hlctrl_core::fs::zfs` | create a configured dataset with its mountpoint and properties |
| `ZFS_DESTROY` | `zfs destroy` | snapshot | zfs | `hlctrl_core::fs::zfs` | destroy deploy snapshots past retention |
| `ZFS_GET` | `zfs get` | flags, property, dataset | zfs | `hlctrl_core::fs::zfs` | verify a dataset's mountpoint and properties |
| `ZFS_LIST` | `zfs list` | flags, dataset | zfs | `hlctrl_core::fs::zfs` | dataset existence checks and snapshot enumeration for rollback and retention |
| `ZFS_ROLLBACK` | `zfs rollback` | flags, snapshot | zfs | `hlctrl_core::fs::zfs` | roll a dataset back to a deploy snapshot |
| `ZFS_SNAPSHOT` | `zfs snapshot` | snapshot | zfs | `hlctrl_core::fs::zfs` | deploy and pre-operation snapshots |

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
| owner | `root:root` |
| mode | `0600` |
| needle | `hlctrl-privilege-probe` |
| rsync-server-args | `--server` |

The placeholders match the rules `hlctrl privileges` renders, and also a rule
that scopes only the operand's shape: charlie's `zfs destroy *@deploy-*` (§2.2)
reports `granted`. A rule narrower than the placeholder — a specific dataset or
directory, specific flags — reports `not_granted` even where the operands the
tooling actually passes are permitted.

## 3. The mount-namespace holder scan

Before destroying a dataset, the tooling must know nothing still holds it
open. A host-level `fuser`/`lsof` against the mountpoint **misses container
holders**: a container has its own mount namespace, so the dataset appears at
a different path inside it, and a host-rooted holder check never looks there.
The motivating case is a containerized backup process holding files open
mid-backup — the host-level check reports the mountpoint clear while the
backup container still has file descriptors open on it.

Detecting this requires, for every process on the host:

1. Reading `/proc/<pid>/mountinfo` — each process's own view of what's
   mounted where in its namespace.
2. Deduplicating by mount namespace via the inode of the `/proc/<pid>/ns/mnt`
   symlink, so the same namespace isn't scanned once per process sharing it.
3. Mapping a holding PID back to a container via `/proc/<pid>/cgroup`.

Reading another user's `/proc/<pid>/{mountinfo,ns/mnt,cgroup}` requires root —
Linux restricts these to the owning UID (or a process holding
`CAP_SYS_PTRACE`/`CAP_DAC_READ_SEARCH`) by default, and container processes
run as PIDs the MCP server's own user does not own.

**This does not reduce to a command allow-list the way `zfs` subcommands do.**
The `zfs`/lock requirements above are each a specific verb with specific
operands — nameable, one at a time. The holder scan instead needs standing
read access to `/proc` entries belonging to arbitrary other users, which is a
breadth-of-access requirement, not a small set of invocations. Whatever
mechanism the infra repos choose has to grant that breadth; it isn't
expressible as "permit these three commands."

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

**Asserted from general knowledge of Linux/ZFS/sudo, not verified in this
environment — confirm against a live node before filing infra issues or
writing a permissions file:**

- ~~That `zpool list`, `zfs list`, `zfs get` and `zfs holds` succeed for an
  unprivileged user.~~ **Now verified** — see §1. Confirmed on charlie as the
  `deployer` identity, with `/dev/zfs` at mode `0666` as the mechanism. The
  mode remains a per-node property; the VM integration suite asserts it for
  the test guest so a packaging change that tightens it fails CI rather than
  a deploy.
- sudo's cross-argument wildcard matching (§4) — this is standard documented
  sudoers behavior but has not been exercised against a real sudoers file
  here.
- The per-platform binary paths a rendered grant names (§2.6) — the
  distributions' standard install locations, not read from a node.
- That `sudo -n -l <bare program> …` resolves the program the same way the
  tooling's own `sudo <program> …` does, and exits 1 when the command is not
  permitted (§2.7) — documented sudo behavior, not exercised against a node
  here.
- That `/proc/<pid>/{mountinfo,ns/mnt,cgroup}` are unreadable for a PID owned
  by a different UID without root or an equivalent capability — standard
  Linux `/proc` access-control behavior, not exercised in this environment.
- `du`, `find`, and `stat` needing no elevation for the planned holder-scan
  and space-accounting use cases assumes normal directory read/traverse
  permissions on the target mountpoints; this has not been checked against
  actual mountpoint permission bits on any administered node.
