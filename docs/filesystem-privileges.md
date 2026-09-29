# Filesystem tooling — privilege requirements

**Status:** Requirements record
**Referenced by:** [`operation-safety-architecture.md`](operation-safety-architecture.md) §10

This is the input to issues filed against the infrastructure repositories that
provision node accounts (Ansible today, moving to NixOS). It states what
privileges the planned filesystem tooling needs and why, grounded in the
commands the code already issues or is designed to issue. It is **not** a
provisioning guide: it does not specify sudoers syntax, a NixOS module, or
which mechanism grants what — that is a deployment decision left to the infra
repos, per the operation-safety-architecture.md threat model ("the runtime
privilege model is an input, not a threat surface").

**The grant shape is settled: narrow and explicitly enumerated, not blanket.**
`deployer` is provisioned by an idempotent Ansible task that lists exactly the
commands it may run as root — never a blanket `NOPASSWD: ALL` grant. Today
that list is scoped to Docker, because Docker is all the tooling has needed so
far. Every verb in §2 and §2.4 below is a new line item against that same
list, added as the tooling that needs it lands — not a standing capability
`deployer` already has. §4 covers what a line in that list can and cannot
constrain.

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

`zfs snapshot`, `zfs hold`, `zfs release`. **Not currently granted** —
`deployer`'s sudoers list is Docker-scoped today (see the grant-shape note
above); this is a new line item, to be added to that list rather than assumed
from it.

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
- `mkdir` / `chown` / `rmdir` — the deploy lock's atomic acquire/release, all
  under `sudo`:
  - acquire (`mkdir` + `chown`): `crates/hlctrl-core/src/lock.rs:344-345`
  - release (`rm` + `rmdir`): `crates/hlctrl-core/src/lock.rs:471`, `:845`
  - the TTL watchdog additionally runs `sudo stat -c %Y` and `sudo cat` /
    `sudo grep` against files inside the lock directory
    (`crates/hlctrl-core/src/lock.rs:641` and the watchdog command built around
    `:460-478`) — included here because it's the same lock-path privilege
    grant, not a separate ask.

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
- `find -P … -printf` — directory listing (`files/list.rs`).
- `stat -c` — file metadata for reads and after writes (`files/read.rs`,
  `files/write.rs`).
- `cat` — reading a file the login user can already read.

**Elevation required** — every mutating file operation, because the target is
usually not owned by the login user:

- `sh -c 'cat > "$1"'` — the in-place write (`files/write.rs`). Content arrives
  on stdin; it is never part of the command. In-place rather than a temp file
  plus rename, so the inode, owner, group, mode and ACLs survive and a
  single-file bind mount into a running container keeps working.
- `chown` / `chmod` — applying ownership and mode on create, and the whole of
  `homelab_file_attrs`.
- `mkdir -p -m 0700` — creating a service's `secrets/` directory on first
  use (`files/secrets.rs`). An existing directory is left untouched: a chmod
  there would reset a POSIX ACL mask and revoke `deployer`'s own access.
- `cat` — reading a file whose mode excludes the login user. Note this is the
  same verb as the unprivileged read above: the elevation is about the target,
  not the command.

**Consequence:** the file tools need a grant covering `cat`, `chown`, `chmod`
and `mkdir` against paths under `docker_root`. Per §4, sudoers can scope which
verbs are reachable but cannot constrain their arguments, so the confinement to
`docker_root` — and the refusal to touch secret paths, for every operation —
lives in this codebase's path guard, not in the permissions file. A grant for
these four verbs is broader than what the tools use; that gap is closed by the
guard, and only by the guard.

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
- The deploy lock's `mkdir`/`chown`/`rmdir`/`stat` all run under `sudo` —
  `crates/hlctrl-core/src/lock.rs:344-345,471,845,641`.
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
- That `/proc/<pid>/{mountinfo,ns/mnt,cgroup}` are unreadable for a PID owned
  by a different UID without root or an equivalent capability — standard
  Linux `/proc` access-control behavior, not exercised in this environment.
- `du`, `find`, and `stat` needing no elevation for the planned holder-scan
  and space-accounting use cases assumes normal directory read/traverse
  permissions on the target mountpoints; this has not been checked against
  actual mountpoint permission bits on any administered node.
