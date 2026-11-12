# Filesystem capabilities

What a node's storage can do, how the controller knows it, and what it does
when a node cannot do something.

## The declaration

A node's inventory entry declares where its project roots live:

```yaml
nodes:
  host-a:
    ssh_host: host-a.example.org
    ssh_user: jane
    filesystem: zfs        # zfs | btrfs | directory; absent means directory
```

- The set is closed (`hlctrl_core::fs::capability::Filesystem`). Any other
  value fails the inventory load with the accepted values; so does the
  boolean `zfs` key, which `filesystem` replaced.
- `directory` is any filesystem whose snapshots and datasets are not used:
  ext4, xfs, or a CoW filesystem used as plain directories.
- The declaration is the only source. The helper's `meta.hello` `Features`
  name the binaries a node has installed, not where its projects live, so
  they are cross-checked, never trusted: `hlctrl privileges --check` and
  `homelab_helper_status` (`filesystem_warning`) report a disagreement as a
  warning.

## Capabilities

`Filesystem::supports(Capability)` is one exhaustive table with no wildcard
arm, so a new filesystem or capability does not compile until every pair is
decided.

| Capability           | zfs | btrfs | directory | Tools that need it |
|----------------------|-----|-------|-----------|--------------------|
| `pre_write_snapshot` | yes | yes   | no        | (file writes take one when they can) |
| `storage_report`     | yes | yes   | no        | `homelab_dataset_list`, `hlctrl storage` |
| `datasets`           | yes | yes   | no        | dataset create, destroy, destroy preflight |
| `properties`         | yes | no    | no        | `homelab_dataset_set` (set and inherit) |
| `snapshots`          | yes | yes   | no        | snapshot list, create (hold), destroy (release) |
| `rollback`           | yes | no    | no        | `homelab_dataset_rollback` |
| `diff`               | yes | no    | no        | `homelab_dataset_diff` |
| `quotas`             | yes | no    | no        | (a `quota` property set through `homelab_dataset_set`) |
| `share`              | yes | no    | no        | `homelab_dataset_share` |
| `retention`          | yes | no    | no        | `homelab_sanoid_get/set/remove` |
| `owning_dataset`     | yes | no    | no        | `homelab_dataset_for_path` |

Compose, files, docker, logs, status, inspect, secrets, locks and the
changelog are not capabilities: they work on every filesystem.

`homelab_nodes` reports each node's `filesystem` and `capabilities`.

## Hide, degrade, refuse

- **Hide.** The MCP server serves a tool whose `ops::ToolOps::fs_need` no
  enabled node of the inventory has to no one, operators included
  (`tool_visibility`). The fleet's capabilities are read from the inventory
  at startup and after every config-repo pull; a change sends
  `notifications/tools/list_changed` to every recorded grant session. Until
  an inventory has been read, and when one fails to load, nothing is
  hidden. Grants are unchanged: what a grant may list is decided by the
  op-key rules alone.
- **Refuse.** A call that names a node lacking the capability, in a fleet
  where another node has it, is `unsupported` (`node`, `filesystem`,
  `capability`) before the node's helper is asked; so is a call with no
  node when no enabled node has it. The `hlctrl` storage commands are never
  hidden and answer the same `unsupported`.
- **Degrade.** A file write, edit, remove, rename, directory create or
  secret set on a `directory` node succeeds with `snapshot: null` and the
  warning `{"warning": "no_snapshot_backend", "filesystem": "directory"}`.

## btrfs

On a node declared `btrfs`, a subvolume is what a dataset is on ZFS, and the
dataset and snapshot tools and commands take it by its **absolute path** on
the node (`/srv/data/web`). A name starting with `/` is a btrfs path; a ZFS
name never starts with one.

- **Node.** The node the call names, which must be a btrfs node (a ZFS node
  is `invalid_input`, a `directory` node `unsupported`); without one, the
  only enabled btrfs node, and `ambiguous` when there are several.
- **Grants.** A grant reaches a btrfs path through a node rule only. A
  dataset rule's prefix is a ZFS name and never covers a path.
- **Node policy.** Creating and deleting a subvolume, and deleting a
  snapshot, also need the path in the policy's `btrfs.subvolumes` list
  (absolute paths beneath a root, each covering its subtree). Without a
  `btrfs` section they are refused (`denied`, rule `btrfs_subvolumes`). The
  first level of a projects root (a project's own directory) is never
  deleted.
- **Create.** `btrfs subvolume create`, never `-p`: the parent must exist.
  The new subvolume gets a root-owned 0700 `.snapshots` directory, where
  its `pre-` snapshots go. Mountpoint, owner, group, mode and properties are
  ZFS-only and refused.
- **Snapshots.** Read-only `pre-<slug>-<timestamp>` snapshots in the
  subvolume's `.snapshots`, named by path
  (`<subvolume>/.snapshots/pre-...`). Only `pre-` snapshots are destroyed,
  and only one that is a read-only snapshot of that subvolume.
- **Destroy.** One subvolume, after comparing the id the preflight read
  (`btrfs subvolume delete --commit-after`, by path), never recursive. The helper
  recomputes the blockers under its lock and refuses (`conflict`, reason
  `blocked`, the blockers in `data.blockers`) while any stands: the
  filesystem's top level or default subvolume, a nested subvolume (its own
  snapshots included: destroy them first), a mount of it or beneath it, an
  overlay over it, another mount namespace mounting it, a process whose
  cwd, root or executable is on it, a project directory, a process scan cut
  short, or a policy refusal. Nothing is remediated for the caller.

What btrfs does not do here, and why:

- **Properties** (`homelab_dataset_set`): btrfs has no counterpart of the
  ZFS property set, and no user properties.
- **Quotas.** btrfs limits sizes with qgroups. Their documentation does not
  recommend them together with frequent snapshot creation and deletion,
  which every file write here does (the pre-write snapshot), and warns of
  slow deletes and limits that can be inconsistent. Turning quotas on is
  filesystem-wide, not per subvolume. Simple quotas (squota) avoid the
  snapshot cost but are newer, and telling the mode apart from the tool's
  output is not verified. **OPEN**: whether to offer squota-only limits.
- **Rollback.** Not atomic on btrfs: it is a delete and a snapshot back to
  the same path, which gives the subvolume a new id, breaks every mount of
  it, and needs everything using it stopped first.
- **Diff** (`btrfs send --no-data` between two snapshots): not built.
- **Share.** btrfs has no `sharenfs`; an export is `/etc/exports`.
- **Retention** (sanoid): sanoid is ZFS-only. A btrfs snapshot has no user
  property to carry a TTL, so `ttl` and `hold` are refused on a btrfs
  snapshot, and so is `recursive` on a btrfs snapshot list.

A ZFS-only tool or command given a btrfs path answers `unsupported` on the
btrfs node before anything is asked.

## Not built

- A storage report for a `directory` node (free space under its policy
  roots): it needs a new helper op (`statvfs` on a root). Until then
  `storage_report` is gated like the rest.
- The btrfs rows still `no` above (properties, rollback, diff, quotas,
  share, retention), for the reasons in [btrfs](#btrfs). Each lands by
  flipping its row in `Filesystem::supports` together with the btrfs
  implementation behind it.
- Size limits on a `directory` node (xfs/ext4 project quotas). **OPEN**:
  not decided whether to build them.
