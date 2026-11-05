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
| `datasets`           | yes | no    | no        | dataset create, set/inherit, destroy, destroy preflight |
| `snapshots`          | yes | no    | no        | snapshot list, create (hold), destroy (release) |
| `rollback`           | yes | no    | no        | `homelab_dataset_rollback` |
| `diff`               | yes | no    | no        | `homelab_dataset_diff` |
| `quotas`             | yes | no    | no        | (a `quota` property set through `homelab_dataset_set`) |
| `share`              | yes | no    | no        | `homelab_dataset_share` |
| `retention`          | yes | no    | no        | `homelab_sanoid_get/set/remove` |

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

## Not built

- A storage report for a `directory` node (free space under its policy
  roots): it needs a new helper op (`statvfs` on a root). Until then
  `storage_report` is gated like the rest.
- The btrfs backend beyond the pre-write snapshot and the read-only report:
  subvolume create/delete, a destroy preflight, snapshot listing and
  destroy, quotas. Each lands by flipping its row in `Filesystem::supports`
  together with the btrfs implementation behind it.
- Size limits on a `directory` node (xfs/ext4 project quotas). **OPEN**:
  not decided whether to build them.
