//! RAII fixtures for VM-side storage resources.
//!
//! Each guard creates a storage resource on `Drop` and destroys it on `Drop`,
//! matching the deployer's fixture model.  All operations are run via SSH.
//!
//! Before tearing down storage, each Drop calls `docker rm -f $(docker ps -aq)`
//! to ensure no containers hold mounts open — this mirrors the deployer's
//! fixtures.rs exactly.

use super::ssh;
use super::vm::VmNode;

// ---------------------------------------------------------------------------
// ZfsPool
// ---------------------------------------------------------------------------

/// RAII guard for a ZFS pool on `/dev/vdb`.
///
/// Creates (or recreates) the pool on construction.
/// Destroys the pool (after stopping containers) on drop.
pub struct ZfsPool {
    pub name: String,
    vm: &'static VmNode,
}

impl ZfsPool {
    /// Create (or recreate) a ZFS pool named `name` on `/dev/vdb`.
    ///
    /// If a leftover pool from a previous failed run exists, it is destroyed
    /// before creation.
    pub fn new(vm: &'static VmNode, name: &str) -> Self {
        // Destroy any leftover pool first.
        let check = ssh::ssh(vm, &format!("sudo zpool list {name} 2>/dev/null"));
        if check.status == 0 {
            ssh::ssh(vm, &format!("sudo zpool destroy -f {name}"));
        }

        let out = ssh::ssh(vm, &format!("sudo zpool create {name} /dev/vdb"));
        assert!(
            out.status == 0,
            "Failed to create ZFS pool '{name}': {}",
            out.stderr
        );

        Self {
            name: name.to_string(),
            vm,
        }
    }
}

impl Drop for ZfsPool {
    fn drop(&mut self) {
        // Stop all containers first — they may hold ZFS mounts open.
        ssh::ssh(self.vm, "docker rm -f $(docker ps -aq) 2>/dev/null || true");
        ssh::ssh(self.vm, &format!("sudo zpool destroy -f {}", self.name));
    }
}

// ---------------------------------------------------------------------------
// BtrfsMount
// ---------------------------------------------------------------------------

/// RAII guard for a btrfs filesystem on `/dev/vdc`.
///
/// Formats `/dev/vdc` as btrfs and mounts it at `path` on construction.
/// Stops containers and unmounts on drop.
pub struct BtrfsMount {
    pub path: String,
    vm: &'static VmNode,
}

impl BtrfsMount {
    /// Format `/dev/vdc` as btrfs and mount at `mount_point`.
    ///
    /// Any previous mount at `mount_point` is unmounted first.
    pub fn new(vm: &'static VmNode, mount_point: &str) -> Self {
        // Unmount if leftover from a previous run.
        ssh::ssh(
            vm,
            &format!("sudo umount {mount_point} 2>/dev/null || true"),
        );

        let out = ssh::ssh(vm, "sudo mkfs.btrfs -f /dev/vdc");
        assert!(
            out.status == 0,
            "Failed to format /dev/vdc as btrfs: {}",
            out.stderr
        );

        ssh::ssh(vm, &format!("sudo mkdir -p {mount_point}"));
        let out = ssh::ssh(vm, &format!("sudo mount /dev/vdc {mount_point}"));
        assert!(
            out.status == 0,
            "Failed to mount btrfs at {mount_point}: {}",
            out.stderr
        );

        // Make the mount point writable by the deployer user.
        ssh::ssh(vm, &format!("sudo chown deployer:deployer {mount_point}"));

        Self {
            path: mount_point.to_string(),
            vm,
        }
    }
}

impl Drop for BtrfsMount {
    fn drop(&mut self) {
        ssh::ssh(self.vm, "docker rm -f $(docker ps -aq) 2>/dev/null || true");
        ssh::ssh(self.vm, &format!("sudo umount {}", self.path));
    }
}

// ---------------------------------------------------------------------------
// DirBase
// ---------------------------------------------------------------------------

/// RAII guard for a base directory on the VM.
///
/// Creates the directory on construction (removing any leftover from a previous
/// run) and removes it on drop (after stopping containers).
pub struct DirBase {
    pub path: String,
    vm: &'static VmNode,
}

impl DirBase {
    /// Create a fresh directory at `base_path`, owned by the deployer user.
    pub fn new(vm: &'static VmNode, base_path: &str) -> Self {
        ssh::ssh(vm, &format!("sudo rm -rf {base_path}"));
        ssh::ssh(vm, &format!("sudo mkdir -p {base_path}"));
        ssh::ssh(vm, &format!("sudo chown deployer:deployer {base_path}"));

        Self {
            path: base_path.to_string(),
            vm,
        }
    }
}

impl Drop for DirBase {
    fn drop(&mut self) {
        ssh::ssh(self.vm, "docker rm -f $(docker ps -aq) 2>/dev/null || true");
        ssh::ssh(self.vm, &format!("sudo rm -rf {}", self.path));
    }
}

// ---------------------------------------------------------------------------
// Test-scope guards
// ---------------------------------------------------------------------------
//
// Every fixture below mutates or destroys storage on the guest.  The guest is
// a throwaway VM, but a typo in a dataset name (`testpool` -> `tank`) or a
// mount path would still reach whatever the guest does have, so each
// destructive helper asserts its operand is inside the test scope *before*
// issuing the command.  The assertion is cheap, and it is the only thing
// standing between a fat-fingered constant and a `zfs destroy -r` on something
// that matters.

/// The only ZFS pool these tests may create, mutate, or destroy.
pub const TEST_POOL: &str = "testpool";

/// The only btrfs mount point these tests may create, mutate, or destroy under.
pub const TEST_BTRFS_MOUNT: &str = "/testbtrfs";

/// Panic unless `name` is [`TEST_POOL`] itself or a dataset/snapshot beneath it.
///
/// Call before any mutating `zfs` command built from a computed name.
pub fn assert_scoped_dataset(name: &str) {
    let owner = name.split_once('@').map_or(name, |(dataset, _)| dataset);
    assert!(
        owner == TEST_POOL || owner.starts_with(&format!("{TEST_POOL}/")),
        "REFUSING to touch ZFS name {name:?}: integration fixtures may only mutate \
         `{TEST_POOL}` and its children"
    );
}

/// Panic unless `path` is strictly beneath [`TEST_BTRFS_MOUNT`].
///
/// The mount point itself is excluded: it is the filesystem root, and nothing
/// here should ever delete it.
pub fn assert_scoped_path(path: &str) {
    assert!(
        path.starts_with(&format!("{TEST_BTRFS_MOUNT}/")),
        "REFUSING to touch path {path:?}: integration fixtures may only mutate paths \
         under `{TEST_BTRFS_MOUNT}/`"
    );
}

/// Single-quote `s` for a POSIX shell.
///
/// Needed because several of these tests deliberately use names containing a
/// space — the point of the trailing-space round-trip tests — and the `ssh()`
/// helper hands the command string to the guest's shell verbatim.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

// ---------------------------------------------------------------------------
// ZfsDataset
// ---------------------------------------------------------------------------

/// RAII guard for a single dataset inside [`TEST_POOL`].
///
/// Destroyed recursively on drop.  Declare the [`ZfsPool`] first and the
/// datasets after it so the datasets drop — and are destroyed — before the
/// pool they live in.
pub struct ZfsDataset {
    pub name: String,
    vm: &'static VmNode,
}

impl ZfsDataset {
    /// Create the dataset, returning the raw `zfs create` stderr on failure.
    ///
    /// Fallible rather than panicking because one caller — the trailing-space
    /// round-trip test — treats "ZFS refused this name" as a *result* to
    /// report, not as a test failure.
    pub fn try_new(
        vm: &'static VmNode,
        name: &str,
        properties: &[(&str, &str)],
    ) -> Result<Self, String> {
        assert_scoped_dataset(name);

        let mut cmd = String::from("sudo zfs create");
        for (key, value) in properties {
            cmd.push_str(&format!(" -o {key}={value}"));
        }
        cmd.push(' ');
        cmd.push_str(&shell_quote(name));

        let out = ssh::ssh(vm, &cmd);
        if out.status != 0 {
            return Err(format!(
                "`{cmd}` exited {}: {}",
                out.status,
                out.stderr.trim()
            ));
        }
        Ok(Self {
            name: name.to_string(),
            vm,
        })
    }

    /// [`try_new`](Self::try_new), panicking on failure.
    pub fn new(vm: &'static VmNode, name: &str, properties: &[(&str, &str)]) -> Self {
        match Self::try_new(vm, name, properties) {
            Ok(dataset) => dataset,
            Err(e) => panic!("failed to create dataset {name:?}: {e}"),
        }
    }
}

impl Drop for ZfsDataset {
    fn drop(&mut self) {
        assert_scoped_dataset(&self.name);
        ssh::ssh(
            self.vm,
            &format!("sudo zfs destroy -r {}", shell_quote(&self.name)),
        );
    }
}

// ---------------------------------------------------------------------------
// ZfsSnapshot
// ---------------------------------------------------------------------------

/// RAII guard for one `dataset@snapshot` inside [`TEST_POOL`].
pub struct ZfsSnapshot {
    pub name: String,
    vm: &'static VmNode,
}

impl ZfsSnapshot {
    /// Take the snapshot, returning the raw `zfs snapshot` stderr on failure.
    pub fn try_new(vm: &'static VmNode, name: &str) -> Result<Self, String> {
        assert_scoped_dataset(name);
        assert!(
            name.contains('@'),
            "snapshot name {name:?} must contain '@'"
        );

        let cmd = format!("sudo zfs snapshot {}", shell_quote(name));
        let out = ssh::ssh(vm, &cmd);
        if out.status != 0 {
            return Err(format!(
                "`{cmd}` exited {}: {}",
                out.status,
                out.stderr.trim()
            ));
        }
        Ok(Self {
            name: name.to_string(),
            vm,
        })
    }

    /// [`try_new`](Self::try_new), panicking on failure.
    pub fn new(vm: &'static VmNode, name: &str) -> Self {
        match Self::try_new(vm, name) {
            Ok(snapshot) => snapshot,
            Err(e) => panic!("failed to create snapshot {name:?}: {e}"),
        }
    }
}

impl Drop for ZfsSnapshot {
    fn drop(&mut self) {
        assert_scoped_dataset(&self.name);
        ssh::ssh(
            self.vm,
            &format!("sudo zfs destroy {}", shell_quote(&self.name)),
        );
    }
}

// ---------------------------------------------------------------------------
// ZfsHold
// ---------------------------------------------------------------------------

/// RAII guard for a `zfs hold` tag on a snapshot inside [`TEST_POOL`].
///
/// Released on drop: a held snapshot cannot be destroyed, so leaving one in
/// place would make the owning [`ZfsSnapshot`]'s teardown fail.
pub struct ZfsHold {
    pub tag: String,
    pub snapshot: String,
    vm: &'static VmNode,
}

impl ZfsHold {
    /// Place the hold, returning the raw `zfs hold` stderr on failure.
    pub fn try_new(vm: &'static VmNode, tag: &str, snapshot: &str) -> Result<Self, String> {
        assert_scoped_dataset(snapshot);

        let cmd = format!(
            "sudo zfs hold {} {}",
            shell_quote(tag),
            shell_quote(snapshot)
        );
        let out = ssh::ssh(vm, &cmd);
        if out.status != 0 {
            return Err(format!(
                "`{cmd}` exited {}: {}",
                out.status,
                out.stderr.trim()
            ));
        }
        Ok(Self {
            tag: tag.to_string(),
            snapshot: snapshot.to_string(),
            vm,
        })
    }
}

impl Drop for ZfsHold {
    fn drop(&mut self) {
        assert_scoped_dataset(&self.snapshot);
        ssh::ssh(
            self.vm,
            &format!(
                "sudo zfs release {} {}",
                shell_quote(&self.tag),
                shell_quote(&self.snapshot)
            ),
        );
    }
}

// ---------------------------------------------------------------------------
// BtrfsSubvolume
// ---------------------------------------------------------------------------

/// RAII guard for a subvolume beneath [`TEST_BTRFS_MOUNT`].
///
/// Deleted on drop.  Declare the [`BtrfsMount`] first and subvolumes after it
/// so the subvolumes are deleted before the filesystem is unmounted.
pub struct BtrfsSubvolume {
    pub path: String,
    vm: &'static VmNode,
}

impl BtrfsSubvolume {
    /// Create the subvolume, returning the raw `btrfs` stderr on failure.
    ///
    /// Fallible for the same reason as [`ZfsDataset::try_new`]: "btrfs refused
    /// this name" is a result the trailing-space test reports rather than a
    /// failure.
    pub fn try_new(vm: &'static VmNode, path: &str) -> Result<Self, String> {
        assert_scoped_path(path);

        let cmd = format!("sudo btrfs subvolume create {}", shell_quote(path));
        let out = ssh::ssh(vm, &cmd);
        if out.status != 0 {
            return Err(format!(
                "`{cmd}` exited {}: {}",
                out.status,
                out.stderr.trim()
            ));
        }
        ssh::ssh(
            vm,
            &format!("sudo chown deployer:deployer {}", shell_quote(path)),
        );
        Ok(Self {
            path: path.to_string(),
            vm,
        })
    }

    /// [`try_new`](Self::try_new), panicking on failure.
    pub fn new(vm: &'static VmNode, path: &str) -> Self {
        match Self::try_new(vm, path) {
            Ok(subvolume) => subvolume,
            Err(e) => panic!("failed to create subvolume {path:?}: {e}"),
        }
    }
}

impl Drop for BtrfsSubvolume {
    fn drop(&mut self) {
        assert_scoped_path(&self.path);
        ssh::ssh(
            self.vm,
            &format!("sudo btrfs subvolume delete {}", shell_quote(&self.path)),
        );
    }
}
