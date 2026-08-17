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
