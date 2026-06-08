use super::ssh;
use super::vm::VmNode;

/// RAII guard for a ZFS pool on `/dev/vdb`.
///
/// Creates the pool on construction and destroys it (after stopping containers) on drop.
pub struct ZfsPool {
    pub name: String,
    vm: &'static VmNode,
}

impl ZfsPool {
    /// Create (or recreate) a ZFS pool on `/dev/vdb`.
    pub fn new(vm: &'static VmNode, name: &str) -> Self {
        // Destroy if leftover from a previous failed run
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
        // Stop all containers first (they may hold mounts open)
        ssh::ssh(self.vm, "docker rm -f $(docker ps -aq) 2>/dev/null || true");
        ssh::ssh(self.vm, &format!("sudo zpool destroy -f {}", self.name));
    }
}

/// RAII guard for a btrfs filesystem on `/dev/vdc`.
///
/// Formats, mounts at `path`, and unmounts on drop.
pub struct BtrfsMount {
    pub path: String,
    vm: &'static VmNode,
}

impl BtrfsMount {
    /// Format `/dev/vdc` as btrfs and mount at `mount_point`.
    pub fn new(vm: &'static VmNode, mount_point: &str) -> Self {
        // Unmount if leftover
        ssh::ssh(
            vm,
            &format!("sudo umount {mount_point} 2>/dev/null || true"),
        );

        let out = ssh::ssh(vm, "sudo mkfs.btrfs -f /dev/vdc");
        assert!(out.status == 0, "Failed to format btrfs: {}", out.stderr);

        ssh::ssh(vm, &format!("sudo mkdir -p {mount_point}"));
        let out = ssh::ssh(vm, &format!("sudo mount /dev/vdc {mount_point}"));
        assert!(
            out.status == 0,
            "Failed to mount btrfs at {mount_point}: {}",
            out.stderr
        );

        ssh::ssh(vm, &format!("sudo chown deploy:deploy {mount_point}"));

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

/// RAII guard for a base directory on the VM.
///
/// Creates the directory on construction and removes it on drop.
pub struct DirBase {
    pub path: String,
    vm: &'static VmNode,
}

impl DirBase {
    /// Create a fresh directory at `base_path`.
    pub fn new(vm: &'static VmNode, base_path: &str) -> Self {
        ssh::ssh(vm, &format!("sudo rm -rf {base_path}"));
        ssh::ssh(vm, &format!("sudo mkdir -p {base_path}"));
        ssh::ssh(vm, &format!("sudo chown deploy:deploy {base_path}"));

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
