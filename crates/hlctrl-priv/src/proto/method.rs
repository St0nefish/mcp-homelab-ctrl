//! The op catalogue (§11) as a closed enum.
//!
//! A method string from the wire is a lookup key into this set: a string that
//! is not here cannot name an op, and one that is here but has no handler in
//! this build is answered with `unsupported_operation` (§4.5).

use std::fmt;

macro_rules! methods {
    ($($variant:ident => $name:literal,)*) => {
        /// Every op in the catalogue (§11), named as it appears on the wire.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Method {
            $($variant,)*
        }

        impl Method {
            /// Every method, in catalogue order.
            pub const ALL: &'static [Method] = &[$(Method::$variant,)*];

            /// The wire name, e.g. `"meta.hello"`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Method::$variant => $name,)*
                }
            }

            /// Look a wire name up in the catalogue. Exact match only: no
            /// case folding, no trimming.
            pub fn from_wire(name: &str) -> Option<Method> {
                match name {
                    $($name => Some(Method::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

methods! {
    // §11.2
    MetaHello => "meta.hello",
    MetaPolicyGet => "meta.policy_get",
    // §11.3
    LockSession => "lock.session",
    LockStatus => "lock.status",
    // §11.4
    PathResolve => "path.resolve",
    PathStat => "path.stat",
    DirList => "dir.list",
    DirCreate => "dir.create",
    DirRemove => "dir.remove",
    FileRead => "file.read",
    FileWrite => "file.write",
    FileAttrs => "file.attrs",
    FileRemove => "file.remove",
    FileRename => "file.rename",
    // §11.5
    SecretSet => "secret.set",
    SecretEnvKeys => "secret.env_keys",
    SecretEnvSet => "secret.env_set",
    // §11.6
    ZfsPools => "zfs.pools",
    ZfsList => "zfs.list",
    ZfsSnapshots => "zfs.snapshots",
    ZfsHolds => "zfs.holds",
    ZfsGet => "zfs.get",
    ZfsResolvePath => "zfs.resolve_path",
    ZfsSnapshot => "zfs.snapshot",
    ZfsCreate => "zfs.create",
    ZfsSet => "zfs.set",
    ZfsInherit => "zfs.inherit",
    ZfsShare => "zfs.share",
    ZfsRollback => "zfs.rollback",
    ZfsDestroySnapshot => "zfs.destroy_snapshot",
    ZfsRelease => "zfs.release",
    ZfsUnshare => "zfs.unshare",
    ZfsUnmount => "zfs.unmount",
    ZfsDestroy => "zfs.destroy",
    ZfsDestroyKeys => "zfs.destroy_keys",
    // §11.7
    BtrfsFilesystems => "btrfs.filesystems",
    BtrfsUsage => "btrfs.usage",
    BtrfsSubvolumes => "btrfs.subvolumes",
    BtrfsSubvolumeShow => "btrfs.subvolume_show",
    BtrfsSnapshot => "btrfs.snapshot",
    // §11.8
    ProcMounts => "proc.mounts",
    ProcMountHolders => "proc.mount_holders",
    NfsdClients => "nfsd.clients",
    NfsdUnlockFilesystem => "nfsd.unlock_filesystem",
    NfsdExpireClient => "nfsd.expire_client",
    // §11.9
    DockerPs => "docker.ps",
    DockerContainerInspect => "docker.container_inspect",
    DockerImageInspect => "docker.image_inspect",
    DockerLogs => "docker.logs",
    DockerExec => "docker.exec",
    DockerImagePrune => "docker.image_prune",
    DockerImageLs => "docker.image_ls",
    DockerDf => "docker.df",
    // §11.10
    ComposeDiscover => "compose.discover",
    ComposeLocate => "compose.locate",
    ComposeConfig => "compose.config",
    ComposeRun => "compose.run",
    ComposePs => "compose.ps",
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for Method {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_round_trip_and_are_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for m in Method::ALL {
            assert_eq!(Method::from_wire(m.as_str()), Some(*m));
            assert!(seen.insert(m.as_str()), "duplicate wire name {m}");
        }
    }

    #[test]
    fn lookup_is_exact() {
        assert_eq!(Method::from_wire("meta.hello"), Some(Method::MetaHello));
        for near in [
            "Meta.hello",
            "meta.hello ",
            " meta.hello",
            "meta.hello\n",
            "meta.*",
            "",
        ] {
            assert_eq!(Method::from_wire(near), None, "{near:?}");
        }
    }

    /// Notification names are not ops: they must never resolve to a handler.
    #[test]
    fn stream_notifications_are_not_methods() {
        assert_eq!(Method::from_wire("stream.data"), None);
        assert_eq!(Method::from_wire("stream.end"), None);
    }
}
