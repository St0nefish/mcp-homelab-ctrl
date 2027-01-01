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
    PolicySync => "policy.sync",
    HelperUpdate => "helper.update",
    HelperUpdateStatus => "helper.update_status",
    // §11.3
    LockSession => "lock.session",
    LockStatus => "lock.status",
    // §11.4
    PathResolve => "path.resolve",
    PathStat => "path.stat",
    DirList => "dir.list",
    DirCreate => "dir.create",
    DirRemove => "dir.remove",
    DirRemoveTree => "dir.remove_tree",
    DirRename => "dir.rename",
    FileRead => "file.read",
    FileWrite => "file.write",
    FileAttrs => "file.attrs",
    FileRemove => "file.remove",
    FileRename => "file.rename",
    // §11.5
    SecretSet => "secret.set",
    SecretEnvKeys => "secret.env_keys",
    SecretEnvSet => "secret.env_set",
    SecretGenerate => "secret.generate",
    SecretCopy => "secret.copy",
    SecretList => "secret.list",
    SecretDelete => "secret.delete",
    SecretScrub => "secret.scrub",
    SecretDirEnsure => "secret.dir_ensure",
    // §11.6
    ZfsPools => "zfs.pools",
    ZfsList => "zfs.list",
    ZfsSnapshots => "zfs.snapshots",
    ZfsHolds => "zfs.holds",
    ZfsDiff => "zfs.diff",
    ZfsGet => "zfs.get",
    ZfsResolvePath => "zfs.resolve_path",
    ZfsSnapshot => "zfs.snapshot",
    ZfsHold => "zfs.hold",
    ZfsCreate => "zfs.create",
    ZfsSet => "zfs.set",
    ZfsInherit => "zfs.inherit",
    ZfsShare => "zfs.share",
    ZfsRollback => "zfs.rollback",
    ZfsDestroySnapshot => "zfs.destroy_snapshot",
    ZfsReleaseHold => "zfs.release_hold",
    ZfsRelease => "zfs.release",
    ZfsUnshare => "zfs.unshare",
    ZfsUnmount => "zfs.unmount",
    ZfsDestroy => "zfs.destroy",
    ZfsDestroyKeys => "zfs.destroy_keys",
    ZfsRename => "zfs.rename",
    ZfsRenameKeys => "zfs.rename_keys",
    // §11.7
    BtrfsFilesystems => "btrfs.filesystems",
    BtrfsUsage => "btrfs.usage",
    BtrfsSubvolumes => "btrfs.subvolumes",
    BtrfsSubvolumeShow => "btrfs.subvolume_show",
    BtrfsSnapshot => "btrfs.snapshot",
    BtrfsSnapshots => "btrfs.snapshots",
    BtrfsSubvolumeCreate => "btrfs.subvolume_create",
    BtrfsDestroyPreflight => "btrfs.destroy_preflight",
    BtrfsSubvolumeDelete => "btrfs.subvolume_delete",
    BtrfsSnapshotDelete => "btrfs.snapshot_delete",
    // §11.8
    ProcMounts => "proc.mounts",
    ProcMountHolders => "proc.mount_holders",
    NfsdClients => "nfsd.clients",
    NfsdUnlockFilesystem => "nfsd.unlock_filesystem",
    // §11.9
    DockerPs => "docker.ps",
    DockerContainerInspect => "docker.container_inspect",
    DockerContainerDetail => "docker.container_detail",
    DockerImageInspect => "docker.image_inspect",
    DockerLogs => "docker.logs",
    DockerExec => "docker.exec",
    DockerImagePrune => "docker.image_prune",
    DockerImageLs => "docker.image_ls",
    DockerDf => "docker.df",
    DockerNetworks => "docker.networks",
    DockerVolumes => "docker.volumes",
    DockerContainerLabels => "docker.container_labels",
    DockerNetworkRemove => "docker.network_remove",
    DockerVolumeLs => "docker.volume_ls",
    DockerVolumeRemove => "docker.volume_remove",
    DockerContainerRemove => "docker.container_remove",
    DockerCopyIn => "docker.copy_in",
    // §11.10
    ComposeDiscover => "compose.discover",
    ComposeLocate => "compose.locate",
    ComposeConfig => "compose.config",
    ComposeRun => "compose.run",
    ComposeBuild => "compose.build",
    ComposeOneshot => "compose.oneshot",
    ComposeJobStart => "compose.job_start",
    ComposePs => "compose.ps",
    ComposeBaseline => "compose.baseline",
    ComposeBaselineAdd => "compose.baseline_add",
    ComposeBaselineSet => "compose.baseline_set",
    ComposeBaselineRemove => "compose.baseline_remove",
    ComposeBaselineForget => "compose.baseline_forget",
    ComposeDrift => "compose.drift",
    ComposeNetworks => "compose.networks",
    // §11.12
    SanoidGet => "sanoid.get",
    SanoidSet => "sanoid.set",
    SanoidRemove => "sanoid.remove",
    // §11.13
    HostRefScan => "host.ref_scan",
    // Storage identity: how a path is stored, read without policy.
    StorageIdentify => "storage.identify",
    // Live CPU, memory and GPU use.
    SystemStats => "system.stats",
    // §11.15
    KubeList => "kube.list",
    KubePod => "kube.pod",
    KubeLogs => "kube.logs",
    KubeStats => "kube.stats",
    KubeDiff => "kube.diff",
    KubeApply => "kube.apply",
    KubeRemove => "kube.remove",
    KubeScale => "kube.scale",
    KubeExec => "kube.exec",
    KubeCopyIn => "kube.copy_in",
    KubeImage => "kube.image",
    KubePull => "kube.pull",
    KubeImageLoad => "kube.image_load",
    KubeJobStart => "kube.job_start",
    KubeJobList => "kube.job_list",
    KubeJobRemove => "kube.job_remove",
    KubeSecretList => "kube.secret_list",
    KubeSecretSet => "kube.secret_set",
    KubeCreate => "kube.create",
    KubeSecretGenerate => "kube.secret_generate",
    KubeSecretCopy => "kube.secret_copy",
    KubeSecretDelete => "kube.secret_delete",
}

impl Method {
    /// Whether the op can change the node: write, remove, rename, create,
    /// snapshot, destroy, run a command or a compose verb (§11). A read-only
    /// op only reports. `lock.session` is read-only here: the locks it takes
    /// live only as long as its connection, and nothing on the node outlives
    /// it.
    ///
    /// The match is exhaustive, with no wildcard arm, so a new op cannot be
    /// added without deciding which it is.
    pub const fn is_mutating(self) -> bool {
        match self {
            Method::MetaHello
            | Method::MetaPolicyGet
            | Method::HelperUpdateStatus
            | Method::LockSession
            | Method::LockStatus
            | Method::PathResolve
            | Method::PathStat
            | Method::DirList
            | Method::FileRead
            | Method::SecretEnvKeys
            | Method::SecretList
            | Method::SecretScrub
            | Method::ZfsPools
            | Method::ZfsList
            | Method::ZfsSnapshots
            | Method::ZfsHolds
            | Method::ZfsDiff
            | Method::ZfsGet
            | Method::ZfsResolvePath
            | Method::ZfsDestroyKeys
            | Method::ZfsRenameKeys
            | Method::BtrfsFilesystems
            | Method::BtrfsUsage
            | Method::BtrfsSubvolumes
            | Method::BtrfsSubvolumeShow
            | Method::BtrfsSnapshots
            | Method::BtrfsDestroyPreflight
            | Method::ProcMounts
            | Method::ProcMountHolders
            | Method::NfsdClients
            | Method::DockerPs
            | Method::DockerContainerInspect
            | Method::DockerContainerDetail
            | Method::DockerImageInspect
            | Method::DockerLogs
            | Method::DockerImageLs
            | Method::DockerDf
            | Method::DockerNetworks
            | Method::DockerVolumeLs
            | Method::DockerVolumes
            | Method::DockerContainerLabels
            | Method::ComposeDiscover
            | Method::ComposeLocate
            | Method::ComposeConfig
            | Method::SanoidGet
            | Method::ComposePs
            | Method::ComposeBaseline
            | Method::ComposeDrift
            | Method::HostRefScan
            | Method::StorageIdentify
            | Method::SystemStats
            | Method::KubeList
            | Method::KubePod
            | Method::KubeLogs
            | Method::KubeStats
            | Method::KubeDiff
            | Method::KubeImage
            | Method::KubeJobList
            | Method::KubeSecretList
            | Method::ComposeNetworks => false,
            Method::KubeApply
            | Method::KubeRemove
            | Method::KubeScale
            | Method::KubeExec
            | Method::KubeCopyIn
            | Method::KubePull
            | Method::KubeImageLoad
            | Method::KubeJobStart
            | Method::KubeJobRemove
            | Method::KubeSecretSet
            | Method::KubeCreate
            | Method::KubeSecretGenerate
            | Method::KubeSecretCopy
            | Method::KubeSecretDelete
            | Method::PolicySync
            | Method::HelperUpdate
            | Method::DirCreate
            | Method::DirRemove
            | Method::DirRemoveTree
            | Method::DirRename
            | Method::FileWrite
            | Method::FileAttrs
            | Method::FileRemove
            | Method::FileRename
            | Method::SecretSet
            | Method::SecretEnvSet
            | Method::SecretGenerate
            | Method::SecretCopy
            | Method::SecretDelete
            | Method::SecretDirEnsure
            | Method::ZfsSnapshot
            | Method::ZfsHold
            | Method::ZfsCreate
            | Method::ZfsSet
            | Method::ZfsInherit
            | Method::ZfsShare
            | Method::ZfsRollback
            | Method::ZfsDestroySnapshot
            | Method::ZfsReleaseHold
            | Method::ZfsRelease
            | Method::ZfsUnshare
            | Method::ZfsUnmount
            | Method::ZfsDestroy
            | Method::ZfsRename
            | Method::BtrfsSnapshot
            | Method::BtrfsSubvolumeCreate
            | Method::BtrfsSubvolumeDelete
            | Method::BtrfsSnapshotDelete
            | Method::NfsdUnlockFilesystem
            | Method::DockerExec
            | Method::DockerImagePrune
            | Method::DockerNetworkRemove
            | Method::DockerVolumeRemove
            | Method::DockerContainerRemove
            | Method::DockerCopyIn
            | Method::SanoidSet
            | Method::SanoidRemove
            | Method::ComposeRun
            | Method::ComposeBuild
            | Method::ComposeOneshot
            | Method::ComposeJobStart
            | Method::ComposeBaselineAdd
            | Method::ComposeBaselineSet
            | Method::ComposeBaselineRemove
            | Method::ComposeBaselineForget => true,
        }
    }

    /// Whether the op's params carry the caller's `role`
    /// ([`super::role::Role`]): every op that judges or touches content,
    /// and the `zfs.*` / `btrfs.*` mutations. Its params then refuse a
    /// request without one.
    ///
    /// The match is exhaustive, with no wildcard arm, so a new op cannot be
    /// added without deciding which it is. A unit test checks it against
    /// the params schemas.
    pub const fn takes_role(self) -> bool {
        match self {
            Method::PathResolve
            | Method::PathStat
            | Method::DirList
            | Method::DirCreate
            | Method::DirRemove
            | Method::DirRemoveTree
            | Method::DirRename
            | Method::FileRead
            | Method::FileWrite
            | Method::FileAttrs
            | Method::FileRemove
            | Method::FileRename
            | Method::SecretSet
            | Method::SecretEnvKeys
            | Method::SecretEnvSet
            | Method::SecretGenerate
            | Method::SecretCopy
            | Method::SecretList
            | Method::SecretDelete
            | Method::SecretScrub
            | Method::ZfsDiff
            | Method::ZfsResolvePath
            | Method::ZfsSnapshot
            | Method::ZfsHold
            | Method::ZfsCreate
            | Method::ZfsSet
            | Method::ZfsInherit
            | Method::ZfsShare
            | Method::ZfsRollback
            | Method::ZfsDestroySnapshot
            | Method::ZfsReleaseHold
            | Method::ZfsRelease
            | Method::ZfsUnshare
            | Method::ZfsUnmount
            | Method::ZfsDestroy
            | Method::ZfsDestroyKeys
            | Method::ZfsRename
            | Method::ZfsRenameKeys
            | Method::BtrfsUsage
            | Method::BtrfsSubvolumes
            | Method::BtrfsSubvolumeShow
            | Method::BtrfsSnapshot
            | Method::BtrfsSnapshots
            | Method::BtrfsSubvolumeCreate
            | Method::BtrfsDestroyPreflight
            | Method::BtrfsSubvolumeDelete
            | Method::BtrfsSnapshotDelete
            | Method::ProcMountHolders
            | Method::NfsdUnlockFilesystem
            | Method::DockerContainerInspect
            | Method::DockerContainerDetail
            | Method::DockerLogs
            | Method::DockerExec
            | Method::DockerNetworks
            | Method::DockerVolumeLs
            | Method::DockerVolumes
            | Method::DockerContainerLabels
            | Method::DockerNetworkRemove
            | Method::DockerVolumeRemove
            | Method::DockerContainerRemove
            | Method::DockerCopyIn
            | Method::ComposeConfig
            | Method::ComposeRun
            | Method::ComposeBuild
            | Method::ComposeOneshot
            | Method::ComposeJobStart
            | Method::ComposePs
            | Method::ComposeBaseline
            | Method::ComposeBaselineAdd
            | Method::ComposeBaselineSet
            | Method::ComposeBaselineRemove
            | Method::ComposeBaselineForget
            | Method::ComposeDrift
            | Method::SecretDirEnsure
            | Method::HostRefScan
            | Method::SystemStats
            | Method::KubeList
            | Method::KubePod
            | Method::KubeLogs
            | Method::KubeStats
            | Method::KubeDiff
            | Method::KubeApply
            | Method::KubeRemove
            | Method::KubeScale
            | Method::KubeExec
            | Method::KubeCopyIn
            | Method::KubePull
            | Method::KubeImageLoad
            | Method::KubeJobStart
            | Method::KubeJobList
            | Method::KubeJobRemove
            | Method::KubeSecretList
            | Method::KubeSecretSet
            | Method::KubeCreate
            | Method::KubeSecretGenerate
            | Method::KubeSecretCopy
            | Method::KubeSecretDelete
            | Method::ComposeNetworks => true,
            Method::MetaHello
            | Method::MetaPolicyGet
            | Method::PolicySync
            | Method::HelperUpdate
            | Method::HelperUpdateStatus
            | Method::LockSession
            | Method::LockStatus
            | Method::ZfsPools
            | Method::ZfsList
            | Method::ZfsSnapshots
            | Method::ZfsHolds
            | Method::ZfsGet
            | Method::BtrfsFilesystems
            | Method::ProcMounts
            | Method::NfsdClients
            | Method::DockerPs
            | Method::KubeImage
            | Method::DockerImageInspect
            | Method::DockerImagePrune
            | Method::DockerImageLs
            | Method::DockerDf
            | Method::ComposeDiscover
            | Method::ComposeLocate
            | Method::SanoidGet
            | Method::SanoidSet
            | Method::SanoidRemove
            // Identity facts only, judged by nothing: see `storage_ops`.
            | Method::StorageIdentify => false,
        }
    }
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

    /// Spot checks of the read-only / mutating split, one per family.
    #[test]
    fn mutating_ops_are_classified() {
        for m in [
            Method::MetaHello,
            Method::HelperUpdateStatus,
            Method::LockSession,
            Method::PathStat,
            Method::FileRead,
            Method::ZfsList,
            Method::ZfsDiff,
            Method::ZfsDestroyKeys,
            Method::BtrfsUsage,
            Method::NfsdClients,
            Method::DockerPs,
            Method::DockerContainerDetail,
            Method::ComposeConfig,
            Method::StorageIdentify,
            Method::SystemStats,
        ] {
            assert!(!m.is_mutating(), "{m} is read-only");
        }
        for m in [
            Method::PolicySync,
            Method::HelperUpdate,
            Method::FileWrite,
            Method::FileAttrs,
            Method::DirRemoveTree,
            Method::SecretSet,
            Method::SecretGenerate,
            Method::SecretCopy,
            Method::SecretDelete,
            Method::ZfsSnapshot,
            Method::ZfsHold,
            Method::ZfsReleaseHold,
            Method::ZfsDestroy,
            Method::BtrfsSnapshot,
            Method::NfsdUnlockFilesystem,
            Method::DockerExec,
            Method::DockerImagePrune,
            Method::DockerContainerRemove,
            Method::DockerCopyIn,
            Method::KubeCopyIn,
            Method::ComposeRun,
            Method::ComposeBuild,
            Method::ComposeOneshot,
            Method::ComposeJobStart,
        ] {
            assert!(m.is_mutating(), "{m} mutates");
        }
    }

    /// Notification names are not ops: they must never resolve to a handler.
    #[test]
    fn stream_notifications_are_not_methods() {
        assert_eq!(Method::from_wire("stream.data"), None);
        assert_eq!(Method::from_wire("stream.end"), None);
    }
}
