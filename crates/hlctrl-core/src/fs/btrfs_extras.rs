//! Read-only btrfs enumeration: the structured result types of
//! `BtrfsManager`'s `filesystem_show`, `filesystem_usage`, `list_subvolumes`
//! and `subvolume_show` (the `BtrfsExtras` impl in `crate::fs::btrfs`), and
//! their conversions from the node helper's results.
//!
//! The node helper (`hlctrl-priv`) runs `btrfs` and parses its output
//! (`btrfs.filesystems`, `btrfs.usage`, `btrfs.subvolumes`,
//! `btrfs.subvolume_show`, §11.7 of `docs/decisions/node-privileged-helper.md`);
//! the controller never sees btrfs text. This module maps the typed results
//! onto the shapes the storage report has always used.
//!
//! ## Capability honesty
//!
//! btrfs genuinely cannot do everything ZFS can, and the honest thing is to
//! say so rather than fake parity:
//!
//! - **No per-subvolume space accounting without qgroups.** Qgroups are
//!   normally left disabled because tracking them has a real, standing
//!   performance cost, and this design deliberately does not pay it just to
//!   answer a read. [`SubvolumeListEntry::used`] and
//!   [`SubvolumeListEntry::avail`] are therefore always `None` — never a
//!   guessed or zeroed value — and the helper offers no op that enables
//!   quotas. `btrfs filesystem usage` (→ [`FilesystemUsage`]) is a different,
//!   always-available thing: whole-filesystem space accounting, not
//!   per-subvolume.
//! - **No user properties, no holds, no dry-run destroy.** btrfs has no
//!   counterpart to those `ZfsExtras` capabilities at all, so none of the
//!   types here pretend to have one — there is no stub method that would
//!   just return `NotSupported`.
//! - **`Parent UUID` in [`SubvolumeInfo`] is not a ZFS clone origin.** A
//!   btrfs snapshot and an ordinary subvolume are the same kind of object;
//!   `Parent UUID` names the source subvolume's UUID at snapshot time, not a
//!   "cloned from that dataset" relationship. See the field's own doc.

use hlctrl_priv::proto::btrfs_ops::{
    BtrfsDevice, BtrfsFilesystem, BtrfsSubvolume, BtrfsSubvolumeInfo, BtrfsUsageResult,
};

// ---------------------------------------------------------------------------
// filesystem_show — `btrfs.filesystems`
// ---------------------------------------------------------------------------

/// One device backing a [`BtrfsFilesystemEntry`], in exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BtrfsDeviceEntry {
    pub devid: u64,
    pub size: u64,
    pub used: u64,
    pub path: String,
    /// btrfs marked the device `MISSING`: it is not present.
    pub missing: bool,
}

impl From<BtrfsDevice> for BtrfsDeviceEntry {
    fn from(d: BtrfsDevice) -> Self {
        Self {
            devid: d.devid,
            size: d.size,
            used: d.used,
            path: d.path,
            missing: d.missing,
        }
    }
}

/// One btrfs filesystem the node knows about.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BtrfsFilesystemEntry {
    /// `None` when the filesystem has no label (`Label: none`).
    pub label: Option<String>,
    pub uuid: String,
    /// `None` when btrfs did not report the device count as a plain integer.
    ///
    /// Deliberately **not** a plain `u64` defaulting to `0`: an unknown value
    /// must stay distinguishable from a real zero, or it flows out through
    /// `hlctrl storage` and `homelab_dataset_list` as a filesystem with no
    /// devices.
    pub total_devices: Option<u64>,
    /// `None` when the `FS bytes used` value was not reported — see
    /// [`total_devices`](Self::total_devices).
    pub fs_bytes_used: Option<u64>,
    pub devices: Vec<BtrfsDeviceEntry>,
}

impl From<BtrfsFilesystem> for BtrfsFilesystemEntry {
    fn from(fs: BtrfsFilesystem) -> Self {
        Self {
            label: fs.label,
            uuid: fs.uuid,
            total_devices: fs.total_devices,
            fs_bytes_used: fs.bytes_used,
            devices: fs.devices.into_iter().map(Into::into).collect(),
        }
    }
}

impl BtrfsFilesystemEntry {
    /// Sum of every device's `size` — the closest thing to a filesystem
    /// "size" `btrfs filesystem show` offers — or `None` when that sum is
    /// provably incomplete.
    ///
    /// Deliberately **not** a bare `devices.iter().map(|d| d.size).sum()`.
    /// Summing a short list is not the same as summing a genuinely empty
    /// list: the first is an unknown, the second is a real zero, and `0`
    /// published for both is a fabricated fact on the `hlctrl storage` /
    /// `homelab_dataset_list` wire.
    ///
    /// The sum is `None` when any of these hold, and `Some` otherwise:
    ///
    /// - the `Total devices N` count disagrees with how many device rows
    ///   arrived, so a device is missing from the output;
    /// - there is no device row *and* no device count, so there is no
    ///   evidence the device list was ever read (no btrfs filesystem has zero
    ///   devices);
    /// - the addition overflows `u64`.
    ///
    /// A filesystem that genuinely reports `Total devices 0` and no device
    /// rows still yields `Some(0)`, because that zero was read, not assumed.
    /// (A device row the helper cannot read fails the whole op: it never
    /// reaches the controller as a shorter list.)
    pub fn device_size_total(&self) -> Option<u64> {
        if let Some(declared) = self.total_devices
            && declared != self.devices.len() as u64
        {
            return None;
        }
        if self.devices.is_empty() && self.total_devices.is_none() {
            return None;
        }
        self.devices
            .iter()
            .try_fold(0u64, |acc, d| acc.checked_add(d.size))
    }
}

/// Every btrfs filesystem the node knows about.
///
/// `btrfs.filesystems` takes no path argument — it is a whole-node
/// enumeration, not scoped to any single guarded target — so there is
/// nothing here for the path guard to evaluate against.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FilesystemShow {
    pub filesystems: Vec<BtrfsFilesystemEntry>,
}

impl From<Vec<BtrfsFilesystem>> for FilesystemShow {
    fn from(filesystems: Vec<BtrfsFilesystem>) -> Self {
        Self {
            filesystems: filesystems.into_iter().map(Into::into).collect(),
        }
    }
}

// ---------------------------------------------------------------------------
// filesystem_usage — `btrfs.usage`
// ---------------------------------------------------------------------------

/// Whole-filesystem space accounting from `btrfs filesystem usage --raw`'s
/// `Overall:` section, for the filesystem mounted at a path.
///
/// This is filesystem-level usage, a different thing from per-subvolume
/// usage — see the module docs and [`SubvolumeListEntry::used`]. Every field
/// is `None` when btrfs did not report it, never a guessed value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilesystemUsage {
    pub device_size: Option<u64>,
    pub used: Option<u64>,
    pub free_estimated: Option<u64>,
}

impl From<BtrfsUsageResult> for FilesystemUsage {
    fn from(u: BtrfsUsageResult) -> Self {
        Self {
            device_size: u.device_size,
            used: u.used,
            free_estimated: u.free_estimated,
        }
    }
}

// ---------------------------------------------------------------------------
// list_subvolumes — `btrfs.subvolumes`
// ---------------------------------------------------------------------------

/// One subvolume below a mount.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubvolumeListEntry {
    pub id: u64,
    pub generation: u64,
    pub top_level: u64,
    /// Path relative to the mount the listing was asked for, at any depth
    /// (`app`, `app/.snapshots/pre-x-20260101T000000`). Every byte is the
    /// subvolume's name: nothing is trimmed.
    pub path: String,
    /// Per-subvolume space used. btrfs cannot report this without qgroups,
    /// which this design does not enable for a read (see module docs) — so
    /// this is always `None`, never a guessed or zeroed value.
    pub used: Option<u64>,
    /// Per-subvolume space available. Same caveat as [`used`](Self::used).
    pub avail: Option<u64>,
}

impl From<BtrfsSubvolume> for SubvolumeListEntry {
    fn from(s: BtrfsSubvolume) -> Self {
        Self {
            id: s.id,
            generation: s.generation,
            top_level: s.top_level,
            path: s.rel_path,
            used: None,
            avail: None,
        }
    }
}

/// The result of listing subvolumes under one mount.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubvolumeList {
    pub entries: Vec<SubvolumeListEntry>,
    /// How many entries a path policy hid from this listing — the node's
    /// (the helper drops rows its policy does not allow) plus the
    /// controller guard's.
    ///
    /// Per `Operation::Enumerate` semantics a denied entry is dropped and
    /// counted, never surfaced as an error for the whole listing — this is
    /// that count, with no indication of which entries they were.
    pub hidden: usize,
}

// ---------------------------------------------------------------------------
// subvolume_show — `btrfs.subvolume_show`
// ---------------------------------------------------------------------------

/// The key/value block of `btrfs subvolume show <path>`.
///
/// Every field is `Option`: a value btrfs did not give, or gave as its own
/// "not applicable" marker `-`, is `None` rather than a guessed value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubvolumeInfo {
    pub name: Option<String>,
    pub uuid: Option<String>,
    /// The `Parent UUID` field, verbatim.
    ///
    /// **Not a ZFS clone origin.** In ZFS, a clone's origin points at a
    /// *different kind of object* (a snapshot) that the clone depends on
    /// existing. In btrfs a snapshot and an ordinary subvolume are the same
    /// kind of object — a snapshot IS a subvolume — so `Parent UUID` just
    /// records the source subvolume's UUID as of snapshot time. It is `None`
    /// for a subvolume that is not a snapshot of anything, and it does not
    /// establish the destroy-order dependency that a ZFS clone origin does.
    pub parent_uuid: Option<String>,
    pub received_uuid: Option<String>,
    pub creation_time: Option<String>,
    pub subvolume_id: Option<u64>,
    pub generation: Option<u64>,
    pub parent_id: Option<u64>,
    pub top_level_id: Option<u64>,
    pub flags: Option<String>,
}

impl From<BtrfsSubvolumeInfo> for SubvolumeInfo {
    fn from(i: BtrfsSubvolumeInfo) -> Self {
        Self {
            name: i.name,
            uuid: Some(i.uuid),
            parent_uuid: i.parent_uuid,
            received_uuid: i.received_uuid,
            creation_time: i.creation_time,
            subvolume_id: i.subvolume_id,
            generation: i.generation,
            parent_id: i.parent_id,
            top_level_id: i.top_level_id,
            flags: i.flags,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(devid: u64, size: u64) -> BtrfsDeviceEntry {
        BtrfsDeviceEntry {
            devid,
            size,
            used: 0,
            path: format!("/dev/sd{devid}"),
            missing: false,
        }
    }

    fn fs(total_devices: Option<u64>, devices: Vec<BtrfsDeviceEntry>) -> BtrfsFilesystemEntry {
        BtrfsFilesystemEntry {
            label: None,
            uuid: "u".into(),
            total_devices,
            fs_bytes_used: Some(1),
            devices,
        }
    }

    // --- device_size_total ---

    /// A complete device list yields the real sum, so `None` genuinely means
    /// "could not read it".
    #[test]
    fn device_size_total_sums_a_complete_device_list() {
        let f = fs(
            Some(2),
            vec![dev(1, 10_737_418_240), dev(2, 10_737_418_240)],
        );
        assert_eq!(f.device_size_total(), Some(21_474_836_480));
    }

    /// A genuine zero stays expressible: `Total devices 0` with no device
    /// rows is a measured empty list, not an unknown.
    #[test]
    fn device_size_total_is_some_zero_for_a_genuinely_empty_device_list() {
        assert_eq!(fs(Some(0), vec![]).device_size_total(), Some(0));
    }

    /// A count that disagrees with the rows present: the output is short a
    /// device, so the sum over what arrived is not the filesystem's total.
    #[test]
    fn device_size_total_is_none_when_the_declared_count_disagrees() {
        assert_eq!(fs(Some(3), vec![dev(1, 2048)]).device_size_total(), None);
    }

    /// No count to cross-check against, but rows arrived: the sum stands.
    #[test]
    fn device_size_total_stands_when_only_the_count_is_unknown() {
        assert_eq!(fs(None, vec![dev(1, 2048)]).device_size_total(), Some(2048));
    }

    /// No count and no rows: nothing about the device list was read, and a
    /// zero nobody read must not be published as a device size.
    #[test]
    fn device_size_total_is_none_when_nothing_about_the_devices_was_read() {
        assert_eq!(fs(None, vec![]).device_size_total(), None);
    }

    /// An unrepresentable total is just another unknown, never a panic.
    #[test]
    fn device_size_total_is_none_on_overflow() {
        let f = fs(Some(2), vec![dev(1, u64::MAX), dev(2, u64::MAX)]);
        assert_eq!(f.device_size_total(), None);
    }

    // --- conversions from the helper's results ---

    #[test]
    fn a_helper_filesystem_maps_field_for_field() {
        let show = FilesystemShow::from(vec![BtrfsFilesystem {
            label: Some("pool".into()),
            uuid: "uuid-1".into(),
            total_devices: Some(2),
            bytes_used: Some(100),
            devices: vec![
                BtrfsDevice {
                    devid: 1,
                    size: 200,
                    used: 100,
                    path: "/dev/sda".into(),
                    missing: false,
                },
                BtrfsDevice {
                    devid: 2,
                    size: 0,
                    used: 0,
                    path: "/dev/sdb".into(),
                    missing: true,
                },
            ],
        }]);
        let f = &show.filesystems[0];
        assert_eq!(f.label.as_deref(), Some("pool"));
        assert_eq!(f.uuid, "uuid-1");
        assert_eq!(f.total_devices, Some(2));
        assert_eq!(f.fs_bytes_used, Some(100));
        assert_eq!(f.devices[0].path, "/dev/sda");
        assert!(!f.devices[0].missing);
        assert!(f.devices[1].missing);
        assert_eq!(f.device_size_total(), Some(200));
    }

    /// An absent count stays `None` through the conversion — never zero.
    #[test]
    fn an_unreported_count_stays_unknown() {
        let f = BtrfsFilesystemEntry::from(BtrfsFilesystem {
            label: None,
            uuid: "u".into(),
            total_devices: None,
            bytes_used: None,
            devices: vec![],
        });
        assert_eq!(f.total_devices, None);
        assert_eq!(f.fs_bytes_used, None);
        assert_eq!(f.device_size_total(), None);
    }

    /// A subvolume path is the last field and runs to end-of-line on the
    /// node; a trailing space belongs to the name and survives the mapping.
    #[test]
    fn a_subvolume_keeps_every_byte_of_its_path_and_has_no_space_accounting() {
        let e = SubvolumeListEntry::from(BtrfsSubvolume {
            id: 258,
            generation: 42,
            top_level: 5,
            rel_path: "my app ".into(),
        });
        assert_eq!(e.path, "my app ");
        assert_eq!((e.id, e.generation, e.top_level), (258, 42, 5));
        assert_eq!(e.used, None);
        assert_eq!(e.avail, None);
    }

    #[test]
    fn subvolume_info_maps_and_never_reads_parent_uuid_as_a_clone_origin() {
        let info = SubvolumeInfo::from(BtrfsSubvolumeInfo {
            uuid: "snap-uuid".into(),
            name: Some("deploy-abc-1".into()),
            parent_uuid: Some("source-subvol-uuid".into()),
            received_uuid: None,
            creation_time: Some("2024-01-01 00:00:00 +0000".into()),
            subvolume_id: Some(300),
            generation: Some(42),
            parent_id: Some(256),
            top_level_id: Some(256),
            flags: Some("readonly".into()),
        });
        assert_eq!(info.uuid.as_deref(), Some("snap-uuid"));
        assert_eq!(info.parent_uuid.as_deref(), Some("source-subvol-uuid"));
        assert_eq!(info.received_uuid, None);
        assert_eq!(info.subvolume_id, Some(300));
        assert_eq!(info.flags.as_deref(), Some("readonly"));
    }

    #[test]
    fn usage_maps_the_overall_fields() {
        let u = FilesystemUsage::from(BtrfsUsageResult {
            device_size: Some(100),
            used: Some(50),
            free_estimated: None,
        });
        assert_eq!(u.device_size, Some(100));
        assert_eq!(u.used, Some(50));
        assert_eq!(u.free_estimated, None);
    }
}
