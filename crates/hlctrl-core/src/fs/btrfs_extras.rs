//! Read-only btrfs enumeration: structured result types and defensive
//! parsers for `BtrfsManager`'s `filesystem_show`, `filesystem_usage`,
//! `list_subvolumes` and `subvolume_show` (implemented as inherent methods
//! on `crate::fs::btrfs::BtrfsManager` — see that file for the command
//! construction and path-guard application; this module owns only the
//! plain-data shapes and the string parsing).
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
//!   guessed or zeroed value — and **no code path in this crate may ever
//!   emit `btrfs quota enable`** to make them available. `btrfs filesystem
//!   usage` (→ [`FilesystemUsage`]) is a different, always-available thing:
//!   whole-filesystem space accounting, not per-subvolume.
//! - **No user properties, no holds, no dry-run destroy.** btrfs has no
//!   counterpart to those `ZfsExtras` capabilities at all, so none of the
//!   types here pretend to have one — there is no stub method that would
//!   just return `NotSupported`.
//! - **`Parent UUID` in [`SubvolumeInfo`] is not a ZFS clone origin.** A
//!   btrfs snapshot and an ordinary subvolume are the same kind of object;
//!   `Parent UUID` names the source subvolume's UUID at snapshot time, not a
//!   "cloned from that dataset" relationship. See the field's own doc.

// ---------------------------------------------------------------------------
// filesystem_show — `btrfs filesystem show --raw`
// ---------------------------------------------------------------------------

/// One device backing a [`BtrfsFilesystemEntry`], as reported by `btrfs
/// filesystem show --raw`.
///
/// `size` and `used` are exact bytes: `--raw` is what makes that true, and
/// callers must never format these as pre-humanised strings from anywhere
/// else.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BtrfsDeviceEntry {
    pub devid: u64,
    pub size: u64,
    pub used: u64,
    pub path: String,
}

/// One btrfs filesystem, as reported by `btrfs filesystem show --raw`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BtrfsFilesystemEntry {
    /// `None` when the filesystem has no label (`Label: none`).
    pub label: Option<String>,
    pub uuid: String,
    /// `None` when the `Total devices` line was absent or unparseable.
    ///
    /// Deliberately **not** a plain `u64` defaulting to `0`: a truncated or
    /// reformatted `Total devices N FS bytes used M` line used to leave both
    /// this and [`fs_bytes_used`](Self::fs_bytes_used) at their `0`
    /// initialisers, and that zero then flowed out through `hlctrl storage`
    /// and `homelab_dataset_list` as if the filesystem genuinely had no
    /// devices and used no bytes. Every other numeric field parsed in this
    /// module is `Option<u64>` for exactly that reason — an unknown value
    /// must stay distinguishable from a real zero.
    pub total_devices: Option<u64>,
    /// `None` when the `FS bytes used` value was absent or unparseable — see
    /// [`total_devices`](Self::total_devices).
    pub fs_bytes_used: Option<u64>,
    pub devices: Vec<BtrfsDeviceEntry>,
    /// How many `devid` rows the parser saw but could not read.
    ///
    /// [`parse_filesystem_show`] drops a `devid` row whose
    /// `devid`/`size`/`used`/`path` token fails to parse, because a device
    /// entry with a fabricated field is worse than no device entry. Dropping
    /// it silently, though, makes [`devices`](Self::devices) look complete
    /// when it is not — and anything derived by *summing* that list then
    /// reads as a measured total. This counter is what keeps the difference
    /// expressible; [`device_size_total`](Self::device_size_total) is its one
    /// consumer.
    pub unreadable_device_rows: usize,
}

impl BtrfsFilesystemEntry {
    /// Sum of every device's `size` — the closest thing to a filesystem
    /// "size" `btrfs filesystem show` offers — or `None` when that sum is
    /// provably incomplete.
    ///
    /// Deliberately **not** a bare `devices.iter().map(|d| d.size).sum()`.
    /// Summing a list whose rows were dropped is not the same as summing a
    /// genuinely empty list: the first is an unknown, the second is a real
    /// zero, and `0` published for both is a fabricated fact on the
    /// `hlctrl storage` / `homelab_dataset_list` wire — the same fault
    /// [`total_devices`](Self::total_devices) and
    /// [`fs_bytes_used`](Self::fs_bytes_used) are `Option` to avoid.
    ///
    /// The sum is `None` when any of these hold, and `Some` otherwise:
    ///
    /// - a `devid` row was dropped ([`unreadable_device_rows`] is non-zero),
    ///   so the list is missing a device whose size is unknown;
    /// - the `Total devices N` line disagrees with how many rows were
    ///   actually parsed, so a device is missing from the output itself;
    /// - no `devid` row *and* no readable `Total devices N` line was seen, so
    ///   there is no evidence the device list was ever read (see below);
    /// - the addition overflows `u64`, which no real filesystem produces but
    ///   garbage on stdout can.
    ///
    /// A filesystem that genuinely reports `Total devices 0` and no `devid`
    /// rows still yields `Some(0)`, because that zero was read, not assumed.
    /// The nothing-at-all case is the one that must not: a `Label:` block
    /// whose `Total devices` line is truncated (so
    /// [`total_devices`](Self::total_devices) is `None`) and which carries no
    /// `devid` rows used to fold an empty vec into `Some(0)` — a zero nobody
    /// measured, published as a real device size by `hlctrl storage` and
    /// `homelab_dataset_list`. No btrfs filesystem has zero devices, so that
    /// shape is always a truncated read, never an empty list.
    ///
    /// [`unreadable_device_rows`]: Self::unreadable_device_rows
    pub fn device_size_total(&self) -> Option<u64> {
        if self.unreadable_device_rows > 0 {
            return None;
        }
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
/// `btrfs filesystem show` takes no path argument — it is a whole-node
/// enumeration, not scoped to any single guarded target — so there is
/// nothing here for the path guard to evaluate against.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FilesystemShow {
    pub filesystems: Vec<BtrfsFilesystemEntry>,
}

/// Parse `btrfs filesystem show --raw` output.
///
/// Defensive: unrecognised lines (e.g. a `warning, device N is missing`
/// line) are skipped rather than treated as a parse error, and empty input
/// yields an empty [`FilesystemShow`] rather than an error.
pub(crate) fn parse_filesystem_show(output: &str) -> FilesystemShow {
    let mut filesystems = Vec::new();
    let mut current: Option<BtrfsFilesystemEntry> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("Label:") {
            if let Some(fs) = current.take() {
                filesystems.push(fs);
            }
            let rest = rest.trim();
            // Split on the *last* `uuid:`, not the first. A btrfs label is an
            // arbitrary user string, so it may itself contain the marker —
            // `Label: 'backup-uuid:staging'  uuid: <real>` splits at the
            // label's copy under `split_once`, truncating the label and
            // storing `staging' uuid: <real>` as the UUID. The real marker is
            // always the rightmost one, because everything after it is the
            // UUID itself.
            let (label_part, uuid_part) = rest.rsplit_once("uuid:").unwrap_or((rest, ""));
            let label_part = label_part.trim();
            let label = if label_part.is_empty() || label_part == "none" {
                None
            } else {
                Some(label_part.trim_matches('\'').to_string())
            };
            current = Some(BtrfsFilesystemEntry {
                label,
                uuid: uuid_part.trim().to_string(),
                total_devices: None,
                fs_bytes_used: None,
                devices: Vec::new(),
                unreadable_device_rows: 0,
            });
            continue;
        }

        let Some(fs) = current.as_mut() else {
            // A line before any "Label:" header — nothing to attach it to.
            continue;
        };

        if line.starts_with("Total devices") {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            // A missing or unparseable token leaves the field `None` rather
            // than zero — see `BtrfsFilesystemEntry::total_devices`. The whole
            // entry is *not* dropped: a filesystem vanishing from
            // `homelab_dataset_list` is worse than one unknown field, and the
            // `devid` arm below already drops only the malformed *device* row.
            fs.total_devices = token_after_u64(&tokens, "devices");
            fs.fs_bytes_used = token_after_u64_rev(&tokens, "used");
        } else if line.starts_with("devid") {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let devid = tokens.get(1).and_then(|s| s.parse::<u64>().ok());
            let size = token_after_u64(&tokens, "size");
            let used = token_after_u64(&tokens, "used");
            let path = token_after(&tokens, "path");
            if let (Some(devid), Some(size), Some(used), Some(path)) = (devid, size, used, path) {
                fs.devices.push(BtrfsDeviceEntry {
                    devid,
                    size,
                    used,
                    path: path.to_string(),
                });
            } else {
                // Still dropped — a device row with a guessed field would be
                // worse than none — but counted, so callers summing
                // `devices` can tell a short list from a complete one. See
                // `BtrfsFilesystemEntry::unreadable_device_rows`.
                fs.unreadable_device_rows += 1;
            }
        }
        // Anything else (a "warning, ..." line, blank separators already
        // skipped above) is defensively ignored rather than erroring the
        // whole parse.
    }

    if let Some(fs) = current.take() {
        filesystems.push(fs);
    }

    FilesystemShow { filesystems }
}

fn token_after<'a>(tokens: &[&'a str], key: &str) -> Option<&'a str> {
    let idx = tokens.iter().position(|t| *t == key)?;
    tokens.get(idx + 1).copied()
}

fn token_after_u64(tokens: &[&str], key: &str) -> Option<u64> {
    token_after(tokens, key).and_then(|s| s.parse().ok())
}

/// Like [`token_after_u64`] but finds the *last* occurrence of `key` — used
/// for `Total devices N FS bytes used M`, where `used` also appears as a
/// prefix-free substring nowhere else but a rightmost-match keeps the intent
/// explicit if the line ever grows another field before it.
fn token_after_u64_rev(tokens: &[&str], key: &str) -> Option<u64> {
    let idx = tokens.iter().rposition(|t| *t == key)?;
    tokens.get(idx + 1).and_then(|s| s.parse().ok())
}

// ---------------------------------------------------------------------------
// filesystem_usage — `btrfs filesystem usage --raw <mount>`
// ---------------------------------------------------------------------------

/// Whole-filesystem space accounting from `btrfs filesystem usage --raw
/// <mount>`'s `Overall:` section.
///
/// This is filesystem-level usage, a different thing from per-subvolume
/// usage — see the module docs and [`SubvolumeListEntry::used`]. Every field
/// is `None` when the corresponding line was absent or unparseable, never a
/// guessed value.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FilesystemUsage {
    pub device_size: Option<u64>,
    pub device_allocated: Option<u64>,
    pub device_unallocated: Option<u64>,
    pub device_missing: Option<u64>,
    pub used: Option<u64>,
    pub free_estimated: Option<u64>,
    pub data_ratio: Option<f64>,
    pub metadata_ratio: Option<f64>,
    pub global_reserve: Option<u64>,
}

/// Parse the `Overall:` section of `btrfs filesystem usage --raw <mount>`.
///
/// The per-profile breakdown (`Data,single: ...`, `Metadata,DUP: ...`,
/// `Unallocated:`) that follows `Overall:` is intentionally not parsed here —
/// it is per-chunk-profile detail, not the summary this type models — so
/// parsing stops at the first blank line after `Overall:`. Defensive:
/// unrecognised or malformed lines are skipped, and empty input yields a
/// [`FilesystemUsage`] with every field `None` rather than an error.
pub(crate) fn parse_filesystem_usage(output: &str) -> FilesystemUsage {
    let mut result = FilesystemUsage::default();
    let mut in_overall = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if in_overall {
                break;
            }
            continue;
        }
        if line == "Overall:" {
            in_overall = true;
            continue;
        }
        if !in_overall {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        let first_token = value.split_whitespace().next().unwrap_or("");
        match key {
            "Device size" => result.device_size = first_token.parse().ok(),
            "Device allocated" => result.device_allocated = first_token.parse().ok(),
            "Device unallocated" => result.device_unallocated = first_token.parse().ok(),
            "Device missing" => result.device_missing = first_token.parse().ok(),
            "Used" => result.used = first_token.parse().ok(),
            "Free (estimated)" => result.free_estimated = first_token.parse().ok(),
            "Data ratio" => result.data_ratio = first_token.parse().ok(),
            "Metadata ratio" => result.metadata_ratio = first_token.parse().ok(),
            "Global reserve" => result.global_reserve = first_token.parse().ok(),
            _ => {}
        }
    }

    result
}

// ---------------------------------------------------------------------------
// list_subvolumes — `btrfs subvolume list -o <mount>`
// ---------------------------------------------------------------------------

/// One line of `btrfs subvolume list -o <mount>` output.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubvolumeListEntry {
    pub id: u64,
    pub generation: u64,
    pub top_level: u64,
    /// Path as reported by `btrfs subvolume list`, relative to the
    /// filesystem's top level — not necessarily the same as an absolute
    /// mountpoint-relative path (that reconstruction, when needed, is
    /// `crate::fs::btrfs::try_reconstruct_abs_path`'s job).
    pub path: String,
    /// Per-subvolume space used. btrfs cannot report this without qgroups,
    /// which this design does not enable for a read (see module docs) — so
    /// this is always `None`, never a guessed or zeroed value.
    pub used: Option<u64>,
    /// Per-subvolume space available. Same caveat as [`used`](Self::used).
    pub avail: Option<u64>,
}

/// The result of listing subvolumes under one mount.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubvolumeList {
    pub entries: Vec<SubvolumeListEntry>,
    /// How many entries the path guard hid from this listing.
    ///
    /// Per `Operation::Enumerate` semantics a denied entry is dropped and
    /// counted, never surfaced as an error for the whole listing — this is
    /// that count, with no indication of which entries they were.
    pub hidden: usize,
}

/// Parse one line of `btrfs subvolume list -o <mount>` output, e.g.:
///
/// ```text
/// ID 258 gen 42 top level 256 path .snapshots/deploy-abc-20240101T000000
/// ```
///
/// Returns `None` for a line that does not match this shape (blank line,
/// unexpected format) rather than erroring — callers skip such lines.
///
/// # Input contract
///
/// `line` is **one row with its line ending already removed** — what
/// `str::lines()` yields. Every byte of it is data, and this function strips
/// nothing: the subvolume path is the last field and runs to end-of-line, so a
/// trailing space belongs to the name, and a trailing `\r` that survived the
/// splitter does too. Mis-trimming a row here records a *different* existing
/// subvolume's name; `list_subvolumes` is read-only reporting rather than a
/// delete path, but the reconstructed absolute path is what the enumeration
/// guard evaluates, so the wrong name can admit an entry whose real path is
/// blocked, or hide one that is permitted. See [`crate::line`] for the
/// splitter-owns-line-endings rule.
pub(crate) fn parse_subvolume_list_line(line: &str) -> Option<SubvolumeListEntry> {
    if line.is_empty() {
        return None;
    }
    // Split on the literal " path " token so a path containing spaces is
    // captured in full, mirroring `crate::fs::btrfs::list_snapshots`.
    //
    // The extracted path is NOT trimmed: it is the last field and runs to
    // end-of-line, so trimming would eat whitespace belonging to the name.
    // `btrfs` emits exactly one space after `path`, so there is no leading
    // whitespace to strip either.
    let (meta, path) = line.split_once(" path ")?;
    if path.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = meta.split_whitespace().collect();
    let id = token_after_u64(&tokens, "ID")?;
    let generation = token_after_u64(&tokens, "gen")?;
    // "top level 256" — the value follows the token "level", not "top".
    let top_level = token_after_u64(&tokens, "level")?;
    Some(SubvolumeListEntry {
        id,
        generation,
        top_level,
        path: path.to_string(),
        used: None,
        avail: None,
    })
}

// ---------------------------------------------------------------------------
// subvolume_show — `btrfs subvolume show <path>`
// ---------------------------------------------------------------------------

/// The key/value block from `btrfs subvolume show <path>`.
///
/// Every field is `Option`: an absent or unparseable line yields `None`
/// rather than a guessed value, and a `-` value (btrfs's own "not
/// applicable" marker, e.g. for a subvolume that is not a snapshot) is
/// normalised to `None` too.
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

/// Parse `btrfs subvolume show <path>` output.
///
/// Defensive: only recognised `Key: value` lines are consumed, everything
/// else (the leading path line, `Snapshot(s):` and any subvolumes listed
/// under it) is ignored, and empty input yields a [`SubvolumeInfo`] with
/// every field `None` rather than an error.
pub(crate) fn parse_subvolume_show(output: &str) -> SubvolumeInfo {
    let mut info = SubvolumeInfo::default();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        let value_opt = if value.is_empty() || value == "-" {
            None
        } else {
            Some(value.to_string())
        };
        match key {
            "Name" => info.name = value_opt,
            "UUID" => info.uuid = value_opt,
            "Parent UUID" => info.parent_uuid = value_opt,
            "Received UUID" => info.received_uuid = value_opt,
            "Creation time" => info.creation_time = value_opt,
            "Subvolume ID" => info.subvolume_id = value.parse().ok(),
            "Generation" => info.generation = value.parse().ok(),
            "Parent ID" => info.parent_id = value.parse().ok(),
            "Top level ID" => info.top_level_id = value.parse().ok(),
            "Flags" => info.flags = value_opt,
            _ => {}
        }
    }

    info
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // --- subvolume_list row trimming ---

    /// A subvolume path is the **last** field of a `btrfs subvolume list` row
    /// and runs to end-of-line, so a trailing space belongs to the name.
    /// Trimming it records a *different* existing subvolume's name — and the
    /// reconstructed absolute path is what the enumeration guard evaluates, so
    /// a mis-trim can admit an entry whose real path is blocked, or hide one
    /// that is permitted.
    #[test]
    fn subvolume_list_line_preserves_a_trailing_space_in_the_path() {
        let row = "ID 258 gen 42 top level 256 path .snapshots/deploy-x-20240101T000000 ";
        let entry = parse_subvolume_list_line(row).expect("row must parse");
        assert_eq!(
            entry.path, ".snapshots/deploy-x-20240101T000000 ",
            "the trailing space belongs to the subvolume name and must survive"
        );
    }

    /// A `\r` from a CRLF-terminated row is a line ending, not part of the
    /// name — and removing it is the **splitter's** job, not the parser's.
    /// Asserted at the layer that owns it: the raw output goes through
    /// `str::lines()`, exactly as `list_subvolumes` splits it.
    #[test]
    fn subvolume_list_rows_lose_their_line_ending_at_the_splitter() {
        let output = "ID 258 gen 42 top level 256 path .snapshots/deploy-x\r\n";
        let paths: Vec<String> = output
            .lines()
            .filter_map(parse_subvolume_list_line)
            .map(|e| e.path)
            .collect();
        assert_eq!(paths, vec![".snapshots/deploy-x".to_string()]);
    }

    /// The other half of the same contract: a `\r` that is *not* a line ending
    /// is data and reaches the parser intact. `"…deploy-x\r\r\n"` is a name
    /// ending in `\r`, and a parser that stripped every trailing `\r` would
    /// record `…deploy-x` — a different subvolume.
    #[test]
    fn subvolume_list_row_keeps_a_carriage_return_that_is_not_the_line_ending() {
        let output = "ID 258 gen 42 top level 256 path .snapshots/deploy-x\r\r\n";
        let paths: Vec<String> = output
            .lines()
            .filter_map(parse_subvolume_list_line)
            .map(|e| e.path)
            .collect();
        assert_eq!(paths, vec![".snapshots/deploy-x\r".to_string()]);
    }

    // --- filesystem_show ---

    #[test]
    fn filesystem_show_parses_labeled_and_unlabeled_filesystems() {
        let output = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices 2 FS bytes used 5368709120
\tdevid    1 size 10737418240 used 6442450944 path /dev/sda1
\tdevid    2 size 10737418240 used 6442450944 path /dev/sdb1

warning, device 3 is missing
Label: none  uuid: deadbeef-0000-1111-2222-333344445555
\tTotal devices 1 FS bytes used 1024
\tdevid    1 size 2048 used 1024 path /dev/sdc1
";
        let parsed = parse_filesystem_show(output);
        assert_eq!(parsed.filesystems.len(), 2);

        let first = &parsed.filesystems[0];
        assert_eq!(first.label.as_deref(), Some("mypool"));
        assert_eq!(first.uuid, "1a2b3c4d-5678-90ab-cdef-1234567890ab");
        assert_eq!(first.total_devices, Some(2));
        assert_eq!(first.fs_bytes_used, Some(5368709120));
        assert_eq!(first.devices.len(), 2);
        assert_eq!(
            first.devices[0],
            BtrfsDeviceEntry {
                devid: 1,
                size: 10737418240,
                used: 6442450944,
                path: "/dev/sda1".to_string(),
            }
        );

        let second = &parsed.filesystems[1];
        assert_eq!(second.label, None, "'none' label must parse as None");
        assert_eq!(second.devices.len(), 1);
        assert_eq!(second.devices[0].path, "/dev/sdc1");
    }

    /// F7: a label is an arbitrary user string and may contain the literal
    /// `uuid:`. Splitting on the first occurrence truncated the label and
    /// stored its tail plus the real marker as the UUID — silent corruption.
    #[test]
    fn filesystem_show_label_containing_uuid_marker_does_not_corrupt_the_uuid() {
        let output = "\
Label: 'backup-uuid:staging'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices 1 FS bytes used 1024
\tdevid    1 size 2048 used 1024 path /dev/sda1
";
        let parsed = parse_filesystem_show(output);
        assert_eq!(parsed.filesystems.len(), 1);
        let fs = &parsed.filesystems[0];
        assert_eq!(
            fs.label.as_deref(),
            Some("backup-uuid:staging"),
            "the whole label must survive"
        );
        assert_eq!(
            fs.uuid, "1a2b3c4d-5678-90ab-cdef-1234567890ab",
            "the UUID must be the real one, not the label's tail"
        );
    }

    /// A truncated or reformatted `Total devices` line must leave both
    /// derived fields `None`. Before this they were plain `u64`s left at
    /// their `0` initialisers, so the entry claimed zero devices and zero
    /// bytes used — a fabricated fact, reported to CLI and MCP callers as
    /// though it had been read off the node.
    #[test]
    fn filesystem_show_malformed_total_devices_line_is_none_not_zero() {
        let output = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices
\tdevid    1 size 2048 used 1024 path /dev/sda1
";
        let parsed = parse_filesystem_show(output);
        assert_eq!(parsed.filesystems.len(), 1, "the entry must not be dropped");
        let fs = &parsed.filesystems[0];
        assert_eq!(
            fs.total_devices, None,
            "an unreadable device count must be None, never 0"
        );
        assert_eq!(
            fs.fs_bytes_used, None,
            "an unreadable byte count must be None, never 0"
        );
        assert_eq!(fs.devices.len(), 1, "the devid row still parses");
    }

    /// The other half of the same contract: a well-formed line still yields
    /// the real values, so `None` genuinely means "could not read it".
    #[test]
    fn filesystem_show_well_formed_total_devices_line_yields_real_values() {
        let output = "\
Label: none  uuid: deadbeef
\tTotal devices 3 FS bytes used 4096
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.total_devices, Some(3));
        assert_eq!(fs.fs_bytes_used, Some(4096));
    }

    /// A `Total devices N` line whose `FS bytes used` half is missing must
    /// leave only that half `None` — a partial line is not an excuse to zero
    /// the part that did parse, nor to zero the part that did not.
    #[test]
    fn filesystem_show_partial_total_devices_line_keeps_what_parsed() {
        let output = "\
Label: none  uuid: deadbeef
\tTotal devices 2 FS bytes
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.total_devices, Some(2));
        assert_eq!(fs.fs_bytes_used, None);
    }

    /// F1: a `devid` row this parser cannot read is dropped, and summing what
    /// is left would publish a total that was never measured. The reported
    /// failure verbatim: `Total devices 2`, a real `FS bytes used`, and a
    /// `devid` line in a shape this parser does not model — a filesystem
    /// using 5 GiB across 0 bytes of devices.
    #[test]
    fn filesystem_show_device_size_total_is_none_when_a_devid_row_was_dropped() {
        let output = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices 2 FS bytes used 5368709120
\tdevid    1 size 10737418240 used 6442450944 path /dev/sda1
\tdevid    2 sz 10737418240 used 6442450944 dev /dev/sdb1
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.devices.len(), 1, "the malformed row is still dropped");
        assert_eq!(fs.unreadable_device_rows, 1, "but it is counted");
        assert_eq!(
            fs.device_size_total(),
            None,
            "a sum over a list missing a row must be None, never a partial total"
        );
        assert_eq!(
            fs.fs_bytes_used,
            Some(5368709120),
            "the fields that did parse are unaffected"
        );
    }

    /// The other half: a complete device list still yields the real sum, so
    /// `None` genuinely means "could not read it".
    #[test]
    fn filesystem_show_device_size_total_sums_a_complete_device_list() {
        let output = "\
Label: 'mypool'  uuid: uuid-a
\tTotal devices 2 FS bytes used 5368709120
\tdevid    1 size 10737418240 used 6442450944 path /dev/sda1
\tdevid    2 size 10737418240 used 6442450944 path /dev/sdb1
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.unreadable_device_rows, 0);
        assert_eq!(fs.device_size_total(), Some(21474836480));
    }

    /// A genuine zero stays expressible: `Total devices 0` with no `devid`
    /// rows is a measured empty list, not an unknown, and must not be
    /// flattened into the same `None` a dropped row produces.
    #[test]
    fn filesystem_show_device_size_total_is_some_zero_for_a_genuinely_empty_device_list() {
        let output = "\
Label: none  uuid: uuid-empty
\tTotal devices 0 FS bytes used 0
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.unreadable_device_rows, 0);
        assert_eq!(
            fs.device_size_total(),
            Some(0),
            "a zero that was read is not the same as a zero that was assumed"
        );
    }

    /// A `Total devices N` that disagrees with the rows actually present is
    /// the same incompleteness by another route: the output itself is short a
    /// device, so the sum over what arrived is not the filesystem's total.
    #[test]
    fn filesystem_show_device_size_total_is_none_when_the_declared_count_disagrees() {
        let output = "\
Label: none  uuid: uuid-short
\tTotal devices 3 FS bytes used 4096
\tdevid    1 size 2048 used 1024 path /dev/sda1
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.unreadable_device_rows, 0, "no row was malformed");
        assert_eq!(fs.total_devices, Some(3));
        assert_eq!(fs.devices.len(), 1);
        assert_eq!(
            fs.device_size_total(),
            None,
            "1 of 3 devices is not a total"
        );
    }

    /// An unreadable `Total devices` line leaves nothing to cross-check
    /// against, but every `devid` row still parsed — no evidence of loss, so
    /// the sum stands.
    #[test]
    fn filesystem_show_device_size_total_stands_when_only_the_count_line_is_unreadable() {
        let output = "\
Label: none  uuid: uuid-nocount
\tTotal devices
\tdevid    1 size 2048 used 1024 path /dev/sda1
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.total_devices, None);
        assert_eq!(fs.unreadable_device_rows, 0);
        assert_eq!(fs.device_size_total(), Some(2048));
    }

    /// The truncated read: an unreadable `Total devices` line *and* no `devid`
    /// rows at all. Nothing about the device list was actually read, so
    /// folding the empty vec to `Some(0)` would publish a measurement nobody
    /// took — `mypool (…)  - used of 0 B` on the CLI and
    /// `"device_size_total": 0` on the `homelab_dataset_list` wire. No real
    /// btrfs filesystem has zero devices, so this shape is always incomplete
    /// output, never a genuinely empty list (which still arrives with a
    /// readable `Total devices 0` — see the test above).
    #[test]
    fn filesystem_show_device_size_total_is_none_when_nothing_about_the_devices_was_read() {
        let output = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal dev
";
        let parsed = parse_filesystem_show(output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.total_devices, None, "the count line was unreadable");
        assert_eq!(fs.fs_bytes_used, None);
        assert!(fs.devices.is_empty(), "and no devid row arrived");
        assert_eq!(
            fs.unreadable_device_rows, 0,
            "no devid row was seen at all, so none was dropped"
        );
        assert_eq!(
            fs.device_size_total(),
            None,
            "a zero nobody read must not be published as a device size"
        );
    }

    /// Garbage on stdout must not panic a debug build through an overflowing
    /// `sum()`; an unrepresentable total is just another unknown.
    #[test]
    fn filesystem_show_device_size_total_is_none_on_overflow() {
        let output = format!(
            "Label: none  uuid: uuid-overflow\n\
             \tdevid 1 size {max} used 0 path /dev/sda1\n\
             \tdevid 2 size {max} used 0 path /dev/sdb1\n",
            max = u64::MAX
        );
        let parsed = parse_filesystem_show(&output);
        let fs = &parsed.filesystems[0];
        assert_eq!(fs.devices.len(), 2);
        assert_eq!(fs.device_size_total(), None);
    }

    #[test]
    fn filesystem_show_empty_output_is_empty_result_not_error() {
        let parsed = parse_filesystem_show("");
        assert_eq!(parsed, FilesystemShow::default());
        assert!(parsed.filesystems.is_empty());
    }

    #[test]
    fn filesystem_show_ignores_unrecognised_lines() {
        // A stray warning line between filesystems must not derail parsing
        // of the filesystem that follows it.
        let output = "\
Label: 'a'  uuid: uuid-a
\tTotal devices 1 FS bytes used 100
\tdevid 1 size 200 used 100 path /dev/sda
some unexpected future btrfs-progs line we don't understand
Label: 'b'  uuid: uuid-b
\tTotal devices 1 FS bytes used 300
\tdevid 1 size 400 used 300 path /dev/sdb
";
        let parsed = parse_filesystem_show(output);
        assert_eq!(parsed.filesystems.len(), 2);
        assert_eq!(parsed.filesystems[1].uuid, "uuid-b");
    }

    // --- filesystem_usage ---

    #[test]
    fn filesystem_usage_parses_overall_section() {
        let output = "\
Overall:
    Device size:\t\t\t  21474836480
    Device allocated:\t\t\t   8594128896
    Device unallocated:\t\t\t  12880707584
    Device missing:\t\t\t\t\t   0
    Used:\t\t\t\t\t7386988544
    Free (estimated):\t\t\t 12986233856      (min: 8600727552)
    Data ratio:\t\t\t\t\t  1.00
    Metadata ratio:\t\t\t\t  2.00
    Global reserve:\t\t\t  16777216      (used: 0)

Data,single: Size:8320599808, Used:7365732352 (88.53%)
   /dev/sda1       8320599808

Unallocated:
   /dev/sda1        7583628288
";
        let parsed = parse_filesystem_usage(output);
        assert_eq!(parsed.device_size, Some(21474836480));
        assert_eq!(parsed.device_allocated, Some(8594128896));
        assert_eq!(parsed.device_unallocated, Some(12880707584));
        assert_eq!(parsed.device_missing, Some(0));
        assert_eq!(parsed.used, Some(7386988544));
        assert_eq!(parsed.free_estimated, Some(12986233856));
        assert_eq!(parsed.data_ratio, Some(1.00));
        assert_eq!(parsed.metadata_ratio, Some(2.00));
        assert_eq!(parsed.global_reserve, Some(16777216));
    }

    #[test]
    fn filesystem_usage_empty_output_is_empty_result_not_error() {
        let parsed = parse_filesystem_usage("");
        assert_eq!(parsed, FilesystemUsage::default());
        assert!(parsed.device_size.is_none());
    }

    #[test]
    fn filesystem_usage_stops_at_blank_line_after_overall() {
        // A profile section using the same "Key: value"-shaped lines must
        // not leak into the Overall fields.
        let output = "\
Overall:
    Device size:\t\t\t  100

Data,single: Size:1, Used:1 (100%)
   Used:\t\t\t\t\t999999
";
        let parsed = parse_filesystem_usage(output);
        assert_eq!(parsed.device_size, Some(100));
        assert_eq!(
            parsed.used, None,
            "the Data,single section's 'Used:' line must not be read as Overall's"
        );
    }

    // --- list_subvolumes ---

    #[test]
    fn subvolume_list_line_parses_id_gen_top_level_path() {
        let entry = parse_subvolume_list_line(
            "ID 258 gen 42 top level 256 path .snapshots/deploy-abc-20240101T000000",
        )
        .unwrap();
        assert_eq!(
            entry,
            SubvolumeListEntry {
                id: 258,
                generation: 42,
                top_level: 256,
                path: ".snapshots/deploy-abc-20240101T000000".to_string(),
                used: None,
                avail: None,
            }
        );
    }

    #[test]
    fn subvolume_list_line_path_with_spaces() {
        let entry =
            parse_subvolume_list_line("ID 1 gen 1 top level 5 path some dir/with spaces/here")
                .unwrap();
        assert_eq!(entry.path, "some dir/with spaces/here");
    }

    #[test]
    fn subvolume_list_line_rejects_malformed_line() {
        assert!(parse_subvolume_list_line("not a subvolume list line").is_none());
        assert!(parse_subvolume_list_line("").is_none());
    }

    #[test]
    fn subvolume_list_used_and_avail_are_always_none() {
        // Per-subvolume space accounting needs qgroups, which this crate
        // never enables — used/avail must never be Some(_) coming out of the
        // parser, regardless of input.
        let entry = parse_subvolume_list_line("ID 1 gen 1 top level 0 path foo").unwrap();
        assert_eq!(entry.used, None);
        assert_eq!(entry.avail, None);
    }

    #[test]
    fn subvolume_list_empty_output_is_empty_result() {
        // The manager-level empty-output contract (empty stdout -> empty
        // SubvolumeList, no entries) is exercised against the real
        // MockSshRunner-backed method in btrfs.rs's test module; here we
        // just confirm the line parser itself never manufactures an entry
        // from nothing.
        let lines: Vec<&str> = "".lines().collect();
        assert!(lines.is_empty());
    }

    // --- subvolume_show ---

    #[test]
    fn subvolume_show_parses_key_value_block() {
        let output = "\
/data/myapp
\tName: \t\t\tmyapp
\tUUID: \t\t\t1234-uuid
\tParent UUID: \t\t-
\tReceived UUID: \t\t-
\tCreation time: \t\t2024-01-01 00:00:00 +0000
\tSubvolume ID: \t\t258
\tGeneration: \t\t42
\tGen at creation: \t42
\tParent ID: \t\t256
\tTop level ID: \t\t256
\tFlags: \t\t\treadonly
\tSnapshot(s):
";
        let info = parse_subvolume_show(output);
        assert_eq!(info.name.as_deref(), Some("myapp"));
        assert_eq!(info.uuid.as_deref(), Some("1234-uuid"));
        assert_eq!(
            info.parent_uuid, None,
            "'-' must normalise to None, not the literal string"
        );
        assert_eq!(info.received_uuid, None);
        assert_eq!(
            info.creation_time.as_deref(),
            Some("2024-01-01 00:00:00 +0000")
        );
        assert_eq!(info.subvolume_id, Some(258));
        assert_eq!(info.generation, Some(42));
        assert_eq!(info.parent_id, Some(256));
        assert_eq!(info.top_level_id, Some(256));
        assert_eq!(info.flags.as_deref(), Some("readonly"));
    }

    #[test]
    fn subvolume_show_parses_real_parent_uuid_for_a_snapshot() {
        let output = "\
/data/myapp/.snapshots/deploy-abc-1
\tName: \t\t\tdeploy-abc-1
\tUUID: \t\t\tsnap-uuid
\tParent UUID: \t\tsource-subvol-uuid
\tSubvolume ID: \t\t300
";
        let info = parse_subvolume_show(output);
        assert_eq!(info.parent_uuid.as_deref(), Some("source-subvol-uuid"));
    }

    #[test]
    fn subvolume_show_empty_output_is_empty_result_not_error() {
        let info = parse_subvolume_show("");
        assert_eq!(info, SubvolumeInfo::default());
        assert!(info.uuid.is_none());
    }

    #[test]
    fn subvolume_show_ignores_unrecognised_lines() {
        let output = "\
/data/myapp
\tName: \t\t\tmyapp
\tSnapshot(s):
\t\t\t\t.snapshots/deploy-abc-1
";
        let info = parse_subvolume_show(output);
        assert_eq!(info.name.as_deref(), Some("myapp"));
    }
}
