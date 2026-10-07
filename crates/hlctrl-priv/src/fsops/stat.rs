//! `struct stat` to the wire [`Stat`] (§7.8).

use rustix::fs::{FileType, Stat as RawStat};

use super::accounts::{AccountDb, NameTable};
use crate::proto::types::{Kind, Stat};

/// What `st_mode` says the inode is.
pub fn kind_of(st_mode: u32) -> Kind {
    match FileType::from_raw_mode(st_mode) {
        FileType::RegularFile => Kind::File,
        FileType::Directory => Kind::Dir,
        FileType::Symlink => Kind::Symlink,
        _ => Kind::Other,
    }
}

/// The permission and `0o7000` bits of `st_mode`.
pub const fn mode_bits(st_mode: u32) -> u32 {
    st_mode & 0o7777
}

/// `st_mtime` as nanoseconds.
pub fn mtime_ns(st: &RawStat) -> i128 {
    i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec)
}

/// The wire stat, with names from `accounts` where the reverse lookup
/// succeeds.
pub fn to_stat(st: &RawStat, accounts: &AccountDb) -> Stat {
    to_stat_with(st, &accounts.names())
}

/// [`to_stat`] against a [`NameTable`] read once by the caller.
pub fn to_stat_with(st: &RawStat, names: &NameTable) -> Stat {
    Stat {
        kind: kind_of(st.st_mode),
        size: u64::try_from(st.st_size).unwrap_or(0),
        mtime_ns: mtime_ns(st),
        uid: st.st_uid,
        gid: st.st_gid,
        owner: names.name_of_uid(st.st_uid),
        group: names.name_of_gid(st.st_gid),
        mode: mode_bits(st.st_mode),
        nlink: nlink(st),
        dev: st.st_dev,
        ino: st.st_ino,
    }
}

/// `st_nlink` widened: it is `u32` on some Linux targets and `u64` on
/// x86_64.
#[allow(
    clippy::useless_conversion,
    reason = "st_nlink is u32 on aarch64 and 32-bit targets"
)]
pub fn nlink(st: &RawStat) -> u64 {
    u64::from(st.st_nlink)
}

/// Whether two stats name the same inode.
pub fn same_inode(a: &RawStat, b: &RawStat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}
