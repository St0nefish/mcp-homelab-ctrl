//! Explicit attributes and defaults for new objects (§7.2, §7.3).

use rustix::fs::Stat as RawStat;

use super::FsOpError;
use super::accounts::AccountDb;
use super::stat::mode_bits;
use crate::proto::types::{Account, ModeBits};

/// Validate a caller's mode for an object of this kind (§7.2): setuid is
/// never allowed; setgid and sticky only on a directory.
///
/// # Errors
///
/// [`FsOpError::Setuid`] or [`FsOpError::DirOnlyBit`].
pub fn validate_mode(mode: u32, is_dir: bool) -> Result<(), FsOpError> {
    if mode & 0o4000 != 0 {
        return Err(FsOpError::Setuid);
    }
    if !is_dir && mode & 0o3000 != 0 {
        return Err(FsOpError::DirOnlyBit);
    }
    Ok(())
}

/// A new file's default mode: the parent's permission bits without x,
/// setuid, setgid and sticky.
pub const fn default_file_mode(parent_mode: u32) -> u32 {
    parent_mode & 0o666
}

/// The highest mode the helper puts on an object on a caller's behalf: the
/// permission bits plus setgid. Setuid and sticky are an escalation or a
/// behaviour change, not an access setting, so no caller asks for one and none
/// arrives by inheritance either. The controller refuses them in a requested
/// mode (`hlctrl_core::files::attrs::Mode::parse`); this is the same line, and
/// an op that takes a mode it did not get from the request caps it here.
pub const MAX_REQUESTED_MODE: u32 = 0o2777;

/// A new directory's default mode: the parent's permission bits plus
/// setgid; not sticky, never setuid.
pub const fn default_dir_mode(parent_mode: u32) -> u32 {
    parent_mode & MAX_REQUESTED_MODE
}

/// The ids and mode a new object gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewAttrs {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Explicit attributes a caller passed, before resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requested<'a> {
    pub owner: Option<&'a Account>,
    pub group: Option<&'a Account>,
    pub mode: Option<ModeBits>,
}

impl Requested<'_> {
    pub fn is_empty(&self) -> bool {
        self.owner.is_none() && self.group.is_none() && self.mode.is_none()
    }
}

/// The attributes of a new object under `parent` (§7.3): each explicit value
/// resolved and validated, each absent one defaulted from the parent.
/// `default_mode` is the kind's default rule (file or directory), or an
/// op's override (`secret.set`).
///
/// # Errors
///
/// [`FsOpError::UnknownAccount`], [`FsOpError::Setuid`],
/// [`FsOpError::DirOnlyBit`].
pub fn new_object_attrs(
    parent: &RawStat,
    requested: &Requested<'_>,
    is_dir: bool,
    default_mode: u32,
    accounts: &AccountDb,
) -> Result<NewAttrs, FsOpError> {
    let uid = match requested.owner {
        Some(a) => accounts.resolve_owner(a)?,
        None => parent.st_uid,
    };
    let gid = match requested.group {
        Some(a) => accounts.resolve_group(a)?,
        None => parent.st_gid,
    };
    let mode = match requested.mode {
        Some(m) => {
            validate_mode(m.bits(), is_dir)?;
            m.bits()
        }
        None => default_mode,
    };
    Ok(NewAttrs { uid, gid, mode })
}

/// The default mode of a new file or directory under a parent with this
/// `st_mode`.
pub const fn default_mode_for(parent_st_mode: u32, is_dir: bool) -> u32 {
    if is_dir {
        default_dir_mode(mode_bits(parent_st_mode))
    } else {
        default_file_mode(mode_bits(parent_st_mode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_validation() {
        assert!(validate_mode(0o644, false).is_ok());
        assert!(validate_mode(0o2775, true).is_ok());
        assert!(validate_mode(0o1777, true).is_ok());
        assert_eq!(validate_mode(0o4755, false), Err(FsOpError::Setuid));
        assert_eq!(validate_mode(0o4755, true), Err(FsOpError::Setuid));
        assert_eq!(validate_mode(0o2644, false), Err(FsOpError::DirOnlyBit));
        assert_eq!(validate_mode(0o1644, false), Err(FsOpError::DirOnlyBit));
    }

    /// §7.3 for every parent mode: a file never inherits x or a 0o7000 bit;
    /// a directory keeps setgid and drops setuid and sticky.
    #[test]
    fn defaults_for_every_parent_mode() {
        for parent in 0..=0o7777u32 {
            let f = default_file_mode(parent);
            assert_eq!(f & !0o666, 0, "{parent:#o}");
            assert_eq!(f, parent & 0o666);
            let d = default_dir_mode(parent);
            assert_eq!(d & 0o5000, 0, "{parent:#o}");
            assert_eq!(d & 0o2000, parent & 0o2000);
            assert_eq!(d & 0o777, parent & 0o777);
        }
        assert_eq!(default_file_mode(0o2775), 0o664);
        assert_eq!(default_dir_mode(0o2775), 0o2775);
        assert_eq!(default_dir_mode(0o1777), 0o777);
        assert_eq!(default_dir_mode(0o4755), 0o755);
        assert_eq!(default_mode_for(0o040_2775, true), 0o2775);
        assert_eq!(default_mode_for(0o040_2775, false), 0o664);
    }
}
