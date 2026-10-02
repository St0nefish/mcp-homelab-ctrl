//! Validated file attributes: the only values `chown` and `chmod` accept.
//!
//! [`crate::files::write::set_attrs`] takes these types, never a `&str`, so a
//! raw request string cannot reach either command. A value enters one of two
//! ways:
//!
//! - **Requested** ([`Owner::parse`], [`Group::parse`], [`Mode::parse`]) — a
//!   caller's input, parsed at the handler boundary. Strict: an account name
//!   from a portable character set, a plain permission mode.
//! - **Observed** (crate-private) — a value `stat` reported for a file on the
//!   node, carried back to restore what a write must not change. An observed
//!   mode ([`Mode::observed`]) may hold the setuid, setgid and sticky bits,
//!   since restoring a file to what it already was grants nothing new.
//!   Observed ownership is the numeric id ([`OwnerIds`], `stat`'s `%u`/`%g`),
//!   never the name: an id with no passwd or group entry — a container's
//!   `PUID` on a bind mount, say — has no name to give back, and GNU `stat`
//!   reports it as [`STAT_UNNAMED`], which `chown` cannot take.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{HlError, Result};

/// Longest account name accepted from a caller (the Linux `useradd` default).
const MAX_NAME_LEN: usize = 32;

/// Highest mode a caller may request: permission bits only. Nothing a file
/// tool manages needs setuid, setgid or sticky, and each is an escalation or
/// a behaviour change rather than an access setting.
const MAX_REQUESTED_MODE: u16 = 0o777;

/// Highest mode `stat` can report for a file.
const MAX_OBSERVED_MODE: u16 = 0o7777;

/// A file mode: permission bits, held as a number and always rendered as four
/// octal digits (`0644`) — never a decimal `644`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode(u16);

impl Mode {
    /// A mode from its bits, for constants. Panics (at compile time, in a
    /// `const`) on anything above `0o777`.
    pub const fn from_bits(bits: u16) -> Self {
        assert!(bits <= MAX_REQUESTED_MODE, "mode above 0777");
        Self(bits)
    }

    /// Parse a caller-requested mode: three or four octal digits, at most
    /// `0777`.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for anything else — a symbolic mode
    /// (`u+s`), a flag (`-R`), a non-octal digit, or the setuid, setgid or
    /// sticky bit (`4755`).
    pub fn parse(s: &str) -> Result<Self> {
        let bits =
            parse_octal(s)
                .filter(|_| s.len() >= 3)
                .ok_or_else(|| HlError::InvalidInput {
                    message: format!(
                        "invalid mode {s:?}: use three or four octal digits, e.g. 0644"
                    ),
                })?;
        if bits > MAX_REQUESTED_MODE {
            return Err(HlError::InvalidInput {
                message: format!(
                    "invalid mode {s:?}: setuid, setgid and sticky bits cannot be set; use \
                     permission bits only (at most 0777)"
                ),
            });
        }
        Ok(Self(bits))
    }

    /// A mode `stat` reported (`%a`), special bits included.
    pub(crate) fn observed(s: &str) -> Option<Self> {
        parse_octal(s).filter(|b| *b <= MAX_OBSERVED_MODE).map(Self)
    }

    pub fn bits(self) -> u16 {
        self.0
    }

    /// Four octal digits, the form `stat` output is padded to.
    pub fn as_octal(self) -> String {
        format!("{:04o}", self.0)
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04o}", self.0)
    }
}

/// One to four octal digits; `stat` reports `644`, callers write `0644`.
fn parse_octal(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u16::from_str_radix(s, 8).ok()
}

/// Whether `s` is a caller-requestable account name: 1–32 characters of
/// `[A-Za-z0-9._-]`, not starting with `-` (a flag) or `.`, and not digits
/// alone. Colons, whitespace and glob characters fall outside the set: a colon
/// would let an owner name a group.
///
/// A numeric id is refused because a write compares the requested value with
/// the name `stat` reports (`%U`/`%G`): `1000` never equals `app`, so every
/// write would `chown` a file that already had that owner.
fn valid_requested_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME_LEN
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.bytes().all(|b| b.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// What GNU `stat` prints for `%U`/`%G` when the id has no passwd or group
/// entry.
pub(crate) const STAT_UNNAMED: &str = "UNKNOWN";

/// Whether a file `stat` reported as owned by `reported` (a `%U`/`%G` name)
/// already has the requested account `requested`.
///
/// An unnamed id ([`STAT_UNNAMED`]) never matches: the name says nothing about
/// which id the file has, so a requested account is always applied to it.
pub(crate) fn reports_name(reported: &str, requested: &str) -> bool {
    reported != STAT_UNNAMED && reported == requested
}

/// A file's numeric owner and group ids, as `stat` reported them (`%u`,
/// `%g`): what a write restores ownership to, and what a new file takes from
/// its parent directory. An id is a `chown` operand whether or not the node
/// has a name for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnerIds {
    pub uid: u32,
    pub gid: u32,
}

/// [`Owner`] and [`Group`], for code that handles either.
pub(crate) trait Account: Clone {
    /// The name, or the decimal id of one made by [`Account::from_id`].
    fn as_str(&self) -> &str;
    /// The account with numeric id `id`, rendered as the decimal id, which
    /// `chown` reads as that id. Only for an id `stat` reported: a caller's
    /// request is always a name ([`Owner::parse`], [`Group::parse`]).
    fn from_id(id: u32) -> Self;
}

macro_rules! account_name {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        ///
        /// A caller's value is always a name. Inside the crate it may instead
        /// hold a numeric id `stat` reported ([`Account::from_id`]), to restore
        /// ownership the node may have no name for.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            #[doc = concat!("Parse a caller-requested ", $what, " name.")]
            ///
            /// # Errors
            ///
            /// [`HlError::InvalidInput`] for an empty or over-long value, a
            /// leading `-` or `.`, a numeric id (digits alone), or any
            /// character outside `[A-Za-z0-9._-]` (colon, whitespace,
            /// wildcards included).
            pub fn parse(s: &str) -> Result<Self> {
                if valid_requested_name(s) {
                    Ok(Self(s.to_string()))
                } else {
                    Err(HlError::InvalidInput {
                        message: format!(
                            concat!(
                                "invalid ", $what, " {:?}: use a name (not a numeric id) of ",
                                "1-32 characters from [A-Za-z0-9._-], not starting with '-' ",
                                "or '.'"
                            ),
                            s
                        ),
                    })
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Account for $name {
            fn as_str(&self) -> &str {
                &self.0
            }

            fn from_id(id: u32) -> Self {
                Self(id.to_string())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

account_name!(
    /// A file owner: a user name.
    Owner,
    "owner"
);
account_name!(
    /// A file group: a group name.
    Group,
    "group"
);

/// Attributes a caller asks to set. Each `None` leaves that attribute as it
/// is (an existing file) or at its default (a new file).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttrRequest {
    pub owner: Option<Owner>,
    pub group: Option<Group>,
    pub mode: Option<Mode>,
}

impl AttrRequest {
    /// Parse the three optional request strings, failing on the first bad one.
    ///
    /// # Errors
    ///
    /// As [`Owner::parse`], [`Group::parse`] and [`Mode::parse`].
    pub fn parse(owner: Option<&str>, group: Option<&str>, mode: Option<&str>) -> Result<Self> {
        Ok(Self {
            owner: owner.map(Owner::parse).transpose()?,
            group: group.map(Group::parse).transpose()?,
            mode: mode.map(Mode::parse).transpose()?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.owner.is_none() && self.group.is_none() && self.mode.is_none()
    }

    /// Whether this request sets `attr`.
    pub fn sets(&self, attr: AttrName) -> bool {
        match attr {
            AttrName::Owner => self.owner.is_some(),
            AttrName::Group => self.group.is_some(),
            AttrName::Mode => self.mode.is_some(),
        }
    }

    /// The attributes this request sets, in `owner`, `group`, `mode` order.
    pub fn names(&self) -> Vec<AttrName> {
        AttrName::ALL
            .into_iter()
            .filter(|a| self.sets(*a))
            .collect()
    }
}

/// A file's ownership and mode as `stat` reported them. `mode` is the
/// zero-padded octal string (`0644`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attrs {
    pub owner: String,
    pub group: String,
    pub mode: String,
}

/// Which attribute a write set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttrName {
    Owner,
    Group,
    Mode,
}

impl AttrName {
    /// Every attribute, in report order.
    pub const ALL: [AttrName; 3] = [AttrName::Owner, AttrName::Group, AttrName::Mode];
}

/// An attribute step that failed after a file's content was written.
///
/// The content is on the node, so the write succeeded; this names the
/// attributes that could not be set, restored or verified, and keeps the
/// cause as the typed error it was. The caller decides how it reads.
#[derive(Debug)]
pub struct AttrWarning {
    /// The attributes the failed step concerned.
    pub attrs: Vec<AttrName>,
    /// Why it failed.
    pub error: HlError,
}

impl AttrWarning {
    /// Whether this warning concerns `attr`.
    pub fn concerns(&self, attr: AttrName) -> bool {
        self.attrs.contains(&attr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid(r: Result<impl fmt::Debug>) -> String {
        match r {
            Err(HlError::InvalidInput { message }) => message,
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn plain_octal_modes_are_accepted_and_rendered_with_four_digits() {
        for (s, want) in [
            ("644", "0644"),
            ("0644", "0644"),
            ("0400", "0400"),
            ("600", "0600"),
            ("0777", "0777"),
            ("000", "0000"),
        ] {
            assert_eq!(Mode::parse(s).unwrap().as_octal(), want, "{s}");
        }
    }

    #[test]
    fn special_bits_are_refused() {
        for s in ["4755", "2755", "1777", "6755", "7777"] {
            let msg = invalid(Mode::parse(s));
            assert!(msg.contains("setuid"), "{s}: {msg}");
        }
    }

    #[test]
    fn symbolic_flag_and_non_octal_modes_are_refused() {
        for s in [
            "u+s",
            "g+s",
            "+t",
            "a=rwx",
            "-R",
            "--reference=/etc/shadow",
            "0648",
            "0x1ff",
            "755 ",
            " 755",
            "",
            "07777",
            "64",
            "6",
            "0o755",
            "１２３",
        ] {
            invalid(Mode::parse(s));
        }
    }

    #[test]
    fn three_and_four_digit_forms_are_one_value() {
        assert_eq!(Mode::parse("755").unwrap(), Mode::parse("0755").unwrap());
        assert_eq!(Mode::from_bits(0o640), Mode::parse("0640").unwrap());
    }

    #[test]
    fn observed_modes_keep_special_bits() {
        assert_eq!(Mode::observed("4755").unwrap().bits(), 0o4755);
        assert_eq!(Mode::observed("644").unwrap().as_octal(), "0644");
        assert!(Mode::observed("u+s").is_none());
        assert!(Mode::observed("17777").is_none());
    }

    #[test]
    fn plain_names_are_accepted() {
        for s in [
            "root", "deploy", "www-data", "app_user", "a.b", "user1", "1user", "0x",
        ] {
            Owner::parse(s).unwrap();
            Group::parse(s).unwrap();
        }
    }

    /// A numeric id never equals the name `stat` reports, so it would make
    /// every write `chown` the file again; it is refused at the boundary.
    #[test]
    fn numeric_ids_are_refused() {
        for s in ["1000", "0", "65534", "007"] {
            let msg = invalid(Owner::parse(s));
            assert!(msg.contains("numeric id"), "{s}: {msg}");
            invalid(Group::parse(s));
        }
        invalid(AttrRequest::parse(Some("1000"), None, None));
        invalid(AttrRequest::parse(None, Some("100"), None));
    }

    #[test]
    fn root_owner_and_root_group_make_root_root() {
        let req = AttrRequest::parse(Some("root"), Some("root"), None).unwrap();
        assert_eq!(req.owner.unwrap().as_str(), "root");
        assert_eq!(req.group.unwrap().as_str(), "root");
    }

    #[test]
    fn a_colon_cannot_smuggle_a_group_into_an_owner() {
        invalid(Owner::parse("root:root"));
        invalid(Group::parse("root:root"));
        invalid(Owner::parse(":docker"));
    }

    #[test]
    fn flags_wildcards_whitespace_and_dots_are_refused() {
        for s in [
            "-R",
            "--from=root",
            "-",
            "*",
            "ro?t",
            "[r]oot",
            "root ",
            " root",
            "ro ot",
            "root\n",
            "root\0",
            "",
            ".hidden",
            "..",
            "a/b",
            "$(id)",
            "root;id",
            "ab'c",
            "user@realm",
            "x".repeat(33).as_str(),
        ] {
            invalid(Owner::parse(s));
            invalid(Group::parse(s));
        }
    }

    /// Observed ownership is a numeric id, never the name `stat` printed, so
    /// an id with no name is as restorable as one with.
    #[test]
    fn observed_ownership_is_the_numeric_id() {
        assert_eq!(<Owner as Account>::from_id(1000).as_str(), "1000");
        assert_eq!(<Group as Account>::from_id(0).as_str(), "0");
        assert_eq!(Owner::from_id(4_294_967_294).to_string(), "4294967294");
    }

    /// `stat`'s placeholder for an unnamed id never counts as the requested
    /// name, even a requested account literally called `UNKNOWN`; a known
    /// name compares as itself.
    #[test]
    fn an_unnamed_id_never_matches_a_requested_name() {
        assert!(!reports_name(STAT_UNNAMED, "app"));
        assert!(!reports_name(STAT_UNNAMED, STAT_UNNAMED));
        assert!(reports_name("app", "app"));
        assert!(!reports_name("app", "root"));
    }

    #[test]
    fn a_request_names_the_attributes_it_sets() {
        assert_eq!(AttrRequest::default().names(), vec![]);
        let req = AttrRequest::parse(Some("a"), None, Some("0600")).unwrap();
        assert_eq!(req.names(), vec![AttrName::Owner, AttrName::Mode]);
        assert!(req.sets(AttrName::Owner) && !req.sets(AttrName::Group));
        let all = AttrRequest::parse(Some("a"), Some("b"), Some("0600")).unwrap();
        assert_eq!(all.names(), AttrName::ALL.to_vec());
    }

    #[test]
    fn request_parse_reports_the_first_bad_field() {
        let msg = invalid(AttrRequest::parse(Some("ok"), Some("ok"), Some("4755")));
        assert!(msg.contains("4755"), "{msg}");
        let msg = invalid(AttrRequest::parse(Some("-R"), None, None));
        assert!(msg.contains("owner"), "{msg}");
        assert!(AttrRequest::parse(None, None, None).unwrap().is_empty());
    }
}
