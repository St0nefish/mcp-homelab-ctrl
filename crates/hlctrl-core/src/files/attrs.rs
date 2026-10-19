//! Validated file attributes: the only owner, group and mode values a file
//! tool sends the node's helper.
//!
//! A caller's input is parsed at the handler boundary ([`Owner::parse`],
//! [`Group::parse`], [`Mode::parse`]). Strict: an account name from a
//! portable character set or a numeric id, a permission mode (setgid
//! allowed, setuid and sticky not). [`AttrRequest::to_proto`]
//! is the one way a request reaches a `file.write`, `file.attrs` or
//! `secret.*` call, so a raw request string never does.

use std::fmt;

use hlctrl_priv::proto::types::{Account as ProtoAccount, AccountName, ModeBits};
use serde::{Deserialize, Serialize};

use crate::error::{HlError, Result};

/// Longest account name accepted from a caller (the Linux `useradd` default).
const MAX_NAME_LEN: usize = 32;

/// Highest mode a caller may request: permission bits plus setgid. Setuid and
/// sticky are an escalation or a behaviour change rather than an access
/// setting. Setgid is what makes a shared directory hand its group to the
/// files created in it; the helper refuses it on anything but a directory.
const MAX_REQUESTED_MODE: u16 = 0o2777;

/// A file mode: permission and setgid bits, held as a number and always
/// rendered as four octal digits (`0644`) — never a decimal `644`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode(u16);

impl Mode {
    /// A mode from its bits, for constants. Panics (at compile time, in a
    /// `const`) on a setuid or sticky bit or anything above `0o2777`.
    pub const fn from_bits(bits: u16) -> Self {
        assert!(
            bits & !MAX_REQUESTED_MODE == 0,
            "mode has a setuid or sticky bit, or is above 2777"
        );
        Self(bits)
    }

    /// Parse a caller-requested mode: three or four octal digits, permission
    /// bits plus optionally setgid (at most `2777`).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for anything else — a symbolic mode
    /// (`u+s`), a flag (`-R`), a non-octal digit, or the setuid or sticky
    /// bit (`4755`, `1777`).
    pub fn parse(s: &str) -> Result<Self> {
        let bits =
            parse_octal(s)
                .filter(|_| s.len() >= 3)
                .ok_or_else(|| HlError::InvalidInput {
                    message: format!(
                        "invalid mode {s:?}: use three or four octal digits, e.g. 0644"
                    ),
                })?;
        if bits & !MAX_REQUESTED_MODE != 0 {
            return Err(HlError::InvalidInput {
                message: format!(
                    "invalid mode {s:?}: setuid and sticky bits cannot be set; use \
                     permission bits, optionally with setgid (at most 2777)"
                ),
            });
        }
        Ok(Self(bits))
    }

    pub fn bits(self) -> u16 {
        self.0
    }

    /// Four octal digits, the form `stat` output is padded to.
    pub fn as_octal(self) -> String {
        format!("{:04o}", self.0)
    }

    /// The mode as the helper takes it.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] if the helper's rule refuses it (it accepts
    /// every mode this type can hold).
    pub fn to_proto(self) -> Result<ModeBits> {
        ModeBits::parse(u32::from(self.0)).map_err(|e| HlError::InvalidInput {
            message: e.to_string(),
        })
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

/// A caller-requested account: a name or a numeric id.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Account {
    Name(String),
    Id(u32),
}

/// Whether `s` is a caller-requestable account name: 1–32 characters of
/// `[A-Za-z0-9._-]`, not starting with `-` (a flag) or `.`, and not digits
/// alone (digits alone is an id). Colons, whitespace and glob characters fall
/// outside the set: a colon would let an owner name a group.
fn valid_requested_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME_LEN
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.bytes().all(|b| b.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Parse a requested account: digits alone is a numeric id that fits a `u32`,
/// anything else must be a valid name.
fn parse_account(s: &str) -> Option<Account> {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().ok().map(Account::Id);
    }
    valid_requested_name(s).then(|| Account::Name(s.to_string()))
}

macro_rules! account {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        ///
        /// A name, or a numeric id for an account the node has no name for.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(Account);

        impl $name {
            #[doc = concat!("Parse a caller-requested ", $what, ": a name or a numeric id.")]
            ///
            /// # Errors
            ///
            /// [`HlError::InvalidInput`] for an empty or over-long name, a
            /// leading `-` or `.`, any character outside `[A-Za-z0-9._-]`
            /// (colon, whitespace, wildcards included), or digits alone that
            /// do not fit a `u32`.
            pub fn parse(s: &str) -> Result<Self> {
                parse_account(s).map(Self).ok_or_else(|| HlError::InvalidInput {
                    message: format!(
                        concat!(
                            "invalid ", $what, " {:?}: use a name of 1-32 characters from ",
                            "[A-Za-z0-9._-], not starting with '-' or '.', or a numeric id"
                        ),
                        s
                    ),
                })
            }

            /// Whether the node's `stat` (name when it has one, and the id)
            /// already reports this account.
            pub fn matches(&self, name: Option<&str>, id: u32) -> bool {
                match &self.0 {
                    Account::Name(n) => name == Some(n.as_str()),
                    Account::Id(i) => *i == id,
                }
            }

            /// The account as the helper takes it.
            ///
            /// # Errors
            ///
            /// [`HlError::InvalidInput`] if the helper's account-name rule
            /// refuses a name this one accepted.
            pub fn to_proto(&self) -> Result<ProtoAccount> {
                match &self.0 {
                    Account::Id(i) => Ok(ProtoAccount::Id(*i)),
                    Account::Name(n) => AccountName::parse(n)
                        .map(ProtoAccount::Name)
                        .map_err(|e| HlError::InvalidInput {
                            message: e.to_string(),
                        }),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match &self.0 {
                    Account::Name(n) => f.write_str(n),
                    Account::Id(i) => write!(f, "{i}"),
                }
            }
        }
    };
}

account!(
    /// A file owner: a user name.
    Owner,
    "owner"
);
account!(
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

    /// The request as the helper's `owner`, `group` and `mode` fields.
    ///
    /// # Errors
    ///
    /// As [`Owner::to_proto`]; [`HlError::InvalidInput`] for a mode the
    /// helper's rule refuses.
    pub fn to_proto(&self) -> Result<ProtoAttrs> {
        Ok(ProtoAttrs {
            owner: self.owner.as_ref().map(Owner::to_proto).transpose()?,
            group: self.group.as_ref().map(Group::to_proto).transpose()?,
            mode: self.mode.map(Mode::to_proto).transpose()?,
        })
    }
}

/// An [`AttrRequest`] in the helper's terms.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtoAttrs {
    pub owner: Option<ProtoAccount>,
    pub group: Option<ProtoAccount>,
    pub mode: Option<ModeBits>,
}

impl ProtoAttrs {
    pub fn is_empty(&self) -> bool {
        self.owner.is_none() && self.group.is_none() && self.mode.is_none()
    }
}

/// A file's ownership and mode as the node reported them. `owner`/`group`
/// are names, or the decimal id when the node has none; `mode` is the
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
        for s in ["4755", "1777", "6755", "3777", "7777", "5000"] {
            let msg = invalid(Mode::parse(s));
            assert!(msg.contains("setuid"), "{s}: {msg}");
        }
    }

    #[test]
    fn setgid_is_accepted_and_rendered_with_four_digits() {
        for (s, want) in [("2770", "2770"), ("2755", "2755"), ("2000", "2000")] {
            assert_eq!(Mode::parse(s).unwrap().as_octal(), want, "{s}");
        }
        assert_eq!(Mode::from_bits(0o2770), Mode::parse("2770").unwrap());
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

    /// Every value a request can hold is one the helper takes.
    #[test]
    fn a_request_converts_to_the_helpers_fields() {
        let req = AttrRequest::parse(Some("app"), Some("docker"), Some("0640")).unwrap();
        let p = req.to_proto().unwrap();
        assert_eq!(
            p.owner,
            Some(ProtoAccount::Name(AccountName::parse("app").unwrap()))
        );
        assert_eq!(p.mode.unwrap().bits(), 0o640);
        assert!(AttrRequest::default().to_proto().unwrap().is_empty());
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

    #[test]
    fn numeric_ids_are_accepted_and_reach_the_helper_as_ids() {
        for (s, id) in [("1000", 1000), ("0", 0), ("65534", 65534), ("007", 7)] {
            assert_eq!(
                Owner::parse(s).unwrap().to_proto().unwrap(),
                ProtoAccount::Id(id)
            );
            assert_eq!(
                Group::parse(s).unwrap().to_proto().unwrap(),
                ProtoAccount::Id(id)
            );
        }
        let req = AttrRequest::parse(Some("1000"), Some("1000"), Some("2770")).unwrap();
        let p = req.to_proto().unwrap();
        assert_eq!(p.owner, Some(ProtoAccount::Id(1000)));
        assert_eq!(p.group, Some(ProtoAccount::Id(1000)));
        assert_eq!(p.mode.unwrap().bits(), 0o2770);
    }

    #[test]
    fn ids_that_are_not_a_plain_u32_are_refused() {
        for s in [
            "4294967296",
            "99999999999999999999",
            "-1",
            "+5",
            "1 ",
            "1:1",
        ] {
            invalid(Owner::parse(s));
            invalid(Group::parse(s));
        }
        assert!(Owner::parse("4294967295").is_ok());
    }

    #[test]
    fn an_account_matches_the_nodes_name_or_id() {
        let name = Owner::parse("app").unwrap();
        assert!(name.matches(Some("app"), 1000));
        assert!(!name.matches(Some("other"), 1000));
        assert!(!name.matches(None, 1000));
        let id = Group::parse("1000").unwrap();
        assert!(id.matches(None, 1000));
        assert!(id.matches(Some("docker"), 1000));
        assert!(!id.matches(Some("docker"), 999));
    }

    #[test]
    fn root_owner_and_root_group_make_root_root() {
        let req = AttrRequest::parse(Some("root"), Some("root"), None).unwrap();
        assert_eq!(req.owner.unwrap().to_string(), "root");
        assert_eq!(req.group.unwrap().to_string(), "root");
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
