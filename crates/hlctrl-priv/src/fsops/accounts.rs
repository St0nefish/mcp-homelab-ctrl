//! Account resolution (§7.1): names to ids through `/etc/passwd` and
//! `/etc/group`, read directly because a static musl binary has no NSS.
//!
//! Each file is split with `str::lines()`, fields on `:`, and the name is
//! field 0 compared exactly with no trim. The first match wins. Lines
//! starting with `+` or `-` (NIS compat) are skipped. The file paths are
//! injectable so tests resolve against fixtures.

use super::FsOpError;
use super::fixed;
use crate::proto::types::{Account, AccountName};

/// The most bytes either file may hold. `/etc/passwd` on a large directory
/// server is far smaller; the bound only stops a pathological file from
/// being read whole.
const DB_MAX: u64 = 16 * 1024 * 1024;

/// Where accounts are looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDb {
    passwd: String,
    group: String,
}

impl AccountDb {
    /// `/etc/passwd` and `/etc/group`.
    pub fn system() -> Self {
        Self::new("/etc/passwd", "/etc/group")
    }

    /// Fixture files, for tests.
    pub fn new(passwd: impl Into<String>, group: impl Into<String>) -> Self {
        Self {
            passwd: passwd.into(),
            group: group.into(),
        }
    }

    fn read(&self, path: &str, what: &'static str) -> Result<String, FsOpError> {
        let bytes = fixed::read_regular(path, what, DB_MAX)?;
        // Names are ASCII in every real file; a line with an undecodable byte
        // cannot match a validated `AccountName`, so a lossy decode changes
        // no answer.
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The uid of `name` in the passwd file, if any.
    pub fn uid_of(&self, name: &AccountName) -> Result<Option<u32>, FsOpError> {
        Ok(lookup_id(
            &self.read(&self.passwd, "passwd file")?,
            name.as_str(),
        ))
    }

    /// The gid of `name` in the group file, if any.
    pub fn gid_of(&self, name: &AccountName) -> Result<Option<u32>, FsOpError> {
        Ok(lookup_id(
            &self.read(&self.group, "group file")?,
            name.as_str(),
        ))
    }

    /// Whether some passwd entry has this uid.
    pub fn uid_exists(&self, uid: u32) -> Result<bool, FsOpError> {
        Ok(lookup_name(&self.read(&self.passwd, "passwd file")?, uid).is_some())
    }

    /// The first passwd name with this uid. `None` on any failure: names on
    /// output are a convenience, never a decision.
    pub fn name_of_uid(&self, uid: u32) -> Option<String> {
        lookup_name(&self.read(&self.passwd, "passwd file").ok()?, uid)
    }

    /// The first group name with this gid.
    pub fn name_of_gid(&self, gid: u32) -> Option<String> {
        lookup_name(&self.read(&self.group, "group file").ok()?, gid)
    }

    /// Both files read once, for an op that names many ids (`dir.list`).
    /// An unreadable file yields no names, as the per-id lookups do.
    pub fn names(&self) -> NameTable {
        NameTable {
            passwd: self.read(&self.passwd, "passwd file").unwrap_or_default(),
            group: self.read(&self.group, "group file").unwrap_or_default(),
        }
    }
}

/// A snapshot of the passwd and group files, answering reverse lookups
/// without re-reading them.
#[derive(Debug, Clone, Default)]
pub struct NameTable {
    passwd: String,
    group: String,
}

impl NameTable {
    pub fn name_of_uid(&self, uid: u32) -> Option<String> {
        lookup_name(&self.passwd, uid)
    }

    pub fn name_of_gid(&self, gid: u32) -> Option<String> {
        lookup_name(&self.group, gid)
    }
}

impl AccountDb {
    /// An `owner` parameter as a uid.
    ///
    /// # Errors
    ///
    /// [`FsOpError::UnknownAccount`] (`field = "owner"`) for a name not in the
    /// passwd file.
    pub fn resolve_owner(&self, account: &Account) -> Result<u32, FsOpError> {
        match account {
            Account::Id(id) => Ok(*id),
            Account::Name(name) => self.uid_of(name)?.ok_or_else(|| FsOpError::UnknownAccount {
                field: "owner",
                name: name.to_string(),
            }),
        }
    }

    /// A `group` parameter as a gid.
    ///
    /// # Errors
    ///
    /// [`FsOpError::UnknownAccount`] (`field = "group"`).
    pub fn resolve_group(&self, account: &Account) -> Result<u32, FsOpError> {
        match account {
            Account::Id(id) => Ok(*id),
            Account::Name(name) => self.gid_of(name)?.ok_or_else(|| FsOpError::UnknownAccount {
                field: "group",
                name: name.to_string(),
            }),
        }
    }
}

/// The entries of a passwd- or group-format file: `(name, id)` per line that
/// has both, skipping NIS compat lines. Field 0 is the name, field 2 the id.
fn entries(content: &str) -> impl Iterator<Item = (&str, u32)> {
    content
        .lines()
        .filter(|l| !l.starts_with(['+', '-']))
        .filter_map(|l| {
            let mut fields = l.split(':');
            let name = fields.next()?;
            let _password = fields.next()?;
            let id = fields.next()?.parse::<u32>().ok()?;
            Some((name, id))
        })
}

fn lookup_id(content: &str, name: &str) -> Option<u32> {
    entries(content).find(|(n, _)| *n == name).map(|(_, id)| id)
}

fn lookup_name(content: &str, id: u32) -> Option<String> {
    entries(content)
        .find(|(_, i)| *i == id)
        .map(|(n, _)| n.to_string())
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
                          +@netgroup::::::\n\
                          -nobody:x:65534:65534:::\n\
                          www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
                          hlctrl:x:991:991::/var/lib/hlctrl:/usr/sbin/nologin\n\
                          dup:x:1000:1000:::\n\
                          dup:x:1001:1001:::\n\
                          www-data :x:34:34:::\n\
                          broken\n";

    #[test]
    fn first_exact_match_wins_and_compat_lines_are_skipped() {
        assert_eq!(lookup_id(PASSWD, "root"), Some(0));
        assert_eq!(lookup_id(PASSWD, "www-data"), Some(33));
        assert_eq!(lookup_id(PASSWD, "dup"), Some(1000));
        assert_eq!(lookup_id(PASSWD, "nobody"), None);
        assert_eq!(lookup_id(PASSWD, "-nobody"), None);
        assert_eq!(lookup_id(PASSWD, "@netgroup"), None);
        // No trim: the name with a trailing space is a different entry.
        assert_eq!(lookup_id(PASSWD, "www-data "), Some(34));
        assert_eq!(lookup_name(PASSWD, 991), Some("hlctrl".to_string()));
        assert_eq!(lookup_name(PASSWD, 1001), Some("dup".to_string()));
        assert_eq!(lookup_name(PASSWD, 7), None);
    }

    #[test]
    fn crlf_is_one_line_ending() {
        assert_eq!(lookup_id("a:x:5:5:::\r\nb:x:6:6:::\r\n", "b"), Some(6));
    }

    #[test]
    fn resolves_through_fixture_files() {
        let dir = tempfile::tempdir().unwrap();
        let passwd = dir.path().join("passwd");
        let group = dir.path().join("group");
        std::fs::write(&passwd, PASSWD).unwrap();
        std::fs::write(&group, "root:x:0:\nhlctrl:x:991:\n").unwrap();
        let db = AccountDb::new(
            passwd.to_str().unwrap().to_string(),
            group.to_str().unwrap().to_string(),
        );
        let name = |s: &str| Account::Name(AccountName::parse(s).unwrap());
        assert_eq!(db.resolve_owner(&name("hlctrl")).unwrap(), 991);
        assert_eq!(db.resolve_group(&name("hlctrl")).unwrap(), 991);
        assert_eq!(db.resolve_owner(&Account::Id(5)).unwrap(), 5);
        assert_eq!(
            db.resolve_group(&name("www-data")).unwrap_err(),
            FsOpError::UnknownAccount {
                field: "group",
                name: "www-data".into()
            }
        );
        assert!(db.uid_exists(991).unwrap());
        assert!(!db.uid_exists(992).unwrap());
        assert_eq!(db.name_of_gid(0).as_deref(), Some("root"));
        // A missing file is an error for a lookup and `None` for a name.
        let missing = AccountDb::new("/nonexistent/passwd", "/nonexistent/group");
        assert!(
            missing
                .uid_of(&AccountName::parse("root").unwrap())
                .is_err()
        );
        assert_eq!(missing.name_of_uid(0), None);
    }
}
