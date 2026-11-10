//! The `host.*` ops: reads of the node's own configuration, outside every
//! policy root.
//!
//! `host.ref_scan` looks for references to a project's paths and addresses
//! in a closed set of places (systemd units, cron, `/usr/local/{bin,sbin}`,
//! sanoid, `authorized_keys.d`). Every place is compiled in ([`RefScope`]);
//! a request names which ones and what to look for ([`Needle`]), never a
//! path to read.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::method::Method;
use super::ops::Op;
use super::role::{AbsPath, Role};
use super::types::NameError;

/// The most needles one `host.ref_scan` takes.
pub const REF_NEEDLES_MAX: usize = 16;
/// The most files one call reads.
pub const REF_FILES_MAX: usize = 2000;
/// The largest file read; a larger one is skipped.
pub const REF_FILE_BYTES_MAX: u64 = 256 * 1024;
/// The most bytes one call reads in all.
pub const REF_BYTES_MAX: u64 = 16 * 1024 * 1024;
/// The most matches reported.
pub const REF_MATCHES_MAX: usize = 500;
/// The most bytes of a matched line reported.
pub const REF_TEXT_MAX: usize = 256;
/// The most skipped files reported.
pub const REF_SKIPPED_MAX: usize = 200;

fn name_error(what: &'static str, value: &str, rule: &'static str) -> NameError {
    NameError {
        what,
        value: value.chars().take(128).collect(),
        rule,
    }
}

/// `host.ref_scan`. The admin's; a tenant is `denied` (`admin_only`).
pub struct HostRefScan;

impl Op for HostRefScan {
    const METHOD: Method = Method::HostRefScan;
    type Params = RefScanParams;
    type Result = RefScanResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RefScanParams {
    pub needles: Needles,
    pub scopes: Scopes,
    /// Who the request is made for.
    pub role: Role,
}

/// What `host.ref_scan` looks for: a literal, never a pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Needle {
    /// An absolute path of at least two components. It matches where the
    /// byte after it ends a path (`/`, a quote, whitespace, `:` or the end
    /// of the line) and the byte before it does not continue one.
    Path(NeedlePath),
    /// An IPv4 address, or a network in CIDR form, in its canonical
    /// spelling. It matches where no digit or `.` surrounds it.
    Ipv4(Ipv4Needle),
}

impl Needle {
    /// The literal bytes searched for.
    pub fn literal(&self) -> &str {
        match self {
            Needle::Path(p) => p.as_str(),
            Needle::Ipv4(a) => a.as_str(),
        }
    }
}

/// An [`AbsPath`] of at least two components (`/srv` alone would match
/// half the node).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "AbsPath", into = "AbsPath")]
pub struct NeedlePath(AbsPath);

impl NeedlePath {
    /// # Errors
    ///
    /// [`NameError`] for a path that is not normalised or has fewer than two
    /// components.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        Self::try_from(AbsPath::parse(s)?)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<AbsPath> for NeedlePath {
    type Error = NameError;
    fn try_from(p: AbsPath) -> Result<Self, NameError> {
        if p.as_str().matches('/').count() < 2 {
            return Err(name_error(
                "needle path",
                p.as_str(),
                "must have at least two components",
            ));
        }
        Ok(Self(p))
    }
}

impl From<NeedlePath> for AbsPath {
    fn from(p: NeedlePath) -> Self {
        p.0
    }
}

/// `a.b.c.d` or `a.b.c.d/n` (`n` at most 32), canonical: no leading zero,
/// no padding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct Ipv4Needle(String);

impl Ipv4Needle {
    /// # Errors
    ///
    /// [`NameError`] for anything but a canonical address or CIDR.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let bad = || name_error("ipv4 needle", s, "must be a.b.c.d or a.b.c.d/n, canonical");
        let (addr, prefix) = match s.split_once('/') {
            Some((a, n)) => (a, Some(n)),
            None => (s, None),
        };
        let parsed: std::net::Ipv4Addr = addr.parse().map_err(|_| bad())?;
        if parsed.to_string() != addr {
            return Err(bad());
        }
        if let Some(n) = prefix {
            let v: u8 = n.parse().map_err(|_| bad())?;
            if v > 32 || v.to_string() != n {
                return Err(bad());
            }
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Ipv4Needle {
    type Error = NameError;
    fn try_from(s: String) -> Result<Self, NameError> {
        Self::parse(&s)
    }
}

impl From<Ipv4Needle> for String {
    fn from(v: Ipv4Needle) -> String {
        v.0
    }
}

/// 1 to [`REF_NEEDLES_MAX`] needles, no duplicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "Vec<Needle>", into = "Vec<Needle>")]
pub struct Needles(Vec<Needle>);

impl Needles {
    /// # Errors
    ///
    /// [`NameError`] for an empty or oversized list, or a duplicate.
    pub fn new(v: Vec<Needle>) -> Result<Self, NameError> {
        if v.is_empty() || v.len() > REF_NEEDLES_MAX {
            return Err(name_error("needles", "", "must hold 1 to 16 needles"));
        }
        let mut seen = std::collections::HashSet::new();
        if let Some(d) = v.iter().find(|n| !seen.insert(*n)) {
            return Err(name_error("needles", d.literal(), "is named twice"));
        }
        Ok(Self(v))
    }

    pub fn as_slice(&self) -> &[Needle] {
        &self.0
    }
}

impl TryFrom<Vec<Needle>> for Needles {
    type Error = NameError;
    fn try_from(v: Vec<Needle>) -> Result<Self, NameError> {
        Self::new(v)
    }
}

impl From<Needles> for Vec<Needle> {
    fn from(n: Needles) -> Self {
        n.0
    }
}

/// Where `host.ref_scan` looks: each a fixed set of places, compiled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RefScope {
    /// `/etc/systemd/system` and `/usr/local/lib/systemd/system`, three
    /// levels deep (units, drop-ins, `.wants`).
    SystemdUnits,
    /// The files those units name in `Exec*=` and `EnvironmentFile=`:
    /// absolute paths, regular files, no recursion.
    UnitExecTargets,
    /// `/etc/systemd/network`, two levels deep.
    SystemdNetwork,
    /// `/etc/crontab`, `/etc/cron.d`, `/var/spool/cron/crontabs`.
    Cron,
    /// `/usr/local/bin` and `/usr/local/sbin`, one level.
    LocalBin,
    /// The policy's `sanoid.conf`.
    Sanoid,
    /// `/etc/ssh/authorized_keys.d`, one level.
    SshAuthorizedKeys,
}

impl RefScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            RefScope::SystemdUnits => "systemd_units",
            RefScope::UnitExecTargets => "unit_exec_targets",
            RefScope::SystemdNetwork => "systemd_network",
            RefScope::Cron => "cron",
            RefScope::LocalBin => "local_bin",
            RefScope::Sanoid => "sanoid",
            RefScope::SshAuthorizedKeys => "ssh_authorized_keys",
        }
    }
}

impl fmt::Display for RefScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 1 to 7 scopes, no duplicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "Vec<RefScope>", into = "Vec<RefScope>")]
pub struct Scopes(Vec<RefScope>);

impl Scopes {
    /// # Errors
    ///
    /// [`NameError`] for an empty list or a duplicate.
    pub fn new(v: Vec<RefScope>) -> Result<Self, NameError> {
        if v.is_empty() {
            return Err(name_error("scopes", "", "must name at least one scope"));
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(d) = v.iter().find(|s| !seen.insert(**s)) {
            return Err(name_error("scopes", d.as_str(), "is named twice"));
        }
        Ok(Self(v))
    }

    pub fn contains(&self, s: RefScope) -> bool {
        self.0.contains(&s)
    }

    pub fn iter(&self) -> impl Iterator<Item = RefScope> + '_ {
        self.0.iter().copied()
    }
}

impl TryFrom<Vec<RefScope>> for Scopes {
    type Error = NameError;
    fn try_from(v: Vec<RefScope>) -> Result<Self, NameError> {
        Self::new(v)
    }
}

impl From<Scopes> for Vec<RefScope> {
    fn from(s: Scopes) -> Self {
        s.0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct RefScanResult {
    /// At most [`REF_MATCHES_MAX`], in scan order.
    pub matches: Vec<RefMatch>,
    /// More matches were found than reported.
    pub truncated: bool,
    /// Files not read, and why; at most [`REF_SKIPPED_MAX`].
    pub skipped: Vec<RefSkip>,
    pub skipped_truncated: bool,
    /// Symlinks not followed because they point outside their scope (a
    /// unit enabled from `/lib/systemd/system`, ...): counted, not listed.
    pub symlinks_outside: u32,
    /// Regular files read.
    pub files_read: u32,
    /// Matched lines whose text the scrub changed.
    pub redactions: u32,
    /// The node-wide scrub set could not be built whole: a value a skipped
    /// secret file holds would not be scrubbed from `text`.
    pub scrub_incomplete: bool,
}

/// One line that names a needle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct RefMatch {
    pub scope: RefScope,
    /// The file, as found (a symlink's own path when it was followed).
    pub path: String,
    /// 1-based.
    pub line: u32,
    /// The line, cut at [`REF_TEXT_MAX`] bytes, scrubbed (§8.2).
    pub text: String,
    /// The indexes of the needles the line names.
    pub needles: Vec<u8>,
    /// Set when the file is managed by something other than an edit: `nix`
    /// for one in `/nix/store`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<Managed>,
}

/// What manages a file a match was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Managed {
    Nix,
}

/// A file `host.ref_scan` did not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct RefSkip {
    pub scope: RefScope,
    pub path: String,
    pub why: SkipWhy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SkipWhy {
    /// Over [`REF_FILE_BYTES_MAX`].
    TooLarge,
    /// Holds a NUL byte.
    Binary,
    /// The floor or the path policy keeps it from a read.
    Refused,
    /// Not a regular file or directory, or a symlink that could not be
    /// followed.
    NotRegular,
    /// It could not be opened or read.
    Unreadable,
    /// The call's file or byte budget ran out.
    Budget,
    /// The node's policy has no `sanoid` section.
    NoSanoid,
}
