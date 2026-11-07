//! Validated newtypes shared by params and results (§5.2, §6.1, §7.1, §7.8,
//! §8.1, §10.1).
//!
//! Every type here is a value that reaches the helper from a caller. Each one
//! is validated **on decode** (`serde(try_from = "String")`), so a raw string
//! from a request never travels further than the params struct before it is a
//! parsed type or a `schema` error naming the field. Nothing is sanitized: a
//! value is accepted whole or refused.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::stream::Sha256Hex;

/// Why a name or path newtype was refused. The offending value is a name the
/// caller chose, never content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {what} {value:?}: {rule}")]
pub struct NameError {
    /// What was being parsed (`root name`, `rel path`, …).
    pub what: &'static str,
    /// The value as given, truncated to 128 characters.
    pub value: String,
    /// The rule it broke.
    pub rule: &'static str,
}

impl NameError {
    fn new(what: &'static str, value: &str, rule: &'static str) -> Self {
        Self {
            what,
            value: value.chars().take(128).collect(),
            rule,
        }
    }
}

/// Declare a `String`-backed newtype validated by `$validate` on decode.
macro_rules! string_newtype {
    ($(#[$meta:meta])* $name:ident, $what:literal, $validate:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(test, derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parse a caller-supplied value.
            ///
            /// # Errors
            ///
            /// [`NameError`] naming the rule the value broke.
            pub fn parse(s: &str) -> Result<Self, NameError> {
                let check: fn(&str) -> Result<(), &'static str> = $validate;
                check(s).map_err(|rule| NameError::new($what, s, rule))?;
                Ok(Self(s.to_string()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = NameError;
            fn try_from(s: String) -> Result<Self, NameError> {
                Self::parse(&s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

fn is_lower_ident_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-')
}

string_newtype!(
    /// A policy root's name (§5.2): `[a-z][a-z0-9_-]{0,31}`. A lookup key into
    /// `policy.roots`; an unknown name is `not_found`.
    RootName,
    "root name",
    |s| {
        let mut chars = s.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_lowercase()) {
            return Err("must start with [a-z]");
        }
        if s.len() > 32 {
            return Err("at most 32 bytes");
        }
        if !chars.all(is_lower_ident_char) {
            return Err("must match [a-z][a-z0-9_-]{0,31}");
        }
        Ok(())
    }
);

string_newtype!(
    /// A compose project name (§10.1): `[a-z0-9][a-z0-9_-]*`, at most 64
    /// bytes. Resolved against the helper's own enumeration, never used
    /// verbatim.
    ProjectName,
    "project name",
    |s| {
        let mut chars = s.chars();
        if !chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err("must start with [a-z0-9]");
        }
        if s.len() > 64 {
            return Err("at most 64 bytes");
        }
        if !chars.all(is_lower_ident_char) {
            return Err("must match [a-z0-9][a-z0-9_-]*");
        }
        Ok(())
    }
);

string_newtype!(
    /// A compose service name (§5.2, §10.1): `[A-Za-z0-9][A-Za-z0-9_.-]*`,
    /// at most 64 bytes.
    ServiceName,
    "service name",
    |s| {
        let mut chars = s.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) {
            return Err("must start with [A-Za-z0-9]");
        }
        if s.len() > 64 {
            return Err("at most 64 bytes");
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
            return Err("must match [A-Za-z0-9][A-Za-z0-9_.-]*");
        }
        Ok(())
    }
);

string_newtype!(
    /// A bind profile name (§5.2): `[a-z0-9][a-z0-9_-]{0,63}`.
    ProfileName,
    "profile name",
    |s| {
        let mut chars = s.chars();
        if !chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err("must start with [a-z0-9]");
        }
        if s.len() > 64 {
            return Err("at most 64 bytes");
        }
        if !chars.all(is_lower_ident_char) {
            return Err("must match [a-z0-9][a-z0-9_-]{0,63}");
        }
        Ok(())
    }
);

string_newtype!(
    /// A secret's file name (§8.1): one path component, not `.` or `..`, no
    /// `/`, no leading `-`, no NUL or control character, at most 255 bytes.
    /// The target is always `<project dir>/secrets/<name>`.
    SecretName,
    "secret name",
    |s| {
        if s.is_empty() {
            return Err("must not be empty");
        }
        if s == "." || s == ".." {
            return Err("must not be `.` or `..`");
        }
        if s.contains('/') {
            return Err("must be a single file name, without `/`");
        }
        if s.starts_with('-') {
            return Err("must not start with `-`");
        }
        if s.chars().any(char::is_control) {
            return Err("must not contain NUL or control characters");
        }
        if s.len() > 255 {
            return Err("at most 255 bytes");
        }
        Ok(())
    }
);

impl SecretName {
    /// Whether this secret is an env file (`*.env`, §8.1).
    pub fn is_env_file(&self) -> bool {
        crate::env::is_env_file_name(&self.0)
    }
}

string_newtype!(
    /// An account name (§7.1): 1–32 bytes of `[A-Za-z0-9._-]`, not starting
    /// with `-` or `.`, not all digits (a number is an id, never a name).
    AccountName, "account name", |s| {
    if s.is_empty() {
        return Err("must not be empty");
    }
    if s.len() > 32 {
        return Err("at most 32 bytes");
    }
    if s.starts_with(['-', '.']) {
        return Err("must not start with `-` or `.`");
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("must match [A-Za-z0-9._-]{1,32}");
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        return Err("must not be all digits; a numeric id is given as a number");
    }
    Ok(())
});

string_newtype!(
    /// The name of a project lock key (§9.2): the project's directory name
    /// under a `projects = true` root, validated as a path component
    /// (non-empty, at most 255 bytes, no `/`, NUL or control character, not
    /// `.` or `..`) and never normalised. Every `ProjectName` is one; the
    /// reverse does not hold (`Alpha-Site` is a directory, not a compose
    /// project name).
    LockName, "lock name", |s| {
    if s.is_empty() {
        return Err("must not be empty");
    }
    if s.len() > 255 {
        return Err("at most 255 bytes");
    }
    if s.contains('/') {
        return Err("must not contain `/`");
    }
    if s.chars().any(char::is_control) {
        return Err("must not contain NUL or control characters");
    }
    if s == "." || s == ".." {
        return Err("must not be `.` or `..`");
    }
    Ok(())
});

impl From<&ProjectName> for LockName {
    fn from(p: &ProjectName) -> Self {
        Self(p.as_str().to_string())
    }
}

string_newtype!(
    /// The operation-identifying middle of a pre-op snapshot name
    /// (`pre-<slug>-<YYYYmmddTHHMMSS>`, §11.1): `[A-Za-z0-9_.-]+`, at most 64
    /// bytes, no leading `-`, and neither `.` nor `..`. Narrower than a
    /// snapshot name on purpose: it describes what hlctrl emits.
    PreOpSlug,
    "pre-op slug",
    |s| {
        if s.is_empty() {
            return Err("must not be empty");
        }
        if s.len() > 64 {
            return Err("at most 64 bytes");
        }
        if s.starts_with('-') {
            return Err("must not start with `-`");
        }
        if s == "." || s == ".." {
            return Err("must not be `.` or `..`");
        }
        if !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return Err("must match [A-Za-z0-9_.-]+");
        }
        Ok(())
    }
);

/// Whether `s` is a docker object name (volume or network) as docker lists one:
/// `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 255 bytes. The one definition of the
/// rule: the helper's `VolumeName`/`NetworkName` and the node policy's grant
/// `volumes`/`networks` entries both use it, so it lives outside the
/// `server`-only modules.
pub fn is_docker_object_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.len() <= 255
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

// ---------------------------------------------------------------------------
// RelPath and PathRef (§6.1)
// ---------------------------------------------------------------------------

/// A path relative to a policy root (§6.1): non-empty, at most 4096 bytes, no
/// NUL, no leading `/`, no empty, `.` or `..` component, no trailing `/`.
/// The one exception is the whole value `.` ([`RelPath::ROOT`]), which names
/// the root itself; [`crate::ops::check`] refuses it for every mutating
/// operation, so it is usable by read-only ops alone.
///
/// Unlike [`crate::path::NormPath`] nothing is collapsed: a value that is not
/// already in this form is refused, so there is exactly one spelling of every
/// path and the helper never repairs a caller's value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct RelPath(String);

/// `PATH_MAX`.
pub const REL_PATH_MAX: usize = 4096;

impl RelPath {
    /// The spelling that names the root itself.
    pub const ROOT: &'static str = ".";

    /// The root itself.
    pub fn root() -> Self {
        Self(Self::ROOT.to_string())
    }

    /// Whether this names the root itself.
    pub fn is_root(&self) -> bool {
        self.0 == Self::ROOT
    }

    /// Parse a caller-supplied relative path.
    ///
    /// # Errors
    ///
    /// [`NameError`] for every violation of the §6.1 rule.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let err = |rule| NameError::new("rel path", s, rule);
        if s == Self::ROOT {
            return Ok(Self::root());
        }
        if s.is_empty() {
            return Err(err("must not be empty"));
        }
        if s.len() > REL_PATH_MAX {
            return Err(err("at most 4096 bytes"));
        }
        if s.chars().any(char::is_control) {
            return Err(err("must not contain NUL or control characters"));
        }
        if s.starts_with('/') {
            return Err(err("must be relative (no leading `/`)"));
        }
        if s.ends_with('/') {
            return Err(err("must not end with `/`"));
        }
        let mut components = 0usize;
        for component in s.split('/') {
            match component {
                "" => return Err(err("must not contain an empty component (`//`)")),
                "." => return Err(err("must not contain a `.` component")),
                ".." => return Err(err("must not contain a `..` component")),
                _ => {}
            }
            components += 1;
            if components > crate::path::MAX_COMPONENTS {
                return Err(err("has too many components"));
            }
        }
        Ok(Self(s.to_string()))
    }

    /// A single component as a `RelPath`, for callers building a path from a
    /// validated name.
    pub fn from_component(name: &str) -> Result<Self, NameError> {
        if name.contains('/') {
            return Err(NameError::new(
                "rel path",
                name,
                "a component must not contain `/`",
            ));
        }
        if name == Self::ROOT {
            return Err(NameError::new(
                "rel path",
                name,
                "must not be a `.` component",
            ));
        }
        Self::parse(name)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The components, first to last; none for [`RelPath::ROOT`].
    pub fn components(&self) -> impl Iterator<Item = &str> + '_ {
        let root = self.is_root();
        self.0.split('/').filter(move |_| !root)
    }

    /// Number of components; 0 for the root itself.
    pub fn depth(&self) -> usize {
        self.components().count()
    }

    /// `self/rest`, where `rest` is itself a relative path (the root's is
    /// `rest`).
    ///
    /// # Errors
    ///
    /// [`NameError`] when the result is not a valid `RelPath`, or `rest` is
    /// the root spelling.
    pub fn join_rel(&self, rest: &str) -> Result<RelPath, NameError> {
        if rest == Self::ROOT {
            return Err(NameError::new("rel path", rest, "must not be `.`"));
        }
        if self.is_root() {
            RelPath::parse(rest)
        } else {
            RelPath::parse(&format!("{}/{rest}", self.0))
        }
    }

    /// The final component.
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    /// The first component.
    pub fn first(&self) -> &str {
        self.0.split('/').next().unwrap_or(&self.0)
    }

    /// Everything but the final component, or `None` at depth 1 (the parent
    /// is then the root itself) and for the root.
    pub fn parent(&self) -> Option<RelPath> {
        self.0.rsplit_once('/').map(|(p, _)| RelPath(p.to_string()))
    }

    /// `self/name`.
    ///
    /// # Errors
    ///
    /// [`NameError`] when `name` is not a valid single component, or the
    /// result is over the length limit.
    pub fn join(&self, name: &str) -> Result<RelPath, NameError> {
        RelPath::from_component(name)?;
        self.join_rel(name)
    }
}

impl TryFrom<String> for RelPath {
    type Error = NameError;
    fn try_from(s: String) -> Result<Self, NameError> {
        Self::parse(&s)
    }
}

impl From<RelPath> for String {
    fn from(p: RelPath) -> String {
        p.0
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A target path (§6.1): a root to resolve from and a path beneath it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PathRef {
    pub root: RootName,
    pub rel: RelPath,
}

impl fmt::Display for PathRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.root, self.rel)
    }
}

/// An absolute path on the node, in the one spelling a [`RelPath`] has: `/`
/// followed by a relative path (`/etc/nginx/nginx.conf`), or `/` alone. The
/// part after the leading `/` is a [`RelPath`] beneath the host's `/`, so the
/// grammar (no empty, `.` or `..` component, no trailing `/`, no control
/// character, the length and component bounds) is the root form's, rule for
/// rule, and the helper resolves it with the same resolver.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct FsAbsPath(RelPath);

impl FsAbsPath {
    /// Parse a caller-supplied absolute path.
    ///
    /// # Errors
    ///
    /// [`NameError`] (`abs path`) for a value without a leading `/`, or whose
    /// remainder is not a [`RelPath`].
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let err = |rule| NameError::new("abs path", s, rule);
        let Some(rest) = s.strip_prefix('/') else {
            return Err(err("must be absolute (a leading `/`)"));
        };
        if rest.is_empty() {
            return Ok(Self(RelPath::root()));
        }
        if rest.starts_with('/') {
            return Err(err("must not contain an empty component (`//`)"));
        }
        if rest == RelPath::ROOT {
            return Err(err("must not contain a `.` component"));
        }
        RelPath::parse(rest).map(Self).map_err(|e| err(e.rule))
    }

    /// The path beneath `/`; [`RelPath::ROOT`] for `/` itself.
    pub fn rel(&self) -> &RelPath {
        &self.0
    }
}

impl TryFrom<String> for FsAbsPath {
    type Error = NameError;
    fn try_from(s: String) -> Result<Self, NameError> {
        Self::parse(&s)
    }
}

impl From<FsAbsPath> for String {
    fn from(p: FsAbsPath) -> String {
        p.to_string()
    }
}

impl fmt::Display for FsAbsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_root() {
            f.write_str("/")
        } else {
            write!(f, "/{}", self.0)
        }
    }
}

/// The target of a `path.*`, `dir.*` or `file.*` op: a root and a path
/// beneath it (`{"root", "rel"}`, every caller), or an absolute path on the
/// node (`{"abs"}`, an admin only). The absolute form exists on these ops
/// alone: the btrfs, docker and compose params keep [`PathRef`], so no other
/// op can be sent a path outside the roots.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "FsPathRefRepr", into = "FsPathRefRepr")]
pub enum FsPathRef {
    Root(PathRef),
    Abs(FsAbsPath),
}

impl FsPathRef {
    /// The absolute form of `abs`.
    pub fn abs(abs: FsAbsPath) -> Self {
        FsPathRef::Abs(abs)
    }

    /// The path beneath its base: the root of the root form, `/` of the
    /// absolute form.
    pub fn rel(&self) -> &RelPath {
        match self {
            FsPathRef::Root(p) => &p.rel,
            FsPathRef::Abs(a) => a.rel(),
        }
    }

    /// The root form, when this is one.
    pub fn as_root(&self) -> Option<&PathRef> {
        match self {
            FsPathRef::Root(p) => Some(p),
            FsPathRef::Abs(_) => None,
        }
    }
}

impl From<PathRef> for FsPathRef {
    fn from(p: PathRef) -> Self {
        FsPathRef::Root(p)
    }
}

impl fmt::Display for FsPathRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsPathRef::Root(p) => p.fmt(f),
            FsPathRef::Abs(a) => a.fmt(f),
        }
    }
}

/// The wire shape of [`FsPathRef`]: one object whose members say which form
/// it is. A struct rather than an untagged enum, so a refused `rel` or `abs`
/// keeps its own newtype's message.
#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
// Each member is schema'd as its newtype, not as a nullable one: an absent
// member is how a form is told apart, and `null` is never sent.
struct FsPathRefRepr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "RootName"))]
    root: Option<RootName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "RelPath"))]
    rel: Option<RelPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "FsAbsPath"))]
    abs: Option<FsAbsPath>,
}

impl TryFrom<FsPathRefRepr> for FsPathRef {
    type Error = NameError;
    fn try_from(r: FsPathRefRepr) -> Result<Self, NameError> {
        match (r.root, r.rel, r.abs) {
            (Some(root), Some(rel), None) => Ok(FsPathRef::Root(PathRef { root, rel })),
            (None, None, Some(abs)) => Ok(FsPathRef::Abs(abs)),
            (root, rel, abs) => Err(NameError::new(
                "path",
                &format!(
                    "root={} rel={} abs={}",
                    root.is_some(),
                    rel.is_some(),
                    abs.is_some()
                ),
                "must be {root, rel} or {abs}",
            )),
        }
    }
}

impl From<FsPathRef> for FsPathRefRepr {
    fn from(p: FsPathRef) -> Self {
        match p {
            FsPathRef::Root(PathRef { root, rel }) => FsPathRefRepr {
                root: Some(root),
                rel: Some(rel),
                abs: None,
            },
            FsPathRef::Abs(abs) => FsPathRefRepr {
                root: None,
                rel: None,
                abs: Some(abs),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Accounts and modes (§7.1, §7.2)
// ---------------------------------------------------------------------------

/// An owner or group (§7.1): a number is an id, a string is a name.
/// `4294967295` is refused, because it means "unchanged" to `chown(2)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "AccountRepr", into = "AccountRepr")]
pub enum Account {
    Id(u32),
    Name(AccountName),
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
enum AccountRepr {
    Id(u64),
    Name(String),
}

impl TryFrom<AccountRepr> for Account {
    type Error = NameError;
    fn try_from(r: AccountRepr) -> Result<Self, NameError> {
        match r {
            AccountRepr::Id(n) => {
                let id = u32::try_from(n).map_err(|_| {
                    NameError::new("account id", &n.to_string(), "must fit in 32 bits")
                })?;
                if id == u32::MAX {
                    return Err(NameError::new(
                        "account id",
                        &n.to_string(),
                        "4294967295 means `unchanged` to chown(2)",
                    ));
                }
                Ok(Account::Id(id))
            }
            AccountRepr::Name(s) => Ok(Account::Name(AccountName::parse(&s)?)),
        }
    }
}

impl From<Account> for AccountRepr {
    fn from(a: Account) -> Self {
        match a {
            Account::Id(n) => AccountRepr::Id(u64::from(n)),
            Account::Name(n) => AccountRepr::Name(n.into()),
        }
    }
}

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Account::Id(n) => write!(f, "{n}"),
            Account::Name(n) => f.write_str(n.as_str()),
        }
    }
}

/// Permission bits (§7.2): `mode <= 0o7777`. Whether the setuid, setgid and
/// sticky bits are admissible depends on the object's kind and is checked by
/// the op, not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "u32", into = "u32")]
pub struct ModeBits(u32);

impl ModeBits {
    /// Parse a caller-supplied mode.
    ///
    /// # Errors
    ///
    /// [`NameError`] when `mode > 0o7777`.
    pub fn parse(mode: u32) -> Result<Self, NameError> {
        if mode > 0o7777 {
            return Err(NameError::new(
                "mode",
                &format!("{mode:#o}"),
                "must be at most 0o7777",
            ));
        }
        Ok(Self(mode))
    }

    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for ModeBits {
    type Error = NameError;
    fn try_from(m: u32) -> Result<Self, NameError> {
        Self::parse(m)
    }
}

impl From<ModeBits> for u32 {
    fn from(m: ModeBits) -> u32 {
        m.0
    }
}

// ---------------------------------------------------------------------------
// CAS preconditions
// ---------------------------------------------------------------------------

/// A write's precondition: the target is absent, or has this content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "ExpectRepr", into = "ExpectRepr")]
pub enum Expect {
    Absent,
    Sha256(Sha256Hex),
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
enum ExpectRepr {
    Absent { absent: bool },
    Sha256 { sha256: Sha256Hex },
}

impl TryFrom<ExpectRepr> for Expect {
    type Error = NameError;
    fn try_from(r: ExpectRepr) -> Result<Self, NameError> {
        match r {
            ExpectRepr::Absent { absent: true } => Ok(Expect::Absent),
            ExpectRepr::Absent { absent: false } => Err(NameError::new(
                "expect",
                "{absent: false}",
                "`absent` must be true; give `sha256` to expect content",
            )),
            ExpectRepr::Sha256 { sha256 } => Ok(Expect::Sha256(sha256)),
        }
    }
}

impl From<Expect> for ExpectRepr {
    fn from(e: Expect) -> Self {
        match e {
            Expect::Absent => ExpectRepr::Absent { absent: true },
            Expect::Sha256(h) => ExpectRepr::Sha256 { sha256: h },
        }
    }
}

/// A removal's precondition: the target has this content, or any content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "RemoveExpectRepr", into = "RemoveExpectRepr")]
pub enum RemoveExpect {
    Any,
    Sha256(Sha256Hex),
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
enum RemoveExpectRepr {
    Any { any: bool },
    Sha256 { sha256: Sha256Hex },
}

impl TryFrom<RemoveExpectRepr> for RemoveExpect {
    type Error = NameError;
    fn try_from(r: RemoveExpectRepr) -> Result<Self, NameError> {
        match r {
            RemoveExpectRepr::Any { any: true } => Ok(RemoveExpect::Any),
            RemoveExpectRepr::Any { any: false } => Err(NameError::new(
                "expect",
                "{any: false}",
                "`any` must be true; give `sha256` to expect content",
            )),
            RemoveExpectRepr::Sha256 { sha256 } => Ok(RemoveExpect::Sha256(sha256)),
        }
    }
}

impl From<RemoveExpect> for RemoveExpectRepr {
    fn from(e: RemoveExpect) -> Self {
        match e {
            RemoveExpect::Any => RemoveExpectRepr::Any { any: true },
            RemoveExpect::Sha256(h) => RemoveExpectRepr::Sha256 { sha256: h },
        }
    }
}

// ---------------------------------------------------------------------------
// Stat (§7.8)
// ---------------------------------------------------------------------------

/// What an inode is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

/// The stat every result carries (§7.8). `owner` and `group` are present when
/// the reverse lookup in `/etc/passwd` / `/etc/group` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Stat {
    pub kind: Kind,
    pub size: u64,
    pub mtime_ns: i128,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Including the `0o7000` bits.
    pub mode: u32,
    pub nlink: u64,
    pub dev: u64,
    pub ino: u64,
}

/// The `before` / `after` pair every mutating op returns (§7.8). `before` is
/// `None` for a create and `after` is `None` for a remove.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Mutated {
    pub before: Option<Stat>,
    pub after: Option<Stat>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_name_grammar() {
        for ok in ["docker", "a", "pool4-media", "x_1", &"a".repeat(32)] {
            assert!(RootName::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "Docker",
            "1a",
            "-a",
            "a/b",
            "a b",
            &"a".repeat(33),
            "a.b",
        ] {
            assert!(RootName::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn project_and_service_grammar() {
        assert!(ProjectName::parse("my-app_2").is_ok());
        assert!(ProjectName::parse("9lives").is_ok());
        for bad in ["", "My-App", "-x", "a.b", "a/b", &"a".repeat(65)] {
            assert!(ProjectName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ServiceName::parse("Web.1-x_y").is_ok());
        for bad in ["", ".x", "-x", "a/b", "a b", &"a".repeat(65)] {
            assert!(ServiceName::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn secret_name_grammar() {
        for ok in ["db-password", "API_TOKEN", "a.b.c", "app.env", ".hidden"] {
            assert!(SecretName::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "/abs",
            "-x",
            "a\0b",
            "a\nb",
            &"a".repeat(256),
        ] {
            assert!(SecretName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(SecretName::parse("app.env").unwrap().is_env_file());
        assert!(!SecretName::parse("app.env.bak").unwrap().is_env_file());
    }

    #[test]
    fn account_name_grammar() {
        for ok in ["root", "www-data", "user.1", "_svc", "a1"] {
            assert!(AccountName::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in ["", "-x", ".x", "1000", "a b", "a:b", &"a".repeat(33), "ä"] {
            assert!(AccountName::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn account_json_shapes() {
        let id: Account = serde_json::from_str("1000").unwrap();
        assert_eq!(id, Account::Id(1000));
        let zero: Account = serde_json::from_str("0").unwrap();
        assert_eq!(zero, Account::Id(0));
        let name: Account = serde_json::from_str("\"www-data\"").unwrap();
        assert_eq!(name, Account::Name(AccountName::parse("www-data").unwrap()));
        assert!(serde_json::from_str::<Account>("4294967295").is_err());
        assert!(serde_json::from_str::<Account>("4294967296").is_err());
        assert!(serde_json::from_str::<Account>("-1").is_err());
        assert!(serde_json::from_str::<Account>("\"1000\"").is_err());
        assert_eq!(serde_json::to_string(&id).unwrap(), "1000");
        assert_eq!(serde_json::to_string(&name).unwrap(), "\"www-data\"");
    }

    #[test]
    fn rel_path_rule() {
        for ok in [
            "a",
            "a/b",
            "app/compose.yaml",
            ".env",
            "..foo/a..b",
            "a b/c",
        ] {
            assert!(RelPath::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "", "/a", "a/", "a//b", "./a", "a/./b", "../a", "a/..", "a/../b", "a\0b", "..", "./",
            "a/.",
        ] {
            assert!(RelPath::parse(bad).is_err(), "{bad:?}");
        }
        let long = "a".repeat(REL_PATH_MAX + 1);
        assert!(RelPath::parse(&long).is_err());
        let p = RelPath::parse("a/b/c").unwrap();
        assert_eq!(p.depth(), 3);
        assert_eq!(p.file_name(), "c");
        assert_eq!(p.first(), "a");
        assert_eq!(p.parent().unwrap().as_str(), "a/b");
        assert_eq!(RelPath::parse("a").unwrap().parent(), None);
        assert_eq!(p.join("d").unwrap().as_str(), "a/b/c/d");
        assert!(p.join("d/e").is_err());
        assert!(p.join("..").is_err());

        // The whole value `.` is the root itself.
        let root = RelPath::parse(".").unwrap();
        assert!(root.is_root() && !p.is_root());
        assert_eq!(root.depth(), 0);
        assert_eq!(root.components().count(), 0);
        assert_eq!(root.parent(), None);
        assert_eq!(root.join("d").unwrap().as_str(), "d");
        assert_eq!(root.join_rel("d/e").unwrap().as_str(), "d/e");
        assert!(root.join(".").is_err());
        assert!(p.join(".").is_err());
        assert!(RelPath::from_component(".").is_err());
    }

    #[test]
    fn path_ref_json() {
        let v = serde_json::json!({"root": "docker", "rel": "app/compose.yaml"});
        let p: PathRef = serde_json::from_value(v).unwrap();
        assert_eq!(p.root.as_str(), "docker");
        assert_eq!(p.rel.as_str(), "app/compose.yaml");
        let bad = serde_json::json!({"root": "docker", "rel": "/etc/passwd"});
        assert!(serde_json::from_value::<PathRef>(bad).is_err());
        let extra = serde_json::json!({"root": "docker", "rel": "a", "abs": "/x"});
        assert!(serde_json::from_value::<PathRef>(extra).is_err());
    }

    #[test]
    fn fs_abs_path_grammar() {
        for ok in ["/", "/etc", "/etc/nginx/nginx.conf", "/a b/c"] {
            let p = FsAbsPath::parse(ok).unwrap();
            assert_eq!(p.to_string(), ok);
        }
        assert!(FsAbsPath::parse("/").unwrap().rel().is_root());
        assert_eq!(FsAbsPath::parse("/etc/x").unwrap().rel().as_str(), "etc/x");
        for bad in [
            "", "etc", "//", "//etc", "/etc/", "/etc//x", "/.", "/./x", "/etc/..", "/..",
            "/a\u{0}b", "/a\nb",
        ] {
            let e = FsAbsPath::parse(bad).unwrap_err();
            assert_eq!(e.what, "abs path", "{bad:?}");
        }
        let long = format!("/{}", "a/".repeat(2100));
        assert!(FsAbsPath::parse(&long).is_err());
    }

    #[test]
    fn fs_path_ref_json_has_two_forms() {
        let root: FsPathRef =
            serde_json::from_value(serde_json::json!({"root": "docker", "rel": "a"})).unwrap();
        assert!(matches!(&root, FsPathRef::Root(p) if p.rel.as_str() == "a"));
        assert_eq!(
            serde_json::to_value(&root).unwrap(),
            serde_json::json!({"root": "docker", "rel": "a"})
        );
        let abs: FsPathRef =
            serde_json::from_value(serde_json::json!({"abs": "/etc/hosts"})).unwrap();
        assert!(matches!(&abs, FsPathRef::Abs(a) if a.to_string() == "/etc/hosts"));
        assert_eq!(
            serde_json::to_value(&abs).unwrap(),
            serde_json::json!({"abs": "/etc/hosts"})
        );
        for bad in [
            serde_json::json!({"root": "docker", "rel": "a", "abs": "/x"}),
            serde_json::json!({"root": "docker"}),
            serde_json::json!({"rel": "a"}),
            serde_json::json!({"root": "docker", "abs": "/x"}),
            serde_json::json!({}),
            serde_json::json!({"abs": "etc/x"}),
            serde_json::json!({"abs": "/x", "other": 1}),
        ] {
            assert!(
                serde_json::from_value::<FsPathRef>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        // A refused member keeps its own newtype's message.
        let e =
            serde_json::from_value::<FsPathRef>(serde_json::json!({"abs": "/a/../b"})).unwrap_err();
        assert!(e.to_string().contains("invalid abs path"), "{e}");
    }

    #[test]
    fn mode_bits_limit() {
        assert!(ModeBits::parse(0o7777).is_ok());
        assert!(ModeBits::parse(0o10000).is_err());
        assert!(serde_json::from_str::<ModeBits>("4096").is_err());
        assert_eq!(
            serde_json::from_str::<ModeBits>("420").unwrap().bits(),
            0o644
        );
    }

    #[test]
    fn expect_shapes() {
        let a: Expect = serde_json::from_value(serde_json::json!({"absent": true})).unwrap();
        assert_eq!(a, Expect::Absent);
        let h = Sha256Hex::of(b"x");
        let s: Expect = serde_json::from_value(serde_json::json!({"sha256": h.as_str()})).unwrap();
        assert_eq!(s, Expect::Sha256(h.clone()));
        assert!(serde_json::from_value::<Expect>(serde_json::json!({"absent": false})).is_err());
        assert!(serde_json::from_value::<Expect>(serde_json::json!({})).is_err());
        assert!(serde_json::from_value::<Expect>(serde_json::json!({"any": true})).is_err());
        let r: RemoveExpect = serde_json::from_value(serde_json::json!({"any": true})).unwrap();
        assert_eq!(r, RemoveExpect::Any);
        let r: RemoveExpect =
            serde_json::from_value(serde_json::json!({"sha256": h.as_str()})).unwrap();
        assert_eq!(r, RemoveExpect::Sha256(h));
        assert!(
            serde_json::from_value::<RemoveExpect>(serde_json::json!({"absent": true})).is_err()
        );
    }
}
