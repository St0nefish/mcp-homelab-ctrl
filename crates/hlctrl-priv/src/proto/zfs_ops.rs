//! Typed params and results of the `zfs.*` (§11.6), `proc.*` and `nfsd.*`
//! (§11.8) ops, and the newtypes only they use.
//!
//! Every caller value is validated on decode: a dataset name must already be
//! canonical (`tank//a` is refused, not normalised), a snapshot name cannot
//! express ZFS's `%` range or `,` list syntax, and a property is either one
//! of a closed set of native names or a user property (`ns:name`). Nothing is
//! sanitized: a value is accepted whole or refused.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::method::Method;
use super::ops::Op;
use super::role::{CallerKind, Role};
use super::types::{Account, ModeBits, NameError, PathRef, PreOpSlug, Stat};
use crate::path::{DatasetName, is_dataset_component_char};

fn refuse(what: &'static str, value: &str, rule: &'static str) -> NameError {
    NameError {
        what,
        value: value.chars().take(128).collect(),
        rule,
    }
}

/// Declare a `String`-backed serde shape (`try_from` / `into`) for a type
/// with `parse` and `Display`.
macro_rules! string_serde {
    ($t:ty) => {
        impl TryFrom<String> for $t {
            type Error = NameError;
            fn try_from(s: String) -> Result<Self, NameError> {
                Self::parse(&s)
            }
        }
        impl From<$t> for String {
            fn from(v: $t) -> String {
                v.to_string()
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Dataset and snapshot names (§11.1)
// ---------------------------------------------------------------------------

/// The longest dataset or snapshot name ZFS accepts (`ZFS_MAX_DATASET_NAME_LEN`
/// is 256 with the NUL).
pub const MAX_ZFS_NAME: usize = 255;

/// A dataset name from the wire: a [`DatasetName`] in its canonical
/// spelling. `tank//a`, `tank/a/` and `./tank` are refused, so the name a
/// caller sends is exactly the name a lock key, a policy rule and `zfs`
/// see.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct Dataset(DatasetName);

impl Dataset {
    /// # Errors
    ///
    /// [`NameError`] for an invalid or non-canonical name.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let d = DatasetName::parse(s)
            .map_err(|_| refuse("dataset name", s, "not a valid dataset name"))?;
        if d.to_string() != s {
            return Err(refuse(
                "dataset name",
                s,
                "not in canonical spelling (no empty, `.` or trailing component)",
            ));
        }
        Ok(Self(d))
    }

    pub fn name(&self) -> &DatasetName {
        &self.0
    }
}

impl From<DatasetName> for Dataset {
    fn from(d: DatasetName) -> Self {
        Self(d)
    }
}

impl fmt::Display for Dataset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

string_serde!(Dataset);

/// Whether `s` is a valid snapshot component (the part after `@`): the
/// dataset-component character set (which has no `@`, `#`, `%`, `,` or
/// `/`), non-empty, no leading `-`, not `.` or `..`.
pub fn is_valid_snap_component(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s != "."
        && s != ".."
        && s.chars().all(is_dataset_component_char)
}

/// `<DatasetName>@<snap>` (§11.1). `snap` cannot contain `@`, `#`, `%`, `,`
/// or `/`, so neither ZFS's `%` range nor its `,` list syntax, nor a
/// bookmark, can be expressed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct SnapshotName {
    dataset: DatasetName,
    snap: String,
}

impl SnapshotName {
    /// # Errors
    ///
    /// [`NameError`] for a value that is not `<canonical dataset>@<snap>`.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let what = "snapshot name";
        if s.len() > MAX_ZFS_NAME {
            return Err(refuse(what, s, "at most 255 bytes"));
        }
        let (ds, snap) = s
            .split_once('@')
            .ok_or_else(|| refuse(what, s, "must be <dataset>@<name>"))?;
        let dataset = Dataset::parse(ds)
            .map_err(|_| refuse(what, s, "the dataset part is not a canonical dataset name"))?
            .0;
        if !is_valid_snap_component(snap) {
            return Err(refuse(
                what,
                s,
                "the name after `@` must match [A-Za-z0-9_.: -]+, without a leading `-`",
            ));
        }
        Ok(Self {
            dataset,
            snap: snap.to_string(),
        })
    }

    /// Build from parts the helper chose (`zfs.snapshot`).
    ///
    /// # Errors
    ///
    /// As [`parse`](Self::parse).
    pub fn new(dataset: &DatasetName, snap: &str) -> Result<Self, NameError> {
        Self::parse(&format!("{dataset}@{snap}"))
    }

    pub fn dataset(&self) -> &DatasetName {
        &self.dataset
    }

    /// The part after `@`.
    pub fn snap(&self) -> &str {
        &self.snap
    }

    /// A pre-op snapshot (`pre-*`, §11.1).
    pub fn is_pre(&self) -> bool {
        self.snap.starts_with(PRE_PREFIX)
    }
}

impl fmt::Display for SnapshotName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.dataset, self.snap)
    }
}

string_serde!(SnapshotName);

/// The literal prefix of every pre-op snapshot (the snapshot reaper anchors
/// on it).
pub const PRE_PREFIX: &str = "pre-";

/// A `zfs hold` tag: 1..=255 bytes, no control character (so a `zfs holds -H`
/// row cannot be forged with a tab or newline), no leading `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct HoldTag(String);

impl HoldTag {
    /// # Errors
    ///
    /// [`NameError`].
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let what = "hold tag";
        if s.is_empty() || s.len() > MAX_ZFS_NAME {
            return Err(refuse(what, s, "1..=255 bytes"));
        }
        if s.starts_with('-') {
            return Err(refuse(what, s, "must not start with `-`"));
        }
        if s.chars().any(char::is_control) {
            return Err(refuse(what, s, "must not contain control characters"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HoldTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

string_serde!(HoldTag);

/// The most digits a [`SnapshotTtl`]'s number may have.
const SNAPSHOT_TTL_MAX_DIGITS: usize = 6;

/// A retention TTL value `zfs.snapshot` stamps on a pre-op ZFS snapshot, in
/// the node's [`TtlProperty`] (`zfs snapshot -o <property>=<ttl>`): the
/// caller's `ttl` param when given, otherwise the node policy's
/// `snapshots.pre_ttl` for a dataset that sets or inherits no TTL property
/// (one that has one gives the snapshot its own), so every `pre-` snapshot
/// has an expiry. The stamp takes effect only if the node's snapshot reaper
/// reads the per-snapshot property: its contract, not verified here.
///
/// The grammar is the reaper's duration: a number with a unit `s`, `m`, `h`,
/// `d`, `w` or `y`. This type accepts a strict subset of it: 1 to 6 digits
/// with no leading zero, and a unit always. `never` and a bare number are
/// refused: a pre-op snapshot must expire, and its unit must be readable on
/// the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct SnapshotTtl(String);

impl SnapshotTtl {
    /// Parse `s`; fails closed, never rewrites.
    ///
    /// # Errors
    ///
    /// The rule `s` broke.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        const RULE: &str = "must be 1 to 6 digits (no leading 0) followed by one unit of \
                            s, m, h, d, w or y, e.g. 14d";
        let Some(unit) = s.chars().last() else {
            return Err(RULE);
        };
        let digits = &s[..s.len() - unit.len_utf8()];
        if !matches!(unit, 's' | 'm' | 'h' | 'd' | 'w' | 'y')
            || digits.is_empty()
            || digits.len() > SNAPSHOT_TTL_MAX_DIGITS
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(RULE);
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SnapshotTtl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for SnapshotTtl {
    type Error = NameError;
    fn try_from(s: String) -> Result<Self, NameError> {
        Self::parse(&s).map_err(|rule| refuse("snapshot ttl", &s, rule))
    }
}

impl From<SnapshotTtl> for String {
    fn from(v: SnapshotTtl) -> String {
        v.0
    }
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

/// A ZFS user property: `ns:name`, `[a-z0-9_.:-]`, at most 256 bytes, with a
/// `:` that is neither first nor last, starting with `[a-z0-9_]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct UserProp(String);

impl UserProp {
    /// # Errors
    ///
    /// [`NameError`].
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let what = "user property";
        if s.is_empty() || s.len() > 256 {
            return Err(refuse(what, s, "1..=256 bytes"));
        }
        if !s.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':' | '-')
        }) {
            return Err(refuse(what, s, "must match [a-z0-9_.:-]+"));
        }
        if !s
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(refuse(what, s, "must start with [a-z0-9_]"));
        }
        if !s.contains(':') || s.ends_with(':') {
            return Err(refuse(what, s, "must be ns:name"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UserProp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

string_serde!(UserProp);

/// The longest user property value accepted (ZFS's limit is 8191 bytes).
pub const MAX_USER_PROP_VALUE: usize = 8191;

macro_rules! native_props {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $wire:literal,)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($variant,)*
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $wire,)*
                }
            }

            pub fn from_wire(s: &str) -> Option<Self> {
                match s {
                    $($wire => Some($name::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

native_props!(
    /// The native properties `zfs.get` may read: the read allow-list. Nothing
    /// here names a key location or other host path a policy did not grant.
    ReadProp {
        Type => "type",
        Creation => "creation",
        Used => "used",
        Available => "available",
        Referenced => "referenced",
        Compressratio => "compressratio",
        Mounted => "mounted",
        Origin => "origin",
        Quota => "quota",
        Reservation => "reservation",
        Recordsize => "recordsize",
        Mountpoint => "mountpoint",
        Sharenfs => "sharenfs",
        Checksum => "checksum",
        Compression => "compression",
        Atime => "atime",
        Relatime => "relatime",
        Readonly => "readonly",
        Canmount => "canmount",
        Xattr => "xattr",
        Acltype => "acltype",
        Copies => "copies",
        Refquota => "refquota",
        Refreservation => "refreservation",
        Usedbysnapshots => "usedbysnapshots",
        Usedbydataset => "usedbydataset",
        Usedbychildren => "usedbychildren",
        Logicalused => "logicalused",
        Logicalreferenced => "logicalreferenced",
        Encryption => "encryption",
        Keystatus => "keystatus",
        Snapdir => "snapdir",
        Written => "written",
        Createtxg => "createtxg",
        Guid => "guid",
        Volsize => "volsize",
        Sync => "sync",
        Primarycache => "primarycache",
    }
);

native_props!(
    /// The native properties `zfs.create`, `zfs.set` and `zfs.inherit` may
    /// change (§11.6). `encryption` is not representable (it cannot change
    /// after a create). The ones [`SetNative::admin_only`] names are an
    /// admin's alone: a tenant is refused them as an unsettable property. A
    /// `sharenfs` value takes the closed grammar of [`check_sharenfs`] for a
    /// tenant and the wider one of [`check_sharenfs_admin`] for an admin.
    SetNative {
        Compression => "compression",
        Recordsize => "recordsize",
        Atime => "atime",
        Relatime => "relatime",
        Quota => "quota",
        Refquota => "refquota",
        Reservation => "reservation",
        Refreservation => "refreservation",
        Xattr => "xattr",
        Acltype => "acltype",
        Sharenfs => "sharenfs",
        Mountpoint => "mountpoint",
        Readonly => "readonly",
        Canmount => "canmount",
        Snapdir => "snapdir",
        Copies => "copies",
        Sync => "sync",
        Primarycache => "primarycache",
        Volsize => "volsize",
    }
);

impl SetNative {
    /// Whether only an admin may set or inherit this property. A
    /// `mountpoint` moves a mount (the helper keeps it beneath a policy
    /// root), `readonly` and `canmount` can take a service's data away, and
    /// the rest change how a dataset stores what it holds.
    pub const fn admin_only(self) -> bool {
        match self {
            SetNative::Mountpoint
            | SetNative::Readonly
            | SetNative::Canmount
            | SetNative::Snapdir
            | SetNative::Copies
            | SetNative::Sync
            | SetNative::Primarycache
            | SetNative::Volsize => true,
            SetNative::Compression
            | SetNative::Recordsize
            | SetNative::Atime
            | SetNative::Relatime
            | SetNative::Quota
            | SetNative::Refquota
            | SetNative::Reservation
            | SetNative::Refreservation
            | SetNative::Xattr
            | SetNative::Acltype
            | SetNative::Sharenfs => false,
        }
    }
}

/// A property `zfs.get` reads: an allow-listed native one or a user one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub enum PropName {
    Native(ReadProp),
    User(UserProp),
}

impl PropName {
    /// # Errors
    ///
    /// [`NameError`] for a native name off the read allow-list, or an
    /// invalid user property.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        if s.contains(':') {
            return UserProp::parse(s).map(PropName::User);
        }
        ReadProp::from_wire(s)
            .map(PropName::Native)
            .ok_or_else(|| refuse("property", s, "not a readable property"))
    }

    pub fn as_str(&self) -> &str {
        match self {
            PropName::Native(p) => p.as_str(),
            PropName::User(u) => u.as_str(),
        }
    }
}

impl fmt::Display for PropName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

string_serde!(PropName);

/// The retention TTL property a node's policy names by default
/// (`snapshots.ttl_property`).
pub const DEFAULT_TTL_PROPERTY: &str = "dredge:ttl";

/// The ZFS user property a node's snapshot reaper reads a `pre-` snapshot's
/// retention TTL from (`snapshots.ttl_property` in the node policy, default
/// [`DEFAULT_TTL_PROPERTY`]), and through it the reserved namespace: every
/// user property that shares its namespace (the text up to and including its
/// first `:`).
///
/// For a tenant, `zfs.create`, `zfs.set` and `zfs.inherit` refuse every
/// property in the reserved namespace (`denied`, rule `reserved_property`): a
/// short TTL makes the reaper destroy every `pre-` recovery point of the
/// dataset and its children, a snapshot destroy without
/// `zfs.destroy_snapshot`'s approval. An admin may set and inherit them; a
/// value of the TTL property itself must be a [`SnapshotTtl`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct TtlProperty(UserProp);

impl TtlProperty {
    /// A user property name ([`UserProp::parse`]).
    ///
    /// # Errors
    ///
    /// [`NameError`].
    pub fn parse(s: &str) -> Result<Self, NameError> {
        UserProp::parse(s).map(Self)
    }

    /// The property itself.
    pub fn prop(&self) -> &UserProp {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The reserved namespace: the property's text up to and including its
    /// first `:` (`dredge:` for `dredge:ttl`).
    pub fn namespace(&self) -> &str {
        let s = self.0.as_str();
        let end = s.find(':').map_or(s.len(), |i| i + 1);
        &s[..end]
    }

    /// Whether `prop` is a user property in the reserved
    /// [`namespace`](Self::namespace), which only an admin may set or
    /// inherit.
    pub fn reserves(&self, prop: &SetProp) -> bool {
        matches!(prop, SetProp::User(u) if u.as_str().starts_with(self.namespace()))
    }

    /// The rule a value of `prop` keeps beyond the caller's own grammar
    /// ([`SetProp::check_value_for`]): the TTL property's value must be a
    /// [`SnapshotTtl`]; any other property's is unconstrained here.
    ///
    /// # Errors
    ///
    /// The rule the value broke.
    pub fn check_value(&self, prop: &SetProp, value: &str) -> Result<(), &'static str> {
        match prop {
            SetProp::User(u) if *u == self.0 => SnapshotTtl::parse(value).map(|_| ()),
            _ => Ok(()),
        }
    }
}

impl Default for TtlProperty {
    fn default() -> Self {
        Self::parse(DEFAULT_TTL_PROPERTY).expect("the default TTL property is a user property")
    }
}

impl fmt::Display for TtlProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

string_serde!(TtlProperty);

/// A property `zfs.create`, `zfs.set` and `zfs.inherit` may name; one in a
/// node's reserved namespace ([`TtlProperty::reserves`]) parses, and the ops
/// refuse it to a tenant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub enum SetProp {
    Native(SetNative),
    User(UserProp),
}

impl SetProp {
    /// # Errors
    ///
    /// [`NameError`] for a property that cannot be set through the helper.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        if s.contains(':') {
            return UserProp::parse(s).map(SetProp::User);
        }
        SetNative::from_wire(s)
            .map(SetProp::Native)
            .ok_or_else(|| refuse("property", s, "not a settable property"))
    }

    pub fn as_str(&self) -> &str {
        match self {
            SetProp::Native(p) => p.as_str(),
            SetProp::User(u) => u.as_str(),
        }
    }

    /// The same property as `zfs.get` names it.
    pub fn read_name(&self) -> PropName {
        match self {
            SetProp::Native(n) => PropName::Native(
                ReadProp::from_wire(n.as_str()).expect("every settable native prop is readable"),
            ),
            SetProp::User(u) => PropName::User(u.clone()),
        }
    }

    /// Whether a caller of kind `caller` may name this property in
    /// `zfs.create`, `zfs.set` or `zfs.inherit` on a node whose TTL property
    /// is `ttl`: an admin any, a tenant none that is
    /// [`SetNative::admin_only`] or [reserved](TtlProperty::reserves).
    pub fn settable_by(&self, caller: CallerKind, ttl: &TtlProperty) -> bool {
        match (caller, self) {
            (CallerKind::Admin, _) => true,
            (CallerKind::Tenant, SetProp::Native(n)) => !n.admin_only(),
            (CallerKind::Tenant, SetProp::User(_)) => !ttl.reserves(self),
        }
    }

    /// [`check_value`](Self::check_value) for a caller of kind `caller`: an
    /// admin's `sharenfs` takes [`check_sharenfs_admin`]. Whether the caller
    /// may name the property at all is [`settable_by`](Self::settable_by);
    /// the node's TTL property adds its own rule
    /// ([`TtlProperty::check_value`]).
    ///
    /// # Errors
    ///
    /// The rule the value broke.
    pub fn check_value_for(&self, value: &str, caller: CallerKind) -> Result<(), &'static str> {
        match (caller, self) {
            (CallerKind::Admin, SetProp::Native(SetNative::Sharenfs)) => {
                check_sharenfs_admin(value)
            }
            _ => self.check_value(value),
        }
    }

    /// Validate `value` for this property (§11.6, "validated per prop"), by
    /// the strictest caller's rule: a tenant's `sharenfs` grammar.
    /// Numbers are plain decimal bytes; no suffix, no sign.
    ///
    /// # Errors
    ///
    /// The rule the value broke.
    pub fn check_value(&self, value: &str) -> Result<(), &'static str> {
        let one_of = |set: &[&str], rule| {
            if set.contains(&value) {
                Ok(())
            } else {
                Err(rule)
            }
        };
        match self {
            SetProp::Native(SetNative::Compression) => {
                if is_compression(value) {
                    Ok(())
                } else {
                    Err(
                        "compression: off, on, lz4, lzjb, zle, gzip[-1..9], zstd[-1..19], zstd-fast[-N]",
                    )
                }
            }
            SetProp::Native(SetNative::Recordsize) => match decimal(value) {
                Some(n) if n.is_power_of_two() && (512..=16 * 1024 * 1024).contains(&n) => Ok(()),
                _ => Err("recordsize: a power of two from 512 to 16777216, in bytes"),
            },
            SetProp::Native(SetNative::Atime | SetNative::Relatime) => {
                one_of(&["on", "off"], "must be on or off")
            }
            SetProp::Native(SetNative::Quota | SetNative::Refquota | SetNative::Reservation) => {
                size_or_none(value, false)
            }
            SetProp::Native(SetNative::Refreservation) => size_or_none(value, true),
            SetProp::Native(SetNative::Xattr) => {
                one_of(&["on", "off", "sa", "dir"], "xattr: on, off, sa or dir")
            }
            SetProp::Native(SetNative::Acltype) => one_of(
                &["off", "noacl", "posix", "posixacl", "nfsv4"],
                "acltype: off, noacl, posix, posixacl or nfsv4",
            ),
            SetProp::Native(SetNative::Sharenfs) => check_sharenfs(value),
            SetProp::Native(SetNative::Mountpoint) => {
                if value == "none" || value == "legacy" || MountpointPath::parse(value).is_ok() {
                    Ok(())
                } else {
                    Err("mountpoint: none, legacy, or a normalized absolute path")
                }
            }
            SetProp::Native(SetNative::Readonly) => one_of(&["on", "off"], "must be on or off"),
            SetProp::Native(SetNative::Canmount) => {
                one_of(&["on", "off", "noauto"], "canmount: on, off or noauto")
            }
            SetProp::Native(SetNative::Snapdir) => one_of(
                &["hidden", "visible", "disabled"],
                "snapdir: hidden, visible or disabled",
            ),
            SetProp::Native(SetNative::Copies) => one_of(&["1", "2", "3"], "copies: 1, 2 or 3"),
            SetProp::Native(SetNative::Sync) => one_of(
                &["standard", "always", "disabled"],
                "sync: standard, always or disabled",
            ),
            SetProp::Native(SetNative::Primarycache) => one_of(
                &["all", "none", "metadata"],
                "primarycache: all, none or metadata",
            ),
            SetProp::Native(SetNative::Volsize) => match decimal(value) {
                Some(n) if n > 0 => Ok(()),
                _ => Err("volsize: a positive size in bytes"),
            },
            SetProp::User(_) => {
                if value.len() > MAX_USER_PROP_VALUE {
                    Err("a user property value is at most 8191 bytes")
                } else if value.chars().any(char::is_control) {
                    Err("a user property value must not contain control characters")
                } else if value.starts_with('-') {
                    Err("a user property value must not start with `-`")
                } else {
                    Ok(())
                }
            }
        }
    }
}

impl fmt::Display for SetProp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

string_serde!(SetProp);

/// Plain decimal digits as a `u64`: no sign, no suffix, no leading zero.
fn decimal(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

fn size_or_none(v: &str, auto: bool) -> Result<(), &'static str> {
    if v == "none" || (auto && v == "auto") {
        return Ok(());
    }
    match decimal(v) {
        Some(n) if n > 0 => Ok(()),
        _ if auto => Err("none, auto, or a positive size in bytes"),
        _ => Err("none, or a positive size in bytes"),
    }
}

/// The longest `sharenfs` value accepted.
pub const MAX_SHARENFS: usize = 1024;

/// The `sharenfs` options that take no value. Bare `ro` and `rw` are not
/// among them: without a client list they export to every host.
const SHARENFS_FLAGS: &[&str] = &[
    "sync",
    "async",
    "wdelay",
    "no_wdelay",
    "root_squash",
    "no_root_squash",
    "all_squash",
    "no_all_squash",
    "secure",
    "insecure",
    "subtree_check",
    "no_subtree_check",
    "crossmnt",
    "hide",
    "nohide",
    "no_acl",
];

/// The NFS security flavors `sec=` may list.
const SHARENFS_SEC: &[&str] = &["sys", "krb5", "krb5i", "krb5p", "none"];

const SHARENFS_RULE: &str = "sharenfs: off, or comma-separated NFS options naming their \
    clients: at least one ro=<clients> or rw=<clients>, plus any of \
    sec=<sys|krb5|krb5i|krb5p|none>[:...], anonuid=<n>, anongid=<n>, sync, async, wdelay, \
    no_wdelay, root_squash, no_root_squash, all_squash, no_all_squash, secure, insecure, \
    subtree_check, no_subtree_check, crossmnt, hide, nohide, no_acl; clients are `:`-separated \
    host names or IPv4 addresses, each optionally `@`-prefixed and with a `/1`..`/32` prefix; \
    `on`, bare ro or rw, a `/0` network, wildcards, spaces and other characters are refused; \
    at most 1024 bytes";

/// Validate a `sharenfs` value: `off`, or a comma-separated list of options
/// from a closed set that names its clients. Every export names who it is
/// for: at least one `rw=`/`ro=` client list is required, and `on`, bare
/// `rw`/`ro` and a `/0` network, each an export to every host, are refused.
/// A client list is `:`-separated host names or IPv4 addresses (an `@`
/// prefix and a `/1..=32` prefix allowed, as ZFS on Linux writes networks);
/// a wildcard, an IPv6 address, a quote or any other character fails the
/// whole value. Nothing is altered.
fn check_sharenfs(v: &str) -> Result<(), &'static str> {
    if v == "off" {
        return Ok(());
    }
    if v.is_empty() || v.len() > MAX_SHARENFS {
        return Err(SHARENFS_RULE);
    }
    let names_clients = v
        .split(',')
        .any(|opt| opt.starts_with("rw=") || opt.starts_with("ro="));
    let ok = names_clients
        && v.split(',').all(|opt| match opt.split_once('=') {
            None => SHARENFS_FLAGS.contains(&opt),
            Some(("rw" | "ro", clients)) => {
                !clients.is_empty() && clients.split(':').all(nfs_client)
            }
            Some(("sec", flavors)) => flavors.split(':').all(|f| SHARENFS_SEC.contains(&f)),
            Some(("anonuid" | "anongid", id)) => {
                decimal(id).is_some_and(|n| n <= u64::from(u32::MAX))
            }
            Some(_) => false,
        });
    if ok { Ok(()) } else { Err(SHARENFS_RULE) }
}

/// The `sharenfs` grammar of an admin (H5.7): [`check_sharenfs`]'s, plus
/// what exports to every host or to many, which the owner may choose: `on`,
/// bare `ro`/`rw`, a `/0` network, a host-name wildcard (`*`, `?`) and IPv6
/// addresses (an optional `/0..=128` prefix). The option set is the same
/// closed one; nothing outside it, no space and no quote is accepted, and
/// nothing is altered.
///
/// # Errors
///
/// The rule the value broke.
pub fn check_sharenfs_admin(v: &str) -> Result<(), &'static str> {
    const RULE: &str = "sharenfs: off, on, or comma-separated NFS options from the closed set \
        (ro, rw, ro=<clients>, rw=<clients>, sec=, anonuid=, anongid= and the flags); clients \
        are `:`-separated host names (`*` and `?` wildcards allowed), IPv4 addresses with an \
        optional `/0`..`/32` prefix, or bracket-free IPv6 addresses with an optional \
        `/0`..`/128` prefix, each optionally `@`-prefixed; at most 1024 bytes";
    if v == "off" || v == "on" {
        return Ok(());
    }
    if v.is_empty() || v.len() > MAX_SHARENFS {
        return Err(RULE);
    }
    let ok = v.split(',').all(|opt| match opt.split_once('=') {
        None => opt == "ro" || opt == "rw" || SHARENFS_FLAGS.contains(&opt),
        Some(("rw" | "ro", clients)) => {
            !clients.is_empty() && split_clients(clients).iter().all(|c| nfs_client_admin(c))
        }
        Some(("sec", flavors)) => flavors.split(':').all(|f| SHARENFS_SEC.contains(&f)),
        Some(("anonuid" | "anongid", id)) => decimal(id).is_some_and(|n| n <= u64::from(u32::MAX)),
        Some(_) => false,
    });
    if ok { Ok(()) } else { Err(RULE) }
}

/// A `:`-separated client list, where an IPv6 address keeps its own `:`s:
/// a run of pieces that each parse as IPv6 hex groups is rejoined when the
/// joined text is an IPv6 address (with an optional prefix).
fn split_clients(clients: &str) -> Vec<String> {
    let pieces: Vec<&str> = clients.split(':').collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < pieces.len() {
        // The longest run from `i` that is an IPv6 address.
        let found = (i + 2..=pieces.len())
            .rev()
            .find(|&j| ipv6_client(&pieces[i..j].join(":")));
        match found {
            Some(j) => {
                out.push(pieces[i..j].join(":"));
                i = j;
            }
            None => {
                out.push(pieces[i].to_string());
                i += 1;
            }
        }
    }
    out
}

/// An IPv6 address, optionally `@`-prefixed, with an optional `/0..=128`.
fn ipv6_client(c: &str) -> bool {
    let c = c.strip_prefix('@').unwrap_or(c);
    let (addr, len) = match c.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (c, None),
    };
    addr.parse::<std::net::Ipv6Addr>().is_ok()
        && len.is_none_or(|l| {
            (l == "0" || decimal(l).is_some()) && l.parse::<u8>().is_ok_and(|n| n <= 128)
        })
}

/// One client of an admin's export: [`nfs_client`]'s, a `/0` network, a
/// host name with `*`/`?` wildcards, or an IPv6 address.
fn nfs_client_admin(c: &str) -> bool {
    if nfs_client(c) || ipv6_client(c) {
        return true;
    }
    let bare = c.strip_prefix('@').unwrap_or(c);
    if let Some((addr, len)) = bare.split_once('/') {
        return addr.parse::<std::net::Ipv4Addr>().is_ok() && len == "0";
    }
    bare == "*"
        || (bare.len() <= 253
            && bare.bytes().any(|b| b == b'*' || b == b'?')
            && bare.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'*' | b'?'))
            }))
}

/// One NFS client: a host name or an IPv4 address, either optionally
/// `@`-prefixed; an address may carry a `/1..=32` prefix length (`/0` is
/// every host).
fn nfs_client(c: &str) -> bool {
    let c = c.strip_prefix('@').unwrap_or(c);
    if let Some((addr, len)) = c.split_once('/') {
        return addr.parse::<std::net::Ipv4Addr>().is_ok()
            && decimal(len).is_some_and(|n| (1..=32).contains(&n));
    }
    if c.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // A host name: dot-separated labels of letters, digits and `-`, none
    // empty or starting or ending with `-`, with at least one letter, so a
    // malformed IPv4 address is refused rather than looked up as a name.
    c.len() <= 253
        && c.bytes().any(|b| b.is_ascii_alphabetic())
        && c.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_compression(v: &str) -> bool {
    let level = |s: &str, max: u64| decimal(s).is_some_and(|n| (1..=max).contains(&n));
    match v {
        "off" | "on" | "lz4" | "lzjb" | "zle" | "gzip" | "zstd" | "zstd-fast" => true,
        _ => {
            if let Some(n) = v.strip_prefix("zstd-fast-") {
                decimal(n).is_some_and(|n| {
                    (1..=10).contains(&n) || (n <= 100 && n % 10 == 0) || n == 500 || n == 1000
                })
            } else if let Some(n) = v.strip_prefix("zstd-") {
                level(n, 19)
            } else if let Some(n) = v.strip_prefix("gzip-") {
                level(n, 9)
            } else {
                false
            }
        }
    }
}

/// An absolute mountpoint a `zfs.create` caller asks for: normalized (no
/// empty, `.` or `..` component, no trailing `/`), no `,` or `=`, no control
/// character, at most 4096 bytes. Policy is applied by the helper.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct MountpointPath(String);

impl MountpointPath {
    /// # Errors
    ///
    /// [`NameError`].
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let what = "mountpoint";
        if s.len() > 4096 {
            return Err(refuse(what, s, "at most 4096 bytes"));
        }
        let Some(rest) = s.strip_prefix('/') else {
            return Err(refuse(what, s, "must be absolute"));
        };
        if rest.is_empty() {
            return Err(refuse(what, s, "must not be `/`"));
        }
        if rest
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
        {
            return Err(refuse(what, s, "must be normalized"));
        }
        if s.contains([',', '=']) {
            return Err(refuse(what, s, "must not contain `,` or `=`"));
        }
        if s.chars().any(char::is_control) {
            return Err(refuse(what, s, "must not contain control characters"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MountpointPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

string_serde!(MountpointPath);

/// One property's value and source, as `zfs get -Hp` reports them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PropValue {
    pub value: String,
    /// `local`, `default`, `inherited from <ds>`, `received`, `temporary`, or
    /// `-`.
    pub source: String,
}

/// The empty result `{}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Empty {}

// ---------------------------------------------------------------------------
// zfs.pools
// ---------------------------------------------------------------------------

/// `zfs.pools`.
pub struct ZfsPools;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Pool {
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    /// Percent.
    pub capacity: u64,
    pub health: String,
    /// Percent; absent when the pool does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragmentation: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PoolsResult {
    pub pools: Vec<Pool>,
    /// Pools whose root dataset the policy hides.
    pub hidden: u32,
}

impl Op for ZfsPools {
    const METHOD: Method = Method::ZfsPools;
    type Params = super::ops::NoParams;
    type Result = PoolsResult;
}

// ---------------------------------------------------------------------------
// zfs.list
// ---------------------------------------------------------------------------

/// `zfs.list`.
pub struct ZfsList;

/// `-d N` (`0..=16`) or `-r`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ListDepth {
    Exact(ZfsDepthN),
    Recursive,
}

/// `zfs list -d` depth: `0..=16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "u32", into = "u32")]
pub struct ZfsDepthN(u32);

impl ZfsDepthN {
    pub const MAX: u32 = 16;
    /// `-d 0`: the dataset itself.
    pub const ZERO: Self = Self(0);

    /// # Errors
    ///
    /// [`NameError`] above 16.
    pub fn parse(v: u32) -> Result<Self, NameError> {
        if v <= Self::MAX {
            Ok(Self(v))
        } else {
            Err(refuse("depth", &v.to_string(), "must be in 0..=16"))
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for ZfsDepthN {
    type Error = NameError;
    fn try_from(v: u32) -> Result<Self, NameError> {
        Self::parse(v)
    }
}

impl From<ZfsDepthN> for u32 {
    fn from(v: ZfsDepthN) -> u32 {
        v.0
    }
}

/// Which columns `zfs.list` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ListView {
    /// `name,used,avail,refer,usedsnap,mountpoint,mounted`.
    Report,
    /// `name,type,mountpoint,mounted,sharenfs,origin`.
    Hierarchy,
    /// `name,mountpoint`.
    Mountpoints,
    /// `name`.
    Names,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsListParams {
    pub root: Dataset,
    pub depth: ListDepth,
    pub view: ListView,
}

/// `filesystem` or `volume`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DatasetType {
    Filesystem,
    Volume,
}

/// One `zfs list` row. Only the view's columns are present.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DatasetRow {
    pub name: String,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<DatasetType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avail: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refer: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usedsnap: Option<u64>,
    /// As ZFS prints it: a path, `none`, `legacy`, or `-` for a volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<String>,
    /// Absent for a volume (`-`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mounted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sharenfs: Option<String>,
    /// The clone origin; absent for a non-clone, or when the origin's dataset
    /// is hidden by the policy (then `origin_hidden` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub origin_hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsListResult {
    pub rows: Vec<DatasetRow>,
    /// Rows the policy hides (§11.1).
    pub hidden: u32,
}

impl Op for ZfsList {
    const METHOD: Method = Method::ZfsList;
    type Params = ZfsListParams;
    type Result = ZfsListResult;
}

// ---------------------------------------------------------------------------
// zfs.snapshots, zfs.holds, zfs.get
// ---------------------------------------------------------------------------

/// `zfs.snapshots`.
pub struct ZfsSnapshots;

/// The only prefix filter `zfs.snapshots` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub enum SnapshotPrefix {
    #[serde(rename = "pre-")]
    Pre,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsSnapshotsParams {
    pub root: Dataset,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<SnapshotPrefix>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SnapshotRow {
    pub name: SnapshotName,
    pub userrefs: u64,
    /// Clones the policy shows.
    pub clones: Vec<String>,
    /// Clones the policy hides.
    #[serde(default)]
    pub clones_hidden: u32,
    /// Seconds since the epoch.
    pub creation: u64,
    /// The transaction group: the creation order.
    pub createtxg: u64,
    /// The snapshot's `guid`: the same on a source and on every replica
    /// `zfs send` made of it. Absent from a helper that does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsSnapshotsResult {
    /// In creation order (`createtxg`).
    pub snapshots: Vec<SnapshotRow>,
    pub hidden: u32,
}

impl Op for ZfsSnapshots {
    const METHOD: Method = Method::ZfsSnapshots;
    type Params = ZfsSnapshotsParams;
    type Result = ZfsSnapshotsResult;
}

/// `zfs.holds`.
pub struct ZfsHolds;

/// The most snapshots one `zfs.holds` names.
pub const HOLDS_MAX: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsHoldsParams {
    pub snapshots: Vec<SnapshotName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HoldRow {
    pub snapshot: SnapshotName,
    pub tag: String,
    /// As `zfs holds` prints it.
    pub timestamp: String,
}

impl Op for ZfsHolds {
    const METHOD: Method = Method::ZfsHolds;
    type Params = ZfsHoldsParams;
    type Result = Vec<HoldRow>;
}

// ---------------------------------------------------------------------------
// zfs.diff
// ---------------------------------------------------------------------------

/// `zfs.diff`: what changed in one dataset between two of its snapshots
/// (`zfs diff -H -F <from> <to>`). Never against the live filesystem.
pub struct ZfsDiff;

/// The entries one `zfs.diff` returns when the caller names no `limit`.
pub const DIFF_LIMIT_DEFAULT: u32 = 1000;
/// The most entries one `zfs.diff` returns.
pub const DIFF_LIMIT_MAX: u32 = 10_000;
/// The most path bytes one `zfs.diff` result carries (`path` plus
/// `new_path`, every entry): the result stays well inside a response line.
pub const DIFF_PATH_BYTES_MAX: usize = 8 * 1024 * 1024;
/// The most hidden rows one `zfs.diff` reads past: a diff the policy hides
/// almost entirely stops there, `truncated`, rather than reading on without
/// bound.
pub const DIFF_HIDDEN_MAX: u64 = 10 * DIFF_LIMIT_MAX as u64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsDiffParams {
    /// The dataset both snapshots belong to.
    pub dataset: Dataset,
    /// The older snapshot.
    pub from: SnapshotName,
    /// The newer snapshot. Always a snapshot: the live filesystem is not
    /// diffed.
    pub to: SnapshotName,
    /// The most entries returned: 1..=[`DIFF_LIMIT_MAX`], default
    /// [`DIFF_LIMIT_DEFAULT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Who the request is made for: a changed path is listed when this
    /// caller may read it.
    pub role: Role,
}

/// How a path changed (`zfs diff`'s first column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DiffChange {
    /// `M`: contents, metadata or link count changed.
    Modified,
    /// `+`.
    Added,
    /// `-`.
    Removed,
    /// `R`: `path` is the old name, `new_path` the new one.
    Renamed,
}

/// What the changed path is (`zfs diff -F`'s type column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DiffKind {
    /// `F`.
    File,
    /// `/`.
    Dir,
    /// `@`.
    Symlink,
    /// `B`.
    Block,
    /// `C`.
    Char,
    /// `|`.
    Fifo,
    /// `=`.
    Socket,
    /// `>` (illumos).
    Door,
    /// `P` (illumos).
    Port,
    /// `?`: a type `zfs diff` does not name.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffEntry {
    pub change: DiffChange,
    pub kind: DiffKind,
    /// Absolute, as mounted on the node.
    pub path: String,
    /// `renamed` only: the new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_path: Option<String>,
    /// `modified` only, when the change was to the link count: by how much.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_delta: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsDiffResult {
    /// In `zfs diff`'s order.
    pub entries: Vec<DiffEntry>,
    /// `zfs diff` was stopped before its end: more entries existed past
    /// `limit` (or the path-byte bound), or [`DIFF_HIDDEN_MAX`] rows were
    /// hidden.
    pub truncated: bool,
    /// Rows not returned because the path policy or the compiled-in floor
    /// does not show them for reading (denied, write-only, outside every
    /// root, or a path the helper cannot represent). When `truncated`, only
    /// the rows read before the stop are counted; at most
    /// [`DIFF_HIDDEN_MAX`].
    pub hidden: u64,
}

impl Op for ZfsDiff {
    const METHOD: Method = Method::ZfsDiff;
    type Params = ZfsDiffParams;
    type Result = ZfsDiffResult;
}

/// `zfs.get`.
pub struct ZfsGet;

/// The most properties one `zfs.get` names.
pub const GET_MAX: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsGetParams {
    pub dataset: Dataset,
    pub props: Vec<PropName>,
}

impl Op for ZfsGet {
    const METHOD: Method = Method::ZfsGet;
    type Params = ZfsGetParams;
    type Result = BTreeMap<String, PropValue>;
}

// ---------------------------------------------------------------------------
// zfs.resolve_path
// ---------------------------------------------------------------------------

/// `zfs.resolve_path`.
pub struct ZfsResolvePath;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsResolvePathParams {
    pub path: PathRef,
    /// Who the request is made for: a tenant's path is judged as the tenant
    /// would be judged reading it; an admin's is an identity lookup, which
    /// no configured block entry refuses (only the floor does).
    pub role: Role,
}

/// All absent when the path is not on a ZFS filesystem.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsResolvePathResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<Dataset>,
    /// Set when the path is inside `<mountpoint>/.zfs/snapshot/<s>`: the
    /// snapshot `<dataset>@<s>` it reads from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<String>,
}

impl Op for ZfsResolvePath {
    const METHOD: Method = Method::ZfsResolvePath;
    type Params = ZfsResolvePathParams;
    type Result = ZfsResolvePathResult;
}

// ---------------------------------------------------------------------------
// zfs.snapshot, zfs.create, zfs.set, zfs.inherit, zfs.share
// ---------------------------------------------------------------------------

/// `zfs.snapshot`.
pub struct ZfsSnapshot;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsSnapshotParams {
    pub dataset: Dataset,
    pub slug: PreOpSlug,
    /// A hold to place on the new snapshot (`zfs hold`) once it exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<HoldTag>,
    /// The retention TTL to stamp on the new snapshot in the node's TTL
    /// property (policy `snapshots.ttl_property`), even when the dataset sets
    /// or inherits its own. Absent: the dataset's when it has one, otherwise
    /// the policy's `snapshots.pre_ttl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<SnapshotTtl>,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsSnapshotResult {
    /// `<ds>@pre-<slug>-<YYYYmmddTHHMMSS>`, UTC.
    pub snapshot: SnapshotName,
}

impl Op for ZfsSnapshot {
    const METHOD: Method = Method::ZfsSnapshot;
    type Params = ZfsSnapshotParams;
    type Result = ZfsSnapshotResult;
}

/// `zfs.hold`: place one user hold on one existing snapshot. A held
/// snapshot cannot be destroyed until every hold on it is released.
pub struct ZfsHold;

impl Op for ZfsHold {
    const METHOD: Method = Method::ZfsHold;
    type Params = ZfsReleaseParams;
    type Result = Empty;
}

/// `zfs.create`.
pub struct ZfsCreate;

/// The most properties one `zfs.create` sets.
pub const CREATE_PROPS_MAX: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsCreateParams {
    pub dataset: Dataset,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<MountpointPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeBits>,
    #[serde(default)]
    pub props: BTreeMap<SetProp, String>,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsCreateResult {
    pub dataset: Dataset,
    /// The mounted mountpoint, or absent when the new dataset is not mounted
    /// (`none`, `legacy`, or an unmounted parent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<String>,
    /// The mountpoint root after its ownership and mode were set.
    pub after: Option<Stat>,
    /// What `zfs create` reported but did not stop the create.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<CreateWarning>,
}

/// A `zfs.create` warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CreateWarning {
    /// `zfs create` made and mounted the dataset but could not share it
    /// (`filesystem successfully created, but not shared`).
    NotShared,
}

impl Op for ZfsCreate {
    const METHOD: Method = Method::ZfsCreate;
    type Params = ZfsCreateParams;
    type Result = ZfsCreateResult;
}

/// `zfs.set`.
pub struct ZfsSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsSetParams {
    pub dataset: Dataset,
    pub prop: SetProp,
    pub value: String,
    /// Who the request is made for.
    pub role: Role,
}

/// `zfs.set` / `zfs.inherit`: the property before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PropChangeResult {
    pub prop: SetProp,
    pub before: PropValue,
    pub after: PropValue,
}

impl Op for ZfsSet {
    const METHOD: Method = Method::ZfsSet;
    type Params = ZfsSetParams;
    type Result = PropChangeResult;
}

/// `zfs.inherit`.
pub struct ZfsInherit;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsInheritParams {
    pub dataset: Dataset,
    pub prop: SetProp,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for ZfsInherit {
    const METHOD: Method = Method::ZfsInherit;
    type Params = ZfsInheritParams;
    type Result = PropChangeResult;
}

/// A dataset-only params shape (`zfs.share`, `zfs.unshare`, `zfs.unmount`,
/// `nfsd.unlock_filesystem`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DatasetParams {
    pub dataset: Dataset,
    /// Who the request is made for.
    pub role: Role,
}

/// `zfs.share`.
pub struct ZfsShare;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsShareResult {
    pub sharenfs: String,
}

impl Op for ZfsShare {
    const METHOD: Method = Method::ZfsShare;
    type Params = DatasetParams;
    type Result = ZfsShareResult;
}

// ---------------------------------------------------------------------------
// zfs.rollback, zfs.destroy_snapshot
// ---------------------------------------------------------------------------

/// `zfs.rollback`.
pub struct ZfsRollback;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsRollbackParams {
    /// A `pre-*` snapshot.
    pub snapshot: SnapshotName,
    /// Exactly the snapshots of the same dataset newer than `snapshot`.
    #[serde(default)]
    pub destroy_later: Vec<SnapshotName>,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsRollbackResult {
    pub rolled_back_to: SnapshotName,
    pub destroyed: Vec<SnapshotName>,
}

impl Op for ZfsRollback {
    const METHOD: Method = Method::ZfsRollback;
    type Params = ZfsRollbackParams;
    type Result = ZfsRollbackResult;
}

/// `zfs.destroy_snapshot`.
pub struct ZfsDestroySnapshot;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SnapshotParams {
    /// A `pre-*` snapshot.
    pub snapshot: SnapshotName,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for ZfsDestroySnapshot {
    const METHOD: Method = Method::ZfsDestroySnapshot;
    type Params = SnapshotParams;
    type Result = Empty;
}

/// `zfs.release_hold`: release one user hold from one snapshot, outside a
/// destroy session (`zfs.release` is the session's).
pub struct ZfsReleaseHold;

impl Op for ZfsReleaseHold {
    const METHOD: Method = Method::ZfsReleaseHold;
    type Params = ZfsReleaseParams;
    type Result = Empty;
}

// ---------------------------------------------------------------------------
// The destroy session's ops: zfs.release, zfs.unshare, zfs.unmount,
// zfs.destroy
// ---------------------------------------------------------------------------

/// `zfs.release`.
pub struct ZfsRelease;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
/// One snapshot and one hold tag (`zfs.hold`, `zfs.release_hold`,
/// `zfs.release`).
pub struct ZfsReleaseParams {
    pub snapshot: SnapshotName,
    pub tag: HoldTag,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for ZfsRelease {
    const METHOD: Method = Method::ZfsRelease;
    type Params = ZfsReleaseParams;
    type Result = Empty;
}

/// `zfs.unshare`.
pub struct ZfsUnshare;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsUnshareResult {
    pub previous_sharenfs: String,
}

impl Op for ZfsUnshare {
    const METHOD: Method = Method::ZfsUnshare;
    type Params = DatasetParams;
    type Result = ZfsUnshareResult;
}

/// `zfs.unmount`.
pub struct ZfsUnmount;

impl Op for ZfsUnmount {
    const METHOD: Method = Method::ZfsUnmount;
    type Params = DatasetParams;
    type Result = Empty;
}

/// `zfs.destroy`.
pub struct ZfsDestroy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsDestroyParams {
    pub dataset: Dataset,
    #[serde(default)]
    pub dry_run: bool,
    /// Who the request is made for.
    pub role: Role,
}

/// A dry run's `{would_destroy, reclaim?, hidden}`; a real destroy's `{}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsDestroyResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_destroy: Option<Vec<String>>,
    /// `zfs destroy -nv`'s `would reclaim` value, as printed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim: Option<String>,
    /// `would destroy` rows the policy hides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<u32>,
}

impl Op for ZfsDestroy {
    const METHOD: Method = Method::ZfsDestroy;
    type Params = ZfsDestroyParams;
    type Result = ZfsDestroyResult;
}

/// `zfs.destroy_keys`: exactly the key set a real `zfs.destroy` of
/// `dataset` requires its session to hold, computed now (§9.3).
pub struct ZfsDestroyKeys;

/// `{keys: [{kind, name, mode}]}`, in the global lock order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsDestroyKeysResult {
    pub keys: Vec<crate::proto::ops::LockKey>,
}

impl Op for ZfsDestroyKeys {
    const METHOD: Method = Method::ZfsDestroyKeys;
    type Params = DatasetParams;
    type Result = ZfsDestroyKeysResult;
}

/// `zfs.rename`: rename a dataset and its tree within its pool, inside a
/// `lock.session` holding [`ZfsRenameKeys`]' set. The admin's. Refused
/// (`conflict`, `held`) while the tree is in real use
/// ([`MountHolder::blocks_unmount`], or an overlay on it); a namespace that
/// only has a copy of the mount the host's unmount removes does not block.
pub struct ZfsRename;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ZfsRenameParams {
    /// A lookup key: it must exist (`zfs list`).
    pub from: Dataset,
    /// The new name: the same pool, absent, its parent present.
    pub to: Dataset,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ZfsRenameResult {
    pub from: String,
    pub to: String,
    /// `from`'s `mountpoint` before the rename (`none`, `legacy` or a
    /// path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint_before: Option<String>,
    /// `to`'s `mountpoint` after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint_after: Option<String>,
}

impl Op for ZfsRename {
    const METHOD: Method = Method::ZfsRename;
    type Params = ZfsRenameParams;
    type Result = ZfsRenameResult;
}

/// `zfs.rename_keys`: exactly the key set a real `zfs.rename` of `from` to
/// `to` requires its session to hold, computed now (§9.3). It holds every
/// key `zfs.destroy_keys` gives `from`.
pub struct ZfsRenameKeys;

impl Op for ZfsRenameKeys {
    const METHOD: Method = Method::ZfsRenameKeys;
    type Params = ZfsRenameParams;
    type Result = ZfsDestroyKeysResult;
}

// ---------------------------------------------------------------------------
// proc.* (§11.8)
// ---------------------------------------------------------------------------

/// `proc.mounts`.
pub struct ProcMounts;

/// Which mounts `proc.mounts` returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FsTypeFilter {
    Zfs,
    Btrfs,
    #[default]
    Any,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProcMountsParams {
    #[serde(default)]
    pub fs_type: FsTypeFilter,
}

/// One row of `/proc/self/mountinfo`, escapes decoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct MountRow {
    pub mount_id: u64,
    /// Decimal `major:minor`.
    pub dev: String,
    pub root: String,
    pub mount_point: String,
    pub fs_type: String,
    pub source: String,
    /// Another mount sits on this mount point or a directory above it, so
    /// the path reaches that mount and not this one.
    pub covered: bool,
    /// The systemd mount unit (`delta-docker-data-prefect.mount`) whose unit
    /// file exists for this mount point: a unit that mounts it again, or
    /// holds it, whatever `zfs unmount` does. The helper looks in the unit
    /// directories only (no `systemctl`), so it names a unit that is
    /// declared, not one known to be active. Absent when there is none, and
    /// from a helper that does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProcMountsResult {
    pub mounts: Vec<MountRow>,
    /// ZFS mounts of datasets the policy hides.
    pub hidden: u32,
}

impl Op for ProcMounts {
    const METHOD: Method = Method::ProcMounts;
    type Params = ProcMountsParams;
    type Result = ProcMountsResult;
}

/// `proc.mount_holders`.
pub struct ProcMountHolders;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MountHoldersParams {
    pub dataset: Dataset,
    /// Report a process the kernel refuses to have inspected in
    /// `uninspected` and go on. Unset, such a process fails the call.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub report_uninspected: bool,
    /// Who the request is made for.
    pub role: Role,
}

/// A process the kernel lastingly refused the scan (`EACCES`) at least one
/// `/proc/<pid>` entry of: whether it holds what the scan looked for is not
/// known. Reported only to a request with `report_uninspected`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct UninspectedProcess {
    pub pid: u32,
    /// Absent when it could not be read either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    /// The refused entries beneath `/proc/<pid>`: `ns/mnt`, `mountinfo`,
    /// `cwd`, `root`, `exe`.
    pub what: Vec<String>,
    pub errno: i32,
}

/// Which process, and what of it was refused.
impl std::fmt::Display for UninspectedProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "process {}", self.pid)?;
        if let Some(comm) = &self.comm {
            write!(f, " ({comm})")?;
        }
        write!(
            f,
            " could not be inspected (/proc/{}/{{{}}}: errno {})",
            self.pid,
            self.what.join(","),
            self.errno
        )
    }
}

/// How a holder relates to the dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HolderClass {
    /// The process's mount namespace is a running container's.
    Container,
    /// Not a container's namespace; the process's cwd, root or executable is
    /// on the dataset.
    OpenProc,
    /// Not a container's namespace; the namespace mounts the dataset and the
    /// process holds no reference.
    NsOnly,
}

/// What ties a process to the dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HolderRef {
    Cwd,
    Root,
    Exe,
    /// The process's (non-host) mount namespace mounts the dataset.
    Mount,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerId {
    /// The full 64-hex id.
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct MountHolder {
    pub pid: u32,
    /// `/proc/<pid>/comm`, as the kernel reports it (may be lossily decoded).
    pub comm: String,
    pub class: HolderClass,
    /// The mount namespace id (the nsfs inode); 0 when the process's
    /// `ns/mnt` was refused (it is then in `uninspected` too).
    pub ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerId>,
    pub refs: Vec<HolderRef>,
    /// With a `mount` ref: the propagation of each mount of the dataset (or
    /// of a descendant or snapshot) in the process's namespace, in table
    /// order. Empty otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountPropagation>,
}

impl MountHolder {
    /// The process's cwd, root or executable is on the dataset: the host's
    /// unmount of it fails busy.
    pub fn open_reference(&self) -> bool {
        self.refs
            .iter()
            .any(|r| matches!(r, HolderRef::Cwd | HolderRef::Root | HolderRef::Exe))
    }

    /// The process's namespace has a mount of the dataset the host's unmount
    /// does not remove ([`MountPropagation::follows_host`]), or one whose
    /// propagation was not reported.
    pub fn independent_mount(&self, host_peers: Option<&[HostPeer]>) -> bool {
        self.refs.contains(&HolderRef::Mount)
            && (self.mounts.is_empty() || self.mounts.iter().any(|m| !m.follows_host(host_peers)))
    }

    /// The row keeps the dataset in use past the host's unmount, or makes
    /// that unmount fail: [`Self::open_reference`] or
    /// [`Self::independent_mount`]. A namespace that merely has a copy of the
    /// mount the host's unmount removes (a systemd unit's private namespace,
    /// a slave of the host's tree) does not block.
    pub fn blocks_unmount(&self, host_peers: Option<&[HostPeer]>) -> bool {
        self.open_reference() || self.independent_mount(host_peers)
    }
}

/// A mount's propagation, from mountinfo's optional fields (field 7):
/// `shared:N`, `master:N`, `propagate_from:N`, `unbindable`. No tag at all is
/// a private mount. A field that is absent is not set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct MountPropagation {
    /// `shared:N`: the mount's peer group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<u64>,
    /// `master:N`: the peer group it is a slave of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master: Option<u64>,
    /// `propagate_from:N`: the dominating peer group it receives from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagate_from: Option<u64>,
    /// `unbindable`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unbindable: bool,
    /// Where the mount is mounted in its own table (mountinfo field 5, as
    /// decoded). Absent when the row was not reported with it, or its path
    /// is not valid UTF-8 (a caller must then not match it to anything).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_point: Option<String>,
    /// The mount's root within its filesystem (mountinfo field 4, as
    /// decoded). Absent on the same terms as `mount_point`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// `shared:N` of the mount's PARENT mount, looked up (mountinfo field 2)
    /// in the same table the row came from. The kernel propagates an unmount
    /// by the parent's peer group. Absent when the parent is not in the table
    /// or is not shared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_shared: Option<u64>,
    /// `master:N` of the parent mount, on the same terms as `parent_shared`.
    /// Informational: reported for diagnostics, not used by the controller's
    /// classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_master: Option<u64>,
    /// The parent mount's mount point (mountinfo field 5), absent when the
    /// parent is not in the table or its path is not valid UTF-8. The kernel
    /// propagates an unmount at the parent's mountpoint dentry, so a caller
    /// matches it against the host peer's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_mount_point: Option<String>,
    /// The parent mount's root (mountinfo field 4), on the same terms as
    /// `parent_mount_point`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_root: Option<String>,
}

/// One of the host's own mounts of the dataset (or of a descendant or
/// snapshot) that is in a peer group. The kernel propagates an unmount by the
/// PARENT mount's peer group, at the corresponding mountpoint, so a namespace
/// mount is assumed to follow the host's unmount only when it is in `shared`
/// at this `mount_point` and `root` and its own parent is in `parent_shared`
/// at `parent_mount_point` with `parent_root`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HostPeer {
    /// `shared:N`: the mount's peer group.
    pub shared: u64,
    /// Field 5 of the host's mountinfo row.
    pub mount_point: String,
    /// Field 4 of the host's mountinfo row.
    pub root: String,
    /// `shared:N` of the host mount's parent mount, from the helper's own
    /// table; absent when the parent is not found or not shared (no
    /// namespace mount can then follow this peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_shared: Option<u64>,
    /// Field 5 of the host mount's parent row; absent when the parent is not
    /// found or its path is not valid UTF-8 (no namespace mount can then
    /// follow this peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_mount_point: Option<String>,
    /// Field 4 of the host mount's parent row, on the same terms as
    /// `parent_mount_point`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_root: Option<String>,
}

impl MountPropagation {
    /// Does the host's unmount remove this namespace mount? It is assumed to
    /// when the mount is a slave (`master:N`), or a peer of one of the host's
    /// own mounts of the dataset: at that mount's mount point and root, with
    /// its parent mount in the same `shared:N` group as the host mount's
    /// parent and at the same mount point and root. The kernel propagates an
    /// unmount through the parent's peer group at the mountpoint dentry, so
    /// a mount in the host mount's own group whose parent is elsewhere (a
    /// bind made inside the namespace from the peer copy, or
    /// `-v /tank/app:/tank/app:rshared`), or whose parent copy is a bind of
    /// another subtree, stays. A private mount, a shared mount of another
    /// place or parent, one with any piece not reported, a host peer missing
    /// any piece, and any shared mount when the host's peers are not known
    /// (`None`) are independent.
    pub fn follows_host(&self, host_peers: Option<&[HostPeer]>) -> bool {
        if self.master.is_some() {
            return true;
        }
        let (Some(_), Some(mp), Some(root), Some(pg), Some(pmp), Some(proot), Some(peers)) = (
            self.shared,
            &self.mount_point,
            &self.root,
            self.parent_shared,
            &self.parent_mount_point,
            &self.parent_root,
            host_peers,
        ) else {
            return false;
        };
        peers.iter().any(|h| {
            &h.mount_point == mp
                && &h.root == root
                && h.parent_shared == Some(pg)
                && h.parent_mount_point.as_ref() == Some(pmp)
                && h.parent_root.as_ref() == Some(proot)
        })
    }

    /// From mountinfo's optional fields. A tag this does not know, or a
    /// number that does not parse, is ignored (it cannot make a mount look
    /// like a slave).
    pub fn from_tags<'a>(tags: impl IntoIterator<Item = &'a str>) -> Self {
        let mut p = Self::default();
        for t in tags {
            let num = |prefix: &str| t.strip_prefix(prefix).and_then(|n| n.parse().ok());
            if t == "unbindable" {
                p.unbindable = true;
            } else if let Some(n) = num("shared:") {
                p.shared = Some(n);
            } else if let Some(n) = num("master:") {
                p.master = Some(n);
            } else if let Some(n) = num("propagate_from:") {
                p.propagate_from = Some(n);
            }
        }
        p
    }
}

/// Which overlay option names a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OverlayOption {
    Upperdir,
    Workdir,
    /// One layer of `lowerdir` (or a `lowerdir+`).
    Lowerdir,
    /// A `datadir+` layer.
    Datadir,
}

impl std::fmt::Display for OverlayOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            OverlayOption::Upperdir => "upperdir",
            OverlayOption::Workdir => "workdir",
            OverlayOption::Lowerdir => "lowerdir",
            OverlayOption::Datadir => "datadir",
        })
    }
}

/// One directory of an overlay that lies on the dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct OverlayDir {
    pub option: OverlayOption,
    /// As the mount table shows it (escapes decoded; may be lossily
    /// decoded).
    pub path: String,
}

/// An overlay mount with a directory on the dataset. The overlay keeps the
/// dataset's filesystem in use (it holds its own private reference to each
/// directory), so `zfs destroy` fails busy for as long as it is mounted, even
/// after the dataset's own mounts are gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct OverlayHolder {
    /// Where the overlay is mounted, in the table it was found in.
    pub mount_point: String,
    /// The mount namespace whose table it was found in (the host's when
    /// `host`).
    pub ns: u64,
    /// Found in the helper's (the host's) own table.
    pub host: bool,
    /// The overlay's directories that lie on the dataset, in option order.
    pub dirs: Vec<OverlayDir>,
    /// The running containers whose mount namespace has the overlay (or a
    /// part of it) mounted: a bind of it into a container, or the
    /// container's own namespace when it was found there. Empty when none
    /// does, or when containers cannot be known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<ContainerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct MountHoldersResult {
    pub holders: Vec<MountHolder>,
    /// Whether namespaces could be matched to containers at all.
    pub containers_known: bool,
    /// The `/proc` walk stopped at its bound (`holders::MAX_PIDS`, 2^20
    /// pids), or more processes could not be inspected than `uninspected`
    /// names: `holders` is incomplete, and a caller deciding whether the
    /// dataset is free must refuse rather than proceed. Always present.
    pub truncated: bool,
    /// Overlay mounts, in the host's table or a namespace's, with a
    /// directory on the dataset; one per overlay filesystem.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlays: Vec<OverlayHolder>,
    /// The host's own mounts of the dataset (or of a descendant or
    /// snapshot) that are in a peer group, sorted and unique; empty when the
    /// host mounts none or none is shared. A namespace mount in one of these
    /// groups at the same mount point and root is a peer copy the host's
    /// unmount removes; the same group elsewhere (a bind made inside the
    /// namespace from the peer copy) is not. Absent from a helper that does
    /// not report it: a caller must then treat a shared mount as not
    /// following the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peers: Option<Vec<HostPeer>>,
    /// The processes that could not be inspected, in pid order: each may
    /// hold the dataset. At most `holders::UNINSPECTED_MAX`; past that
    /// `truncated` is set. Filled only for a request with
    /// `report_uninspected`; without it one fails the call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninspected: Vec<UninspectedProcess>,
}

impl Op for ProcMountHolders {
    const METHOD: Method = Method::ProcMountHolders;
    type Params = MountHoldersParams;
    type Result = MountHoldersResult;
}

// ---------------------------------------------------------------------------
// nfsd.* (§11.8)
// ---------------------------------------------------------------------------

/// `nfsd.clients`.
pub struct NfsdClients;

/// The most devices one `nfsd.clients` names.
pub const NFSD_DEVS_MAX: usize = 1024;

/// A device number as `mountinfo` and `proc.mounts` print it: decimal
/// `major:minor`, each part a run of ASCII digits that fits a `u32`. No sign,
/// no whitespace, no hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct DevNumber {
    major: u32,
    minor: u32,
}

impl DevNumber {
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// # Errors
    ///
    /// [`NameError`] unless `s` is two decimal `u32`s joined by one `:`, each
    /// without leading zeros: one device has exactly one spelling.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let bad = || refuse("device", s, "must be decimal major:minor");
        let (major, minor) = s.split_once(':').ok_or_else(bad)?;
        let num = |p: &str| {
            if p.is_empty()
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                None
            } else {
                p.parse::<u32>().ok()
            }
        };
        Ok(Self {
            major: num(major).ok_or_else(bad)?,
            minor: num(minor).ok_or_else(bad)?,
        })
    }

    pub const fn major(self) -> u32 {
        self.major
    }

    pub const fn minor(self) -> u32 {
        self.minor
    }
}

impl fmt::Display for DevNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

string_serde!(DevNumber);

/// Which devices `nfsd.clients` counts state on: `1..=NFSD_DEVS_MAX` of
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NfsdClientsParams {
    pub devs: Vec<DevNumber>,
}

/// A client holding state on at least one of the requested devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NfsClientHeld {
    /// The client's directory under `/proc/fs/nfsd/clients`.
    pub id: u64,
    /// nfsd's own id for the client record (`0x…`), from its `info`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clientid: Option<String>,
    /// How many of its states are on the requested devices; at least 1.
    pub held: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NfsdClientsResult {
    /// `false` when `/proc/fs/nfsd/clients` does not exist.
    pub available: bool,
    /// Only the clients holding state on the requested devices, by id.
    pub clients: Vec<NfsClientHeld>,
}

impl Op for NfsdClients {
    const METHOD: Method = Method::NfsdClients;
    type Params = NfsdClientsParams;
    type Result = NfsdClientsResult;
}

/// `nfsd.unlock_filesystem`.
pub struct NfsdUnlockFilesystem;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct UnlockResult {
    pub unlocked: Vec<String>,
}

impl Op for NfsdUnlockFilesystem {
    const METHOD: Method = Method::NfsdUnlockFilesystem;
    type Params = DatasetParams;
    type Result = UnlockResult;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_must_be_canonical() {
        assert!(Dataset::parse("tank/a b").is_ok());
        for bad in [
            "tank//a", "tank/a/", "./tank", "tank/./a", "", "/tank", "tank/-f",
        ] {
            assert!(Dataset::parse(bad).is_err(), "{bad:?}");
        }
        let d: Dataset = serde_json::from_value(serde_json::json!("tank/a")).unwrap();
        assert_eq!(serde_json::to_value(&d).unwrap(), "tank/a");
    }

    #[test]
    fn dev_numbers_are_decimal_major_minor() {
        let d = DevNumber::parse("259:70000").unwrap();
        assert_eq!((d.major(), d.minor()), (259, 70000));
        assert_eq!(d.to_string(), "259:70000");
        assert_eq!(DevNumber::parse("0:0").unwrap(), DevNumber::new(0, 0));
        for bad in [
            "00:217",
            "0:0217",
            "0259:1",
            "",
            "0",
            "0:",
            ":1",
            "0:1:2",
            "0xd9:1",
            "00:d9",
            " 0:1",
            "0:1 ",
            "+0:1",
            "-1:1",
            "4294967296:0",
        ] {
            assert!(DevNumber::parse(bad).is_err(), "{bad:?}");
        }
        let p: NfsdClientsParams =
            serde_json::from_value(serde_json::json!({"devs": ["0:217"]})).unwrap();
        assert_eq!(p.devs, vec![DevNumber::new(0, 217)]);
        assert!(
            serde_json::from_value::<NfsdClientsParams>(serde_json::json!({"devs": ["0:d9"]}))
                .is_err()
        );
        assert!(serde_json::from_value::<NfsdClientsParams>(serde_json::json!({})).is_err());
    }

    #[test]
    fn snapshot_names_refuse_list_range_and_bookmark_syntax() {
        let s = SnapshotName::parse("tank/a b@pre-x-20260101T000000").unwrap();
        assert_eq!(s.dataset().to_string(), "tank/a b");
        assert_eq!(s.snap(), "pre-x-20260101T000000");
        assert!(s.is_pre());
        for bad in [
            "tank/a",
            "tank/a@",
            "tank/a@b@c",
            "tank/a@x%y",
            "tank/a@x,y",
            "tank/a@x#y",
            "tank/a#bm",
            "tank/a@x/y",
            "tank/a@-r",
            "tank//a@x",
            "tank/a@.",
            "tank/a@x\ty",
        ] {
            assert!(SnapshotName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(SnapshotName::parse(&format!("tank@{}", "a".repeat(251))).is_err());
        assert!(!SnapshotName::parse("tank@manual").unwrap().is_pre());
    }

    #[test]
    fn hold_tags_and_user_props() {
        assert!(HoldTag::parse("hlctrl keep").is_ok());
        for bad in ["", "-x", "a\tb", "a\nb"] {
            assert!(HoldTag::parse(bad).is_err(), "{bad:?}");
        }
        assert!(UserProp::parse("dredge:ttl").is_ok());
        assert!(UserProp::parse("com.example:a-b_c.d").is_ok());
        for bad in [
            "dredge",
            ":ttl",
            "dredge:",
            "Dredge:ttl",
            "-a:b",
            "a:b c",
            "a:b/c",
        ] {
            assert!(UserProp::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn prop_names_are_allow_listed() {
        let def = TtlProperty::default();
        assert_eq!(
            PropName::parse("used").unwrap(),
            PropName::Native(ReadProp::Used)
        );
        assert!(matches!(
            PropName::parse("dredge:ttl").unwrap(),
            PropName::User(_)
        ));
        for bad in ["keylocation", "all", "used,mountpoint", "USED", ""] {
            assert!(PropName::parse(bad).is_err(), "{bad:?}");
        }
        for bad in ["encryption", "sharesmb", "keylocation", "Mountpoint"] {
            assert!(SetProp::parse(bad).is_err(), "{bad:?}");
        }
        // The admin-only ones parse; a tenant is refused them by the op.
        for name in [
            "mountpoint",
            "readonly",
            "canmount",
            "snapdir",
            "copies",
            "sync",
            "primarycache",
            "volsize",
        ] {
            let prop = SetProp::parse(name).unwrap();
            assert!(prop.settable_by(CallerKind::Admin, &def), "{name}");
            assert!(!prop.settable_by(CallerKind::Tenant, &def), "{name}");
        }
        let ttl = SetProp::parse("dredge:ttl").unwrap();
        assert!(ttl.settable_by(CallerKind::Admin, &def));
        assert!(!ttl.settable_by(CallerKind::Tenant, &def));
        // Another node's TTL property moves the reserved namespace with it.
        let other = TtlProperty::parse("org.example:retain").unwrap();
        assert!(ttl.settable_by(CallerKind::Tenant, &other));
        let retain = SetProp::parse("org.example:retain").unwrap();
        assert!(!retain.settable_by(CallerKind::Tenant, &other));
        assert!(retain.settable_by(CallerKind::Tenant, &def));
        assert!(
            SetProp::parse("atime")
                .unwrap()
                .settable_by(CallerKind::Tenant, &def)
        );
        assert_eq!(
            SetProp::parse("sharenfs").unwrap(),
            SetProp::Native(SetNative::Sharenfs)
        );
        for p in SetNative::ALL {
            // Every settable native prop is readable (set reports before/after).
            let _ = SetProp::Native(*p).read_name();
            assert!(!def.reserves(&SetProp::Native(*p)));
        }
    }

    #[test]
    fn the_ttl_propertys_namespace_is_reserved() {
        let def = TtlProperty::default();
        assert_eq!(def.as_str(), DEFAULT_TTL_PROPERTY);
        assert_eq!(def.namespace(), "dredge:");
        for p in ["dredge:ttl", "dredge:anything"] {
            assert!(def.reserves(&SetProp::parse(p).unwrap()), "{p}");
        }
        for p in ["com.sun:auto-snapshot", "dredgex:ttl", "x.dredge:ttl"] {
            assert!(!def.reserves(&SetProp::parse(p).unwrap()), "{p}");
        }
        let other = TtlProperty::parse("org.example:retain").unwrap();
        assert_eq!(other.namespace(), "org.example:");
        assert!(other.reserves(&SetProp::parse("org.example:other").unwrap()));
        assert!(!other.reserves(&SetProp::parse("dredge:ttl").unwrap()));
        for bad in ["", "ttl", "Dredge:ttl", "dredge:", ":ttl", "-x:ttl"] {
            assert!(TtlProperty::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// Only the TTL property's own value is held to the TTL grammar.
    #[test]
    fn the_ttl_propertys_value_is_a_snapshot_ttl() {
        let def = TtlProperty::default();
        let ttl = SetProp::parse("dredge:ttl").unwrap();
        assert!(def.check_value(&ttl, "14d").is_ok());
        assert!(def.check_value(&ttl, "1 week").is_err());
        let sibling = SetProp::parse("dredge:note").unwrap();
        assert!(def.check_value(&sibling, "1 week").is_ok());
        let other = TtlProperty::parse("org.example:retain").unwrap();
        assert!(other.check_value(&ttl, "1 week").is_ok());
        let retain = SetProp::parse("org.example:retain").unwrap();
        assert!(other.check_value(&retain, "soon").is_err());
        assert!(other.check_value(&retain, "3w").is_ok());
    }

    #[test]
    fn values_are_validated_per_prop() {
        let ok = |p: &str, v: &str| SetProp::parse(p).unwrap().check_value(v).is_ok();
        assert!(ok("compression", "zstd-3"));
        assert!(ok("compression", "zstd-fast-500"));
        assert!(ok("compression", "gzip-9"));
        assert!(!ok("compression", "gzip-10"));
        assert!(!ok("compression", "zstd-fast-55"));
        assert!(!ok("compression", "lz4,atime=off"));
        assert!(ok("recordsize", "131072"));
        assert!(!ok("recordsize", "128K"));
        assert!(!ok("recordsize", "1000"));
        assert!(!ok("recordsize", "256"));
        assert!(ok("quota", "none"));
        assert!(ok("quota", "1073741824"));
        assert!(!ok("quota", "0"));
        assert!(!ok("quota", "-1"));
        assert!(!ok("quota", "auto"));
        assert!(ok("refreservation", "auto"));
        assert!(ok("atime", "off"));
        assert!(!ok("atime", "OFF"));
        assert!(ok("xattr", "sa"));
        assert!(ok("acltype", "posix"));
        assert!(ok("dredge:ttl", "7d"));
        assert!(!ok("dredge:ttl", "a\nb"));
        assert!(!ok("dredge:ttl", "-x"));
    }

    /// An admin's `sharenfs` may export to every host or many (H5.7); the
    /// option set stays closed, and a tenant's grammar is unchanged.
    #[test]
    fn an_admins_sharenfs_grammar_is_wider_and_still_closed() {
        let sharenfs = SetProp::parse("sharenfs").unwrap();
        let admin = |v: &str| sharenfs.check_value_for(v, CallerKind::Admin).is_ok();
        let tenant = |v: &str| sharenfs.check_value_for(v, CallerKind::Tenant).is_ok();
        for v in [
            "on",
            "rw",
            "ro,no_root_squash",
            "rw=*",
            "rw=*.lan",
            "ro=host?.lan",
            "rw=@0.0.0.0/0",
            "rw=fd00::1",
            "rw=@fd00::/8:10.0.0.1",
            "rw=::/0",
            "rw=10.0.0.0/8,sec=sys",
        ] {
            assert!(admin(v), "admin {v}");
            if v != "rw=10.0.0.0/8,sec=sys" {
                assert!(!tenant(v), "tenant {v}");
            }
        }
        assert!(tenant("rw=10.0.0.0/8,sec=sys"));
        for v in [
            "",
            "rw=a b",
            "rw=\"x\"",
            "rw=host,evil=1",
            "rw=",
            "rw=fd00::/129",
            "rw=*;x",
            "mountpoint=/x",
        ] {
            assert!(!admin(v), "admin {v:?}");
            assert!(!tenant(v), "tenant {v:?}");
        }
    }

    #[test]
    fn sharenfs_takes_a_closed_option_grammar() {
        let ok = |v: &str| SetProp::parse("sharenfs").unwrap().check_value(v).is_ok();
        for good in [
            "off",
            "rw=@10.0.0.0/8",
            "rw=@10.0.0.0/8,no_root_squash",
            "rw=192.0.2.5:192.0.2.10,no_root_squash",
            "rw=10.0.0.5,insecure,all_squash,anonuid=0",
            "no_root_squash,ro=10.0.0.5",
            "rw=@192.168.1.0/24:@10.0.0.1,ro=nas.lan,sec=sys:krb5p,anonuid=1000,anongid=1000",
            "rw=host-1.example.com:10.1.2.3,sync,no_subtree_check,crossmnt",
        ] {
            assert!(ok(good), "{good:?}");
        }
        for bad in [
            "",
            "ON",
            // Each of these exports to every host.
            "on",
            "ro",
            "rw",
            "sync",
            "no_root_squash",
            "insecure",
            "all_squash,anonuid=0",
            "sec=sys",
            "rw=10.0.0.5,rw",
            "ro,rw=10.0.0.5",
            "rw=@0.0.0.0/0",
            "rw=10.0.0.5:0.0.0.0/0",
            "rw=*",
            "rw=*.lan",
            "rw=host?",
            "rw=[ab]",
            "rw=",
            "rw=@10.0.0.0/33",
            "rw=10.0.0.0/",
            "rw=999.1.1.1",
            "rw=-host",
            "rw=host-",
            "rw=a..b",
            "rw=fe80::1",
            "rw=a b",
            "rw=a;b",
            "rw=$(id)",
            "rw='a'",
            "rw=a\nb",
            "rw=@10.0.0.0/8,",
            ",ro",
            "ro,,rw",
            "-o",
            "fsid=0",
            "unknown",
            "sec=",
            "sec=bogus",
            "anonuid=-1",
            "anonuid=4294967296",
            "anonuid=01",
            "ro=host=x",
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
        assert!(!ok(&format!("rw={}", "a".repeat(MAX_SHARENFS))));
    }

    #[test]
    fn mountpoints_are_absolute_normalized_and_plain() {
        assert!(MountpointPath::parse("/pool1/docker/data/x y").is_ok());
        for bad in [
            "", "/", "rel", "/a//b", "/a/", "/a/../b", "/a,b", "/a=b", "/a\nb",
        ] {
            assert!(MountpointPath::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn list_depth_and_view_wire_shapes() {
        let p: ZfsListParams = serde_json::from_value(serde_json::json!({
            "root": "tank", "depth": {"exact": 1}, "view": "names"
        }))
        .unwrap();
        assert_eq!(p.depth, ListDepth::Exact(ZfsDepthN::parse(1).unwrap()));
        let p: ZfsListParams = serde_json::from_value(serde_json::json!({
            "root": "tank", "depth": "recursive", "view": "report"
        }))
        .unwrap();
        assert_eq!(p.depth, ListDepth::Recursive);
        assert!(
            serde_json::from_value::<ZfsListParams>(serde_json::json!({
                "root": "tank", "depth": {"exact": 17}, "view": "names"
            }))
            .is_err()
        );
    }

    #[test]
    fn create_props_decode_as_a_map_of_settable_props() {
        let p: ZfsCreateParams = serde_json::from_value(serde_json::json!({
            "dataset": "tank/a", "props": {"compression": "lz4", "dredge:ttl": "7d"}, "role": "admin"
        }))
        .unwrap();
        assert_eq!(p.props.len(), 2);
        // `mountpoint` decodes; `zfs.create` refuses it in `props`, where
        // its own field is the way to give one.
        assert!(
            serde_json::from_value::<ZfsCreateParams>(serde_json::json!({
                "dataset": "tank/a", "props": {"mountpoint": "/x"}, "role": "admin"
            }))
            .is_ok()
        );
        assert!(
            serde_json::from_value::<ZfsCreateParams>(serde_json::json!({
                "dataset": "tank/a", "props": {"encryption": "on"}, "role": "admin"
            }))
            .is_err()
        );
    }

    #[test]
    fn destroy_result_shapes() {
        assert_eq!(
            serde_json::to_value(ZfsDestroyResult::default()).unwrap(),
            serde_json::json!({})
        );
    }
}
