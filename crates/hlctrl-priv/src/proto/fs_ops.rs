//! Typed params and results of the `path.*`, `dir.*`, `file.*` (§11.4) and
//! `secret.*` (§11.5) ops.
//!
//! Every value a caller sends is a newtype from [`super::types`] or a bounded
//! integer newtype defined here, validated on decode.

use serde::{Deserialize, Serialize};

use super::frame::limits;
use super::method::Method;
use super::ops::Op;
use super::role::Role;
use super::stream::{Sha256Hex, StreamIn};
use super::types::{
    Account, Expect, FsPathRef, Kind, ModeBits, Mutated, NameError, ProjectName, RelPath,
    RemoveExpect, SecretName, Stat,
};
use crate::env::EnvKey;

/// Declare a bounded-integer newtype validated on decode.
macro_rules! bounded_u32 {
    ($(#[$meta:meta])* $name:ident, $what:literal, $min:expr, $max:expr, $default:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(test, derive(schemars::JsonSchema))]
        #[serde(try_from = "u32", into = "u32")]
        pub struct $name(u32);

        impl $name {
            pub const MIN: u32 = $min;
            pub const MAX: u32 = $max;

            /// # Errors
            ///
            /// [`NameError`] outside `MIN..=MAX`.
            pub fn parse(v: u32) -> Result<Self, NameError> {
                if (Self::MIN..=Self::MAX).contains(&v) {
                    Ok(Self(v))
                } else {
                    Err(NameError {
                        what: $what,
                        value: v.to_string(),
                        rule: concat!("must be in ", stringify!($min), "..=", stringify!($max)),
                    })
                }
            }

            pub const fn get(self) -> u32 {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self($default)
            }
        }

        impl TryFrom<u32> for $name {
            type Error = NameError;
            fn try_from(v: u32) -> Result<Self, NameError> {
                Self::parse(v)
            }
        }

        impl From<$name> for u32 {
            fn from(v: $name) -> u32 {
                v.0
            }
        }
    };
}

bounded_u32!(
    /// `dir.list` depth: `1..=8`, default 1.
    ListDepth,
    "depth",
    1,
    8,
    1
);

bounded_u32!(
    /// `file.read` byte bound: `1..=1048576`.
    MaxBytes,
    "max_bytes",
    1,
    1_048_576,
    1_048_576
);

// ---------------------------------------------------------------------------
// path.*
// ---------------------------------------------------------------------------

/// `path.resolve`: whether a path exists and what it is. The parent must
/// exist.
pub struct PathResolve;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PathResolveParams {
    pub path: FsPathRef,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PathResolveResult {
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// `root.path + "/" + rel`: the real path, since resolution refused every
    /// symlink (§6.1).
    pub abs_path: String,
}

impl Op for PathResolve {
    const METHOD: Method = Method::PathResolve;
    type Params = PathResolveParams;
    type Result = PathResolveResult;
}

/// `path.stat`: the [`Stat`] of a path. Allowed on read-floored paths
/// (metadata only).
pub struct PathStat;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PathStatParams {
    pub path: FsPathRef,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for PathStat {
    const METHOD: Method = Method::PathStat;
    type Params = PathStatParams;
    type Result = Stat;
}

// ---------------------------------------------------------------------------
// dir.*
// ---------------------------------------------------------------------------

/// `dir.list`.
pub struct DirList;

/// Which entries `dir.list` returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ListOnly {
    #[default]
    Any,
    Files,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DirListParams {
    pub path: FsPathRef,
    #[serde(default)]
    pub depth: ListDepth,
    #[serde(default)]
    pub only: ListOnly,
    /// Who the request is made for.
    pub role: Role,
}

/// One listing entry. `uid`, `gid`, `owner`, `group`, `mode`, `nlink` and
/// `symlink_target` are omitted for a read-floored entry (§8), which shows
/// its name, kind, size and mtime only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DirEntry {
    /// Relative to the listed directory.
    pub rel: String,
    pub kind: Kind,
    pub size: u64,
    pub mtime_ns: i128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nlink: Option<u64>,
    /// The `readlink` text of a symlink entry; never followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DirListResult {
    pub entries: Vec<DirEntry>,
    /// Entries the policy or the floor refused: counted, never named.
    pub hidden: u32,
    /// The listing stopped at [`DIR_LIST_MAX`] entries.
    pub truncated: bool,
}

/// The most entries `dir.list` returns (§4.4).
pub const DIR_LIST_MAX: usize = 10_000;

/// The most directory entries one `dir.list` call visits — shown, hidden,
/// filtered out or descended into — before it reports `truncated` (§4.4).
/// A tree of blocked or filtered names costs the same work as a shown one.
pub const DIR_LIST_WORK_MAX: usize = 4 * DIR_LIST_MAX;

impl Op for DirList {
    const METHOD: Method = Method::DirList;
    type Params = DirListParams;
    type Result = DirListResult;
}

/// `dir.create` (§7.5).
pub struct DirCreate;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DirCreateParams {
    pub path: FsPathRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeBits>,
    /// Create missing components, each with its own parent's defaults;
    /// explicit attributes apply to the last only.
    #[serde(default)]
    pub parents: bool,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DirCreateResult {
    /// The components created, as paths relative to the root, in order.
    /// Empty when the directory already existed.
    pub created: Vec<RelPath>,
    pub before: Option<Stat>,
    pub after: Option<Stat>,
}

impl Op for DirCreate {
    const METHOD: Method = Method::DirCreate;
    type Params = DirCreateParams;
    type Result = DirCreateResult;
}

/// `dir.remove`: an empty directory only.
pub struct DirRemove;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DirRemoveParams {
    pub path: FsPathRef,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for DirRemove {
    const METHOD: Method = Method::DirRemove;
    type Params = DirRemoveParams;
    type Result = Mutated;
}

// ---------------------------------------------------------------------------
// file.*
// ---------------------------------------------------------------------------

/// `file.read`: content on stream 1, then `{stat, sha256, size}`.
pub struct FileRead;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FileReadParams {
    pub path: FsPathRef,
    pub max_bytes: MaxBytes,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct FileReadResult {
    pub stat: Stat,
    /// Of the whole file.
    pub sha256: Sha256Hex,
    pub size: u64,
}

impl Op for FileRead {
    const METHOD: Method = Method::FileRead;
    type Params = FileReadParams;
    type Result = FileReadResult;
}

/// `file.write`: create (§7.4) or edit in place (§7.6) under CAS.
pub struct FileWrite;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FileWriteParams {
    pub path: FsPathRef,
    pub expect: Expect,
    /// Create only; refused (`schema`) with `expect.sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeBits>,
    pub content: StreamIn,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct FileWriteResult {
    pub created: bool,
    pub sha256: Sha256Hex,
    pub before: Option<Stat>,
    pub after: Option<Stat>,
}

impl Op for FileWrite {
    const METHOD: Method = Method::FileWrite;
    type Params = FileWriteParams;
    type Result = FileWriteResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_CONTENT;
    fn input_stream(p: &FileWriteParams) -> Option<&StreamIn> {
        Some(&p.content)
    }
}

/// `file.attrs` (§7.7): the only op that changes an existing object's
/// ownership or mode.
pub struct FileAttrs;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FileAttrsParams {
    pub path: FsPathRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeBits>,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for FileAttrs {
    const METHOD: Method = Method::FileAttrs;
    type Params = FileAttrsParams;
    type Result = Mutated;
}

/// `file.remove`: a regular file with `nlink == 1`, under CAS.
pub struct FileRemove;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FileRemoveParams {
    pub path: FsPathRef,
    pub expect: RemoveExpect,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for FileRemove {
    const METHOD: Method = Method::FileRemove;
    type Params = FileRemoveParams;
    type Result = Mutated;
}

/// `file.rename`: within one root, never replacing.
pub struct FileRename;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FileRenameParams {
    pub from: FsPathRef,
    pub to: FsPathRef,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for FileRename {
    const METHOD: Method = Method::FileRename;
    type Params = FileRenameParams;
    /// `before` is the source's stat, `after` the destination's.
    type Result = Mutated;
}

// ---------------------------------------------------------------------------
// secret.* (§11.5)
// ---------------------------------------------------------------------------

/// `secret.set`: write a whole secret file. The value is never returned.
pub struct SecretSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SecretSetParams {
    pub project: ProjectName,
    pub name: SecretName,
    pub expect: Expect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Account>,
    /// Create only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeBits>,
    pub content: StreamIn,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SecretSetResult {
    pub created: bool,
    pub size: u64,
    pub mtime_ns: i128,
    pub before: Option<Stat>,
    pub after: Option<Stat>,
}

impl Op for SecretSet {
    const METHOD: Method = Method::SecretSet;
    type Params = SecretSetParams;
    type Result = SecretSetResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_CONTENT;
    fn input_stream(p: &SecretSetParams) -> Option<&StreamIn> {
        Some(&p.content)
    }
}

/// `secret.env_keys`: the key names an `*.env` secret assigns.
pub struct SecretEnvKeys;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SecretEnvKeysParams {
    pub project: ProjectName,
    /// Must end `.env`.
    pub name: SecretName,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SecretEnvKeysResult {
    pub keys: Vec<String>,
}

impl Op for SecretEnvKeys {
    const METHOD: Method = Method::SecretEnvKeys;
    type Params = SecretEnvKeysParams;
    type Result = SecretEnvKeysResult;
}

/// `secret.env_set`: splice one key's value on the node.
pub struct SecretEnvSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SecretEnvSetParams {
    pub project: ProjectName,
    /// Must end `.env`.
    pub name: SecretName,
    pub key: EnvKey,
    pub value: StreamIn,
    /// Create only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Account>,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SecretEnvSetResult {
    /// The file did not exist.
    pub created: bool,
    /// The key was already assigned and its value replaced.
    pub replaced: bool,
    pub before: Option<Stat>,
    pub after: Option<Stat>,
}

impl Op for SecretEnvSet {
    const METHOD: Method = Method::SecretEnvSet;
    type Params = SecretEnvSetParams;
    type Result = SecretEnvSetResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_ENV_VALUE;
    fn input_stream(p: &SecretEnvSetParams) -> Option<&StreamIn> {
        Some(&p.value)
    }
}

/// One secret a `secret.generate` or `secret.copy` names: a whole secret file
/// `<project dir>/secrets/<name>` (no `key`), or one key of the env file
/// `name` (`key`; `name` must then end `.env`, and a name ending `.env`
/// needs a key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SecretSlot {
    pub project: ProjectName,
    pub name: SecretName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<EnvKey>,
}

/// What `secret.generate` and `secret.copy` did to their destination. Stats
/// only: no value, no length beyond the file's size, and never a digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SecretPutResult {
    /// The destination file did not exist.
    pub created: bool,
    /// The destination secret (the whole file, or the key) already had a
    /// value, which `replace` allowed to be overwritten.
    pub replaced: bool,
    pub before: Option<Stat>,
    pub after: Option<Stat>,
}

bounded_u32!(
    /// `secret.generate` random bytes: `16..=64`, default 32.
    SecretBytes,
    "bytes",
    16,
    64,
    32
);

/// How `secret.generate` writes its random bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum SecretAlphabet {
    /// Lowercase hex: two characters per byte.
    #[default]
    Hex,
    /// URL-safe base64 without padding (`A-Z a-z 0-9 - _`).
    Base64url,
}

/// `secret.generate`: write a value of random bytes the helper draws itself.
/// The value never leaves the helper.
pub struct SecretGenerate;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SecretGenerateParams {
    pub project: ProjectName,
    pub name: SecretName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<EnvKey>,
    #[serde(default)]
    pub bytes: SecretBytes,
    #[serde(default)]
    pub alphabet: SecretAlphabet,
    /// Overwrite an existing value; otherwise one is `conflict`, reason
    /// `exists`.
    #[serde(default)]
    pub replace: bool,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for SecretGenerate {
    const METHOD: Method = Method::SecretGenerate;
    type Params = SecretGenerateParams;
    type Result = SecretPutResult;
}

/// `secret.copy`: copy one secret's value to another secret on the same
/// node, read and written inside the helper. The value never leaves it.
pub struct SecretCopy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SecretCopyParams {
    pub from: SecretSlot,
    /// Of the same shape as `from`: both whole files, or both env keys.
    pub to: SecretSlot,
    /// Overwrite an existing value; otherwise one is `conflict`, reason
    /// `exists`.
    #[serde(default)]
    pub replace: bool,
    /// Who the request is made for.
    pub role: Role,
}

impl Op for SecretCopy {
    const METHOD: Method = Method::SecretCopy;
    type Params = SecretCopyParams;
    type Result = SecretPutResult;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ops::parse_params;
    use serde_json::json;

    fn params<P: serde::de::DeserializeOwned>(
        v: serde_json::Value,
    ) -> Result<P, crate::proto::HelperError> {
        parse_params(v.as_object().cloned())
    }

    #[test]
    fn bounded_ints() {
        assert_eq!(ListDepth::default().get(), 1);
        assert!(ListDepth::parse(0).is_err());
        assert!(ListDepth::parse(9).is_err());
        assert!(MaxBytes::parse(1_048_577).is_err());
        assert!(MaxBytes::parse(0).is_err());
    }

    #[test]
    fn dir_list_defaults_and_bounds() {
        let p: DirListParams =
            params(json!({"path": {"root": "docker", "rel": "app"}, "role": "admin"})).unwrap();
        assert_eq!(p.depth.get(), 1);
        assert_eq!(p.only, ListOnly::Any);
        // A newtype's own refusal is `schema`; serde does not name the member
        // for a `try_from` failure, so the message carries what was refused.
        let e = params::<DirListParams>(
            json!({"path": {"root": "docker", "rel": "app"}, "depth": 9, "role": "admin"}),
        )
        .unwrap_err();
        assert_eq!(e.kind, crate::proto::ErrorKind::Schema);
        assert!(e.message.contains("invalid depth"), "{e}");
        let e = params::<DirListParams>(
            json!({"path": {"root": "docker", "rel": "/app"}, "role": "admin"}),
        )
        .unwrap_err();
        assert!(e.message.contains("invalid rel path"), "{e}");
    }

    #[test]
    fn file_write_declares_its_stream() {
        let decl = StreamIn::for_bytes(b"hi");
        let p: FileWriteParams = params(json!({
            "path": {"root": "docker", "rel": "app/x"},
            "expect": {"absent": true},
            "content": decl,
            "role": "admin",
        }))
        .unwrap();
        assert_eq!(FileWrite::input_stream(&p), Some(&decl));
        assert_eq!(FileWrite::INPUT_MAX, limits::STREAM_IN_CONTENT);
        assert_eq!(SecretEnvSet::INPUT_MAX, limits::STREAM_IN_ENV_VALUE);
    }

    #[test]
    fn secret_params_validate_names() {
        let e = params::<SecretEnvKeysParams>(json!({"project": "app", "name": "../x.env"}))
            .unwrap_err();
        assert!(e.message.contains("invalid secret name"), "{e}");
        let e = params::<SecretEnvSetParams>(json!({
            "project": "app", "name": "x.env", "key": "A-B", "value": StreamIn::for_bytes(b"v")
        }))
        .unwrap_err();
        assert!(e.message.contains("invalid env key"), "{e}");
    }
}
