//! Plain-data identity types for the filesystem layer.
//!
//! Deliberately named `model.rs`, NOT `types.rs` — `hlctrl_core::types` is a
//! different, already-existing module.
//!
//! [`Backend`] names the two filesystem backends. [`DatasetId`] is an opaque,
//! guard-evaluated ZFS dataset identifier: it deliberately implements **no**
//! `Deref<Target = str>`, **no** `AsRef<str>`, exposes no public field and has
//! no `Deserialize`. Those are the ways a validated newtype silently decays
//! back into a `String`, and a deserializer would be a second constructor that
//! takes no [`PathGuard`]. The only route to the raw name is
//! [`DatasetId::token_for`], which is `pub(crate)` and evaluates the guard for
//! the [`Operation`] about to run, so a denied dataset yields
//! [`FsError::Denied`] instead of a `&str`.
//!
//! Construction asks the guard [`Operation::Read`] — *may this object be named
//! at all?* — which covers the hardcoded blocks that apply to every operation
//! (dockerd's own datasets, Docker secret mount points). Whether the object
//! may be *changed* is a property of the operation about to run, evaluated at
//! the call site by `token_for`.

use std::fmt;

use serde::{Serialize, Serializer};

use crate::fs::error::FsError;
use crate::fs::guard::{Operation, Outcome, PathGuard, Target};
use crate::fs::path::DatasetName;
use hlctrl_priv::proto::role::CallerKind;

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// Which filesystem backend an object belongs to.
///
/// A closed set, per §4.3: no value outside it is expressible, so "which
/// backend is this?" is never inferred from the shape of a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// ZFS. Snapshot ids are `dataset@name`.
    Zfs,
    /// btrfs. Snapshot ids are absolute paths under `<subvolume>/.snapshots/`.
    Btrfs,
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Backend::Zfs => "zfs",
            Backend::Btrfs => "btrfs",
        })
    }
}

// ---------------------------------------------------------------------------
// Guard evaluation
// ---------------------------------------------------------------------------

/// Evaluate `target` for `op` and turn **any** denial into an error.
///
/// [`PathGuard::permits`] returns `Ok(false)` rather than `Err` for a denial
/// under [`Operation::Enumerate`], because a listing hides a denied entry
/// instead of failing. That is right for a listing and wrong here: this module
/// hands back a [`DatasetId`] — or its raw token — and there is nothing to
/// hide it in. A `?` on `permits` would therefore drop the `false` on the
/// floor and release the value the guard had just refused, which is exactly
/// the guarantee [`DatasetId`] exists to make. Every guard call in this
/// module goes through here so the operation being evaluated cannot change
/// whether a denial is honoured.
fn require(guard: &PathGuard, target: Target<'_>, op: Operation) -> Result<(), FsError> {
    match guard.apply(target, op) {
        Outcome::Allowed => Ok(()),
        Outcome::Skipped(reason) | Outcome::Refused(reason) => Err(reason.into()),
    }
}

// ---------------------------------------------------------------------------
// DatasetId
// ---------------------------------------------------------------------------

/// An opaque, guard-evaluated ZFS dataset identifier — the dataset-level
/// identifier with the shape and rationale described in the module docs.
///
/// A dataset destroy (`zfs destroy -r`), an unmount ahead of it, or a
/// property change made on its way out is built from the raw name this type
/// releases only through [`DatasetId::token_for`], which evaluates the
/// [`PathGuard`] for the [`Operation`] about to run. There is no `Deref`, no
/// `AsRef<str>`, no public field and no `Deserialize`: the same three decay
/// routes the module docs close. A command that destroys a
/// dataset therefore cannot be built without the guard having said yes to
/// [`Operation::Destroy`] on that dataset.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DatasetId {
    name: DatasetName,
    /// The canonical rendering of `name`, so what the guard evaluated and
    /// what a command receives are the same bytes.
    raw: String,
}

impl DatasetId {
    /// Parse `raw` as a dataset name and evaluate `guard` for
    /// [`Operation::Read`] — *may this dataset be named at all?* — exactly as
    /// the module docs describe. Whether it may be changed is evaluated by
    /// [`token_for`](Self::token_for), at the call site that changes it.
    ///
    /// # Errors
    /// [`FsError::Denied`] when `raw` is not a valid dataset name or the guard
    /// refuses to let it be named.
    pub fn parse(raw: &str, guard: &PathGuard) -> Result<Self, FsError> {
        Self::from_name(DatasetName::parse(raw)?, guard)
    }

    /// As [`parse`](Self::parse), from an already-parsed name.
    ///
    /// # Errors
    /// [`FsError::Denied`] when the guard refuses [`Operation::Read`].
    pub fn from_name(name: DatasetName, guard: &PathGuard) -> Result<Self, FsError> {
        require(guard, Target::Dataset(&name), Operation::Read)?;
        let raw = name.to_string();
        Ok(Self { name, raw })
    }

    /// The parsed dataset name.
    pub fn name(&self) -> &DatasetName {
        &self.name
    }

    /// The raw dataset name, released only against a fresh guard evaluation
    /// for `op` by a caller of kind `caller`. `pub(crate)` as the module docs
    /// explain. A mutation is judged for the caller
    /// ([`PathGuard::apply_for`]: an admin's needs no `fs.allow_datasets`
    /// entry, every block still binds); a read as construction judges it.
    ///
    /// # Errors
    /// [`FsError::Denied`] if the guard refuses `op` on this dataset.
    pub(crate) fn token_for(
        &self,
        guard: &PathGuard,
        op: Operation,
        caller: CallerKind,
    ) -> Result<&str, FsError> {
        let target = Target::Dataset(&self.name);
        if op.is_mutating() {
            guard.apply_for(target, op, caller).into_result()?;
        } else {
            require(guard, target, op)?;
        }
        Ok(&self.raw)
    }
}

impl fmt::Display for DatasetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Serialises as the raw dataset name. No `Deserialize`, for the reason
/// given in the module docs.
impl Serialize for DatasetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

#[cfg(test)]
mod dataset_id_tests {
    use super::*;
    use crate::fs::guard::Namespace;

    fn allow_pool() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Dataset, "pool/*")
            .unwrap()
            .block(Namespace::Dataset, "pool/locked")
            .unwrap()
            .build()
    }

    #[test]
    fn a_tenant_destroy_token_requires_an_allow_entry() {
        let unconfigured = PathGuard::new();
        let id = DatasetId::parse("pool/app", &unconfigured).expect("reads are broad");
        assert!(matches!(
            id.token_for(&unconfigured, Operation::Destroy, CallerKind::Tenant),
            Err(FsError::Denied(_))
        ));
        let guard = allow_pool();
        let id = DatasetId::parse("pool/app", &guard).unwrap();
        assert_eq!(
            id.token_for(&guard, Operation::Destroy, CallerKind::Tenant)
                .unwrap(),
            "pool/app"
        );
    }

    /// An admin's destroy needs no allow entry (the server asks instead),
    /// but `block_datasets` and the compiled-in blocks still refuse it.
    #[test]
    fn an_admin_destroy_token_needs_no_allow_entry_but_a_block_binds() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "pool/apps")
            .unwrap()
            .block(Namespace::Dataset, "pool/locked")
            .unwrap()
            .build();
        let replica = DatasetId::parse("bulk/backup/syncoid/app", &guard).unwrap();
        assert_eq!(
            replica
                .token_for(&guard, Operation::Destroy, CallerKind::Admin)
                .unwrap(),
            "bulk/backup/syncoid/app"
        );
        assert!(matches!(
            replica.token_for(&guard, Operation::Destroy, CallerKind::Tenant),
            Err(FsError::Denied(_))
        ));
        // A blocked dataset is refused before a token is asked for, and the
        // token refuses it for an admin too.
        let locked = DatasetId {
            name: DatasetName::parse("pool/locked").unwrap(),
            raw: "pool/locked".into(),
        };
        assert!(matches!(
            locked.token_for(&guard, Operation::Destroy, CallerKind::Admin),
            Err(FsError::Denied(_))
        ));
        let system = DatasetId {
            name: DatasetName::parse("pool/docker/system/abc").unwrap(),
            raw: "pool/docker/system/abc".into(),
        };
        assert!(matches!(
            system.token_for(&guard, Operation::Destroy, CallerKind::Admin),
            Err(FsError::Denied(_))
        ));
    }

    #[test]
    fn a_blocked_dataset_cannot_even_be_named() {
        assert!(matches!(
            DatasetId::parse("pool/locked/x", &allow_pool()),
            Err(FsError::Denied(_))
        ));
    }

    #[test]
    fn a_dockerd_dataset_cannot_be_named() {
        assert!(matches!(
            DatasetId::parse("pool/docker/system/abc123", &allow_pool()),
            Err(FsError::Denied(_))
        ));
    }

    #[test]
    fn flag_shaped_and_snapshot_names_are_refused() {
        let guard = allow_pool();
        assert!(DatasetId::parse("-r", &guard).is_err());
        assert!(DatasetId::parse("pool/app@snap", &guard).is_err());
        assert!(DatasetId::parse("/pool/app", &guard).is_err());
    }

    #[test]
    fn serializes_as_its_name() {
        let id = DatasetId::parse("pool/app", &allow_pool()).unwrap();
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"pool/app\"");
        assert_eq!(id.to_string(), "pool/app");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_display_and_serialization_are_lowercase() {
        assert_eq!(Backend::Zfs.to_string(), "zfs");
        assert_eq!(Backend::Btrfs.to_string(), "btrfs");
        assert_eq!(serde_json::to_string(&Backend::Zfs).unwrap(), "\"zfs\"");
        assert_eq!(serde_json::to_string(&Backend::Btrfs).unwrap(), "\"btrfs\"");
    }
}
