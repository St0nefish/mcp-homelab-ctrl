//! Pre-operation snapshots: the rollback point taken immediately before a
//! mutating operation runs.
//!
//! The node's helper takes them (`zfs.snapshot`, `btrfs.snapshot`) and names
//! them; [`crate::files::snapshot`] decides when. This module holds the
//! naming contract both sides keep, and the slug a caller supplies.
//!
//! # The prefix
//!
//! A pre-operation snapshot carries the prefix [`PRE_OP_SNAPSHOT_PREFIX`]
//! (`pre-`). It is ephemeral: `fs-dredge` reaps it once its `dredge:ttl` has
//! passed.
//!
//! # The naming contract with `fs-dredge`
//!
//! `fs-dredge` anchors its allow-list on the literal prefix `pre-`. It
//! destroys nothing it does not recognise, so a snapshot named outside the
//! convention is never reaped and becomes permanent debris. The helper emits
//! exactly:
//!
//! ```text
//! pre-<slug>-<YYYYmmddTHHMMSS>
//! ```
//!
//! The timestamp disambiguates two runs of the same operation.
//!
//! # Every pre-op snapshot has a TTL
//!
//! A `homelab_snapshot_create` / `hlctrl snapshot-create` call that names a
//! `ttl` gets it stamped on the snapshot (`zfs snapshot -o dredge:ttl=<ttl>`),
//! whatever the dataset has. Without one, and for every snapshot the file
//! tools take, a ZFS pre-op snapshot whose dataset sets or inherits
//! `dredge:ttl` inherits it: the operator's override. Any other the helper
//! creates with a `dredge:ttl` user property of its own, the value from the
//! node policy's `snapshots.pre_ttl` or the helper's built-in default. No
//! dataset needs the property set for its `pre-` snapshots to expire. The
//! helper reads the dataset's property; the controller neither reads nor sets
//! it. The stamp takes effect only if
//! `fs-dredge` reads the per-snapshot property (its contract, not verified
//! here). The TTL grammar is `fs-dredge`'s.
//!
//! A snapshot with a user hold is never reaped, whatever its TTL, until the
//! hold is released. btrfs has no user properties, so a btrfs pre-op
//! snapshot carries no TTL (`docs/operation-safety-architecture.md` §9.2).

use std::fmt;

use crate::fs::error::FsError;

/// The snapshot prefix `fs-dredge`'s allow-list is anchored on.
///
/// Deliberately **not** the deploy prefix; see the module docs.
pub const PRE_OP_SNAPSHOT_PREFIX: &str = "pre";

/// The ZFS user property `fs-dredge` reads a snapshot's retention TTL from.
///
/// The helper stamps it on every pre-op snapshot; the controller never reads
/// or writes it. btrfs has no user properties at all
/// (`docs/operation-safety-architecture.md` §9.2).
pub const DREDGE_TTL_PROPERTY: &str = "dredge:ttl";

/// Longest slug accepted, in bytes.
///
/// A ZFS snapshot name may be 255 bytes; `pre-` + slug + `-` + a 15-byte
/// timestamp spends 20 of them. 64 is well inside that and keeps the emitted
/// names readable — this is a bound on what *hlctrl emits*, which §9.3 keeps
/// narrower than what it accepts.
const MAX_SLUG_LEN: usize = 64;

/// The operation-identifying middle of a pre-op snapshot name.
///
/// A validated newtype, parsed at the boundary: a raw `String` from a caller
/// must become one of these before it can reach a snapshot name. The
/// accepted set is `[A-Za-z0-9_.-]`, non-empty, no leading `-`, and neither
/// `.` nor `..` — the helper's own `PreOpSlug` rule, which
/// [`to_proto`](Self::to_proto) hands it as.
///
/// Validation **fails closed**: a bad slug is rejected, never sanitized into
/// a different one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreOpSlug(String);

impl PreOpSlug {
    /// Parse `raw` as a pre-op slug.
    ///
    /// # Errors
    ///
    /// [`FsError::Denied`] when `raw` is empty, over [`MAX_SLUG_LEN`] bytes,
    /// starts with `-`, is `.` or `..`, or holds a character outside
    /// `[A-Za-z0-9_.-]`.
    pub fn parse(raw: &str) -> Result<Self, FsError> {
        let ok = !raw.is_empty()
            && raw.len() <= MAX_SLUG_LEN
            && !raw.starts_with('-')
            && raw != "."
            && raw != ".."
            && raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));

        if !ok {
            return Err(FsError::Denied(format!(
                "invalid pre-operation snapshot slug {raw:?}: must match [A-Za-z0-9_.-]+ \
                 (no leading '-', not '.' or '..'), at most {MAX_SLUG_LEN} bytes"
            )));
        }
        Ok(Self(raw.to_string()))
    }

    /// The validated slug.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The slug as the helper's snapshot ops take it.
    ///
    /// # Errors
    ///
    /// [`FsError::Denied`] if the helper's rule refuses a slug this one
    /// accepted (the two are the same rule; a disagreement is a version
    /// skew, refused rather than papered over).
    pub fn to_proto(&self) -> Result<hlctrl_priv::proto::types::PreOpSlug, FsError> {
        hlctrl_priv::proto::types::PreOpSlug::parse(&self.0)
            .map_err(|e| FsError::Denied(format!("invalid pre-operation snapshot slug: {e}")))
    }
}

impl fmt::Display for PreOpSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_accepts_the_shapes_callers_actually_pass() {
        for raw in [
            "compose-up",
            "media_stack",
            "hlctrl.compose.restart",
            "a",
            "Deploy2",
            "0",
        ] {
            let slug = PreOpSlug::parse(raw).unwrap();
            assert_eq!(slug.as_str(), raw);
            assert_eq!(slug.to_proto().unwrap().as_str(), raw);
        }
    }

    #[test]
    fn slug_rejects_everything_outside_the_emitted_set() {
        let rejected = [
            "",             // empty
            "-up",          // leading '-' reads as a flag
            ".",            // path traversal operator
            "..",           // path traversal operator
            "compose up",   // space: legal in a name, not in what we emit
            "a/b",          // separator in both namespaces
            "a@b",          // the ZFS snapshot separator
            "a:b",          // legal in a ZFS name, not emitted here
            "up; rm -rf /", // shell metacharacters
            "$(whoami)",    // command substitution
            "a*",           // wildcard
            "a\nb",         // control character
            "héllo",        // non-ASCII
        ];
        for raw in rejected {
            let err = match PreOpSlug::parse(raw) {
                Ok(accepted) => panic!("slug {raw:?} must be refused, got {accepted}"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("invalid pre-operation snapshot slug"), "{err}");
        }
    }

    #[test]
    fn slug_rejects_an_over_long_value_rather_than_truncating_it() {
        let long = "a".repeat(MAX_SLUG_LEN + 1);
        assert!(PreOpSlug::parse(&long).is_err());
        assert!(PreOpSlug::parse(&"a".repeat(MAX_SLUG_LEN)).is_ok());
    }

    // ── The capture's refusals, through the helper ─────────────────────────
    //
    // The capture itself is `crate::files::snapshot`; the helper evaluates
    // the policy (the dockerd-owned floor, default-deny) inside
    // `zfs.snapshot`. These pin what the controller does with each answer:
    // a refusal fails the capture with its kind kept, nothing is retried or
    // widened, and `dredge:ttl` is the helper's stamp, never touched here.

    mod capture {
        use hlctrl_priv::proto::ops::{Holder, HolderTool};
        use hlctrl_priv::proto::zfs_ops::{
            Dataset, SnapshotName, ZfsResolvePath, ZfsResolvePathResult, ZfsSnapshot,
            ZfsSnapshotResult,
        };
        use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

        use super::super::DREDGE_TTL_PROPERTY;
        use crate::error::{HlError, Result};
        use crate::files::snapshot::capture_pre_write;
        use crate::files::target::FileSelector;
        use crate::files::testing::{self, CANNED_ROOT};
        use crate::fs::guard::Operation;
        use crate::priv_client::testing::FakeHelper;

        /// The methods that would read or write a property.
        const PROPERTY_CALLS: [Method; 3] = [Method::ZfsGet, Method::ZfsSet, Method::ZfsInherit];

        async fn run(h: &FakeHelper, filesystem: Option<&str>) -> Result<Option<Vec<String>>> {
            let r = testing::resolve_canned(
                h,
                &FileSelector::Relative("config.yml".into()),
                Operation::Mutate,
            )
            .await
            .unwrap();
            let entry = testing::inventory(CANNED_ROOT, filesystem)
                .get("box4")
                .unwrap()
                .clone();
            let mut session = h
                .client("box4")
                .session(
                    vec![r.project_lock().unwrap()],
                    0,
                    Holder {
                        tool: HolderTool::Mcp,
                        op: "file.edit".into(),
                        reason: None,
                    },
                )
                .await
                .unwrap();
            capture_pre_write(&mut session, &entry, &r).await
        }

        fn on_dataset(h: &FakeHelper, dataset: &str) {
            let ds = Dataset::parse(dataset).unwrap();
            h.on::<ZfsResolvePath, _>(move |_| {
                Ok(ZfsResolvePathResult {
                    dataset: Some(ds.clone()),
                    snapshot: None,
                    mountpoint: None,
                })
            });
        }

        fn snapshot_ok(h: &FakeHelper) {
            h.on::<ZfsSnapshot, _>(|p| {
                Ok(ZfsSnapshotResult {
                    snapshot: SnapshotName::parse(&format!(
                        "{}@pre-{}-20260101T000000",
                        p.dataset,
                        p.slug.as_str()
                    ))
                    .unwrap(),
                })
            });
        }

        /// `<pool>/docker/system/**` is dockerd's own storage: the helper's
        /// floor refuses a snapshot of it. The refusal fails the capture as
        /// `denied` — the write it guards must not proceed — and nothing is
        /// tried after it.
        #[tokio::test]
        async fn a_dockerd_owned_dataset_refusal_fails_the_capture() {
            let h = testing::canned_helper();
            on_dataset(&h, "pool/docker/system/9f8e");
            h.on::<ZfsSnapshot, _>(|_| {
                Err(HelperError::new(
                    ErrorKind::Denied,
                    "pool/docker/system/9f8e is dockerd-owned",
                )
                .with("rule", "docker_system"))
            });
            let err = run(&h, Some("zfs")).await.unwrap_err();
            assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
            assert!(err.to_string().contains("dockerd-owned"), "{err}");
            assert_eq!(h.calls_of(Method::ZfsSnapshot).len(), 1);
            assert!(h.calls_of(Method::ZfsGet).is_empty(), "{:?}", h.methods());
        }

        /// Default-deny: a dataset no allow entry covers is refused the
        /// same way, and the capture does not fall back to a skip.
        #[tokio::test]
        async fn an_unallowed_dataset_refusal_is_an_error_not_a_skip() {
            let h = testing::canned_helper();
            on_dataset(&h, "other/app");
            h.on::<ZfsSnapshot, _>(|_| {
                Err(HelperError::new(
                    ErrorKind::Denied,
                    "other/app is not allowed for snapshot",
                ))
            });
            let err = run(&h, Some("zfs")).await.unwrap_err();
            assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
        }

        /// A dataset that vanished between the resolution and the snapshot
        /// was *attempted*: it fails the capture rather than reading as
        /// "nothing to snapshot".
        #[tokio::test]
        async fn a_dataset_gone_at_snapshot_time_is_an_error_not_a_skip() {
            let h = testing::canned_helper();
            on_dataset(&h, "pool/app");
            h.on::<ZfsSnapshot, _>(|_| {
                Err(HelperError::new(
                    ErrorKind::NotFound,
                    "dataset pool/app does not exist",
                ))
            });
            let err = run(&h, Some("zfs")).await.unwrap_err();
            assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
        }

        /// The one mutating call names one dataset and a slug: there is no
        /// field through which a recursive snapshot could be asked for.
        #[tokio::test]
        async fn the_snapshot_call_names_one_dataset_and_cannot_recurse() {
            let h = testing::canned_helper();
            on_dataset(&h, "pool/app");
            snapshot_ok(&h);
            let ids = run(&h, Some("zfs")).await.unwrap().expect("captured");
            assert_eq!(ids, ["pool/app@pre-myapp-20260101T000000"]);
            let calls = h.calls_of(Method::ZfsSnapshot);
            assert_eq!(calls.len(), 1);
            let mut keys: Vec<_> = calls[0]
                .params
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            keys.sort();
            assert_eq!(keys, ["dataset", "role", "slug"]);
            assert_eq!(calls[0].params["dataset"], "pool/app");
        }

        /// Retention is the helper's stamp: the capture neither reads nor
        /// sets `dredge:ttl` (or any property), and the snapshot request has
        /// no field to carry one. The whole ZFS capture is resolve, then
        /// snapshot.
        #[tokio::test]
        async fn the_controller_never_reads_or_sets_dredge_ttl() {
            let h = testing::canned_helper();
            on_dataset(&h, "pool/app");
            snapshot_ok(&h);
            assert!(run(&h, Some("zfs")).await.unwrap().is_some());
            let methods = h.methods();
            for m in PROPERTY_CALLS {
                assert!(!methods.contains(&m), "{methods:?}");
            }
            let params = h.calls_of(Method::ZfsSnapshot)[0].params.to_string();
            assert!(!params.contains(DREDGE_TTL_PROPERTY), "{params}");
            assert!(!params.contains("ttl"), "{params}");
        }

        /// btrfs has no user properties: a btrfs capture makes no property
        /// call at all.
        #[tokio::test]
        async fn a_btrfs_node_touches_no_ttl() {
            let h = testing::canned_helper();
            let _ = run(&h, Some("btrfs")).await;
            let methods = h.methods();
            for m in PROPERTY_CALLS {
                assert!(!methods.contains(&m), "{methods:?}");
            }
            assert!(h.calls_of(Method::ZfsSnapshot).is_empty());
        }
    }
}
