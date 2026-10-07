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
//! (`pre-`). It is ephemeral: `fs-dredge` reaps it per the owning dataset's
//! `dredge:ttl` property.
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
//! # `dredge:ttl` is a warning, not a failure
//!
//! `fs-dredge` skips a dataset that neither carries nor inherits `dredge:ttl`,
//! so that dataset's `pre-` snapshots accumulate as debris. A capture reads
//! the property afterwards and warns when it is absent — it does **not** fail
//! the snapshot over it, and it does **not** set the property. Debris is
//! recoverable; a missing rollback point is not, and setting a retention
//! policy on the operator's behalf is a decision about their data that a tool
//! taking a safety snapshot has no business making silently.

use std::fmt;

use crate::fs::error::FsError;

/// The snapshot prefix `fs-dredge`'s allow-list is anchored on.
///
/// Deliberately **not** the deploy prefix; see the module docs.
pub const PRE_OP_SNAPSHOT_PREFIX: &str = "pre";

/// The ZFS user property `fs-dredge` reads a dataset's retention TTL from.
///
/// A dataset that neither carries nor inherits it is skipped by dredge. btrfs
/// has no user properties at all (`docs/operation-safety-architecture.md`
/// §9.2), so there is nothing to check there.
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
    // widened, and `dredge:ttl` is only ever read.

    mod capture {
        use std::collections::BTreeMap;

        use hlctrl_priv::proto::ops::{Holder, HolderTool};
        use hlctrl_priv::proto::zfs_ops::{
            Dataset, PropValue, SnapshotName, ZfsGet, ZfsResolvePath, ZfsResolvePathResult,
            ZfsSnapshot, ZfsSnapshotResult,
        };
        use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

        use super::super::DREDGE_TTL_PROPERTY;
        use crate::error::{HlError, Result};
        use crate::files::snapshot::capture_pre_write;
        use crate::files::target::FileSelector;
        use crate::files::testing::{self, CANNED_ROOT};
        use crate::fs::guard::Operation;
        use crate::priv_client::testing::FakeHelper;

        /// The methods that would write a property.
        const PROPERTY_WRITES: [Method; 2] = [Method::ZfsSet, Method::ZfsInherit];

        async fn run(h: &FakeHelper, filesystem: Option<&str>) -> Result<Option<Vec<String>>> {
            let r = testing::resolve_canned(
                h,
                &FileSelector::Relative("config.yml".into()),
                Operation::Mutate,
            )
            .await
            .unwrap();
            let entry = testing::inventory(CANNED_ROOT, filesystem)
                .get("charlie")
                .unwrap()
                .clone();
            let mut session = h
                .client("charlie")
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

        fn ttl(h: &FakeHelper, value: &'static str) {
            h.on::<ZfsGet, _>(move |_| {
                Ok(BTreeMap::from([(
                    DREDGE_TTL_PROPERTY.to_string(),
                    PropValue {
                        value: value.into(),
                        source: "-".into(),
                    },
                )]))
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
            ttl(&h, "14d");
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
            assert_eq!(keys, ["dataset", "slug"]);
            assert_eq!(calls[0].params["dataset"], "pool/app");
        }

        /// An unset `dredge:ttl` (`zfs get` renders it `-`) is a warning: the
        /// snapshot stands and the write may proceed.
        #[tokio::test]
        async fn a_dataset_without_dredge_ttl_still_captures() {
            let h = testing::canned_helper();
            on_dataset(&h, "pool/app");
            snapshot_ok(&h);
            ttl(&h, "-");
            assert!(run(&h, Some("zfs")).await.unwrap().is_some());
            assert_eq!(h.calls_of(Method::ZfsGet).len(), 1);
        }

        /// Nothing sets the property on the operator's behalf: the absence is
        /// reported, the retention policy stays theirs. Whatever the TTL
        /// answer — set, unset, unreadable — no property write is issued.
        #[tokio::test]
        async fn a_missing_dredge_ttl_is_never_set_on_the_operators_behalf() {
            for answer in [Some("-"), Some(""), Some("14d"), None] {
                let h = testing::canned_helper();
                on_dataset(&h, "pool/app");
                snapshot_ok(&h);
                match answer {
                    Some(v) => ttl(&h, v),
                    None => {
                        h.on::<ZfsGet, _>(|_| {
                            Err(HelperError::new(ErrorKind::Internal, "zfs get failed"))
                        });
                    }
                }
                assert!(run(&h, Some("zfs")).await.unwrap().is_some(), "{answer:?}");
                let methods = h.methods();
                for m in PROPERTY_WRITES {
                    assert!(!methods.contains(&m), "{answer:?}: {methods:?}");
                }
                // The read asks for `dredge:ttl` and nothing else.
                let get = &h.calls_of(Method::ZfsGet)[0];
                assert_eq!(
                    get.params["props"],
                    serde_json::json!([DREDGE_TTL_PROPERTY]),
                    "{answer:?}"
                );
            }
        }

        /// btrfs has no user properties: a btrfs capture asks no TTL
        /// question at all.
        #[tokio::test]
        async fn a_btrfs_node_reads_no_ttl() {
            let h = testing::canned_helper();
            let _ = run(&h, Some("btrfs")).await;
            assert!(h.calls_of(Method::ZfsGet).is_empty(), "{:?}", h.methods());
            assert!(h.calls_of(Method::ZfsSnapshot).is_empty());
        }
    }
}
