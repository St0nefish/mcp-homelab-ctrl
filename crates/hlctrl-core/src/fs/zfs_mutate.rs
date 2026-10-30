//! The dataset-changing ops the helper serves besides destroy: `zfs.snapshot`,
//! `zfs.create`, `zfs.set`, `zfs.inherit`, `zfs.share`, `zfs.rollback`,
//! `zfs.destroy_snapshot`, `zfs.hold_place` and `zfs.hold_release`.
//!
//! Each is one helper call: the helper takes the dataset's locks itself, so
//! no session is opened here. A caller's strings become the helper's own
//! newtypes in the `parse_*` functions below, before anything is sent, with
//! the helper's own validation ([`SetProp::check_value`],
//! [`Dataset::parse`], [`SnapshotName::parse`]) and no rule of this layer's
//! own. A helper refusal (`denied`, `not_found`, `locked`, `conflict`, ...)
//! reaches the caller as its [`HlError`], whole.
//!
//! Rollback is the one op with a plan: the helper requires the caller to name
//! every snapshot newer than the target ([`ZfsManager::rollback_to`]).

use std::collections::BTreeMap;

use hlctrl_priv::proto::types::PreOpSlug as ProtoSlug;
use hlctrl_priv::proto::zfs_ops::{
    Dataset, DatasetParams, MountpointPath, PropChangeResult, SetProp, SnapshotName,
    SnapshotParams, SnapshotTtl, ZfsCreate, ZfsCreateParams, ZfsCreateResult, ZfsDestroySnapshot,
    ZfsHoldParams, ZfsHoldPlace, ZfsHoldRelease, ZfsHoldResult, ZfsInherit, ZfsInheritParams,
    ZfsRollback, ZfsRollbackParams, ZfsRollbackResult, ZfsSet, ZfsSetParams, ZfsShare,
    ZfsShareResult, ZfsSnapshot, ZfsSnapshotParams, ZfsSnapshotResult, ZfsSnapshots,
    ZfsSnapshotsParams,
};

use hlctrl_priv::proto::{ErrorKind, HelperError};

use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
use crate::fs::diff::snapshot_of;
use crate::fs::preop::PreOpSlug;
use crate::fs::resolve::reject_wildcard;
use crate::fs::zfs::ZfsManager;
use crate::priv_client::map_helper_error;

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

/// A dataset name from a caller: no wildcard, and in the one canonical
/// spelling the helper accepts.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_dataset(dataset: &str) -> Result<Dataset> {
    reject_wildcard("dataset", dataset)?;
    Dataset::parse(dataset).map_err(|e| invalid(e.to_string()))
}

/// A snapshot name (`<dataset>@<snap>`) from a caller.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_snapshot(snapshot: &str) -> Result<SnapshotName> {
    reject_wildcard("snapshot", snapshot)?;
    SnapshotName::parse(snapshot).map_err(|e| invalid(e.to_string()))
}

/// The slug of a snapshot to take, from a caller: the middle of
/// `pre-<slug>-<timestamp>`, in the character set [`PreOpSlug`] allows.
///
/// # Errors
///
/// [`HlError::InvalidInput`]; a bad slug is rejected, never altered.
pub fn parse_slug(slug: &str) -> Result<ProtoSlug> {
    PreOpSlug::parse(slug)
        .and_then(|s| s.to_proto())
        .map_err(|e| invalid(e.to_string()))
}

/// The retention of a snapshot to take, from a caller: `<N>d`, `<N>w` (N in
/// 1..=3650) or `never`, exactly the helper's rule.
///
/// # Errors
///
/// [`HlError::InvalidInput`]; a bad value is rejected, never altered.
pub fn parse_ttl(ttl: &str) -> Result<SnapshotTtl> {
    SnapshotTtl::parse(ttl).map_err(|e| invalid(e.to_string()))
}

/// The snapshot a failed [`ZfsManager::create_snapshot`] left in place: the
/// helper created it and then failed to place the hold, and says so with
/// `data.created: true` and `data.snapshot`. `None` for any other error,
/// after which no snapshot exists.
#[must_use]
pub fn snapshot_left_by(e: &HlError) -> Option<SnapshotName> {
    let HlError::Helper { error, .. } = e else {
        return None;
    };
    if error
        .data
        .get("created")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        return None;
    }
    error
        .data_str("snapshot")
        .and_then(|s| SnapshotName::parse(s).ok())
}

/// The changelog reason for a snapshot [`snapshot_left_by`] names: the
/// caller's reason, noting that the hold failed. `None` without a reason,
/// as for a snapshot that was created and held.
#[must_use]
pub fn hold_failed_reason(reason: Option<&str>) -> Option<String> {
    reason
        .filter(|r| !r.trim().is_empty())
        .map(|r| format!("{r} (the snapshot was created but the hold failed: it is not held)"))
}

/// A settable property with its value checked: the helper's own rule for
/// that property.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a property the helper cannot set
/// (`mountpoint`, `canmount`, `readonly`, `encryption`, ...) or a value it
/// refuses (for `sharenfs`, anything outside its option grammar).
pub fn parse_set(prop: &str, value: &str) -> Result<(SetProp, String)> {
    let prop = parse_prop(prop)?;
    prop.check_value(value)
        .map_err(|rule| invalid(format!("{prop}: invalid value {value:?}: {rule}")))?;
    Ok((prop, value.to_string()))
}

/// A settable property name.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_prop(prop: &str) -> Result<SetProp> {
    SetProp::parse(prop).map_err(|e| invalid(e.to_string()))
}

/// A `zfs.hold_place` / `zfs.hold_release` request, every value parsed:
/// both `homelab_snapshot_hold` and `hlctrl snapshot-hold` build it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldRequest {
    pub dataset: Dataset,
    pub snapshot: SnapshotName,
    /// `true` places the hold, `false` releases it.
    pub hold: bool,
}

impl HoldRequest {
    /// Parse a caller's hold request. `snapshot` is a snapshot of `dataset`,
    /// the full `<dataset>@<name>` or the name after `@` (any name, not only
    /// `pre-*`); a full name of another dataset is refused.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`], before anything is sent.
    pub fn parse(dataset: &str, snapshot: &str, hold: bool) -> Result<Self> {
        let dataset = parse_dataset(dataset)?;
        let snapshot = snapshot_of(&dataset, "snapshot", snapshot)?;
        Ok(Self {
            dataset,
            snapshot,
            hold,
        })
    }

    /// The changelog's operation tag for this request: `snapshot.hold` to
    /// place, `snapshot.release` to release. Both edges record a change
    /// only when the result is `changed`.
    #[must_use]
    pub fn changelog_op(&self) -> &'static str {
        if self.hold {
            "snapshot.hold"
        } else {
            "snapshot.release"
        }
    }

    fn params(&self) -> ZfsHoldParams {
        ZfsHoldParams {
            dataset: self.dataset.clone(),
            snapshot: self.snapshot.clone(),
        }
    }
}

/// A `zfs.create` request, every value parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    pub dataset: Dataset,
    params: ZfsCreateParams,
}

impl CreateRequest {
    /// Parse a caller's create request.
    ///
    /// `mode` is plain permission bits (`0755`); `props` are the properties
    /// the helper lets a create set, each value checked by its own rule.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`].
    pub fn parse(
        dataset: &str,
        mountpoint: Option<&str>,
        owner: Option<&str>,
        group: Option<&str>,
        mode: Option<&str>,
        props: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let dataset = parse_dataset(dataset)?;
        let mountpoint = mountpoint
            .map(|m| MountpointPath::parse(m).map_err(|e| invalid(e.to_string())))
            .transpose()?;
        let attrs = AttrRequest::parse(owner, group, mode)?.to_proto()?;
        let props = props
            .iter()
            .map(|(k, v)| parse_set(k, v))
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(Self {
            params: ZfsCreateParams {
                dataset: dataset.clone(),
                mountpoint,
                owner: attrs.owner,
                group: attrs.group,
                mode: attrs.mode,
                props,
            },
            dataset,
        })
    }

    /// The helper's params.
    pub fn params(&self) -> &ZfsCreateParams {
        &self.params
    }
}

impl ZfsManager {
    /// Create a dataset (`zfs.create`).
    ///
    /// # Errors
    ///
    /// The helper's refusals: `denied` for a dataset or mountpoint the policy
    /// does not allow, `not_found` for a missing parent, `conflict` for a
    /// dataset that exists.
    pub async fn create_dataset(&self, req: &CreateRequest) -> Result<ZfsCreateResult> {
        self.client().call::<ZfsCreate>(req.params()).await
    }

    /// Take a `pre-<slug>-<timestamp>` snapshot of one dataset
    /// (`zfs.snapshot`), non-recursive. The helper names it and takes the
    /// dataset's lock. The helper also sets
    /// `dredge:ttl` on the snapshot (`ttl`, or its 14-day default), and with
    /// `hold` places a `zfs hold` on it.
    /// A held snapshot is released inside a dataset-destroy session.
    ///
    /// # Errors
    ///
    /// As [`create_dataset`](Self::create_dataset); a second snapshot with the
    /// same slug in the same second is `conflict`. A pool root is
    /// `invalid_input`, refused before anything is sent.
    pub async fn create_snapshot(
        &self,
        dataset: &Dataset,
        slug: &ProtoSlug,
        hold: bool,
        ttl: Option<&SnapshotTtl>,
    ) -> Result<ZfsSnapshotResult> {
        Self::require_not_pool_root(dataset)?;
        self.client()
            .call::<ZfsSnapshot>(&ZfsSnapshotParams {
                dataset: dataset.clone(),
                slug: slug.clone(),
                hold,
                ttl: ttl.cloned(),
            })
            .await
    }

    /// Place (`req.hold`) or release the helper's own `hlctrl` hold on one
    /// snapshot (`zfs.hold_place` / `zfs.hold_release`). The helper resolves
    /// the snapshot against the dataset's listing, takes the dataset's SH
    /// key, and never names another tag; already as asked is success with
    /// `changed: false`.
    ///
    /// # Errors
    ///
    /// The helper's refusals: `denied` for a dataset this node's policy does
    /// not allow, `not_found` for a snapshot the
    /// dataset does not have, `locked`, `command_failed` when `zfs
    /// hold`/`zfs release` fails.
    pub async fn set_snapshot_hold(&self, req: &HoldRequest) -> Result<ZfsHoldResult> {
        let params = req.params();
        if req.hold {
            self.client().call::<ZfsHoldPlace>(&params).await
        } else {
            self.client().call::<ZfsHoldRelease>(&params).await
        }
    }

    /// Set one property (`zfs.set`); the result carries it before and after.
    ///
    /// # Errors
    ///
    /// As [`create_dataset`](Self::create_dataset).
    pub async fn set_property(
        &self,
        dataset: &Dataset,
        prop: SetProp,
        value: String,
    ) -> Result<PropChangeResult> {
        self.client()
            .call::<ZfsSet>(&ZfsSetParams {
                dataset: dataset.clone(),
                prop,
                value,
            })
            .await
    }

    /// Return one property to its inherited value (`zfs.inherit`).
    ///
    /// # Errors
    ///
    /// As [`create_dataset`](Self::create_dataset).
    pub async fn inherit_property(
        &self,
        dataset: &Dataset,
        prop: SetProp,
    ) -> Result<PropChangeResult> {
        self.client()
            .call::<ZfsInherit>(&ZfsInheritParams {
                dataset: dataset.clone(),
                prop,
            })
            .await
    }

    /// Share a dataset under its existing `sharenfs` (`zfs.share`).
    ///
    /// # Errors
    ///
    /// As [`create_dataset`](Self::create_dataset); `sharenfs=off` is
    /// `conflict` (`sharenfs_off`).
    pub async fn share_dataset(&self, dataset: &Dataset) -> Result<ZfsShareResult> {
        self.client()
            .call::<ZfsShare>(&DatasetParams {
                dataset: dataset.clone(),
            })
            .await
    }

    /// Roll a dataset back to a `pre-*` snapshot (`zfs.rollback`).
    /// IRREVERSIBLE: everything written since the snapshot is lost.
    ///
    /// The helper requires the call to list **exactly** the snapshots of the
    /// dataset newer than the target, and destroys them. This lists the
    /// dataset's snapshots, takes those after the target, and: with
    /// `destroy_later` false and any such snapshot, refuses without changing
    /// anything; otherwise sends them. Both refusals for newer snapshots —
    /// this one, and the helper's when a snapshot is taken between the
    /// listing and the call — are the same error: [`HlError::Helper`] with
    /// `conflict`, `reason: later_snapshots` and `data.later` naming them.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a snapshot that is not `pre-*`;
    /// `conflict` (`later_snapshots`) as above; [`HlError::NotFound`] for a
    /// snapshot the dataset does not have; the helper's other refusals
    /// (`denied`, `locked`, `conflict`).
    pub async fn rollback_to(
        &self,
        snapshot: &SnapshotName,
        destroy_later: bool,
    ) -> Result<ZfsRollbackResult> {
        if !snapshot.is_pre() {
            return Err(invalid(format!(
                "only a pre-* snapshot can be rolled back to; {snapshot} is not one"
            )));
        }
        let client = self.client();
        let listed = client
            .call::<ZfsSnapshots>(&ZfsSnapshotsParams {
                root: Dataset::from(snapshot.dataset().clone()),
                recursive: false,
                prefix: None,
            })
            .await?;
        let at = listed
            .snapshots
            .iter()
            .find(|r| r.name == *snapshot)
            .ok_or_else(|| HlError::NotFound {
                data: Default::default(),
                message: format!("snapshot {snapshot} does not exist"),
            })?;
        let later: Vec<SnapshotName> = listed
            .snapshots
            .iter()
            .filter(|r| r.createtxg > at.createtxg)
            .map(|r| r.name.clone())
            .collect();
        if !later.is_empty() && !destroy_later {
            let names: Vec<String> = later.iter().map(ToString::to_string).collect();
            // The helper's own shape for this condition (§11.6), so a caller
            // branches on one code whichever side saw the newer snapshots.
            let e = HelperError::new(
                ErrorKind::Conflict,
                format!(
                    "rolling back to {snapshot} also destroys {} newer snapshot(s): {}; \
                     pass destroy_later to agree",
                    later.len(),
                    names.join(", ")
                ),
            )
            .with("reason", "later_snapshots")
            .with("later", names);
            return Err(map_helper_error(client.node(), e));
        }
        client
            .call::<ZfsRollback>(&ZfsRollbackParams {
                snapshot: snapshot.clone(),
                destroy_later: later,
            })
            .await
    }

    /// Destroy one `pre-*` snapshot (`zfs.destroy_snapshot`). IRREVERSIBLE.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a snapshot that is not `pre-*`; the
    /// helper's refusals, among them `conflict` for a held (`held`) or cloned
    /// (`cloned`) snapshot.
    pub async fn destroy_snapshot(&self, snapshot: &SnapshotName) -> Result<()> {
        if !snapshot.is_pre() {
            return Err(invalid(format!(
                "only a pre-* snapshot can be destroyed; {snapshot} is not one"
            )));
        }
        self.client()
            .call::<ZfsDestroySnapshot>(&SnapshotParams {
                snapshot: snapshot.clone(),
            })
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_priv::proto::zfs_ops::{PropValue, SnapshotRow, ZfsSnapshotsResult};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    use super::*;
    use crate::priv_client::testing::FakeHelper;

    fn manager(h: &FakeHelper) -> ZfsManager {
        ZfsManager::new(Arc::new(h.clone()), "charlie", "hlctrl")
    }

    fn props(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn row(name: &str, txg: u64) -> SnapshotRow {
        SnapshotRow {
            name: SnapshotName::parse(name).unwrap(),
            userrefs: 0,
            clones: vec![],
            clones_hidden: 0,
            creation: txg,
            createtxg: txg,
        }
    }

    fn change(prop: &str, before: &str, after: &str) -> PropChangeResult {
        let v = |value: &str| PropValue {
            value: value.into(),
            source: "local".into(),
        };
        PropChangeResult {
            prop: SetProp::parse(prop).unwrap(),
            before: v(before),
            after: v(after),
        }
    }

    // ---- argument validation (nothing is sent) -----------------------------

    #[test]
    fn create_request_validates_every_value_before_anything_is_sent() {
        let ok = CreateRequest::parse(
            "tank/app",
            Some("/tank/app"),
            Some("app"),
            None,
            Some("0750"),
            &props(&[("compression", "zstd"), ("com.example:note", "x")]),
        )
        .unwrap();
        assert_eq!(ok.dataset.to_string(), "tank/app");
        assert_eq!(ok.params().props.len(), 2);

        for (dataset, mountpoint, owner, mode, p) in [
            ("tank/*", None, None, None, vec![]),
            ("tank//app", None, None, None, vec![]),
            ("tank/app", Some("relative"), None, None, vec![]),
            ("tank/app", Some("/a/../b"), None, None, vec![]),
            ("tank/app", None, Some("-evil"), None, vec![]),
            ("tank/app", None, None, Some("4755"), vec![]),
            ("tank/app", None, None, None, vec![("mountpoint", "/x")]),
            ("tank/app", None, None, None, vec![("sharenfs", "rw=*")]),
            ("tank/app", None, None, None, vec![("compression", "bogus")]),
        ] {
            let e = CreateRequest::parse(dataset, mountpoint, owner, None, mode, &props(&p))
                .unwrap_err();
            assert!(
                matches!(e, HlError::InvalidInput { .. }),
                "{dataset} {mountpoint:?} {owner:?} {mode:?} {p:?}: {e:?}"
            );
        }
    }

    #[test]
    fn set_values_are_checked_by_the_helpers_rule() {
        assert!(parse_set("recordsize", "131072").is_ok());
        assert!(parse_set("sharenfs", "rw=@10.0.0.0/8,no_root_squash").is_ok());
        for (prop, value) in [
            ("sharenfs", "rw=*.lan"),
            ("sharenfs", "rw=a b"),
            ("sharesmb", "on"),
            ("mountpoint", "/x"),
            ("recordsize", "1000"),
            ("atime", "maybe"),
            ("quota", "10G"),
            ("canmount", "off"),
            ("readonly", "on"),
            ("dredge:ttl", "-1"),
        ] {
            assert!(parse_set(prop, value).is_err(), "{prop}={value}");
        }
    }

    #[test]
    fn names_reject_wildcards_and_non_canonical_spellings() {
        assert!(parse_dataset("tank/app").is_ok());
        for bad in ["", "tank/a*", "tank/a?", "tank/[a]", "tank/app/", "/tank"] {
            assert!(parse_dataset(bad).is_err(), "{bad:?}");
        }
        assert!(parse_snapshot("tank/app@pre-x").is_ok());
        for bad in [
            "tank/app",
            "tank/app@",
            "tank/app@a,b",
            "tank/app@a%b",
            "tank/*@x",
        ] {
            assert!(parse_snapshot(bad).is_err(), "{bad:?}");
        }
    }

    // ---- create / set / inherit / share ------------------------------------

    #[tokio::test]
    async fn create_sends_the_parsed_request() {
        let h = FakeHelper::new();
        h.on::<ZfsCreate, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/app");
            assert_eq!(p.mountpoint.as_ref().unwrap().as_str(), "/srv/app");
            assert_eq!(p.mode.unwrap().bits(), 0o750);
            Ok(ZfsCreateResult {
                dataset: p.dataset.clone(),
                mountpoint: Some("/srv/app".into()),
                after: None,
                warnings: vec![],
            })
        });
        let req = CreateRequest::parse(
            "tank/app",
            Some("/srv/app"),
            Some("app"),
            Some("app"),
            Some("0750"),
            &props(&[("compression", "lz4")]),
        )
        .unwrap();
        let out = manager(&h).create_dataset(&req).await.unwrap();
        assert_eq!(out.mountpoint.as_deref(), Some("/srv/app"));
    }

    #[tokio::test]
    async fn create_denied_and_conflict_keep_their_kinds() {
        let h = FakeHelper::new();
        h.on::<ZfsCreate, _>(|_| Err(HelperError::new(ErrorKind::Denied, "not allowed")));
        let req = CreateRequest::parse("tank/app", None, None, None, None, &props(&[])).unwrap();
        let e = manager(&h).create_dataset(&req).await.unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");

        h.on::<ZfsCreate, _>(|_| Err(HelperError::new(ErrorKind::Conflict, "exists")));
        let e = manager(&h).create_dataset(&req).await.unwrap_err();
        assert!(matches!(e, HlError::Helper { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn a_failed_hold_names_the_snapshot_it_left_and_nothing_else_does() {
        let h = FakeHelper::new();
        h.on::<ZfsSnapshot, _>(|p| {
            let e = HelperError::new(ErrorKind::CommandFailed, "zfs hold failed");
            Err(if p.hold {
                e.with("snapshot", "tank/app@pre-x-20260101T000000")
                    .with("created", true)
            } else {
                e
            })
        });
        let m = manager(&h);
        let d = parse_dataset("tank/app").unwrap();
        let slug = parse_slug("x").unwrap();
        let e = m.create_snapshot(&d, &slug, true, None).await.unwrap_err();
        // The typed error reaches the caller whole.
        assert!(matches!(e, HlError::Helper { .. }), "{e:?}");
        assert_eq!(
            snapshot_left_by(&e).unwrap().to_string(),
            "tank/app@pre-x-20260101T000000"
        );
        let e = m.create_snapshot(&d, &slug, false, None).await.unwrap_err();
        assert_eq!(snapshot_left_by(&e), None);
        assert_eq!(snapshot_left_by(&invalid("x")), None);

        assert_eq!(hold_failed_reason(None), None);
        assert_eq!(hold_failed_reason(Some("  ")), None);
        let r = hold_failed_reason(Some("before upgrade")).unwrap();
        assert!(
            r.starts_with("before upgrade") && r.contains("hold failed"),
            "{r}"
        );
    }

    #[tokio::test]
    async fn create_snapshot_sends_the_dataset_and_slug_and_keeps_a_conflict() {
        let h = FakeHelper::new();
        h.on::<ZfsSnapshot, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/app");
            assert_eq!(p.slug.as_str(), "before-upgrade");
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("tank/app@pre-before-upgrade-20260101T000000")
                    .unwrap(),
                ttl: p.ttl.map_or_else(|| "14d".into(), |t| t.to_string()),
                held: p.hold,
            })
        });
        let m = manager(&h);
        let d = parse_dataset("tank/app").unwrap();
        let slug = parse_slug("before-upgrade").unwrap();
        let out = m.create_snapshot(&d, &slug, false, None).await.unwrap();
        assert_eq!(
            out.snapshot.to_string(),
            "tank/app@pre-before-upgrade-20260101T000000"
        );
        assert!(!out.held);
        let out = m.create_snapshot(&d, &slug, true, None).await.unwrap();
        assert!(out.held);
        assert_eq!(out.ttl, "14d");
        let keep = parse_ttl("never").unwrap();
        let out = m
            .create_snapshot(&d, &slug, false, Some(&keep))
            .await
            .unwrap();
        assert_eq!(out.ttl, "never");
        for bad in ["0d", "14", "14D", " 14d", "14d ", ""] {
            assert!(
                matches!(parse_ttl(bad), Err(HlError::InvalidInput { .. })),
                "{bad:?}"
            );
        }

        h.on::<ZfsSnapshot, _>(|_| {
            Err(HelperError::new(ErrorKind::Conflict, "snapshot exists").with("reason", "exists"))
        });
        let e = m.create_snapshot(&d, &slug, false, None).await.unwrap_err();
        assert!(matches!(e, HlError::Helper { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn a_hold_request_picks_the_op_by_direction_and_keeps_the_result() {
        let h = FakeHelper::new();
        h.on::<ZfsHoldPlace, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/app");
            assert_eq!(p.snapshot.to_string(), "tank/app@golden");
            Ok(ZfsHoldResult {
                dataset: p.dataset,
                snapshot: p.snapshot,
                held: true,
                changed: true,
            })
        });
        h.on::<ZfsHoldRelease, _>(|p| {
            Ok(ZfsHoldResult {
                dataset: p.dataset,
                snapshot: p.snapshot,
                held: false,
                changed: false,
            })
        });
        let m = manager(&h);
        let req = HoldRequest::parse("tank/app", "golden", true).unwrap();
        let out = m.set_snapshot_hold(&req).await.unwrap();
        assert!(out.held && out.changed);
        let req = HoldRequest::parse("tank/app", "tank/app@golden", false).unwrap();
        let out = m.set_snapshot_hold(&req).await.unwrap();
        assert!(!out.held && !out.changed);
        assert_eq!(h.calls_of(Method::ZfsHoldPlace).len(), 1);
        assert_eq!(h.calls_of(Method::ZfsHoldRelease).len(), 1);

        h.on::<ZfsHoldPlace, _>(|_| {
            Err(HelperError::new(
                ErrorKind::NotFound,
                "snapshot tank/app@nope does not exist",
            ))
        });
        let req = HoldRequest::parse("tank/app", "nope", true).unwrap();
        let e = m.set_snapshot_hold(&req).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    }

    #[test]
    fn a_hold_request_refuses_wildcards_and_other_datasets() {
        for (dataset, snapshot) in [
            ("tank/*", "golden"),
            ("tank/app", "gold*"),
            ("tank/app", "g?lden"),
            ("tank/app", "[g]olden"),
            ("tank/app", "tank/other@golden"),
            ("tank/app", "-r"),
            ("tank/app", ""),
            ("tank/app", "a@b@c"),
            ("tank/app", "a%b"),
        ] {
            let e = HoldRequest::parse(dataset, snapshot, true).unwrap_err();
            assert!(
                matches!(e, HlError::InvalidInput { .. }),
                "{dataset} {snapshot}: {e:?}"
            );
        }
    }

    #[test]
    fn slugs_are_rejected_not_sanitized() {
        assert!(parse_slug("before-upgrade_1.2").is_ok());
        for bad in ["", "-x", "..", "a b", "a/b", "a@b", "a*", &"x".repeat(65)] {
            assert!(
                matches!(parse_slug(bad), Err(HlError::InvalidInput { .. })),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn set_and_inherit_report_before_and_after() {
        let h = FakeHelper::new();
        h.on::<ZfsSet, _>(|p| {
            assert_eq!((p.prop.as_str(), p.value.as_str()), ("atime", "off"));
            Ok(change("atime", "on", "off"))
        });
        h.on::<ZfsInherit, _>(|p| {
            assert_eq!(p.prop.as_str(), "atime");
            Ok(change("atime", "off", "on"))
        });
        let m = manager(&h);
        let d = parse_dataset("tank/app").unwrap();
        let (prop, value) = parse_set("atime", "off").unwrap();
        let set = m.set_property(&d, prop.clone(), value).await.unwrap();
        assert_eq!(set.after.value, "off");
        let inh = m.inherit_property(&d, prop).await.unwrap();
        assert_eq!(inh.after.value, "on");
    }

    #[tokio::test]
    async fn share_conflict_and_not_found_are_typed() {
        let h = FakeHelper::new();
        h.on::<ZfsShare, _>(|_| {
            Ok(ZfsShareResult {
                sharenfs: "on".into(),
            })
        });
        let d = parse_dataset("tank/app").unwrap();
        assert_eq!(manager(&h).share_dataset(&d).await.unwrap().sharenfs, "on");

        h.on::<ZfsShare, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no such dataset")));
        let e = manager(&h).share_dataset(&d).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    }

    // ---- rollback and snapshot destroy --------------------------------------

    /// A helper whose `zfs.snapshots` answers `rows` and whose `zfs.rollback`
    /// applies the real helper's rules to the same rows.
    fn snapshots_helper(rows: Vec<SnapshotRow>) -> FakeHelper {
        racing_helper(rows.clone(), rows)
    }

    /// A helper whose `zfs.snapshots` answers `listed`, while `zfs.rollback`
    /// sees `live`: a snapshot in `live` only was taken between the two.
    ///
    /// `zfs.rollback` applies the real helper's rules (§11.6, `ops::zfs`):
    /// `destroy_later` must be exactly the snapshots newer than the target
    /// (`conflict`, `later_snapshots`, `data.later`), and each must be
    /// `pre-*` (`conflict`, `later_not_pre`, `data.snapshot`).
    fn racing_helper(listed: Vec<SnapshotRow>, live: Vec<SnapshotRow>) -> FakeHelper {
        let h = FakeHelper::new();
        h.on::<ZfsSnapshots, _>(move |_| {
            Ok(ZfsSnapshotsResult {
                snapshots: listed.clone(),
                hidden: 0,
            })
        });
        h.on::<ZfsRollback, _>(move |p| {
            let at = live
                .iter()
                .find(|r| r.name == p.snapshot)
                .ok_or_else(|| HelperError::new(ErrorKind::NotFound, "no such snapshot"))?;
            let later: Vec<&SnapshotRow> =
                live.iter().filter(|r| r.createtxg > at.createtxg).collect();
            let names: std::collections::BTreeSet<&SnapshotName> =
                later.iter().map(|r| &r.name).collect();
            if names != p.destroy_later.iter().collect() {
                let listed: Vec<String> = names.iter().map(ToString::to_string).collect();
                return Err(HelperError::new(ErrorKind::Conflict, "newer snapshots")
                    .with("reason", "later_snapshots")
                    .with("later", listed));
            }
            if let Some(r) = later.iter().find(|r| !r.name.is_pre()) {
                return Err(
                    HelperError::new(ErrorKind::Conflict, "not a pre-* snapshot")
                        .with("reason", "later_not_pre")
                        .with("snapshot", r.name.to_string()),
                );
            }
            Ok(ZfsRollbackResult {
                rolled_back_to: p.snapshot.clone(),
                destroyed: later.iter().map(|r| r.name.clone()).collect(),
            })
        });
        h
    }

    /// The one shape newer snapshots are refused with: `helper`/`conflict`,
    /// `reason: later_snapshots`, `data.later` naming them.
    fn later_snapshots(e: &HlError) -> Vec<String> {
        match e {
            HlError::Helper { node, error } => {
                assert_eq!(node, "charlie");
                assert_eq!(error.kind, ErrorKind::Conflict, "{e:?}");
                assert_eq!(error.data_str("reason"), Some("later_snapshots"), "{e:?}");
                serde_json::from_value(error.data["later"].clone()).unwrap()
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn rollback_to_the_newest_snapshot_names_no_later_ones() {
        let h = snapshots_helper(vec![row("tank/app@pre-a", 1), row("tank/app@pre-b", 2)]);
        let s = parse_snapshot("tank/app@pre-b").unwrap();
        let out = manager(&h).rollback_to(&s, false).await.unwrap();
        assert_eq!(out.rolled_back_to, s);
        assert!(out.destroyed.is_empty());
    }

    #[tokio::test]
    async fn rollback_past_newer_snapshots_needs_consent_and_names_them() {
        let h = snapshots_helper(vec![
            row("tank/app@pre-a", 1),
            row("tank/app@pre-b", 2),
            row("tank/app@pre-c", 3),
        ]);
        let s = parse_snapshot("tank/app@pre-a").unwrap();
        let e = manager(&h).rollback_to(&s, false).await.unwrap_err();
        assert_eq!(later_snapshots(&e), ["tank/app@pre-b", "tank/app@pre-c"]);
        assert!(h.calls_of(Method::ZfsRollback).is_empty(), "nothing sent");
        let out = manager(&h).rollback_to(&s, true).await.unwrap();
        assert_eq!(out.destroyed.len(), 2);
    }

    /// A snapshot taken between the listing and the rollback: the helper
    /// refuses, with the shape the listing's own refusal has.
    #[tokio::test]
    async fn a_snapshot_taken_after_the_listing_is_the_same_later_snapshots_conflict() {
        let a = row("tank/app@pre-a", 1);
        let h = racing_helper(vec![a.clone()], vec![a, row("tank/app@pre-b", 2)]);
        let s = parse_snapshot("tank/app@pre-a").unwrap();
        for destroy_later in [false, true] {
            let e = manager(&h)
                .rollback_to(&s, destroy_later)
                .await
                .unwrap_err();
            assert_eq!(later_snapshots(&e), ["tank/app@pre-b"]);
        }
        assert_eq!(
            h.calls_of(Method::ZfsRollback).len(),
            2,
            "the helper refused"
        );
    }

    /// A newer snapshot that is not `pre-*` cannot be destroyed by a
    /// rollback, even with consent.
    #[tokio::test]
    async fn a_later_manual_snapshot_is_later_not_pre() {
        let h = snapshots_helper(vec![row("tank/app@pre-a", 1), row("tank/app@manual", 2)]);
        let s = parse_snapshot("tank/app@pre-a").unwrap();
        match manager(&h).rollback_to(&s, true).await.unwrap_err() {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data_str("reason"), Some("later_not_pre"));
                assert_eq!(error.data_str("snapshot"), Some("tank/app@manual"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn rollback_refuses_a_non_pre_snapshot_and_a_missing_one() {
        let h = snapshots_helper(vec![row("tank/app@pre-a", 1)]);
        let manual = parse_snapshot("tank/app@manual").unwrap();
        let e = manager(&h).rollback_to(&manual, true).await.unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.calls().is_empty(), "refused before the helper was asked");

        let missing = parse_snapshot("tank/app@pre-zzz").unwrap();
        let e = manager(&h).rollback_to(&missing, true).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn rollback_locked_is_locked() {
        let h = snapshots_helper(vec![row("tank/app@pre-a", 1)]);
        h.on::<ZfsRollback, _>(|_| Err(HelperError::new(ErrorKind::Locked, "dataset is locked")));
        let s = parse_snapshot("tank/app@pre-a").unwrap();
        let e = manager(&h).rollback_to(&s, false).await.unwrap_err();
        assert!(matches!(e, HlError::Locked { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn destroy_snapshot_is_pre_only_and_passes_a_held_conflict() {
        let h = FakeHelper::new();
        h.on::<ZfsDestroySnapshot, _>(|_| Ok(Default::default()));
        let s = parse_snapshot("tank/app@pre-a").unwrap();
        manager(&h).destroy_snapshot(&s).await.unwrap();

        let manual = parse_snapshot("tank/app@manual").unwrap();
        let e = manager(&h).destroy_snapshot(&manual).await.unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::ZfsDestroySnapshot).len(), 1);

        h.on::<ZfsDestroySnapshot, _>(|_| {
            Err(HelperError::new(ErrorKind::Conflict, "has holds").with("reason", "held"))
        });
        match manager(&h).destroy_snapshot(&s).await.unwrap_err() {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data_str("reason"), Some("held"));
            }
            other => panic!("{other:?}"),
        }
    }
}
