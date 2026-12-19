//! The dataset-changing ops the helper serves besides destroy: `zfs.snapshot`,
//! `zfs.hold`, `zfs.release_hold`, `zfs.create`, `zfs.set`, `zfs.inherit`,
//! `zfs.share`, `zfs.rollback` and `zfs.destroy_snapshot`.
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

use crate::caller::CallerRole;
use hlctrl_priv::proto::role::CallerKind;
use std::collections::BTreeMap;

use hlctrl_priv::proto::types::PreOpSlug as ProtoSlug;
use hlctrl_priv::proto::zfs_ops::{
    Dataset, DatasetParams, HoldTag, MountpointPath, PropChangeResult, SetNative, SetProp,
    SnapshotName, SnapshotParams, SnapshotTtl, TtlProperty, ZfsCreate, ZfsCreateParams,
    ZfsCreateResult, ZfsDestroySnapshot, ZfsHold, ZfsInherit, ZfsInheritParams, ZfsReleaseHold,
    ZfsReleaseParams, ZfsRollback, ZfsRollbackParams, ZfsRollbackResult, ZfsSet, ZfsSetParams,
    ZfsShare, ZfsShareResult, ZfsSnapshot, ZfsSnapshotParams, ZfsSnapshotResult, ZfsSnapshots,
    ZfsSnapshotsParams,
};

use hlctrl_priv::proto::{ErrorKind, HelperError};

use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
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

/// The hold tag the CLI's `--hold` places when it is given no tag.
pub const DEFAULT_HOLD_TAG: &str = "hlctrl";

/// A `zfs hold` tag from a caller: no wildcard, and the helper's own rule
/// ([`HoldTag::parse`]: 1 to 255 bytes, no control character, no leading
/// `-`).
///
/// # Errors
///
/// [`HlError::InvalidInput`]; a bad tag is rejected, never altered.
pub fn parse_hold_tag(tag: &str) -> Result<HoldTag> {
    reject_wildcard("hold tag", tag)?;
    HoldTag::parse(tag).map_err(|e| invalid(e.to_string()))
}

/// A snapshot's retention TTL from a caller: the helper's own rule
/// ([`SnapshotTtl::parse`]: 1 to 6 digits with no leading `0`, then one unit
/// of `s`, `m`, `h`, `d`, `w` or `y`; `never` and a bare number refused).
///
/// # Errors
///
/// [`HlError::InvalidInput`]; a bad value is rejected, never altered.
pub fn parse_snapshot_ttl(ttl: &str) -> Result<SnapshotTtl> {
    SnapshotTtl::parse(ttl).map_err(|rule| invalid(format!("ttl {ttl:?} {rule}")))
}

/// The changelog subject of a hold placed on or released from `snapshot`:
/// `<snapshot> hold=<tag>`.
pub fn hold_subject(snapshot: &SnapshotName, tag: &HoldTag) -> String {
    format!("{snapshot} hold={}", tag.as_str())
}

/// The snapshot of `dataset` a [`ZfsManager::create_snapshot`] error says
/// was taken although its hold failed (`data.unheld: true`,
/// `data.snapshot`): it exists, so the change is recorded. `None` for any
/// other error, or a `data.snapshot` that is not a snapshot of `dataset`.
pub fn unheld_snapshot(e: &HlError, dataset: &Dataset) -> Option<SnapshotName> {
    let HlError::Helper { error, .. } = e else {
        return None;
    };
    if error
        .data
        .get("unheld")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        return None;
    }
    let s = SnapshotName::parse(error.data_str("snapshot")?).ok()?;
    (s.dataset() == dataset.name()).then_some(s)
}

/// `e`, an [`unheld_snapshot`] error, carrying the changelog result of
/// recording that snapshot as `data.changelog`; the error is otherwise kept.
pub fn with_changelog(e: HlError, changelog: serde_json::Value) -> HlError {
    match e {
        HlError::Helper { node, error } => HlError::Helper {
            node,
            error: Box::new(error.with("changelog", changelog)),
        },
        other => other,
    }
}

/// What one `homelab_snapshot_create` / `hlctrl snapshot-create` call
/// does, every value parsed: take a new snapshot (optionally holding it),
/// or place a hold on an existing one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotCreateRequest {
    /// `zfs.snapshot` of `dataset`, with `hold` placed on the new snapshot
    /// when given, and stamped with `ttl` when given (absent: the dataset's
    /// own TTL property, else the node policy's `snapshots.pre_ttl`). Op key
    /// `snapshot.create`.
    Create {
        dataset: Dataset,
        slug: ProtoSlug,
        hold: Option<HoldTag>,
        ttl: Option<SnapshotTtl>,
    },
    /// `zfs.hold` of an existing snapshot. Op key `snapshot.hold`.
    Hold {
        snapshot: SnapshotName,
        tag: HoldTag,
    },
}

impl SnapshotCreateRequest {
    /// Parse a caller's arguments. Without `snapshot`, `dataset` and `slug`
    /// are required and `hold` and `ttl` are optional; with `snapshot`,
    /// `hold` is required and `dataset`, `slug` and `ttl` must be absent (the
    /// snapshot names its dataset, and nothing is created).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for any other combination or a bad value.
    pub fn parse(
        dataset: Option<&str>,
        slug: Option<&str>,
        hold: Option<&str>,
        ttl: Option<&str>,
        snapshot: Option<&str>,
    ) -> Result<Self> {
        match (snapshot, dataset, slug) {
            (Some(snapshot), None, None) => {
                if ttl.is_some() {
                    return Err(invalid(
                        "`ttl` is not valid with `snapshot`: a hold on an existing snapshot \
                         creates nothing to stamp",
                    ));
                }
                let tag = hold.ok_or_else(|| {
                    invalid("`hold` is required with `snapshot`: it names the tag to place")
                })?;
                Ok(Self::Hold {
                    snapshot: parse_snapshot(snapshot)?,
                    tag: parse_hold_tag(tag)?,
                })
            }
            (Some(_), _, _) => Err(invalid(
                "`dataset` and `slug` are not valid with `snapshot`: a hold on an existing \
                 snapshot creates nothing",
            )),
            (None, Some(dataset), Some(slug)) => Ok(Self::Create {
                dataset: parse_dataset(dataset)?,
                slug: parse_slug(slug)?,
                hold: hold.map(parse_hold_tag).transpose()?,
                ttl: ttl.map(parse_snapshot_ttl).transpose()?,
            }),
            (None, None, _) => Err(invalid(
                "`dataset` is required to take a snapshot; name an existing `snapshot` to hold \
                 it instead",
            )),
            (None, Some(_), None) => Err(invalid("`slug` is required to take a snapshot")),
        }
    }

    /// The op key the call performs.
    pub fn op(&self) -> &'static str {
        match self {
            Self::Create { .. } => "snapshot.create",
            Self::Hold { .. } => "snapshot.hold",
        }
    }
}

/// A property a caller of kind `caller` may set, with its value checked:
/// the helper's own rule for that property and caller
/// ([`SetProp::check_value_for`]).
///
/// The node's retention TTL property is the helper's to judge: a tenant's
/// property in its reserved namespace is refused there (`denied`,
/// `reserved_property`), and an admin's value of the TTL property that is no
/// TTL is the helper's `invalid_input`.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a property the helper cannot set
/// (`encryption`, ...), one the caller may not ([`parse_prop`]), or a value
/// it refuses (for `sharenfs`, anything outside the caller's option
/// grammar).
pub fn parse_set(prop: &str, value: &str, caller: CallerKind) -> Result<(SetProp, String)> {
    let prop = parse_prop(prop, caller)?;
    prop.check_value_for(value, caller)
        .map_err(|rule| invalid(format!("{prop}: invalid value {value:?}: {rule}")))?;
    Ok((prop, value.to_string()))
}

/// A settable property name, for a caller of kind `caller`: an admin-only
/// native property (`mountpoint`, `readonly`, `canmount`, ...) is refused to
/// a tenant as the helper refuses it.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_prop(prop: &str, caller: CallerKind) -> Result<SetProp> {
    let prop = SetProp::parse(prop).map_err(|e| invalid(e.to_string()))?;
    match &prop {
        SetProp::Native(n) if caller == CallerKind::Tenant && n.admin_only() => Err(invalid(
            format!("{prop} is not a settable property for this caller"),
        )),
        _ => Ok(prop),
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
        caller: CallerRole,
    ) -> Result<Self> {
        let dataset = parse_dataset(dataset)?;
        let mountpoint = mountpoint
            .map(|m| MountpointPath::parse(m).map_err(|e| invalid(e.to_string())))
            .transpose()?;
        let attrs = AttrRequest::parse(owner, group, mode)?.to_proto()?;
        // A create's properties take the caller's rule, as the helper judges
        // them and as `parse_set` does for a set: an admin's relaxations
        // reach a create too. A mountpoint is the `mountpoint` argument, for
        // every caller: the helper plans it beneath a policy root.
        let props = props
            .iter()
            .map(|(k, v)| parse_set(k, v, caller.kind()))
            .collect::<Result<BTreeMap<_, _>>>()?;
        if props.contains_key(&SetProp::Native(SetNative::Mountpoint)) {
            return Err(invalid(
                "mountpoint is given as the `mountpoint` argument, not as a property".to_string(),
            ));
        }
        Ok(Self {
            params: ZfsCreateParams {
                role: caller.role_outside_projects(),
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

    /// The properties of this create that a tenant could not set as they
    /// are named, on a node whose retention TTL property is `ttl`
    /// ([`ZfsManager::ttl_property`]): one the helper keeps from a tenant (an
    /// admin-only native property, one in the TTL property's reserved
    /// namespace) or a value only an admin's grammar admits (a wider
    /// `sharenfs`). A create of none of them is an ordinary one; each is what
    /// the admin's approval of a create is for (trigger `dataset_props`).
    pub fn relaxed_props(&self, ttl: &TtlProperty) -> Vec<String> {
        self.params
            .props
            .iter()
            .filter(|(prop, value)| {
                !prop.settable_by(CallerKind::Tenant, ttl)
                    || prop.check_value_for(value, CallerKind::Tenant).is_err()
            })
            .map(|(prop, value)| format!("{}={value}", prop.as_str()))
            .collect()
    }
}

impl ZfsManager {
    /// Whether this manager's caller is held to `pre-*` snapshots in a
    /// rollback or a snapshot destroy: a tenant is, an admin is not (the
    /// helper's own rule, H5.8 and H5.9).
    fn pre_only(&self) -> bool {
        self.caller_kind() == CallerKind::Tenant
    }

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
    /// dataset's lock.
    ///
    /// # Errors
    ///
    /// As [`create_dataset`](Self::create_dataset); a second snapshot with the
    /// same slug in the same second is `conflict`. A pool root is
    /// `invalid_input`, refused before anything is sent. With `hold`, the
    /// helper places that hold on the new snapshot in the same call; a hold
    /// that fails after the snapshot was taken keeps the hold's own error,
    /// with `data.snapshot` naming the snapshot (which exists, unheld) and
    /// `data.unheld: true`. With `ttl`, the helper stamps it in the
    /// snapshot's TTL property whatever the dataset sets or inherits.
    pub async fn create_snapshot(
        &self,
        dataset: &Dataset,
        slug: &ProtoSlug,
        hold: Option<&HoldTag>,
        ttl: Option<&SnapshotTtl>,
    ) -> Result<ZfsSnapshotResult> {
        Self::require_not_pool_root(dataset)?;
        self.client()
            .call::<ZfsSnapshot>(&ZfsSnapshotParams {
                role: self.role(),
                dataset: dataset.clone(),
                slug: slug.clone(),
                hold: hold.cloned(),
                ttl: ttl.cloned(),
            })
            .await
    }

    /// The snapshot `snapshot` names, as its dataset's listing
    /// (`zfs.snapshots`) has it: the caller's name is a lookup key, and the
    /// helper is sent the listed one.
    ///
    /// # Errors
    ///
    /// [`HlError::NotFound`] for a snapshot the dataset does not have; the
    /// listing's own errors.
    async fn listed_snapshot(&self, snapshot: &SnapshotName) -> Result<SnapshotName> {
        let listed = self
            .client()
            .call::<ZfsSnapshots>(&ZfsSnapshotsParams {
                root: Dataset::from(snapshot.dataset().clone()),
                recursive: false,
                prefix: None,
            })
            .await?;
        listed
            .snapshots
            .into_iter()
            .map(|r| r.name)
            .find(|n| n == snapshot)
            .ok_or_else(|| HlError::NotFound {
                data: Default::default(),
                message: format!("snapshot {snapshot} does not exist"),
            })
    }

    /// Place a user hold tagged `tag` on an existing snapshot (`zfs.hold`).
    /// A held snapshot cannot be destroyed until the hold is released.
    /// Returns the snapshot held.
    ///
    /// # Errors
    ///
    /// [`HlError::NotFound`] for a snapshot the dataset does not have;
    /// the helper's refusals, among them `conflict` (`already_held`) for a tag
    /// the snapshot already carries.
    pub async fn hold_snapshot(
        &self,
        snapshot: &SnapshotName,
        tag: &HoldTag,
    ) -> Result<SnapshotName> {
        let snapshot = self.listed_snapshot(snapshot).await?;
        self.client()
            .call::<ZfsHold>(&ZfsReleaseParams {
                role: self.role(),
                snapshot: snapshot.clone(),
                tag: tag.clone(),
            })
            .await?;
        Ok(snapshot)
    }

    /// Release the user hold tagged `tag` from a snapshot
    /// (`zfs.release_hold`). Once its last hold is released the snapshot
    /// can be destroyed. Returns the snapshot released.
    ///
    /// # Errors
    ///
    /// [`HlError::NotFound`] for a snapshot the dataset does not have, or a
    /// tag it does not carry; the helper's other refusals.
    pub async fn release_hold(
        &self,
        snapshot: &SnapshotName,
        tag: &HoldTag,
    ) -> Result<SnapshotName> {
        let snapshot = self.listed_snapshot(snapshot).await?;
        self.client()
            .call::<ZfsReleaseHold>(&ZfsReleaseParams {
                role: self.role(),
                snapshot: snapshot.clone(),
                tag: tag.clone(),
            })
            .await?;
        Ok(snapshot)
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
                role: self.role(),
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
                role: self.role(),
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
                role: self.role(),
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
        if self.pre_only() && !snapshot.is_pre() {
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
                role: self.role(),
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
        if self.pre_only() && !snapshot.is_pre() {
            return Err(invalid(format!(
                "only a pre-* snapshot can be destroyed; {snapshot} is not one"
            )));
        }
        self.client()
            .call::<ZfsDestroySnapshot>(&SnapshotParams {
                role: self.role(),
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
        ZfsManager::new(
            Arc::new(h.clone()),
            "box4",
            "hlctrl",
            crate::caller::CallerRole::Admin,
        )
    }

    /// A manager for a tenant confined to nothing.
    fn tenant_manager(h: &FakeHelper) -> ZfsManager {
        ZfsManager::new(
            Arc::new(h.clone()),
            "box4",
            "hlctrl",
            crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none()),
        )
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
            guid: None,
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
            crate::caller::CallerRole::Admin,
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
            ("tank/app", None, None, None, vec![("sharenfs", "rw=a b")]),
            ("tank/app", None, None, None, vec![("compression", "bogus")]),
        ] {
            let e = CreateRequest::parse(
                dataset,
                mountpoint,
                owner,
                None,
                mode,
                &props(&p),
                crate::caller::CallerRole::Admin,
            )
            .unwrap_err();
            assert!(
                matches!(e, HlError::InvalidInput { .. }),
                "{dataset} {mountpoint:?} {owner:?} {mode:?} {p:?}: {e:?}"
            );
        }
    }

    /// A create's properties take the caller's rule, as a set's do: an
    /// admin's relaxations reach it, a tenant's request is refused them, and
    /// a mountpoint is never a property.
    #[test]
    fn create_props_follow_the_callers_rule() {
        use crate::caller::{CallerRole, TenantAllowance};
        let parse = |p: &[(&str, &str)], caller: CallerRole| {
            CreateRequest::parse("tank/app", None, None, None, None, &props(p), caller)
        };
        let tenant = || CallerRole::Tenant(TenantAllowance::none());
        let relaxed = [
            ("dredge:ttl", "30d"),
            ("readonly", "on"),
            ("canmount", "off"),
            ("copies", "2"),
            ("sharenfs", "on"),
            ("sharenfs", "rw=*.lan"),
        ];
        let def = TtlProperty::default();
        for (prop, value) in relaxed {
            let req = parse(&[(prop, value)], CallerRole::Admin).unwrap();
            assert_eq!(req.relaxed_props(&def), [format!("{prop}={value}")]);
            // A tenant's reserved property is left to the helper, whose
            // `denied` names it; the rest is refused here.
            if prop != "dredge:ttl" {
                assert!(parse(&[(prop, value)], tenant()).is_err(), "{prop}={value}");
            }
        }
        // The reserved namespace is the node's: another TTL property moves it.
        let other = TtlProperty::parse("org.example:retain").unwrap();
        let req = parse(&[("dredge:ttl", "30d")], CallerRole::Admin).unwrap();
        assert!(req.relaxed_props(&other).is_empty());
        let req = parse(&[("org.example:retain", "30d")], CallerRole::Admin).unwrap();
        assert_eq!(req.relaxed_props(&other), ["org.example:retain=30d"]);
        assert!(req.relaxed_props(&def).is_empty());
        // Whether a value is a TTL is the helper's to judge, for the TTL
        // property this node names.
        assert!(parse(&[("dredge:ttl", "soon")], CallerRole::Admin).is_ok());
        // Ordinary properties, including a strict `sharenfs`, relax nothing.
        let ordinary = &[
            ("compression", "lz4"),
            ("quota", "1000"),
            ("com.example:note", "x"),
            ("sharenfs", "rw=@10.0.0.0/8"),
        ];
        for caller in [CallerRole::Admin, tenant()] {
            assert!(
                parse(ordinary, caller)
                    .unwrap()
                    .relaxed_props(&def)
                    .is_empty()
            );
        }
        // The mountpoint is its own argument, for every caller.
        for caller in [CallerRole::Admin, tenant()] {
            let e = parse(&[("mountpoint", "/x")], caller).unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        }
        let req = parse(&[("readonly", "on")], CallerRole::Admin).unwrap();
        assert_eq!(
            req.params().role,
            CallerRole::Admin.role_outside_projects(),
            "the helper is asked as the admin it is"
        );
    }

    #[test]
    fn set_values_are_checked_by_the_helpers_rule() {
        use CallerKind::{Admin, Tenant};
        for caller in [Admin, Tenant] {
            assert!(parse_set("recordsize", "131072", caller).is_ok());
            assert!(parse_set("sharenfs", "rw=@10.0.0.0/8,no_root_squash", caller).is_ok());
            for (prop, value) in [
                ("sharenfs", "rw=a b"),
                ("sharesmb", "on"),
                ("encryption", "on"),
                ("recordsize", "1000"),
                ("atime", "maybe"),
                ("quota", "10G"),
                ("dredge:ttl", "-1"),
            ] {
                assert!(parse_set(prop, value, caller).is_err(), "{prop}={value}");
            }
        }
        // The owner's relaxations (H5.5-H5.7); a tenant is refused them.
        for (prop, value) in [
            ("sharenfs", "rw=*.lan"),
            ("sharenfs", "on"),
            ("mountpoint", "/x"),
            ("canmount", "off"),
            ("readonly", "on"),
            ("copies", "2"),
        ] {
            assert!(parse_set(prop, value, Admin).is_ok(), "{prop}={value}");
            assert!(parse_set(prop, value, Tenant).is_err(), "{prop}={value}");
        }
        assert!(parse_set("dredge:ttl", "30d", Admin).is_ok());
        assert!(parse_prop("readonly", Tenant).is_err());
        assert!(parse_prop("readonly", Admin).is_ok());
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
            crate::caller::CallerRole::Admin,
        )
        .unwrap();
        let out = manager(&h).create_dataset(&req).await.unwrap();
        assert_eq!(out.mountpoint.as_deref(), Some("/srv/app"));
    }

    #[tokio::test]
    async fn create_denied_and_conflict_keep_their_kinds() {
        let h = FakeHelper::new();
        h.on::<ZfsCreate, _>(|_| Err(HelperError::new(ErrorKind::Denied, "not allowed")));
        let req = CreateRequest::parse(
            "tank/app",
            None,
            None,
            None,
            None,
            &props(&[]),
            crate::caller::CallerRole::Admin,
        )
        .unwrap();
        let e = manager(&h).create_dataset(&req).await.unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");

        h.on::<ZfsCreate, _>(|_| Err(HelperError::new(ErrorKind::Conflict, "exists")));
        let e = manager(&h).create_dataset(&req).await.unwrap_err();
        assert!(matches!(e, HlError::Helper { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn create_snapshot_sends_the_dataset_and_slug_and_keeps_a_conflict() {
        let h = FakeHelper::new();
        h.on::<ZfsSnapshot, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/app");
            assert_eq!(p.slug.as_str(), "before-upgrade");
            assert!(p.ttl.is_none());
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("tank/app@pre-before-upgrade-20260101T000000")
                    .unwrap(),
            })
        });
        let m = manager(&h);
        let d = parse_dataset("tank/app").unwrap();
        let slug = parse_slug("before-upgrade").unwrap();
        let out = m.create_snapshot(&d, &slug, None, None).await.unwrap();
        assert_eq!(
            out.snapshot.to_string(),
            "tank/app@pre-before-upgrade-20260101T000000"
        );

        h.on::<ZfsSnapshot, _>(|_| {
            Err(HelperError::new(ErrorKind::Conflict, "snapshot exists").with("reason", "exists"))
        });
        let e = m.create_snapshot(&d, &slug, None, None).await.unwrap_err();
        assert!(matches!(e, HlError::Helper { .. }), "{e:?}");
        assert!(unheld_snapshot(&e, &d).is_none());
    }

    #[tokio::test]
    async fn create_snapshot_sends_the_ttl() {
        let h = FakeHelper::new();
        h.on::<ZfsSnapshot, _>(|p| {
            assert_eq!(p.ttl.as_ref().map(SnapshotTtl::as_str), Some("3w"));
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("tank/app@pre-x-20260101T000000").unwrap(),
            })
        });
        let d = parse_dataset("tank/app").unwrap();
        let slug = parse_slug("x").unwrap();
        let ttl = parse_snapshot_ttl("3w").unwrap();
        manager(&h)
            .create_snapshot(&d, &slug, None, Some(&ttl))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn create_snapshot_sends_the_hold_and_keeps_an_unheld_failure() {
        let h = FakeHelper::new();
        h.on::<ZfsSnapshot, _>(|p| {
            assert_eq!(p.hold.as_ref().map(HoldTag::as_str), Some("keep"));
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("tank/app@pre-x-20260101T000000").unwrap(),
            })
        });
        let m = manager(&h);
        let d = parse_dataset("tank/app").unwrap();
        let slug = parse_slug("x").unwrap();
        let tag = parse_hold_tag("keep").unwrap();
        m.create_snapshot(&d, &slug, Some(&tag), None)
            .await
            .unwrap();

        h.on::<ZfsSnapshot, _>(|_| {
            Err(
                HelperError::new(ErrorKind::CommandFailed, "created but not held")
                    .with("snapshot", "tank/app@pre-x-20260101T000000")
                    .with("unheld", true),
            )
        });
        let e = m
            .create_snapshot(&d, &slug, Some(&tag), None)
            .await
            .unwrap_err();
        assert_eq!(
            unheld_snapshot(&e, &d).map(|s| s.to_string()).as_deref(),
            Some("tank/app@pre-x-20260101T000000")
        );
        // Another dataset's snapshot is never taken for this one's.
        assert!(unheld_snapshot(&e, &parse_dataset("tank/other").unwrap()).is_none());
        match e {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::CommandFailed);
                assert_eq!(
                    error.data_str("snapshot"),
                    Some("tank/app@pre-x-20260101T000000")
                );
                assert_eq!(error.data["unheld"], true);
            }
            other => panic!("{other:?}"),
        }
    }

    /// Both snapshot requests tag their changelog entry with an op the
    /// changelog prune counts as automatic (`changelog::AUTO_OPS`).
    #[test]
    fn snapshot_request_ops_are_auto_changelog_ops() {
        let create =
            SnapshotCreateRequest::parse(Some("tank/app"), Some("x"), None, None, None).unwrap();
        let hold =
            SnapshotCreateRequest::parse(None, None, Some("keep"), None, Some("tank/app@daily"))
                .unwrap();
        for r in [create, hold] {
            assert!(crate::changelog::is_auto_op("zfs", r.op()), "{}", r.op());
        }
    }

    #[test]
    fn snapshot_create_request_combinations() {
        let r =
            SnapshotCreateRequest::parse(Some("tank/app"), Some("x"), None, None, None).unwrap();
        assert_eq!(r.op(), "snapshot.create");
        assert!(matches!(
            r,
            SnapshotCreateRequest::Create {
                hold: None,
                ttl: None,
                ..
            }
        ));
        let r = SnapshotCreateRequest::parse(Some("tank/app"), Some("x"), Some("keep"), None, None)
            .unwrap();
        assert!(matches!(
            r,
            SnapshotCreateRequest::Create { hold: Some(_), .. }
        ));
        let r = SnapshotCreateRequest::parse(Some("tank/app"), Some("x"), None, Some("90m"), None)
            .unwrap();
        assert_eq!(r.op(), "snapshot.create");
        match r {
            SnapshotCreateRequest::Create { ttl: Some(t), .. } => assert_eq!(t.as_str(), "90m"),
            other => panic!("{other:?}"),
        }
        let r =
            SnapshotCreateRequest::parse(None, None, Some("keep"), None, Some("tank/app@daily"))
                .unwrap();
        assert_eq!(r.op(), "snapshot.hold");
        for (dataset, slug, hold, ttl, snapshot) in [
            (None, None, None, None, Some("tank/app@daily")),
            (
                Some("tank/app"),
                None,
                Some("keep"),
                None,
                Some("tank/app@daily"),
            ),
            (None, Some("x"), Some("keep"), None, Some("tank/app@daily")),
            (None, Some("x"), None, None, None),
            (Some("tank/app"), None, None, None, None),
            (None, None, None, None, None),
            (Some("tank/app"), Some("x"), Some(""), None, None),
            (Some("tank/app"), Some("x"), Some("-r"), None, None),
            (Some("tank/app"), Some("x"), Some("a*"), None, None),
            (Some("tank/app"), Some("x"), Some("a\tb"), None, None),
            (None, None, Some("keep"), None, Some("tank/*@x")),
            // A ttl stamps a new snapshot: never with a hold of an existing one.
            (None, None, Some("keep"), Some("7d"), Some("tank/app@daily")),
            (Some("tank/app"), Some("x"), None, Some("never"), None),
            (Some("tank/app"), Some("x"), None, Some("14"), None),
            (Some("tank/app"), Some("x"), None, Some(""), None),
            (Some("tank/app"), Some("x"), None, Some("014d"), None),
            (Some("tank/app"), Some("x"), None, Some("1234567d"), None),
            (Some("tank/app"), Some("x"), None, Some("14d "), None),
            (Some("tank/app"), Some("x"), None, Some("1x"), None),
        ] {
            let e = SnapshotCreateRequest::parse(dataset, slug, hold, ttl, snapshot).unwrap_err();
            assert!(
                matches!(e, HlError::InvalidInput { .. }),
                "{dataset:?} {slug:?} {hold:?} {ttl:?} {snapshot:?}: {e:?}"
            );
        }
        assert_eq!(parse_hold_tag(DEFAULT_HOLD_TAG).unwrap().as_str(), "hlctrl");
    }

    #[tokio::test]
    async fn hold_and_release_resolve_the_snapshot_against_the_listing() {
        let h = snapshots_helper(vec![row("tank/app@daily", 1), row("tank/app@pre-a", 2)]);
        h.on::<ZfsHold, _>(|p| {
            assert_eq!(p.snapshot.to_string(), "tank/app@daily");
            assert_eq!(p.tag.as_str(), "keep");
            Ok(Default::default())
        });
        h.on::<ZfsReleaseHold, _>(|p| {
            assert_eq!(p.snapshot.to_string(), "tank/app@daily");
            Ok(Default::default())
        });
        let m = manager(&h);
        let tag = parse_hold_tag("keep").unwrap();
        let s = parse_snapshot("tank/app@daily").unwrap();
        assert_eq!(m.hold_snapshot(&s, &tag).await.unwrap(), s);
        assert_eq!(m.release_hold(&s, &tag).await.unwrap(), s);

        // A snapshot the dataset does not list is not_found, and nothing is
        // sent to hold or release.
        let missing = parse_snapshot("tank/app@gone").unwrap();
        let e = m.hold_snapshot(&missing, &tag).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        let e = m.release_hold(&missing, &tag).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::ZfsHold).len(), 1);
        assert_eq!(h.calls_of(Method::ZfsReleaseHold).len(), 1);
    }

    #[tokio::test]
    async fn hold_conflict_and_absent_tag_keep_their_kinds() {
        let h = snapshots_helper(vec![row("tank/app@daily", 1)]);
        h.on::<ZfsHold, _>(|_| {
            Err(HelperError::new(ErrorKind::Conflict, "already held")
                .with("reason", "already_held"))
        });
        h.on::<ZfsReleaseHold, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no such hold")));
        let m = manager(&h);
        let tag = parse_hold_tag("keep").unwrap();
        let s = parse_snapshot("tank/app@daily").unwrap();
        match m.hold_snapshot(&s, &tag).await.unwrap_err() {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data_str("reason"), Some("already_held"));
            }
            other => panic!("{other:?}"),
        }
        let e = m.release_hold(&s, &tag).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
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
        let (prop, value) = parse_set("atime", "off", CallerKind::Admin).unwrap();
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
                assert_eq!(node, "box4");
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
        // A tenant names `pre-*` snapshots only; an admin any (H5.8).
        let manual = parse_snapshot("tank/app@manual").unwrap();
        let e = tenant_manager(&h)
            .rollback_to(&manual, true)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.calls().is_empty(), "refused before the helper was asked");
        let e = manager(&h).rollback_to(&manual, true).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");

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
        let e = tenant_manager(&h)
            .destroy_snapshot(&manual)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::ZfsDestroySnapshot).len(), 1);
        // An admin destroys any snapshot (H5.8).
        manager(&h).destroy_snapshot(&manual).await.unwrap();
        assert_eq!(h.calls_of(Method::ZfsDestroySnapshot).len(), 2);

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
