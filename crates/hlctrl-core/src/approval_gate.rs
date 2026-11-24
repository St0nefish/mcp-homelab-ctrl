//! The content gate of a compose-file write: what the in-lock render of the
//! candidate (`compose.config`) must satisfy before the file is written.
//!
//! The write path renders the candidate twice: once outside the lock, which
//! a [`WriteGate`] turns into a [`ContentGate`] (the server asks its human
//! there), and again under the project lock, which that gate then judges.
//! Approval waits happen outside the lock; what is written is what was
//! approved, or nothing.
//!
//! - **CLI, and an admin's write with nothing to ask:** [`ContentGate::Admin`],
//!   which refuses nothing.
//! - **An admin's write through the server:** [`ContentGate::Approved`], the
//!   set of new items (status `new`) the out-of-lock render reported and
//!   the server let through, asked or not. An in-lock render with a new
//!   item outside it is [`HlError::ApprovalStale`].
//! - **A tenant:** [`ContentGate::Tenant`]. The report's `refusals` (what a
//!   run by the tenant would refuse) are `bind_denied`, each violation with
//!   its `item`, so the hint names the grant allowance field that admits it.
//!   A tenant is never asked.
//!
//! Only one of the project's compose files is rendered
//! ([`crate::files::validate::compose_candidate`]): a write to the root
//! `.env`, an `env_file`, an `include` or an `extends` source is not judged
//! here. The next `up`'s dry run judges what it changed.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{BindViolation, RenderItem};
use hlctrl_priv::proto::error::{ErrorKind, HelperError};
use hlctrl_priv::proto::role::AllowanceFields;

use crate::caller::CallerRole;
use crate::error::{HlError, Result};
use crate::file_rules::FileRules;
use crate::files::target::ResolvedFile;
use crate::files::validate::RenderCheck;
use crate::standards::{StandardsConfig, StandardsReport};

/// One item of a render, as the gate and the baseline key it: its service
/// (`None` for a project item) and the item.
pub type ItemKey = (Option<String>, Item);

/// The key of `item`.
pub fn item_key(item: &RenderItem) -> ItemKey {
    (item.service.clone(), item.item.clone())
}

/// What the in-lock render of a compose-file write must satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentGate {
    /// Nothing: the CLI, and the server's admin when nothing new was found.
    Admin,
    /// The server's admin: every `new` item of the render must be in the
    /// set, else [`HlError::ApprovalStale`].
    Approved(BTreeSet<ItemKey>),
    /// A tenant: any refusal is `bind_denied`.
    Tenant,
}

impl ContentGate {
    /// Judge `check`, a render on `node`.
    ///
    /// # Errors
    ///
    /// [`HlError::ApprovalStale`] for an [`Approved`](Self::Approved) gate
    /// and a new item outside its set; `bind_denied` ([`bind_denied`]) for a
    /// [`Tenant`](Self::Tenant) gate and a render with refusals.
    pub fn check(&self, node: &str, check: &RenderCheck) -> Result<()> {
        match self {
            ContentGate::Admin => Ok(()),
            ContentGate::Approved(set) => {
                let unapproved: Vec<String> = check
                    .new_items()
                    .filter(|i| !set.contains(&item_key(i)))
                    .map(|i| i.rule.clone())
                    .collect();
                if unapproved.is_empty() {
                    return Ok(());
                }
                Err(HlError::ApprovalStale {
                    message: format!(
                        "the compose file now adds items that were not approved ({}); nothing \
                         was written. Redo the call to be asked again",
                        unapproved.join(", ")
                    ),
                })
            }
            ContentGate::Tenant if check.refusals.is_empty() => Ok(()),
            ContentGate::Tenant => Err(bind_denied(node, check.refusals.clone())),
        }
    }
}

/// The `bind_denied` error of `violations` on `node`, shaped as the helper's
/// own (`data.violations`, each with its `item`), so the refusal hints and
/// the MCP envelope treat a refusal found by a dry run exactly as one the
/// helper raised for a run.
pub fn bind_denied(node: &str, violations: Vec<BindViolation>) -> HlError {
    let lines: Vec<String> = violations.iter().map(ToString::to_string).collect();
    let value = serde_json::to_value(&violations).unwrap_or_default();
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(
            HelperError::new(
                ErrorKind::BindDenied,
                format!("the compose check refuses: {}", lines.join("; ")),
            )
            .with("violations", value),
        ),
    }
}

/// [`bind_denied`] for `caller` on `node`'s `project`: a tenant's says what
/// its call consulted ([`crate::consulted::annotate`]).
pub fn bind_denied_for(
    caller: &CallerRole,
    node: &str,
    project: &str,
    violations: Vec<BindViolation>,
) -> HlError {
    let mut e = bind_denied(node, violations);
    crate::consulted::annotate(&mut e, caller, node, project);
    e
}

/// [`bind_denied`] of a render of `resolved`'s project, said as
/// [`bind_denied_for`] says it for `resolved`'s caller.
pub fn bind_denied_of(resolved: &ResolvedFile, violations: Vec<BindViolation>) -> HlError {
    let e = bind_denied(&resolved.node, violations);
    annotated::<()>(resolved, Err(e)).unwrap_err()
}

/// `r`, a gate's verdict on `resolved`, with a tenant's content refusal
/// saying what its call consulted ([`crate::consulted::annotate`]).
pub fn annotated<T>(resolved: &ResolvedFile, r: Result<T>) -> Result<T> {
    match resolved.project.as_ref() {
        Some(project) => {
            crate::consulted::annotated(r, &resolved.caller, &resolved.node, project.as_str())
        }
        None => r,
    }
}

/// The change a gated write would make: what the file holds now (`None`:
/// it does not exist, the write creates it), what it would hold, and the
/// owner, group and mode the write sets with it (empty: none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteChange<'a> {
    pub before: Option<&'a str>,
    pub after: &'a str,
    pub attrs: &'a crate::files::attrs::AttrRequest,
}

/// Decides, from the out-of-lock render of a compose-file write, the gate
/// its in-lock render faces. The server's admin judge asks its human here,
/// shown `change`.
pub trait ContentJudge: Send + Sync {
    /// The gate for a write of `resolved` making `change`, whose candidate
    /// rendered as `check`.
    ///
    /// # Errors
    ///
    /// A refusal (a declined approval, an approval held for later): the
    /// write stops before it takes the lock.
    fn judge<'a>(
        &'a self,
        resolved: &'a ResolvedFile,
        change: WriteChange<'a>,
        check: &'a RenderCheck,
    ) -> Pin<Box<dyn Future<Output = Result<ContentGate>> + Send + 'a>>;

    /// A write of `resolved` making `change` that renders nothing (the file is not one of
    /// its project's compose files): the server settles what else the call
    /// asks about here, at the same point a rendered write is judged, so a
    /// call asks once, before the lock, whether or not it renders.
    ///
    /// # Errors
    ///
    /// A refusal: the write stops before it takes the lock.
    fn unrendered<'a>(
        &'a self,
        resolved: &'a ResolvedFile,
        change: WriteChange<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}

/// How a compose-file write's render is judged: a fixed gate, or one a
/// [`ContentJudge`] decides from the render. `report_shared` is passed to
/// both renders, so an item the shared set would admit is reported
/// `in_shared` (it admits nothing).
#[derive(Clone, Copy)]
pub enum GateKind<'a> {
    Fixed(&'a ContentGate),
    Judged {
        report_shared: Option<&'a AllowanceFields>,
        judge: &'a dyn ContentJudge,
    },
}

/// How a compose-file write is gated: its [`GateKind`], and the compose
/// standards it is checked against (`server.yaml` `standards`;
/// [`crate::standards::judge`]): a tenant's write is refused an error
/// finding, an admin's carries every finding in its outcome.
#[derive(Clone, Copy)]
pub struct WriteGate<'a> {
    pub kind: GateKind<'a>,
    pub standards: Option<&'a StandardsConfig>,
    /// The file rules (`server.yaml` `file_rules`) a write of a file applies
    /// ([`crate::file_rules::FileRules::apply`]); `None`: no rules.
    pub file_rules: Option<&'a FileRules>,
}

/// The CLI's gate: nothing asked, nothing refused beyond what compose and
/// the helper refuse.
pub const ADMIN: WriteGate<'static> = WriteGate::fixed(&ContentGate::Admin);

/// A tenant's gate.
pub const TENANT: WriteGate<'static> = WriteGate::fixed(&ContentGate::Tenant);

impl<'a> WriteGate<'a> {
    /// A fixed gate, with no standards.
    pub const fn fixed(gate: &'a ContentGate) -> Self {
        Self {
            kind: GateKind::Fixed(gate),
            standards: None,
            file_rules: None,
        }
    }

    /// A judged gate, with no standards.
    pub const fn judged(
        report_shared: Option<&'a AllowanceFields>,
        judge: &'a dyn ContentJudge,
    ) -> Self {
        Self {
            kind: GateKind::Judged {
                report_shared,
                judge,
            },
            standards: None,
            file_rules: None,
        }
    }

    /// This gate, applying the file rules `rules` (`None`: no rules).
    #[must_use]
    pub const fn with_file_rules(mut self, rules: Option<&'a FileRules>) -> Self {
        self.file_rules = rules;
        self
    }

    /// This gate, checking the compose standards `standards` (`None`: off).
    #[must_use]
    pub const fn with_standards(mut self, standards: Option<&'a StandardsConfig>) -> Self {
        self.standards = standards;
        self
    }

    /// The `report_shared` both renders carry.
    pub fn report_shared(&self) -> Option<&'a AllowanceFields> {
        match self.kind {
            GateKind::Fixed(_) => None,
            GateKind::Judged { report_shared, .. } => report_shared,
        }
    }

    /// The compose standards verdict on `check`, a render of `resolved`:
    /// `None` when the standards are off or the file lies in no project.
    ///
    /// # Errors
    ///
    /// A tenant's refusal ([`crate::standards::refusal`]).
    pub async fn standards(
        &self,
        runner: &dyn crate::ssh::SshRunner,
        resolved: &ResolvedFile,
        lan_ip: Option<std::net::IpAddr>,
        check: &RenderCheck,
    ) -> Result<Option<StandardsReport>> {
        let Some(project) = resolved.project.as_ref() else {
            return Ok(None);
        };
        let Some(cfg) = self.standards.filter(|c| c.enabled) else {
            return Ok(None);
        };
        // A network joined as external that does not exist yet is read from
        // its owner project's declaration.
        let mut check = check.clone();
        crate::standards::drift::complete_networks(
            runner,
            cfg,
            &resolved.node,
            &resolved.host,
            &resolved.user,
            project.as_str(),
            &mut check,
        )
        .await;
        let mut report = annotated(
            resolved,
            crate::standards::judge(
                Some(cfg),
                resolved.caller.kind(),
                crate::standards::Target {
                    node: &resolved.node,
                    project: project.as_str(),
                    lan_ip,
                },
                &check,
            ),
        )?;
        // A redacted file's lines may hold masked values: no quotes.
        if resolved.redaction.is_some()
            && let Some(r) = &mut report
        {
            for f in &mut r.findings {
                f.quote = None;
            }
        }
        Ok(report)
    }

    /// The gate for `check`, the out-of-lock render of `resolved` making
    /// `change`, which it must itself pass.
    ///
    /// # Errors
    ///
    /// The judge's refusal, or the gate's ([`ContentGate::check`]).
    pub async fn decide(
        &self,
        resolved: &ResolvedFile,
        change: WriteChange<'_>,
        check: &RenderCheck,
    ) -> Result<ContentGate> {
        let gate = match self.kind {
            GateKind::Fixed(g) => g.clone(),
            GateKind::Judged { judge, .. } => judge.judge(resolved, change, check).await?,
        };
        annotated(resolved, gate.check(&resolved.node, check))?;
        Ok(gate)
    }

    /// A write of `resolved` that renders nothing: a fixed gate passes it,
    /// a judge settles it ([`ContentJudge::unrendered`]).
    ///
    /// # Errors
    ///
    /// The judge's refusal.
    pub async fn decide_unrendered(
        &self,
        resolved: &ResolvedFile,
        change: WriteChange<'_>,
    ) -> Result<()> {
        match self.kind {
            GateKind::Fixed(_) => Ok(()),
            GateKind::Judged { judge, .. } => judge.unrendered(resolved, change).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_priv::proto::docker_ops::{HostPathKind, ItemStatus};

    fn item(service: &str, name: &str, status: ItemStatus) -> RenderItem {
        RenderItem {
            service: Some(service.into()),
            item: Item::Network { name: name.into() },
            elevated: false,
            rule: "network:external".into(),
            status,
        }
    }

    fn check(items: Vec<RenderItem>) -> RenderCheck {
        RenderCheck {
            items,
            ..RenderCheck::default()
        }
    }

    /// An approved gate passes a render whose new items it holds (a subset
    /// included) and is stale on a superset; items another status admits
    /// do not count.
    #[test]
    fn approved_is_stale_only_on_a_new_item_outside_its_set() {
        let a = item("web", "net-a", ItemStatus::New);
        let b = item("web", "net-b", ItemStatus::New);
        let gate = ContentGate::Approved([item_key(&a), item_key(&b)].into());
        gate.check("n", &check(vec![a.clone(), b.clone()])).unwrap();
        gate.check("n", &check(vec![a.clone()])).unwrap();
        gate.check(
            "n",
            &check(vec![a.clone(), item("web", "net-c", ItemStatus::InShared)]),
        )
        .unwrap();
        let e = gate
            .check(
                "n",
                &check(vec![a, b, item("db", "net-a", ItemStatus::New)]),
            )
            .unwrap_err();
        assert!(matches!(e, HlError::ApprovalStale { .. }), "{e:?}");
        ContentGate::Admin
            .check("n", &check(vec![item("web", "x", ItemStatus::New)]))
            .unwrap();
    }

    /// A tenant's refusals are `bind_denied`, each violation keeping its
    /// item, so the hint can name the grant field.
    #[test]
    fn a_tenant_refusal_is_bind_denied_with_its_item() {
        let v = BindViolation {
            service: Some("web".into()),
            kind: HostPathKind::Capability,
            path: "net-x".into(),
            rule: "network:external".into(),
            item: Some(Item::Network {
                name: "net-x".into(),
            }),
            written: None,
            detail: None,
            lift: Some("allowance:networks".into()),
        };
        let mut c = check(vec![]);
        ContentGate::Tenant.check("n", &c).unwrap();
        c.refusals = vec![v];
        let e = ContentGate::Tenant.check("n", &c).unwrap_err();
        let HlError::Helper { node, error } = &e else {
            panic!("{e:?}");
        };
        assert_eq!(node, "n");
        assert_eq!(error.kind, ErrorKind::BindDenied);
        assert_eq!(error.data["violations"][0]["item"]["name"], "net-x");
        assert_eq!(error.data["violations"][0]["rule"], "network:external");
        assert_eq!(error.data["violations"][0]["lift"], "allowance:networks");
        assert!(
            error
                .message
                .contains("(network:external; lift: allowance:networks)"),
            "{}",
            error.message
        );
        // For a tenant, it says what the call consulted; for the admin, not.
        let tenant = CallerRole::Tenant(crate::caller::TenantAllowance::none());
        let e = bind_denied_for(&tenant, "n", "app", c.refusals.clone());
        let body = crate::error::envelope(&e);
        assert_eq!(
            body["data"]["allowance"]["text"],
            "allowance: empty (no rule with a compose allowance covers n/app)"
        );
        let admin = bind_denied_for(&CallerRole::Admin, "n", "app", c.refusals);
        assert!(
            crate::error::envelope(&admin)["data"]
                .get("allowance")
                .is_none()
        );
    }
}
