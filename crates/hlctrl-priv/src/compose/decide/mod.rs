//! The compose check's verdicts, per caller: [`decide`] turns a check's
//! [`Findings`] into the reports `compose.config` returns and the refusals
//! `compose.run` fails with.
//!
//! The rules are compiled in; node policy holds none of them.
//!
//! - **Every caller:** a `Keep` finding (what cannot be judged at all) is
//!   refused. [`decide`] refuses those entries itself, before it looks at the
//!   caller, and neither role's decider is ever handed one.
//! - **Admin** ([`admin::decide`]): everything else is admitted. Admitting it
//!   needs no node-policy entry and no grant; the server decides per call
//!   whether the owner is asked first.
//! - **Tenant** ([`tenant::decide`]): a `Strict` finding is refused whatever
//!   the tenant holds; an `OutOfScope` one is refused unless the grant's
//!   allowance (or the project's baseline) admits its item.
//!
//! The admin decider takes the entries alone: it cannot reach a tenant's
//! allowance, the baseline or the tenant rules.

mod admin;
mod tenant;

use std::collections::{BTreeMap, BTreeSet};

use crate::baseline::Baseline;
use crate::baseline::item::{HostRoots, Item, elevated};
use crate::ops::caller::Caller;
use crate::proto::docker_ops::{BindRule, BindViolation, HostPathReport, ItemStatus, RenderItem};
use crate::proto::role::TenantRole;

use super::hostfs::HostFs;
use super::judge::{Class, Findings, Judged, Origin};

/// What a role's decider says of one entry: the rule that admits it, or the
/// refusal.
pub(super) type Verdict = Result<String, Refused>;

/// One refusal: its rule, for an out-of-scope item a tenant was refused the
/// item, and for a tenant what would lift it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refused {
    pub rule: BindRule,
    pub item: Option<Item>,
    pub lift: Option<Lift>,
}

impl Refused {
    pub fn rule(rule: impl Into<BindRule>) -> Self {
        Self {
            rule: rule.into(),
            item: None,
            lift: None,
        }
    }

    pub fn item(rule: impl Into<BindRule>, item: &Item) -> Self {
        Self {
            rule: rule.into(),
            item: Some(item.clone()),
            lift: None,
        }
    }

    /// This refusal, with what would lift it.
    pub fn lifted(mut self, lift: Lift) -> Self {
        self.lift = Some(lift);
        self
    }
}

/// What would lift a finding a tenant was refused: a violation's `lift`
/// (`floor`, `allowance:<field>`, `baseline` or `listed`). Only a tenant's
/// refusals carry one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lift {
    /// Nothing: no allowance field and no baseline entry admits it.
    Floor,
    /// The allowance field named would admit it, which only the owner sets
    /// (`secret_mounts`: on the entry whose `binds` admits the mount).
    Allowance(&'static str),
    /// Only the project's baseline would admit it, which only the admin
    /// records.
    Baseline,
    /// An allowance entry of the role lists the item under the field that
    /// would admit it (for another service, or one the check does not
    /// match), and it was refused anyway: a mismatch to report to the owner.
    Listed,
}

impl Lift {
    /// The wire value.
    pub fn id(self) -> String {
        match self {
            Lift::Floor => "floor".to_string(),
            Lift::Allowance(field) => format!("allowance:{field}"),
            Lift::Baseline => tenant::BASELINE.to_string(),
            Lift::Listed => "listed".to_string(),
        }
    }
}

/// One entry decided: its report position, the entry and its verdict.
pub(super) type Decided<'f> = (usize, &'f Judged, Verdict);

/// A check decided for one caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decision {
    /// Every entry's verdict, in report order, each `(service, kind, path)`
    /// once (the first).
    pub reports: Vec<HostPathReport>,
    /// The refused entries among `reports`, with the item a tenant was
    /// refused.
    pub refusals: Vec<BindViolation>,
}

impl Decision {
    pub fn refused(&self) -> bool {
        !self.refusals.is_empty()
    }
}

/// `findings` decided for `caller`. `baseline` is the project's, for a
/// tenant; `fs` resolves the real paths of allowance entries.
pub fn decide(
    findings: &Findings,
    caller: &Caller,
    baseline: &Baseline,
    fs: &dyn HostFs,
) -> Decision {
    // Refused for every caller, before the caller is looked at; for a
    // tenant, marked as what nothing lifts.
    let tenant = matches!(caller, Caller::Tenant(_));
    let mut all: Vec<Decided<'_>> = findings
        .keep_entries()
        .iter()
        .map(|(at, j)| {
            let r = keep_refusal(j);
            (*at, j, Err(if tenant { r.lifted(Lift::Floor) } else { r }))
        })
        .collect();
    let rest = findings.rest_entries();
    all.extend(match caller {
        Caller::Admin => admin::decide(rest),
        Caller::Tenant(t) => tenant::decide(t, baseline, rest, fs),
    });
    all.sort_by_key(|(at, _, _)| *at);

    let mut reports: Vec<(HostPathReport, Option<Item>, Option<Lift>)> = Vec::new();
    for (_, j, verdict) in &all {
        if reports
            .iter()
            .any(|(r, _, _)| r.service == j.service && r.kind == j.kind && r.path == j.path)
        {
            continue;
        }
        let (allowed, rule, item, lift) = match verdict {
            Ok(rule) => (true, rule.clone(), None, None),
            Err(r) => (false, r.rule.id(), r.item.clone(), r.lift),
        };
        let (written, detail) = match j.origin() {
            Origin::Bind { hp, .. } => (
                hp.written().map(str::to_string),
                hp.unresolved().map(str::to_string),
            ),
            _ => (None, None),
        };
        reports.push((
            HostPathReport {
                service: j.service.clone(),
                kind: j.kind,
                path: j.path.clone(),
                read_only: j.read_only,
                allowed,
                rule,
                written,
                detail,
            },
            item,
            lift,
        ));
    }
    let refusals = reports
        .iter()
        .filter(|(r, _, _)| !r.allowed)
        .map(|(r, item, lift)| BindViolation {
            service: r.service.clone(),
            kind: r.kind,
            path: r.path.clone(),
            rule: r.rule.clone(),
            item: item.clone(),
            written: r.written.clone(),
            detail: r.detail.clone(),
            lift: lift.map(Lift::id),
        })
        .collect();
    Decision {
        reports: reports.into_iter().map(|(r, _, _)| r).collect(),
        refusals,
    }
}

/// Every out-of-scope item of `findings` (on each entry's trail and its
/// wide trail, the items a baseline records), each `(service, item)` once,
/// with what admits it for `caller`, the first that applies:
///
/// - `new` for a tenant, whatever it holds, when the rule naming it is one
///   nothing admits for a tenant (a writable mount over a file compose
///   reads);
/// - `in_baseline`: `baseline` holds it ([`Baseline::admits`]);
/// - `in_allowance`: a tenant's allowance field lifts it as the tenant
///   decider would;
/// - `in_shared`: `shared` (the request's `report_shared` fields, as a
///   tenant holding only them) would lift it the same way. Reported only:
///   nothing here admits anything;
/// - `new`: nothing does.
///
/// An item several entries name takes the least admitted status among
/// them, and the rule of the first. Its `elevated` is [`elevated`] against
/// the node's policy roots `roots`.
pub fn report_items(
    findings: &[&Findings],
    caller: &Caller,
    baseline: &Baseline,
    shared: Option<&TenantRole>,
    roots: &HostRoots,
    fs: &dyn HostFs,
) -> Vec<RenderItem> {
    let mut out: Vec<RenderItem> = Vec::new();
    // Each service's items, which `elevated` judges an item with.
    let mut by_service: BTreeMap<Option<String>, BTreeSet<Item>> = BTreeMap::new();
    for f in findings {
        for j in f.ordered() {
            for c in std::iter::once(j.trail()).chain(j.wide()).flatten() {
                if let Class::OutOfScope { item, .. } = c {
                    by_service
                        .entry(j.service.clone())
                        .or_default()
                        .insert(item.clone());
                }
            }
        }
    }
    let empty = BTreeSet::new();
    for f in findings {
        for j in f.ordered() {
            let trails = std::iter::once(j.trail()).chain(j.wide());
            for c in trails.flatten() {
                let Class::OutOfScope { item, rule } = c else {
                    continue;
                };
                let service = j.service.as_deref();
                let lifts = |t: &TenantRole| tenant::field_for(t, j, rule, item, fs).is_some();
                let tenant_strict =
                    matches!(caller, Caller::Tenant(_)) && tenant::strict_for_tenant(rule);
                let status = if tenant_strict {
                    ItemStatus::New
                } else if baseline.admits(service, item) {
                    ItemStatus::InBaseline
                } else if let Caller::Tenant(t) = caller
                    && lifts(t)
                {
                    ItemStatus::InAllowance
                } else if shared.is_some_and(lifts) {
                    ItemStatus::InShared
                } else {
                    ItemStatus::New
                };
                match out
                    .iter_mut()
                    .find(|r| r.service.as_deref() == service && r.item == *item)
                {
                    Some(r) => r.status = r.status.max(status),
                    None => out.push(RenderItem {
                        service: j.service.clone(),
                        item: item.clone(),
                        elevated: elevated(
                            item,
                            by_service.get(&j.service).unwrap_or(&empty),
                            roots,
                        ),
                        rule: rule.id(),
                        status,
                    }),
                }
            }
        }
    }
    out
}

/// The refusal of an entry a `Keep` finding stands on: the first one on its
/// trail.
fn keep_refusal(j: &Judged) -> Refused {
    j.trail()
        .iter()
        .find_map(|c| match c {
            Class::Keep(r) => Some(Refused::rule(r.clone())),
            _ => None,
        })
        .unwrap_or_else(|| Refused::rule(crate::proto::docker_ops::FixedBindRule::Io))
}

#[cfg(test)]
mod tests;
