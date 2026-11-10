//! The baseline record and the ratchet over it (see the module docs of
//! [`super`]); built with the `server` feature only.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::item::{HostRoots, Item, elevated};
use crate::compose::extract::ServiceFacts;
use crate::compose::judge::{Class, Findings};
use crate::policy::caps;
use crate::proto::docker_ops::{
    BaselineChange, BaselineItemView, BaselineOrigin, BaselineServiceView, BaselineView,
};
use crate::proto::stream::Sha256Hex;
use crate::proto::types::ProjectName;

/// The record format this helper reads and writes.
pub const RECORD_VERSION: u32 = 1;

/// A project's baseline record, as stored
/// (`/var/lib/hlctrl-priv/baseline/<project>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u32,
    pub project: String,
    pub origin: BaselineOrigin,
    /// When it was written (RFC 3339, UTC).
    pub updated: String,
    #[serde(default)]
    pub project_items: BTreeSet<Item>,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceRecord>,
}

/// One service's entry in a [`Record`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRecord {
    /// [`definition_digest`] of the definition the record was written from,
    /// when the service has an elevated item.
    #[serde(default)]
    pub definition_digest: Option<String>,
    /// The service built its image then.
    #[serde(default)]
    pub built: bool,
    #[serde(default)]
    pub items: BTreeSet<Item>,
}

impl Record {
    fn new(project: &str, origin: BaselineOrigin) -> Self {
        Self {
            version: RECORD_VERSION,
            project: project.to_string(),
            origin,
            updated: crate::lock::now_rfc3339(),
            project_items: BTreeSet::new(),
            services: BTreeMap::new(),
        }
    }

    /// Whether the record has an entry for a service `render` does not hold:
    /// then the caller needs the services the project defines under every
    /// profile ([`admin_record`]).
    pub fn has_service_outside(&self, render: &Render) -> bool {
        self.services
            .keys()
            .any(|s| !render.services.contains_key(s))
    }

    /// The record as `compose.baseline` reports it; `exists: false` for a
    /// seed preview. `elevated` is judged against the node's roots.
    pub fn view(&self, exists: bool, roots: &HostRoots) -> BaselineView {
        let view = |items: &BTreeSet<Item>| {
            items
                .iter()
                .map(|i| BaselineItemView {
                    item: i.clone(),
                    elevated: elevated(i, items, roots),
                })
                .collect()
        };
        BaselineView {
            exists,
            origin: self.origin,
            updated: exists.then(|| self.updated.clone()),
            project_items: self.project_items.iter().cloned().collect(),
            services: self
                .services
                .iter()
                .map(|(s, r)| {
                    (
                        s.clone(),
                        BaselineServiceView {
                            definition_digest: r.definition_digest.clone(),
                            built: r.built,
                            items: view(&r.items),
                        },
                    )
                })
                .collect(),
        }
    }
}

/// Whether a baseline item `have` admits a rendered item `want`: the same
/// item, or a writable bind or volume admitting the read-only mount of the
/// same source; a capability as docker reads it (any case, with or without
/// `CAP_`), and a `security_opt` whether its key is followed by `:` or `=`.
pub fn covers(have: &Item, want: &Item) -> bool {
    match (have, want) {
        (Item::Bind { source: a, rw: ra }, Item::Bind { source: b, rw: rb }) => {
            a == b && (*ra || !*rb)
        }
        (Item::Volume { name: a, rw: ra }, Item::Volume { name: b, rw: rb }) => {
            a == b && (*ra || !*rb)
        }
        (Item::Cap { name: a }, Item::Cap { name: b }) => caps::bare(a) == caps::bare(b),
        (Item::SecurityOpt { opt: a }, Item::SecurityOpt { opt: b }) => {
            security_opt(a) == security_opt(b)
        }
        _ => have == want,
    }
}

/// A `security_opt` entry with its first `:` or `=` read as `=`.
fn security_opt(o: &str) -> String {
    match o.split_once([':', '=']) {
        Some((k, v)) => format!("{k}={v}"),
        None => o.to_string(),
    }
}

/// The items of `want` that some item of `have` admits ([`covers`]), each as
/// `want` spells it: the intersection, which never holds more than `have`.
fn intersect(have: &BTreeSet<Item>, want: &BTreeSet<Item>) -> BTreeSet<Item> {
    want.iter()
        .filter(|w| have.iter().any(|h| covers(h, w)))
        .cloned()
        .collect()
}

/// The items a tenant's run may keep without its allowance naming them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baseline {
    project: BTreeSet<Item>,
    services: BTreeMap<String, BTreeSet<Item>>,
}

impl Baseline {
    /// The baseline of a project that has none recorded: it admits nothing.
    pub fn empty() -> Self {
        Self::default()
    }

    /// A baseline of exactly these items (tests, and [`ceiling`]).
    pub fn of(project: BTreeSet<Item>, services: BTreeMap<String, BTreeSet<Item>>) -> Self {
        Self { project, services }
    }

    /// What a record admits before the render is judged: every item but the
    /// elevated ones (against the node's roots), which need the render's
    /// definition digest. For the pre-check of the files compose reads and
    /// for the runs that judge no render.
    pub fn provisional(record: &Record, roots: &HostRoots) -> Self {
        let plain = |items: &BTreeSet<Item>| -> BTreeSet<Item> {
            items
                .iter()
                .filter(|i| !elevated(i, items, roots))
                .cloned()
                .collect()
        };
        Self {
            project: plain(&record.project_items),
            services: record
                .services
                .iter()
                .map(|(s, r)| (s.clone(), plain(&r.items)))
                .collect(),
        }
    }

    /// Whether the baseline holds `item` for `service` (`None`: a project
    /// item), as [`covers`] matches.
    pub fn admits(&self, service: Option<&str>, item: &Item) -> bool {
        let set = match service {
            None => Some(&self.project),
            Some(s) => self.services.get(s),
        };
        set.is_some_and(|set| set.iter().any(|h| covers(h, item)))
    }

    pub fn is_empty(&self) -> bool {
        self.project.is_empty() && self.services.values().all(BTreeSet::is_empty)
    }

    /// The baseline without `items` of `service`.
    pub fn without(&mut self, service: &str, items: &BTreeSet<Item>) {
        if let Some(set) = self.services.get_mut(service) {
            set.retain(|i| !items.contains(i));
        }
    }
}

/// One service of a [`Render`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderService {
    /// Its out-of-scope items.
    pub items: BTreeSet<Item>,
    /// [`definition_digest`] of its rendered definition.
    pub digest: String,
    /// It builds its image: a `build` section, or an image of a repository
    /// another service of the project builds.
    pub builds: bool,
}

/// The out-of-scope items of a judged render, per service and per project,
/// and the node's policy roots its items are judged [`elevated`] against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Render {
    pub project: BTreeSet<Item>,
    pub services: BTreeMap<String, RenderService>,
    pub roots: HostRoots,
}

impl Render {
    /// Whether `item` of `service` (`None`: a project item) is elevated on
    /// this node, judged with the service's items as rendered.
    pub fn elevated(&self, service: Option<&str>, item: &Item) -> bool {
        let empty = BTreeSet::new();
        let items = match service {
            None => &self.project,
            Some(s) => self.services.get(s).map_or(&empty, |v| &v.items),
        };
        elevated(item, items, &self.roots)
    }
}

impl Render {
    /// The items every `OutOfScope` finding of `findings` names (on each
    /// entry's trail and its wide trail), every service of the rendered
    /// config `rendered` with its definition digest, and from `facts`
    /// whether it builds; `roots` are the node's policy roots.
    ///
    /// # Errors
    ///
    /// When `rendered` is not a JSON object with a `services` map.
    pub fn new(
        findings: &[&Findings],
        rendered: &[u8],
        facts: &BTreeMap<String, ServiceFacts>,
        roots: HostRoots,
    ) -> Result<Self, String> {
        let doc: Json = serde_json::from_slice(rendered).map_err(|e| e.to_string())?;
        let services = doc
            .get("services")
            .and_then(Json::as_object)
            .ok_or_else(|| "no services map".to_string())?;
        let mut out = Render {
            roots,
            ..Render::default()
        };
        for (name, def) in services {
            let builds = facts.get(name).is_some_and(|f| f.build || f.image_built);
            out.services.insert(
                name.clone(),
                RenderService {
                    items: BTreeSet::new(),
                    digest: definition_digest(def),
                    builds,
                },
            );
        }
        for f in findings {
            for j in f.ordered() {
                let trails = std::iter::once(j.trail()).chain(j.wide());
                for c in trails.flatten() {
                    let Class::OutOfScope { item, .. } = c else {
                        continue;
                    };
                    match &j.service {
                        None => {
                            out.project.insert(item.clone());
                        }
                        Some(s) => {
                            out.services
                                .entry(s.clone())
                                .or_default()
                                .items
                                .insert(item.clone());
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

/// The digest a service definition is pinned by (R2): the canonical JSON
/// ([`crate::proto::digest::canonical_json`]) of the rendered definition with
/// its `image` replaced by the image's repository
/// ([`crate::compose::image::repository`]), so a new tag or a digest in the
/// reference keeps it, and no image content is ever looked at (nothing is
/// resolved or pulled); any other change (`command`, `entrypoint`, `user`,
/// `environment`, a mount, ...) does not. `sha256:<hex>`.
pub fn definition_digest(def: &Json) -> String {
    let mut d = def.clone();
    if let Some(obj) = d.as_object_mut()
        && let Some(image) = obj.get("image").and_then(Json::as_str)
    {
        let repo = crate::compose::image::repository(image).map_or(Json::Null, Json::String);
        obj.insert("image".into(), repo);
    }
    let text = crate::proto::digest::canonical_json(&d);
    format!("sha256:{}", Sha256Hex::of(text.as_bytes()))
}

/// The record an admin run writes: `render`'s items, per service (with the
/// definition digest when the service has an elevated item) and per project.
/// A service of `old` that `render` does not hold keeps its entry when
/// `defined` (the services the project defines under every profile) holds
/// it, and is dropped otherwise.
///
/// `deployed` is the services the run deploys, when it names some (`up
/// web`: `web` and what it depends on); `None`, every service. Only those
/// services' entries are replaced with the render's; every other service
/// keeps its entry as recorded, since the run did not deploy it and the
/// owner was not asked about it. The project items are the render's either
/// way: they are asked about with any service's.
pub fn admin_record(
    project: &str,
    render: &Render,
    old: Option<&Record>,
    defined: &BTreeSet<String>,
    deployed: Option<&BTreeSet<String>>,
) -> Record {
    let mut r = Record::new(project, BaselineOrigin::AdminRun);
    r.project_items = render.project.clone();
    for (s, svc) in &render.services {
        if deployed.is_some_and(|d| !d.contains(s)) {
            if let Some(rec) = old.and_then(|o| o.services.get(s)) {
                r.services.insert(s.clone(), rec.clone());
            }
            continue;
        }
        if svc.items.is_empty() {
            continue;
        }
        r.services.insert(
            s.clone(),
            ServiceRecord {
                definition_digest: svc
                    .items
                    .iter()
                    .any(|i| render.elevated(Some(s.as_str()), i))
                    .then(|| svc.digest.clone()),
                built: svc.builds,
                items: svc.items.clone(),
            },
        );
    }
    for (s, rec) in old.map(|o| &o.services).into_iter().flatten() {
        if !render.services.contains_key(s) && defined.contains(s) {
            r.services.insert(s.clone(), rec.clone());
        }
    }
    r
}

/// The record a tenant's first run seeds from its project's containers:
/// `seeded` per service ([`seed::seed`]) without its elevated items
/// (against `roots`). What the owner set up by hand is the status quo for
/// everything but those: an elevated item reaches a baseline only by an
/// admin run or `compose.baseline_add`, so no service of a seeded record is
/// pinned. Whether `render` builds a service is recorded.
///
/// [`seed::seed`]: super::seed::seed
pub fn seed_record(
    project: &str,
    seeded: BTreeMap<String, BTreeSet<Item>>,
    render: Option<&Render>,
    roots: &HostRoots,
) -> Record {
    let mut r = Record::new(project, BaselineOrigin::Seed);
    for (s, items) in seeded {
        let items: BTreeSet<Item> = items
            .iter()
            .filter(|i| !elevated(i, &items, roots))
            .cloned()
            .collect();
        if items.is_empty() {
            continue;
        }
        let svc = render.and_then(|r| r.services.get(&s));
        r.services.insert(
            s,
            ServiceRecord {
                definition_digest: None,
                built: svc.is_some_and(|v| v.builds),
                items,
            },
        );
    }
    r
}

/// `items` added to `record` (`compose.baseline_add`), each `(service,
/// item)` (`None`: a project item): the union, as [`covers`] matches. An
/// item the record already admits is skipped; one that admits recorded
/// items (a writable bind or volume over the read-only one) replaces them.
/// Every service that gains an item records whether the render builds it.
/// How many items were added.
///
/// A service that gains an elevated item is pinned by `render`'s definition
/// digest of it only when every elevated item it then holds is one of
/// `items` (approved now) or already valid under that digest (its recorded
/// digest is the render's): re-pinning never vouches for an elevated item
/// nobody approved under the new definition. Otherwise its digest is left as
/// recorded.
pub fn add_items(record: &mut Record, render: &Render, items: &[(Option<&str>, &Item)]) -> usize {
    fn union(set: &mut BTreeSet<Item>, item: &Item) -> bool {
        if set.iter().any(|h| covers(h, item)) {
            return false;
        }
        set.retain(|h| !covers(item, h));
        set.insert(item.clone());
        true
    }
    let mut added = 0;
    let mut gained_elevated: BTreeSet<String> = BTreeSet::new();
    for (service, item) in items {
        let Some(s) = service else {
            added += usize::from(union(&mut record.project_items, item));
            continue;
        };
        let entry = record.services.entry((*s).to_string()).or_default();
        if !union(&mut entry.items, item) {
            continue;
        }
        added += 1;
        let svc = render.services.get(*s);
        entry.built = svc.is_some_and(|v| v.builds);
        if render.elevated(Some(*s), item) {
            gained_elevated.insert((*s).to_string());
        }
    }
    for s in gained_elevated {
        let Some(entry) = record.services.get_mut(&s) else {
            continue;
        };
        let Some(svc) = render.services.get(&s) else {
            continue;
        };
        let valid = entry.definition_digest.as_deref() == Some(svc.digest.as_str());
        let approved = |i: &Item| {
            items
                .iter()
                .any(|(a, b)| *a == Some(s.as_str()) && covers(b, i))
        };
        if valid
            || entry
                .items
                .iter()
                .filter(|i| render.elevated(Some(s.as_str()), i))
                .all(approved)
        {
            entry.definition_digest = Some(svc.digest.clone());
        }
    }
    added
}

/// `compose.baseline_set`: `service`'s entry becomes what `render` holds for
/// it (its out-of-scope items, with the definition digest when one is
/// elevated, and whether it builds), replacing the entry whole; a render with
/// no item for it leaves no entry. Every other entry and the project items
/// stay. `false` when `render` does not hold the service (nothing is
/// changed).
pub fn set_service(record: &mut Record, render: &Render, service: &str) -> bool {
    let Some(svc) = render.services.get(service) else {
        return false;
    };
    if svc.items.is_empty() {
        record.services.remove(service);
        return true;
    }
    record.services.insert(
        service.to_string(),
        ServiceRecord {
            definition_digest: svc
                .items
                .iter()
                .any(|i| render.elevated(Some(service), i))
                .then(|| svc.digest.clone()),
            built: svc.builds,
            items: svc.items.clone(),
        },
    );
    true
}

/// `compose.baseline_remove`: `item` dropped from `service`'s entry (`None`:
/// the project items), when the record holds exactly that item; `false`
/// otherwise (nothing is changed). An entry left with no item is removed;
/// one left with no elevated item (judged against `roots`) keeps no
/// definition digest.
pub fn remove_item(
    record: &mut Record,
    service: Option<&str>,
    item: &Item,
    roots: &HostRoots,
) -> bool {
    let Some(s) = service else {
        return record.project_items.remove(item);
    };
    let Some(entry) = record.services.get_mut(s) else {
        return false;
    };
    if !entry.items.remove(item) {
        return false;
    }
    if entry.items.is_empty() {
        record.services.remove(s);
    } else if !entry.items.iter().any(|i| elevated(i, &entry.items, roots)) {
        entry.definition_digest = None;
    }
    true
}

/// What changed in one scope of a record: the project items (`service`
/// `None`) or one service's, by exact item. `None` when nothing did. Every
/// item says whether it is elevated, judged with the scope's items as they
/// stand where the item is (`after` for an added one, `before` for a
/// removed one).
fn scope_change(
    project: &ProjectName,
    service: Option<&str>,
    before: Option<&ServiceRecord>,
    after: Option<&ServiceRecord>,
    roots: &HostRoots,
) -> Option<BaselineChange> {
    let empty = BTreeSet::new();
    let (b, a) = (
        before.map_or(&empty, |r| &r.items),
        after.map_or(&empty, |r| &r.items),
    );
    let view = |items: &BTreeSet<Item>, within: &BTreeSet<Item>| -> Vec<BaselineItemView> {
        items
            .iter()
            .map(|i| BaselineItemView {
                item: i.clone(),
                elevated: elevated(i, within, roots),
            })
            .collect()
    };
    let added = view(&a.difference(b).cloned().collect(), a);
    let removed = view(&b.difference(a).cloned().collect(), b);
    let repinned = before.and_then(|r| r.definition_digest.as_deref())
        != after.and_then(|r| r.definition_digest.as_deref());
    if added.is_empty() && removed.is_empty() && !repinned {
        return None;
    }
    Some(BaselineChange {
        project: project.clone(),
        service: service.map(str::to_string),
        added,
        removed,
        repinned,
        seeded: false,
    })
}

/// What changed from `before` to `after`: the project items first, then each
/// service in name order, an entry only for a scope that differs. `before`
/// `None` is a project with no record.
pub fn changes(
    project: &ProjectName,
    before: Option<&Record>,
    after: &Record,
    roots: &HostRoots,
) -> Vec<BaselineChange> {
    let project_scope = |r: Option<&Record>| {
        r.map(|r| ServiceRecord {
            definition_digest: None,
            built: false,
            items: r.project_items.clone(),
        })
    };
    let mut out: Vec<BaselineChange> = scope_change(
        project,
        None,
        project_scope(before).as_ref(),
        project_scope(Some(after)).as_ref(),
        roots,
    )
    .into_iter()
    .collect();
    let names: BTreeSet<&String> = before
        .into_iter()
        .flat_map(|r| r.services.keys())
        .chain(after.services.keys())
        .collect();
    for s in names {
        out.extend(scope_change(
            project,
            Some(s),
            before.and_then(|r| r.services.get(s)),
            after.services.get(s),
            roots,
        ));
    }
    out
}

/// What an admin's change did: when the record `created` (it was seeded from
/// the containers, `before` is the seed), the seed first as additions marked
/// `seeded`, since it becomes the ceiling a tenant works up to; then what the
/// change itself did to `before`.
pub fn admin_changes(
    project: &ProjectName,
    created: bool,
    before: &Record,
    after: &Record,
    roots: &HostRoots,
) -> Vec<BaselineChange> {
    let mut out: Vec<BaselineChange> = if created {
        changes(project, None, before, roots)
            .into_iter()
            .map(|c| BaselineChange { seeded: true, ..c })
            .collect()
    } else {
        Vec::new()
    };
    out.extend(changes(project, Some(before), after, roots));
    out
}

/// The digest of an admin's change as the helper would make it: whether the
/// record is `created`, the `changes` it reports and the items and definition
/// pins of the `after` record. `compose.baseline_*` answers it as `plan` for a
/// `dry_run`, and a call that passes it back as `expect` writes only if
/// recomputing it under the project's lock gives the same.
/// `sha256:<hex>`.
pub fn plan_digest(created: bool, changes: &[BaselineChange], after: &Record) -> String {
    let doc = serde_json::json!({
        "created": created,
        "changes": changes,
        "project_items": after.project_items,
        "services": after.services,
    });
    format!(
        "sha256:{}",
        Sha256Hex::of(crate::proto::digest::canonical_json(&doc).as_bytes())
    )
}

/// What a tenant's run is decided with: the record's ceiling for `render`,
/// and nothing of the record changes.
///
/// - Project items: those of the render that the record admits.
/// - A service the render holds: the items of the render's that the
///   record's entry admits. An elevated one counts only while the render's
///   definition digest is the one recorded and the service builds no image
///   (its pin holds): with another definition it stays in the record but
///   admits nothing, and admits again once the definition is the recorded
///   one. An item the render holds no longer stays in the record as well, so
///   a later run may put it back (up to the record, never beyond it).
/// - A service the render does not hold admits nothing, and keeps its entry.
///
/// The record is the ceiling an admin set; a tenant's run reads it and never
/// writes it (the admin's run, `compose.baseline_set`, `_add` and `_remove`
/// do).
pub fn ceiling(old: &Record, render: &Render) -> Baseline {
    let mut effective = BTreeMap::new();
    for (s, rec) in &old.services {
        let Some(svc) = render.services.get(s) else {
            continue;
        };
        let pinned = !svc.builds && rec.definition_digest.as_deref() == Some(svc.digest.as_str());
        let usable = intersect(&rec.items, &svc.items)
            .into_iter()
            .filter(|i| pinned || !render.elevated(Some(s.as_str()), i))
            .collect();
        effective.insert(s.clone(), usable);
    }
    Baseline::of(intersect(&old.project_items, &render.project), effective)
}

/// What an admin's report judges baseline membership with: `old`
/// intersected with `render` per service and per project, as [`ceiling`]
/// reads it, but without the definition pin. The pin (R2) protects
/// against a tenant changing what an elevated item runs; an admin's own
/// change to a service (an env var, a built image) leaves its established
/// items established, and the admin's run records the new digest.
pub fn admin_baseline(old: &Record, render: &Render) -> Baseline {
    let services = old
        .services
        .iter()
        .filter_map(|(s, rec)| {
            render
                .services
                .get(s)
                .map(|svc| (s.clone(), intersect(&rec.items, &svc.items)))
        })
        .collect();
    Baseline::of(intersect(&old.project_items, &render.project), services)
}

#[cfg(test)]
mod tests;
