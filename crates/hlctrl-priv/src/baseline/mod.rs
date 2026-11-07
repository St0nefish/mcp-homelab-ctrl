//! A compose project's out-of-scope items and its baseline ratchet.
//!
//! - [`item::Item`]: what the compose judge names when a rendered project
//!   reaches outside its own directory, networks and volumes, and
//!   [`item::elevated`], which of them are root equivalent on the host.
//! - [`Record`]: a project's baseline as the helper keeps it on the node
//!   ([`store`]): the out-of-scope items an admin established, per service
//!   and per project.
//! - [`Baseline`]: the items a tenant's run may keep without its allowance
//!   naming them, as the tenant decider reads them.
//!
//! # The ratchet
//!
//! - An admin run that judges a project replaces the record with its render's
//!   items ([`admin_record`]); a service the render does not hold keeps its
//!   entry while the project still defines it (a service behind a profile the
//!   run did not enable).
//! - A tenant run intersects the record with its render, per service and per
//!   project ([`narrow`]): an item the render no longer holds is dropped, and
//!   a writable bind or volume the render mounts read-only is kept read-only.
//!   The result only ever narrows; it is written back when it changed, and the
//!   run is decided with it. A service the project no longer defines (one
//!   renamed) loses its entry.
//! - An elevated item is pinned by the service's definition (R2): it is kept
//!   only while the service's [`definition_digest`] is the one recorded and
//!   the service builds no image (by a `build` section, or by running an image
//!   another service of the project builds), unless the tenant's allowance
//!   names the item itself. The tenant never changes the recorded digest.
//! - With no record, a tenant's run seeds one from the project's containers
//!   ([`seed`], [`seed_record`]), then intersects it as above. Seeding sees
//!   only what containers show: no project item and no unknown key is seeded
//!   (R7).

pub mod item;
pub mod seed;
pub mod store;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::compose::extract::ServiceFacts;
use crate::compose::judge::{Class, Findings};
use crate::policy::caps;
use crate::proto::docker_ops::{
    BaselineItemView, BaselineOrigin, BaselineServiceView, BaselineView,
};
use crate::proto::stream::Sha256Hex;
use item::{Item, elevated};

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
    /// profile ([`admin_record`], [`narrow`]).
    pub fn has_service_outside(&self, render: &Render) -> bool {
        self.services
            .keys()
            .any(|s| !render.services.contains_key(s))
    }

    /// The record as `compose.baseline` reports it; `exists: false` for a
    /// seed preview.
    pub fn view(&self, exists: bool) -> BaselineView {
        let view = |items: &BTreeSet<Item>| {
            items
                .iter()
                .map(|i| BaselineItemView {
                    item: i.clone(),
                    elevated: elevated(i),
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

    /// A baseline of exactly these items (tests, and [`narrow`]).
    pub fn of(project: BTreeSet<Item>, services: BTreeMap<String, BTreeSet<Item>>) -> Self {
        Self { project, services }
    }

    /// What a record admits before the render is judged: every item but the
    /// elevated ones, which need the render's definition digest. For the
    /// pre-check of the files compose reads (none of whose items is
    /// elevated) and for the runs that judge no render.
    pub fn provisional(record: &Record) -> Self {
        let plain = |items: &BTreeSet<Item>| -> BTreeSet<Item> {
            items.iter().filter(|i| !elevated(i)).cloned().collect()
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

/// The out-of-scope items of a judged render, per service and per project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Render {
    pub project: BTreeSet<Item>,
    pub services: BTreeMap<String, RenderService>,
}

impl Render {
    /// The items every `OutOfScope` finding of `findings` names (on each
    /// entry's trail and its wide trail), every service of the rendered
    /// config `rendered` with its definition digest, and from `facts`
    /// whether it builds.
    ///
    /// # Errors
    ///
    /// When `rendered` is not a JSON object with a `services` map.
    pub fn new(
        findings: &[&Findings],
        rendered: &[u8],
        facts: &BTreeMap<String, ServiceFacts>,
    ) -> Result<Self, String> {
        let doc: Json = serde_json::from_slice(rendered).map_err(|e| e.to_string())?;
        let services = doc
            .get("services")
            .and_then(Json::as_object)
            .ok_or_else(|| "no services map".to_string())?;
        let mut out = Render::default();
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
/// ([`crate::compose::image::repository`]), so a new tag or a digest pin
/// keeps it and any other change (`command`, `entrypoint`, `user`,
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
pub fn admin_record(
    project: &str,
    render: &Render,
    old: Option<&Record>,
    defined: &BTreeSet<String>,
) -> Record {
    let mut r = Record::new(project, BaselineOrigin::AdminRun);
    r.project_items = render.project.clone();
    for (s, svc) in &render.services {
        if svc.items.is_empty() {
            continue;
        }
        r.services.insert(
            s.clone(),
            ServiceRecord {
                definition_digest: svc.items.iter().any(elevated).then(|| svc.digest.clone()),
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
/// `seeded` per service ([`seed::seed`]), each service with an elevated item
/// pinned by `render`'s definition digest of it (none for a service the
/// render does not hold, whose elevated items then do not survive the
/// intersection).
pub fn seed_record(
    project: &str,
    seeded: BTreeMap<String, BTreeSet<Item>>,
    render: Option<&Render>,
) -> Record {
    let mut r = Record::new(project, BaselineOrigin::Seed);
    for (s, items) in seeded {
        if items.is_empty() {
            continue;
        }
        let svc = render.and_then(|r| r.services.get(&s));
        r.services.insert(
            s,
            ServiceRecord {
                definition_digest: svc
                    .filter(|_| items.iter().any(elevated))
                    .map(|v| v.digest.clone()),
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
/// A service that gains an elevated item is pinned by `render`'s
/// definition digest of it, and every service that gains an item records
/// whether the render builds it. How many items were added.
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
        if elevated(item) {
            entry.definition_digest = svc.map(|v| v.digest.clone());
        }
    }
    added
}

/// A tenant run's intersection of a record with its render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Narrowed {
    /// The record to keep: the intersection, with the recorded digests.
    pub record: Record,
    /// What the run is decided with: the record's items for the services
    /// the render holds, an elevated item only while its definition pin
    /// holds.
    pub baseline: Baseline,
    /// The record holds less than before (or spells an item differently);
    /// it is to be written back.
    pub changed: bool,
}

/// `old` intersected with `render` for a tenant's run.
///
/// - Project items: those of the render that `old` admits.
/// - A service the render holds: the items of the render's that `old`'s
///   entry admits. An elevated one stays only while the render's definition
///   digest is the one recorded and the service builds no image (its pin
///   holds), or while `names` says the tenant's allowance names it; in the
///   second case it is kept in the record but not in [`Narrowed::baseline`],
///   so only the allowance (and its image pin) admits it.
/// - A service the render does not hold: kept as recorded when `defined`
///   (the services the project defines under every profile) holds it,
///   dropped otherwise (a renamed service loses its items).
pub fn narrow(
    old: &Record,
    render: &Render,
    defined: &BTreeSet<String>,
    names: &dyn Fn(Option<&str>, &Item) -> bool,
) -> Narrowed {
    let mut record = old.clone();
    record.project_items = intersect(&old.project_items, &render.project);
    let mut services = BTreeMap::new();
    let mut effective = BTreeMap::new();
    for (s, rec) in &old.services {
        let Some(svc) = render.services.get(s) else {
            if defined.contains(s) {
                services.insert(s.clone(), rec.clone());
            }
            continue;
        };
        let pinned = !svc.builds && rec.definition_digest.as_deref() == Some(svc.digest.as_str());
        let mut kept = BTreeSet::new();
        let mut usable = BTreeSet::new();
        for i in intersect(&rec.items, &svc.items) {
            let up = elevated(&i);
            if up && !pinned && !names(Some(s), &i) {
                continue;
            }
            if !up || pinned {
                usable.insert(i.clone());
            }
            kept.insert(i);
        }
        effective.insert(s.clone(), usable);
        if !kept.is_empty() {
            services.insert(
                s.clone(),
                ServiceRecord {
                    definition_digest: rec.definition_digest.clone(),
                    built: rec.built,
                    items: kept,
                },
            );
        }
    }
    record.services = services;
    let changed = record.project_items != old.project_items || record.services != old.services;
    let baseline = Baseline::of(record.project_items.clone(), effective);
    Narrowed {
        record,
        baseline,
        changed,
    }
}

#[cfg(test)]
mod tests;
