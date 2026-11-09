//! Lock keys (§9.2), the global order, and the implied key sets (§9.3).

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::path::DatasetName;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{LockKey, LockKind, LockMode, LockRef};
use crate::proto::types::LockName;

/// What a lock names: a validated project or dataset.
///
/// The derived order **is** the global acquisition order (§9.2): `kind`
/// first (every project before every dataset, by [`LockKind`]'s declaration
/// order), then the bytes of the name (`String`'s `Ord` is bytewise). A
/// `DatasetName`'s own `Ord` compares components, which is not byte order
/// (`"a b"` vs `"a/b"`), so the canonical string is what is stored.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockTarget {
    kind: LockKind,
    name: String,
}

impl LockTarget {
    /// The project key: the project directory's name (§9.2), which a session
    /// names explicitly and a path mutation derives from its first component.
    /// ASCII-folded to lowercase, so `Alpha-Site` and `alpha-site` share one
    /// flock: on a case-insensitive dataset they are one directory, and
    /// compose lowercases the name anyway. The wire reports the folded name.
    pub fn project(p: &LockName) -> Self {
        Self {
            kind: LockKind::Project,
            name: p.as_str().to_ascii_lowercase(),
        }
    }

    pub fn dataset(d: &DatasetName) -> Self {
        Self {
            kind: LockKind::Dataset,
            name: d.to_string(),
        }
    }

    /// Validate a key from the wire. A dataset name must already be in its
    /// canonical spelling: `tank//a` is refused, not normalised.
    ///
    /// # Errors
    ///
    /// `schema` (field `field`) for a name that is not a valid
    /// `LockName` / `DatasetName`, or not canonical.
    pub fn parse(kind: LockKind, name: &str, field: &str) -> Result<Self, HelperError> {
        match kind {
            LockKind::Project => LockName::parse(name)
                .map(|p| Self::project(&p))
                .map_err(|e| HelperError::schema(field, e.to_string())),
            LockKind::Dataset => {
                let d = DatasetName::parse(name)
                    .map_err(|e| HelperError::schema(field, e.to_string()))?;
                let t = Self::dataset(&d);
                if t.name != name {
                    return Err(HelperError::schema(
                        field,
                        format!("dataset name {name:?} is not canonical ({:?})", t.name),
                    ));
                }
                Ok(t)
            }
        }
    }

    pub fn kind(&self) -> LockKind {
        self.kind
    }

    /// The canonical name.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn to_ref(&self) -> LockRef {
        LockRef {
            kind: self.kind,
            name: self.name.clone(),
        }
    }

    pub fn with_mode(&self, mode: LockMode) -> LockKey {
        LockKey {
            kind: self.kind,
            name: self.name.clone(),
            mode,
        }
    }
}

/// Whether holding `held` satisfies a need for `need`: EX satisfies SH.
pub fn mode_satisfies(held: LockMode, need: LockMode) -> bool {
    held == LockMode::Ex || need == LockMode::Sh
}

fn stronger(a: LockMode, b: LockMode) -> LockMode {
    if a == LockMode::Ex || b == LockMode::Ex {
        LockMode::Ex
    } else {
        LockMode::Sh
    }
}

/// A set of keys, each target once, iterated in the global order (§9.2).
/// Inserting a target already present keeps the stronger mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySet {
    keys: BTreeMap<LockTarget, LockMode>,
}

impl KeySet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `target` in `mode`, merging with any mode already present.
    pub fn insert(&mut self, target: LockTarget, mode: LockMode) {
        self.keys
            .entry(target)
            .and_modify(|m| *m = stronger(*m, mode))
            .or_insert(mode);
    }

    #[must_use]
    pub fn with(mut self, target: LockTarget, mode: LockMode) -> Self {
        self.insert(target, mode);
        self
    }

    /// Every key of `other` added to `self`.
    pub fn extend(&mut self, other: &KeySet) {
        for (t, m) in other.iter() {
            self.insert(t.clone(), m);
        }
    }

    /// The keys in acquisition order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&LockTarget, LockMode)> + '_ {
        self.keys.iter().map(|(t, m)| (t, *m))
    }

    pub fn get(&self, target: &LockTarget) -> Option<LockMode> {
        self.keys.get(target).copied()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The last key in the global order.
    pub fn last(&self) -> Option<&LockTarget> {
        self.keys.keys().next_back()
    }

    /// Whether holding `self` satisfies every key of `need`.
    pub fn covers(&self, need: &KeySet) -> bool {
        need.iter()
            .all(|(t, m)| self.get(t).is_some_and(|h| mode_satisfies(h, m)))
    }

    /// The keys as they travel, in acquisition order.
    pub fn to_wire(&self) -> Vec<LockKey> {
        self.iter().map(|(t, m)| t.with_mode(m)).collect()
    }

    /// Validate `lock.session`'s keys: each a valid target, no target twice
    /// (whatever the modes).
    ///
    /// # Errors
    ///
    /// `schema` with `field = "keys"`.
    pub fn from_wire(keys: &[LockKey]) -> Result<Self, HelperError> {
        let mut set = KeySet::new();
        for k in keys {
            let t = LockTarget::parse(k.kind, &k.name, "keys")?;
            if set.get(&t).is_some() {
                return Err(HelperError::schema(
                    "keys",
                    format!("duplicate lock key {:?} {:?}", k.kind, k.name),
                ));
            }
            set.insert(t, k.mode);
        }
        Ok(set)
    }

    // -- Implied keys (§9.3) ------------------------------------------------

    /// `mode` on project `p`: a path mutation inside a project directory,
    /// `compose.run` and `compose.build` (EX), `compose.config` (SH).
    pub fn project(p: &LockName, mode: LockMode) -> Self {
        KeySet::new().with(LockTarget::project(p), mode)
    }

    /// `mode` on dataset `d`, and SH on every proper ancestor: the dataset
    /// ops that are EX on their target (`create`, `set`, `inherit`, `share`,
    /// `destroy_snapshot`) and `zfs.snapshot` (SH).
    pub fn dataset(d: &DatasetName, mode: LockMode) -> Self {
        let mut set = KeySet::new().with(LockTarget::dataset(d), mode);
        for a in ancestors(d) {
            set.insert(LockTarget::dataset(&a), LockMode::Sh);
        }
        set
    }
}

/// Every proper ancestor of `d`, nearest first. A pool root has none.
pub fn ancestors(d: &DatasetName) -> Vec<DatasetName> {
    std::iter::successors(d.parent(), DatasetName::parent).collect()
}

/// Whether `child` is a proper descendant of `d`.
pub fn is_descendant(child: &DatasetName, d: &DatasetName) -> bool {
    child.depth() > d.depth() && child.components()[..d.depth()] == *d.components()
}

/// The facts §9.3's dataset rows need that only zfs and compose know. S4/S6
/// implement it; tests use a fixed table.
pub trait DatasetTopology {
    /// Every proper descendant of `d` (filesystems and volumes).
    ///
    /// # Errors
    ///
    /// Whatever listing the datasets failed with.
    fn descendants(&self, d: &DatasetName) -> Result<Vec<DatasetName>, HelperError>;

    /// Every project directory living on one of `datasets`: its `st_dev`
    /// equals that of one of the dataset's mounts in `/proc/self/mountinfo`
    /// (§9.3). A project key names the directory (§9.2), so this reports
    /// every directory under a `projects = true` root, not only the ones
    /// whose name is a valid `ProjectName`: a path mutation under any of them
    /// takes that directory's key.
    ///
    /// # Errors
    ///
    /// Whatever enumerating projects or mounts failed with.
    fn projects_on(&self, datasets: &[DatasetName]) -> Result<Vec<LockName>, HelperError>;
}

/// The keys of a `zfs.rollback` (§9.3). Built only by [`rollback_keys`], so
/// a handler cannot hand-assemble a rollback set that forgets the projects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackKeys(KeySet);

/// The keys of a `zfs.destroy` or destroy session (§9.3). Built only by
/// [`destroy_keys`], so a handler cannot hand-assemble a destroy set that
/// forgets the descendants or the projects on them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyKeys(KeySet);

impl RollbackKeys {
    pub fn keys(&self) -> &KeySet {
        &self.0
    }
    pub(crate) fn into_keys(self) -> KeySet {
        self.0
    }
}

impl DestroyKeys {
    pub fn keys(&self) -> &KeySet {
        &self.0
    }
    pub(crate) fn into_keys(self) -> KeySet {
        self.0
    }
}

/// `zfs.rollback` on `d`: EX on every project living on `d`, EX `d`, SH on
/// every proper ancestor.
///
/// # Errors
///
/// The topology's error.
pub fn rollback_keys(
    topo: &dyn DatasetTopology,
    d: &DatasetName,
) -> Result<RollbackKeys, HelperError> {
    let mut set = KeySet::dataset(d, LockMode::Ex);
    for p in topo.projects_on(std::slice::from_ref(d))? {
        set.insert(LockTarget::project(&p), LockMode::Ex);
    }
    Ok(RollbackKeys(set))
}

/// `zfs.destroy` (and the destroy session) on `d`: EX on every project
/// living on `d` or a descendant, EX on `d` and every descendant, SH on every
/// proper ancestor.
///
/// # Errors
///
/// The topology's error; `internal` when it reports a "descendant" that is
/// not one, so a wrong answer can never widen the set to an unrelated
/// dataset.
pub fn destroy_keys(
    topo: &dyn DatasetTopology,
    d: &DatasetName,
) -> Result<DestroyKeys, HelperError> {
    let mut set = KeySet::dataset(d, LockMode::Ex);
    let mut tree = vec![d.clone()];
    for c in topo.descendants(d)? {
        if !is_descendant(&c, d) {
            return Err(HelperError::internal(format!(
                "{c} was reported as a descendant of {d}"
            )));
        }
        set.insert(LockTarget::dataset(&c), LockMode::Ex);
        tree.push(c);
    }
    for p in topo.projects_on(&tree)? {
        set.insert(LockTarget::project(&p), LockMode::Ex);
    }
    Ok(DestroyKeys(set))
}

/// The keys of a `zfs.rename` session (§9.3). Built only by
/// [`rename_keys`], so a handler cannot hand-assemble a rename set that
/// forgets the source's tree or the names it creates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameKeys(KeySet);

impl RenameKeys {
    pub fn keys(&self) -> &KeySet {
        &self.0
    }
}

/// `to`'s name for `member` of `from`'s tree: `from` itself is `to`, a
/// descendant keeps its path below.
///
/// # Errors
///
/// `internal` when `member` is not in `from`'s tree, or the new name is
/// not a valid dataset name (too long).
pub fn renamed(
    member: &DatasetName,
    from: &DatasetName,
    to: &DatasetName,
) -> Result<DatasetName, HelperError> {
    if member == from {
        return Ok(to.clone());
    }
    if !is_descendant(member, from) {
        return Err(HelperError::internal(format!(
            "{member} is not in the tree of {from}"
        )));
    }
    let below = member.components()[from.depth()..].join("/");
    DatasetName::parse(&format!("{to}/{below}"))
        .map_err(|e| HelperError::internal(format!("{member} renamed under {to}: {e}")))
}

/// `zfs.rename` of `from` to `to` (and its session): every key
/// [`destroy_keys`] gives `from` (the source's tree and the projects on it,
/// so `nfsd.unlock_filesystem` is served in the same session), EX on `to`
/// and on every name the rename creates beneath it, SH on `to`'s
/// ancestors, and EX on `to_project`, the project directory `to`'s new
/// mountpoint lies in.
///
/// # Errors
///
/// As [`destroy_keys`], and [`renamed`]'s.
pub fn rename_keys(
    topo: &dyn DatasetTopology,
    from: &DatasetName,
    to: &DatasetName,
    to_project: Option<LockTarget>,
) -> Result<RenameKeys, HelperError> {
    let mut set = destroy_keys(topo, from)?.into_keys();
    set.extend(&KeySet::dataset(to, LockMode::Ex));
    for c in topo.descendants(from)? {
        set.insert(LockTarget::dataset(&renamed(&c, from, to)?), LockMode::Ex);
    }
    if let Some(p) = to_project {
        set.insert(p, LockMode::Ex);
    }
    Ok(RenameKeys(set))
}

/// Why an op may not have a key (§9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// The process holds the key in SH (in its session or an enclosing
    /// scope); the op needs EX.
    Mode,
    /// A key the process does not hold sorts before one it does.
    Order,
    /// A session-only op's key is not held, or there is no session.
    NotHeld,
}

impl Violation {
    pub fn as_str(self) -> &'static str {
        match self {
            Violation::Mode => "mode",
            Violation::Order => "order",
            Violation::NotHeld => "not_held",
        }
    }
}

/// `lock_violation` for `key` (§4.5: `data.key`, `data.reason`).
pub fn violation(target: &LockTarget, need: LockMode, why: Violation) -> HelperError {
    let key: Value = json!(target.with_mode(need));
    let message = match why {
        Violation::Mode => format!(
            "{:?} {:?} is already held in sh by this connection; this op needs ex",
            target.kind(),
            target.name()
        ),
        Violation::Order => format!(
            "{:?} {:?} is not held and sorts before a key this connection holds",
            target.kind(),
            target.name()
        ),
        Violation::NotHeld => format!(
            "this op must run in a session holding {:?} {:?}",
            target.kind(),
            target.name()
        ),
    };
    HelperError::new(ErrorKind::LockViolation, message)
        .with("key", key)
        .with("reason", why.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ds(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap()
    }
    fn ln(s: &str) -> LockName {
        LockName::parse(s).unwrap()
    }

    #[test]
    fn global_order_is_projects_then_datasets_by_bytes() {
        let set = KeySet::new()
            .with(LockTarget::dataset(&ds("a/b")), LockMode::Ex)
            .with(LockTarget::dataset(&ds("a b")), LockMode::Ex)
            .with(LockTarget::project(&ln("zz")), LockMode::Sh)
            .with(LockTarget::dataset(&ds("a")), LockMode::Sh)
            .with(LockTarget::project(&ln("aa")), LockMode::Ex);
        let names: Vec<_> = set
            .iter()
            .map(|(t, _)| (t.kind(), t.name().to_string()))
            .collect();
        assert_eq!(
            names,
            vec![
                (LockKind::Project, "aa".into()),
                (LockKind::Project, "zz".into()),
                (LockKind::Dataset, "a".into()),
                // ' ' (0x20) sorts before '/' (0x2f): bytes, not components.
                (LockKind::Dataset, "a b".into()),
                (LockKind::Dataset, "a/b".into()),
            ]
        );
    }

    #[test]
    fn insert_keeps_the_stronger_mode() {
        let t = LockTarget::project(&ln("p"));
        let set = KeySet::new()
            .with(t.clone(), LockMode::Sh)
            .with(t.clone(), LockMode::Ex)
            .with(t.clone(), LockMode::Sh);
        assert_eq!(set.get(&t), Some(LockMode::Ex));
    }

    #[test]
    fn coverage_ex_satisfies_sh_not_the_reverse() {
        let t = LockTarget::project(&ln("p"));
        let ex = KeySet::new().with(t.clone(), LockMode::Ex);
        let sh = KeySet::new().with(t, LockMode::Sh);
        assert!(ex.covers(&sh));
        assert!(!sh.covers(&ex));
        assert!(ex.covers(&KeySet::new()));
    }

    #[test]
    fn from_wire_validates_and_refuses_duplicates() {
        let k = |kind, name: &str, mode| LockKey {
            kind,
            name: name.into(),
            mode,
        };
        let ok = KeySet::from_wire(&[
            k(LockKind::Dataset, "tank/a b", LockMode::Ex),
            k(LockKind::Project, "app", LockMode::Sh),
        ])
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok.to_wire()[0].kind, LockKind::Project);

        for bad in [
            vec![k(LockKind::Project, "a/b", LockMode::Ex)],
            vec![k(LockKind::Project, "..", LockMode::Ex)],
            vec![k(LockKind::Project, "a\u{1}b", LockMode::Ex)],
            vec![k(LockKind::Dataset, "/tank", LockMode::Ex)],
            vec![k(LockKind::Dataset, "tank//a", LockMode::Ex)],
            vec![k(LockKind::Dataset, "tank/a/", LockMode::Ex)],
            vec![k(LockKind::Dataset, "tank/-a", LockMode::Ex)],
            vec![
                k(LockKind::Project, "app", LockMode::Ex),
                k(LockKind::Project, "app", LockMode::Sh),
            ],
        ] {
            let e = KeySet::from_wire(&bad).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Schema, "{bad:?}");
            assert_eq!(e.data_str("field"), Some("keys"));
        }
    }

    #[test]
    fn dataset_keys_take_sh_on_every_proper_ancestor() {
        let set = KeySet::dataset(&ds("tank/a/b"), LockMode::Ex);
        let got: Vec<_> = set.iter().map(|(t, m)| (t.name().to_string(), m)).collect();
        assert_eq!(
            got,
            vec![
                ("tank".into(), LockMode::Sh),
                ("tank/a".into(), LockMode::Sh),
                ("tank/a/b".into(), LockMode::Ex),
            ]
        );
        assert_eq!(KeySet::dataset(&ds("tank"), LockMode::Sh).len(), 1);
    }

    #[test]
    fn descendant_is_by_component() {
        assert!(is_descendant(&ds("tank/a/b"), &ds("tank/a")));
        assert!(!is_descendant(&ds("tank/ab"), &ds("tank/a")));
        assert!(!is_descendant(&ds("tank/a"), &ds("tank/a")));
        assert!(!is_descendant(&ds("tank"), &ds("tank/a")));
    }

    struct Topo {
        descendants: Vec<&'static str>,
        projects: Vec<(&'static str, &'static str)>,
    }

    impl DatasetTopology for Topo {
        fn descendants(&self, _d: &DatasetName) -> Result<Vec<DatasetName>, HelperError> {
            Ok(self.descendants.iter().map(|s| ds(s)).collect())
        }
        fn projects_on(&self, datasets: &[DatasetName]) -> Result<Vec<LockName>, HelperError> {
            Ok(self
                .projects
                .iter()
                .filter(|(d, _)| datasets.contains(&ds(d)))
                .map(|(_, p)| ln(p))
                .collect())
        }
    }

    #[test]
    fn rollback_and_destroy_keys() {
        let topo = Topo {
            descendants: vec!["tank/a/x", "tank/a/x/y"],
            projects: vec![("tank/a", "web"), ("tank/a/x/y", "db"), ("tank/b", "other")],
        };
        let d = ds("tank/a");
        let rb = rollback_keys(&topo, &d).unwrap();
        assert_eq!(
            rb.keys()
                .to_wire()
                .iter()
                .map(|k| (k.name.as_str(), k.mode))
                .collect::<Vec<_>>(),
            vec![
                ("web", LockMode::Ex),
                ("tank", LockMode::Sh),
                ("tank/a", LockMode::Ex)
            ]
        );
        let de = destroy_keys(&topo, &d).unwrap();
        assert_eq!(
            de.keys()
                .to_wire()
                .iter()
                .map(|k| (k.name.as_str(), k.mode))
                .collect::<Vec<_>>(),
            vec![
                ("db", LockMode::Ex),
                ("web", LockMode::Ex),
                ("tank", LockMode::Sh),
                ("tank/a", LockMode::Ex),
                ("tank/a/x", LockMode::Ex),
                ("tank/a/x/y", LockMode::Ex),
            ]
        );
    }

    #[test]
    fn rename_keys_hold_the_destroy_set_and_the_new_names() {
        let topo = Topo {
            descendants: vec!["tank/a/x"],
            projects: vec![("tank/a", "web")],
        };
        let from = ds("tank/a");
        let rk = rename_keys(
            &topo,
            &from,
            &ds("tank/b/c"),
            Some(LockTarget::project(&ln("new"))),
        )
        .unwrap();
        assert!(rk.keys().covers(destroy_keys(&topo, &from).unwrap().keys()));
        assert_eq!(
            rk.keys()
                .to_wire()
                .iter()
                .map(|k| (k.name.as_str(), k.mode))
                .collect::<Vec<_>>(),
            vec![
                ("new", LockMode::Ex),
                ("web", LockMode::Ex),
                ("tank", LockMode::Sh),
                ("tank/a", LockMode::Ex),
                ("tank/a/x", LockMode::Ex),
                ("tank/b", LockMode::Sh),
                ("tank/b/c", LockMode::Ex),
                ("tank/b/c/x", LockMode::Ex),
            ]
        );
        assert_eq!(
            renamed(&ds("tank/a/x"), &from, &ds("tank/z")).unwrap(),
            ds("tank/z/x")
        );
        assert!(renamed(&ds("tank/ab"), &from, &ds("tank/z")).is_err());
    }

    #[test]
    fn destroy_refuses_a_bogus_descendant() {
        let topo = Topo {
            descendants: vec!["tank/other"],
            projects: vec![],
        };
        let e = destroy_keys(&topo, &ds("tank/a")).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Internal);
    }

    #[test]
    fn violation_carries_key_and_reason() {
        let e = violation(
            &LockTarget::project(&ln("p")),
            LockMode::Ex,
            Violation::Order,
        );
        assert_eq!(e.kind, ErrorKind::LockViolation);
        assert_eq!(e.data_str("reason"), Some("order"));
        assert_eq!(
            e.data["key"],
            json!({"kind": "project", "name": "p", "mode": "ex"})
        );
    }
}
