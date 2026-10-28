//! Compose project resolution (§10.1): the helper's own enumeration, which
//! every `ProjectName` a caller sends is a lookup key into.
//!
//! A project lives in a directory directly inside a `projects = true` root:
//! `<root>/<dir>`. It is found two ways:
//!
//! - **probe** — `<dir>` is a directory whose name is a valid `LockName`,
//!   does not start with `.` and is not in [`IGNORED_DIRS`]; its project
//!   name is the one docker compose derives: the top-level `name:` of its
//!   compose files when they declare one (`declared_name`), otherwise the
//!   directory's ([`project_name_of_dir`]:
//!   `Nextcloud` is `nextcloud`, `home.assistant` is `homeassistant`); it
//!   holds one of
//!   [`COMPOSE_FILENAMES`] as a regular file (the first in that order is the
//!   project's file, followed by its override — `compose.override.yml` or
//!   `.yaml` for `compose.*`, `docker-compose.override.*` for
//!   `docker-compose.*` — when that is a regular file, as plain
//!   `docker compose` does). A directory holding none of them is still a
//!   project, with no files: the place its first compose file is written.
//!   Every operation that needs the files ([`crate::compose::open`]) refuses
//!   it as `not_found` (reason `no_compose_file`);
//! - **label** — a container in `docker ps -a` carries
//!   `com.docker.compose.project` (a valid `ProjectName`) and
//!   `…project.working_dir` naming such a directory. Its
//!   `…project.config_files`, when set, are used in label order; each must be
//!   a `.yml`/`.yaml` regular file inside the directory, reached without a
//!   symlink, and not `.env`-named. A label that fails any check is ignored.
//!   When the containers of one directory disagree on the files, running
//!   containers win, then the newest ([`choose`]); running containers that
//!   still disagree make the project a `conflict`.
//!
//! The helper then uses **its own** directory fd and file list, never the
//! label's strings. The project's lock key is its directory's name (§9.2),
//! the same key a path mutation under that directory takes.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;

use crate::docker;
use crate::exec::Programs;
use crate::fsops::dir::read_entries;
use crate::fsops::resolve::{
    DIR_RDONLY, PATH_NOFOLLOW, RootFd, Roots, fstat, open_beneath, stat_name,
};
use crate::fsops::stat::kind_of;
use crate::path::NormPath;
use crate::proto::docker_ops::{DiscoveredProject, ProjectSource};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::types::{Kind, LockName, PathRef, ProjectName, RelPath, RootName};

pub use crate::ops::project::COMPOSE_FILENAMES;

/// The most entries read from one projects root.
const ROOT_ENTRIES_MAX: usize = 10_000;

/// One enumerated project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub name: ProjectName,
    pub root: RootName,
    /// The directory's name inside the root.
    pub dir_name: LockName,
    /// The directory's real path.
    pub abs_dir: NormPath,
    /// The compose files, relative to the directory, in `-f` order.
    pub files: Vec<RelPath>,
    pub from: ProjectSource,
}

impl Project {
    /// The directory as a `PathRef`.
    pub fn dir_ref(&self) -> PathRef {
        PathRef {
            root: self.root.clone(),
            rel: RelPath::from_component(self.dir_name.as_str())
                .unwrap_or_else(|_| unreachable!("a lock name is one component")),
        }
    }

    pub fn to_wire(&self) -> DiscoveredProject {
        DiscoveredProject {
            project: self.name.clone(),
            root: self.root.clone(),
            dir: self.dir_ref(),
            files: self.files.clone(),
            from: self.from,
        }
    }
}

fn kind_at(dir: &OwnedFd, rel: &str) -> Option<Kind> {
    open_beneath(dir.as_fd(), rel, PATH_NOFOLLOW, "compose file")
        .ok()
        .and_then(|fd| fstat(fd.as_fd()).ok())
        .map(|st| kind_of(st.st_mode))
}

/// `f` when it is a regular file in `dir`.
fn regular(dir: &OwnedFd, f: &str) -> Option<RelPath> {
    let st = stat_name(dir.as_fd(), f).ok().flatten()?;
    (kind_of(st.st_mode) == Kind::File)
        .then(|| RelPath::from_component(f).ok())
        .flatten()
}

/// The override file plain `docker compose` adds to each default file name.
fn override_names(file: &str) -> &'static [&'static str] {
    if file.starts_with("docker-compose.") {
        &[
            "docker-compose.override.yml",
            "docker-compose.override.yaml",
        ]
    } else {
        &["compose.override.yml", "compose.override.yaml"]
    }
}

/// The files plain `docker compose` would use in `dir`: the first
/// `COMPOSE_FILENAMES` entry that is a regular file, then its matching
/// override (`compose.override.yml` for `compose.yml`, …) when one is.
fn default_compose_files(dir: &OwnedFd) -> Option<Vec<RelPath>> {
    let (name, file) = COMPOSE_FILENAMES
        .iter()
        .find_map(|f| regular(dir, f).map(|r| (*f, r)))?;
    let mut files = vec![file];
    if let Some(o) = override_names(name).iter().find_map(|o| regular(dir, o)) {
        files.push(o);
    }
    Some(files)
}

/// Open `<root>/<name>` as a directory, refusing a symlink.
pub fn open_dir(root: &RootFd, name: &str) -> Option<OwnedFd> {
    open_beneath(root.fd.as_fd(), name, DIR_RDONLY, "project directory").ok()
}

/// Directory names under a projects root that are never projects, whatever
/// the policy says: the old discovery's ignore list (`archive`,
/// `repositories`; `.git` and `.deployer` are hidden anyway).
pub const IGNORED_DIRS: &[&str] = &["archive", "repositories"];

/// The compose project name docker compose derives from a directory name
/// (compose-go `NormalizeProjectName`): lower-cased, every character
/// outside `[a-z0-9_-]` dropped, leading `_` and `-` trimmed, at most 64
/// bytes. `None` when nothing (or too much) is left.
pub fn project_name_of_dir(dir: &str) -> Option<ProjectName> {
    let lower = dir.to_lowercase();
    let kept: String = lower
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
        .collect();
    ProjectName::parse(kept.trim_start_matches(['_', '-'])).ok()
}

/// Why a directory under a projects root is not probed. Every skip is
/// reported ([`Probe::skipped`]), never silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The name starts with `.`.
    Hidden,
    /// One of [`IGNORED_DIRS`].
    Ignored,
    /// The name is not UTF-8.
    NotUtf8,
    /// The name has a control character or is over 255 bytes.
    BadName,
    /// No compose project name can be derived from it
    /// ([`project_name_of_dir`]).
    NoProjectName,
    /// The entry is a symlink, or it could not be opened as a directory.
    Unopenable,
}

impl SkipReason {
    pub fn as_wire(self) -> crate::proto::docker_ops::SkipReason {
        use crate::proto::docker_ops::SkipReason as W;
        match self {
            Self::Hidden => W::Hidden,
            Self::Ignored => W::Ignored,
            Self::NotUtf8 => W::NotUtf8,
            Self::BadName => W::BadName,
            Self::NoProjectName => W::NoProjectName,
            Self::Unopenable => W::Unopenable,
        }
    }
}

/// A directory the probe skipped: its name (lossily decoded when it is not
/// UTF-8) and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub root: RootName,
    pub name: String,
    pub reason: SkipReason,
}

/// What probing one root found.
#[derive(Debug, Default)]
pub struct Probe {
    pub projects: Vec<Project>,
    pub skipped: Vec<Skipped>,
}

/// Classify one directory name under a projects root: its lock name and
/// project name, or why it is skipped.
pub fn classify_dir_name(name: &str) -> Result<(LockName, ProjectName), SkipReason> {
    if name.starts_with('.') {
        return Err(SkipReason::Hidden);
    }
    if IGNORED_DIRS.contains(&name) {
        return Err(SkipReason::Ignored);
    }
    let lock = LockName::parse(name).map_err(|_| SkipReason::BadName)?;
    let project = project_name_of_dir(name).ok_or(SkipReason::NoProjectName)?;
    Ok((lock, project))
}

/// The most bytes read from one compose file to find its `name:`.
const NAME_FILE_MAX: u64 = 4 * 1024 * 1024;

/// The project name the compose `files` declare: the top-level `name:` of the
/// last file that has one (a later `-f` file overrides an earlier one). `None`
/// when no file declares a usable name: a file that cannot be read or parsed,
/// a `name:` that is not a string, one that interpolates (`$`: its value
/// depends on an environment this helper does not have) or one that is not a
/// valid `ProjectName`. The caller then keeps the directory-derived name.
fn declared_name(dir: &OwnedFd, files: &[RelPath]) -> Option<ProjectName> {
    let mut name = None;
    for rel in files {
        // Not `PATH_NOFOLLOW`: an `O_PATH` fd cannot be read. `NONBLOCK` keeps
        // a file swapped for a FIFO since it was classified from hanging us.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let Ok(fd) = open_beneath(dir.as_fd(), rel.as_str(), flags, "compose file") else {
            continue;
        };
        let Ok(bytes) = crate::fsops::edit::read_bounded(fd.as_fd(), "compose file", NAME_FILE_MAX)
        else {
            continue;
        };
        let Ok(doc) = serde_yaml_ng::from_slice::<serde_yaml_ng::Value>(&bytes) else {
            continue;
        };
        if let Some(declared) = doc.get("name").and_then(|v| v.as_str())
            && !declared.contains('$')
            && let Ok(p) = ProjectName::parse(declared)
        {
            name = Some(p);
        }
    }
    name
}

/// Every probed project under `root`, and every directory skipped.
fn probe(root: &RootFd) -> Result<Probe, HelperError> {
    let rd = crate::fsops::fixed::reopen(&root.fd, OFlags::RDONLY | OFlags::DIRECTORY)
        .map_err(|e| crate::ops::helper_error(e, &root.path.to_string()))?;
    let entries = read_entries(rd.as_fd(), ROOT_ENTRIES_MAX)
        .map_err(|e| crate::ops::helper_error(e, &root.path.to_string()))?;
    let mut out = Probe::default();
    let mut skip = |name: String, reason| {
        out.skipped.push(Skipped {
            root: root.name.clone(),
            name,
            reason,
        });
    };
    let mut found = Vec::new();
    for e in entries.entries {
        // Only directories (and symlinks, which are refused) are candidates.
        let is_dir = e.file_type == rustix::fs::FileType::Directory;
        let is_link = e.file_type == rustix::fs::FileType::Symlink;
        let unknown = e.file_type == rustix::fs::FileType::Unknown;
        if !(is_dir || is_link || unknown) {
            continue;
        }
        let name = match e.name {
            Ok(n) => n,
            Err(raw) => {
                skip(
                    String::from_utf8_lossy(&raw).into_owned(),
                    SkipReason::NotUtf8,
                );
                continue;
            }
        };
        if name == "." || name == ".." {
            continue;
        }
        let (lock, project) = match classify_dir_name(&name) {
            Ok(v) => v,
            Err(r) => {
                skip(name, r);
                continue;
            }
        };
        if is_link {
            skip(name, SkipReason::Unopenable);
            continue;
        }
        let Some(dir) = open_dir(root, &name) else {
            if !unknown {
                skip(name, SkipReason::Unopenable);
            }
            continue;
        };
        // A directory with no compose file is a project with no files yet,
        // not a non-project: it is where the project's first file goes.
        let files = default_compose_files(&dir).unwrap_or_default();
        let Ok(abs_dir) = NormPath::parse(&format!("{}/{name}", root.path)) else {
            skip(name, SkipReason::BadName);
            continue;
        };
        // docker compose names the project after the file's top-level `name:`
        // when it has one, before the directory (`/x/arr` holding `name:
        // arr-test` is `arr-test`, so it does not contest `arr`).
        let project = declared_name(&dir, &files).unwrap_or(project);
        found.push(Project {
            dir_name: lock,
            name: project,
            root: root.name.clone(),
            abs_dir,
            files,
            from: ProjectSource::Probe,
        });
    }
    out.projects = found;
    Ok(out)
}

/// Whether a label's config file name is acceptable (§10.1).
fn label_file_ok(rel: &RelPath) -> bool {
    let name = rel.file_name();
    let lower = name.to_ascii_lowercase();
    !(lower == ".env" || lower.ends_with(".env"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

/// The project a container's labels describe, if every check passes.
fn from_labels(roots: &Roots, row: &crate::proto::docker_ops::ContainerRow) -> Option<Project> {
    let name = ProjectName::parse(row.project.as_deref()?).ok()?;
    let wd = NormPath::parse(row.working_dir.as_deref()?).ok()?;
    let root = roots.iter().filter(|r| r.projects).find(|r| {
        wd.depth() == r.path.depth() + 1 && crate::policy::is_at_or_beneath(&wd, &r.path)
    })?;
    let dir_name = wd.file_name()?.to_string();
    let lock = LockName::parse(&dir_name).ok()?;
    let dir = open_dir(root, &dir_name)?;
    let files = match &row.config_files {
        None => default_compose_files(&dir)?,
        Some(list) => {
            let mut files = Vec::new();
            for f in list {
                let abs = NormPath::parse(f).ok()?;
                if abs.depth() <= wd.depth() || !crate::policy::is_at_or_beneath(&abs, &wd) {
                    return None;
                }
                let rel = RelPath::parse(&abs.components()[wd.depth()..].join("/")).ok()?;
                if !label_file_ok(&rel) || kind_at(&dir, rel.as_str()) != Some(Kind::File) {
                    return None;
                }
                files.push(rel);
            }
            files
        }
    };
    Some(Project {
        name,
        root: root.name.clone(),
        dir_name: lock,
        abs_dir: wd,
        files,
        from: ProjectSource::Label,
    })
}

/// The enumeration, and why the label half is missing if it is.
pub struct Enumeration {
    pub projects: Vec<Project>,
    /// `docker ps` failed for a reason other than docker being absent.
    pub label_error: Option<HelperError>,
    /// Projects whose running containers' labels disagree on the files
    /// ([`choose`]): left out of `projects`, and `conflict` to [`locate`].
    pub conflicts: Vec<ProjectName>,
    /// Directories under a projects root the probe skipped, and why.
    pub skipped: Vec<Skipped>,
}

/// Enumerate every project (§10.1): probes of each `projects = true` root
/// (or just `only`), then container labels. A label entry for a directory
/// replaces that directory's probe entry of the same name.
///
/// # Errors
///
/// A probe's filesystem error. A `docker ps` failure is carried in
/// [`Enumeration::label_error`]; docker being absent is not an error.
pub fn enumerate(
    roots: &Roots,
    programs: &Programs,
    only: Option<&RootName>,
) -> Result<Enumeration, HelperError> {
    let mut by_key: BTreeMap<(ProjectName, RootName, String), Project> = BTreeMap::new();
    let mut skipped = Vec::new();
    for root in roots
        .iter()
        .filter(|r| r.projects && only.is_none_or(|o| o == &r.name))
    {
        let found = probe(root)?;
        skipped.extend(found.skipped);
        for p in found.projects {
            by_key.insert((p.name.clone(), p.root.clone(), p.dir_name.to_string()), p);
        }
    }
    let mut label_error = None;
    let mut conflicts = Vec::new();
    match docker::ps(programs, None, true) {
        Ok(rows) => {
            let mut claims: BTreeMap<(ProjectName, RootName, String), Vec<Claim>> = BTreeMap::new();
            for row in rows {
                if let Some(p) = from_labels(roots, &row.row)
                    && only.is_none_or(|o| o == &p.root)
                {
                    claims
                        .entry((p.name.clone(), p.root.clone(), p.dir_name.to_string()))
                        .or_default()
                        .push(Claim {
                            running: row.row.state == "running",
                            created: row.created,
                            project: p,
                        });
                }
            }
            for (key, list) in claims {
                match choose(list) {
                    Some(p) => {
                        by_key.insert(key, p);
                    }
                    None => {
                        by_key.remove(&key);
                        conflicts.push(key.0);
                    }
                }
            }
        }
        Err(e) if e.kind == ErrorKind::Unavailable => {}
        Err(e) => label_error = Some(e),
    }
    Ok(Enumeration {
        projects: by_key.into_values().collect(),
        label_error,
        conflicts,
        skipped,
    })
}

/// One container's labels' claim on a project directory.
#[derive(Debug, Clone)]
pub struct Claim {
    pub running: bool,
    /// Seconds since the epoch.
    pub created: i64,
    pub project: Project,
}

/// The claim the project resolves to when its containers' labels disagree
/// on the files (§10.1): running containers win over stopped ones (a stale
/// `compose run` container keeps the files of its day), and among those the
/// newest. `None` when running containers still disagree, or the newest
/// ones tie and disagree: the files cannot be told.
pub fn choose(mut claims: Vec<Claim>) -> Option<Project> {
    if claims.iter().any(|c| c.running) {
        claims.retain(|c| c.running);
        let first = &claims.first()?.project;
        if claims.iter().any(|c| &c.project != first) {
            return None;
        }
        return claims.into_iter().next().map(|c| c.project);
    }
    let newest = claims.iter().map(|c| c.created).max()?;
    claims.retain(|c| c.created == newest);
    let first = &claims.first()?.project;
    if claims.iter().any(|c| &c.project != first) {
        return None;
    }
    claims.into_iter().next().map(|c| c.project)
}

/// Resolve `name` against the enumeration.
///
/// # Errors
///
/// `not_found` (or the `docker ps` failure that hid the labels); `conflict`
/// (reason `ambiguous`) when two directories claim the name.
pub fn locate(
    roots: &Roots,
    programs: &Programs,
    name: &ProjectName,
) -> Result<Project, HelperError> {
    let e = enumerate(roots, programs, None)?;
    if e.conflicts.contains(name) {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!("project {name:?}'s running containers disagree on its compose files"),
        )
        .with("reason", "config_files_disagree"));
    }
    let mut found: Vec<Project> = e.projects.into_iter().filter(|p| &p.name == name).collect();
    // A directory with no compose file yet does not contest a name with the
    // one directory that has files (`Nextcloud` beside an empty `nextcloud`).
    if found.len() > 1 && found.iter().filter(|p| !p.files.is_empty()).count() == 1 {
        found.retain(|p| !p.files.is_empty());
    }
    match found.len() {
        0 => Err(e.label_error.unwrap_or_else(|| {
            HelperError::new(
                ErrorKind::NotFound,
                format!("project {name:?} does not exist"),
            )
            .with("target", name.as_str())
        })),
        1 => Ok(found.remove(0)),
        _ => {
            let dirs = found
                .iter()
                .map(|p| format!("{}/{}", p.root, p.dir_name))
                .collect::<Vec<_>>()
                .join(", ");
            Err(HelperError::new(
                ErrorKind::Conflict,
                format!("project {name:?} is claimed by more than one directory: {dirs}"),
            )
            .with("reason", "ambiguous")
            .with("directories", dirs))
        }
    }
}

/// The `ProjectResolver` the secret ops use (§8.1): this enumeration.
pub struct ComposeProjectResolver {
    programs: Arc<Programs>,
}

impl ComposeProjectResolver {
    pub fn new(programs: Arc<Programs>) -> Self {
        Self { programs }
    }
}

impl crate::ops::project::ProjectResolver for ComposeProjectResolver {
    fn resolve(&self, roots: &Roots, name: &ProjectName) -> Result<PathRef, HelperError> {
        locate(roots, &self.programs, name).map(|p| p.dir_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_names_map_to_compose_project_names() {
        let ok = |dir: &str, want: &str| {
            let (lock, p) = classify_dir_name(dir).unwrap();
            assert_eq!(lock.as_str(), dir);
            assert_eq!(p.as_str(), want, "{dir}");
        };
        ok("web", "web");
        ok("Nextcloud", "nextcloud");
        ok("home.assistant", "homeassistant");
        ok("Alpha Site", "alphasite");
        ok("_x-1", "x-1");
        assert_eq!(classify_dir_name(".git"), Err(SkipReason::Hidden));
        assert_eq!(classify_dir_name(".deployer"), Err(SkipReason::Hidden));
        assert_eq!(classify_dir_name("archive"), Err(SkipReason::Ignored));
        assert_eq!(classify_dir_name("repositories"), Err(SkipReason::Ignored));
        assert_eq!(classify_dir_name("a\tb"), Err(SkipReason::BadName));
        assert_eq!(
            classify_dir_name(&"a".repeat(256)),
            Err(SkipReason::BadName)
        );
        assert_eq!(classify_dir_name("日本"), Err(SkipReason::NoProjectName));
        assert_eq!(classify_dir_name("--"), Err(SkipReason::NoProjectName));
        assert_eq!(
            classify_dir_name(&"a".repeat(65)),
            Err(SkipReason::NoProjectName)
        );
    }

    #[test]
    fn label_file_names() {
        let ok = |s: &str| label_file_ok(&RelPath::parse(s).unwrap());
        assert!(ok("compose.yml"));
        assert!(ok("sub/override.YAML"));
        assert!(!ok(".env"));
        assert!(!ok("prod.env"));
        assert!(!ok("compose.json"));
    }

    fn project(files: &[&str]) -> Project {
        Project {
            name: ProjectName::parse("web").unwrap(),
            root: RootName::parse("apps").unwrap(),
            dir_name: LockName::parse("web").unwrap(),
            abs_dir: NormPath::parse("/apps/web").unwrap(),
            files: files.iter().map(|f| RelPath::parse(f).unwrap()).collect(),
            from: ProjectSource::Label,
        }
    }

    fn claim(running: bool, created: i64, files: &[&str]) -> Claim {
        Claim {
            running,
            created,
            project: project(files),
        }
    }

    /// A stale `compose run` container keeps the files of its day; the
    /// running service's labels win even when the stale one is newer.
    #[test]
    fn disagreeing_labels_prefer_running_then_newest() {
        let now = project(&["compose.yml", "prod.yml"]);
        let got = choose(vec![
            claim(false, 200, &["compose.yml"]),
            claim(true, 100, &["compose.yml", "prod.yml"]),
        ]);
        assert_eq!(got, Some(now.clone()));
        // None running: the newest.
        let got = choose(vec![
            claim(false, 100, &["compose.yml"]),
            claim(false, 200, &["compose.yml", "prod.yml"]),
        ]);
        assert_eq!(got, Some(now));
        // Running containers that disagree, or a tie at the newest: unknown.
        assert_eq!(
            choose(vec![
                claim(true, 100, &["compose.yml"]),
                claim(true, 200, &["compose.yml", "prod.yml"]),
            ]),
            None
        );
        assert_eq!(
            choose(vec![
                claim(false, 100, &["a.yml"]),
                claim(false, 100, &["b.yml"]),
            ]),
            None
        );
        // Agreement is not a conflict.
        assert!(choose(vec![claim(true, 1, &["a.yml"]), claim(true, 2, &["a.yml"])]).is_some());
    }

    #[test]
    fn docker_created_at_parses() {
        use crate::docker::parse::created_at;
        assert_eq!(created_at("1970-01-01 00:00:00 +0000 UTC"), Some(0));
        assert_eq!(
            created_at("2024-05-01 10:20:30 +0200 CEST"),
            Some(1_714_551_630)
        );
        assert_eq!(created_at("garbage"), None);
    }
}
