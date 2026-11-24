//! Compose project resolution (§10.1): the helper's own enumeration, which
//! every `ProjectName` a caller sends is a lookup key into.
//!
//! A project lives in a directory beneath a `projects = true` root, at any
//! depth: `<root>/<dir>` always, `<root>/<group>/…/<dir>` where a
//! `.hlctrl.yaml` ([`super::hlctrl`]) says to search. It is found two ways:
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
//!   it as `not_found` (reason `no_compose_file`). Below the top level a
//!   directory is a project only when it holds a compose file, and only
//!   inside what a `.hlctrl.yaml` search reaches;
//! - **label** — a container in `docker ps -a` carries
//!   `com.docker.compose.project` (a valid `ProjectName`) and
//!   `…project.working_dir` naming a directory beneath a projects root, at
//!   any depth. Its
//!   `…project.config_files`, when set, are used in label order; each must be
//!   a `.yml`/`.yaml` regular file inside the directory, reached without a
//!   symlink, and not `.env`-named. A label that fails any check names no
//!   project; a `not_found` for its project name says why ([`LabelReject`]).
//!   When the containers of one directory disagree on the files, running
//!   containers win, then the newest ([`choose`]); running containers that
//!   still disagree make the project a `conflict`.
//!
//! The helper then uses **its own** directory fd and file list, never the
//! label's strings. The project's lock key is its top-level directory's name
//! (§9.2), the same key a path mutation under that directory takes; projects
//! nested under one top-level directory share it. A project backed by a
//! container (a label) outranks a probe-only one of the same name
//! ([`locate`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;

use super::hlctrl::{self, Marker};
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
    /// The lock unit: the first component of [`rel`](Self::rel), the
    /// top-level directory under the root. Every path mutation beneath it
    /// takes the same lock (§9.2), whatever depth the project lies at.
    pub dir_name: LockName,
    /// The project directory beneath the root, one component or more.
    pub rel: RelPath,
    /// The directory's real path.
    pub abs_dir: NormPath,
    /// The compose files, relative to the directory, in `-f` order.
    pub files: Vec<RelPath>,
    pub from: ProjectSource,
    /// A running container's labels back this project ([`locate`]).
    pub live: bool,
}

impl Project {
    /// The directory as a `PathRef`.
    pub fn dir_ref(&self) -> PathRef {
        PathRef {
            root: self.root.clone(),
            rel: self.rel.clone(),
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
/// the policy says: the discovery ignore list (`archive`,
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
    /// A `.hlctrl.yaml` that applies nothing: not valid, or refused.
    BadHlctrl,
    /// A `.hlctrl.yaml` search stopped at its entry limit
    /// ([`super::hlctrl::ENTRIES_MAX`]); directories beyond it were not seen.
    ScanLimit,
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
            Self::BadHlctrl => W::BadHlctrl,
            Self::ScanLimit => W::ScanLimit,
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
    /// Where a `.hlctrl.yaml` search started, beneath the root.
    pub searched: Vec<RelPath>,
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
/// valid `ProjectName`. `max` bounds each file read. The caller then keeps the
/// directory-derived name.
fn declared_name(dir: &OwnedFd, files: &[RelPath], max: u64) -> Option<ProjectName> {
    let mut name = None;
    for rel in files {
        // Opened `O_PATH`, checked, then reopened: a file swapped for a device
        // or FIFO is never opened for I/O (§6.1).
        let Ok(Some(bytes)) = hlctrl::read_regular(dir, rel.as_str(), "compose file", max) else {
            continue;
        };
        let Some(doc) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| crate::yaml::value(text).ok())
        else {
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

/// Whether a directory below a top-level directory may be searched, or be a
/// project: not hidden, not a built-in ignored name, and not a `secrets`
/// directory (the helper never reads files inside one to find a project).
fn searchable(name: &str) -> bool {
    !name.starts_with('.')
        && !IGNORED_DIRS.contains(&name)
        && !name.eq_ignore_ascii_case(crate::floor::SECRETS_DIR)
}

/// Whether `path` is `base` or lies beneath it.
fn at_or_beneath(path: &RelPath, base: &RelPath) -> bool {
    let b: Vec<&str> = base.components().collect();
    let p: Vec<&str> = path.components().collect();
    p.len() >= b.len() && p[..b.len()] == b[..]
}

/// One directory a `.hlctrl.yaml` search still has to list. It holds a path,
/// never an open directory: the queue can hold thousands, a file descriptor
/// each would exhaust the helper's limit, and the search would silently
/// miss projects.
struct Pending {
    rel: RelPath,
    /// Levels still to search, counting this directory's children as one.
    levels: usize,
    /// The ignore list in force: relative paths beneath the root.
    ignore: Vec<RelPath>,
}

/// What one search may still spend: directory entries read, and files parsed
/// (every compose file read for its `name:`, every `.hlctrl.yaml`). Parsing
/// is the expensive part, and what is read is writable by whoever can write
/// the tree.
struct Budget {
    entries: usize,
    parses: usize,
    exhausted: bool,
}

impl Budget {
    fn new() -> Self {
        Self {
            entries: hlctrl::ENTRIES_MAX,
            parses: hlctrl::PARSES_MAX,
            exhausted: false,
        }
    }

    /// Charge one parse; `false` (and the search is reported as cut short)
    /// when none is left.
    fn parse(&mut self) -> bool {
        if self.parses == 0 {
            self.exhausted = true;
            return false;
        }
        self.parses -= 1;
        true
    }
}

/// Read the `.hlctrl.yaml` in `dir` (whose path beneath the root is `at`) and
/// queue the searches it asks for. `true` when the file applies, so its
/// `search` replaces the one inherited; a missing or bad file does not
/// ([`super::hlctrl`], "Nearest wins").
#[allow(clippy::too_many_arguments)]
fn apply_marker(
    root: &RootFd,
    top: &RelPath,
    at: &RelPath,
    dir: &OwnedFd,
    inherited: &[RelPath],
    queue: &mut VecDeque<Pending>,
    seen: &mut BTreeSet<String>,
    budget: &mut Budget,
    out: &mut Probe,
) -> bool {
    if !budget.parse() {
        return false;
    }
    let discover = match hlctrl::read(dir) {
        Marker::Absent => {
            // Nothing was parsed: give the charge back.
            budget.parses += 1;
            return false;
        }
        Marker::Bad(_) => {
            out.skipped.push(Skipped {
                root: root.name.clone(),
                name: format!("{at}/{}", hlctrl::FILE_NAME),
                reason: SkipReason::BadHlctrl,
            });
            return false;
        }
        Marker::Present(d) => d,
    };
    let mut ignore = inherited.to_vec();
    ignore.extend(
        discover
            .ignore
            .iter()
            .filter_map(|ig| at.join_rel(ig.as_str()).ok()),
    );
    for s in &discover.search {
        // A `path` is a plain way down: never through a hidden, built-in
        // ignored or `secrets` directory.
        if !s.path.components().all(searchable) {
            continue;
        }
        let Ok(start) = (if s.path.is_root() {
            Ok(at.clone())
        } else {
            at.join_rel(s.path.as_str())
        }) else {
            continue;
        };
        // `path` components count towards the cap, like every level.
        let used = start.depth().saturating_sub(top.depth());
        let levels = s.depth.min(hlctrl::DEPTH_MAX.saturating_sub(used));
        if levels == 0 || ignore.iter().any(|ig| at_or_beneath(&start, ig)) {
            continue;
        }
        // A `path` that does not exist (yet) is skipped without a report:
        // it is checked when the search reaches it.
        if seen.insert(start.as_str().to_string()) {
            out.searched.push(start.clone());
            queue.push_back(Pending {
                rel: start,
                levels,
                ignore: ignore.clone(),
            });
        }
    }
    true
}

/// The projects a `.hlctrl.yaml` search finds below the top-level directory
/// `top` (open as `top_dir`): breadth first, within [`Budget`], at most
/// [`hlctrl::DEPTH_MAX`] levels below `top`. A directory below the top level
/// is a project when it holds a compose file, and the search still goes on
/// into it (a project can hold projects).
fn search_below(
    root: &RootFd,
    top: &RelPath,
    top_dir: &OwnedFd,
    lock: &LockName,
    found: &mut Vec<Project>,
    out: &mut Probe,
) {
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    let mut budget = Budget::new();
    apply_marker(
        root,
        top,
        top,
        top_dir,
        &[],
        &mut queue,
        &mut seen,
        &mut budget,
        out,
    );
    let mut truncated = false;
    'search: while let Some(p) = queue.pop_front() {
        let Ok(dir) = open_beneath(root.fd.as_fd(), p.rel.as_str(), DIR_RDONLY, "search path")
        else {
            continue;
        };
        let entries = match read_entries(dir.as_fd(), budget.entries) {
            Ok(e) => e,
            Err(_) => continue,
        };
        budget.entries -= entries.entries.len().min(budget.entries);
        if entries.more || budget.entries == 0 {
            truncated = true;
        }
        for e in entries.entries {
            if e.file_type != rustix::fs::FileType::Directory {
                continue;
            }
            let Ok(name) = e.name else { continue };
            if !searchable(&name) {
                continue;
            }
            let Ok(child_rel) = p.rel.join(&name) else {
                continue;
            };
            if p.ignore.iter().any(|ig| at_or_beneath(&child_rel, ig)) {
                continue;
            }
            let Ok(child) = open_beneath(dir.as_fd(), &name, DIR_RDONLY, "project directory")
            else {
                continue;
            };
            if let Some(files) = default_compose_files(&child)
                && budget.parse()
                && let Some(project) = declared_name(&child, &files, hlctrl::NESTED_NAME_FILE_MAX)
                    .or_else(|| project_name_of_dir(&name))
                && let Ok(abs_dir) = root.abs(&child_rel)
            {
                found.push(Project {
                    name: project,
                    root: root.name.clone(),
                    dir_name: lock.clone(),
                    rel: child_rel.clone(),
                    abs_dir,
                    files,
                    from: ProjectSource::Probe,
                    live: false,
                });
            }
            let overridden = apply_marker(
                root,
                top,
                &child_rel,
                &child,
                &p.ignore,
                &mut queue,
                &mut seen,
                &mut budget,
                out,
            );
            let used = child_rel.depth().saturating_sub(top.depth());
            if !overridden
                && p.levels > 1
                && used < hlctrl::DEPTH_MAX
                && seen.insert(child_rel.as_str().to_string())
            {
                queue.push_back(Pending {
                    rel: child_rel,
                    levels: p.levels - 1,
                    ignore: p.ignore.clone(),
                });
            }
            if budget.exhausted {
                truncated = true;
                break 'search;
            }
        }
        if truncated {
            break;
        }
    }
    if truncated || budget.exhausted {
        out.skipped.push(Skipped {
            root: root.name.clone(),
            name: top.as_str().to_string(),
            reason: SkipReason::ScanLimit,
        });
    }
}

/// Every probed project under `root`, and every directory skipped.
pub(crate) fn probe(root: &RootFd) -> Result<Probe, HelperError> {
    let rd = crate::fsops::fixed::reopen(&root.fd, OFlags::RDONLY | OFlags::DIRECTORY)
        .map_err(|e| crate::ops::helper_error(e, &root.path.to_string()))?;
    let entries = read_entries(rd.as_fd(), ROOT_ENTRIES_MAX)
        .map_err(|e| crate::ops::helper_error(e, &root.path.to_string()))?;
    let mut out = Probe::default();
    let skip = |out: &mut Probe, name: String, reason| {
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
                    &mut out,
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
                skip(&mut out, name, r);
                continue;
            }
        };
        if is_link {
            skip(&mut out, name, SkipReason::Unopenable);
            continue;
        }
        let Some(dir) = open_dir(root, &name) else {
            if !unknown {
                skip(&mut out, name, SkipReason::Unopenable);
            }
            continue;
        };
        // A directory with no compose file is a project with no files yet,
        // not a non-project: it is where the project's first file goes.
        let files = default_compose_files(&dir).unwrap_or_default();
        let Ok(abs_dir) = NormPath::parse(&format!("{}/{name}", root.path)) else {
            skip(&mut out, name, SkipReason::BadName);
            continue;
        };
        // docker compose names the project after the file's top-level `name:`
        // when it has one, before the directory (`/x/arr` holding `name:
        // arr-test` is `arr-test`, so it does not contest `arr`).
        let project = declared_name(&dir, &files, NAME_FILE_MAX).unwrap_or(project);
        let Ok(rel) = RelPath::from_component(&name) else {
            skip(&mut out, name, SkipReason::BadName);
            continue;
        };
        // A `.hlctrl.yaml` here may point at projects further down.
        search_below(root, &rel, &dir, &lock, &mut found, &mut out);
        found.push(Project {
            dir_name: lock,
            name: project,
            root: root.name.clone(),
            rel,
            abs_dir,
            files,
            from: ProjectSource::Probe,
            live: false,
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

/// Why a container's labels name no project. Reported in a `not_found` for
/// the label's project name ([`locate_all`]), never silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LabelReject {
    /// `working_dir` is missing or not a normal absolute path.
    BadWorkingDir,
    /// `working_dir` is not beneath any `projects = true` root.
    OutsideRoots,
    /// A component below the top-level directory is hidden, built-in
    /// ignored or `secrets`.
    Unsearchable,
    /// The top-level directory's name is not a valid lock name.
    BadName,
    /// The directory could not be opened (missing, a symlink on the way, or
    /// not a directory).
    Unopenable,
    /// No `config_files` label, and the directory holds no default compose file.
    NoComposeFile,
    /// A `config_files` entry is outside the directory, not a `.yml`/`.yaml`
    /// name, `.env`-named, or not a regular file reached without a symlink.
    BadConfigFile,
}

impl LabelReject {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadWorkingDir => "bad_working_dir",
            Self::OutsideRoots => "outside_projects_roots",
            Self::Unsearchable => "hidden_ignored_or_secrets_component",
            Self::BadName => "bad_name",
            Self::Unopenable => "unopenable",
            Self::NoComposeFile => "no_compose_file",
            Self::BadConfigFile => "bad_config_file",
        }
    }
}

/// A container label for a valid project name that named no project, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedLabel {
    pub project: ProjectName,
    /// The label's `working_dir`, as docker reports it.
    pub working_dir: String,
    pub reason: LabelReject,
    /// The `config_files` entry that failed, for [`LabelReject::BadConfigFile`].
    pub file: Option<String>,
}

/// The project a container's labels describe, or why they name none. `None`
/// when the row carries no valid project label at all (not a compose project).
fn from_labels(
    roots: &Roots,
    row: &crate::proto::docker_ops::ContainerRow,
) -> Option<Result<Project, RejectedLabel>> {
    let name = ProjectName::parse(row.project.as_deref()?).ok()?;
    let working_dir = row.working_dir.clone().unwrap_or_default();
    let reject = |reason, file: Option<&str>| RejectedLabel {
        project: name.clone(),
        working_dir: working_dir.clone(),
        reason,
        file: file.map(str::to_string),
    };
    let Some(wd) = row
        .working_dir
        .as_deref()
        .and_then(|w| NormPath::parse(w).ok())
    else {
        return Some(Err(reject(LabelReject::BadWorkingDir, None)));
    };
    // Any depth beneath a projects root: a container's own working directory
    // is the one fact docker holds about where its project lives.
    let Some(root) = roots
        .iter()
        .filter(|r| r.projects)
        .find(|r| wd.depth() > r.path.depth() && crate::policy::is_at_or_beneath(&wd, &r.path))
    else {
        return Some(Err(reject(LabelReject::OutsideRoots, None)));
    };
    let Ok(rel) = RelPath::parse(&wd.components()[root.path.depth()..].join("/")) else {
        return Some(Err(reject(LabelReject::BadWorkingDir, None)));
    };
    // Below the top-level directory, never a hidden, built-in ignored or
    // `secrets` directory: a label is no way to name one a search skips.
    if !rel.components().skip(1).all(searchable) {
        return Some(Err(reject(LabelReject::Unsearchable, None)));
    }
    let Ok(lock) = LockName::parse(rel.first()) else {
        return Some(Err(reject(LabelReject::BadName, None)));
    };
    let Some(dir) = open_dir(root, rel.as_str()) else {
        return Some(Err(reject(LabelReject::Unopenable, None)));
    };
    let files = match &row.config_files {
        None => match default_compose_files(&dir) {
            Some(f) => f,
            None => return Some(Err(reject(LabelReject::NoComposeFile, None))),
        },
        Some(list) => {
            let mut files = Vec::new();
            for f in list {
                let bad = || Some(Err(reject(LabelReject::BadConfigFile, Some(f))));
                let Ok(abs) = NormPath::parse(f) else {
                    return bad();
                };
                if abs.depth() <= wd.depth() || !crate::policy::is_at_or_beneath(&abs, &wd) {
                    return bad();
                }
                let Ok(rel) = RelPath::parse(&abs.components()[wd.depth()..].join("/")) else {
                    return bad();
                };
                if !label_file_ok(&rel) || kind_at(&dir, rel.as_str()) != Some(Kind::File) {
                    return bad();
                }
                files.push(rel);
            }
            files
        }
    };
    Some(Ok(Project {
        name,
        root: root.name.clone(),
        dir_name: lock,
        rel,
        abs_dir: wd,
        files,
        from: ProjectSource::Label,
        live: false,
    }))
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
    /// Labels of a valid project name that named no project, and why.
    pub rejected: Vec<RejectedLabel>,
    /// The projects roots probed.
    pub probed_roots: Vec<RootName>,
    /// Where a `.hlctrl.yaml` search started (`<root>/<rel>`).
    pub searched: Vec<String>,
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
    let mut probed_roots = Vec::new();
    let mut searched = Vec::new();
    for root in roots
        .iter()
        .filter(|r| r.projects && only.is_none_or(|o| o == &r.name))
    {
        let found = probe(root)?;
        probed_roots.push(root.name.clone());
        skipped.extend(found.skipped);
        searched.extend(found.searched.iter().map(|s| format!("{}/{s}", root.name)));
        for p in found.projects {
            by_key.insert(
                (p.name.clone(), p.root.clone(), p.rel.as_str().to_string()),
                p,
            );
        }
    }
    let mut label_error = None;
    let mut conflicts = Vec::new();
    let mut rejected = Vec::new();
    match docker::ps(programs, None, true) {
        Ok(rows) => {
            let mut claims: BTreeMap<(ProjectName, RootName, String), Vec<Claim>> = BTreeMap::new();
            for row in rows {
                let p = match from_labels(roots, &row.row) {
                    None => continue,
                    Some(Err(r)) => {
                        rejected.push(r);
                        continue;
                    }
                    Some(Ok(p)) => p,
                };
                if only.is_none_or(|o| o == &p.root) {
                    claims
                        .entry((p.name.clone(), p.root.clone(), p.rel.as_str().to_string()))
                        .or_default()
                        .push(Claim {
                            running: row.row.state == "running",
                            created: row.created,
                            project: p,
                        });
                }
            }
            for (key, list) in claims {
                let live = list.iter().any(|c| c.running);
                match choose(list) {
                    Some(mut p) => {
                        p.live = live;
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
        rejected,
        probed_roots,
        searched,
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
    locate_all(roots, programs, name).map(|(p, _)| p)
}

/// [`locate`], and every project the enumeration found (the bind check needs
/// the other projects' `secrets/` directories).
///
/// # Errors
///
/// As [`locate`].
pub fn locate_all(
    roots: &Roots,
    programs: &Programs,
    name: &ProjectName,
) -> Result<(Project, Vec<Project>), HelperError> {
    let e = enumerate(roots, programs, None)?;
    if e.conflicts.contains(name) {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!("project {name:?}'s running containers disagree on its compose files"),
        )
        .with("reason", "config_files_disagree"));
    }
    let all = e.projects;
    let mut found: Vec<Project> = all.iter().filter(|p| &p.name == name).cloned().collect();
    // A directory with no compose file yet does not contest a name with the
    // one directory that has files (`Nextcloud` beside an empty `nextcloud`).
    if found.len() > 1 && found.iter().filter(|p| !p.files.is_empty()).count() == 1 {
        found.retain(|p| !p.files.is_empty());
    }
    // A project a RUNNING container says lives somewhere outranks a compose
    // file that merely sits somewhere under the same name (a copy, a
    // template). A stopped container's label does not: it may be a leftover
    // of a copy run by hand, and silently preferring it would aim a mutation
    // at the wrong directory.
    if found.iter().any(|p| p.live) && found.iter().any(|p| !p.live) {
        found.retain(|p| p.live);
    }
    match found.len() {
        0 => Err(match e.label_error {
            Some(err) => err,
            None => not_found(name, &e.probed_roots, &e.searched, &e.rejected),
        }),
        1 => Ok((found.remove(0), all)),
        _ => {
            let dirs = found
                .iter()
                .map(|p| format!("{}/{}", p.root, p.rel))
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

/// The ancestor projects of `own`: every project of `all` in the same root
/// and the same top-level directory (its lock unit, [`Project::dir_name`])
/// whose directory is a strict ancestor of `own`'s (the top-level directory
/// itself when it is a project), each directory once. A sibling, a nested
/// sub-project and another top-level project are none of them.
///
/// The one definition of the `secrets/` directories a project may deliver
/// from besides its own: the bind check admits a delivery (`env_file`,
/// `secrets:`, `configs:`) from the `secrets/` directly in any of these
/// directories, and the project's scrub set reads exactly those directories
/// and its own, strictly (`ops::scrub`, through
/// [`crate::ops::project::ProjectResolver::resolve_ancestors`]).
pub fn ancestors<'a>(own: &Project, all: &'a [Project]) -> Vec<&'a Project> {
    let own_rel: Vec<&str> = own.rel.components().collect();
    let mut seen = BTreeSet::new();
    all.iter()
        .filter(|p| p.root == own.root && p.dir_name == own.dir_name)
        .filter(|p| {
            let rel: Vec<&str> = p.rel.components().collect();
            rel.len() < own_rel.len() && own_rel.starts_with(&rel)
        })
        .filter(|p| seen.insert(p.rel.as_str().to_string()))
        .collect()
}

/// The most `.hlctrl.yaml` search starts a `not_found` names.
const SEARCHED_SHOWN: usize = 20;

/// The most rejected labels a `not_found` names.
const REJECTED_SHOWN: usize = 10;

/// The longest label value (`working_dir`, a `config_files` entry) a
/// `not_found` echoes, in characters.
const LABEL_VALUE_SHOWN: usize = 256;

/// A container label value as a `not_found` echoes it: anyone who can create
/// a container sets it, so every control character and every invisible
/// format or separator character ([`is_invisible`]: bidi overrides,
/// zero-width characters, line and paragraph separators) is escaped, and the
/// escaped text is then cut to at most [`LABEL_VALUE_SHOWN`] characters
/// (marked with a trailing `...`), never inside one character's escape.
fn shown_label_value(v: &str) -> String {
    let mut out = String::new();
    let mut len = 0usize;
    for c in v.chars() {
        let piece: String = if c.is_control() {
            c.escape_default().collect()
        } else if is_invisible(c) {
            c.escape_unicode().collect()
        } else {
            c.to_string()
        };
        let n = piece.chars().count();
        if len + n > LABEL_VALUE_SHOWN {
            out.push_str("...");
            return out;
        }
        out.push_str(&piece);
        len += n;
    }
    out
}

/// A character of Unicode general category `Cf` (format: bidi controls,
/// zero-width characters, the BOM, tag characters ...), `Zl` or `Zp`: it
/// renders as nothing, or reorders or breaks the text around it.
///
/// `std` has no general-category API, so the ranges are kept here; the test
/// `is_invisible_matches_unicode_cf_zl_zp` compares every code point with
/// the `regex` crate's `\p{Cf}`, `\p{Zl}` and `\p{Zp}` tables and fails when
/// a Unicode update adds or moves one.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// The `not_found` for `name`: what was probed, and the container labels for
/// `name` that were rejected and why (each distinct one once, at most
/// [`REJECTED_SHOWN`], values bounded by [`shown_label_value`]), in the
/// message and as structured data (`probed_roots`, `searched`,
/// `rejected_labels`, `rejected_labels_more`).
fn not_found(
    name: &ProjectName,
    probed_roots: &[RootName],
    searched: &[String],
    rejected: &[RejectedLabel],
) -> HelperError {
    let roots = probed_roots
        .iter()
        .map(RootName::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let mut msg = format!(
        "project {name:?} does not exist: probed the top-level directories of projects roots [{roots}]"
    );
    if searched.is_empty() {
        msg.push_str(&format!(
            "; no {} asked for a search below a top-level directory",
            hlctrl::FILE_NAME
        ));
    } else {
        let shown = searched
            .iter()
            .take(SEARCHED_SHOWN)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let more = searched.len().saturating_sub(SEARCHED_SHOWN);
        msg.push_str(&format!(
            "; searched below a top-level directory only where a {} asks: [{shown}{}]",
            hlctrl::FILE_NAME,
            if more > 0 {
                format!(", and {more} more")
            } else {
                String::new()
            }
        ));
    }
    // One entry per distinct label: every container of a project carries
    // the same one.
    // `seen` holds every distinct entry, shown or not, so `more` counts the
    // distinct ones beyond the first `REJECTED_SHOWN`.
    let mut mine: Vec<(String, LabelReject, Option<String>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut more = 0usize;
    for r in rejected.iter().filter(|r| &r.project == name) {
        let entry = (
            shown_label_value(&r.working_dir),
            r.reason,
            r.file.as_deref().map(shown_label_value),
        );
        if !seen.insert(entry.clone()) {
            continue;
        }
        if mine.len() == REJECTED_SHOWN {
            more += 1;
        } else {
            mine.push(entry);
        }
    }
    if mine.is_empty() {
        msg.push_str("; no container carries its compose project label");
    } else {
        let why = mine
            .iter()
            .map(|(wd, reason, file)| match file {
                Some(f) => format!("{wd} ({}: {f})", reason.as_str()),
                None => format!("{wd} ({})", reason.as_str()),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let more_text = if more > 0 {
            format!(", and {more} more")
        } else {
            String::new()
        };
        msg.push_str(&format!(
            "; its containers' labels were rejected: working_dir {why}{more_text}"
        ));
    }
    let labels: Vec<serde_json::Value> = mine
        .iter()
        .map(|(wd, reason, file)| {
            serde_json::json!({
                "working_dir": wd,
                "reason": reason.as_str(),
                "file": file,
            })
        })
        .collect();
    HelperError::new(ErrorKind::NotFound, msg)
        .with("target", name.as_str())
        .with(
            "probed_roots",
            probed_roots
                .iter()
                .map(|r| serde_json::Value::from(r.as_str()))
                .collect::<Vec<_>>(),
        )
        .with(
            "searched",
            searched
                .iter()
                .take(SEARCHED_SHOWN)
                .map(|s| serde_json::Value::from(s.as_str()))
                .collect::<Vec<_>>(),
        )
        .with("rejected_labels", labels)
        .with("rejected_labels_more", more)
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

    fn resolve_ancestors(
        &self,
        roots: &Roots,
        name: &ProjectName,
    ) -> Result<(PathRef, Vec<RelPath>), HelperError> {
        let (own, all) = locate_all(roots, &self.programs, name)?;
        let found = ancestors(&own, &all)
            .into_iter()
            .map(|p| p.rel.clone())
            .collect();
        Ok((own.dir_ref(), found))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hand-kept table agrees with Unicode's `Cf`, `Zl` and `Zp` on every
    /// code point, as the `regex` crate's tables define them.
    #[test]
    fn is_invisible_matches_unicode_cf_zl_zp() {
        let re = regex::Regex::new(r"^[\p{Cf}\p{Zl}\p{Zp}]$").unwrap();
        let mut buf = [0u8; 4];
        let wrong: Vec<String> = (0..=u32::from(char::MAX))
            .filter_map(char::from_u32)
            .filter(|&c| is_invisible(c) != re.is_match(c.encode_utf8(&mut buf)))
            .map(|c| format!("U+{:04X} (table {})", u32::from(c), is_invisible(c)))
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
    }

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
            rel: RelPath::parse("web").unwrap(),
            abs_dir: NormPath::parse("/apps/web").unwrap(),
            files: files.iter().map(|f| RelPath::parse(f).unwrap()).collect(),
            from: ProjectSource::Label,
            live: false,
        }
    }

    fn project_at(root: &str, rel: &str) -> Project {
        let name = rel.rsplit('/').next().unwrap();
        Project {
            name: ProjectName::parse(name).unwrap(),
            root: RootName::parse(root).unwrap(),
            dir_name: LockName::parse(rel.split('/').next().unwrap()).unwrap(),
            rel: RelPath::parse(rel).unwrap(),
            abs_dir: NormPath::parse(&format!("/{root}/{rel}")).unwrap(),
            files: vec![RelPath::parse("compose.yml").unwrap()],
            from: ProjectSource::Probe,
            live: false,
        }
    }

    /// A project's ancestors are the known projects whose directory is a
    /// strict ancestor of its own, beneath the same root and top-level
    /// directory, the top-level project included: never itself, a sibling,
    /// a sub-project, a project that only shares a name prefix, another
    /// top-level project or the same path in another root.
    #[test]
    fn ancestors_are_the_projects_strictly_above_in_the_same_top_level_directory() {
        let all = vec![
            project_at("apps", "grp"),
            project_at("apps", "grp/mid"),
            project_at("apps", "grp/mid/leaf"),
            project_at("apps", "grp/mid/leaf2"),
            project_at("apps", "grp/mid/leaf/deeper"),
            project_at("apps", "grp/midx"),
            project_at("apps", "grp/other"),
            project_at("apps", "web"),
            project_at("data", "grp"),
            // A second claim of the same directory counts once.
            project_at("apps", "grp"),
        ];
        let rels = |own: &str| -> Vec<String> {
            ancestors(&project_at("apps", own), &all)
                .into_iter()
                .map(|p| p.rel.as_str().to_string())
                .collect()
        };
        assert_eq!(rels("grp/mid/leaf"), ["grp", "grp/mid"]);
        assert_eq!(rels("grp/mid"), ["grp"]);
        assert_eq!(rels("grp/midx"), ["grp"]);
        assert!(rels("grp").is_empty());
        assert!(rels("web").is_empty());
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

    /// A `not_found` echoes each distinct rejected label once, at most
    /// `REJECTED_SHOWN` of them, every value cut short and its control
    /// characters escaped: a label is whatever a container's creator wrote.
    #[test]
    fn not_found_bounds_dedupes_and_escapes_rejected_labels() {
        let name = ProjectName::parse("web").unwrap();
        let label = |wd: String, file: Option<&str>| RejectedLabel {
            project: name.clone(),
            working_dir: wd,
            reason: LabelReject::BadConfigFile,
            file: file.map(str::to_string),
        };
        let long = format!("/x/{}", "a".repeat(5000));
        let mut rejected = vec![
            label("/srv/web".into(), Some("/etc/passwd")),
            label("/srv/web".into(), Some("/etc/passwd")),
            label("/srv/web".into(), Some("/etc/passwd")),
            label("/srv/a\nIGNORE PREVIOUS\u{1b}[2J".into(), None),
            label(long.clone(), Some(&long)),
        ];
        for i in 0..20 {
            rejected.push(label(format!("/srv/n{i}"), None));
        }
        // Duplicates of entries past the shown ten count once.
        rejected.push(label("/srv/n19".into(), None));
        rejected.push(label("/srv/n19".into(), None));
        let e = not_found(&name, &[], &[], &rejected);
        let labels = e.data["rejected_labels"].as_array().unwrap();
        assert_eq!(labels.len(), REJECTED_SHOWN);
        assert_eq!(e.data["rejected_labels_more"], 13);
        assert_eq!(labels[0]["working_dir"], "/srv/web");
        assert_eq!(
            labels[1]["working_dir"],
            "/srv/a\\nIGNORE PREVIOUS\\u{1b}[2J"
        );
        let wd = labels[2]["working_dir"].as_str().unwrap();
        assert_eq!(wd.chars().count(), LABEL_VALUE_SHOWN + 3);
        assert!(wd.ends_with("..."));
        assert_eq!(labels[2]["file"], wd);
        assert!(!e.message.chars().any(char::is_control), "{}", e.message);
        assert!(e.message.len() < 4 * 1024, "{}", e.message.len());
        assert!(e.message.ends_with(", and 13 more"), "{}", e.message);
    }

    /// Invisible format and separator characters are escaped like control
    /// characters, and the bound applies to the escaped text, never cutting
    /// one character's escape.
    #[test]
    fn shown_label_value_escapes_invisible_characters_before_bounding() {
        assert_eq!(
            shown_label_value("/srv/\u{202E}x\u{200B}y\u{2028}z\u{FEFF}"),
            "/srv/\\u{202e}x\\u{200b}y\\u{2028}z\\u{feff}"
        );
        assert_eq!(shown_label_value("/srv/caf\u{e9}"), "/srv/caf\u{e9}");
        // Each escape is 6 characters; the escaped text is what is bounded.
        let shown = shown_label_value(&"\u{1b}".repeat(LABEL_VALUE_SHOWN));
        assert!(shown.ends_with("..."), "{shown}");
        assert!(shown.chars().count() <= LABEL_VALUE_SHOWN + 3, "{shown}");
        let body = shown.strip_suffix("...").unwrap();
        assert_eq!(body.len() % "\\u{1b}".len(), 0, "{shown}");
        assert!(body.split("\\u{1b}").all(str::is_empty), "{shown}");
        // A value exactly at the bound is shown whole.
        let exact = "a".repeat(LABEL_VALUE_SHOWN);
        assert_eq!(shown_label_value(&exact), exact);
    }
}

/// Characterization of how `declared_name` reads a compose file's YAML
/// (issue #347): pinned before the YAML library is replaced.
#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
mod yaml_characterization {
    use super::*;

    /// The name declared by `bodies`, one compose file each, in order.
    fn declared(bodies: &[&[u8]]) -> Option<String> {
        let dir = tempfile::tempdir().unwrap();
        let mut files = Vec::new();
        for (i, body) in bodies.iter().enumerate() {
            let name = format!("c{i}.yaml");
            std::fs::write(dir.path().join(&name), body).unwrap();
            files.push(RelPath::parse(&name).unwrap());
        }
        let fd = rustix::fs::open(
            dir.path(),
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        declared_name(&fd, &files, 1 << 20).map(|p| p.as_str().to_string())
    }

    fn one(body: &str) -> Option<String> {
        declared(&[body.as_bytes()])
    }

    #[test]
    fn a_plain_or_quoted_string_name_is_declared() {
        assert_eq!(one("name: foo\n").as_deref(), Some("foo"));
        assert_eq!(one("name: \"foo\"\n").as_deref(), Some("foo"));
        assert_eq!(one("name: 'foo'\n").as_deref(), Some("foo"));
        assert_eq!(one("{name: foo}\n").as_deref(), Some("foo"));
        assert_eq!(one("name: \"123\"\n").as_deref(), Some("123"));
        assert_eq!(one("services: {}\nname: foo\n").as_deref(), Some("foo"));
    }

    #[test]
    fn compose_tags_on_the_name_are_read_through() {
        assert_eq!(one("name: !reset foo\n").as_deref(), Some("foo"));
        assert_eq!(one("name: !override foo\n").as_deref(), Some("foo"));
        assert_eq!(one("name: !!str foo\n").as_deref(), Some("foo"));
        // characterized: an unknown tag on the value is read through here
        // (raw_refs refuses the same tag)
        assert_eq!(one("name: !foo foo\n").as_deref(), Some("foo"));
        // characterized: a tag on the document root does not hide the name
        assert_eq!(one("!foo\nname: foo\n").as_deref(), Some("foo"));
    }

    #[test]
    fn a_name_that_is_not_a_string_or_not_a_valid_name_is_not_declared() {
        // characterized: an unquoted number is an integer, not a string
        assert_eq!(one("name: 123\n"), None);
        assert_eq!(one("name: true\n"), None);
        assert_eq!(one("name: ~\n"), None);
        assert_eq!(one("name:\n"), None);
        assert_eq!(one("name: {a: b}\n"), None);
        assert_eq!(one("name: [foo]\n"), None);
        // an uppercase name is not a valid project name; one with `$` interpolates
        assert_eq!(one("name: Foo\n"), None);
        assert_eq!(one("name: foo bar\n"), None);
        assert_eq!(one("name: ${X}\n"), None);
        // a block scalar keeps its trailing newline, which is not a valid name
        assert_eq!(one("name: |\n  foo\n"), None);
    }

    #[test]
    fn only_the_top_level_name_counts() {
        assert_eq!(one("services:\n  name: foo\n"), None);
        assert_eq!(one("- name: foo\n"), None);
        assert_eq!(one(""), None);
        assert_eq!(one("# only a comment\n"), None);
        assert_eq!(one("~\n"), None);
    }

    #[test]
    fn a_file_that_does_not_parse_declares_nothing() {
        assert_eq!(one("name: [\n"), None);
        assert_eq!(declared(&[b"name: fo\xffo\n"]), None);
        // a duplicate key anywhere fails the parse
        assert_eq!(one("name: a\nname: b\n"), None);
        assert_eq!(one("x: 1\nx: 2\nname: foo\n"), None);
        // characterized: more than one document fails the parse
        assert_eq!(one("name: a\n---\nname: b\n"), None);
    }

    #[test]
    fn anchors_and_a_byte_order_mark_are_parsed() {
        assert_eq!(one("name: &n foo\nx: *n\n").as_deref(), Some("foo"));
        assert_eq!(
            declared(&[b"\xef\xbb\xbfname: foo\n"]).as_deref(),
            Some("foo")
        );
    }

    #[test]
    fn a_merge_key_does_not_supply_the_name() {
        // characterized: `<<` is not applied, so a merged `name` is not seen
        assert_eq!(one("<<: {name: foo}\n"), None);
        assert_eq!(one("x: &a {name: foo}\n<<: *a\n"), None);
    }

    #[test]
    fn the_last_file_with_a_usable_name_wins() {
        assert_eq!(
            declared(&[b"name: first\n", b"name: second\n"]).as_deref(),
            Some("second")
        );
        // a later file without a usable name, or that does not parse, keeps the earlier
        assert_eq!(
            declared(&[b"name: first\n", b"services: {}\n"]).as_deref(),
            Some("first")
        );
        assert_eq!(
            declared(&[b"name: first\n", b"name: [\n"]).as_deref(),
            Some("first")
        );
        assert_eq!(
            declared(&[b"name: first\n", b"name: ${X}\n"]).as_deref(),
            Some("first")
        );
    }
}
