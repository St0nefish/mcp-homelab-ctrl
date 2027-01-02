//! The one secret scrub over every tool output (§8.2), and `secret.scrub`
//! (§11.5).
//!
//! **The rule:** no op returns a secret value, for any role. The values a
//! call scrubs are built here, in one place, from what the helper knows is
//! secret:
//!
//! - the content of every file under a project's `secrets/` trees, and under
//!   those of its ancestor projects (a known project whose directory is a
//!   strict ancestor of its own beneath the same top-level directory,
//!   [`crate::compose::project::ancestors`]: the bind check admits a delivery
//!   from their `secrets/`, so they are the project's own set too) (whole, per
//!   line, and the value after `=` of a `*.env` line:
//!   `secret::secret_candidates`);
//! - the value of every assignment in a `secrets/` file that parses as
//!   dotenv, as compose reads it (`crate::env::assignment_values`): what
//!   compose interpolates from `secrets/.env`, an `include` `env_file` or a
//!   service's `env_file` held there;
//! - for an op on one container, its own values of the env names those files
//!   assign (and, for `docker.exec`, the names the controller adds);
//! - each value's JSON-escaped forms ([`encoded_variants`]), so a value a
//!   report or the baseline store holds inside a JSON text
//!   (`crate::proto::digest::canonical_json`) is matched too.
//!
//! An op on a project uses that project's set ([`Secrets::for_project`]),
//! with the foreign env files compose reads: in full for the admin
//! ([`Secrets::compose_read`]), what the project's containers hold of them
//! for a tenant ([`Secrets::compose_delivered`]); an
//! op on a container, its compose project's ([`Secrets::delivered`] adds
//! what the container gets from another directory's `secrets/`), or the
//! node-wide set when it has none; a `file.read`, the set of the project
//! directories the path lies in ([`Secrets::path`]), or the node-wide set
//! outside every project. A project outside every projects root has no
//! `secrets/` of its own: the admin gets the node-wide set for it, a tenant
//! is refused (`tenant_scope`). The node-wide set ([`Secrets::node`]) is
//! every probed project's, at most [`SCRUB_VALUES_MAX`] bytes, and is the
//! admin's only.
//!
//! A project's own set is strict: when it cannot be established (an entry
//! directly in a `secrets` directory of it or of an ancestor project
//! unreadable, the byte cap passed by all of them together) the op
//! does not answer with output it could not scrub. The node-wide set and
//! the values delivered from beyond the project are lenient: a project or
//! an entry that cannot be read is skipped with a logged warning, and the
//! result says `scrub_incomplete` ([`Secrets::incomplete`]).
//!
//! `file.read` scrubs with the set's file-read view
//! ([`crate::exec::scrub::kept_for_file_read`]); every other output with the
//! whole set. The scrub is an exact, byte-level match: output a program
//! re-encodes (base64, hex, split, reversed) is not recognized, and a value
//! that is no longer in a file (rotated, deleted) is no longer scrubbed, so
//! log history can return it. It narrows what a careless read returns; the
//! guarantee is that no op has a read path for a value at all.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::caller::Caller;
use super::secret::{
    NonUtf8, SecretScan, read_dir_names, scan_dir_secrets, scan_project_secrets, scan_secret_entry,
};
use super::{Checked, Runtime, helper_error};
use crate::exec::scrub::{
    SCRUB_MIN_LEN, SCRUB_VALUES_MAX, SecretSet, encoded_variants, kept_for_file_read,
};
use crate::floor::SECRETS_DIR;
use crate::fsops::resolve::{RootFd, open_path};
use crate::fsops::stat::kind_of;
use crate::path::NormPath;
use crate::proto::docker_ops::{EnvVar, HostPathKind};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::fs_ops::{
    SECRET_SCRUB_BYTES_MAX, SECRET_SCRUB_LINES_MAX, SecretScrub, SecretScrubParams,
    SecretScrubResult,
};
use crate::proto::types::{Kind, ProjectName, RelPath};
use crate::server::Dispatcher;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<SecretScrub, _>(move |_ctx, p| scrub_op(&r, &Caller::of(&p.role), p));
}

/// The values one call scrubs, the env names its `secrets/` files assign
/// (`None` when they could not all be read), and why the values are
/// incomplete, if they are.
#[derive(Debug, Default)]
pub(super) struct Secrets {
    values: Vec<Vec<u8>>,
    pub names: Option<BTreeSet<String>>,
    /// The first entry or project a lenient part skipped (the node-wide set,
    /// values delivered from beyond the project): the values are incomplete.
    /// `None`: complete.
    pub incomplete: Option<HelperError>,
}

/// The k3s application a file at `abs` belongs to: the manifests directory
/// and the directory in it.
fn application<'a>(rt: &'a Runtime, abs: &NormPath) -> Option<(&'a NormPath, String)> {
    let dir = rt.policy.kubernetes()?.manifests();
    let abs = abs.to_string();
    let (app, _) = abs
        .strip_prefix(&dir.to_string())?
        .strip_prefix('/')?
        .split_once('/')?;
    Some((dir, app.to_string()))
}

/// Whether `rel` is a directory, or cannot be looked at (the scan then says
/// why).
fn is_dir(root: &RootFd, rel: &RelPath) -> bool {
    open_path(root, rel).map_or(true, |(_, st)| kind_of(st.st_mode) == Kind::Dir)
}

/// Log that `what` was left out of a scrub set, and why.
fn warn_skipped(what: &str, e: &HelperError) {
    eprintln!("hlctrl-priv: warning: secret scrub: skipping {what} ({e})");
}

impl Secrets {
    /// Nothing to scrub, and no names.
    pub fn empty() -> Self {
        Self {
            values: Vec::new(),
            names: Some(BTreeSet::new()),
            incomplete: None,
        }
    }

    fn from_scan(scan: SecretScan) -> Result<Self, HelperError> {
        if let Some(e) = scan.values_error {
            return Err(e);
        }
        Ok(Self {
            values: scan.values,
            names: scan.names,
            incomplete: None,
        })
    }

    /// `scan` kept whatever it holds: an entry it could not read is logged
    /// and makes the values incomplete. A directory gone holds nothing.
    fn lenient(scan: Result<SecretScan, HelperError>, what: &str) -> Self {
        match scan {
            Ok(scan) => {
                if let Some(e) = &scan.values_error {
                    warn_skipped(what, e);
                }
                Self {
                    values: scan.values,
                    names: scan.names,
                    incomplete: scan.values_error,
                }
            }
            Err(e) if e.kind == ErrorKind::NotFound => Self::empty(),
            Err(e) => Self::skipped(what, e),
        }
    }

    /// Nothing, incomplete because `what` could not be read.
    fn skipped(what: &str, e: HelperError) -> Self {
        warn_skipped(what, &e);
        Self {
            values: Vec::new(),
            names: None,
            incomplete: Some(e),
        }
    }

    fn merge(&mut self, other: Self) {
        self.values.extend(other.values);
        match (&mut self.names, other.names) {
            (Some(a), Some(b)) => a.extend(b),
            (names, _) => *names = None,
        }
        if self.incomplete.is_none() {
            self.incomplete = other.incomplete;
        }
    }

    /// [`Self::merge`] of a lenient part, unless that would take the values
    /// past [`SCRUB_VALUES_MAX`] ([`Self::merge_capped`]).
    pub fn merge_lenient(&mut self, other: Self) {
        self.merge_capped(other, "values delivered from beyond the project");
    }

    /// [`Self::merge`], unless that would take the values past
    /// [`SCRUB_VALUES_MAX`]: then `other` is left out, logged, and the
    /// values are incomplete.
    fn merge_capped(&mut self, other: Self, what: &str) {
        let total = self.bytes().saturating_add(other.bytes());
        if total > SCRUB_VALUES_MAX {
            let e = HelperError::limit_exceeded(
                "secret scrub value bytes",
                SCRUB_VALUES_MAX as u64,
                total as u64,
            );
            warn_skipped(what, &e);
            self.names = None;
            if self.incomplete.is_none() {
                self.incomplete = Some(e);
            }
            return;
        }
        self.merge(other);
    }

    /// Bytes of the values that count against [`SCRUB_VALUES_MAX`].
    fn bytes(&self) -> usize {
        self.values
            .iter()
            .filter(|v| v.len() >= SCRUB_MIN_LEN)
            .map(Vec::len)
            .sum()
    }

    /// Whether some part was skipped ([`Self::incomplete`]).
    pub fn is_incomplete(&self) -> bool {
        self.incomplete.is_some()
    }

    /// `self`, or the reason it is incomplete: for an op whose output is
    /// only returned scrubbed in full.
    ///
    /// # Errors
    ///
    /// [`Self::incomplete`].
    pub fn strict(self) -> Result<Self, HelperError> {
        match self.incomplete {
            Some(e) => Err(e),
            None => Ok(self),
        }
    }

    /// `project`'s own set, `None` when the project does not resolve
    /// (outside every policy root: no `secrets/` this helper manages): the
    /// `secrets/` trees of its directory and of every ancestor project's
    /// directory ([`scan_project_secrets`]), which the bind check admits a
    /// delivery from. Strict over all of them: an entry
    /// directly in one of those `secrets/` directories that cannot be read,
    /// or the values of all of them together past [`SCRUB_VALUES_MAX`], is
    /// the error, never a set that leaves a value out.
    pub(super) fn own(rt: &Runtime, project: &ProjectName) -> Result<Option<Self>, HelperError> {
        let Some(scans) = scan_project_secrets(rt, project)? else {
            return Ok(None);
        };
        let mut all = Self::empty();
        for scan in scans {
            all.merge(Self::from_scan(scan)?);
        }
        all.check_cap()?;
        Ok(Some(all))
    }

    /// `project`'s set for `caller`. A project outside every policy root
    /// has no `secrets/` of its own, and what it reaches is unknown: the
    /// admin gets the node-wide set; a tenant, which never gets it, is
    /// `denied` (`tenant_scope`).
    ///
    /// # Errors
    ///
    /// As [`scan_project_secrets`], and its `values_error`; the refusal.
    pub fn for_project(
        rt: &Runtime,
        caller: &Caller,
        project: &ProjectName,
    ) -> Result<Self, HelperError> {
        match Self::own(rt, project)? {
            Some(s) => Ok(s),
            None => Self::node_for(rt, caller, project.as_str()),
        }
    }

    /// The node-wide set for `caller`: the admin's; a tenant is `denied`
    /// (`tenant_scope`, `target` named).
    ///
    /// # Errors
    ///
    /// The refusal.
    pub fn node_for(rt: &Runtime, caller: &Caller, target: &str) -> Result<Self, HelperError> {
        match caller {
            Caller::Admin => Ok(Self::node(rt)),
            Caller::Tenant(_) => Err(super::denied(
                super::caller::TENANT_SCOPE,
                target,
                format!(
                    "{target} is in no project directory this helper manages: its secrets are \
                     scrubbed with every project's, which only the admin's ops use"
                ),
            )),
        }
    }

    /// The node-wide set: every project probed in every projects root (from
    /// the filesystem, without docker), each one's `secrets/` trees. A root
    /// that cannot be probed, a project whose set cannot be established and
    /// a project that would take the set past [`SCRUB_VALUES_MAX`] are
    /// skipped with a logged warning, and the set is incomplete.
    pub fn node(rt: &Runtime) -> Self {
        let mut parts = Vec::new();
        for root in rt.roots.iter().filter(|r| r.projects) {
            Self::root_parts(root, None, &mut parts);
        }
        Self::merge_parts(parts)
    }

    /// `parts` merged smallest first, so a project too large to fit leaves
    /// out itself rather than the projects probed after it.
    fn merge_parts(mut parts: Vec<(String, Self)>) -> Self {
        parts.sort_by_key(|(_, s)| s.bytes());
        let mut all = Self::empty();
        for (what, s) in parts {
            all.merge_capped(s, &what);
        }
        all
    }

    /// The set of every probed project of `root`, or only those at or
    /// beneath `within` (components beneath the root), leniently, each with
    /// what names it in a warning.
    fn root_parts(root: &RootFd, within: Option<&[String]>, out: &mut Vec<(String, Self)>) {
        let probed = match crate::compose::project::probe(root) {
            Ok(p) => p.projects,
            Err(e) => {
                let what = format!("root {}", root.path);
                out.push((what.clone(), Self::skipped(&what, e)));
                return;
            }
        };
        for p in probed {
            let comps: Vec<&str> = p.rel.components().collect();
            if within
                .is_some_and(|w| w.len() > comps.len() || w.iter().zip(&comps).any(|(a, b)| a != b))
            {
                continue;
            }
            let what = format!("{}/{}/secrets", root.path, p.rel);
            let s = Self::dir_lenient(root, &p.rel, &what);
            out.push((what, s));
        }
    }

    /// [`Self::root_parts`] merged into `self`.
    fn merge_root(&mut self, root: &RootFd, within: Option<&[String]>) {
        let mut parts = Vec::new();
        Self::root_parts(root, within, &mut parts);
        let s = Self::merge_parts(parts);
        self.merge_capped(s, &format!("the secrets beneath {}", root.path));
    }

    /// The set for a path a file op checked: in a projects root, the
    /// `secrets/` trees of every directory from the top-level one down to the
    /// file's own (a nested project's among them); in a k3s application the
    /// application's own, with the node-wide set for the admin; elsewhere the
    /// node-wide set, which is the admin's ([`Self::node_for`]).
    ///
    /// # Errors
    ///
    /// A directory on the way whose set cannot be established; the refusal.
    pub fn path(rt: &Runtime, caller: &Caller, c: &Checked<'_>) -> Result<Self, HelperError> {
        if !c.root.projects || c.project.is_none() {
            if let Some((dir, app)) = application(rt, &c.abs) {
                let own = Self::manifests(rt, dir, Some(&BTreeSet::from([app])));
                return match caller {
                    Caller::Admin => {
                        let mut all = Self::node(rt);
                        all.merge_lenient(own);
                        Ok(all)
                    }
                    Caller::Tenant(_) => own.strict(),
                };
            }
            return Self::node_for(rt, caller, &c.abs.to_string());
        }
        let mut all = Self::empty();
        let mut dir: Option<RelPath> = None;
        let parts: Vec<&str> = c.rel.components().collect();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            let next = match &dir {
                None => RelPath::from_component(part),
                Some(d) => d.join(part),
            }
            .map_err(|e| HelperError::internal(e.to_string()))?;
            all.merge(Self::dir(c.root, &next)?);
            dir = Some(next);
        }
        all.check_cap()?;
        Ok(all)
    }

    fn dir(root: &RootFd, rel: &RelPath) -> Result<Self, HelperError> {
        let target = root
            .abs(rel)
            .map_err(|e| helper_error(e, root.name.as_str()))?
            .to_string();
        match scan_dir_secrets(root, rel, &target) {
            Ok(scan) => Self::from_scan(scan),
            // A directory gone between the listing and the scan holds nothing.
            Err(e) if e.kind == ErrorKind::NotFound => Ok(Self::empty()),
            Err(e) => Err(e),
        }
    }

    fn dir_lenient(root: &RootFd, rel: &RelPath, what: &str) -> Self {
        let scan = root
            .abs(rel)
            .map_err(|e| helper_error(e, root.name.as_str()))
            .and_then(|target| scan_dir_secrets(root, rel, &target.to_string()));
        Self::lenient(scan, what)
    }

    /// The `secrets/` trees of the manifests directory `dir` (an absolute
    /// path of the node's policy) and of each directory in it, leniently:
    /// what kustomize's secret generators read from. With `only`, those of
    /// the directories it names alone.
    pub fn manifests(rt: &Runtime, dir: &NormPath, only: Option<&BTreeSet<String>>) -> Self {
        let what = format!("the secrets beneath {dir}");
        let found = (|| {
            let host = rt.roots.host().map_err(|e| helper_error(e, &what))?;
            let rel = RelPath::parse(dir.to_string().trim_start_matches('/'))
                .map_err(|e| HelperError::internal(e.to_string()))?;
            let names = read_dir_names(host, &rel, &what, "manifests", NonUtf8::Skip)?;
            Ok::<_, HelperError>((host, rel, names))
        })();
        let (host, rel, names) = match found {
            Ok(f) => f,
            Err(e) => return Self::skipped(&what, e),
        };
        let mut parts = Vec::new();
        if only.is_none() {
            parts.push((what.clone(), Self::dir_lenient(host, &rel, &what)));
        }
        for name in names {
            if only.is_some_and(|o| !o.contains(&name)) {
                continue;
            }
            let what = format!("{dir}/{name}/secrets");
            let part = match rel.join(&name) {
                Ok(app) if is_dir(host, &app) => Self::dir_lenient(host, &app, &what),
                Ok(_) => continue,
                Err(e) => Self::skipped(&what, HelperError::internal(e.to_string())),
            };
            parts.push((what, part));
        }
        Self::merge_parts(parts)
    }

    /// What the host path `abs` reaches of the `secrets/` trees in the
    /// projects roots, leniently: a file or directory at or beneath some
    /// `<dir>/secrets` is read itself (as an env file when `is_env`); a
    /// directory above project directories (a bind of a project directory,
    /// of the root, of `/`) reaches each of their `secrets/` trees. A path
    /// outside every projects root reaches nothing this helper knows.
    pub fn reached(rt: &Runtime, abs: &str, is_env: bool) -> Self {
        let mut out = Self::empty();
        let Ok(path) = NormPath::parse(abs) else {
            return out;
        };
        for root in rt.roots.iter().filter(|r| r.projects) {
            let rp = root.path.components();
            let pc = path.components();
            if pc.len() <= rp.len() {
                if rp.starts_with(pc) {
                    out.merge_root(root, None);
                }
                continue;
            }
            if !pc.starts_with(rp) {
                continue;
            }
            let beneath = &pc[rp.len()..];
            let at = beneath
                .iter()
                .skip(1)
                .position(|c| c.eq_ignore_ascii_case(SECRETS_DIR));
            match at {
                Some(_) => {
                    let Ok(rel) = RelPath::parse(&beneath.join("/")) else {
                        continue;
                    };
                    let scan = scan_secret_entry(root, &rel, abs, is_env);
                    let s = Self::lenient(scan, abs);
                    out.merge_capped(s, abs);
                }
                None => out.merge_root(root, Some(beneath)),
            }
        }
        out
    }

    /// What a container of `project` gets from another directory's
    /// `secrets/` (§8.2), leniently:
    ///
    /// - everything each of its mounts reaches (`mounts`: their sources;
    ///   compose delivers a `secrets:` or `configs:` `file:` as a bind);
    /// - of each `env_file`, include `env_file` and `.env` the project's
    ///   compose files name (as written, or as compose renders it when one
    ///   is interpolated), the container's own values (`env`) of the names
    ///   the file assigns, and its values the container holds. A value the
    ///   container does not hold is not added: the compose files are the
    ///   caller's to write, the container is what a check let run.
    ///
    /// A project that does not open, or does not render when it has to, is
    /// skipped with a warning, and the values are incomplete.
    pub fn delivered(rt: &Runtime, project: &ProjectName, mounts: &[&str], env: &[EnvVar]) -> Self {
        let mut out = Self::empty();
        for m in mounts {
            let s = Self::reached(rt, m, false);
            out.merge_capped(s, m);
        }
        let opened = match crate::compose::open(rt, project) {
            Ok(o) => o,
            Err(e) if e.kind == ErrorKind::NotFound => return out,
            Err(e) => {
                out.merge(Self::skipped(
                    &format!("the env files of project {project}"),
                    e,
                ));
                return out;
            }
        };
        match crate::compose::env_sources(rt, &opened) {
            Ok(sources) => out.merge(Self::held_from_env_files(rt, sources, &[env])),
            Err(e) => out.merge(Self::skipped(
                &format!("the env files of project {project}"),
                e,
            )),
        }
        out
    }

    /// Of each of `sources` (the `env_file`, include `env_file` and `.env`
    /// files a project's compose files name, [`crate::compose::env_sources`])
    /// that lies in another directory's `secrets/`, what the containers
    /// whose env is `envs` hold: their own values of the names the file
    /// assigns, and the file's values one of them holds. Never a value no
    /// container holds.
    fn held_from_env_files(
        rt: &Runtime,
        sources: Vec<(NormPath, HostPathKind)>,
        envs: &[&[EnvVar]],
    ) -> Self {
        let mut out = Self::empty();
        let held: BTreeSet<&[u8]> = envs
            .iter()
            .flat_map(|env| env.iter())
            .filter(|e| !e.truncated && !e.withheld)
            .map(|e| e.value.as_bytes())
            .collect();
        for (path, kind) in sources {
            let file = Self::reached(rt, &path.to_string(), kind == HostPathKind::EnvFile);
            if file.values.is_empty() && file.incomplete.is_none() {
                continue;
            }
            let mut kept = Self {
                values: file
                    .values
                    .into_iter()
                    .filter(|v| held.contains(v.as_slice()))
                    .collect(),
                names: file.names,
                incomplete: file.incomplete,
            };
            if let Some(names) = &kept.names {
                kept.values.extend(
                    envs.iter()
                        .flat_map(|env| env.iter())
                        .filter(|e| names.contains(e.name.as_str()))
                        .map(|e| e.value.clone().into_bytes()),
                );
            }
            out.merge_capped(kept, &path.to_string());
        }
        out
    }

    /// For a tenant's compose ops on the project `o` opened: what its
    /// containers (every one compose labels with the project, stopped and
    /// one-off ones included) hold from the foreign env files its raw
    /// compose files name ([`crate::compose::raw_env_sources`],
    /// [`Self::held_from_env_files`]), as [`Self::delivered`] adds for an op
    /// on one of them, so compose's own output and errors cannot quote one
    /// either. The tenant's pre-check refuses a foreign env file
    /// (`floor:foreign_secret`, `secrets_interpolation`) and an interpolated
    /// one (`interpolated`) before compose reads it, so this is a second
    /// line; nothing is rendered for it. The admin's compose ops get those
    /// files in full ([`Self::compose_read`]), which holds all of this, so
    /// nothing is added for the admin. A container that is gone by its
    /// inspect is skipped; any other failure leaves the values incomplete,
    /// which the compose ops refuse ([`Self::strict`]).
    pub fn compose_delivered(
        rt: &Runtime,
        caller: &Caller,
        o: &crate::compose::Opened<'_>,
    ) -> Self {
        if matches!(caller, Caller::Admin) {
            return Self::empty();
        }
        let sources = crate::compose::raw_env_sources(o).0;
        if sources.is_empty() {
            return Self::empty();
        }
        let project = &o.project.name;
        let what = format!("the containers of project {project}");
        let filter = crate::docker::args::LabelFilter::Project(project.clone());
        let rows = match crate::docker::ps(&rt.programs, Some(&filter), true) {
            Ok(rows) => rows,
            Err(e) => return Self::skipped(&what, e),
        };
        let mut envs = Vec::new();
        for row in rows
            .iter()
            .filter(|r| r.row.project.as_deref() == Some(project.as_str()))
        {
            match crate::docker::inspect_detail(&rt.programs, &row.id) {
                Ok(d) => envs.push(d.env),
                Err(e) if e.kind == ErrorKind::NotFound => {}
                Err(e) => return Self::skipped(&what, e),
            }
        }
        let envs: Vec<&[EnvVar]> = envs.iter().map(Vec::as_slice).collect();
        Self::held_from_env_files(rt, sources, &envs)
    }

    /// What the paths of a render that passed the bind check for this run
    /// deliver from another directory's `secrets/`, in full: the run is the
    /// one the check judged (`compose.oneshot`).
    pub fn rendered(rt: &Runtime, paths: &[(NormPath, HostPathKind)]) -> Self {
        let mut out = Self::empty();
        for (path, kind) in paths {
            let s = Self::reached(rt, &path.to_string(), *kind == HostPathKind::EnvFile);
            out.merge_capped(s, &path.to_string());
        }
        out
    }

    /// What the project's compose files name to be read from another
    /// directory's `secrets/` (`env_file`, include `env_file`, `.env`), in
    /// full, for the admin's compose ops: compose's own error output can
    /// quote a line of a file it reads. A tenant's compose files are its own
    /// to write, so nothing is added for a tenant.
    pub fn compose_read(rt: &Runtime, caller: &Caller, o: &crate::compose::Opened<'_>) -> Self {
        if !matches!(caller, Caller::Admin) {
            return Self::empty();
        }
        let mut out = Self::empty();
        for (path, kind) in crate::compose::raw_env_sources(o).0 {
            let s = Self::reached(rt, &path.to_string(), kind == HostPathKind::EnvFile);
            out.merge_capped(s, &path.to_string());
        }
        out
    }

    /// Add more values (a container's own env values).
    pub fn extend<I: IntoIterator<Item = Vec<u8>>>(&mut self, values: I) {
        self.values.extend(values);
    }

    fn check_cap(&self) -> Result<(), HelperError> {
        let total = self.bytes();
        if total > SCRUB_VALUES_MAX {
            return Err(HelperError::limit_exceeded(
                "secret scrub value bytes",
                SCRUB_VALUES_MAX as u64,
                total as u64,
            ));
        }
        Ok(())
    }

    /// The values, each once, with their JSON-escaped forms.
    fn with_variants<'a>(values: impl Iterator<Item = &'a Vec<u8>>) -> Vec<Vec<u8>> {
        let mut all: BTreeSet<Vec<u8>> = BTreeSet::new();
        for v in values {
            if v.len() < SCRUB_MIN_LEN {
                continue;
            }
            all.extend(encoded_variants(v));
            all.insert(v.clone());
        }
        all.into_iter().collect()
    }

    /// The whole set: logs, exec, compose and inspect output.
    ///
    /// # Errors
    ///
    /// `limit_exceeded` past [`SCRUB_VALUES_MAX`].
    pub fn set(&self) -> Result<Arc<SecretSet>, HelperError> {
        SecretSet::new(Self::with_variants(self.values.iter()))
    }

    /// `file.read`'s view: a value shorter than
    /// [`crate::exec::scrub::FILE_READ_MIN_LEN`] only when it looks random.
    ///
    /// # Errors
    ///
    /// As [`Secrets::set`].
    pub fn file_read_set(&self) -> Result<Arc<SecretSet>, HelperError> {
        SecretSet::new(Self::with_variants(
            self.values.iter().filter(|v| kept_for_file_read(v)),
        ))
    }
}

/// Error-data keys whose values are identifiers this helper chose (a rule
/// id, a reason, a field name), never text a value could be echoed in. They
/// are kept as they are, so a short value cannot break a rule id the
/// controller parses.
const ID_KEYS: &[&str] = &["rule", "reason", "kind", "field", "op", "method"];

/// `e` with every value of `set` replaced in its message and in the text of
/// its data (compose stderr, refused paths, items), identifier keys
/// ([`ID_KEYS`]) excepted.
pub(super) fn scrub_error(set: &Arc<SecretSet>, mut e: HelperError) -> HelperError {
    if set.is_empty() {
        return e;
    }
    set.scrub_in_place(&mut e.message);
    for (key, value) in e.data.iter_mut() {
        if !ID_KEYS.contains(&key.as_str()) {
            scrub_json(set, value);
        }
    }
    e
}

fn scrub_json(set: &Arc<SecretSet>, v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => set.scrub_in_place(s),
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| scrub_json(set, x)),
        serde_json::Value::Object(o) => {
            for (key, value) in o.iter_mut() {
                if !ID_KEYS.contains(&key.as_str()) {
                    scrub_json(set, value);
                }
            }
        }
        _ => {}
    }
}

/// `secret.scrub`: the lines with the set's values replaced. With a
/// `container`, the set an op on that container scrubs with
/// (`docker::container_scrub`: its project's, and what it gets from beyond
/// it); when it no longer exists, its `project`'s, incomplete. With a
/// `project` only, that project's. With neither, the node-wide set, the
/// admin's only (`tenant_scope`).
fn scrub_op(
    rt: &Runtime,
    caller: &Caller,
    p: SecretScrubParams,
) -> Result<SecretScrubResult, HelperError> {
    if p.lines.len() > SECRET_SCRUB_LINES_MAX {
        return Err(HelperError::limit_exceeded(
            "secret.scrub lines",
            SECRET_SCRUB_LINES_MAX as u64,
            p.lines.len() as u64,
        ));
    }
    let bytes: usize = p.lines.iter().map(String::len).sum();
    if bytes > SECRET_SCRUB_BYTES_MAX {
        return Err(HelperError::limit_exceeded(
            "secret.scrub bytes",
            SECRET_SCRUB_BYTES_MAX as u64,
            bytes as u64,
        ));
    }
    if let Some(project) = &p.project {
        caller.require_project(project)?;
    }
    let (set, incomplete) = match (&p.container, &p.project) {
        (Some(container), project) => {
            match crate::docker::resolve_container(&rt.programs, container) {
                Ok(found) => {
                    caller.require_container_project(
                        found.row.project.as_deref(),
                        found.id.as_str(),
                    )?;
                    if let Some(project) = project
                        && found.row.project.as_deref() != Some(project.as_str())
                    {
                        return Err(HelperError::schema(
                            "project",
                            format!(
                                "container {} is not of project {project}",
                                container.as_str()
                            ),
                        ));
                    }
                    let s = super::docker::container_scrub(rt, caller, &found, &[], None)?;
                    (s.set, s.incomplete)
                }
                Err(e) if e.kind == ErrorKind::NotFound => {
                    // History of a container that is gone: what it got from
                    // beyond its project is unknown.
                    let Some(project) = project else {
                        return Err(e);
                    };
                    let secrets = Secrets::for_project(rt, caller, project)?;
                    (secrets.set()?, true)
                }
                Err(e) => return Err(e),
            }
        }
        (None, Some(project)) => {
            let secrets = Secrets::for_project(rt, caller, project)?;
            (secrets.set()?, secrets.is_incomplete())
        }
        (None, None) => {
            if let Caller::Tenant(_) = caller {
                return Err(super::denied(
                    super::caller::TENANT_SCOPE,
                    "node",
                    "secret.scrub without a project uses every project's secrets: a tenant names one of its projects",
                ));
            }
            let secrets = Secrets::node(rt);
            (secrets.set()?, secrets.is_incomplete())
        }
    };
    let lines = p.lines.iter().map(|l| set.scrub_str(l)).collect();
    Ok(SecretScrubResult {
        lines,
        redactions: set.redactions(),
        scrub_incomplete: incomplete,
    })
}
