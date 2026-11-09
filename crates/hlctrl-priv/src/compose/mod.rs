//! Compose projects (§10, §11.10): resolution, the bind check, and the
//! compose command line.
//!
//! - [`project`] — the enumeration project names resolve against (§10.1).
//! - [`extract`] — host paths from the rendered config and the raw YAML.
//! - [`interp`] — the variables in raw paths, resolved from the project's
//!   env files as compose resolves them.
//! - [`hostfs`] — walking a host path from `/` without following an
//!   untrusted symlink.
//! - [`bind`] — the bind check (§10.3), one function for `compose.run` and
//!   `compose.config`.
//! - [`proxy`] — the service-level half of recognizing a vetted
//!   docker-socket proxy.
//! - [`content`] — the compose content check (§10.10): container
//!   capabilities a service sets.
//! - [`judge`] — what the checks find ([`judge::Findings`]), apart from
//!   what any caller is allowed.
//! - [`decide`] — the verdicts on those findings for the caller: the
//!   compiled-in admin and tenant rules ([`decide::decide`]).
//! - [`keys`] — the rendered keys the checks judge or know to be harmless;
//!   any other is refused (`unjudged_key`).
//! - [`standards`] — the sources `compose.config` reports for the
//!   controller's compose standards checks: the raw files and the render.
//!
//! Every compose invocation, whatever the verb, is preceded by
//! [`precheck`]: compose runs as root and opens `.env`, every `-f` file,
//! every `env_file`, `include` and `extends` file itself, following symlinks,
//! before it does anything else (§10.2 "What compose itself reads"). The
//! verbs that create or start containers then also render the config and judge every
//! host path and every service's capabilities in it ([`full_check`]).

pub mod bind;
pub mod content;
pub mod decide;
pub mod extract;
pub mod hlctrl;
pub mod hostfs;
pub mod image;
pub mod interp;
pub mod judge;
pub mod keys;
pub mod project;
pub mod proxy;
pub mod redact;
pub mod standards;

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags};

use crate::baseline::Baseline;
use crate::docker::{
    self,
    args::{ComposeFileArg, ProfileName},
    argv_err,
};
use crate::exec::{Cmd, ResolvedProgram};
use crate::fsops::edit::Verified;
use crate::fsops::resolve::{DIR_RDONLY, PATH_NOFOLLOW, RootFd, fstat, open_beneath};
use crate::ops::Runtime;
use crate::ops::caller::Caller;
use crate::path::NormPath;
use crate::proto::docker_ops::{HostPathKind, HostPathReport};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::types::RelPath;

use decide::Decision;
use extract::HostPath;
use hostfs::RealHostFs;
use judge::{Class, Findings, ImageFacts, Judged, Origin};
use project::Project;

/// How deep `include` / `extends` files are followed (§10.2 step 2).
pub const FOLLOW_DEPTH: usize = 8;

/// A project opened for a compose run: its directory fd (the child's cwd)
/// and the real paths the bind check needs.
pub struct Opened<'r> {
    pub project: Project,
    pub root: &'r RootFd,
    /// `O_RDONLY | O_DIRECTORY`, reached without a symlink.
    pub dir: OwnedFd,
    /// The `-f` files' and `.env`'s real paths.
    pub project_files: Vec<NormPath>,
    /// Every `projects = true` root.
    pub projects_roots: Vec<NormPath>,
    /// The `secrets/` directory of every other project the helper knows.
    pub secrets_dirs: Vec<NormPath>,
}

impl Opened<'_> {
    pub fn scope(&self) -> bind::Scope<'_> {
        bind::Scope {
            project: &self.project.name,
            dir: &self.project.abs_dir,
            project_files: &self.project_files,
            projects_roots: &self.projects_roots,
            secrets_dirs: &self.secrets_dirs,
            compose_read: &[],
        }
    }
}

/// Resolve and open a project.
///
/// # Errors
///
/// As [`project::locate`]; `not_found` when the directory vanished, and
/// `not_found` with reason `no_compose_file` for a project whose directory
/// holds no compose file yet (there is nothing to render, run or list).
pub fn open<'r>(
    rt: &'r Runtime,
    name: &crate::proto::types::ProjectName,
) -> Result<Opened<'r>, HelperError> {
    let (project, all) = project::locate_all(&rt.roots, &rt.programs, name)?;
    if project.files.is_empty() {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!("project {name:?} has no compose file yet"),
        )
        .with("target", name.as_str())
        .with("reason", "no_compose_file"));
    }
    let root = rt
        .roots
        .get(&project.root)
        .ok_or_else(|| HelperError::internal("a project's root is not open"))?;
    let dir = open_beneath(
        root.fd.as_fd(),
        project.rel.as_str(),
        DIR_RDONLY,
        "project directory",
    )
    .map_err(|e| crate::ops::helper_error(e, &project.abs_dir.to_string()))?;
    let mut project_files = Vec::new();
    for f in &project.files {
        project_files.push(join(&project.abs_dir, f.as_str())?);
    }
    project_files.push(join(&project.abs_dir, ".env")?);
    let projects_roots = rt
        .roots
        .iter()
        .filter(|r| r.projects)
        .map(|r| r.path.clone())
        .collect();
    let secrets_dirs = all
        .iter()
        .filter(|p| p.abs_dir != project.abs_dir)
        .filter_map(|p| join(&p.abs_dir, crate::floor::SECRETS_DIR).ok())
        .collect();
    Ok(Opened {
        project,
        root,
        dir,
        project_files,
        projects_roots,
        secrets_dirs,
    })
}

fn join(dir: &NormPath, rel: &str) -> Result<NormPath, HelperError> {
    NormPath::parse(&format!("{dir}/{rel}")).map_err(|e| HelperError::internal(e.to_string()))
}

/// `validation_failed` (§4.5) with compose's bounded stderr.
pub fn validation_failed(message: impl Into<String>, stderr: &str) -> HelperError {
    HelperError::new(ErrorKind::ValidationFailed, message).with("stderr", stderr)
}

/// Read a regular file inside the project directory, or `None` when absent.
fn read_project_file(o: &Opened<'_>, rel: &str) -> Result<Option<Vec<u8>>, HelperError> {
    let target = format!("{}/{rel}", o.project.abs_dir);
    let fd = match open_beneath(o.dir.as_fd(), rel, PATH_NOFOLLOW, "compose file") {
        Ok(fd) => fd,
        Err(crate::fsops::FsOpError::NotFound { .. }) => return Ok(None),
        Err(e) => return Err(crate::ops::helper_error(e, &target)),
    };
    let st = fstat(fd.as_fd()).map_err(|e| crate::ops::helper_error(e, &target))?;
    let v = Verified::regular(fd, st, "compose file")
        .map_err(|e| crate::ops::helper_error(e, &target))?;
    let (bytes, _) = v
        .read_all("compose file")
        .map_err(|e| crate::ops::helper_error(e, &target))?;
    Ok(Some(bytes))
}

/// The pre-check's findings.
pub struct Precheck {
    pub findings: Findings,
    /// A compose file the helper could not parse as YAML.
    pub yaml_error: Option<String>,
    /// The real path of every file the pre-check found compose reading
    /// (`-f` files, `.env`, `include`, `extends`, `env_file`, `label_file`
    /// and include `env_file`s): the full check refuses a writable mount
    /// over any of them (§10.3 rule 8).
    pub read_files: Vec<NormPath>,
}

impl Precheck {
    /// The pre-check decided for `caller`.
    pub fn decide(self, caller: &Caller, baseline: &Baseline) -> Prechecked {
        let d = decide::decide(&self.findings, caller, baseline, &RealHostFs);
        Prechecked {
            reports: d.reports,
            refusals: d.refusals,
            yaml_error: self.yaml_error,
            read_files: self.read_files,
        }
    }
}

/// The pre-check's outcome: [`Precheck`] decided.
pub struct Prechecked {
    pub reports: Vec<HostPathReport>,
    pub refusals: Vec<crate::proto::docker_ops::BindViolation>,
    /// As [`Precheck::yaml_error`].
    pub yaml_error: Option<String>,
    /// As [`Precheck::read_files`].
    pub read_files: Vec<NormPath>,
}

impl Prechecked {
    pub fn refused(&self) -> bool {
        self.yaml_error.is_some() || !self.refusals.is_empty()
    }

    /// The refusal a compose invocation fails with: `bind_denied` for any
    /// path violation, else `validation_failed` for a compose file the
    /// helper could not read or parse. Otherwise the files compose reads
    /// ([`Self::read_files`]), for [`full_check`].
    ///
    /// # Errors
    ///
    /// As described.
    pub fn into_result(self) -> Result<Vec<NormPath>, HelperError> {
        if !self.refusals.is_empty() {
            return Err(bind::denied(self.refusals));
        }
        match self.yaml_error {
            Some(e) => Err(validation_failed(
                format!("a compose file cannot be checked: {e}"),
                &e,
            )),
            None => Ok(self.read_files),
        }
    }
}

/// The paths compose reads before rendering (§10.2): `.env`, each `-f`
/// file, and — from their raw YAML, following `include` and `extends`
/// inside the project directory up to [`FOLLOW_DEPTH`] — every `env_file`,
/// `include` and `extends` path, judged. `candidate` replaces one `-f`
/// file's content. The findings are the same for every caller; what is
/// refused is decided from them for the caller ([`Precheck::decide`]).
///
/// # Errors
///
/// A filesystem error reading a project file.
pub fn precheck(
    o: &Opened<'_>,
    candidate: Option<(&RelPath, &[u8])>,
) -> Result<Precheck, HelperError> {
    let mut paths: Vec<HostPath> = Vec::new();
    for (i, f) in o.project_files.iter().enumerate() {
        let kind = if i + 1 == o.project_files.len() {
            HostPathKind::Dotenv
        } else {
            HostPathKind::ComposeFile
        };
        paths.push(HostPath::new(None, kind, &f.to_string(), true));
    }

    let dir = &o.project.abs_dir;
    let mut start = Vec::new();
    for f in &o.project.files {
        let content = candidate.filter(|(c, _)| *c == f).map(|(_, b)| b.to_vec());
        start.push((join(dir, f.as_str())?, content));
    }
    let (mut refs, yaml_error) = collect_refs(dir, start, &mut |abs| {
        let rel = abs.components()[dir.depth()..].join("/");
        read_project_file(o, &rel).map_err(|e| e.message)
    });
    paths.append(&mut refs);
    let scope = o.scope();
    let findings = Findings::new(bind::check(&scope, &paths, &RealHostFs));
    let read_files = bind::compose_read(&scope, &paths, &RealHostFs);
    Ok(Precheck {
        findings,
        yaml_error,
        read_files,
    })
}

/// What the project's raw compose files name to be read into an
/// environment or interpolated from (`env_file`, include `env_file`, an
/// include's `.env`), each resolved against its base as compose resolves it,
/// and whether some such path is interpolated (it holds `$`: known only once
/// compose renders it). Nothing is judged: the secret scrub
/// ([`crate::ops::scrub`]) reads what these reach.
pub fn raw_env_sources(o: &Opened<'_>) -> (Vec<(NormPath, HostPathKind)>, bool) {
    let dir = &o.project.abs_dir;
    let mut start = Vec::new();
    for f in &o.project.files {
        if let Ok(p) = join(dir, f.as_str()) {
            start.push((p, None));
        }
    }
    let (refs, _) = collect_refs(dir, start, &mut |abs| {
        let rel = abs.components()[dir.depth()..].join("/");
        read_project_file(o, &rel).map_err(|e| e.message)
    });
    let mut out = Vec::new();
    let mut interpolated = false;
    for hp in refs {
        if !matches!(
            hp.kind,
            HostPathKind::EnvFile | HostPathKind::IncludeEnvFile | HostPathKind::Dotenv
        ) {
            continue;
        }
        // Resolved or not, the rendered config says where compose read it.
        if hp.interp.is_some() || hp.uninterpolated() {
            interpolated = true;
            continue;
        }
        let base = hp
            .base
            .as_deref()
            .and_then(|b| NormPath::parse(b).ok())
            .unwrap_or_else(|| dir.clone());
        if let Some(p) = bind::lexical(&hp.path, &base) {
            out.push((p, hp.kind));
        }
    }
    (out, interpolated)
}

/// [`raw_env_sources`], and when one is interpolated, every `env_file` of
/// the config compose renders with every profile enabled, after the
/// pre-check the admin's run makes ([`precheck`]).
///
/// # Errors
///
/// An interpolated source, and the pre-check refuses the project or
/// compose does not render it; as [`service_graph`].
pub fn env_sources(
    rt: &Runtime,
    o: &Opened<'_>,
) -> Result<Vec<(NormPath, HostPathKind)>, HelperError> {
    let (mut out, interpolated) = raw_env_sources(o);
    if !interpolated {
        return Ok(out);
    }
    precheck(o, None)?
        .decide(&Caller::Admin, &Baseline::empty())
        .into_result()?;
    let graph = service_graph(rt, o)?.map_err(|stderr| {
        validation_failed("docker compose config refused the project", &stderr)
    })?;
    let r = extract::rendered(&graph.rendered, o.project.name.as_str())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?;
    let dir = &o.project.abs_dir;
    for hp in r.host_paths {
        if hp.kind != HostPathKind::EnvFile {
            continue;
        }
        let base = hp
            .base
            .as_deref()
            .and_then(|b| NormPath::parse(b).ok())
            .unwrap_or_else(|| dir.clone());
        if let Some(p) = bind::lexical(&hp.path, &base) {
            out.push((p, hp.kind));
        }
    }
    Ok(out)
}

/// `findings` decided for `caller`: one report per entry, each
/// `(service, kind, path)` once (the first), and the refusals among them.
pub fn decide_for(caller: &Caller, baseline: &Baseline, findings: &Findings) -> Decision {
    decide::decide(findings, caller, baseline, &RealHostFs)
}

/// Reads one compose file: `Ok(None)` when it does not exist, `Err` with
/// why when it exists but cannot be read here.
pub type ReadFile<'a> = dyn FnMut(&NormPath) -> Result<Option<Vec<u8>>, String> + 'a;

/// Every path the raw compose files name, following `include` and
/// `extends` inside `dir` up to [`FOLLOW_DEPTH`] (§10.2 step 1), and the
/// first reason a file could not be checked.
///
/// Relative paths resolve as compose resolves them: in a `-f` file against
/// the project directory (`--project-directory .`), in an included file
/// against that file's directory or the include's `project_directory`, in
/// an extended file against its own directory.
///
/// A path written with variables is resolved ([`interp::resolve`]) from
/// the project's `.env` (`<dir>/.env`, read with `read`), and in an included
/// file from the including file's variables over the include's own env
/// files, as compose merges them. A followed `include` or `extends` is the
/// resolved path; one that did not resolve is not followed (the check
/// refuses it).
pub fn collect_refs(
    dir: &NormPath,
    start: Vec<(NormPath, Option<Vec<u8>>)>,
    read: &mut ReadFile<'_>,
) -> (Vec<HostPath>, Option<String>) {
    collect_refs_visiting(dir, start, read, &mut |_| {})
}

/// One compose file [`collect_refs_visiting`] parsed: its real path, its
/// text, the variables it is interpolated with, and whether it was reached
/// through an `include`.
pub struct Visited<'a> {
    pub path: &'a NormPath,
    pub text: &'a str,
    pub env: &'a interp::Env,
    pub included: bool,
}

/// [`collect_refs`], calling `visit` for each compose file it parsed, in
/// the order it read them (the `-f` files first).
pub fn collect_refs_visiting(
    dir: &NormPath,
    start: Vec<(NormPath, Option<Vec<u8>>)>,
    read: &mut ReadFile<'_>,
    visit: &mut dyn FnMut(Visited<'_>),
) -> (Vec<HostPath>, Option<String>) {
    let mut paths = Vec::new();
    let mut yaml_error = None;
    let project_env = interp::Env::project(match join(dir, ".env") {
        Ok(f) => match read(&f) {
            Ok(Some(b)) => String::from_utf8(b)
                .map(Some)
                .map_err(|_| format!("{f} is not UTF-8")),
            Ok(None) => Ok(None),
            Err(_) => Err(format!("{f} cannot be read")),
        },
        Err(_) => Err("the project's .env has no path".to_string()),
    });
    // (file, content if already known, depth, the base its paths resolve
    // against, the variables it is interpolated with, reached through an
    // include)
    type Entry = (
        NormPath,
        Option<Vec<u8>>,
        usize,
        NormPath,
        interp::Env,
        bool,
    );
    let mut queue: Vec<Entry> = start
        .into_iter()
        .rev()
        .map(|(f, c)| (f, c, 0, dir.clone(), project_env.clone(), false))
        .collect();
    let mut seen: BTreeSet<(NormPath, NormPath, interp::Env)> = BTreeSet::new();
    while let Some((abs, content, depth, base, env, included)) = queue.pop() {
        if !seen.insert((abs.clone(), base.clone(), env.clone())) {
            continue;
        }
        let bytes = match content {
            Some(b) => b,
            None => match read(&abs) {
                Ok(Some(b)) => b,
                // Missing: the path check judges the path, and compose reports
                // the missing file.
                Ok(None) => continue,
                // Present but unreadable here (a symlink, a hardlink, not a
                // regular file, too large): compose would still read it, and
                // what it names could not be checked. Refuse.
                Err(e) => {
                    yaml_error = Some(format!("{abs}: {e}"));
                    continue;
                }
            },
        };
        let Ok(text) = String::from_utf8(bytes) else {
            yaml_error = Some(format!("{abs} is not UTF-8"));
            continue;
        };
        visit(Visited {
            path: &abs,
            text: &text,
            env: &env,
            included,
        });
        let refs = match extract::raw_refs(&text, &base.to_string()) {
            Ok(r) => r,
            Err(e) => {
                yaml_error = Some(format!("{abs}: {e}"));
                continue;
            }
        };
        for r in refs {
            let mut hp = r.path;
            interp::resolve(&mut hp, &env);
            if r.follow
                && depth < FOLLOW_DEPTH
                && !hp.uninterpolated()
                && let Some(target) = bind::lexical(&hp.path, &base)
                && target.depth() > dir.depth()
                && crate::policy::is_at_or_beneath(&target, dir)
            {
                let next_base = match &r.follow_base {
                    Some(pd) => interp::substitute(pd, &env)
                        .ok()
                        .and_then(|pd| bind::lexical(&pd, &base)),
                    None => target.parent(),
                };
                let next_env = match &r.include_env {
                    Some(inc) => include_env(dir, &base, &env, inc, read),
                    None => env.clone(),
                };
                let next_included = included || r.include_env.is_some();
                if let Some(next_base) = next_base {
                    queue.push((target, None, depth + 1, next_base, next_env, next_included));
                }
            }
            paths.push(hp);
        }
    }
    (paths, yaml_error)
}

/// The variables of a file `include`d from a file at `base` interpolated
/// with `parent`: `parent`'s, then the include's env files for what
/// `parent` does not set (compose's `include`: the including file's
/// environment merged over the include's `env_file`s, later files winning
/// among those, or by default its project directory's `.env` when that
/// exists; `/dev/null` is skipped). An env file outside `dir`, or one the
/// helper cannot read, leaves what it might set unknown.
fn include_env(
    dir: &NormPath,
    base: &NormPath,
    parent: &interp::Env,
    inc: &extract::IncludeEnv,
    read: &mut ReadFile<'_>,
) -> interp::Env {
    use interp::Layer;
    let mut read_layer = |written: &str, optional: bool| -> Option<Layer> {
        let unreadable = |why: String| Some(Layer::Unreadable(why));
        let resolved = match interp::substitute(written, parent) {
            Ok(p) => p,
            Err(e) => return unreadable(format!("include env file {written}: {e}")),
        };
        if resolved == "/dev/null" {
            return None;
        }
        let Some(abs) = bind::lexical(&resolved, base) else {
            return unreadable(format!("include env file {resolved} is not a path"));
        };
        if !(abs.depth() > dir.depth() && crate::policy::is_at_or_beneath(&abs, dir)) {
            return unreadable(format!(
                "include env file {abs} is outside the project directory"
            ));
        }
        match read(&abs) {
            Ok(Some(b)) => match String::from_utf8(b) {
                Ok(t) => Some(Layer::Text(t)),
                Err(_) => unreadable(format!("include env file {abs} is not UTF-8")),
            },
            Ok(None) if optional => None,
            Ok(None) => unreadable(format!("include env file {abs} is missing")),
            Err(_) => unreadable(format!("include env file {abs} cannot be read")),
        }
    };
    let lower: Vec<Layer> = if inc.env_files.is_empty() {
        let dotenv = format!("{}/.env", inc.project_dir.trim_end_matches('/'));
        read_layer(&dotenv, true).into_iter().collect()
    } else {
        inc.env_files
            .iter()
            .rev()
            .filter_map(|(f, optional)| read_layer(f, *optional))
            .collect()
    };
    parent.beneath(lower)
}

/// A private copy of the project's compose files, one replaced by a
/// candidate (`compose.config`, §11.10), in a fresh mode-0700 directory
/// beside the lock directory (`/run/hlctrl-priv/` in production). Removed on
/// drop.
pub struct CandidateDir {
    base: OwnedFd,
    name: String,
    pub dir: OwnedFd,
    /// The copies' names, in `-f` order.
    pub files: Vec<RelPath>,
}

impl CandidateDir {
    /// # Errors
    ///
    /// `internal` when the base directory is not root-only (owned by this
    /// process's uid, no group or other bits); `io` otherwise.
    pub fn create(base_path: &Path, contents: Vec<(String, Vec<u8>)>) -> Result<Self, HelperError> {
        let io = |syscall: &'static str| {
            move |e: rustix::io::Errno| {
                HelperError::new(
                    ErrorKind::Io,
                    format!("{syscall} in the candidate directory: {e}"),
                )
                .with("errno", e.raw_os_error())
                .with("syscall", syscall)
            }
        };
        let base_str = base_path
            .to_str()
            .ok_or_else(|| HelperError::internal("the runtime directory is not UTF-8"))?;
        let base = crate::fsops::fixed::open_nofollow(base_str, OFlags::RDONLY | OFlags::DIRECTORY)
            .map_err(io("open"))?;
        let st = rustix::fs::fstat(&base).map_err(io("fstat"))?;
        if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o077 != 0 {
            return Err(
                HelperError::internal(format!("{base_str} is not private to the helper"))
                    .with("reason", "runtime_dir"),
            );
        }
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| HelperError::internal(format!("getrandom: {e}")))?;
        let name = format!(
            "{CANDIDATE_PREFIX}{}",
            rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        rustix::fs::mkdirat(&base, name.as_str(), Mode::from_raw_mode(0o700))
            .map_err(io("mkdirat"))?;
        let dir = match rustix::fs::openat(&base, name.as_str(), DIR_RDONLY, Mode::empty()) {
            Ok(d) => d,
            Err(e) => {
                let _ = rustix::fs::unlinkat(&base, name.as_str(), AtFlags::REMOVEDIR);
                return Err(io("openat")(e));
            }
        };
        let mut me = Self {
            base,
            name,
            dir,
            files: Vec::new(),
        };
        for (n, bytes) in contents {
            let fd = rustix::fs::openat(
                &me.dir,
                n.as_str(),
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(io("openat"))?;
            me.files.push(
                RelPath::from_component(&n).map_err(|e| HelperError::internal(e.to_string()))?,
            );
            let mut off = 0;
            while off < bytes.len() {
                off += rustix::io::write(&fd, &bytes[off..]).map_err(io("write"))?;
            }
        }
        Ok(me)
    }
}

impl Drop for CandidateDir {
    fn drop(&mut self) {
        for f in &self.files {
            let _ = rustix::fs::unlinkat(&self.dir, f.as_str(), AtFlags::empty());
        }
        let _ = rustix::fs::unlinkat(&self.base, self.name.as_str(), AtFlags::REMOVEDIR);
    }
}

/// Which `-f` files a compose command names.
pub enum Files<'a> {
    /// The project's own files, relative to its directory (the cwd).
    Real,
    /// Copies, as `/proc/self/fd/N/<name>`.
    Copy(&'a CandidateDir),
    /// The project's own files, then the helper's image-pin override
    /// ([`image::override_file`]) as `/proc/self/fd/N/<name>`.
    Pinned(&'a CandidateDir),
}

impl<'a> Files<'a> {
    /// The project's own files, plus the run's pin override when it has one.
    pub fn with_pins(pins: Option<&'a CandidateDir>) -> Self {
        pins.map_or(Files::Real, Files::Pinned)
    }
}

/// The file name of a run's image-pin override in its [`CandidateDir`].
pub const PIN_FILE: &str = "hlctrl-image-pins.yml";

/// The production runtime directory: [`runtime_dir`] under
/// [`LockDirs::system`](crate::lock::LockDirs::system).
pub const SYSTEM_RUNTIME_DIR: &str = "/run/hlctrl-priv";

/// The prefix of a [`CandidateDir`]'s name; 16 lowercase hex digits follow.
const CANDIDATE_PREFIX: &str = "compose-";

/// Whether the `config_files` label entries `files` end in the helper's own
/// pin override ([`PIN_FILE`]), which compose records like every `-f` file
/// of a pinned run ([`Files::Pinned`]). `docker::parse::ps` drops it from
/// the label as read, so the label names the project's real files only.
///
/// Recognized structurally, never by name alone: it is the **last** entry,
/// at least one other entry precedes it, its final component is
/// [`PIN_FILE`], and its parent is `/proc/self/fd/<decimal>` (the path the
/// helper passes) or `<SYSTEM_RUNTIME_DIR>/compose-<16 lowercase hex>` (the
/// same directory with the fd link resolved). Any other shape is kept, and
/// the project locator then refuses an entry outside the project directory.
pub fn ends_in_pin_override(files: &[String]) -> bool {
    let [_, .., last] = files else {
        return false;
    };
    let Some(parent) = last
        .strip_suffix(PIN_FILE)
        .and_then(|p| p.strip_suffix('/'))
    else {
        return false;
    };
    if let Some(fd) = parent.strip_prefix("/proc/self/fd/") {
        return !fd.is_empty()
            && fd.bytes().all(|b| b.is_ascii_digit())
            && (fd == "0" || !fd.starts_with('0'));
    }
    parent
        .strip_prefix(SYSTEM_RUNTIME_DIR)
        .and_then(|p| p.strip_prefix('/'))
        .and_then(|p| p.strip_prefix(CANDIDATE_PREFIX))
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The helper-private directory candidate copies and pin overrides are
/// created in: the lock directory's parent (`/run/hlctrl-priv/` in
/// production).
///
/// # Errors
///
/// `internal` when the lock directory has no parent.
pub fn runtime_dir(rt: &Runtime) -> Result<std::path::PathBuf, HelperError> {
    rt.locker
        .dirs()
        .locks
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| HelperError::internal("the lock directory has no parent"))
}

/// `$DOCKER compose [--progress json] -p <p> --project-directory . -f <f>…`,
/// cwd the project directory (§6.5 "cwd").
///
/// # Errors
///
/// `schema` for a file name the argv builder refuses.
pub fn compose_cmd<'a>(
    program: &'a ResolvedProgram,
    o: &'a Opened<'_>,
    files: &Files<'a>,
    progress: bool,
) -> Result<Cmd<'a>, HelperError> {
    compose_cmd_with(program, o, files, progress.then_some("json"))
}

/// As [`compose_cmd`] with `--progress quiet`: compose prints nothing of its
/// own, so a command run through it has its own streams and nothing else.
///
/// # Errors
///
/// `schema` for a file name the argv builder refuses.
pub fn compose_cmd_quiet<'a>(
    program: &'a ResolvedProgram,
    o: &'a Opened<'_>,
    files: &Files<'a>,
) -> Result<Cmd<'a>, HelperError> {
    compose_cmd_with(program, o, files, Some("quiet"))
}

fn compose_cmd_with<'a>(
    program: &'a ResolvedProgram,
    o: &'a Opened<'_>,
    files: &Files<'a>,
    progress: Option<&'static str>,
) -> Result<Cmd<'a>, HelperError> {
    let mut c = docker::cmd(program).lit("compose");
    if let Some(mode) = progress {
        c = c.lit("--progress").lit(mode);
    }
    c = c
        .opt("-p", &o.project.name)
        .map_err(argv_err)?
        .lits(&["--project-directory", "."]);
    if matches!(files, Files::Real | Files::Pinned(_)) {
        for f in &o.project.files {
            c = c.opt("-f", &ComposeFileArg(f.clone())).map_err(argv_err)?;
        }
    }
    if let Files::Copy(cd) | Files::Pinned(cd) = files {
        for f in &cd.files {
            c = c
                .lit("-f")
                .fd_child(cd.dir.as_fd(), &ComposeFileArg(f.clone()))
                .map_err(argv_err)?;
        }
    }
    Ok(c.cwd(o.dir.as_fd()))
}

/// `cmd` with `--profile <p>` for each of `profiles`: compose's global
/// option, so `cmd` must not have its subcommand yet.
///
/// # Errors
///
/// `schema` for a value the argv builder refuses.
pub fn with_profiles<'a>(
    mut c: Cmd<'a>,
    profiles: &'a [ProfileName],
) -> Result<Cmd<'a>, HelperError> {
    for p in profiles {
        c = c.opt("--profile", p).map_err(argv_err)?;
    }
    Ok(c)
}

/// `compose … [--profile <p>…] config --format json`: the rendered bytes,
/// or compose's stderr when it refused the project. `profiles` are enabled;
/// with none, a service gated by a profile is not in the render.
///
/// # Errors
///
/// `unavailable`, `io`, `limit_exceeded`.
pub fn render(
    rt: &Runtime,
    o: &Opened<'_>,
    files: &Files<'_>,
    profiles: &[ProfileName],
) -> Result<Result<Vec<u8>, String>, HelperError> {
    let program = docker::docker(&rt.programs)?;
    let c = with_profiles(compose_cmd(program, o, files, false)?, profiles)?
        .lits(&["config", "--format", "json"]);
    let out = docker::capture(&c)?;
    if out.status().success() {
        Ok(Ok(out.stdout_bytes().to_vec()))
    } else {
        Ok(Err(redacted_stderr(&out)))
    }
}

/// A failed compose capture's stderr, redacted ([`redact::captured`]).
pub fn redacted_stderr(out: &crate::exec::Captured) -> String {
    redact::captured(&out.stderr().text, out.stderr().truncated)
}

/// A compose capture that must succeed; on failure, `command_failed` with
/// the stderr redacted.
///
/// # Errors
///
/// As [`docker::capture_ok`].
pub fn capture_ok(c: &Cmd<'_>) -> Result<crate::exec::Captured, HelperError> {
    let out = docker::capture(c)?;
    let stderr = redacted_stderr(&out);
    out.success()
        .map_err(|e| HelperError::from(e).with("stderr", stderr))
}

/// The longest a streamed child that may build an image or pull images
/// (`compose.build`, and `up`, `pull` and `rebuild`) may run before it is
/// killed; a timeout kills the child mid-recreate.
pub const BUILD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2 * 60 * 60);

/// The longest a streamed compose child of any other verb may run.
pub const VERB_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// The most bytes (streams 1 and 2 together) a streamed compose child may
/// write before it is killed.
pub const STREAM_OUTPUT_MAX: usize = 64 * 1024 * 1024;

/// How long a streamed compose child of `verb` may run: [`BUILD_TIMEOUT`]
/// for `up`, `pull` and `rebuild` (they build or pull images), [`VERB_TIMEOUT`]
/// for every other verb.
pub const fn verb_timeout(verb: crate::proto::docker_ops::ComposeVerb) -> std::time::Duration {
    use crate::proto::docker_ops::ComposeVerb;
    match verb {
        ComposeVerb::Up | ComposeVerb::Pull | ComposeVerb::Rebuild => BUILD_TIMEOUT,
        _ => VERB_TIMEOUT,
    }
}

/// Options for a streamed compose child: it is killed after `timeout` or
/// after [`STREAM_OUTPUT_MAX`] bytes of output (either ends the call in a
/// typed `limit_exceeded`), and stream 2 goes through
/// [`redact::line`].
pub fn stream_options(timeout: std::time::Duration) -> crate::exec::RunOptions {
    crate::exec::RunOptions {
        timeout: Some(timeout),
        output_max: Some(STREAM_OUTPUT_MAX),
        stderr_lines: Some(crate::exec::LineFilter(redact::stream_line)),
        ..crate::exec::RunOptions::default()
    }
}

/// `compose … config --services`: the services enabled without a
/// `--profile` (compose's own default, `COMPOSE_PROFILES` included). It
/// resolves no `env_file`, so it answers for a project whose full render
/// fails on one.
///
/// # Errors
///
/// As [`render`]; `internal` for output that is not UTF-8.
pub fn services(
    rt: &Runtime,
    o: &Opened<'_>,
) -> Result<Result<BTreeSet<String>, String>, HelperError> {
    let program = docker::docker(&rt.programs)?;
    let c = compose_cmd(program, o, &Files::Real, false)?.lits(&["config", "--services"]);
    let out = docker::capture(&c)?;
    if !out.status().success() {
        return Ok(Err(redacted_stderr(&out)));
    }
    let text = std::str::from_utf8(out.stdout_bytes())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?;
    Ok(Ok(text.lines().map(str::to_string).collect()))
}

/// `compose … [--profile <p>…] config --hash *`: each rendered service's
/// config hash, as compose computes it for the
/// `com.docker.compose.config-hash` label of the containers it creates, or
/// compose's stderr when it refused the project.
///
/// # Errors
///
/// As [`render`]; `internal` for output that does not parse.
pub fn config_hashes(
    rt: &Runtime,
    o: &Opened<'_>,
    files: &Files<'_>,
    profiles: &[ProfileName],
) -> Result<Result<BTreeMap<String, String>, String>, HelperError> {
    let program = docker::docker(&rt.programs)?;
    let c = with_profiles(compose_cmd(program, o, files, false)?, profiles)?
        .lits(&["config", "--hash", "*"]);
    let out = docker::capture(&c)?;
    if !out.status().success() {
        return Ok(Err(redacted_stderr(&out)));
    }
    let text = std::str::from_utf8(out.stdout_bytes())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?;
    parse_config_hashes(text).map(Ok)
}

/// `<service> <hash>` per line.
fn parse_config_hashes(text: &str) -> Result<BTreeMap<String, String>, HelperError> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            l.split_once(' ')
                .filter(|(s, h)| !s.is_empty() && !h.is_empty() && !h.contains(' '))
                .map(|(s, h)| (s.to_string(), h.to_string()))
                .ok_or_else(|| {
                    HelperError::internal(format!("compose printed a config hash line {l:?}"))
                        .with("reason", "unparsable_output")
                })
        })
        .collect()
}

/// The containers `start` or `restart` would start that compose created
/// from another config than the one judged (§10.3 "Bind sources at every
/// start"): a container of a rendered service (one of `services` when the
/// run is limited to some; not a `compose run` one-off) whose
/// `com.docker.compose.config-hash` label is none of the service's hashes
/// in `hashes`. Each map is one rendering of the same files (the run's
/// pinned render, and the render without the helper's pins, which an
/// admin's run creates its containers from); a container matching any of
/// them was created from the config judged. A container of a service no
/// map holds (a profile not enabled, an orphan) is one compose does not
/// start, and is not listed. Reports are `stale_container`, kind
/// `capability`, path `container:<name>`.
pub fn stale_containers(
    hashes: &[&BTreeMap<String, String>],
    containers: &[docker::parse::ContainerHash],
    services: Option<&BTreeSet<String>>,
) -> Vec<HostPathReport> {
    use crate::proto::docker_ops::FixedBindRule as Fixed;
    containers
        .iter()
        .filter(|c| !c.oneoff.eq_ignore_ascii_case("true"))
        .filter(|c| services.is_none_or(|s| s.contains(&c.service)))
        .filter_map(|c| {
            let wanted: Vec<&String> = hashes.iter().filter_map(|h| h.get(&c.service)).collect();
            if wanted.is_empty() {
                return None;
            }
            (!wanted.contains(&&c.config_hash)).then(|| HostPathReport {
                service: Some(c.service.clone()),
                kind: HostPathKind::Capability,
                path: format!("container:{}", c.names),
                read_only: false,
                allowed: false,
                rule: Fixed::StaleContainer.id().to_string(),
                written: None,
                detail: None,
            })
        })
        .collect()
}

/// `services` and every service they depend on, transitively, in the
/// rendered config: what `docker compose start <service>…` starts. Every
/// `depends_on` edge counts, `required: false` ones included (an optional
/// dependency the render holds is started too). A dependency the render does
/// not hold is kept by name; no container of it is judged.
///
/// # Errors
///
/// `internal` for a render that does not parse.
pub fn dependency_closure(
    rendered: &[u8],
    services: &[crate::proto::types::ServiceName],
) -> Result<BTreeSet<String>, HelperError> {
    Ok(crate::proto::docker_ops::dependency_closure(
        &dependency_edges(rendered)?,
        services
            .iter()
            .map(crate::proto::types::ServiceName::as_str),
    ))
}

/// Each rendered service and every service it depends on directly, every
/// `depends_on` edge counted, `required: false` ones included
/// ([`crate::proto::docker_ops::ConfigReport::depends_on`]).
///
/// # Errors
///
/// `internal` for a render that does not parse.
pub fn dependency_edges(rendered: &[u8]) -> Result<BTreeMap<String, Vec<String>>, HelperError> {
    Ok(parse_service_graph(rendered)?
        .into_iter()
        .map(|(s, n)| {
            let mut deps = n.depends_on;
            deps.extend(n.optional);
            (s, deps)
        })
        .collect())
}

/// One service of a [`ServiceGraph`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceNode {
    /// The profiles that gate it; none: always enabled.
    pub profiles: Vec<ProfileName>,
    /// The services it requires: the keys of its rendered `depends_on`
    /// whose `required` is not `false`. Compose folds the implicit
    /// dependencies (`network_mode: service:`, `volumes_from`, `links`) into
    /// the rendered `depends_on` as required entries, so they are included;
    /// a `required: false` dependency is in [`Self::optional`] instead.
    pub depends_on: Vec<String>,
    /// The services it depends on with `required: false`: compose accepts
    /// a project in which they are disabled, so they force no profile on;
    /// one compose's default enabled stays enabled by keeping the default's
    /// profiles, not by this edge.
    pub optional: Vec<String>,
}

/// Every service of a project with every profile enabled.
#[derive(Debug, Clone, Default)]
pub struct ServiceGraph {
    pub services: BTreeMap<String, ServiceNode>,
    /// Every profile the project declares, in compose's order.
    pub profiles: Vec<ProfileName>,
    /// The render with all of [`Self::profiles`] enabled.
    pub rendered: Vec<u8>,
}

/// Every service of the project, each with the profiles that gate it and
/// the services it depends on: `config --profiles`, then a render with every
/// one of them enabled. Profile and service names are compose's own output,
/// never a caller's.
///
/// # Errors
///
/// As [`render`]; `internal` for output that does not parse.
pub fn service_graph(
    rt: &Runtime,
    o: &Opened<'_>,
) -> Result<Result<ServiceGraph, String>, HelperError> {
    let all = match profiles(rt, o, &Files::Real)? {
        Ok(all) => all,
        Err(stderr) => return Ok(Err(stderr)),
    };
    let rendered = match render(rt, o, &Files::Real, &all)? {
        Ok(r) => r,
        Err(stderr) => return Ok(Err(stderr)),
    };
    let services = parse_service_graph(&rendered)?;
    Ok(Ok(ServiceGraph {
        services,
        profiles: all,
        rendered,
    }))
}

/// Every profile the project declares, read from `files`
/// (`config --profiles`), in compose's order: compose's own output, never a
/// caller's. `Err` holds compose's stderr when it refused the project.
///
/// # Errors
///
/// As [`render`]; `internal` for a line that is not a profile name.
pub fn profiles(
    rt: &Runtime,
    o: &Opened<'_>,
    files: &Files<'_>,
) -> Result<Result<Vec<ProfileName>, String>, HelperError> {
    let program = docker::docker(&rt.programs)?;
    let c = compose_cmd(program, o, files, false)?.lits(&["config", "--profiles"]);
    let out = docker::capture(&c)?;
    if !out.status().success() {
        return Ok(Err(redacted_stderr(&out)));
    }
    let text = std::str::from_utf8(out.stdout_bytes())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?;
    let all = text
        .lines()
        .map(|l| {
            ProfileName::parse(l).ok_or_else(|| {
                HelperError::internal(format!("compose listed a profile name {l:?}"))
                    .with("reason", "unparsable_output")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Ok(all))
}

/// The `services` of a rendered config, each with its `profiles` and the
/// keys of its `depends_on`, split into required and optional.
fn parse_service_graph(rendered: &[u8]) -> Result<BTreeMap<String, ServiceNode>, HelperError> {
    let bad = |m: String| HelperError::internal(m).with("reason", "unparsable_output");
    let doc: serde_json::Value =
        serde_json::from_slice(rendered).map_err(|e| bad(e.to_string()))?;
    let Some(services) = doc.get("services").and_then(serde_json::Value::as_object) else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (name, svc) in services {
        let mut profiles = Vec::new();
        if let Some(list) = svc.get("profiles").and_then(serde_json::Value::as_array) {
            for p in list {
                let p = p
                    .as_str()
                    .and_then(ProfileName::parse)
                    .ok_or_else(|| bad(format!("service {name:?} has a profile {p}")))?;
                profiles.push(p);
            }
        }
        let (mut depends_on, mut optional) = (Vec::new(), Vec::new());
        if let Some(m) = svc.get("depends_on").and_then(serde_json::Value::as_object) {
            for (k, d) in m {
                if d.get("required").and_then(serde_json::Value::as_bool) == Some(false) {
                    optional.push(k.clone());
                } else {
                    depends_on.push(k.clone());
                }
            }
        }
        out.insert(
            name.clone(),
            ServiceNode {
                profiles,
                depends_on,
                optional,
            },
        );
    }
    Ok(out)
}

/// What the named volumes a project mounts already are on the node:
/// each existing one's driver and options judged ([`extract::volume_opts`];
/// a bind becomes a `volume_existing` host path, anything unjudged a
/// `volume_driver` refusal), and each one that is not the project's own
/// ([`content::ForeignVolume`]): it exists labelled with another compose
/// project, or exists with no compose project label, or is external and
/// does not exist.
#[derive(Debug, Default)]
pub struct ExistingVolumes {
    pub host_paths: Vec<HostPath>,
    pub refused: Vec<Judged>,
    pub foreign: Vec<content::ForeignVolume>,
}

/// Judge `uses` against the volumes docker reports (`existing`, inspected).
pub fn existing_volumes(
    project: &str,
    uses: &[extract::NamedVolumeUse],
    existing: &[docker::parse::VolumeInfo],
) -> ExistingVolumes {
    use crate::proto::docker_ops::FixedBindRule as Fixed;
    let mut out = ExistingVolumes::default();
    for u in uses {
        let Some(info) = existing.iter().find(|i| i.name == u.name) else {
            // Compose creates a missing non-external volume, labelled with
            // this project; a missing external one is not this project's.
            if u.external {
                out.foreign.push(content::ForeignVolume {
                    service: u.service.clone(),
                    name: u.name.clone(),
                    read_only: u.read_only,
                    refusal: Fixed::UnownedVolume,
                });
            }
            continue;
        };
        match extract::volume_opts(Some(&info.driver), Ok(info.options.as_ref())) {
            extract::VolumeOpts::Plain | extract::VolumeOpts::Tmpfs => {}
            extract::VolumeOpts::Bind { device, read_only } => out.host_paths.push(HostPath::new(
                Some(&u.service),
                HostPathKind::VolumeExisting,
                &device,
                u.read_only || read_only,
            )),
            extract::VolumeOpts::Unjudged(what) => {
                let opts = info.options.as_ref().map(|m| {
                    serde_json::Value::Object(
                        m.iter()
                            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                            .collect(),
                    )
                });
                let item = extract::volume_def_item(
                    &u.name,
                    Some(&serde_json::Value::String(info.driver.clone())),
                    opts.as_ref(),
                );
                out.refused.push(Judged::one(
                    Some(u.service.clone()),
                    HostPathKind::VolumeExisting,
                    format!("{}:{what}", u.name),
                    u.read_only,
                    Class::of(Fixed::VolumeDriver, item),
                    Origin::Fixed,
                ));
            }
        }
        let refusal = match info.compose_project() {
            Some(p) if p == project => continue,
            Some(_) => Fixed::OtherProjectVolume,
            None => Fixed::UnownedVolume,
        };
        out.foreign.push(content::ForeignVolume {
            service: u.service.clone(),
            name: u.name.clone(),
            read_only: u.read_only,
            refusal,
        });
    }
    out
}

/// Judge the networks the project's services attach to against the networks
/// docker reports (`existing`, inspected): a missing non-external one is
/// created by compose, labelled with this project, and needs nothing; a
/// missing external one is `unowned_network`; an existing non-external one
/// labelled with this project whose driver and options are exactly those of
/// the render's network definition item needs nothing more (the item judges
/// it); any other existing one is
/// `network_driver` unless its driver is `bridge` and its options are the
/// harmless bridge ones ([`keys::NET_DRIVER_OPTS`]), else
/// `other_project_network` when labelled with another compose project, else
/// `unowned_network` when it has no compose project label.
pub fn existing_networks(
    project: &str,
    uses: &[extract::NamedNetworkUse],
    existing: &[docker::NetworkInfo],
) -> Vec<content::ForeignNetwork> {
    use crate::proto::docker_ops::FixedBindRule as Fixed;
    let mut out = Vec::new();
    for u in uses {
        let foreign = |what: String, refusal| content::ForeignNetwork {
            service: u.service.clone(),
            name: u.name.clone(),
            what,
            refusal,
        };
        let Some(info) = existing.iter().find(|i| i.name == u.name) else {
            if u.external {
                out.push(foreign(String::new(), Fixed::UnownedNetwork));
            }
            continue;
        };
        // This project's own network, created as the render defines it: its
        // definition is judged once as the project item `NetworkDef`
        // (`extract::network_def_item`), not again per attachment.
        if let Some((driver, opts)) = &u.def
            && !u.external
            && info.compose_project() == Some(project)
            && info.driver == driver.as_deref().unwrap_or("bridge")
            && info.options.clone().unwrap_or_default() == *opts
        {
            continue;
        }
        if info.driver != "bridge" {
            out.push(foreign(
                format!("driver={}", info.driver),
                Fixed::NetworkDriver,
            ));
            continue;
        }
        let odd_option = info
            .options
            .iter()
            .flatten()
            .any(|(k, _)| !keys::NET_DRIVER_OPTS.contains(&k.as_str()));
        if odd_option {
            out.push(foreign("driver_opts".into(), Fixed::NetworkDriver));
            continue;
        }
        match info.compose_project() {
            Some(p) if p == project => {}
            Some(_) => out.push(foreign(String::new(), Fixed::OtherProjectNetwork)),
            None => out.push(foreign(String::new(), Fixed::UnownedNetwork)),
        }
    }
    out
}

/// The `socket_proxy_unverified` findings: each service whose image is a
/// recognized socket proxy ([`proxy::image_kind`]) that does not qualify
/// ([`image::qualifies`]). It is no vetted proxy (§10.3); for a tenant, the
/// decision reports why beside a refused mount of the service
/// ([`Origin::UnverifiedProxy`]).
fn unverified_proxies(facts: &BTreeMap<String, extract::ServiceFacts>) -> Vec<Judged> {
    use crate::proto::docker_ops::FixedBindRule as Fixed;
    facts
        .iter()
        .filter_map(|(svc, f)| {
            let image = f.image.as_deref()?;
            proxy::image_kind(image)?;
            if image::qualifies(f) {
                return None;
            }
            let item = crate::baseline::item::Item::SocketProxy {
                repo: image.to_string(),
                tier: crate::proto::role::ProxyTier::None,
            };
            Some(Judged::one(
                Some(svc.clone()),
                HostPathKind::Capability,
                format!("image:{image}"),
                false,
                Class::of(Fixed::SocketProxyUnverified, item),
                Origin::UnverifiedProxy,
            ))
        })
        .collect()
}

/// The services of a render whose image the helper pins for a run
/// ([`image`]), each with the image the project names. Only a tenant's run
/// pins: a recognized socket proxy's image, and one the tenant's allowance
/// pins (its `image`) and the service runs as written. An admin's run pins
/// and pulls nothing: an admin is not held to a vetted proxy or a pin. A
/// service that runs an image of a repository the project builds is not
/// pinned (it never qualifies), nor is one whose image is no
/// [`ImageRef`](crate::proto::docker_ops::ImageRef).
pub fn pin_candidates(
    caller: &Caller,
    facts: &BTreeMap<String, extract::ServiceFacts>,
) -> BTreeMap<String, crate::proto::docker_ops::ImageRef> {
    let mut out = BTreeMap::new();
    let Caller::Tenant(_) = caller else {
        return out;
    };
    for (svc, f) in facts {
        let Some(name) = f.image.as_deref() else {
            continue;
        };
        let pinned = crate::proto::types::ServiceName::parse(svc)
            .ok()
            .and_then(|s| caller.allowance_for(&s))
            .is_some_and(|fields| {
                fields
                    .iter()
                    .rev()
                    .find_map(|a| a.image.as_ref())
                    .is_some_and(|i| i.as_str() == name)
            });
        if f.image_built || !(pinned || proxy::image_kind(name).is_some()) {
            continue;
        }
        if let Ok(r) = crate::proto::docker_ops::ImageRef::parse(name) {
            out.insert(svc.clone(), r);
        }
    }
    out
}

/// The pins a check that runs nothing judges by ([`image::Pin::predicted`]).
pub fn predicted_pins(
    candidates: &BTreeMap<String, crate::proto::docker_ops::ImageRef>,
) -> image::Pins {
    candidates
        .iter()
        .map(|(svc, r)| (svc.clone(), image::Pin::predicted(r.as_str())))
        .collect()
}

/// The limit name of an image pull budget overrun (`limit_exceeded`). The
/// budget is all the `docker pull`s of one run's pins ([`pull_pins`]) together,
/// the policy's `compose.pull_budget_secs`
/// ([`crate::policy::Compose::pull_budget`]). They run under the project's
/// exclusive lock, before the verb; a one-shot's own timeout covers its `run`
/// only.
pub const PULL_BUDGET_LIMIT: &str = "image_pull_budget_ms";

/// `docker pull -- <name>`, once per image of `candidates`, all within one
/// `budget` (the policy's pull budget for a run): each service pinned to
/// `<repository>@<digest>`, the digest the registry served in that pull
/// ([`image::pull_digest`]).
///
/// # Errors
///
/// Fails closed: `command_failed` (reason `image_pull_failed`, with the
/// image and docker's redacted stderr) for a pull that fails; `internal`
/// (reason `image_pull_digest`) for one that prints no digest, more than one,
/// or another than the name pins; `limit_exceeded` (limit
/// [`PULL_BUDGET_LIMIT`], with the image) when the pulls outrun `budget`;
/// `unavailable`, `limit_exceeded` for an output cap.
pub fn pull_pins(
    rt: &Runtime,
    candidates: &BTreeMap<String, crate::proto::docker_ops::ImageRef>,
    budget: std::time::Duration,
) -> Result<image::Pins, HelperError> {
    pull_pins_by(rt, candidates, budget, std::time::Instant::now() + budget)
}

/// [`pull_pins`] against the `deadline` of a run's whole `budget`: what a
/// run that pulls in two passes (the allowance and proxy pins, then the
/// images of its baseline's elevated services) shares between them.
///
/// # Errors
///
/// As [`pull_pins`].
pub fn pull_pins_by(
    rt: &Runtime,
    candidates: &BTreeMap<String, crate::proto::docker_ops::ImageRef>,
    budget: std::time::Duration,
    deadline: std::time::Instant,
) -> Result<image::Pins, HelperError> {
    let program = docker::docker(&rt.programs)?;
    let mut digests: BTreeMap<&str, String> = BTreeMap::new();
    let mut pins = image::Pins::new();
    for (svc, r) in candidates {
        let name = r.as_str();
        if !digests.contains_key(name) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            digests.insert(name, pull_digest(program, r, left, budget)?);
        }
        let pinned = image::pinned_reference(name, &digests[name]);
        crate::proto::docker_ops::ImageRef::parse(&pinned).map_err(|e| {
            HelperError::internal(format!("the pinned reference {pinned:?} is invalid: {e}"))
        })?;
        pins.insert(
            svc.clone(),
            image::Pin {
                from: name.to_string(),
                image: pinned,
            },
        );
    }
    Ok(pins)
}

/// One `docker pull -- <r>`, killed after `left` (what remains of the run's
/// `budget`): the registry digest it printed.
fn pull_digest(
    program: &ResolvedProgram,
    r: &crate::proto::docker_ops::ImageRef,
    left: std::time::Duration,
    budget: std::time::Duration,
) -> Result<String, HelperError> {
    let name = r.as_str();
    let overrun = || {
        let ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX);
        HelperError::limit_exceeded(PULL_BUDGET_LIMIT, ms, ms).with("image", name)
    };
    if left.is_zero() {
        return Err(overrun());
    }
    let c = docker::cmd(program)
        .lit("pull")
        .end_of_options()
        .arg(r)
        .map_err(argv_err)?;
    let limits = crate::exec::CaptureLimits {
        timeout: left,
        ..crate::exec::CaptureLimits::default()
    };
    let out = c.capture(&limits).map_err(|e| match e {
        crate::exec::ExecError::Timeout { .. } => overrun(),
        e => HelperError::from(e),
    })?;
    let stderr = redacted_stderr(&out);
    let out = out.success().map_err(|e| {
        HelperError::from(e)
            .with("reason", "image_pull_failed")
            .with("image", name)
            .with("stderr", stderr)
    })?;
    let refused = |m: String| {
        HelperError::internal(m)
            .with("reason", "image_pull_digest")
            .with("image", name)
    };
    let text = String::from_utf8_lossy(out.stdout_bytes());
    let digest = image::pull_digest(&text).map_err(|e| {
        refused(format!(
            "docker pull of {name} printed {}",
            match e {
                image::DigestError::Missing => "no registry digest",
                image::DigestError::Ambiguous => "more than one registry digest",
            }
        ))
    })?;
    if let Some(named) = image::named_digest(name)
        && named != digest
    {
        return Err(refused(format!(
            "docker pull of {name} resolved to {digest}"
        )));
    }
    Ok(digest)
}

/// A run's image pins applied: `None` when it has none; otherwise the
/// override file ([`image::override_file`]) in a fresh helper-private
/// [`CandidateDir`] (mode 0700, the file 0600, root's), removed on drop.
///
/// # Errors
///
/// As [`CandidateDir::create`].
pub fn pin_dir(rt: &Runtime, pins: &image::Pins) -> Result<Option<CandidateDir>, HelperError> {
    if pins.is_empty() {
        return Ok(None);
    }
    CandidateDir::create(
        &runtime_dir(rt)?,
        vec![(PIN_FILE.to_string(), image::override_file(pins))],
    )
    .map(Some)
}

/// The rendered config's services and every finding on it: each host
/// path's (the bind check), including named volumes that already exist with
/// bind options (`volume_existing`); every service capability's
/// ([`content::check`]); the volumes that are not the project's own
/// ([`content::volumes`]) and the existing networks that are not its own
/// plain bridges ([`content::networks`]); each socket proxy whose image does
/// not qualify; and the keys and volume drivers the judge does not know
/// ([`extract::Refused`]). `pins` are the run's image pins
/// ([`image::apply`]), and each service's image facts are recorded for the
/// tenant's image gate. `read_files` are the files the pre-check found
/// compose reading ([`Precheck::read_files`]); no writable mount may cover
/// one. The findings are the same for every caller; what is refused is
/// decided from them for the caller ([`decide_for`]).
///
/// # Errors
///
/// `internal` for an unparsable config; docker's errors from the volume
/// lookup.
pub fn full_check(
    rt: &Runtime,
    o: &Opened<'_>,
    rendered: &[u8],
    read_files: &[NormPath],
    pins: &image::Pins,
) -> Result<(Vec<String>, Findings), HelperError> {
    let mut r = extract::rendered(rendered, o.project.name.as_str())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?;
    image::apply(&mut r.facts, pins);
    let mut paths = r.host_paths;
    let mut existing = ExistingVolumes::default();
    if !r.named_volumes.is_empty() {
        let names = docker::volume_names(&rt.programs)?;
        let used: Vec<&docker::args::VolumeName> = names
            .iter()
            .filter(|v| r.named_volumes.iter().any(|u| u.name == v.as_str()))
            .collect();
        let infos = docker::volume_inspect(&rt.programs, &used)?;
        existing = existing_volumes(o.project.name.as_str(), &r.named_volumes, &infos);
        paths.append(&mut existing.host_paths);
    }
    let scope = bind::Scope {
        compose_read: read_files,
        ..o.scope()
    };
    let mut findings = Findings::new(bind::check_with(&scope, &paths, &r.facts, &RealHostFs))
        .with_images(ImageFacts::all(&r.facts));
    findings.extend(unverified_proxies(&r.facts));
    findings.extend(content::check(&r.facts));
    findings.extend(content::volumes(&existing.foreign));
    findings.extend(existing.refused);
    if !r.named_networks.is_empty() {
        let names = docker::network_names(&rt.programs)?;
        let used: Vec<&docker::args::NetworkName> = names
            .iter()
            .filter(|n| r.named_networks.iter().any(|u| u.name == n.as_str()))
            .collect();
        let infos = docker::network_inspect(&rt.programs, &used)?;
        let foreign = existing_networks(o.project.name.as_str(), &r.named_networks, &infos);
        findings.extend(content::networks(&foreign));
    }
    findings.extend(r.refused.into_iter().map(extract::Refused::judged));
    Ok((r.services, findings))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn np(s: &str) -> NormPath {
        NormPath::parse(s).unwrap()
    }

    /// Collect from `files` (path → content), starting at `start`.
    fn run(start: &[&str], files: &[(&str, &str)]) -> (Vec<HostPath>, Option<String>) {
        let map: BTreeMap<String, String> = files
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let start = start.iter().map(|s| (np(s), None)).collect();
        collect_refs(&np("/p/web"), start, &mut |abs| {
            Ok(map.get(&abs.to_string()).map(|s| s.as_bytes().to_vec()))
        })
    }

    /// Where each path resolves, as the bind check will join it.
    fn resolved(paths: &[HostPath]) -> Vec<(HostPathKind, String)> {
        paths
            .iter()
            .map(|h| {
                let base = h.base.as_deref().map_or_else(|| np("/p/web"), np);
                (h.kind, bind::lexical(&h.path, &base).unwrap().to_string())
            })
            .collect()
    }

    /// The visitor sees each parsed file once per environment, the `-f`
    /// file first, with the variables it is interpolated with: an included
    /// file the including project's `PROJECT_BASE_PATH`, over its own `.env`.
    #[test]
    fn the_visitor_sees_each_file_with_its_variables() {
        let files: BTreeMap<String, String> = [
            ("/p/web/.env", "PROJECT_BASE_PATH=/p/web\n"),
            (
                "/p/web/compose.yml",
                "include:\n  - child/compose.yml\nservices:\n  web:\n    image: x\n",
            ),
            (
                "/p/web/child/.env",
                "PROJECT_BASE_PATH=/p/web/child\nOWN=1\n",
            ),
            (
                "/p/web/child/compose.yml",
                "services:\n  c:\n    image: y\n",
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let mut seen = Vec::new();
        let (_, err) = collect_refs_visiting(
            &np("/p/web"),
            vec![(np("/p/web/compose.yml"), None)],
            &mut |abs| Ok(files.get(&abs.to_string()).map(|s| s.as_bytes().to_vec())),
            &mut |v| {
                seen.push((
                    v.path.to_string(),
                    v.included,
                    interp::substitute("${PROJECT_BASE_PATH}", v.env).ok(),
                ));
            },
        );
        assert_eq!(err, None);
        assert_eq!(
            seen,
            [
                (
                    "/p/web/compose.yml".to_string(),
                    false,
                    Some("/p/web".to_string())
                ),
                (
                    "/p/web/child/compose.yml".to_string(),
                    true,
                    Some("/p/web".to_string())
                ),
            ]
        );
    }

    /// A `-f sub/override.yml` resolves against the project directory, as
    /// compose does with `--project-directory .`, not against `sub/`.
    #[test]
    fn a_dash_f_file_resolves_against_the_project_dir() {
        let (paths, err) = run(
            &["/p/web/sub/override.yml"],
            &[(
                "/p/web/sub/override.yml",
                "services:\n  web:\n    env_file: ../x.env\n",
            )],
        );
        assert_eq!(err, None);
        assert_eq!(
            resolved(&paths),
            [(HostPathKind::EnvFile, "/p/x.env".to_string())]
        );
    }

    /// An included file resolves against its own directory, or the
    /// include's `project_directory`; an extended file against its own;
    /// recursion follows both.
    #[test]
    fn includes_and_extends_resolve_against_their_own_base() {
        let (paths, err) = run(
            &["/p/web/compose.yml"],
            &[
                (
                    "/p/web/compose.yml",
                    "include:\n  - inc/a.yml\n  - path: inc/b.yml\n    project_directory: pd\nservices:\n  web:\n    extends:\n      file: ext/base.yml\n      service: base\n",
                ),
                ("/p/web/inc/a.yml", "services:\n  a:\n    env_file: a.env\n"),
                ("/p/web/inc/b.yml", "services:\n  b:\n    env_file: b.env\n"),
                (
                    "/p/web/ext/base.yml",
                    "services:\n  base:\n    env_file: base.env\n    extends:\n      file: deeper.yml\n      service: x\n",
                ),
                (
                    "/p/web/ext/deeper.yml",
                    "services:\n  x:\n    label_file: x.labels\n",
                ),
            ],
        );
        assert_eq!(err, None);
        let got = resolved(&paths);
        for want in [
            (HostPathKind::EnvFile, "/p/web/inc/a.env"),
            (HostPathKind::EnvFile, "/p/web/pd/b.env"),
            (HostPathKind::EnvFile, "/p/web/ext/base.env"),
            (HostPathKind::LabelFile, "/p/web/ext/x.labels"),
            (HostPathKind::Extends, "/p/web/ext/deeper.yml"),
        ] {
            assert!(
                got.contains(&(want.0, want.1.to_string())),
                "missing {want:?} in {got:#?}"
            );
        }
    }

    /// Each path's kind, as resolved, and as written when it held variables.
    fn interpolated(paths: &[HostPath]) -> Vec<(HostPathKind, String, Option<String>)> {
        paths
            .iter()
            .map(|h| (h.kind, h.path.clone(), h.written().map(str::to_string)))
            .collect()
    }

    /// The project's `.env` resolves `${PROJECT_BASE_PATH}` in a `-f` file,
    /// and in an included file the including file's values win over the
    /// included one's `.env`, which supplies only what the including file
    /// does not set; an empty value takes the `:-` default. The same project
    /// rendered by `docker compose config` (v2.39) read exactly these files.
    #[test]
    fn an_included_file_takes_the_including_file_s_variables_first() {
        let (paths, err) = run(
            &["/p/web/compose.yml"],
            &[
                ("/p/web/.env", "PROJECT_BASE_PATH=/p/web\nONLYP=/p/p\n"),
                (
                    "/p/web/compose.yml",
                    "include:\n  - ${PROJECT_BASE_PATH}/child/compose.yaml\nservices:\n  app:\n    env_file: ${PROJECT_BASE_PATH}/secrets/app.env\n",
                ),
                (
                    "/p/web/child/.env",
                    "PROJECT_BASE_PATH=/elsewhere\nONLYC=/c\nONLYP=/wrongp\nE=\n",
                ),
                (
                    "/p/web/child/compose.yaml",
                    "services:\n  child:\n    env_file:\n      - ${PROJECT_BASE_PATH}/child/x.env\n      - ${ONLYC}/c.env\n      - ${ONLYP}/p.env\n      - ${E:-/empty}/e.env\n",
                ),
            ],
        );
        assert_eq!(err, None);
        let s = |x: &str| x.to_string();
        let w = |x: &str| Some(x.to_string());
        assert_eq!(
            interpolated(&paths),
            [
                (
                    HostPathKind::Include,
                    s("/p/web/child/compose.yaml"),
                    w("${PROJECT_BASE_PATH}/child/compose.yaml")
                ),
                (
                    HostPathKind::EnvFile,
                    s("/p/web/secrets/app.env"),
                    w("${PROJECT_BASE_PATH}/secrets/app.env")
                ),
                (
                    HostPathKind::EnvFile,
                    s("/p/web/child/x.env"),
                    w("${PROJECT_BASE_PATH}/child/x.env")
                ),
                (HostPathKind::EnvFile, s("/c/c.env"), w("${ONLYC}/c.env")),
                (HostPathKind::EnvFile, s("/p/p/p.env"), w("${ONLYP}/p.env")),
                (
                    HostPathKind::EnvFile,
                    s("/empty/e.env"),
                    w("${E:-/empty}/e.env")
                ),
            ]
        );
    }

    /// An include's own `env_file` list replaces its `.env`: later files
    /// win among them, and the including file's values over all of them.
    /// One outside the project directory is not read: what it might set
    /// stays unresolved, what the including file sets still resolves.
    #[test]
    fn an_include_s_env_files_supply_what_the_including_file_does_not_set() {
        let (paths, err) = run(
            &["/p/web/compose.yml"],
            &[
                ("/p/web/.env", "BASE=/p/web\n"),
                (
                    "/p/web/compose.yml",
                    "include:\n  - path: inc/a.yml\n    env_file: [inc/one.env, inc/two.env]\n  - path: inc/b.yml\n    env_file: ../outside.env\n",
                ),
                ("/p/web/inc/.env", "X=/dotenv\n"),
                ("/p/web/inc/one.env", "X=/one\nY=/y\nBASE=/wrong\n"),
                ("/p/web/inc/two.env", "X=/two\n"),
                (
                    "/p/web/inc/a.yml",
                    "services:\n  a:\n    env_file: [\"${X}/x.env\", \"${Y}/y.env\", \"${BASE}/b.env\"]\n",
                ),
                (
                    "/p/web/inc/b.yml",
                    "services:\n  b:\n    env_file: [\"${BASE}/b.env\", \"${X}/x.env\"]\n",
                ),
            ],
        );
        assert_eq!(err, None);
        let got: Vec<(String, Option<String>)> = paths
            .iter()
            .filter(|h| h.kind == HostPathKind::EnvFile)
            .map(|h| (h.path.clone(), h.unresolved().map(str::to_string)))
            .collect();
        let s = |x: &str| x.to_string();
        assert_eq!(
            got,
            [
                (s("/p/web/b.env"), None),
                (
                    s("${X}/x.env"),
                    Some(s(
                        "X unknown: include env file /p/outside.env is outside the project directory"
                    ))
                ),
                (s("/two/x.env"), None),
                (s("/y/y.env"), None),
                (s("/p/web/b.env"), None),
            ]
        );
    }

    /// A followed `include` or `extends` that does not resolve is not
    /// followed: the check refuses it (`interpolated`), naming the variable.
    /// An `extends` file is interpolated with the extending file's values.
    #[test]
    fn an_unresolved_include_is_not_followed() {
        let (paths, err) = run(
            &["/p/web/compose.yml"],
            &[
                ("/p/web/.env", "BASE=/p/web\n"),
                (
                    "/p/web/compose.yml",
                    "include:\n  - ${MISSING}/inc.yml\nservices:\n  web:\n    extends:\n      file: ${BASE}/ext/base.yml\n      service: base\n",
                ),
                (
                    "/p/web/inc.yml",
                    "services:\n  i:\n    env_file: never.env\n",
                ),
                (
                    "/p/web/ext/base.yml",
                    "services:\n  base:\n    env_file: ${BASE}/ext/base.env\n",
                ),
            ],
        );
        assert_eq!(err, None);
        let inc = &paths[0];
        assert_eq!(inc.kind, HostPathKind::Include);
        assert!(inc.uninterpolated());
        assert_eq!(inc.unresolved(), Some("MISSING unset"));
        assert!(!paths.iter().any(|h| h.path == "never.env"));
        assert!(
            paths
                .iter()
                .any(|h| h.kind == HostPathKind::EnvFile && h.path == "/p/web/ext/base.env"),
            "{paths:#?}"
        );
    }

    /// `required: false` edges are kept, apart from the required ones (an
    /// implicit dependency renders as required).
    #[test]
    fn the_service_graph_keeps_optional_edges_apart() {
        let g = parse_service_graph(
            br#"{"services": {
                "tool": {"profiles": ["tools"], "depends_on": {
                    "opt": {"condition": "service_started", "required": false},
                    "db": {"condition": "service_started", "required": true},
                    "net": {"condition": "service_started"}}},
                "opt": {"profiles": ["optional"]}, "db": {}, "net": {}}}"#,
        )
        .unwrap();
        let tool = &g["tool"];
        assert_eq!(tool.depends_on, ["db", "net"]);
        assert_eq!(tool.optional, ["opt"]);
        assert_eq!(tool.profiles, [ProfileName::parse("tools").unwrap()]);
        assert!(g["opt"].optional.is_empty() && g["opt"].depends_on.is_empty());
    }

    fn hashed(service: &str, oneoff: &str, hash: &str) -> docker::parse::ContainerHash {
        docker::parse::ContainerHash {
            names: format!("web-{service}-1"),
            service: service.into(),
            oneoff: oneoff.into(),
            config_hash: hash.into(),
            image: String::new(),
        }
    }

    /// A container whose recorded hash differs from its service's rendered
    /// one is stale; a one-off, a container of a service not rendered, and
    /// one of a service the run does not name are not judged.
    #[test]
    fn a_container_created_from_another_config_is_stale() {
        let hashes = parse_config_hashes("app aaa\ndb bbb\n").unwrap();
        let containers = [
            hashed("app", "False", "aaa"),
            hashed("db", "False", "old"),
            hashed("app", "True", "old"),
            hashed("gone", "False", "x"),
        ];
        let got: Vec<(String, String)> = stale_containers(&[&hashes], &containers, None)
            .into_iter()
            .map(|r| (r.path, r.rule))
            .collect();
        assert_eq!(
            got,
            [(
                "container:web-db-1".to_string(),
                "stale_container".to_string()
            )]
        );
        let app: BTreeSet<String> = ["app".to_string()].into();
        assert!(stale_containers(&[&hashes], &containers, Some(&app)).is_empty());
        assert!(parse_config_hashes("app\n").is_err());
        assert!(parse_config_hashes("app a b\n").is_err());
    }

    /// A container an admin's `up` created from the render without the
    /// helper's pins is not stale to a tenant's run, which judges the pinned
    /// render: either rendering of the same files is the config judged. One
    /// matching neither is.
    #[test]
    fn a_container_from_the_unpinned_render_is_not_stale() {
        let pinned = parse_config_hashes("app pinned\ndb same\n").unwrap();
        let unpinned = parse_config_hashes("app tagged\ndb same\n").unwrap();
        let containers = [
            hashed("app", "False", "tagged"),
            hashed("db", "False", "same"),
        ];
        assert_eq!(
            stale_containers(&[&pinned], &containers, None).len(),
            1,
            "judged against the pinned render alone, the admin's container is stale"
        );
        assert!(stale_containers(&[&pinned, &unpinned], &containers, None).is_empty());
        let other = [hashed("app", "False", "edited")];
        assert_eq!(
            stale_containers(&[&pinned, &unpinned], &other, None).len(),
            1
        );
    }

    /// `start <service>` starts what it depends on, transitively and
    /// optional edges included: a stale dependency of a named service is
    /// judged, an unrelated one is not.
    #[test]
    fn a_named_start_judges_the_dependency_closure() {
        let rendered = br#"{"services": {
            "app": {"depends_on": {"db": {"condition": "service_started"}}},
            "db": {"depends_on": {"vol": {"condition": "service_started", "required": false}}},
            "vol": {}, "other": {}}}"#;
        let app = [crate::proto::types::ServiceName::parse("app").unwrap()];
        let closure = dependency_closure(rendered, &app).unwrap();
        assert_eq!(
            closure.iter().map(String::as_str).collect::<Vec<_>>(),
            ["app", "db", "vol"]
        );
        let hashes = parse_config_hashes("app a\ndb b\nvol v\nother o\n").unwrap();
        let containers = [
            hashed("app", "False", "a"),
            hashed("db", "False", "b"),
            hashed("vol", "False", "old"),
            hashed("other", "False", "old"),
        ];
        let got: Vec<String> = stale_containers(&[&hashes], &containers, Some(&closure))
            .into_iter()
            .map(|r| r.path)
            .collect();
        assert_eq!(got, ["container:web-vol-1"]);
    }

    /// The resolved form of the pin override's path is the production
    /// runtime directory's.
    #[test]
    fn the_system_runtime_dir_is_the_lock_dirs_parent() {
        let locks = crate::lock::LockDirs::system().locks;
        assert_eq!(locks.parent(), Some(Path::new(SYSTEM_RUNTIME_DIR)));
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert!(ends_in_pin_override(&v(&[
            "/a/compose.yml",
            &format!("/proc/self/fd/0/{PIN_FILE}")
        ])));
        assert!(!ends_in_pin_override(&v(&[&format!(
            "/proc/self/fd/3/{PIN_FILE}"
        )])));
        assert!(!ends_in_pin_override(&[]));
    }

    /// An unknown YAML tag in an included file stops the check.
    #[test]
    fn an_unknown_tag_anywhere_fails_closed() {
        let (_, err) = run(
            &["/p/web/compose.yml"],
            &[
                ("/p/web/compose.yml", "include:\n  - inc.yml\n"),
                (
                    "/p/web/inc.yml",
                    "services:\n  a:\n    env_file: !mystery x\n",
                ),
            ],
        );
        assert!(err.is_some_and(|e| e.contains("mystery")));
    }
}
