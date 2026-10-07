//! The bind check (§10.3): one verdict per host path, against the
//! compiled-in floors and the node's `[bind]` policy.
//!
//! [`check`] is the one function every caller uses: `compose.run` refuses on
//! any violation (`bind_denied`), `compose.config` reports every verdict
//! (`host_paths`), and `hlctrl policy audit` reads those reports. It never
//! runs a program; the filesystem is behind [`HostFs`].
//!
//! # Rules, in order
//!
//! 0. **Container refs.** A `volumes_from` entry naming `container:<name>`
//!    is `container_ref`: another container's mounts are not in the project.
//! 1. **Resolution.** A relative path is joined to its base (the project
//!    directory, or the naming file's directory) and normalized lexically,
//!    as compose does. The path is then walked from `/` ([`HostFs`]): an
//!    untrusted symlink is `symlink`. Both the lexical and the real path are
//!    judged below.
//! 2. **Floor (`floor:<id>`).** Every kind: `snapshot_dir`, `docker_system`,
//!    `run_secrets` refuse.
//! 3. **The project directory (`floor:project_dir`, `floor:project_file`).**
//!    A mount kind (`volume_bind`, `volume_driver_opts`, `volume_existing`,
//!    `device`) may not be the project directory or an ancestor of it, nor
//!    one of the project's compose files or its `.env`: bound directories are
//!    strict children of the project directory.
//! 4. **Secrets and other projects (`floor:secret_dir`,
//!    `floor:other_project`, `floor:scan_limit`).** The secrets floor stops
//!    secret values from being returned to the caller through any helper op;
//!    delivering a secret into a container is a different act, permitted from
//!    any project, while binding a `secrets/` directory is not. File names
//!    are not judged here: an `acme.json` or `*.key` in a bound directory is
//!    the application's data.
//!    - `env_file`, `secret_file` and `config_file` deliver a file into a
//!      container, and may name a regular file inside **any**
//!      `<projects root>/<project>/secrets/`, reached with no symlink at all
//!      (`secrets_delivery`); an optional `env_file` (`required: false`) may
//!      also be missing there.
//!    - `include_env_file` and `dotenv` are what compose interpolates from:
//!      a value they supply can land in any rendered field, a host path
//!      included, and host paths leave the helper. Inside a `secrets/`
//!      directory they are `secrets_interpolation`.
//!    - Nothing else (a `label_file` included: labels are public) may be equal to or inside any
//!      `<projects root>/<dir>/secrets` (`floor:secret_dir`).
//!    - Another project's directory itself, and its compose files and `.env`
//!      directly in it, are `floor:other_project`. Anything else beneath
//!      another project's directory is judged by the rules below.
//!    - A path at or above a projects root is scanned ([`HostFs`], bounded by
//!      the walk's entry and depth budget): it is `floor:secret_dir` when it
//!      holds a `<root>/<dir>/secrets` that exists now, and
//!      `floor:scan_limit` when the scan cannot finish.
//! 5. **Build context of the project directory.** Refused
//!    (`floor:secret_dir`) when the project has a `secrets/` directory: the
//!    context would upload it. `.dockerignore` is not consulted.
//! 6. **Compose-read files.** `include` and `extends` must lie strictly inside
//!    the project directory (`outside_project`): the helper reads them to
//!    find what they in turn name. A raw-YAML value with `$` is
//!    `interpolated`. The pre-check kinds (`compose_file`, `dotenv`) must be
//!    regular files reached with no symlink (`symlink`, `not_regular_file`);
//!    `env_file`, `include_env_file`, `label_file`, `include` and `extends`
//!    must be reached with no symlink.
//! 7. **Allow.** `project_local` (strictly beneath the project directory; a
//!    non-mount kind may also be the directory itself), `bind_allow` (not a
//!    device), or a matching profile entry (`profile:<name>`; a `read_only`
//!    profile needs a read-only mount, else `read_only_required:<name>`). An
//!    entry covers a path as written, by the path's real path, or by the
//!    entry's own real path (`/var/run/docker.sock` covers
//!    `/run/docker.sock`). Otherwise `not_allowed`.
//!
//! **Whole-pool exception.** A read-only mount (not a device) covered by a
//! `contains_secrets` profile granted to this `project/service` skips two
//! checks: the ancestor half of rule 3 (it may contain the project
//! directory, though not be it or one of its files) and the scan of rule 4
//! (it may contain `secrets/` directories). Every other rule still applies,
//! and the verdict is `profile:<name>`. The policy load guarantees such a
//! profile is `read_only`, never global, and never granted to a bare project.

use crate::floor::{FloorEffect, SECRETS_DIR, floor_for};
use crate::ops::project::COMPOSE_FILENAMES;
use crate::path::NormPath;
use crate::policy::schema::GrantKey;
use crate::policy::{Bind, HostPathEntry, is_at_or_beneath};
use crate::proto::docker_ops::{BindViolation, HostPathKind, HostPathReport};
use crate::proto::types::{Kind, ProfileName, ProjectName, ServiceName};

use super::extract::HostPath;
use super::hostfs::{Canonical, HostFs, HostFsError, Scan};

/// The project a check runs for.
#[derive(Debug, Clone)]
pub struct Scope<'a> {
    pub project: &'a ProjectName,
    /// The project directory's real path.
    pub dir: &'a NormPath,
    /// The `-f` compose files and the project's `.env`, real paths.
    pub project_files: &'a [NormPath],
    /// Every root with `projects = true`.
    pub projects_roots: &'a [NormPath],
}

/// Where a path stands relative to the project directories `<root>/<dir>`,
/// worst last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Placement {
    /// None of the below.
    Elsewhere,
    /// At or above a projects root: it may hold `<root>/<dir>/secrets`.
    Above,
    /// Another project's compose file or `.env`.
    OtherFile,
    /// Another project's directory itself.
    OtherDir,
    /// Inside some `<root>/<dir>/secrets/`, or that directory itself.
    Secrets,
}

fn placement(p: &NormPath, scope: &Scope<'_>) -> Placement {
    let mut out = Placement::Elsewhere;
    for r in scope.projects_roots {
        if is_at_or_beneath(r, p) {
            out = out.max(Placement::Above);
            continue;
        }
        if !is_at_or_beneath(p, r) {
            continue;
        }
        let own = scope.dir.depth() == r.depth() + 1 && is_at_or_beneath(p, scope.dir);
        let here = match &p.components()[r.depth()..] {
            [_, s, ..] if s.eq_ignore_ascii_case(SECRETS_DIR) => Placement::Secrets,
            [_] if !own => Placement::OtherDir,
            [_, f] if !own && (f == ".env" || COMPOSE_FILENAMES.contains(&f.as_str())) => {
                Placement::OtherFile
            }
            _ => Placement::Elsewhere,
        };
        out = out.max(here);
    }
    out
}

/// Join `path` to `base` and normalize `.` and `..` lexically, as compose's
/// own `filepath.Join`/`Clean` does. `~` is root's home (`HOME=/root`).
pub fn lexical(path: &str, base: &NormPath) -> Option<NormPath> {
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    let joined = if let Some(rest) = path.strip_prefix('~') {
        if !(rest.is_empty() || rest.starts_with('/')) {
            return None;
        }
        format!("/root{rest}")
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{base}/{path}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in joined.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let s = format!("/{}", parts.join("/"));
    NormPath::parse(&s).ok()
}

fn strictly_beneath(p: &NormPath, base: &NormPath) -> bool {
    p.depth() > base.depth() && is_at_or_beneath(p, base)
}

/// The profiles that apply to `service` of the scope's project (§10.3).
fn applicable_profiles<'b>(
    bind: &'b Bind,
    project: &ProjectName,
    service: Option<&str>,
) -> Vec<&'b ProfileName> {
    let mut out: Vec<&ProfileName> = bind.global_profiles.iter().collect();
    for (key, profiles) in &bind.grants {
        let applies = match key {
            GrantKey::Project(p) => p == project,
            GrantKey::Service(p, s) => {
                p == project
                    && service
                        .and_then(|s| ServiceName::parse(s).ok())
                        .is_some_and(|svc| &svc == s)
            }
        };
        if applies {
            out.extend(profiles.iter());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Whether a profile entry covers a path: as written, by the path's real
/// path, or by the entry's own real path.
fn entry_matches(e: &HostPathEntry, lex: &NormPath, real: &NormPath, fs: &dyn HostFs) -> bool {
    if e.matches(lex) || e.matches(real) {
        return true;
    }
    let Ok(c) = fs.canonicalize(e.path()) else {
        return false;
    };
    match e {
        HostPathEntry::Exact(_) => &c.real == real,
        HostPathEntry::Subtree(_) => is_at_or_beneath(real, &c.real),
    }
}

/// The `contains_secrets` profile that admits this read-only mount, granted
/// to the scope's `project/service` (never global, never a bare project:
/// the policy load refuses those, and this looks at service grants only).
fn secrets_profile<'b>(
    scope: &Scope<'_>,
    bind: &'b Bind,
    hp: &HostPath,
    lex: &NormPath,
    real: &NormPath,
    fs: &dyn HostFs,
) -> Option<&'b ProfileName> {
    if !(hp.kind.is_mount() && hp.kind != HostPathKind::Device && hp.read_only) {
        return None;
    }
    let service = hp
        .service
        .as_deref()
        .and_then(|s| ServiceName::parse(s).ok())?;
    bind.grants
        .iter()
        .filter(
            |(k, _)| matches!(k, GrantKey::Service(p, s) if p == scope.project && *s == service),
        )
        .flat_map(|(_, names)| names)
        .find(|n| {
            bind.profiles.get(*n).is_some_and(|p| {
                p.contains_secrets
                    && p.read_only
                    && p.sources.iter().any(|e| entry_matches(e, lex, real, fs))
            })
        })
}

/// One path's verdict: `Ok(allow rule)` or `Err(refusal rule)`.
fn judge(scope: &Scope<'_>, bind: &Bind, hp: &HostPath, fs: &dyn HostFs) -> Result<String, String> {
    use HostPathKind as K;
    let kind = hp.kind;

    // Another container's mounts are outside anything the check can see.
    if kind == K::VolumesFrom {
        return Err("container_ref".into());
    }

    // 1. Resolution.
    if hp.raw && hp.path.contains('$') {
        return Err("interpolated".into());
    }
    let base = match &hp.base {
        Some(b) => lexical(b, scope.dir).ok_or("invalid_path")?,
        None => scope.dir.clone(),
    };
    let lex = lexical(&hp.path, &base).ok_or("invalid_path")?;
    let canon: Canonical = match fs.canonicalize(&lex) {
        Ok(c) => c,
        Err(HostFsError::Symlink { .. }) => return Err("symlink".into()),
        Err(HostFsError::Io(_)) => return Err("io".into()),
    };
    let real = &canon.real;
    let both = [&lex, real];

    // 2. Refuse-everything floor rules.
    for p in both {
        if let Some(rule) = floor_for(p, None)
            && rule.effect() == FloorEffect::Refuse
        {
            return Err(format!("floor:{}", rule.id()));
        }
    }

    // A read-only mount admitted by a `contains_secrets` profile may hold
    // `secrets/` directories and the project directory (rules 3 and 4).
    let whole = secrets_profile(scope, bind, hp, &lex, real, fs);

    // 3. The project directory and its own files.
    if kind.is_mount() {
        if both.contains(&scope.dir) {
            return Err("floor:project_dir".into());
        }
        if whole.is_none() && both.iter().any(|p| is_at_or_beneath(scope.dir, p)) {
            return Err("floor:project_dir".into());
        }
        if both.iter().any(|p| scope.project_files.contains(p)) {
            return Err("floor:project_file".into());
        }
    }

    // 4. Secrets and other projects. The project's own directory is judged
    // by rule 5.
    // Only these deliver a file into a container. A file compose
    // interpolates from puts its values into the rendered config, whose host
    // paths leave the helper.
    let delivery = matches!(kind, K::EnvFile | K::SecretFile | K::ConfigFile);
    let interpolation = matches!(kind, K::IncludeEnvFile | K::Dotenv);
    match placement(&lex, scope).max(placement(real, scope)) {
        Placement::Secrets if delivery => {
            if canon.via_symlink {
                return Err("symlink".into());
            }
            // An optional env_file that is missing: compose skips it.
            let skipped = hp.optional && !canon.exists;
            if canon.kind != Some(Kind::File) && !skipped {
                return Err("not_regular_file".into());
            }
            return Ok("secrets_delivery".into());
        }
        Placement::Secrets if interpolation => return Err("secrets_interpolation".into()),
        Placement::Secrets => return Err("floor:secret_dir".into()),
        Placement::OtherDir | Placement::OtherFile => return Err("floor:other_project".into()),
        Placement::Above if whole.is_some() => {}
        Placement::Above => match fs.scan_secrets_dirs(real, scope.projects_roots) {
            Ok(Scan::Clean) => {}
            Ok(Scan::Found(_)) => return Err("floor:secret_dir".into()),
            Ok(Scan::TooLarge) => return Err("floor:scan_limit".into()),
            Err(HostFsError::Symlink { .. }) => return Err("symlink".into()),
            Err(HostFsError::Io(_)) => return Err("io".into()),
        },
        Placement::Elsewhere => {}
    }

    let local = strictly_beneath(real, scope.dir) || (!kind.is_mount() && real == scope.dir);

    // 5. A build context of the whole project directory.
    if matches!(kind, K::BuildContext | K::AdditionalContext) && real == scope.dir {
        match fs.has_secrets_dir(scope.dir) {
            Ok(false) => {}
            Ok(true) => return Err("floor:secret_dir".into()),
            Err(_) => return Err("io".into()),
        }
    }

    // 6. Files compose reads.
    match kind {
        K::Include | K::Extends if !strictly_beneath(real, scope.dir) => {
            return Err("outside_project".into());
        }
        K::ComposeFile
        | K::Dotenv
        | K::EnvFile
        | K::IncludeEnvFile
        | K::LabelFile
        | K::Include
        | K::Extends
            if canon.via_symlink =>
        {
            return Err("symlink".into());
        }
        K::ComposeFile | K::Dotenv if canon.exists && canon.kind != Some(Kind::File) => {
            return Err("not_regular_file".into());
        }
        _ => {}
    }

    // 7. Allow.
    if let Some(name) = whole {
        return Ok(format!("profile:{name}"));
    }
    if local {
        return Ok("project_local".into());
    }
    if kind != K::Device && bind.allow.iter().any(|a| is_at_or_beneath(real, a)) {
        return Ok("bind_allow".into());
    }
    let mut ro_needed: Option<&ProfileName> = None;
    for name in applicable_profiles(bind, scope.project, hp.service.as_deref()) {
        let Some(profile) = bind.profiles.get(name) else {
            continue;
        };
        let entries: &[HostPathEntry] = if kind == K::Device {
            &profile.devices
        } else {
            &profile.sources
        };
        if !entries.iter().any(|e| entry_matches(e, &lex, real, fs)) {
            continue;
        }
        if profile.read_only && kind.is_mount() && !hp.read_only {
            ro_needed.get_or_insert(name);
            continue;
        }
        return Ok(format!("profile:{name}"));
    }
    if let Some(name) = ro_needed {
        return Err(format!("read_only_required:{name}"));
    }
    Err("not_allowed".into())
}

/// Judge every host path (§10.3). The report's `path` is the path made
/// absolute (lexically) against its base, or as written when it cannot be.
pub fn check(
    scope: &Scope<'_>,
    bind: &Bind,
    paths: &[HostPath],
    fs: &dyn HostFs,
) -> Vec<HostPathReport> {
    paths
        .iter()
        .map(|hp| {
            let shown = hp
                .base
                .as_deref()
                .and_then(|b| lexical(b, scope.dir))
                .or_else(|| Some(scope.dir.clone()))
                .and_then(|b| lexical(&hp.path, &b))
                .filter(|_| !(hp.raw && hp.path.contains('$')))
                .filter(|_| hp.kind != HostPathKind::VolumesFrom)
                .map_or_else(|| hp.path.clone(), |p| p.to_string());
            let (allowed, rule) = match judge(scope, bind, hp, fs) {
                Ok(r) => (true, r),
                Err(r) => (false, r),
            };
            HostPathReport {
                service: hp.service.clone(),
                kind: hp.kind,
                path: shown,
                read_only: hp.read_only,
                allowed,
                rule,
            }
        })
        .collect()
}

/// The refusals among `reports`.
pub fn violations(reports: &[HostPathReport]) -> Vec<BindViolation> {
    reports
        .iter()
        .filter(|r| !r.allowed)
        .map(|r| BindViolation {
            service: r.service.clone(),
            kind: r.kind,
            path: r.path.clone(),
            rule: r.rule.clone(),
        })
        .collect()
}

/// The `bind_denied` error (§4.5): every violation, each named in the
/// message with its service, kind, path and rule.
pub fn denied(violations: Vec<BindViolation>) -> crate::proto::error::HelperError {
    let lines: Vec<String> = violations
        .iter()
        .map(|v| {
            format!(
                "{}{} {} ({})",
                v.service
                    .as_deref()
                    .map(|s| format!("service {s}: "))
                    .unwrap_or_default(),
                v.kind,
                v.path,
                v.rule
            )
        })
        .collect();
    let value = serde_json::to_value(&violations).unwrap_or_default();
    crate::proto::error::HelperError::new(
        crate::proto::error::ErrorKind::BindDenied,
        format!("the bind policy refuses: {}", lines.join("; ")),
    )
    .with("violations", value)
}

#[cfg(test)]
mod tests;
