//! The bind check (§10.3): one verdict per host path, against the
//! compiled-in floors and the node's `bind` policy.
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
//!    `run_secrets` refuse. The one exception is **docker state**: a
//!    read-only, non-device mount whose lexical and real paths both lie in
//!    docker's image or container state
//!    ([`crate::policy::is_docker_state_path`]: every `docker/system` pair is
//!    followed by `image` or `containers`), covered by a `docker_state`
//!    profile granted to this `project/service`, is not refused by
//!    `docker_system`. Every other floor and rule still applies; the verdict
//!    is that profile's (rule 7). This is the only way a `docker/system` path
//!    is ever mountable.
//! 3. **The project directory (`floor:project_dir`, `floor:project_file`).**
//!    A mount kind (`volume_bind`, `volume_driver_opts`, `volume_existing`,
//!    `device`) may not be the project directory or an ancestor of it, nor
//!    one of the project's compose files or its `.env`: bound directories are
//!    strict children of the project directory.
//! 4. **Secrets and other projects (`floor:secret_dir`,
//!    `floor:other_project`, `floor:scan_limit`).** The secrets floor stops
//!    secret values from being returned to the caller through any helper op;
//!    delivering a secret into a container is a different act, permitted
//!    from the project's own `secrets/` only, while binding a `secrets/`
//!    directory is not permitted at all. File names are not judged here: an
//!    `acme.json` or `*.key` in a bound directory is the application's data.
//!    - `env_file`, `secret_file` and `config_file` deliver a file into a
//!      container, and may name a regular file inside the project's **own**
//!      `<project dir>/secrets/`, reached with no symlink at all
//!      (`secrets_delivery`); an optional `env_file` (`required: false`) may
//!      also be missing there. Any other `secrets/` directory (another
//!      project's, a nested project's, or one deeper in this project's tree)
//!      is `floor:foreign_secret`: the scrub of exec and inspect output
//!      covers the container's own project's `secrets/` only.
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
//!    find what they in turn name. One that is not a plain local path (a
//!    URL of any scheme, an scp-like `user@host:path`, any `:` or `@` in
//!    its first component, [`super::extract::is_local_file_ref`]) is refused
//!    before anything else (`remote_include`): compose would fetch it, and
//!    the helper cannot. A raw-YAML value with `$` is
//!    `interpolated`. The pre-check kinds (`compose_file`, `dotenv`) must be
//!    regular files reached with no symlink (`symlink`, `not_regular_file`);
//!    `env_file`, `include_env_file`, `label_file`, `include` and `extends`
//!    must be reached with no symlink.
//! 7. **Allow.** The first of these that admits the path, in order:
//!    - `project_local`: strictly beneath the project directory (a non-mount
//!      kind may also be the directory itself);
//!    - `bind_allow`: beneath a `bind.allow` entry (not a device);
//!    - `socket_proxy:<tier>`: the docker socket (`/var/run/docker.sock`,
//!      `/run/docker.sock`), mounted (not as a device) by a **vetted socket
//!      proxy** of tier `read`, or of tier `write` when `bind.write_proxies`
//!      names the `project/service` or its project;
//!    - `class:<name>`: a path of a class the node enables
//!      ([`crate::policy::classes`]); `gpu` admits devices only, the others
//!      admit non-device mounts only and need them read-only, else
//!      `read_only_required:<name>`;
//!    - `profile:<name>`: a matching entry of a profile that applies (a
//!      `read_only` profile needs a read-only mount, else
//!      `read_only_required:<name>`).
//!
//!    An entry (profile, class path, socket) covers a path as written, by the
//!    path's real path, or by the entry's own real path
//!    (`/var/run/docker.sock` covers `/run/docker.sock`). Otherwise the
//!    refusal is `socket_proxy_write_not_allowed` (a write-tier proxy's
//!    socket, not opted in and not admitted by a profile), else the first
//!    `read_only_required:<name>`, else `not_allowed`.
//! 8. **Across paths.** A path rules 0–7 admit is still refused when it is
//!    a writable mount (`volume_bind`, `volume_driver_opts`,
//!    `volume_existing` without `:ro`) whose lexical or real path
//!    - is or contains a file compose reads: a `-f` file, `.env`, or any
//!      file the pre-check found ([`Scope::compose_read`]: `include`,
//!      `extends`, `env_file`, `label_file`, include `env_file`), or an
//!      `env_file` or `label_file` of the same check:
//!      `writable_contains_compose_file`. Compose reads those files once for
//!      the render the check judges and again for the verb, so a container
//!      writing one could change what runs after the check;
//!    - strictly contains another mount source of the same check (a mount,
//!      or a `secret_file` or `config_file`, which compose bind-mounts):
//!      `writable_contains_mount`. Docker mounts every source by path again
//!      at each container start, a restart by its own restart policy
//!      included, which no check can gate; this rule makes the source
//!      unreplaceable from inside a container instead. Two mounts of the
//!      same source are not refused (neither can replace the other).
//!
//! **Vetted socket proxy.** A service of the rendered config whose image is
//! a recognized proxy and which nothing widens ([`super::proxy::candidate`]),
//! and whose host paths are the docker socket, mounted at least once, and
//! nothing else (an `env_file` or `label_file` aside). Its tier is read from
//! its environment and command ([`super::proxy::tier`]); undetermined is
//! `write`. Any other service mounting the socket is judged by the rest of
//! rule 7 like any path. The proxy and class allowances are rule 7: every
//! refusal of rules 0–6 (symlinks, floors) still wins over them.
//!
//! **Whole-pool exception.** A mount (not a device) covered by a
//! `contains_secrets` profile granted to this `project/service` skips
//! four checks: the ancestor half of rule 3 (it may contain the project
//! directory, though not be it or one of its files), the scan of rule 4,
//! the check against other projects' `secrets/` directories beneath a
//! directory of this project (it may contain `secrets/` directories) and
//! rule 8 (it may contain other mounts' sources). A
//! `read_only` profile does this for a read-only mount only; a profile that
//! is not `read_only` does it for a read-write mount too, which lets that
//! service write anywhere beneath the source, other projects' directories
//! included. Every other rule still applies, and the verdict is
//! `profile:<name>`. The policy load guarantees such a profile is never
//! global and never granted to a bare project.

use crate::floor::{FloorRule, SECRETS_DIR, refusing_rules};
use crate::ops::project::COMPOSE_FILENAMES;
use crate::path::NormPath;
use crate::policy::classes::BindClass;
use crate::policy::schema::GrantKey;
use crate::policy::{Bind, HostPathEntry, Profile, is_at_or_beneath, is_docker_state_path};
use crate::proto::docker_ops::{
    BindRule, BindViolation, FixedBindRule as Fixed, HostPathKind, HostPathReport,
};
use crate::proto::types::{Kind, ProfileName, ProjectName, ServiceName};

use std::collections::BTreeMap;

use super::extract::{HostPath, ServiceFacts};
use super::hostfs::{Canonical, HostFs, HostFsError, Scan};
use super::proxy::{self, Tier};

/// The docker socket, as a vetted proxy may mount it.
const DOCKER_SOCKETS: &[&str] = &["/var/run/docker.sock", "/run/docker.sock"];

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
    /// The `secrets/` directory of every OTHER project the helper knows (a
    /// project can lie inside another one's tree, so a directory of this
    /// project can contain it). No path may contain one, whatever its depth.
    pub secrets_dirs: &'a [NormPath],
    /// The real paths of the files compose reads ([`compose_read`] of the
    /// pre-check's paths): no writable mount may cover one (rule 8). Empty
    /// for the pre-check itself, which judges no mounts.
    pub compose_read: &'a [NormPath],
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
        // A project lies at any depth beneath a root, so its place is its
        // top-level directory (its lock unit): `p` is "own" when it is in
        // that directory. Siblings inside one top-level directory are the
        // same unit and are not told apart from each other here.
        let comps = &p.components()[r.depth()..];
        let own_unit = (scope.dir.depth() > r.depth() && is_at_or_beneath(scope.dir, r))
            .then(|| scope.dir.components()[r.depth()].as_str());
        let own = own_unit.is_some() && own_unit == comps.first().map(String::as_str);
        let here = match comps {
            [_, rest @ ..] if rest.iter().any(|c| c.eq_ignore_ascii_case(SECRETS_DIR)) => {
                Placement::Secrets
            }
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

/// Whether `p` is the project's own `secrets/` directory (the top-level
/// entry of its directory, named as [`SECRETS_DIR`] in any case, as the
/// secret scan finds it) or inside it.
fn in_own_secrets(p: &NormPath, scope: &Scope<'_>) -> bool {
    strictly_beneath(p, scope.dir)
        && p.components()[scope.dir.depth()].eq_ignore_ascii_case(SECRETS_DIR)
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

/// Whether `hp` is an `include` or `extends` that is not a plain local path
/// ([`super::extract::is_local_file_ref`]): compose's remote loaders (OCI,
/// git over any scheme or scp-like `user@host:path`) would fetch it.
fn is_remote_ref(hp: &HostPath) -> bool {
    matches!(hp.kind, HostPathKind::Include | HostPathKind::Extends)
        && !super::extract::is_local_file_ref(&hp.path)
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

/// Whether a class covers a path: as written, by the path's real path, or by
/// one of the class's fixed paths' own real path.
fn class_matches(class: BindClass, lex: &NormPath, real: &NormPath, fs: &dyn HostFs) -> bool {
    if class.matches(lex) || class.matches(real) {
        return true;
    }
    class.fixed_paths().into_iter().any(|(p, subtree)| {
        let Ok(path) = NormPath::parse(p) else {
            return false;
        };
        let Ok(c) = fs.canonicalize(&path) else {
            return false;
        };
        if subtree {
            is_at_or_beneath(real, &c.real)
        } else {
            &c.real == real
        }
    })
}

/// Whether a path (as written `lex`, real `real`) is the docker socket.
fn is_docker_socket(lex: &NormPath, real: &NormPath, fs: &dyn HostFs) -> bool {
    DOCKER_SOCKETS
        .iter()
        .any(|s| HostPathEntry::parse(s).is_ok_and(|e| entry_matches(&e, lex, real, fs)))
}

/// A path's lexical and real form, or `None` when it cannot be resolved
/// (the judge refuses it then).
fn resolve(scope: &Scope<'_>, hp: &HostPath, fs: &dyn HostFs) -> Option<(NormPath, NormPath)> {
    if hp.raw && hp.path.contains('$') {
        return None;
    }
    let base = match &hp.base {
        Some(b) => lexical(b, scope.dir)?,
        None => scope.dir.clone(),
    };
    let lex = lexical(&hp.path, &base)?;
    let real = fs.canonicalize(&lex).ok()?.real;
    Some((lex, real))
}

/// The vetted socket proxies among `facts` (§10.3), with their tiers: the
/// service qualifies ([`proxy::candidate`]), and its host paths are the
/// docker socket, mounted at least once, and nothing else but `env_file`
/// and `label_file`.
fn vetted_proxies<'f>(
    scope: &Scope<'_>,
    paths: &[HostPath],
    facts: &'f BTreeMap<String, ServiceFacts>,
    fs: &dyn HostFs,
) -> BTreeMap<&'f str, Tier> {
    use HostPathKind as K;
    let mut out = BTreeMap::new();
    for (svc, f) in facts {
        let Some(kind) = proxy::candidate(f) else {
            continue;
        };
        let mut sockets = 0usize;
        let only_the_socket = paths
            .iter()
            .filter(|hp| hp.service.as_deref() == Some(svc.as_str()))
            .all(|hp| match hp.kind {
                K::EnvFile | K::LabelFile => true,
                K::VolumeBind | K::VolumeDriverOpts | K::VolumeExisting => {
                    let socket = resolve(scope, hp, fs)
                        .is_some_and(|(lex, real)| is_docker_socket(&lex, &real, fs));
                    sockets += usize::from(socket);
                    socket
                }
                _ => false,
            });
        if only_the_socket && sockets > 0 {
            out.insert(svc.as_str(), proxy::tier(kind, f));
        }
    }
    out
}

/// The profile of the kind `which` picks (`contains_secrets`,
/// `docker_state`) that admits this non-device mount, granted to the scope's
/// `project/service` (never global, never a bare project: the policy load
/// refuses those, and this looks at service grants only). A `read_only`
/// profile admits a read-only mount only; a profile that is not admits
/// either (the policy load makes every `docker_state` profile `read_only`).
fn service_profile<'b>(
    scope: &Scope<'_>,
    bind: &'b Bind,
    hp: &HostPath,
    (lex, real): (&NormPath, &NormPath),
    fs: &dyn HostFs,
    which: fn(&Profile) -> bool,
) -> Option<&'b ProfileName> {
    if !(hp.kind.is_mount() && hp.kind != HostPathKind::Device) {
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
                which(p)
                    && (hp.read_only || !p.read_only)
                    && p.sources.iter().any(|e| entry_matches(e, lex, real, fs))
            })
        })
}

/// One path's verdict: `Ok(allow rule)` or `Err(refusal rule)`. `proxy` is
/// the tier of the path's service when it is a vetted socket proxy.
fn judge(
    scope: &Scope<'_>,
    bind: &Bind,
    hp: &HostPath,
    proxy: Option<Tier>,
    fs: &dyn HostFs,
) -> Result<String, BindRule> {
    use HostPathKind as K;
    let kind = hp.kind;

    // Another container's mounts are outside anything the check can see.
    if kind == K::VolumesFrom {
        return Err(Fixed::ContainerRef.into());
    }

    // A remote `include` or `extends` (an OCI artifact, a git URL) is fetched
    // by compose itself: what it names cannot be pre-checked, and it can
    // change between the render and the verb.
    if is_remote_ref(hp) {
        return Err(Fixed::RemoteInclude.into());
    }

    // 1. Resolution. A device is a host path only when absolute: anything
    // else is a CDI name, which the content check judges (§10.10), and never
    // resolves beneath the project directory.
    if kind == K::Device && !hp.path.starts_with('/') {
        return Err(Fixed::InvalidPath.into());
    }
    if hp.raw && hp.path.contains('$') {
        return Err(Fixed::Interpolated.into());
    }
    let base = match &hp.base {
        Some(b) => lexical(b, scope.dir).ok_or(Fixed::InvalidPath)?,
        None => scope.dir.clone(),
    };
    let lex = lexical(&hp.path, &base).ok_or(Fixed::InvalidPath)?;
    let canon: Canonical = match fs.canonicalize(&lex) {
        Ok(c) => c,
        Err(HostFsError::Symlink { .. }) => return Err(Fixed::Symlink.into()),
        Err(HostFsError::Io(_)) => return Err(Fixed::Io.into()),
    };
    let real = &canon.real;
    let both = [&lex, real];

    // 2. Refuse-everything floor rules. A read-only mount of docker's image
    // or container state, admitted by a `docker_state` profile granted to
    // this `project/service`, sets `docker_system` aside, and only it.
    let state = if both.iter().all(|p| is_docker_state_path(p)) {
        service_profile(scope, bind, hp, (&lex, real), fs, |p| p.docker_state)
    } else {
        None
    };
    for p in both {
        if let Some(rule) = refusing_rules(p)
            .into_iter()
            .find(|r| !(state.is_some() && *r == FloorRule::DockerSystem))
        {
            return Err(BindRule::Floor(rule));
        }
    }

    // A mount admitted by a `contains_secrets` profile (read-only, unless
    // the profile is not) may hold `secrets/` directories and the project
    // directory (rules 3 and 4).
    let whole = service_profile(scope, bind, hp, (&lex, real), fs, |p| p.contains_secrets);

    // 3. The project directory and its own files.
    if kind.is_mount() {
        if both.contains(&scope.dir) {
            return Err(Fixed::ProjectDir.into());
        }
        if whole.is_none() && both.iter().any(|p| is_at_or_beneath(scope.dir, p)) {
            return Err(Fixed::ProjectDir.into());
        }
        if both.iter().any(|p| scope.project_files.contains(p)) {
            return Err(Fixed::ProjectFile.into());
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
            // Only the project's own `secrets/` is delivered: it is what the
            // exec and inspect scrub covers, and another project's secrets
            // are that project's.
            if !both.iter().all(|p| in_own_secrets(p, scope)) {
                return Err(Fixed::ForeignSecret.into());
            }
            if canon.via_symlink {
                return Err(Fixed::Symlink.into());
            }
            // An optional env_file that is missing: compose skips it.
            let skipped = hp.optional && !canon.exists;
            if canon.kind != Some(Kind::File) && !skipped {
                return Err(Fixed::NotRegularFile.into());
            }
            return Ok("secrets_delivery".into());
        }
        Placement::Secrets if interpolation => return Err(Fixed::SecretsInterpolation.into()),
        Placement::Secrets => return Err(Fixed::SecretDir.into()),
        Placement::OtherDir | Placement::OtherFile => return Err(Fixed::OtherProject.into()),
        Placement::Above if whole.is_some() => {}
        Placement::Above => match fs.scan_secrets_dirs(real, scope.projects_roots) {
            Ok(Scan::Clean) => {}
            Ok(Scan::Found(_)) => return Err(Fixed::SecretDir.into()),
            Ok(Scan::TooLarge) => return Err(Fixed::ScanLimit.into()),
            Err(HostFsError::Symlink { .. }) => return Err(Fixed::Symlink.into()),
            Err(HostFsError::Io(_)) => return Err(Fixed::Io.into()),
        },
        Placement::Elsewhere => {}
    }

    // A directory of this project can lie above another project's `secrets/`
    // (a project that is also a group): mounting it would carry the secrets
    // along, exactly as a path above a projects root would. Judged against
    // the projects the helper knows, not by walking the tree, so a large
    // data directory costs nothing.
    if whole.is_none()
        && both.iter().any(|p| {
            scope
                .secrets_dirs
                .iter()
                .any(|sd| sd != *p && is_at_or_beneath(sd, p))
        })
    {
        return Err(Fixed::SecretDir.into());
    }

    let local = strictly_beneath(real, scope.dir) || (!kind.is_mount() && real == scope.dir);

    // 5. A build context of the whole project directory.
    if matches!(kind, K::BuildContext | K::AdditionalContext) && real == scope.dir {
        match fs.has_secrets_dir(scope.dir) {
            Ok(false) => {}
            Ok(true) => return Err(Fixed::SecretDir.into()),
            Err(_) => return Err(Fixed::Io.into()),
        }
    }

    // 6. Files compose reads.
    match kind {
        K::Include | K::Extends if !strictly_beneath(real, scope.dir) => {
            return Err(Fixed::OutsideProject.into());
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
            return Err(Fixed::Symlink.into());
        }
        K::ComposeFile | K::Dotenv if canon.exists && canon.kind != Some(Kind::File) => {
            return Err(Fixed::NotRegularFile.into());
        }
        _ => {}
    }

    // 7. Allow. A path past the floor on a `docker_state` profile is that
    // profile's.
    if let Some(name) = whole.or(state) {
        return Ok(format!("profile:{name}"));
    }
    if local {
        return Ok("project_local".into());
    }
    if kind != K::Device && bind.allow.iter().any(|a| is_at_or_beneath(real, a)) {
        return Ok("bind_allow".into());
    }
    let mut proxy_refused = false;
    if let Some(tier) = proxy
        && kind.is_mount()
        && kind != K::Device
        && is_docker_socket(&lex, real, fs)
    {
        let opted_in = hp
            .service
            .as_deref()
            .and_then(|s| ServiceName::parse(s).ok())
            .is_some_and(|s| bind.write_proxy_allowed(scope.project, &s));
        match tier {
            Tier::Read => return Ok("socket_proxy:read".into()),
            Tier::Write if opted_in => return Ok("socket_proxy:write".into()),
            Tier::Write => proxy_refused = true,
        }
    }
    let mut ro_needed: Option<String> = None;
    for class in &bind.classes {
        let applies = if class.is_device() {
            kind == K::Device
        } else {
            kind.is_mount() && kind != K::Device
        };
        if !applies || !class_matches(*class, &lex, real, fs) {
            continue;
        }
        if class.read_only() && !hp.read_only {
            ro_needed.get_or_insert_with(|| class.to_string());
            continue;
        }
        return Ok(format!("class:{class}"));
    }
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
            ro_needed.get_or_insert_with(|| name.to_string());
            continue;
        }
        return Ok(format!("profile:{name}"));
    }
    if proxy_refused {
        return Err(Fixed::SocketProxyWriteNotAllowed.into());
    }
    if let Some(name) = ro_needed {
        return Err(BindRule::ReadOnlyRequired(name));
    }
    Err(Fixed::NotAllowed.into())
}

/// The mount kinds a container can write through.
fn writable_mount(hp: &HostPath) -> bool {
    use HostPathKind as K;
    !hp.read_only
        && matches!(
            hp.kind,
            K::VolumeBind | K::VolumeDriverOpts | K::VolumeExisting
        )
}

/// The kinds docker mounts by host path at every container start (compose
/// `secrets:` and `configs:` files are bind mounts).
fn mounted_by_path(kind: HostPathKind) -> bool {
    use HostPathKind as K;
    matches!(
        kind,
        K::VolumeBind | K::VolumeDriverOpts | K::VolumeExisting | K::SecretFile | K::ConfigFile
    )
}

/// The kinds compose itself reads to render the project and again for the
/// verb: what the pre-check judges.
fn read_by_compose(kind: HostPathKind) -> bool {
    use HostPathKind as K;
    matches!(
        kind,
        K::ComposeFile
            | K::Dotenv
            | K::EnvFile
            | K::IncludeEnvFile
            | K::LabelFile
            | K::Include
            | K::Extends
    )
}

/// The real paths of the files among `paths` that compose reads (a path
/// that cannot be resolved is refused by [`check`] and left out here), for
/// [`Scope::compose_read`].
pub fn compose_read(scope: &Scope<'_>, paths: &[HostPath], fs: &dyn HostFs) -> Vec<NormPath> {
    paths
        .iter()
        .filter(|hp| read_by_compose(hp.kind))
        .filter_map(|hp| resolve(scope, hp, fs))
        .map(|(_, real)| real)
        .collect()
}

/// Rule 8, across paths: a writable mount (`hp`, resolved as `own`) may
/// cover no file compose reads ([`Scope::compose_read`], the `-f` files and
/// `.env`, and those among `paths`, the rendered `env_file`s and
/// `label_file`s):
/// `writable_contains_compose_file`. Compose reads them once to render the
/// config the check judges and again for the verb, so a container writing
/// one could change what runs after the check. Nor may its source strictly
/// contain another mount's source: `writable_contains_mount`. Docker
/// resolves a source by path again at every start, its restart policy
/// included, so a container that can write above another source could
/// replace it with something else between the check and that start. A mount
/// admitted by a `contains_secrets` profile is exempt, as it is from rule
/// 3's ancestor half.
fn writable_over(
    scope: &Scope<'_>,
    bind: &Bind,
    (hp, own): (&HostPath, Option<&(NormPath, NormPath)>),
    paths: &[HostPath],
    resolved: &[Option<(NormPath, NormPath)>],
    fs: &dyn HostFs,
) -> Result<(), BindRule> {
    let Some((lex, real)) = own else {
        return Ok(());
    };
    if !writable_mount(hp)
        || service_profile(scope, bind, hp, (lex, real), fs, |p| p.contains_secrets).is_some()
    {
        return Ok(());
    }
    let covers = |f: &NormPath| is_at_or_beneath(f, real) || is_at_or_beneath(f, lex);
    let read_here = paths.iter().zip(resolved).any(|(other, res)| {
        read_by_compose(other.kind) && res.as_ref().is_some_and(|(l, r)| covers(l) || covers(r))
    });
    if read_here || scope.compose_read.iter().any(covers) || scope.project_files.iter().any(covers)
    {
        return Err(Fixed::WritableContainsComposeFile.into());
    }
    let contains =
        |(l, r): &(NormPath, NormPath)| strictly_beneath(r, real) || strictly_beneath(l, lex);
    if paths
        .iter()
        .zip(resolved)
        .any(|(other, res)| mounted_by_path(other.kind) && res.as_ref().is_some_and(contains))
    {
        return Err(Fixed::WritableContainsMount.into());
    }
    Ok(())
}

/// Judge every host path (§10.3) with no service facts, so no service is a
/// vetted socket proxy. The pre-check's paths (compose files, `.env`,
/// `env_file`, `include`, `extends`, `label_file`) are never mounts, so
/// nothing is lost for them.
pub fn check(
    scope: &Scope<'_>,
    bind: &Bind,
    paths: &[HostPath],
    fs: &dyn HostFs,
) -> Vec<HostPathReport> {
    check_with(scope, bind, paths, &BTreeMap::new(), fs)
}

/// Judge every host path (§10.3), with the rendered services' facts for
/// recognizing vetted socket proxies. The report's `path` is the path made
/// absolute (lexically) against its base, or as written when it cannot be.
pub fn check_with(
    scope: &Scope<'_>,
    bind: &Bind,
    paths: &[HostPath],
    facts: &BTreeMap<String, ServiceFacts>,
    fs: &dyn HostFs,
) -> Vec<HostPathReport> {
    let proxies = vetted_proxies(scope, paths, facts, fs);
    let resolved: Vec<Option<(NormPath, NormPath)>> =
        paths.iter().map(|hp| resolve(scope, hp, fs)).collect();
    paths
        .iter()
        .enumerate()
        .map(|(i, hp)| {
            let shown = hp
                .base
                .as_deref()
                .and_then(|b| lexical(b, scope.dir))
                .or_else(|| Some(scope.dir.clone()))
                .and_then(|b| lexical(&hp.path, &b))
                .filter(|_| !(hp.raw && hp.path.contains('$')))
                .filter(|_| hp.kind != HostPathKind::VolumesFrom)
                .filter(|_| !is_remote_ref(hp))
                .map_or_else(|| hp.path.clone(), |p| p.to_string());
            let tier = hp.service.as_deref().and_then(|s| proxies.get(s).copied());
            let verdict = judge(scope, bind, hp, tier, fs).and_then(|ok| {
                writable_over(
                    scope,
                    bind,
                    (hp, resolved[i].as_ref()),
                    paths,
                    &resolved,
                    fs,
                )
                .map(|()| ok)
            });
            let (allowed, rule) = match verdict {
                Ok(r) => (true, r),
                Err(r) => (false, r.id()),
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
