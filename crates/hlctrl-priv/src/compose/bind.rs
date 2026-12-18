//! The bind check (§10.3): every host path judged against the compiled-in
//! floors, with no node policy and no caller.
//!
//! [`check`] and [`check_with`] judge every path of a check into a
//! [`Judged`] entry ([`super::judge`]): phase A resolves the path (the
//! container ref, the remote ref and rule 1, each `Keep` or `Strict` but the
//! container ref), phase B judges its scope (rules 2 to 7) and rule 8 runs
//! across paths. Phase B records every finding it crosses, so an
//! `OutOfScope` one never hides a later `Strict` one. The deciders
//! ([`super::decide`]) then give each path its verdict for the caller:
//! `compose.run` refuses on any violation (`bind_denied`), and
//! `compose.config` reports every verdict (`host_paths`). Nothing here runs
//! a program; the filesystem is behind [`HostFs`].
//!
//! The rules below name what each finding is, not whom it refuses. For an
//! **admin** only what cannot be judged is refused (`invalid_path`, `io`,
//! `secrets_interpolation`, from another project's `secrets/`); every other
//! finding is admitted. For a
//! **tenant** a `Strict` finding is refused whatever it holds, and an
//! out-of-scope one unless its grant's allowance admits it (rule 7's
//! allowances, the docker-state class and `secret_mounts` exemptions are the
//! tenant decider's): the judge ends a path that is not the project's own
//! at `not_allowed` (or a socket proxy's `socket_proxy_not_allowed`,
//! `socket_proxy_write_not_allowed`), and judges each
//! service mount a second time as one admitted to hold secrets.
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
//! 2. **Floor paths (`floor:<id>`).** Every kind: a path under
//!    `docker/system` (`docker_system`) or `/run/secrets` (`run_secrets`).
//!    A `.zfs`/`.snapshots` path has no rule of its own: snapshots are
//!    read-only, so it is judged as any other source. For a tenant, the
//!    one way past `docker_system` is **docker state**: a read-only,
//!    non-device mount whose lexical and real paths both lie in docker's
//!    image or container state ([`crate::policy::is_docker_state_path`]:
//!    every `docker/system` pair is followed by `image` or `containers`),
//!    with `docker_state` in the allowance's `bind_classes`. Every other
//!    rule still applies.
//! 3. **The project directory (`floor:project_dir`, `floor:project_file`).**
//!    A mount kind (`volume_bind`, `volume_driver_opts`, `volume_existing`,
//!    `device`) may not be the project directory or an ancestor of it, nor
//!    a writable mount of one of the project's compose files or its `.env`
//!    (a read-only one cannot change the next render, and is the project's
//!    own): bound directories are strict children of the project directory.
//! 4. **Secrets and other projects (`floor:secret_dir`,
//!    `floor:other_project`, `floor:scan_limit`).** The secrets floor stops
//!    secret values from being returned to the caller through any helper op;
//!    delivering a secret into a container is a different act, permitted
//!    from the project's own `secrets/` and its ancestor projects' only,
//!    while binding a directory that holds a `secrets/` directory is not permitted
//!    at all. File names are not judged here: an `acme.json` or `*.key` in a
//!    bound directory is the application's data.
//!    - `env_file`, `secret_file` and `config_file` deliver a file into a
//!      container, and may name a regular file inside the project's own
//!      `<project dir>/secrets/` or the `secrets/` directly in the directory
//!      of an **ancestor** project (a known project whose directory is a
//!      strict ancestor of this one's beneath the same top-level directory,
//!      [`Scope::ancestor_dirs`]), reached with no symlink at all
//!      (`secrets_delivery`). An optional `env_file` (`required: false`) may
//!      also be missing there. Any other `secrets/` directory (a sibling's,
//!      a nested sub-project's, another top-level project's, or one nested
//!      in a directory that is no project, `./data/secrets/`) is
//!      `floor:foreign_secret`: the project's scrub set covers exactly its
//!      own `secrets/` and its ancestors' (`ops::scrub::Secrets::own`).
//!    - `include_env_file` and `dotenv` are what compose interpolates from:
//!      a value they supply can land in any rendered field, a host path
//!      included. From the project's own `secrets/` they are admitted as
//!      delivery is (`secrets_source`, the same regular-file and symlink
//!      rules): their values are in the project's scrub set, which every
//!      output passes through. From any other `secrets/` directory they are
//!      `secrets_interpolation`, for every caller: those values are not.
//!    - Nothing else (a `label_file` included: labels are public) may be equal to or inside any
//!      `<projects root>/<dir>/secrets` (`floor:secret_dir`), nor contain
//!      another known project's `secrets/` directory that exists
//!      ([`Scope::secrets_dirs`]: a sibling sub-project with one may not be
//!      bound whole; one with none may).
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
//!    the helper cannot. A raw-YAML value with `$` is resolved from the
//!    project's env files first ([`super::interp`]) and judged as if the
//!    resolved path had been written; one that does not resolve is
//!    `interpolated`. The pre-check kinds (`compose_file`, `dotenv`) must be
//!    regular files reached with no symlink (`symlink`, `not_regular_file`);
//!    `env_file`, `include_env_file`, `label_file`, `include` and `extends`
//!    must be reached with no symlink.
//! 7. **Scope.** What the project may use on its own is `InScope`:
//!    `project_local`, strictly beneath the project directory (a non-mount
//!    kind may also be the directory itself).
//!
//!    The docker socket (`/var/run/docker.sock`, `/run/docker.sock`),
//!    mounted (not as a device) by a **socket proxy**, is the item
//!    [`Item::SocketProxy`] (elevated, whatever its tier): rule
//!    `socket_proxy_not_allowed` for tier `read`,
//!    `socket_proxy_write_not_allowed` for tier `write`. Any other path is
//!    `not_allowed`. For a tenant the decider then admits these by the
//!    baseline or the allowance: `binds`
//!    (the source and beneath it, `rw` subsuming `ro`), `bind_classes`
//!    ([`crate::policy::classes`]: `gpu` admits devices only, the others
//!    non-device read-only mounts), `devices`. The docker socket of a
//!    socket proxy is the exception: no allowance field admits it (not a
//!    `binds` entry on it), only a baseline that holds it under the service's
//!    recorded definition. An
//!    entry covers a path as written, by the path's real path, or by the
//!    entry's own real path (`/var/run/docker.sock` covers
//!    `/run/docker.sock`).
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
//! **Socket proxy.** A service of the rendered config which nothing widens
//! ([`super::proxy::candidate`]), whatever image it runs, and whose host
//! paths are the docker socket, mounted at least once, and nothing else (an
//! `env_file` or `label_file` aside). Its tier is read from its environment
//! and command ([`super::proxy::tier`]); undetermined is `write`. No image
//! makes a proxy in scope: the helper never judges an image (AGENTS.md,
//! "Image Tags: The Owner's Policy"), so the socket is contained as an item.
//! Any other service mounting the socket is judged by the rest of rule 7
//! like any path. For a tenant every refusal of rules 0–6 (symlinks,
//! floors) still wins over the proxy and the allowance.
//!
//! **Secret mounts (tenant).** A mount (not a device) a tenant's allowance
//! admits by `binds`, with `secret_mounts` set in the same allowance, is
//! judged by its wide trail, which skips these checks: the ancestor half of
//! rule 3 (it may contain the project directory, though not be it or one of
//! its files), the scan of rule 4, the check against other projects'
//! `secrets/` directories beneath a directory of this project (it may
//! contain `secrets/` directories) and the mount half of rule 8 (it may
//! contain other mounts' sources). A read-write grant lets that service
//! write anywhere beneath the source, other projects' directories included,
//! but for the files this project's compose reads: a writable mount over one
//! is `writable_contains_compose_file` on the wide trail too, which nothing
//! admits for a tenant. Every other rule still applies.

use crate::baseline::item::Item;
use crate::floor::{SECRETS_DIR, refusing_rules};
use crate::ops::project::COMPOSE_FILENAMES;
use crate::path::NormPath;
use crate::policy::{HostPathEntry, is_at_or_beneath};
use crate::proto::docker_ops::{
    BindRule, BindViolation, FixedBindRule as Fixed, HostPathKind, is_bind_floor,
};
use crate::proto::role::ProxyTier;
use crate::proto::types::{Kind, ProjectName};

use std::collections::BTreeMap;

use super::extract::{HostPath, ServiceFacts};
use super::hostfs::{Canonical, HostFs, HostFsError, Scan};
use super::judge::{Class, Judged, Origin};
use super::proxy::{self, Tier};

/// The docker socket, as a socket proxy mounts it.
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
    /// project can contain it). No path may contain one that exists
    /// ([`HostFs::has_secrets_dir`]), whatever its depth.
    pub secrets_dirs: &'a [NormPath],
    /// The directory of every ancestor project of this one (a known project
    /// whose directory is a strict ancestor of this one's beneath the same
    /// top-level directory, [`super::project::ancestors`]), real paths: a
    /// delivery may come from the `secrets/` directly in one of them, as from
    /// the project's own ([`in_delivery_secrets`]). The project's scrub set
    /// reads exactly these and its own.
    pub ancestor_dirs: &'a [NormPath],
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

/// Whether `p` is the `secrets/` directory directly in `dir` (named as
/// [`SECRETS_DIR`] in any case, as the secret scan finds it) or inside it.
fn in_secrets_of(p: &NormPath, dir: &NormPath) -> bool {
    strictly_beneath(p, dir) && p.components()[dir.depth()].eq_ignore_ascii_case(SECRETS_DIR)
}

/// Whether `p` is the project's own `secrets/` directory (the top-level
/// entry of its directory) or inside it.
fn in_own_secrets(p: &NormPath, scope: &Scope<'_>) -> bool {
    in_secrets_of(p, scope.dir)
}

/// Whether `p` is in a `secrets/` directory the project may deliver from:
/// its own, or the one directly in an ancestor project's directory
/// ([`Scope::ancestor_dirs`]), or that directory itself. These are the
/// directories the project's scrub set reads strictly
/// (`ops::scrub::Secrets::own`); a sibling's or a sub-project's `secrets/`,
/// and a `secrets` directory nested in a directory that is no project
/// (`./data/secrets`), are none of them.
fn in_delivery_secrets(p: &NormPath, scope: &Scope<'_>) -> bool {
    in_own_secrets(p, scope) || scope.ancestor_dirs.iter().any(|d| in_secrets_of(p, d))
}

/// Whether the `secrets/` directory `sd` (`<project dir>/secrets`) exists,
/// in any case. One that cannot be inspected counts as existing.
fn secrets_dir_exists(sd: &NormPath, fs: &dyn HostFs) -> bool {
    sd.parent()
        .is_none_or(|dir| fs.has_secrets_dir(&dir).unwrap_or(true))
}

/// Whether `p` is an entry directly in the project's own top-level
/// `secrets/` (`<dir>/secrets/<name>`): what the scrub scan reads strictly.
fn directly_in_own_secrets(p: &NormPath, scope: &Scope<'_>) -> bool {
    in_own_secrets(p, scope) && p.depth() == scope.dir.depth() + 2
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

/// Whether a fixed entry covers a path: as written, by the path's real path,
/// or by the entry's own real path.
pub(super) fn entry_matches(
    e: &HostPathEntry,
    lex: &NormPath,
    real: &NormPath,
    fs: &dyn HostFs,
) -> bool {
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

/// Whether a path (as written `lex`, real `real`) is the docker socket.
fn is_docker_socket(lex: &NormPath, real: &NormPath, fs: &dyn HostFs) -> bool {
    DOCKER_SOCKETS
        .iter()
        .any(|s| HostPathEntry::parse(s).is_ok_and(|e| entry_matches(&e, lex, real, fs)))
}

/// A path's lexical and real form, or `None` when it cannot be resolved
/// (the judge refuses it then).
fn resolve(scope: &Scope<'_>, hp: &HostPath, fs: &dyn HostFs) -> Option<(NormPath, NormPath)> {
    if hp.uninterpolated() {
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

/// A socket proxy: its tier.
#[derive(Debug, Clone)]
struct SocketProxy {
    tier: Tier,
}

/// The socket proxies among `facts` (§10.3), with their tiers: nothing
/// widens the service ([`proxy::candidate`]), and its host paths are the
/// docker socket, mounted at least once, and nothing else but `env_file`
/// and `label_file`.
fn socket_proxies<'f>(
    scope: &Scope<'_>,
    paths: &[HostPath],
    facts: &'f BTreeMap<String, ServiceFacts>,
    fs: &dyn HostFs,
) -> BTreeMap<&'f str, SocketProxy> {
    use HostPathKind as K;
    let mut out = BTreeMap::new();
    for (svc, f) in facts {
        if !proxy::candidate(f) {
            continue;
        }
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
            out.insert(
                svc.as_str(),
                SocketProxy {
                    tier: proxy::tier(f),
                },
            );
        }
    }
    out
}

/// The item a path names before it resolves: as written.
fn written_item(hp: &HostPath) -> Item {
    if hp.kind == HostPathKind::VolumesFrom {
        let name = hp.path.strip_prefix("container:").unwrap_or(&hp.path);
        let name = name.strip_suffix(":ro").unwrap_or(name);
        return Item::ContainerRef {
            name: name.to_string(),
        };
    }
    Item::Bind {
        source: hp.path.clone(),
        rw: writable_mount(hp),
    }
}

/// The item a resolved path names: what it reaches, by its real path.
fn item_of(hp: &HostPath, real: &NormPath) -> Item {
    use HostPathKind as K;
    let path = real.to_string();
    match hp.kind {
        K::BuildContext | K::AdditionalContext => Item::BuildContext { path },
        K::Include | K::Extends => Item::Include { path },
        K::Device => Item::Device { name: path },
        _ => Item::Bind {
            source: path,
            rw: writable_mount(hp),
        },
    }
}

/// A path past phase A: as written (`lex`) and as walked.
struct Resolved {
    lex: NormPath,
    canon: Canonical,
}

/// Phase A: what can be judged before the path's scope. `Err` is the one
/// finding the judge ends on (a container ref, which has no host path to
/// judge further, is `OutOfScope`; the rest are `Keep` or `Strict`).
fn phase_a(scope: &Scope<'_>, hp: &HostPath, fs: &dyn HostFs) -> Result<Resolved, Class> {
    use HostPathKind as K;
    let kind = hp.kind;
    let refuse = |rule: Fixed| Class::of(rule, written_item(hp));

    // Another container's mounts are outside anything the check can see.
    if kind == K::VolumesFrom {
        return Err(refuse(Fixed::ContainerRef));
    }

    // A remote `include` or `extends` (an OCI artifact, a git URL) is fetched
    // by compose itself: what it names cannot be pre-checked, and it can
    // change between the render and the verb.
    if is_remote_ref(hp) {
        return Err(refuse(Fixed::RemoteInclude));
    }

    // 1. Resolution. A device is a host path only when absolute: anything
    // else is a CDI name, which the content check judges (§10.10), and never
    // resolves beneath the project directory.
    if kind == K::Device && !hp.path.starts_with('/') {
        return Err(refuse(Fixed::InvalidPath));
    }
    // A path whose variables were resolved ([`super::interp`]) is judged
    // as if written so; one that was not cannot be judged.
    if hp.uninterpolated() {
        return Err(refuse(Fixed::Interpolated));
    }
    let base = match &hp.base {
        Some(b) => lexical(b, scope.dir).ok_or_else(|| refuse(Fixed::InvalidPath))?,
        None => scope.dir.clone(),
    };
    let lex = lexical(&hp.path, &base).ok_or_else(|| refuse(Fixed::InvalidPath))?;
    let canon = match fs.canonicalize(&lex) {
        Ok(c) => c,
        Err(HostFsError::Symlink { .. }) => return Err(refuse(Fixed::Symlink)),
        Err(HostFsError::Io(_)) => return Err(refuse(Fixed::Io)),
    };
    Ok(Resolved { lex, canon })
}

/// Phase B: the path's scope, every finding in the order reached. A `Keep`
/// or `Strict` finding ends it; an `OutOfScope` one does not, so nothing
/// after it is hidden. It ends at rule 7: `InScope` for a path the project
/// may use on its own (`project_local`, `secrets_delivery`), else
/// `OutOfScope` (`socket_proxy_not_allowed` or
/// `socket_proxy_write_not_allowed` for a socket proxy's socket, by its
/// tier; `not_allowed` otherwise).
///
/// `wide` judges the path as a mount admitted to hold secrets: the ancestor
/// half of rule 3, the scan of rule 4 and the check against other projects'
/// `secrets/` directories are skipped.
fn phase_b(
    scope: &Scope<'_>,
    hp: &HostPath,
    r: &Resolved,
    proxy: Option<&SocketProxy>,
    wide: bool,
    fs: &dyn HostFs,
) -> Vec<Class> {
    use HostPathKind as K;
    let kind = hp.kind;
    let lex = &r.lex;
    let canon = &r.canon;
    let real = &canon.real;
    let both = [lex, real];
    let item = || item_of(hp, real);
    let mut out = Vec::new();

    // 2. The floor paths a bind reaches only by an allowance, as written
    // and as real. A snapshot path is judged as any other.
    for p in both {
        for rule in refusing_rules(p).into_iter().filter(|r| is_bind_floor(*r)) {
            out.push(Class::of(BindRule::Floor(rule), item()));
        }
    }

    // 3. The project directory and its own files. A read-only mount of a
    // compose file or `.env` cannot change the next render: it is the
    // project's own.
    if kind.is_mount() {
        let over = if wide {
            both.contains(&scope.dir)
        } else {
            both.iter().any(|p| is_at_or_beneath(scope.dir, p))
        };
        if over {
            out.push(Class::of(Fixed::ProjectDir, item()));
        }
        if !hp.read_only && both.iter().any(|p| scope.project_files.contains(p)) {
            out.push(Class::of(Fixed::ProjectFile, item()));
        }
    }

    // 4. Secrets and other projects. The project's own directory is judged
    // by rule 5.
    // Only these deliver a file into a container. A file compose
    // interpolates from puts its values into the rendered config; from the
    // project's own `secrets/` they are in the project's scrub set, which
    // every output the helper returns passes through (`ops::scrub`).
    let delivery = matches!(kind, K::EnvFile | K::SecretFile | K::ConfigFile);
    let interpolation = matches!(kind, K::IncludeEnvFile | K::Dotenv);
    match placement(lex, scope).max(placement(real, scope)) {
        Placement::Secrets if delivery || interpolation => {
            // Only the project's own `secrets/` is interpolated from: a value
            // interpolated from another one would reach the render outside
            // the set the project's outputs are scrubbed with. A delivery may
            // come from the project's own `secrets/` or an ancestor
            // project's: the scrub set reads those too. A sibling's, a
            // sub-project's and another top-level project's secrets are that
            // project's, and a `secrets` directory nested in a directory
            // that is no project is not read by the scrub set.
            if interpolation && !both.iter().all(|p| in_own_secrets(p, scope)) {
                out.push(Class::of(Fixed::SecretsInterpolation, item()));
                return out;
            }
            if !both.iter().all(|p| in_delivery_secrets(p, scope)) {
                out.push(Class::of(
                    Fixed::ForeignSecret,
                    Item::ForeignSecret {
                        path: real.to_string(),
                    },
                ));
            }
            // A value compose interpolates reaches the render, which the
            // helper returns scrubbed: only from a file the scrub scan is
            // sure to read. That is one directly in the project's `secrets/`
            // (a failure to read one fails the scan, and every op with it);
            // one nested deeper the scan skips when it cannot read it, past
            // its depth or its file cap (`ops::secret::scan_project_secrets`).
            if interpolation && !both.iter().all(|p| directly_in_own_secrets(p, scope)) {
                out.push(Class::of(Fixed::SecretsInterpolation, item()));
                return out;
            }
            if canon.via_symlink {
                out.push(Class::of(Fixed::Symlink, item()));
                return out;
            }
            // An optional env_file that is missing: compose skips it.
            let skipped = hp.optional && !canon.exists;
            if canon.kind != Some(Kind::File) && !skipped {
                out.push(Class::of(Fixed::NotRegularFile, item()));
                return out;
            }
            out.push(Class::InScope(
                if interpolation {
                    "secrets_source"
                } else {
                    "secrets_delivery"
                }
                .into(),
            ));
            return out;
        }
        Placement::Secrets => out.push(Class::of(Fixed::SecretDir, item())),
        Placement::OtherDir | Placement::OtherFile => {
            out.push(Class::of(Fixed::OtherProject, item()));
        }
        Placement::Above if wide => {}
        Placement::Above => match fs.scan_secrets_dirs(real, scope.projects_roots) {
            Ok(Scan::Clean) => {}
            Ok(Scan::Found(_)) => out.push(Class::of(Fixed::SecretDir, item())),
            Ok(Scan::TooLarge) => out.push(Class::of(Fixed::ScanLimit, item())),
            Err(HostFsError::Symlink { .. }) => {
                out.push(Class::of(Fixed::Symlink, item()));
                return out;
            }
            Err(HostFsError::Io(_)) => {
                out.push(Class::of(Fixed::Io, item()));
                return out;
            }
        },
        Placement::Elsewhere => {}
    }

    // A directory of this project can lie above another project's `secrets/`
    // (a project that is also a group): mounting it would carry the secrets
    // along, exactly as a path above a projects root would. Judged against
    // the projects the helper knows, not by walking the tree, so a large
    // data directory costs nothing; only a `secrets/` that exists counts (a
    // sibling with none may be bound).
    if !wide
        && both.iter().any(|p| {
            scope
                .secrets_dirs
                .iter()
                .any(|sd| sd != *p && is_at_or_beneath(sd, p) && secrets_dir_exists(sd, fs))
        })
    {
        out.push(Class::of(Fixed::SecretDir, item()));
    }

    let local = strictly_beneath(real, scope.dir) || (!kind.is_mount() && real == scope.dir);

    // 5. A build context of the whole project directory.
    if matches!(kind, K::BuildContext | K::AdditionalContext) && real == scope.dir {
        match fs.has_secrets_dir(scope.dir) {
            Ok(false) => {}
            Ok(true) => out.push(Class::of(Fixed::SecretDir, item())),
            Err(_) => {
                out.push(Class::of(Fixed::Io, item()));
                return out;
            }
        }
    }

    // 6. Files compose reads.
    if matches!(kind, K::Include | K::Extends) && !strictly_beneath(real, scope.dir) {
        out.push(Class::of(Fixed::OutsideProject, item()));
    }
    if read_by_compose(kind) && canon.via_symlink {
        out.push(Class::of(Fixed::Symlink, item()));
        return out;
    }
    if matches!(kind, K::ComposeFile | K::Dotenv) && canon.exists && canon.kind != Some(Kind::File)
    {
        out.push(Class::of(Fixed::NotRegularFile, item()));
        return out;
    }

    // 7. What the project may use on its own; anything else is out of its
    // scope.
    if local {
        out.push(Class::InScope("project_local".into()));
        return out;
    }
    if let Some(v) = proxy
        && kind.is_mount()
        && kind != K::Device
        && is_docker_socket(lex, real, fs)
    {
        let (rule, tier) = match v.tier {
            Tier::Read => (Fixed::SocketProxyNotAllowed, ProxyTier::Read),
            Tier::Write => (Fixed::SocketProxyWriteNotAllowed, ProxyTier::Write),
        };
        out.push(Class::of(rule, Item::SocketProxy { tier }));
        return out;
    }
    out.push(Class::of(Fixed::NotAllowed, item()));
    out
}

/// Whether a path may be admitted as a mount that holds secrets, which
/// changes its phase B ([`phase_b`]'s `wide`) and skips rule 8: a service's
/// non-device mount.
fn secret_mount_candidate(hp: &HostPath) -> bool {
    hp.kind.is_mount() && hp.kind != HostPathKind::Device && hp.service.is_some()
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
/// that cannot be resolved is refused by [`judge`] and left out here), for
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
/// admitted to hold secrets is exempt, as it is from rule 3's ancestor half
/// (the wide trail carries no rule 8 finding).
fn writable_over(
    scope: &Scope<'_>,
    (hp, own): (&HostPath, Option<&(NormPath, NormPath)>),
    paths: &[HostPath],
    resolved: &[Option<(NormPath, NormPath)>],
) -> Vec<Class> {
    let mut out = Vec::new();
    let Some((lex, real)) = own else {
        return out;
    };
    if !writable_mount(hp) {
        return out;
    }
    let item = || Item::Bind {
        source: real.to_string(),
        rw: true,
    };
    let covers = |f: &NormPath| is_at_or_beneath(f, real) || is_at_or_beneath(f, lex);
    let read_here = paths.iter().zip(resolved).any(|(other, res)| {
        read_by_compose(other.kind) && res.as_ref().is_some_and(|(l, r)| covers(l) || covers(r))
    });
    if read_here || scope.compose_read.iter().any(covers) || scope.project_files.iter().any(covers)
    {
        out.push(Class::of(Fixed::WritableContainsComposeFile, item()));
    }
    let contains =
        |(l, r): &(NormPath, NormPath)| strictly_beneath(r, real) || strictly_beneath(l, lex);
    if paths
        .iter()
        .zip(resolved)
        .any(|(other, res)| mounted_by_path(other.kind) && res.as_ref().is_some_and(contains))
    {
        out.push(Class::of(Fixed::WritableContainsMount, item()));
    }
    out
}

/// One path judged: its trail, its wide trail when that differs, and its
/// lexical and real path when phase A resolved it.
struct PathJudged {
    trail: Vec<Class>,
    wide: Option<Vec<Class>>,
    resolved: Option<(NormPath, NormPath)>,
}

/// Judge one path (§10.3): phase A, then phase B and rule 8, and phase B as
/// a mount admitted to hold secrets when that differs. `resolved` is every
/// path of the check resolved ([`resolve`]), for rule 8.
fn judge(
    scope: &Scope<'_>,
    (i, hp): (usize, &HostPath),
    paths: &[HostPath],
    resolved: &[Option<(NormPath, NormPath)>],
    proxy: Option<&SocketProxy>,
    fs: &dyn HostFs,
) -> PathJudged {
    let r = match phase_a(scope, hp, fs) {
        Ok(r) => r,
        Err(c) => {
            return PathJudged {
                trail: vec![c],
                wide: None,
                resolved: None,
            };
        }
    };
    let mut trail = phase_b(scope, hp, &r, proxy, false, fs);
    if !matches!(trail.last(), Some(Class::Keep(_) | Class::Strict(_))) {
        trail.extend(writable_over(
            scope,
            (hp, resolved[i].as_ref()),
            paths,
            resolved,
        ));
    }
    // A mount admitted to hold secrets skips rule 8, but for the files
    // compose reads: no allowance lets a container rewrite what the next
    // render reads.
    let wide = secret_mount_candidate(hp)
        .then(|| {
            let mut w = phase_b(scope, hp, &r, proxy, true, fs);
            if !matches!(w.last(), Some(Class::Keep(_) | Class::Strict(_))) {
                w.extend(
                    writable_over(scope, (hp, resolved[i].as_ref()), paths, resolved)
                        .into_iter()
                        .filter(|c| {
                            c.rule() == Some(&BindRule::Fixed(Fixed::WritableContainsComposeFile))
                        }),
                );
            }
            w
        })
        .filter(|w| *w != trail);
    PathJudged {
        trail,
        wide,
        resolved: Some((r.lex, r.canon.real)),
    }
}

/// Judge every host path (§10.3) with no service facts, so no service is a
/// socket proxy. The pre-check's paths (compose files, `.env`,
/// `env_file`, `include`, `extends`, `label_file`) are never mounts, so
/// nothing is lost for them.
pub fn check(scope: &Scope<'_>, paths: &[HostPath], fs: &dyn HostFs) -> Vec<Judged> {
    check_with(scope, paths, &BTreeMap::new(), fs)
}

/// Judge every host path (§10.3), with the rendered services' facts for
/// recognizing socket proxies. The entry's `path` is the path made
/// absolute (lexically) against its base, or as written when it cannot be.
pub fn check_with(
    scope: &Scope<'_>,
    paths: &[HostPath],
    facts: &BTreeMap<String, ServiceFacts>,
    fs: &dyn HostFs,
) -> Vec<Judged> {
    let proxies = socket_proxies(scope, paths, facts, fs);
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
                .filter(|_| !hp.uninterpolated())
                .filter(|_| hp.kind != HostPathKind::VolumesFrom)
                .filter(|_| !is_remote_ref(hp))
                .map_or_else(|| hp.path.clone(), |p| p.to_string());
            let proxy = hp.service.as_deref().and_then(|s| proxies.get(s));
            let j = judge(scope, (i, hp), paths, &resolved, proxy, fs);
            let own_tree = j
                .resolved
                .as_ref()
                .is_some_and(|(lex, real)| in_own_tree(scope, lex, real, fs));
            Judged::with_trail(
                hp.service.clone(),
                hp.kind,
                shown,
                hp.read_only,
                j.trail,
                j.wide,
                Origin::Bind {
                    hp: hp.clone(),
                    resolved: j.resolved,
                    own_tree,
                },
            )
        })
        .collect()
}

/// Whether a path (as written `lex`, real `real`) lies in the project's own
/// directory tree as a trusted project's tenant is admitted it: both
/// strictly beneath the project directory (what rule 7 calls
/// `project_local`), or both the directory itself when it holds no
/// `secrets/` directory (one that cannot be inspected counts as holding one).
/// What a mount of the directory would carry with it is still judged by
/// every other rule: another project's `secrets/` beneath it
/// (`floor:secret_dir`), the files compose reads (rule 8).
fn in_own_tree(scope: &Scope<'_>, lex: &NormPath, real: &NormPath, fs: &dyn HostFs) -> bool {
    let beneath = |p: &NormPath| strictly_beneath(p, scope.dir);
    if beneath(lex) && beneath(real) {
        return true;
    }
    lex == scope.dir && real == scope.dir && matches!(fs.has_secrets_dir(scope.dir), Ok(false))
}

/// The `bind_denied` error (§4.5): every violation, each named in the
/// message with its service, kind, path and rule ([`BindViolation`]'s
/// `Display`).
pub fn denied(violations: Vec<BindViolation>) -> crate::proto::error::HelperError {
    let lines: Vec<String> = violations.iter().map(ToString::to_string).collect();
    let value = serde_json::to_value(&violations).unwrap_or_default();
    crate::proto::error::HelperError::new(
        crate::proto::error::ErrorKind::BindDenied,
        format!("the compose check refuses: {}", lines.join("; ")),
    )
    .with("violations", value)
}

#[cfg(test)]
mod tests;
