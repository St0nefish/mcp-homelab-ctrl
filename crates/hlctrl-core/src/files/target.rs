//! Target resolution: `(service, node?, selector)` to a concrete node and a
//! real path on it, evaluated by the path guard.
//!
//! Every file operation goes through this module. It is the single place that
//! decides *which file on which node* a request means, and the single place
//! that answers "is this path allowed" — so a new operation cannot acquire its
//! own, subtly different, answer to either question.
//!
//! Three checks stand between a caller-supplied name and a command:
//!
//! 1. **Real-path resolution.** The node resolves the path before the guard
//!    sees it, so a symlink is judged by what it points at. Editing through a
//!    symlink edits its target; a symlink out of the allowed tree is refused.
//! 2. **Containment.** The resolved path must sit under the node's
//!    `docker_root`, matched component-wise — `/fast/docker/data` must not
//!    admit `/fast/docker/data-old`. The guard's own fallthrough allows
//!    unmatched *reads* (`fs::guard`'s documented rule), so containment is
//!    enforced here rather than being left to it.
//! 3. **The guard.** [`PathGuard::evaluate`] then applies the hardcoded floor,
//!    the node's `fs_rules` block entries, and — for mutations — default-deny,
//!    so an edit requires the operator to have allow-listed the tree in
//!    `nodes.yaml`.
//!
//! Secret paths are refused for reads on top of all three; see
//! [`crate::files::secrets`].

use crate::config::Config;
use crate::discovery::{resolve_target, which};
use crate::error::{HlError, Result};
use crate::files::redact::RedactSpec;
use crate::frag;
use crate::fs::guard::{Decision, Operation, PathGuard, Target};
use crate::fs::path::NormPath;
use crate::inventory::Inventory;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

/// The file names Docker Compose itself looks for, in its own precedence
/// order. Used only when a service has no running container to take the
/// `com.docker.compose.project.config_files` label from.
const COMPOSE_FILE_NAMES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

/// Resolve a path's parent, then report whether the final component exists.
///
/// One round trip, and it works for a file that does not exist yet (a create):
/// the parent must exist and resolve, the leaf need not. Output is
/// `<0|1> <path>`: the flag is existence, the path is real.
///
/// The script is a constant; the caller's path arrives as `$1`, quoted by
/// [`RemoteCmd::operand`], so nothing in it is interpreted as shell syntax.
const RESOLVE_SCRIPT: &str = r#"p=$(realpath -e -- "$(dirname -- "$1")") || exit 2
b=$(basename -- "$1")
if [ -e "$p/$b" ]; then printf '1 %s' "$(realpath -e -- "$p/$b")"; else printf '0 %s/%s' "$p" "$b"; fi"#;

/// Find the first compose file that exists in a directory, in Docker's order.
/// Prints the path, or exits 1 when the directory holds none.
const PROBE_COMPOSE_SCRIPT: &str = r#"for f in compose.yaml compose.yml docker-compose.yaml docker-compose.yml; do
  if [ -f "$1/$f" ]; then printf '%s' "$1/$f"; exit 0; fi
done
exit 1"#;

/// What the caller named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileSelector {
    /// A path relative to the service's directory.
    Relative(String),
    /// The service's compose file, whatever it is called.
    Compose,
    /// The `.env` beside the compose file.
    Env,
}

/// A request resolved to one file on one node, cleared by the guard.
#[derive(Debug, Clone)]
pub struct ResolvedFile {
    pub service: String,
    pub node: String,
    /// SSH host for `node`, from inventory.
    pub host: String,
    /// SSH login, from config (`deploy_user`).
    pub user: String,
    /// The service's directory on the node, real path.
    pub service_dir: String,
    /// The file itself, real path. For a file that does not exist yet, the
    /// parent is real and this is the parent plus the requested name.
    pub path: String,
    pub exists: bool,
    /// The node's guard, for operations that evaluate further paths (a
    /// listing filters its entries through it).
    pub guard: PathGuard,
    /// The node's `docker_root`, for containment checks on further paths.
    pub docker_root: String,
    /// The redaction the node's `fs_rules.redact` applies to this file, if
    /// any. Always `None` for the secret area, whose files are not served.
    pub redaction: Option<RedactSpec>,
}

/// Resolve `selector` for `service` and check it against `op`, permitting the
/// secret area.
///
/// Identical to [`resolve_file`] except that the final path is cleared by
/// [`check_path_in_secret_area`] rather than [`check_path`], so a path inside
/// a service's `secrets/` directory resolves instead of being refused. Only
/// [`crate::files::secrets`] may call it — see that function's note on why
/// this is a second entry point rather than a flag.
pub(crate) async fn resolve_file_in_secret_area(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    resolve_file_impl(runner, inv, cfg, service, node, selector, op, true).await
}

/// Resolve `selector` for `service` and check it against `op`.
pub async fn resolve_file(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    resolve_file_impl(runner, inv, cfg, service, node, selector, op, false).await
}

/// The shared body of [`resolve_file`] and [`resolve_file_in_secret_area`].
///
/// `in_secret_area` selects which of the two path checks clears the resolved
/// path. It is private precisely so the choice cannot be made by an arbitrary
/// caller: the public surface is two named functions, and only
/// [`crate::files::secrets`] can reach the permissive one.
#[allow(clippy::too_many_arguments)]
async fn resolve_file_impl(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    selector: &FileSelector,
    op: Operation,
    in_secret_area: bool,
) -> Result<ResolvedFile> {
    let matched = resolve_target(which(runner, inv, cfg, service, node).await?.matches, node)?;
    let entry = inv.get(&matched.node).ok_or_else(|| HlError::UnknownNode {
        node: matched.node.clone(),
    })?;
    let docker_root = entry
        .docker_root
        .as_deref()
        .filter(|r| !r.is_empty() && *r != "/")
        .ok_or_else(|| HlError::Config(format!("node {} has no usable docker_root", matched.node)))?
        .to_string();
    let host = entry.ssh_host.clone();
    let user = cfg.deploy_user.clone();
    let guard = entry.path_guard()?;

    // The compose label is set by whoever ran the container, so it is treated
    // as a hint: it decides the service directory, but the resolved path still
    // faces containment and the guard below.
    let service_dir = match primary_compose_path(&matched.compose_path) {
        Some(compose) => parent_of(&compose)
            .map(str::to_string)
            .unwrap_or_else(|| format!("{docker_root}/{service}")),
        None => format!("{docker_root}/{service}"),
    };

    let requested = match selector {
        FileSelector::Relative(rel) => join_relative(&service_dir, rel)?,
        FileSelector::Env => format!("{service_dir}/.env"),
        FileSelector::Compose => match primary_compose_path(&matched.compose_path) {
            Some(compose) => compose,
            None => probe_compose(runner, &host, &user, &service_dir).await?,
        },
    };

    let (path, exists) = real_path(runner, &host, &user, &requested).await?;
    if in_secret_area {
        check_path_in_secret_area(&guard, &docker_root, &path, op)?;
    } else {
        check_path(&guard, &docker_root, &path, op)?;
    }

    // The secret area is never served, masked or otherwise; only a path that
    // cleared `check_path` (and so `read_denied`) can carry a redaction.
    let redaction = if in_secret_area {
        None
    } else {
        NormPath::parse(&path)
            .ok()
            .and_then(|norm| guard.redaction_for(&norm).cloned())
    };

    Ok(ResolvedFile {
        service: matched.service,
        node: matched.node,
        host,
        user,
        service_dir,
        path,
        exists,
        guard,
        docker_root,
        redaction,
    })
}

/// Resolve a directory for listing. `rel` is relative to the service
/// directory; `None` is the service directory itself.
pub async fn resolve_dir(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    rel: Option<&str>,
) -> Result<ResolvedFile> {
    let selector = match rel {
        Some(rel) => FileSelector::Relative(rel.to_string()),
        // "." resolves to the service directory itself, through exactly the
        // same path as any other relative request.
        None => FileSelector::Relative(".".to_string()),
    };
    resolve_file(
        runner,
        inv,
        cfg,
        service,
        node,
        &selector,
        Operation::Enumerate,
    )
    .await
}

/// Apply containment, the guard, and the secret-read floor to a resolved path.
///
/// Public so a caller that has already resolved one path (a listing walking
/// its entries) can check further paths without re-resolving.
pub fn check_path(guard: &PathGuard, docker_root: &str, path: &str, op: Operation) -> Result<()> {
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("invalid path {path}: {e}"),
    })?;
    let root = NormPath::parse(docker_root)
        .map_err(|e| HlError::Config(format!("invalid docker_root {docker_root}: {e}")))?;

    if !is_under(&norm, &root) {
        return Err(HlError::Denied {
            message: format!("{path} is outside {docker_root}"),
        });
    }

    if let Some(reason) = crate::files::secrets::read_denied(path) {
        return Err(HlError::Denied {
            message: format!("{path} is a secret path ({reason})"),
        });
    }

    check_contained(guard, &norm, op)
}

/// Like [`check_path`], but without the secret floor — containment and the
/// guard still apply.
///
/// The only legitimate callers are the secret tools themselves
/// ([`crate::files::secrets`]): `secret_list`, which enumerates names inside
/// the secret directory and reads env files (`*.env`) only to report their
/// key names, and `secret_set`, which writes a value the operator's resolver
/// produced — for one key of an env file, after reading the file to splice
/// that key in. No content read here leaves those functions. Everything else
/// goes through [`check_path`], where a secret path is refused for every
/// operation.
///
/// This is a separate function rather than a `bool` parameter on purpose: a
/// flag is something a future caller can pass wrongly, and the bypass it
/// opens — writing plaintext straight into a service's `secrets/` directory,
/// around the `op://` reference the write-by-reference design exists to
/// require — is exactly the mistake worth making unrepresentable.
pub(crate) fn check_path_in_secret_area(
    guard: &PathGuard,
    docker_root: &str,
    path: &str,
    op: Operation,
) -> Result<()> {
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("invalid path {path}: {e}"),
    })?;
    let root = NormPath::parse(docker_root)
        .map_err(|e| HlError::Config(format!("invalid docker_root {docker_root}: {e}")))?;

    if !is_under(&norm, &root) {
        return Err(HlError::Denied {
            message: format!("{path} is outside {docker_root}"),
        });
    }

    // The secret area skips the secret-directory floor, never the snapshot
    // one: a snapshot is a copy of a path no rule was written for.
    if let Some(reason) = crate::files::secrets::snapshot_path_denied(path) {
        return Err(HlError::Denied {
            message: format!("{path} is refused ({reason})"),
        });
    }

    check_contained(guard, &norm, op)
}

/// The guard evaluation shared by both entry points above.
fn check_contained(guard: &PathGuard, norm: &NormPath, op: Operation) -> Result<()> {
    match guard.evaluate(Target::Path(norm), op) {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(HlError::Denied {
            message: reason.to_string(),
        }),
    }
}

/// Component-wise containment. String prefixes are wrong here: `/tank` must
/// not admit `/tankX`, and `/a/b` must not admit `/a/bc`.
fn is_under(path: &NormPath, root: &NormPath) -> bool {
    let (p, r) = (path.components(), root.components());
    p.len() >= r.len() && p[..r.len()] == *r
}

/// Join a caller-supplied relative path onto the service directory.
///
/// `..` is rejected rather than resolved — the same rule [`NormPath`] applies,
/// enforced here so the error names the caller's own input rather than a
/// joined path they never wrote.
fn join_relative(dir: &str, rel: &str) -> Result<String> {
    let rel = rel.trim_start_matches("./");
    if rel.starts_with('/') {
        return Err(HlError::InvalidInput {
            message: format!("path must be relative to the service directory: {rel}"),
        });
    }
    if rel.split('/').any(|c| c == "..") {
        return Err(HlError::InvalidInput {
            message: format!("path must not contain '..': {rel}"),
        });
    }
    if rel.is_empty() || rel == "." {
        return Ok(dir.to_string());
    }
    Ok(format!("{dir}/{rel}"))
}

/// The first real compose file in a `config_files` label.
///
/// Docker writes the label as a comma-separated list when override files are
/// in use. `.env` entries are skipped: a label may name one, and it is not a
/// compose file.
fn primary_compose_path(label: &str) -> Option<String> {
    label
        .split(',')
        .map(str::trim)
        .find(|p| !p.is_empty() && !is_env_file(p))
        .map(str::to_string)
}

fn is_env_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name == ".env" || name.starts_with(".env.") || name.ends_with(".env")
}

fn parent_of(path: &str) -> Option<&str> {
    path.rsplit_once('/')
        .map(|(dir, _)| dir)
        .filter(|d| !d.is_empty())
}

/// Resolve `path` on the node: real parent, plus whether the leaf exists.
pub(crate) async fn real_path(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    path: &str,
) -> Result<(String, bool)> {
    let cmd = RemoteCmd::new("sh")?
        .push_literal(frag!("-c"))
        .arg(RESOLVE_SCRIPT)?
        .arg("sh")?
        .operand(path)?;
    let out = runner.run_remote(host, user, &cmd).await?;
    if out.exit_code != 0 {
        return Err(HlError::NotFound {
            message: format!("no such directory for {path} on {host}"),
        });
    }
    parse_resolved(&out.stdout).ok_or_else(|| {
        HlError::Fs(format!(
            "could not resolve {path} on {host}: unexpected output {:?}",
            out.stdout
        ))
    })
}

/// Parse `<0|1> <path>` from [`RESOLVE_SCRIPT`].
fn parse_resolved(stdout: &str) -> Option<(String, bool)> {
    let line = crate::line::strip_line_ending(stdout);
    let (flag, path) = line.split_once(' ')?;
    if path.is_empty() {
        return None;
    }
    match flag {
        "1" => Some((path.to_string(), true)),
        "0" => Some((path.to_string(), false)),
        _ => None,
    }
}

/// Find a service's compose file when no container carries the label.
async fn probe_compose(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    dir: &str,
) -> Result<String> {
    let cmd = RemoteCmd::new("sh")?
        .push_literal(frag!("-c"))
        .arg(PROBE_COMPOSE_SCRIPT)?
        .arg("sh")?
        .operand(dir)?;
    let out = runner.run_remote(host, user, &cmd).await?;
    let found = crate::line::strip_line_ending(&out.stdout).to_string();
    if out.exit_code != 0 || found.is_empty() {
        return Err(HlError::NotFound {
            message: format!(
                "no compose file in {dir} on {host} (looked for {})",
                COMPOSE_FILE_NAMES.join(", ")
            ),
        });
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::guard::{Namespace, PathGuardBuilder};

    fn guard_allowing(path: &str) -> PathGuard {
        PathGuardBuilder::new()
            .allow_literal(Namespace::Path, path)
            .expect("allow")
            .build()
    }

    /// A redact rule never lifts the secret floor: `check_path` (the gate
    /// `resolve_file` runs before it computes any redaction) still refuses.
    #[test]
    fn redact_rule_under_secrets_is_still_denied() {
        let path = "/fast/docker/data/svc/secrets/token";
        let guard = PathGuardBuilder::new()
            .redact(
                path,
                RedactSpec::from_rule(&crate::inventory::RedactRule {
                    path: path.into(),
                    mask_keys: vec![],
                    mask_paths: vec![],
                    unmask_keys: vec![],
                    unmask_paths: vec![],
                    inline_secrets: Default::default(),
                })
                .unwrap(),
            )
            .unwrap()
            .build();
        let err = check_path(&guard, "/fast/docker/data", path, Operation::Read)
            .expect_err("secret floor must win");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    /// A redacted file reached through a snapshot directory is a different
    /// path, so neither its redaction nor a block on it applies: the floor
    /// refuses it for every operation, and in the secret area too.
    #[test]
    fn snapshot_paths_are_refused_for_every_operation() {
        let live = "/fast/docker/data/authelia/config/configuration.yml";
        let guard = PathGuardBuilder::new()
            .allow_literal(Namespace::Path, "/fast/docker/data")
            .expect("allow")
            .redact(
                live,
                RedactSpec::from_rule(&crate::inventory::RedactRule {
                    path: live.into(),
                    ..crate::inventory::RedactRule::default()
                })
                .unwrap(),
            )
            .unwrap()
            .build();
        for path in [
            "/fast/docker/data/authelia/.zfs/snapshot/pre-x/config/configuration.yml",
            "/fast/docker/data/authelia/.zfs",
            "/fast/docker/data/authelia/config/.snapshots/3/snapshot/configuration.yml",
        ] {
            for op in [Operation::Read, Operation::Enumerate, Operation::Mutate] {
                let err = check_path(&guard, "/fast/docker/data", path, op)
                    .expect_err("snapshot path must be refused");
                assert!(matches!(err, HlError::Denied { .. }), "{path}: {err:?}");
            }
            let err =
                check_path_in_secret_area(&guard, "/fast/docker/data", path, Operation::Mutate)
                    .expect_err("snapshot path must be refused in the secret area too");
            assert!(matches!(err, HlError::Denied { .. }), "{path}: {err:?}");
        }
        check_path(&guard, "/fast/docker/data", live, Operation::Read).expect("live file");
    }

    // ---- containment -------------------------------------------------------

    #[test]
    fn sibling_directory_is_not_contained() {
        // The bug this exists for: a string prefix admits `-old`.
        let guard = guard_allowing("/fast/docker/data");
        let err = check_path(
            &guard,
            "/fast/docker/data",
            "/fast/docker/data-old/traefik/compose.yaml",
            Operation::Read,
        )
        .expect_err("sibling must be refused");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    #[test]
    fn path_inside_docker_root_is_contained() {
        let guard = guard_allowing("/fast/docker/data");
        check_path(
            &guard,
            "/fast/docker/data",
            "/fast/docker/data/traefik/dynamic/routers.yaml",
            Operation::Read,
        )
        .expect("contained path is allowed");
    }

    #[test]
    fn escape_outside_root_is_refused() {
        let guard = guard_allowing("/fast/docker/data");
        let err = check_path(&guard, "/fast/docker/data", "/etc/passwd", Operation::Read)
            .expect_err("outside root must be refused");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    #[test]
    fn mutation_needs_an_allow_entry() {
        // Reads fall through to allow; mutations default-deny. A node whose
        // fs_rules allow nothing must not be writable.
        let empty = PathGuard::new();
        let path = "/fast/docker/data/traefik/compose.yaml";
        check_path(&empty, "/fast/docker/data", path, Operation::Read)
            .expect("read falls through to allow");
        let err = check_path(&empty, "/fast/docker/data", path, Operation::Mutate)
            .expect_err("mutation must be default-denied");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    /// The bypass a review caught: the secret floor originally applied only
    /// to `Operation::Read`, so a *write* could land plaintext straight in a
    /// service's `secrets/` directory — around the `op://` reference that
    /// `homelab_secret_set` exists to require — even though reading that same
    /// path was denied.
    #[test]
    fn secret_path_is_refused_for_writes_too_not_only_reads() {
        let guard = guard_allowing("/fast/docker/data");
        for op in [Operation::Mutate, Operation::Read, Operation::Enumerate] {
            let err = check_path(
                &guard,
                "/fast/docker/data",
                "/fast/docker/data/authentik/secrets/postgres-password",
                op,
            )
            .expect_err("a secret path must be refused for every operation");
            assert!(matches!(err, HlError::Denied { .. }), "{op:?}: {err:?}");
        }
    }

    /// Same hole, reached by filename rather than directory: planting an
    /// `acme.json` or `.htpasswd` beside a service's config must be refused
    /// as a write, not merely as a read.
    #[test]
    fn well_known_secret_filenames_are_refused_for_writes() {
        let guard = guard_allowing("/fast/docker/data");
        for path in [
            "/fast/docker/data/traefik/acme.json",
            "/fast/docker/data/app/.htpasswd",
            "/fast/docker/data/app/tls/server.key",
        ] {
            let err = check_path(&guard, "/fast/docker/data", path, Operation::Mutate)
                .expect_err("secret material must not be writable through the file tools");
            assert!(matches!(err, HlError::Denied { .. }), "{path}: {err:?}");
        }
    }

    /// The secret tools themselves must still reach that area — closing the
    /// bypass must not break `secret_list`/`secret_set`.
    #[test]
    fn the_secret_area_check_admits_what_check_path_refuses() {
        let guard = guard_allowing("/fast/docker/data");
        let path = "/fast/docker/data/authentik/secrets/postgres-password";
        check_path_in_secret_area(&guard, "/fast/docker/data", path, Operation::Mutate)
            .expect("secret_set must still be able to write a secret");
        // Containment is not waived by the secret-area entry point.
        let err = check_path_in_secret_area(
            &guard,
            "/fast/docker/data",
            "/etc/shadow",
            Operation::Mutate,
        )
        .expect_err("containment still applies");
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    #[test]
    fn secret_path_is_refused_for_reads() {
        let guard = guard_allowing("/fast/docker/data");
        let err = check_path(
            &guard,
            "/fast/docker/data",
            "/fast/docker/data/authentik/secrets/postgres-password",
            Operation::Read,
        )
        .expect_err("secret read must be refused");
        assert!(matches!(err, HlError::Denied { .. }), "got: {err:?}");
    }

    // ---- relative joins ----------------------------------------------------

    #[test]
    fn parent_traversal_is_rejected_not_resolved() {
        let err = join_relative("/fast/docker/data/traefik", "../authentik/.env")
            .expect_err("'..' must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
    }

    #[test]
    fn absolute_relative_path_is_rejected() {
        let err = join_relative("/fast/docker/data/traefik", "/etc/passwd")
            .expect_err("absolute path must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
    }

    #[test]
    fn dot_resolves_to_the_service_directory() {
        let dir = "/fast/docker/data/traefik";
        assert_eq!(join_relative(dir, ".").unwrap(), dir);
        assert_eq!(join_relative(dir, "").unwrap(), dir);
        assert_eq!(
            join_relative(dir, "./dynamic/routers.yaml").unwrap(),
            format!("{dir}/dynamic/routers.yaml")
        );
    }

    // ---- compose label parsing --------------------------------------------

    #[test]
    fn label_list_takes_the_first_compose_file_skipping_env() {
        assert_eq!(
            primary_compose_path("/srv/app/.env,/srv/app/compose.yaml").as_deref(),
            Some("/srv/app/compose.yaml")
        );
        assert_eq!(
            primary_compose_path("/srv/app/compose.yaml,/srv/app/override.yaml").as_deref(),
            Some("/srv/app/compose.yaml")
        );
        assert_eq!(primary_compose_path("").as_deref(), None);
    }

    #[test]
    fn env_file_shapes_are_recognised() {
        assert!(is_env_file("/srv/app/.env"));
        assert!(is_env_file("/srv/app/.env.local"));
        assert!(is_env_file("/srv/app/prod.env"));
        assert!(!is_env_file("/srv/app/compose.yaml"));
    }

    // ---- resolver output parsing ------------------------------------------

    #[test]
    fn resolved_output_parses_existence_flag() {
        assert_eq!(
            parse_resolved("1 /fast/docker/data/traefik/compose.yaml"),
            Some(("/fast/docker/data/traefik/compose.yaml".to_string(), true))
        );
        assert_eq!(
            parse_resolved("0 /fast/docker/data/traefik/new.yaml\n"),
            Some(("/fast/docker/data/traefik/new.yaml".to_string(), false))
        );
        assert_eq!(parse_resolved(""), None);
        assert_eq!(parse_resolved("2 /nope"), None);
    }

    #[test]
    fn resolved_path_keeps_a_trailing_space_in_the_name() {
        // A file name may legitimately end in a space; the transport strips
        // exactly one line ending and nothing else.
        assert_eq!(
            parse_resolved("1 /fast/docker/data/odd name \n"),
            Some(("/fast/docker/data/odd name ".to_string(), true))
        );
    }
}
