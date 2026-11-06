//! Target resolution: `(service, node?, selector)` to a concrete node and a
//! path on it, evaluated by the path guard.
//!
//! Every file operation goes through this module. It is the single place that
//! decides *which file on which node* a request means, and the single place
//! that answers "is this path allowed" on the controller — so a new operation
//! cannot acquire its own, subtly different, answer to either question.
//!
//! The node's helper is authoritative: it resolves the project directory
//! (`compose.locate`), refuses a symlink anywhere in a path, and re-checks
//! every path against its own policy and floor. The checks here are early
//! errors that name the caller's request, not the last line of defence:
//!
//! 1. **Resolution.** `compose.locate` names the project directory and its
//!    compose files; `path.resolve` reports whether the target exists and
//!    what it is. A symlink is refused, never followed.
//! 2. **Containment.** The path must sit under the policy root the project lives in (as `compose.locate` reports it),
//!    matched component-wise — `/fast/docker/data` must not admit
//!    `/fast/docker/data-old`.
//! 3. **The guard.** [`PathGuard::evaluate`] applies the hardcoded floor, the
//!    node policy's block entries (`/etc/hlctrl/policy.yaml`), and — for
//!    mutations — default-deny.
//!
//! Secret paths are refused for reads on top of all three; see
//! [`crate::files::secrets`].

use std::sync::Arc;

use hlctrl_priv::proto::docker_ops::{ComposeLocate, ProjectParams};
use hlctrl_priv::proto::fs_ops::{PathResolve, PathResolveParams};
use hlctrl_priv::proto::ops::{LockKey, LockKind, LockMode};
use hlctrl_priv::proto::types::{Kind, LockName, PathRef, ProjectName, RelPath};

use crate::config::Config;
use crate::discovery::{resolve_target, which};
use crate::error::{HlError, Result};
use crate::files::redact::RedactSpec;
use crate::fs::guard::{Decision, Operation, PathGuard, Target};
use crate::fs::path::NormPath;
use crate::inventory::Inventory;
use crate::node_policy::NodePolicy;
use crate::ssh::SshRunner;
use crate::types::ServiceMatch;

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
    /// The compose project the service belongs to, as the helper resolves it.
    pub project: ProjectName,
    pub node: String,
    /// SSH host for `node`, from inventory.
    pub host: String,
    /// SSH login, from config (`deploy_user`).
    pub user: String,
    /// The project's directory on the node.
    pub service_dir: String,
    /// [`service_dir`](Self::service_dir) as the helper names it.
    pub dir_ref: PathRef,
    /// The project's compose files, relative to its directory, in `-f` order.
    pub compose_files: Vec<RelPath>,
    /// The file itself. For a file that does not exist yet, its parent
    /// exists and this is the parent plus the requested name.
    pub path: String,
    /// [`path`](Self::path) as the helper names it.
    pub path_ref: PathRef,
    pub exists: bool,
    /// The node's policy: its guard evaluates further paths (a listing
    /// filters its entries through it), and its roots name them.
    pub policy: Arc<NodePolicy>,
    /// The policy root the project lives in, for containment checks on further paths.
    pub project_root: String,
    /// The redaction the node policy's `fs.redact` applies to this file, if
    /// any. Always `None` for the secret area, whose files are not served.
    pub redaction: Option<RedactSpec>,
}

impl ResolvedFile {
    /// The node's guard.
    pub fn guard(&self) -> &PathGuard {
        self.policy.guard()
    }

    /// The lock key a mutation under the project directory takes: EX on the
    /// directory's name, lowercased as the helper spells project keys (§9.2).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] when the directory name is not a valid lock
    /// name (the helper would refuse it too).
    pub fn project_lock(&self) -> Result<LockKey> {
        let name = LockName::parse(self.dir_ref.rel.first()).map_err(invalid)?;
        Ok(LockKey {
            kind: LockKind::Project,
            name: name.as_str().to_ascii_lowercase(),
            mode: LockMode::Ex,
        })
    }

    /// The file's path relative to the project directory, when it lies
    /// beneath it.
    pub fn rel_in_dir(&self) -> Option<RelPath> {
        if self.path_ref.root != self.dir_ref.root {
            return None;
        }
        let rest = self
            .path_ref
            .rel
            .as_str()
            .strip_prefix(self.dir_ref.rel.as_str())?
            .strip_prefix('/')?;
        RelPath::parse(rest).ok()
    }

    /// The file's path relative to the project directory when it is one of
    /// the project's compose files: what `compose.config` takes a candidate
    /// for.
    pub fn compose_file(&self) -> Option<RelPath> {
        self.rel_in_dir()
            .filter(|rel| self.compose_files.contains(rel))
    }

    /// Where a pre-write snapshot is resolved from: the file itself when it
    /// exists, otherwise its parent (which [`resolve_file`] found to exist).
    pub fn snapshot_anchor(&self) -> PathRef {
        if self.exists {
            return self.path_ref.clone();
        }
        match self.path_ref.rel.parent() {
            Some(rel) => PathRef {
                root: self.path_ref.root.clone(),
                rel,
            },
            None => self.dir_ref.clone(),
        }
    }
}

fn invalid(e: impl std::fmt::Display) -> HlError {
    HlError::InvalidInput {
        message: e.to_string(),
    }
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
    let matched = resolve_target(which(runner, inv, cfg, service, node).await?.matches, node)?;
    resolve_matched(runner, inv, cfg, matched, selector, op, false).await
}

/// [`resolve_file`] from an already discovered service: `matched` is what
/// [`resolve_target`] chose, by whatever matching the caller asked
/// discovery for. Never the secret area.
pub async fn resolve_file_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    matched: ServiceMatch,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    resolve_matched(runner, inv, cfg, matched, selector, op, false).await
}

/// [`resolve_dir`] from an already discovered service; see
/// [`resolve_file_matched`].
pub async fn resolve_dir_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    matched: ServiceMatch,
    rel: Option<&str>,
) -> Result<ResolvedFile> {
    resolve_file_matched(
        runner,
        inv,
        cfg,
        matched,
        &dir_selector(rel),
        Operation::Enumerate,
    )
    .await
}

/// The body of [`resolve_file`], from the discovered container on.
///
/// `in_secret_area` selects which of the two path checks clears the resolved
/// path: [`check_path_in_secret_area`] rather than [`check_path`], so a path
/// inside a service's `secrets/` directory resolves instead of being
/// refused. It is crate-private precisely so the choice cannot be made by an
/// arbitrary caller: the public surface passes `false`, and only
/// [`crate::files::secrets`] may pass `true`.
pub(crate) async fn resolve_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    matched: ServiceMatch,
    selector: &FileSelector,
    op: Operation,
    in_secret_area: bool,
) -> Result<ResolvedFile> {
    let entry = inv.get(&matched.node).ok_or_else(|| HlError::UnknownNode {
        node: matched.node.clone(),
    })?;
    let host = entry.ssh_host.clone();
    let user = cfg.deploy_user.clone();
    let client = runner.priv_client(&host, &user);
    let policy = client.policy().await?;

    // The project label is a lookup key: the helper resolves it against its
    // own enumeration and answers with its own directory and file list.
    let project = ProjectName::parse(&matched.project).map_err(invalid)?;
    let located = client
        .call::<ComposeLocate>(&ProjectParams {
            project: project.clone(),
        })
        .await?;
    let service_dir = policy
        .abs_path(&located.dir)
        .ok_or_else(|| HlError::NotFound {
            data: Default::default(),
            message: format!(
                "project {project} is in root {}, which node {}'s policy does not list",
                located.dir.root, matched.node
            ),
        })?;
    // Containment is the root the helper says the project lives in, not a node-wide
    // setting: a node has several projects roots and a project may be in any of them.
    let project_root = policy
        .policy()
        .root(&located.dir.root)
        .map(|r| r.path.to_string())
        .ok_or_else(|| {
            HlError::Config(format!(
                "node {} policy lost root {}",
                matched.node, located.dir.root
            ))
        })?;

    let requested = match selector {
        FileSelector::Relative(rel) => join_relative(&service_dir, rel)?,
        FileSelector::Env => format!("{service_dir}/.env"),
        FileSelector::Compose => match located.files.first() {
            Some(file) => format!("{service_dir}/{file}"),
            None => {
                return Err(HlError::NotFound {
                    data: Default::default(),
                    message: format!("project {project} has no compose file"),
                });
            }
        },
    };

    // Containment and the guard first, on the requested path: a path outside
    // the tree is refused before the node is asked about it.
    check(&policy, &project_root, &requested, op, in_secret_area)?;
    let path_ref = policy.path_ref_str(&requested)?;
    let resolved = client
        .call::<PathResolve>(&PathResolveParams {
            path: path_ref.clone(),
        })
        .await?;
    if resolved.kind == Some(Kind::Symlink) {
        return Err(HlError::denied_by(
            "symlink",
            format!(
                "{} is a symbolic link; file tools never follow one, so name its target",
                resolved.abs_path
            ),
        ));
    }
    let path = resolved.abs_path;
    check(&policy, &project_root, &path, op, in_secret_area)?;

    // The secret area is never served, masked or otherwise; only a path that
    // cleared `check_path` (and so `read_denied`) can carry a redaction.
    let redaction = if in_secret_area {
        None
    } else {
        NormPath::parse(&path)
            .ok()
            .and_then(|norm| policy.guard().redaction_for(&norm).cloned())
    };

    Ok(ResolvedFile {
        service: matched.service,
        project,
        node: matched.node,
        host,
        user,
        service_dir,
        dir_ref: located.dir,
        compose_files: located.files,
        path,
        path_ref,
        exists: resolved.exists,
        policy,
        project_root,
        redaction,
    })
}

fn check(
    policy: &NodePolicy,
    root_path: &str,
    path: &str,
    op: Operation,
    in_secret_area: bool,
) -> Result<()> {
    if in_secret_area {
        check_path_in_secret_area(policy.guard(), root_path, path, op)
    } else {
        check_path(policy.guard(), root_path, path, op)
    }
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
    resolve_file(
        runner,
        inv,
        cfg,
        service,
        node,
        &dir_selector(rel),
        Operation::Enumerate,
    )
    .await
}

/// The selector [`resolve_dir`] resolves: "." is the service directory
/// itself, through exactly the same path as any other relative request.
pub fn dir_selector(rel: Option<&str>) -> FileSelector {
    FileSelector::Relative(rel.unwrap_or(".").to_string())
}

/// Apply containment, the guard, and the secret-read floor to a resolved path.
///
/// Public so a caller that has already resolved one path (a listing walking
/// its entries) can check further paths without re-resolving.
pub fn check_path(guard: &PathGuard, root_path: &str, path: &str, op: Operation) -> Result<()> {
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("invalid path {path}: {e}"),
    })?;
    let root = NormPath::parse(root_path)
        .map_err(|e| HlError::Config(format!("invalid root path {root_path}: {e}")))?;

    if !is_under(&norm, &root) {
        return Err(HlError::Denied {
            data: Default::default(),
            message: format!("{path} is outside {root_path}"),
        });
    }

    if let Some((rule, reason)) = crate::files::secrets::read_denied(path) {
        return Err(HlError::denied_by(
            rule.id(),
            format!("{path} is a secret path ({reason})"),
        ));
    }

    check_contained(guard, &norm, op)
}

/// Like [`check_path`], but without the secret floor — containment and the
/// guard still apply.
///
/// The only legitimate callers are the secret tools themselves
/// ([`crate::files::secrets`]): `secret_list`, which enumerates names inside
/// the secret directory and asks the helper for env files' key names,
/// `secret_set`, which writes a value the operator's resolver produced, and
/// `secret_generate` and `secret_copy`, whose values the helper draws or
/// reads and writes itself, so no value reaches the controller.
/// Everything else goes through [`check_path`], where a secret path is
/// refused for every operation.
///
/// This is a separate function rather than a `bool` parameter on purpose: a
/// flag is something a future caller can pass wrongly, and the bypass it
/// opens — writing plaintext straight into a service's `secrets/` directory,
/// around the `op://` reference the write-by-reference design exists to
/// require — is exactly the mistake worth making unrepresentable.
pub(crate) fn check_path_in_secret_area(
    guard: &PathGuard,
    root_path: &str,
    path: &str,
    op: Operation,
) -> Result<()> {
    let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
        message: format!("invalid path {path}: {e}"),
    })?;
    let root = NormPath::parse(root_path)
        .map_err(|e| HlError::Config(format!("invalid root path {root_path}: {e}")))?;

    if !is_under(&norm, &root) {
        return Err(HlError::Denied {
            data: Default::default(),
            message: format!("{path} is outside {root_path}"),
        });
    }

    // The secret area skips the secret-directory floor, never the snapshot
    // one: a snapshot is a copy of a path no rule was written for.
    if let Some(reason) = crate::files::secrets::snapshot_path_denied(path) {
        return Err(HlError::denied_by(
            hlctrl_priv::floor::FloorRule::SnapshotDir.id(),
            format!("{path} is refused ({reason})"),
        ));
    }

    check_contained(guard, &norm, op)
}

/// The guard evaluation shared by both entry points above.
fn check_contained(guard: &PathGuard, norm: &NormPath, op: Operation) -> Result<()> {
    match guard.evaluate(Target::Path(norm), op) {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(HlError::Denied {
            data: Default::default(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::testing::{self, APPS, fixture};
    use crate::fs::guard::{Namespace, PathGuardBuilder};
    use hlctrl_priv::proto::Method;

    fn guard_allowing(path: &str) -> PathGuard {
        PathGuardBuilder::new()
            .allow_literal(Namespace::Path, path)
            .expect("allow")
            .build()
    }

    // ---- resolution through the helper ------------------------------------

    /// The project directory and compose file come from the helper's
    /// `compose.locate`, and the path from its `path.resolve`.
    #[tokio::test]
    async fn the_compose_keyword_resolves_through_the_helper() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let r = testing::resolve(&h, &fx, &FileSelector::Compose, Operation::Read)
            .await
            .expect("resolves");
        let dir = format!("{}/{APPS}/myapp", fx.path().display());
        assert_eq!(r.service_dir, dir);
        assert_eq!(r.path, format!("{dir}/compose.yaml"));
        assert!(r.exists);
        assert_eq!(r.project.as_str(), "myapp");
        assert_eq!(
            r.compose_file().map(|f| f.to_string()),
            Some("compose.yaml".into())
        );
        assert_eq!(r.project_lock().unwrap().name, "myapp");
    }

    #[tokio::test]
    async fn a_new_file_resolves_absent_and_anchors_its_snapshot_on_the_parent() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let r = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("conf/new.yml".into()),
            Operation::Mutate,
        )
        .await
        .expect("resolves");
        assert!(!r.exists);
        assert!(r.compose_file().is_none());
        assert_eq!(r.snapshot_anchor().rel.as_str(), "myapp/conf");
        assert_eq!(r.rel_in_dir().unwrap().as_str(), "conf/new.yml");
    }

    /// A symlink is refused rather than followed: the helper would refuse to
    /// open it anyway, and the guard's verdict would be about another file.
    #[tokio::test]
    async fn a_symlink_is_refused() {
        let Some(fx) = fixture(|t| {
            std::os::unix::fs::symlink("/etc/passwd", t.join(APPS).join("myapp/link")).unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let err = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("link".into()),
            Operation::Read,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    /// A missing parent directory is the helper's `not_found`.
    #[tokio::test]
    async fn a_missing_parent_is_not_found() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let err = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative("nope/x.yml".into()),
            Operation::Read,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
    }

    /// A secret path is refused before the node is asked about it.
    #[tokio::test]
    async fn a_secret_path_is_refused_before_path_resolve() {
        let h = testing::canned_helper();
        let err = testing::resolve_canned(
            &h,
            &FileSelector::Relative("secrets/token".into()),
            Operation::Read,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
        assert!(h.calls_of(Method::PathResolve).is_empty());
    }

    // ---- path checks -------------------------------------------------------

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

    /// A node has several projects roots; containment is the project's own root, so
    /// the inventory `docker_root` (one of them) must not decide it.
    #[tokio::test]
    async fn a_project_outside_the_inventory_docker_root_resolves_in_its_own_root() {
        let h = testing::canned_helper();
        let inv = testing::inventory("/some/other/root", None);
        let r = resolve_matched(
            &h,
            &inv,
            &testing::cfg(),
            testing::matched(),
            &FileSelector::Relative(".hlctrl.yaml".into()),
            Operation::Mutate,
            false,
        )
        .await
        .expect("a project in another policy root resolves");
        assert_eq!(r.project_root, testing::CANNED_ROOT);
        assert_eq!(r.path, format!("{}/.hlctrl.yaml", r.service_dir));
        // The root still bounds it: a path outside that root is refused.
        let err = check_path(r.guard(), &r.project_root, "/etc/passwd", Operation::Read)
            .expect_err("outside the project's root");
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
        // policy allows nothing must not be writable.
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
}
