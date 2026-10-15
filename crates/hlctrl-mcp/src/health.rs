//! Unauthenticated liveness/version probe for `hlctrl-mcp`.
//!
//! Modelled on `oauth_resource_server::axum::metadata_router`: a free function
//! returns a ready-made `axum::Router` that `main.rs` merges into `app`
//! *outside* the auth layer (`assemble_router`), alongside the webhook and
//! RFC 9728 routes. A Docker
//! `HEALTHCHECK` or a Traefik probe needs something cheap to hit that does
//! not require a bearer token or a live MCP session — this is that route.
//!
//! HTTP status is always 200 while the process is serving requests at all
//! (liveness semantics). Anything worth knowing about *configuration* — a
//! missing state repo, 1Password not wired up — is reported in the body via
//! `status: "degraded"` and the `checks` object, never via a non-200 status.
//! An unauthenticated caller only ever learns the version, the build SHA,
//! whether the two clones (config and state) and the secret backend look
//! sane, where the policy in force came from, the outcome of the last
//! config-repo apply and of the last state-repo pull (heads, actions, node
//! names, error codes — never an error's message); nothing path-shaped or
//! secret-shaped is in the response.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::routing::get;
use serde::Serialize;

use crate::policy::{PolicySource, SharedPolicy};
use crate::propagate::{ApplyReport, LastApply};

/// State behind `/healthz`, built once at startup from `Config` and the
/// resolved secret backend, and shared as `Arc` across requests.
pub struct HealthState {
    state_root: PathBuf,
    config_root: PathBuf,
    secret_backend_configured: bool,
    sha: Option<String>,
    last_apply: LastApply,
    last_state_pull: LastApply,
    policy: Option<SharedPolicy>,
}

impl HealthState {
    pub fn new(
        state_root: PathBuf,
        config_root: PathBuf,
        secret_backend_configured: bool,
        sha: Option<String>,
    ) -> Self {
        Self {
            state_root,
            config_root,
            secret_backend_configured,
            sha,
            last_apply: LastApply::default(),
            last_state_pull: LastApply::default(),
            policy: None,
        }
    }

    /// Report `last`, the last pull of the state clone, as
    /// `last_state_pull`.
    pub fn with_last_state_pull(mut self, last: LastApply) -> Self {
        self.last_state_pull = last;
        self
    }

    /// Report `last_apply`, the last apply (or the startup reconcile), as
    /// `last_apply`.
    pub fn with_last_apply(mut self, last_apply: LastApply) -> Self {
        self.last_apply = last_apply;
        self
    }

    /// Report where `policy` came from as `checks.server_config`.
    pub fn with_policy(mut self, policy: SharedPolicy) -> Self {
        self.policy = Some(policy);
        self
    }
}

// ---------------------------------------------------------------------------
// Response shape
// ---------------------------------------------------------------------------

/// Overall liveness/config summary. `Degraded` never changes the HTTP status
/// — it is informational only, read from the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
}

/// Result of inspecting a clone (`Config::state_root`, `Config::config_root`)
/// on disk.
///
/// A small enum rather than a string, per CLAUDE.md's "errors keep their
/// structure" rule — a caller (or a future check) matches on this instead of
/// grepping a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoCheck {
    /// The path exists, is a directory, and contains `.git`.
    Ok,
    /// The path does not exist, or exists but is not a directory.
    Missing,
    /// The path is a directory but has no `.git` entry.
    NotAGitRepo,
    /// Inspecting the path or its `.git` failed for a reason other than
    /// "not there" (permission denied, a stale network mount, …). Kept
    /// distinct from `Missing` so a fault is not misreported as absence.
    Unreadable,
}

/// Whether a 1Password service-account token was configured at startup.
/// `Absent` does not degrade `status` — running without 1Password is a
/// legitimate configuration; this is informational only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretBackendCheck {
    Configured,
    Absent,
}

#[derive(Debug, Serialize)]
pub struct HealthChecks {
    /// The `homelab-state` clone (changelog).
    pub state_repo: RepoCheck,
    /// The `homelab-ctrl-config` clone (inventory, server and node policy).
    pub config_repo: RepoCheck,
    pub secret_backend: SecretBackendCheck,
    /// Where the policy in force came from: `file`, `last_good` (the file
    /// is gone and its last-good copy is in force; degrades `status`) or
    /// `defaults`. Absent only when no policy was wired in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_config: Option<PolicySource>,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: HealthStatus,
    pub version: &'static str,
    pub sha: Option<String>,
    pub checks: HealthChecks,
    /// The last config-repo apply (`propagate.rs`): a webhook's, or the
    /// startup reconcile's (delivery `startup`); `null` before the first.
    /// It never changes `status`: a failed apply leaves the previous
    /// configuration in force, which is still a serving configuration.
    pub last_apply: Option<ApplyReport>,
    /// The last pull of the state clone: a state-repo webhook's, or the
    /// startup pull's (delivery `startup`); `null` before the first. It
    /// never changes `status`.
    pub last_state_pull: Option<ApplyReport>,
}

// ---------------------------------------------------------------------------
// Pure / testable pieces
// ---------------------------------------------------------------------------

/// Normalize `HLCTRL_MCP_GIT_SHA` (or any raw env read) into the value the
/// response body should carry. Unset, empty, and the Dockerfile's `unknown`
/// placeholder default all collapse to `None`, which serialises as `null` —
/// none of the three is a real SHA worth surfacing.
pub fn normalize_sha(raw: Option<String>) -> Option<String> {
    raw.filter(|s| !s.is_empty() && s != "unknown")
}

/// Classify a clone's path for the `state_repo` / `config_repo` check.
///
/// `missing` when it is not a directory (nonexistent or not a directory at
/// all); `not_a_git_repo` when it is a directory without a `.git` entry;
/// `unreadable` when either lookup fails for any other reason; `ok`
/// otherwise. The `.git` check uses existence, not `is_dir`, so a git
/// worktree — whose `.git` is a file, not a directory — still counts as `ok`.
async fn classify_repo(root: &Path) -> RepoCheck {
    use std::io::ErrorKind;

    match tokio::fs::metadata(root).await {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return RepoCheck::Missing,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return RepoCheck::Missing;
        }
        Err(_) => return RepoCheck::Unreadable,
    }
    match tokio::fs::try_exists(root.join(".git")).await {
        Ok(true) => RepoCheck::Ok,
        Ok(false) => RepoCheck::NotAGitRepo,
        Err(_) => RepoCheck::Unreadable,
    }
}

/// Build the response body for a single request. `status` is `degraded` iff
/// `state_repo != Ok`, `config_repo != Ok` or `server_config` is
/// `last_good`; `secret_backend: Absent` alone never degrades it.
async fn build_response(state: &HealthState) -> HealthResponse {
    let state_repo = classify_repo(&state.state_root).await;
    let config_repo = classify_repo(&state.config_root).await;
    let secret_backend = if state.secret_backend_configured {
        SecretBackendCheck::Configured
    } else {
        SecretBackendCheck::Absent
    };
    let server_config = state.policy.as_ref().map(SharedPolicy::source);
    let status = if state_repo == RepoCheck::Ok
        && config_repo == RepoCheck::Ok
        && server_config != Some(PolicySource::LastGood)
    {
        HealthStatus::Ok
    } else {
        HealthStatus::Degraded
    };
    HealthResponse {
        status,
        version: env!("CARGO_PKG_VERSION"),
        sha: state.sha.clone(),
        checks: HealthChecks {
            state_repo,
            config_repo,
            secret_backend,
            server_config,
        },
        last_apply: state.last_apply.get(),
        last_state_pull: state.last_state_pull.get(),
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build the `/healthz` route as a ready-made [`axum::Router`]. GET only, so
/// any other method falls through to axum's default 405.
///
/// `main.rs` merges this into `app` unauthenticated — a probe that needed a
/// bearer token would defeat its own purpose.
pub fn router(state: Arc<HealthState>) -> axum::Router {
    axum::Router::new().route(
        "/healthz",
        get(move || {
            let state = Arc::clone(&state);
            async move { axum::Json(build_response(&state).await) }
        }),
    )
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // normalize_sha
    // -----------------------------------------------------------------------

    #[test]
    fn normalize_sha_unset_is_none() {
        assert_eq!(normalize_sha(None), None);
    }

    #[test]
    fn normalize_sha_empty_is_none() {
        assert_eq!(normalize_sha(Some(String::new())), None);
    }

    #[test]
    fn normalize_sha_unknown_placeholder_is_none() {
        assert_eq!(normalize_sha(Some("unknown".to_string())), None);
    }

    #[test]
    fn normalize_sha_real_sha_passes_through() {
        assert_eq!(
            normalize_sha(Some("abc1234".to_string())),
            Some("abc1234".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // classify_repo
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn classify_repo_nonexistent_path_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist");
        assert_eq!(classify_repo(&missing).await, RepoCheck::Missing);
    }

    #[tokio::test]
    async fn classify_repo_path_is_a_file_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("not-a-dir");
        std::fs::write(&file_path, b"x").expect("write file");
        assert_eq!(
            classify_repo(&file_path).await,
            RepoCheck::Missing,
            "a plain file at state_root is not a directory, hence missing"
        );
    }

    #[tokio::test]
    async fn classify_repo_empty_dir_is_not_a_git_repo() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(classify_repo(dir.path()).await, RepoCheck::NotAGitRepo);
    }

    #[tokio::test]
    async fn classify_repo_dot_git_directory_is_ok() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        assert_eq!(classify_repo(dir.path()).await, RepoCheck::Ok);
    }

    #[tokio::test]
    async fn classify_repo_path_under_a_file_is_missing() {
        // `<file>/repo` fails with NotADirectory, not NotFound — still absence.
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("not-a-dir");
        std::fs::write(&file_path, b"x").expect("write file");
        assert_eq!(
            classify_repo(&file_path.join("repo")).await,
            RepoCheck::Missing
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn classify_repo_permission_denied_is_unreadable_not_missing() {
        use std::os::unix::fs::PermissionsExt;

        // A directory that can be listed-by-name but not searched: stat of
        // the dir succeeds, stat of `<dir>/.git` fails with EACCES.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("repo");
        std::fs::create_dir_all(root.join(".git")).expect("mkdir repo/.git");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        let denied = std::fs::metadata(root.join(".git")).is_err();
        let got = classify_repo(&root).await;
        // Restore so tempdir cleanup can remove the tree.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
        if !denied {
            // Running as root: permission bits are not enforced, nothing to test.
            return;
        }
        assert_eq!(got, RepoCheck::Unreadable);
    }

    #[tokio::test]
    async fn classify_repo_dot_git_file_is_ok() {
        // A git worktree's `.git` is a file (containing `gitdir: ...`), not a
        // directory. The check must use existence, not is_dir, so a worktree
        // still counts as ok.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(".git"), b"gitdir: /elsewhere\n").expect("write .git");
        assert_eq!(classify_repo(dir.path()).await, RepoCheck::Ok);
    }

    // -----------------------------------------------------------------------
    // build_response: status derivation
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn status_is_degraded_when_state_repo_is_bad() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            true,
            None,
        );
        let resp = build_response(&state).await;
        assert_eq!(resp.checks.state_repo, RepoCheck::NotAGitRepo);
        assert_eq!(resp.status, HealthStatus::Degraded);
    }

    #[tokio::test]
    async fn status_is_ok_when_secret_backend_absent_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            false,
            None,
        );
        let resp = build_response(&state).await;
        assert_eq!(resp.checks.secret_backend, SecretBackendCheck::Absent);
        assert_eq!(
            resp.status,
            HealthStatus::Ok,
            "an absent secret backend alone must not degrade status"
        );
    }

    #[tokio::test]
    async fn status_is_degraded_when_state_repo_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = HealthState::new(
            dir.path().join("does-not-exist"),
            dir.path().join("does-not-exist"),
            true,
            None,
        );
        let resp = build_response(&state).await;
        assert_eq!(resp.checks.state_repo, RepoCheck::Missing);
        assert_eq!(resp.status, HealthStatus::Degraded);
    }

    #[tokio::test]
    async fn state_repo_is_checked_per_request_not_cached() {
        // The state repo can be cloned or removed after startup; the probe
        // must reflect the disk now, not the disk at boot.
        let dir = tempfile::tempdir().expect("tempdir");
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            true,
            None,
        );
        assert_eq!(build_response(&state).await.status, HealthStatus::Degraded);
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        assert_eq!(build_response(&state).await.status, HealthStatus::Ok);
    }

    // -----------------------------------------------------------------------
    // Wire format — the JSON body is a documented contract (docs/TOOLS.md
    // "Health"), so pin the exact serialized form, not just the enum values.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn healthy_body_serializes_exactly() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            true,
            Some("abc1234".into()),
        );
        let body = serde_json::to_value(build_response(&state).await).expect("serialize");
        assert_eq!(
            body,
            serde_json::json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "sha": "abc1234",
                "checks": {"state_repo": "ok", "config_repo": "ok", "secret_backend": "configured"},
                "last_apply": null,
                "last_state_pull": null,
            })
        );
    }

    /// The last apply is served with its error codes but without any
    /// error's message, and a failed apply does not degrade `status`.
    #[tokio::test]
    async fn last_apply_is_served_without_error_detail() {
        use crate::propagate::{ApplyReport, Outcome, StepReport};
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let last = LastApply::default();
        last.set_for_test(ApplyReport {
            delivery: "d-1".into(),
            at: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            old_head: Some("aaa".into()),
            new_head: Some("bbb".into()),
            outcome: Outcome::Failed,
            actions: vec![StepReport {
                action: "server_config",
                target: None,
                outcome: Outcome::Failed,
                digest: None,
                error: Some("parse".into()),
                detail: Some("/srv/config/server.toml: secret detail".into()),
            }],
        });
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            true,
            None,
        )
        .with_last_apply(last);
        let body = serde_json::to_value(build_response(&state).await).expect("serialize");
        assert_eq!(body["status"], "ok");
        assert_eq!(
            body["last_apply"],
            serde_json::json!({
                "delivery": "d-1",
                "at": "2023-11-14T22:13:20Z",
                "old_head": "aaa",
                "new_head": "bbb",
                "outcome": "failed",
                "actions": [{"action": "server_config", "target": null,
                             "outcome": "failed", "error": "parse"}],
            })
        );
        assert!(!body.to_string().contains("secret detail"));
    }

    /// `checks.server_config` names the policy's source; the last-good copy
    /// (the file is gone) degrades `status`, the file and the defaults do
    /// not.
    #[tokio::test]
    async fn server_config_reports_the_policy_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let file = dir.path().join("server.toml");
        let last_good = dir.path().join(crate::policy::LAST_GOOD_FILE);
        let body = |policy: SharedPolicy| {
            let state = HealthState::new(
                dir.path().to_path_buf(),
                dir.path().to_path_buf(),
                true,
                None,
            )
            .with_policy(policy);
            async move { serde_json::to_value(build_response(&state).await).expect("serialize") }
        };

        let defaults = SharedPolicy::load(&file, Some(&last_good)).unwrap();
        let b = body(defaults).await;
        assert_eq!(b["checks"]["server_config"], "defaults");
        assert_eq!(b["status"], "ok");

        std::fs::write(&file, "[default]\nrequire_reason = true\n").unwrap();
        let b = body(SharedPolicy::load(&file, Some(&last_good)).unwrap()).await;
        assert_eq!(b["checks"]["server_config"], "file");
        assert_eq!(b["status"], "ok");

        std::fs::remove_file(&file).unwrap();
        let b = body(SharedPolicy::load(&file, Some(&last_good)).unwrap()).await;
        assert_eq!(b["checks"]["server_config"], "last_good");
        assert_eq!(b["status"], "degraded");
        assert!(!b.to_string().contains(&*dir.path().to_string_lossy()));
    }

    #[tokio::test]
    async fn degraded_body_serializes_exactly_with_null_sha() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            false,
            None,
        );
        let body = serde_json::to_value(build_response(&state).await).expect("serialize");
        assert_eq!(
            body,
            serde_json::json!({
                "status": "degraded",
                "version": env!("CARGO_PKG_VERSION"),
                "sha": null,
                "checks": {"state_repo": "not_a_git_repo", "config_repo": "not_a_git_repo", "secret_backend": "absent"},
                "last_apply": null,
                "last_state_pull": null,
            })
        );
    }

    #[tokio::test]
    async fn missing_state_repo_serializes_as_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = HealthState::new(
            dir.path().join("does-not-exist"),
            dir.path().join("does-not-exist"),
            true,
            None,
        );
        let body = serde_json::to_value(build_response(&state).await).expect("serialize");
        assert_eq!(body["checks"]["state_repo"], "missing");
    }

    #[test]
    fn unreadable_serializes_as_unreadable() {
        assert_eq!(
            serde_json::to_value(RepoCheck::Unreadable).expect("serialize"),
            "unreadable"
        );
    }

    #[tokio::test]
    async fn body_never_contains_the_state_root_path() {
        // The route is unauthenticated: internal filesystem layout must not
        // leak through it, in either the healthy or the degraded form.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_path_buf();
        let path_str = root.to_string_lossy().into_owned();
        let state = HealthState::new(root.clone(), root.clone(), true, None);
        let degraded = serde_json::to_string(&build_response(&state).await).expect("serialize");
        std::fs::create_dir(root.join(".git")).expect("mkdir .git");
        let healthy = serde_json::to_string(&build_response(&state).await).expect("serialize");
        for body in [degraded, healthy] {
            assert!(!body.contains(&path_str), "body leaked state_root: {body}");
        }
    }

    #[tokio::test]
    async fn version_matches_cargo_pkg_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            true,
            None,
        );
        let resp = build_response(&state).await;
        assert_eq!(resp.version, env!("CARGO_PKG_VERSION"));
    }

    /// The two clones are checked separately: a missing config clone
    /// degrades `status` though the state clone is fine, and is reported as
    /// `config_repo`, not `state_repo`.
    #[tokio::test]
    async fn a_missing_config_clone_degrades_and_is_reported_as_config_repo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_root = dir.path().join("state");
        std::fs::create_dir_all(state_root.join(".git")).expect("mkdir .git");
        let config_root = dir.path().join("config");
        let state = HealthState::new(state_root, config_root.clone(), true, None);
        let resp = build_response(&state).await;
        assert_eq!(resp.checks.state_repo, RepoCheck::Ok);
        assert_eq!(resp.checks.config_repo, RepoCheck::Missing);
        assert_eq!(resp.status, HealthStatus::Degraded);

        std::fs::create_dir_all(config_root.join(".git")).expect("mkdir .git");
        let resp = build_response(&state).await;
        assert_eq!(resp.checks.config_repo, RepoCheck::Ok);
        assert_eq!(resp.status, HealthStatus::Ok);
    }

    /// The last state pull is served beside the last apply, without detail,
    /// and a failed one does not degrade `status`.
    #[tokio::test]
    async fn the_last_state_pull_is_served_separately() {
        use crate::propagate::{ApplyReport, Outcome, StepReport};
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir .git");
        let pulls = LastApply::default();
        pulls.set_for_test(ApplyReport {
            delivery: "d-7".into(),
            at: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            old_head: Some("aaa".into()),
            new_head: None,
            outcome: Outcome::Failed,
            actions: vec![StepReport {
                action: "pull",
                target: None,
                outcome: Outcome::Failed,
                digest: None,
                error: Some("unreachable".into()),
                detail: Some("https://git.example.com/ secret detail".into()),
            }],
        });
        let state = HealthState::new(
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            true,
            None,
        )
        .with_last_state_pull(pulls);
        let body = serde_json::to_value(build_response(&state).await).expect("serialize");
        assert_eq!(body["status"], "ok");
        assert_eq!(body["last_apply"], serde_json::Value::Null);
        assert_eq!(body["last_state_pull"]["delivery"], "d-7");
        assert_eq!(
            body["last_state_pull"]["actions"][0]["error"],
            "unreachable"
        );
        assert!(!body.to_string().contains("secret detail"));
    }
}
