//! Keeping the standalone CLI's two clones current: `homelab-state` (the
//! changelog) and `homelab-ctrl-config` (inventory, server and node policy).
//!
//! The server never uses this: it clones a missing clone once at startup and
//! the push webhook updates it.  The CLI owns both clones under the XDG data
//! dir (outside any project checkout) so that nothing edits them by hand: the
//! changelog changes only through the tools, the config repo only through
//! the admin's own working copy and a push.  [`sync`] (state) and
//! [`sync_config`] (config) clone their clone when missing and fast-forward
//! it otherwise, tolerating an offline remote when a clone already exists.

use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::config::Config;
use crate::error::HlError;
use crate::git::{GitRepo, PullError, PullFailureKind};

/// A pull newer than this is not repeated unless forced.
pub const SYNC_TTL: Duration = Duration::from_secs(60);

/// What [`sync`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SyncOutcome {
    /// `HL_STATE_SYNC=off` (`HL_CONFIG_SYNC=off`): nothing was touched.
    Disabled,
    /// The clone did not exist and was created.
    Cloned,
    /// The clone was fast-forwarded from the remote.
    Updated,
    /// The last pull is within [`SYNC_TTL`]; no network traffic.
    Fresh,
    /// The pull failed but a clone exists, so the CLI carries on with it.
    Stale { reason: String },
}

/// Why [`sync`] or [`sync_config`] failed.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// The clone could not be checked or made: a directory that is not a
    /// clone, a parent that cannot be created, a failed clone.
    #[error(transparent)]
    Clone(#[from] HlError),
    /// A forced pull failed, classified by [`GitRepo::pull`].
    #[error(transparent)]
    Pull(#[from] PullError),
}

impl SyncError {
    /// The kind of a failed pull; `None` for a failure to make the clone.
    pub fn pull_kind(&self) -> Option<PullFailureKind> {
        match self {
            SyncError::Pull(e) => Some(e.kind),
            SyncError::Clone(_) => None,
        }
    }
}

/// Time since the clone last talked to its remote (`.git/FETCH_HEAD` mtime).
fn age(dir: &Path) -> Option<Duration> {
    let modified = std::fs::metadata(dir.join(".git").join("FETCH_HEAD"))
        .and_then(|m| m.modified())
        .ok()?;
    SystemTime::now().duration_since(modified).ok()
}

/// Make `cfg.state_root` a current clone of `cfg.state_url`.
///
/// `force` skips the [`SYNC_TTL`] check and turns a failed pull into an error
/// rather than [`SyncOutcome::Stale`] ([`SyncError::Pull`], keeping the
/// pull's [`PullFailureKind`]).  A missing clone that cannot be created
/// is always an error: there is no data to fall back on.
pub async fn sync(cfg: &Config, force: bool) -> Result<SyncOutcome, SyncError> {
    if !cfg.state_sync {
        return Ok(SyncOutcome::Disabled);
    }
    sync_clone(
        &cfg.state_root,
        cfg.state_url.as_deref(),
        &cfg.changelog_branch,
        CloneVars {
            repo: "HL_STATE_REPO",
            url: "HL_STATE_URL",
            sync: "HL_STATE_SYNC",
            what: "state repo (the changelog)",
        },
        force,
    )
    .await
}

/// Make `cfg.config_root` a current clone of `cfg.config_url` (branch
/// `cfg.config_branch`), as [`sync`] does for the state clone, under
/// `HL_CONFIG_SYNC`. The CLI only reads this clone.
pub async fn sync_config(cfg: &Config, force: bool) -> Result<SyncOutcome, SyncError> {
    if !cfg.config_sync {
        return Ok(SyncOutcome::Disabled);
    }
    sync_clone(
        &cfg.config_root,
        cfg.config_url.as_deref(),
        &cfg.config_branch,
        CloneVars {
            repo: "HL_CONFIG_REPO",
            url: "HL_CONFIG_URL",
            sync: "HL_CONFIG_SYNC",
            what: "config repo (inventory, server.yaml, node policies)",
        },
        force,
    )
    .await
}

/// The variables that configure one clone, and what the clone holds, for
/// the errors that tell the user which one to set.
struct CloneVars {
    repo: &'static str,
    url: &'static str,
    sync: &'static str,
    what: &'static str,
}

/// Clone `url`'s `branch` into `dir` when there is no clone, else
/// fast-forward it (see [`sync`]). A missing clone with no `url` is a config
/// error naming the variables to set; an existing clone pulls from its own
/// `origin` and needs no `url`.
async fn sync_clone(
    dir: &Path,
    url: Option<&str>,
    branch: &str,
    vars: CloneVars,
    force: bool,
) -> Result<SyncOutcome, SyncError> {
    if !dir.join(".git").exists() {
        if dir.exists()
            && dir
                .read_dir()
                .map(|mut d| d.next().is_some())
                .unwrap_or(true)
        {
            return Err(SyncError::Clone(HlError::Config(format!(
                "{} exists but is not a git clone; move it aside or set {}",
                dir.display(),
                vars.repo
            ))));
        }
        let Some(url) = url else {
            return Err(SyncError::Clone(HlError::Config(format!(
                "{url_var} is unset and there is no clone at {dir}: set {url_var} to the git \
                 remote of the {what} (for example ssh://git@git.example.org/acme/<repo>.git) \
                 so it can be cloned there, set {repo_var} to an existing clone, or set \
                 {sync_var}=off",
                url_var = vars.url,
                dir = dir.display(),
                what = vars.what,
                repo_var = vars.repo,
                sync_var = vars.sync,
            ))));
        };
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| HlError::Config(format!("cannot create {}: {e}", parent.display())))?;
        }
        GitRepo::clone_from(url, branch, dir).await?;
        return Ok(SyncOutcome::Cloned);
    }

    if !force && age(dir).is_some_and(|a| a < SYNC_TTL) {
        return Ok(SyncOutcome::Fresh);
    }

    match GitRepo::new(dir).pull().await {
        Ok(()) => Ok(SyncOutcome::Updated),
        Err(e) if force => Err(SyncError::Pull(e)),
        Err(e) => Ok(SyncOutcome::Stale {
            reason: e.error.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) {
        let st = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .expect("git runs");
        assert!(st.success(), "git {args:?} failed");
    }

    /// A bare-ish origin with one commit on `master`.
    fn origin() -> tempfile::TempDir {
        let o = tempfile::tempdir().unwrap();
        git(o.path(), &["init", "-q", "-b", "master"]);
        std::fs::write(o.path().join("a"), "1").unwrap();
        git(o.path(), &["add", "a"]);
        git(o.path(), &["commit", "-q", "-m", "one"]);
        o
    }

    fn cfg(origin: &Path, root: &Path) -> Config {
        let mut c = Config::with_state_root(root);
        c.state_url = Some(origin.display().to_string());
        c.state_sync = true;
        c
    }

    #[tokio::test]
    async fn disabled_touches_nothing() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("clone");
        let mut c = Config::with_state_root(&root);
        c.state_sync = false;
        assert_eq!(sync(&c, false).await.unwrap(), SyncOutcome::Disabled);
        assert!(!root.exists());
    }

    #[tokio::test]
    async fn clones_then_updates_then_is_fresh() {
        let o = origin();
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("deep").join("clone");
        let c = cfg(o.path(), &root);

        assert_eq!(sync(&c, false).await.unwrap(), SyncOutcome::Cloned);
        assert!(root.join("a").exists());

        std::fs::write(o.path().join("b"), "2").unwrap();
        git(o.path(), &["add", "b"]);
        git(o.path(), &["commit", "-q", "-m", "two"]);

        // The clone just touched FETCH_HEAD? Cloning does not write it, so
        // the first non-forced sync pulls.
        assert_eq!(sync(&c, true).await.unwrap(), SyncOutcome::Updated);
        assert!(root.join("b").exists());
        assert_eq!(sync(&c, false).await.unwrap(), SyncOutcome::Fresh);
    }

    #[tokio::test]
    async fn unreachable_remote_is_stale_unless_forced() {
        let o = origin();
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("clone");
        let c = cfg(o.path(), &root);
        sync(&c, false).await.unwrap();

        let mut gone = c.clone();
        gone.state_url = Some("unused".into());
        drop(o); // origin disappears
        assert!(matches!(
            sync(&gone, true).await,
            Err(SyncError::Pull(PullError { error, .. })) if matches!(*error, HlError::Git(_))
        ));
        std::fs::remove_file(root.join(".git").join("FETCH_HEAD")).ok();
        assert!(matches!(
            sync(&gone, false).await.unwrap(),
            SyncOutcome::Stale { .. }
        ));
    }

    /// A forced sync that fails to pull keeps the pull's classified kind,
    /// for each kind, so the CLI can tell them apart.
    #[tokio::test]
    async fn a_forced_sync_keeps_the_kind_of_a_failed_pull() {
        async fn forced_kind(c: &Config) -> PullFailureKind {
            let e = sync(c, true).await.expect_err("the pull fails");
            assert!(matches!(e, SyncError::Pull(_)), "{e:?}");
            e.pull_kind().expect("a pull failure has a kind")
        }
        let upstream_commit = |o: &Path, name: &str| {
            std::fs::write(o.join(name), name).unwrap();
            git(o, &["add", name]);
            git(o, &["commit", "-q", "-m", name]);
        };
        let t = tempfile::tempdir().unwrap();

        // Diverged: a local commit and an upstream one.
        let o = origin();
        let c = cfg(o.path(), &t.path().join("diverged"));
        sync(&c, false).await.unwrap();
        upstream_commit(o.path(), "up");
        upstream_commit(&c.state_root, "local");
        assert_eq!(forced_kind(&c).await, PullFailureKind::Diverged);

        // Locked: a lock file left in the clone blocks the fast-forward.
        let o = origin();
        let c = cfg(o.path(), &t.path().join("locked"));
        sync(&c, false).await.unwrap();
        upstream_commit(o.path(), "up");
        std::fs::write(c.state_root.join(".git/index.lock"), "").unwrap();
        assert_eq!(forced_kind(&c).await, PullFailureKind::Locked);

        // Unreachable: the remote refuses the connection.
        let o = origin();
        let c = cfg(o.path(), &t.path().join("unreachable"));
        sync(&c, false).await.unwrap();
        git(
            &c.state_root,
            &["remote", "set-url", "origin", "http://127.0.0.1:1/r.git"],
        );
        assert_eq!(forced_kind(&c).await, PullFailureKind::Unreachable);

        // Other: the remote is gone.
        let o = origin();
        let c = cfg(o.path(), &t.path().join("other"));
        sync(&c, false).await.unwrap();
        drop(o);
        assert_eq!(forced_kind(&c).await, PullFailureKind::Other);

        // A failure to make the clone has no pull kind.
        let stray = t.path().join("stray");
        std::fs::create_dir(&stray).unwrap();
        std::fs::write(stray.join("x"), "x").unwrap();
        let e = sync(&cfg(Path::new("/unused"), &stray), true)
            .await
            .expect_err("not a clone");
        assert_eq!(e.pull_kind(), None);
    }

    /// The config clone syncs from its own URL into its own path, under its
    /// own switch, and never touches the state clone.
    #[tokio::test]
    async fn the_config_clone_syncs_independently_of_the_state_clone() {
        let state_origin = origin();
        let config_origin = tempfile::tempdir().unwrap();
        git(config_origin.path(), &["init", "-q", "-b", "master"]);
        std::fs::write(config_origin.path().join("server.yaml"), "").unwrap();
        git(config_origin.path(), &["add", "server.yaml"]);
        git(config_origin.path(), &["commit", "-q", "-m", "config"]);

        let t = tempfile::tempdir().unwrap();
        let mut c = Config::with_roots(t.path().join("state"), t.path().join("config"));
        c.state_url = Some(state_origin.path().display().to_string());
        c.config_url = Some(config_origin.path().display().to_string());

        // Off by default for explicit paths.
        assert_eq!(sync_config(&c, false).await.unwrap(), SyncOutcome::Disabled);
        c.config_sync = true;
        assert_eq!(sync_config(&c, false).await.unwrap(), SyncOutcome::Cloned);
        assert!(t.path().join("config/server.yaml").is_file());
        assert!(
            !t.path().join("state").exists(),
            "the state clone is not made"
        );

        c.state_sync = true;
        assert_eq!(sync(&c, false).await.unwrap(), SyncOutcome::Cloned);
        assert!(t.path().join("state/a").is_file());
        assert!(!t.path().join("state/server.yaml").exists());
        assert_eq!(sync_config(&c, true).await.unwrap(), SyncOutcome::Updated);
    }

    #[tokio::test]
    async fn a_non_git_config_directory_names_hl_config_repo() {
        let o = origin();
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("stray"), "x").unwrap();
        let mut c = Config::with_roots(t.path().join("unused"), t.path());
        c.config_url = Some(o.path().display().to_string());
        c.config_sync = true;
        assert!(matches!(
            sync_config(&c, false).await,
            Err(SyncError::Clone(HlError::Config(m))) if m.contains("HL_CONFIG_REPO")
        ));
    }

    /// A clone that must be made but has no URL is a config error naming the
    /// URL variable; nothing is created.
    #[tokio::test]
    async fn a_missing_clone_without_a_url_names_the_url_variable() {
        let t = tempfile::tempdir().unwrap();
        let mut c = Config::with_roots(t.path().join("state"), t.path().join("config"));
        c.state_sync = true;
        c.config_sync = true;
        assert!(matches!(
            sync(&c, false).await,
            Err(SyncError::Clone(HlError::Config(m)))
                if m.contains("HL_STATE_URL is unset") && m.contains("HL_STATE_REPO")
        ));
        assert!(matches!(
            sync_config(&c, false).await,
            Err(SyncError::Clone(HlError::Config(m)))
                if m.contains("HL_CONFIG_URL is unset") && m.contains("HL_CONFIG_REPO")
        ));
        assert!(!t.path().join("state").exists());
        assert!(!t.path().join("config").exists());
    }

    /// An existing clone pulls from its own `origin`: no URL is needed.
    #[tokio::test]
    async fn an_existing_clone_syncs_without_a_url() {
        let o = origin();
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("clone");
        let c = cfg(o.path(), &root);
        assert_eq!(sync(&c, false).await.unwrap(), SyncOutcome::Cloned);
        let mut no_url = c.clone();
        no_url.state_url = None;
        assert_eq!(sync(&no_url, true).await.unwrap(), SyncOutcome::Updated);
    }

    #[tokio::test]
    async fn refuses_a_non_git_directory() {
        let o = origin();
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("stray"), "x").unwrap();
        let c = cfg(o.path(), t.path());
        assert!(matches!(
            sync(&c, false).await,
            Err(SyncError::Clone(HlError::Config(_)))
        ));
    }
}
