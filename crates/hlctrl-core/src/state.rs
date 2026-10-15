//! Keeping the standalone CLI's `homelab-state` clone current.
//!
//! The server never uses this: it clones a missing clone once at startup and
//! the push webhook updates it.  The CLI owns a clone under the XDG data dir (outside any
//! project checkout) so that inventory and changelog data are only ever
//! changed through the tools.  [`sync`] clones it when missing and
//! fast-forwards it otherwise, tolerating an offline remote when a clone
//! already exists.

use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::git::GitRepo;

/// A pull newer than this is not repeated unless forced.
pub const SYNC_TTL: Duration = Duration::from_secs(60);

/// What [`sync`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SyncOutcome {
    /// `HL_STATE_SYNC=off`: nothing was touched.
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
/// rather than [`SyncOutcome::Stale`].  A missing clone that cannot be created
/// is always an error: there is no data to fall back on.
pub async fn sync(cfg: &Config, force: bool) -> Result<SyncOutcome> {
    if !cfg.state_sync {
        return Ok(SyncOutcome::Disabled);
    }
    let dir = &cfg.state_root;

    if !dir.join(".git").exists() {
        if dir.exists()
            && dir
                .read_dir()
                .map(|mut d| d.next().is_some())
                .unwrap_or(true)
        {
            return Err(HlError::Config(format!(
                "{} exists but is not a git clone; move it aside or set HL_STATE_REPO",
                dir.display()
            )));
        }
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| HlError::Config(format!("cannot create {}: {e}", parent.display())))?;
        }
        GitRepo::clone_from(&cfg.state_url, &cfg.changelog_branch, dir).await?;
        return Ok(SyncOutcome::Cloned);
    }

    if !force && age(dir).is_some_and(|a| a < SYNC_TTL) {
        return Ok(SyncOutcome::Fresh);
    }

    match GitRepo::new(dir).pull().await {
        Ok(()) => Ok(SyncOutcome::Updated),
        Err(e) if force => Err(*e.error),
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
        c.state_url = origin.display().to_string();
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
        gone.state_url = "unused".into();
        drop(o); // origin disappears
        assert!(matches!(sync(&gone, true).await, Err(HlError::Git(_))));
        std::fs::remove_file(root.join(".git").join("FETCH_HEAD")).ok();
        assert!(matches!(
            sync(&gone, false).await.unwrap(),
            SyncOutcome::Stale { .. }
        ));
    }

    #[tokio::test]
    async fn refuses_a_non_git_directory() {
        let o = origin();
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("stray"), "x").unwrap();
        let c = cfg(o.path(), t.path());
        assert!(matches!(sync(&c, false).await, Err(HlError::Config(_))));
    }
}
