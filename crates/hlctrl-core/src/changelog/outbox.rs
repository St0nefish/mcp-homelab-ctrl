//! The changelog outbox: entries that could not be pushed yet.
//!
//! When the state repo is unreachable, [`super::changelog_add`] cannot land an
//! entry. Dropping it would lose the record of a change that already
//! happened, so the rendered entry is spooled here and [`Outbox::flush`] lands
//! it once the remote answers again.
//!
//! The outbox is a directory of JSON files inside the clone's git directory
//! (`<git-dir>/hlctrl-outbox/`), not commits: a tool commit never moves HEAD
//! (the clone is only ever pulled fast-forward, which a local commit on the
//! checked-out branch would break), and the git directory is never tracked,
//! pulled over or cleaned by a checkout. It survives a restart with the clone.
//!
//! A spooled entry is landed through the same path as a live one
//! ([`super::land_entry`]): built out of tree on the fetched tip, judged by the
//! write guard, pushed, never forced. Its file name is chosen at landing time
//! from the remote listing, so it stays unique. The spool file is removed only
//! after the push; a crash between the two is caught by looking for the
//! entry's own name and blob on the remote before landing it again.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{CHANGES_DIR, MAX_PUSH_RETRIES, PendingEntry, land_entry, slug};
use crate::error::{HlError, Result};
use crate::git::GitRepo;
use crate::types::QueuedEntry;

/// The outbox directory inside the clone's git directory.
const OUTBOX_DIR: &str = "hlctrl-outbox";
/// Where an entry the remote's hook refused is moved: kept for the owner,
/// never retried.
const REJECTED_DIR: &str = "rejected";

/// One flush at a time per process; a second caller waits and then finds the
/// outbox drained.
static FLUSH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A spooled entry as it is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Spooled {
    id: String,
    /// The rendered, validated and markdown-fixed entry (frontmatter and body).
    content: String,
    date: String,
    hms: String,
    slug: String,
    entropy: String,
    summary: String,
    queued_at: String,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    last_error: Option<String>,
}

impl Spooled {
    fn summary_row(&self) -> QueuedEntry {
        QueuedEntry {
            id: self.id.clone(),
            date: self.date.clone(),
            summary: self.summary.clone(),
            queued_at: self.queued_at.clone(),
            attempts: self.attempts,
            last_error: self.last_error.clone(),
        }
    }
}

/// What to spool: the parts [`super::changelog_add`] has already derived.
pub(super) struct NewEntry<'a> {
    pub content: &'a str,
    pub date: &'a str,
    pub hms: &'a str,
    pub slug: &'a str,
    pub entropy: &'a str,
    pub summary: &'a str,
}

/// What one [`Outbox::flush`] did.
#[derive(Debug, Default)]
pub struct FlushReport {
    /// The files (`changes/<name>`) the flush landed, or found already landed.
    pub landed: Vec<String>,
    /// The ids the remote's hook (or the write guard) refused for good; moved
    /// to the `rejected/` directory.
    pub rejected: Vec<String>,
    /// Entries still queued.
    pub remaining: usize,
    /// The failure that stopped the round, when one did (the remote is still
    /// unreachable, or a push failed): the rest wait for the next round.
    pub error: Option<HlError>,
}

/// The outbox of one state clone.
#[derive(Debug, Clone)]
pub struct Outbox {
    dir: PathBuf,
}

impl Outbox {
    /// The outbox of the clone at `clone` (its working directory, or a bare
    /// repository's own directory); `None` when `clone` is not a git
    /// repository. Nothing is created until an entry is queued.
    pub fn for_clone(clone: &Path) -> Option<Self> {
        let dot_git = clone.join(".git");
        let git_dir = if dot_git.is_dir() {
            dot_git
        } else if dot_git.is_file() {
            // A linked worktree or submodule: `.git` is a file `gitdir: <path>`.
            let text = std::fs::read_to_string(&dot_git).ok()?;
            let target = text.trim().strip_prefix("gitdir:")?.trim();
            let target = Path::new(target);
            if target.is_absolute() {
                target.to_path_buf()
            } else {
                clone.join(target)
            }
        } else if clone.join("HEAD").is_file() && clone.join("objects").is_dir() {
            clone.to_path_buf()
        } else {
            return None;
        };
        Some(Self {
            dir: git_dir.join(OUTBOX_DIR),
        })
    }

    /// Spool `entry`, recording `error` (why it could not be pushed) on it.
    /// Written whole to a temporary file and renamed, so a crash leaves
    /// either the whole entry or none. Returns the entry's id.
    pub(super) fn enqueue(&self, entry: &NewEntry<'_>, error: &str) -> Result<String> {
        std::fs::create_dir_all(&self.dir)?;
        let now = jiff::Timestamp::now();
        // Millisecond prefix: ids sort in queueing order.
        let id = format!("{:016}-{}", now.as_millisecond(), entry.entropy);
        let spooled = Spooled {
            id: id.clone(),
            content: entry.content.to_string(),
            date: entry.date.to_string(),
            hms: entry.hms.to_string(),
            slug: entry.slug.to_string(),
            entropy: entry.entropy.to_string(),
            summary: entry.summary.to_string(),
            queued_at: now.to_string(),
            attempts: 1,
            last_error: Some(error.to_string()),
        };
        self.write(&spooled)?;
        Ok(id)
    }

    fn write(&self, spooled: &Spooled) -> Result<()> {
        use std::io::Write;
        let tmp = self.dir.join(format!(".{}.tmp", spooled.id));
        let final_path = self.path_of(&spooled.id);
        let bytes = serde_json::to_vec_pretty(spooled)
            .map_err(|e| HlError::Git(format!("changelog outbox: cannot serialise entry: {e}")))?;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &final_path)?;
        Ok(())
    }

    fn path_of(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Every spooled entry, oldest first. A file that does not parse is
    /// skipped (and warned about), never deleted.
    fn load(&self) -> Vec<Spooled> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out: Vec<Spooled> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension().and_then(|e| e.to_str()) == Some("json")
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
            })
            .filter_map(|p| match std::fs::read(&p) {
                Ok(bytes) => match serde_json::from_slice::<Spooled>(&bytes) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        tracing::warn!(file = %p.display(), "changelog outbox: unreadable entry skipped: {e}");
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!(file = %p.display(), "changelog outbox: cannot read entry: {e}");
                    None
                }
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// The queued entries, oldest first, as `homelab_changelog_list` shows them.
    pub fn queued(&self) -> Vec<QueuedEntry> {
        self.load().iter().map(Spooled::summary_row).collect()
    }

    /// Whether anything is queued.
    pub fn is_empty(&self) -> bool {
        self.load().is_empty()
    }

    /// Land every queued entry on `branch`, oldest first, stopping at the
    /// first failure that is not the entry's own fault (the remote is still
    /// down): the failure is recorded on the entry and in the report, and the
    /// rest wait for the next round. An entry the remote's pre-receive hook or
    /// the write guard refuses is permanent: moved to `rejected/` and the round
    /// goes on.
    pub async fn flush(&self, git: &GitRepo, branch: &str) -> FlushReport {
        self.flush_up_to(git, branch, usize::MAX).await
    }

    /// [`flush`](Self::flush), but looking at no more than `limit` entries
    /// (the rest stay queued and count in `remaining`): the bound a caller
    /// that holds a lock, or is answering a tool call, puts on its share.
    pub async fn flush_up_to(&self, git: &GitRepo, branch: &str, limit: usize) -> FlushReport {
        let _one = FLUSH_LOCK.lock().await;
        let mut report = FlushReport::default();
        let entries = self.load();
        let mut left = entries.len();
        for (n, mut entry) in entries.into_iter().enumerate() {
            if n >= limit {
                break;
            }
            match self.land_one(git, branch, &entry).await {
                Ok(file) => {
                    if let Err(e) = std::fs::remove_file(self.path_of(&entry.id)) {
                        // Landed but not cleared: the next round finds it on the
                        // remote and clears it then.
                        tracing::warn!(id = %entry.id, "changelog outbox: landed entry not cleared: {e}");
                    }
                    left -= 1;
                    report.landed.push(file);
                }
                Err(e @ (HlError::Schema { .. } | HlError::WriteRefused(_))) => {
                    tracing::warn!(id = %entry.id, "changelog outbox: entry refused for good: {e}");
                    entry.attempts += 1;
                    entry.last_error = Some(e.to_string());
                    self.reject(&entry);
                    left -= 1;
                    report.rejected.push(entry.id);
                }
                Err(e) => {
                    tracing::warn!(id = %entry.id, "changelog outbox: push failed, will retry: {e}");
                    entry.attempts += 1;
                    entry.last_error = Some(e.to_string());
                    if let Err(we) = self.write(&entry) {
                        tracing::warn!(id = %entry.id, "changelog outbox: cannot record the failure: {we}");
                    }
                    report.error = Some(e);
                    break;
                }
            }
        }
        report.remaining = left;
        report
    }

    /// Move `entry` (with its error) to `rejected/` and remove its spool file.
    fn reject(&self, entry: &Spooled) {
        let rejected = self.dir.join(REJECTED_DIR);
        let moved = std::fs::create_dir_all(&rejected)
            .map_err(HlError::from)
            .and_then(|()| {
                let bytes = serde_json::to_vec_pretty(entry)
                    .map_err(|e| HlError::Git(format!("changelog outbox: {e}")))?;
                std::fs::write(rejected.join(format!("{}.json", entry.id)), bytes)?;
                Ok(())
            });
        match moved {
            Ok(()) => {
                let _ = std::fs::remove_file(self.path_of(&entry.id));
            }
            Err(e) => {
                // Left where it is: it will be refused again next round.
                tracing::warn!(id = %entry.id, "changelog outbox: cannot move a refused entry: {e}");
            }
        }
    }

    /// Land one spooled entry; returns its `changes/<name>` path. Already on
    /// the remote (same name, same blob) counts as landed.
    async fn land_one(&self, git: &GitRepo, branch: &str, e: &Spooled) -> Result<String> {
        let scratch = tempfile::Builder::new()
            .prefix("hlctrl-outbox-")
            .tempdir()?;
        let body = scratch.path().join("entry.md");
        std::fs::write(&body, &e.content)?;

        git.fetch(branch).await?;
        let blob = git.hash_object(&body).await?;
        let own_name = slug::unique_filename(&e.date, &e.hms, &e.slug, &e.entropy, &HashSet::new());
        let own_path = format!("{CHANGES_DIR}/{own_name}");
        if git
            .blob_id_at(&format!("origin/{branch}"), &own_path)
            .await?
            .as_deref()
            == Some(blob.as_str())
        {
            return Ok(own_path);
        }

        let pending = PendingEntry {
            body: &body,
            date: &e.date,
            hms: &e.hms,
            slug: &e.slug,
            entropy: &e.entropy,
            summary: &e.summary,
        };
        let name = land_entry(git, branch, &pending, MAX_PUSH_RETRIES).await?;
        Ok(format!("{CHANGES_DIR}/{name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_entry<'a>(summary: &'a str, entropy: &'a str) -> NewEntry<'a> {
        NewEntry {
            content: "---\ndate: 2026-12-01\nsummary: x\n---\n",
            date: "2026-12-01",
            hms: "120000",
            slug: "x",
            entropy,
            summary,
        }
    }

    fn fake_clone(tmp: &tempfile::TempDir) -> PathBuf {
        let clone = tmp.path().join("clone");
        std::fs::create_dir_all(clone.join(".git")).unwrap();
        clone
    }

    #[test]
    fn a_directory_that_is_not_a_repository_has_no_outbox() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(Outbox::for_clone(tmp.path()).is_none());
        assert!(Outbox::for_clone(&tmp.path().join("missing")).is_none());
    }

    #[test]
    fn the_outbox_lives_in_the_git_dir_and_a_gitdir_file_is_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let clone = fake_clone(&tmp);
        let ob = Outbox::for_clone(&clone).unwrap();
        assert_eq!(ob.dir, clone.join(".git").join("hlctrl-outbox"));

        let linked = tmp.path().join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        let real = tmp.path().join("real-git-dir");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(linked.join(".git"), format!("gitdir: {}\n", real.display())).unwrap();
        assert_eq!(
            Outbox::for_clone(&linked).unwrap().dir,
            real.join("hlctrl-outbox")
        );
    }

    #[test]
    fn a_queued_entry_is_listed_oldest_first_with_its_error() {
        let tmp = tempfile::tempdir().unwrap();
        let ob = Outbox::for_clone(&fake_clone(&tmp)).unwrap();
        assert!(ob.is_empty());
        assert!(ob.queued().is_empty());

        let a = ob.enqueue(&new_entry("first", "aaaaaa"), "503").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let b = ob
            .enqueue(&new_entry("second", "bbbbbb"), "refused")
            .unwrap();
        assert_ne!(a, b);

        let rows = ob.queued();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].id, a);
        assert_eq!(rows[0].summary, "first");
        assert_eq!(rows[0].attempts, 1);
        assert_eq!(rows[0].last_error.as_deref(), Some("503"));
        assert_eq!(rows[1].id, b);
        assert!(!ob.is_empty());
    }

    #[test]
    fn a_half_written_or_unparsable_file_is_not_a_queued_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let ob = Outbox::for_clone(&fake_clone(&tmp)).unwrap();
        ob.enqueue(&new_entry("real", "cccccc"), "503").unwrap();
        std::fs::write(ob.dir.join(".0001-x.tmp"), "{").unwrap();
        std::fs::write(ob.dir.join("0002-junk.json"), "not json").unwrap();
        let rows = ob.queued();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].summary, "real");
        // The unparsable file is left in place for the owner to look at.
        assert!(ob.dir.join("0002-junk.json").exists());
    }
}
