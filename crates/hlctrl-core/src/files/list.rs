//! Directory enumeration under a service directory.
//!
//! Guard-denied entries are hidden and counted rather than reported, per the
//! per-operation denial semantics in `operation-safety-architecture.md` §8:
//! naming what was hidden leaks it.
//!
//! One `dir.list` lists everything up to `depth` levels below the target
//! directory. The helper never follows or recurses through a symlink, and
//! hides (and counts) what its own policy and floor refuse. Every entry it
//! shows is then re-checked here against the controller's guard and the
//! secret-read floor before it is admitted — the directory itself having
//! cleared them at resolve time is not enough, because a descendant can be
//! blocked independently of its parent.

use hlctrl_priv::proto::fs_ops::{DirList, DirListParams, ListDepth, ListOnly};

use crate::error::Result;
use crate::files::model::{self, FileMeta, ListResult};
use crate::files::target::{self, ResolvedFile};
use crate::fs::guard::Operation;
use crate::ssh::SshRunner;

/// Listing depth when the caller does not name one: immediate children only.
const DEFAULT_DEPTH: u32 = 1;

/// List `resolved`'s directory, `depth` levels deep (default 1, clamped to
/// the helper's `1..=8`). The directory itself is not an entry.
pub async fn list_dir(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    depth: Option<u32>,
) -> Result<ListResult> {
    list_dir_filtered(runner, resolved, depth, &|_, _| true).await
}

/// [`list_dir`], showing only the entries `keep` admits. `keep` is given an
/// entry's absolute path and its path relative to the listed directory; one
/// it refuses is hidden and counted with the entries the guard hid, never
/// named. The caller's own scope (a grant's deny rules) is applied here so
/// that listing a directory above a refused subtree does not show it.
pub async fn list_dir_filtered(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    depth: Option<u32>,
    keep: &(dyn Fn(&str, &str) -> bool + Send + Sync),
) -> Result<ListResult> {
    let depth = depth
        .unwrap_or(DEFAULT_DEPTH)
        .clamp(ListDepth::MIN, ListDepth::MAX);
    let depth = ListDepth::parse(depth).unwrap_or_default();

    let listed = runner
        .priv_client(&resolved.host, &resolved.user)
        .call::<DirList>(&DirListParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
            depth,
            only: ListOnly::Any,
        })
        .await?;

    let mut entries = Vec::new();
    let mut hidden_count = listed.hidden as usize;

    for e in listed.entries {
        // `/` itself (an admin's absolute listing) has no separator to add.
        let path = format!("{}/{}", resolved.path.trim_end_matches('/'), e.rel);
        let hidden = target::check_path(
            resolved.guard(),
            &resolved.project_root,
            resolved.projects_root,
            &path,
            Operation::Enumerate,
            resolved.caller.kind(),
        )
        .is_err();
        if hidden || !keep(&path, &e.rel) {
            hidden_count += 1;
            continue;
        }

        // A redacted file's real length would let a caller test a guessed
        // secret, so the size is withheld and the entry flagged.
        let redacted = crate::fs::path::NormPath::parse(&path)
            .ok()
            .is_some_and(|norm| resolved.guard().redaction_for(&norm).is_some());

        entries.push(FileMeta {
            path,
            kind: e.kind.into(),
            size: (!redacted).then_some(e.size),
            redacted,
            mtime: model::mtime_secs(e.mtime_ns),
            owner: e
                .owner
                .or_else(|| e.uid.map(|u| u.to_string()))
                .unwrap_or_default(),
            group: e
                .group
                .or_else(|| e.gid.map(|g| g.to_string()))
                .unwrap_or_default(),
            mode: e.mode.map(model::mode_string).unwrap_or_default(),
            link_target: e.symlink_target,
        });
    }

    Ok(ListResult {
        node: resolved.node.clone(),
        path: resolved.path.clone(),
        entries,
        hidden_count,
        truncated: listed.truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::model::EntryKind;
    use crate::files::target::{FileSelector, dir_selector};
    use crate::files::testing::{self, APPS, CANNED_ROOT, fixture};
    use hlctrl_priv::proto::Method;
    use hlctrl_priv::proto::fs_ops::{DirEntry, DirListResult};
    use hlctrl_priv::proto::types::Kind;

    fn entry(rel: &str, kind: Kind, size: u64) -> DirEntry {
        DirEntry {
            rel: rel.into(),
            kind,
            size,
            mtime_ns: 1_700_000_000_500_000_000,
            uid: Some(1000),
            gid: Some(998),
            owner: Some("deploy".into()),
            group: None,
            mode: Some(0o644),
            nlink: Some(1),
            symlink_target: (kind == Kind::Symlink).then(|| "compose.yaml".into()),
        }
    }

    /// A canned listing of the service directory, for an admin.
    async fn list_canned(
        entries: Vec<DirEntry>,
        hidden: u32,
        depth: Option<u32>,
    ) -> (ListResult, crate::priv_client::testing::FakeHelper) {
        list_canned_as(crate::caller::CallerRole::Admin, entries, hidden, depth).await
    }

    /// [`list_canned`] for `caller`.
    async fn list_canned_as(
        caller: crate::caller::CallerRole,
        entries: Vec<DirEntry>,
        hidden: u32,
        depth: Option<u32>,
    ) -> (ListResult, crate::priv_client::testing::FakeHelper) {
        let h = testing::canned_helper();
        h.on::<DirList, _>(move |_| {
            Ok(DirListResult {
                entries: entries.clone(),
                hidden,
                truncated: false,
            })
        });
        let mut r = testing::resolve_canned(&h, &dir_selector(None), Operation::Enumerate)
            .await
            .unwrap();
        r.caller = caller;
        (list_dir(&h, &r, depth).await.expect("list"), h)
    }

    #[tokio::test]
    async fn listing_maps_entries_including_a_path_with_a_space() {
        let (result, _) = list_canned(
            vec![
                entry("compose.yaml", Kind::File, 100),
                entry("config dir", Kind::Dir, 4096),
                entry("link", Kind::Symlink, 10),
            ],
            0,
            None,
        )
        .await;
        let dir = format!("{CANNED_ROOT}/myapp");
        assert_eq!(result.node, "box4");
        assert_eq!(result.path, dir);
        assert_eq!(result.hidden_count, 0);
        assert!(!result.truncated);
        let compose = &result.entries[0];
        assert_eq!(compose.path, format!("{dir}/compose.yaml"));
        assert_eq!(compose.kind, EntryKind::File);
        assert_eq!(compose.size, Some(100));
        assert_eq!(compose.mtime, 1_700_000_000);
        assert_eq!(compose.owner, "deploy");
        // A gid with no name reads as the id.
        assert_eq!(compose.group, "998");
        assert_eq!(compose.mode, "0644");
        assert_eq!(compose.link_target, None);
        assert_eq!(result.entries[1].path, format!("{dir}/config dir"));
        assert_eq!(result.entries[1].kind, EntryKind::Dir);
        assert_eq!(result.entries[2].kind, EntryKind::Symlink);
        assert_eq!(
            result.entries[2].link_target.as_deref(),
            Some("compose.yaml")
        );
    }

    /// What the helper hid and what the controller's floor hides are one
    /// count; neither is named. A snapshot entry is hidden from a tenant and
    /// shown to an admin; the secret floors hide from both.
    #[tokio::test]
    async fn hidden_entries_are_counted_never_named() {
        let entries = vec![
            entry("secrets/pg-pass", Kind::File, 1),
            entry(".zfs/snapshot/s1/config.yml", Kind::File, 1),
            entry(".zfs/snapshot/s1/secrets/pg-pass", Kind::File, 1),
            entry("acme.json", Kind::File, 1),
            entry("ok.yaml", Kind::File, 2),
        ];
        let tenant = crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none());
        let (result, _) = list_canned_as(tenant, entries.clone(), 2, None).await;
        assert_eq!(result.hidden_count, 6);
        assert_eq!(result.entries.len(), 1);
        assert!(result.entries[0].path.ends_with("/ok.yaml"));

        let (result, _) = list_canned(entries, 2, None).await;
        assert_eq!(result.hidden_count, 5);
        let paths: Vec<&str> = result.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(
            paths[0].ends_with("/.zfs/snapshot/s1/config.yml"),
            "{paths:?}"
        );
        assert!(paths[1].ends_with("/ok.yaml"), "{paths:?}");
    }

    /// An entry the caller's own filter refuses is hidden and counted with
    /// the guard's, never named; the filter is given the absolute path and the
    /// path relative to the directory.
    #[tokio::test]
    async fn a_caller_filter_hides_and_counts_what_it_refuses() {
        let h = testing::canned_helper();
        h.on::<DirList, _>(|_| {
            Ok(DirListResult {
                entries: vec![
                    entry("conf", Kind::Dir, 4096),
                    entry("conf/a.yml", Kind::File, 5),
                    entry("keep.yaml", Kind::File, 2),
                ],
                hidden: 1,
                truncated: false,
            })
        });
        let r = testing::resolve_canned(&h, &dir_selector(None), Operation::Enumerate)
            .await
            .unwrap();
        let seen = std::sync::Mutex::new(Vec::new());
        let result = list_dir_filtered(&h, &r, Some(2), &|path, rel| {
            seen.lock()
                .unwrap()
                .push((path.to_string(), rel.to_string()));
            !rel.starts_with("conf")
        })
        .await
        .expect("list");
        let paths: Vec<&str> = result.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, [format!("{CANNED_ROOT}/myapp/keep.yaml")]);
        // The helper's one and the filter's two.
        assert_eq!(result.hidden_count, 3);
        assert!(seen.lock().unwrap().contains(&(
            format!("{CANNED_ROOT}/myapp/conf/a.yml"),
            "conf/a.yml".into()
        )));
        // `list_dir` is the same listing with a filter that keeps everything.
        let all = list_dir(&h, &r, Some(2)).await.expect("list");
        assert_eq!(all.entries.len(), 3);
        assert_eq!(all.hidden_count, 1);
    }

    #[tokio::test]
    async fn depth_is_clamped_to_the_helpers_bound() {
        let (_, h) = list_canned(vec![], 0, Some(1000)).await;
        let calls = h.calls_of(Method::DirList);
        assert_eq!(calls[0].params["depth"], 8);
        assert_eq!(calls[0].params["path"]["rel"], "myapp");
        let (_, h) = list_canned(vec![], 0, Some(0)).await;
        assert_eq!(h.calls_of(Method::DirList)[0].params["depth"], 1);
    }

    #[tokio::test]
    async fn redacted_entry_hides_size_and_is_flagged() {
        let h = testing::canned_helper();
        h.with_policy(crate::priv_client::testing::policy(
            &[("apps", CANNED_ROOT, true)],
            hlctrl_priv::policy::schema::FsSection {
                allow_paths: vec![format!("{CANNED_ROOT}/**")],
                redact: vec![hlctrl_priv::policy::schema::RedactRule {
                    path: format!("{CANNED_ROOT}/myapp/app.env"),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ));
        h.on::<DirList, _>(|_| {
            Ok(DirListResult {
                entries: vec![
                    entry("app.env", Kind::File, 1234),
                    entry("ok.yaml", Kind::File, 56),
                ],
                hidden: 0,
                truncated: true,
            })
        });
        let r = testing::resolve_canned(&h, &dir_selector(None), Operation::Enumerate)
            .await
            .unwrap();
        let result = list_dir(&h, &r, None).await.expect("list");
        assert!(result.truncated);
        assert_eq!(result.entries[0].size, None);
        assert!(result.entries[0].redacted);
        assert_eq!(result.entries[1].size, Some(56));
        assert!(!result.entries[1].redacted);
        let json = serde_json::to_value(&result.entries[0]).unwrap();
        assert!(json["size"].is_null());
        assert_eq!(json["redacted"], true);
    }

    /// Against the real op: the directory's entries, the snapshot directory
    /// hidden.
    #[tokio::test]
    async fn a_real_listing_through_the_helper() {
        let Some(fx) = fixture(|t| {
            std::fs::write(t.join(APPS).join("myapp/conf/a.yml"), "a: 1\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let r = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative(".".into()),
            Operation::Enumerate,
        )
        .await
        .unwrap();
        let result = list_dir(&h, &r, Some(2)).await.expect("list");
        let names: Vec<&str> = result
            .entries
            .iter()
            .map(|e| e.path.rsplit_once("/myapp/").unwrap().1)
            .collect();
        assert_eq!(names, ["compose.yaml", "conf", "conf/a.yml"]);
        assert_eq!(result.entries[2].size, Some(5));
    }
}
