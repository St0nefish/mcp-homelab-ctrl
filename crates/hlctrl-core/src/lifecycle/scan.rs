//! What depends on a project: the preflight of a teardown or a rename.
//!
//! Every source is read through the node's helper, admin reads only:
//!
//! - `host_reference`: lines of the node's own configuration naming the
//!   project directory (`host.ref_scan`: systemd units and the scripts they
//!   run, cron, `/usr/local/{bin,sbin}`, `authorized_keys.d`);
//! - `sanoid_section`: the `sanoid.conf` sections at or under the
//!   project's dataset (`sanoid.get`; the ref scan's needles are paths, and
//!   a section names a dataset);
//! - `foreign_attachment`: containers of other projects attached to the
//!   project's networks now (`docker.networks`, `docker.container_labels`),
//!   and those that are not running and need one
//!   ([`super::network_users`]);
//! - `external_network_consumer`: other projects whose raw compose files
//!   join one of its networks as `external` (`compose.config`'s standards
//!   sources, at most four projects at a time);
//! - `bind_into_project`: other projects whose render binds a path under
//!   its directory (`compose.config` render items);
//! - `compose_reference` / `env_reference`: lines of other projects'
//!   compose files and `.env` files naming the project directory at a path
//!   boundary ([`path_spans`]): what a rename's `fix_references` rewrites;
//! - `named_volume`: volumes labelled with the project (`docker.volumes`):
//!   compose `down` keeps them;
//! - `policy_entry`: `fs.allow_paths`, `fs.block_paths`, `allow_datasets`,
//!   `block_datasets` entries naming the directory or the dataset
//!   (`meta.policy_get`): the policy is the config repo's, so these are
//!   always left for the owner.
//!
//! What no helper can see (grants naming the project, `server.yaml`
//! exceptions, kopia policies, app-level allowlists of a pinned address)
//! is reported as not checked.

use std::collections::{BTreeMap, BTreeSet};

use futures::stream::{self, StreamExt};
use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{LabelKeys, WellKnownLabel};
use hlctrl_priv::proto::host_ops::{Needle, NeedlePath, Needles, RefScope, Scopes};
use hlctrl_priv::proto::ops::{MetaPolicyGet, NoParams};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::ProjectName;
use hlctrl_priv::proto::zfs_ops::Dataset;
use hlctrl_priv::yaml::Value as Yaml;

use super::Dependent;
use super::ctx::LifecycleCtx;
use super::network_users::{Need, stopped_users};
use crate::error::{HlError, Result};
use crate::files::validate::RenderCheck;

/// The project a scan is about.
#[derive(Debug, Clone)]
pub struct Subject<'a> {
    pub node: &'a str,
    pub project: &'a ProjectName,
    /// The project directory, absolute.
    pub dir: &'a str,
    /// The project's dataset, when it has one.
    pub dataset: Option<&'a str>,
    /// The docker names of the project's own networks.
    pub networks: &'a [String],
}

/// At most this many projects are rendered at once.
const RENDER_PARALLEL: usize = 4;

/// What the scan could not check, said in the journal's warnings.
pub const NOT_CHECKED: &str = "not checked (no node holds them): grants naming the project, \
     server.yaml standards exceptions, kopia policies on its path, application allowlists of \
     a pinned address";

/// Every dependent of `s`, each with a stable id (`ref-1`, ...).
///
/// # Errors
///
/// A helper read that failed (the ref scan, the network listing, the
/// policy); a project that does not render is skipped, not an error.
pub async fn dependents(ctx: &LifecycleCtx<'_>, s: &Subject<'_>) -> Result<Vec<Dependent>> {
    let client = ctx.client(s.node)?;
    let mut out: Vec<Dependent> = Vec::new();
    let mut push = |kind: &str, where_: String, line: Option<u32>, text: String, fixable: bool| {
        let id = format!("ref-{}", out.len() + 1);
        out.push(Dependent {
            kind: kind.to_string(),
            where_,
            line,
            text,
            id,
            fixable,
        });
    };

    // Host configuration.
    let needles = Needles::new(vec![Needle::Path(NeedlePath::parse(s.dir).map_err(
        |e| HlError::InvalidInput {
            message: e.to_string(),
        },
    )?)])
    .map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let scopes = Scopes::new(vec![
        RefScope::SystemdUnits,
        RefScope::UnitExecTargets,
        RefScope::SystemdNetwork,
        RefScope::Cron,
        RefScope::LocalBin,
        RefScope::SshAuthorizedKeys,
    ])
    .map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let refs = client.host_ref_scan(needles, scopes, &Role::Admin).await?;
    for m in refs.matches {
        let fixable = m.managed.is_none();
        push("host_reference", m.path, Some(m.line), m.text, fixable);
    }

    // sanoid.
    if let Some(ds) = s.dataset {
        for name in sanoid_sections(ctx, s.node, ds).await? {
            push("sanoid_section", "sanoid.conf".into(), None, name, false);
        }
    }

    // Networks: who is attached now.
    if !s.networks.is_empty() {
        let nets = client.docker_networks(&Role::Admin).await?;
        let keys = LabelKeys::new(vec![WellKnownLabel::ComposeProject]).map_err(|e| {
            HlError::InvalidInput {
                message: e.to_string(),
            }
        })?;
        let labels = client
            .docker_container_labels(keys, None, true, &Role::Admin)
            .await?;
        let owner: BTreeMap<String, String> = labels
            .containers
            .into_iter()
            .map(|c| {
                let p = c
                    .values
                    .get(WellKnownLabel::ComposeProject.as_str())
                    .cloned()
                    .unwrap_or_default();
                (c.container, p)
            })
            .collect();
        for n in nets
            .networks
            .iter()
            .filter(|n| s.networks.contains(&n.name))
        {
            for m in &n.members {
                let p = owner.get(&m.container).map_or("", String::as_str);
                if p != s.project.as_str() {
                    push(
                        "foreign_attachment",
                        n.name.clone(),
                        None,
                        format!("container {} (project {})", m.container, nonempty(p)),
                        false,
                    );
                }
            }
        }
        // And who needs one without running, which no member list shows.
        let own: BTreeSet<String> = owner
            .iter()
            .filter(|(_, p)| p.as_str() == s.project.as_str())
            .map(|(c, _)| c.clone())
            .collect();
        let names = s.networks.iter().cloned().collect();
        let stopped = stopped_users(ctx, s.node, s.project, &names, &own).await?;
        for n in s.networks {
            let mut found = |text: String| push("foreign_attachment", n.clone(), None, text, false);
            // One that is neither running nor stopped (paused, restarting) is
            // a member too, and said above.
            let member = |c: &str| {
                nets.networks
                    .iter()
                    .filter(|r| r.name == *n)
                    .any(|r| r.members.iter().any(|m| m.container == c))
            };
            match stopped.of(n) {
                Need::None => {}
                Need::By(by) => {
                    for c in by.into_iter().filter(|c| !member(c)) {
                        let p = owner.get(&c).map_or("", String::as_str);
                        found(format!("stopped container {c} (project {})", nonempty(p)));
                    }
                }
                Need::Unknown(why) => found(format!(
                    "whether a stopped container needs it is not known: {why}"
                )),
            }
        }
    }

    // Volumes compose down keeps.
    for v in client
        .docker_volumes(s.project, &Role::Admin)
        .await?
        .volumes
    {
        push(
            "named_volume",
            v.name,
            None,
            format!("driver {}", v.driver),
            false,
        );
    }

    // Other projects' compose and `.env` files.
    for (kind, where_, line, text) in other_projects(ctx, s).await? {
        let fixable = matches!(kind.as_str(), "compose_reference" | "env_reference");
        push(&kind, where_, line, text, fixable);
    }

    // The node's policy.
    let pol = client.call::<MetaPolicyGet>(&NoParams {}).await?;
    let under = |entry: &str, base: &str| {
        let e = entry.trim_end_matches("/**").trim_end_matches('/');
        e == base || e.starts_with(&format!("{base}/"))
    };
    for (key, entries, base) in [
        ("fs.allow_paths", &pol.fs.allow_paths, Some(s.dir)),
        ("fs.block_paths", &pol.fs.block_paths, Some(s.dir)),
        ("fs.allow_datasets", &pol.fs.allow_datasets, s.dataset),
        ("fs.block_datasets", &pol.fs.block_datasets, s.dataset),
    ] {
        let Some(base) = base else { continue };
        for e in entries.iter().filter(|e| under(e, base)) {
            push(
                "policy_entry",
                format!("nodes/{}/policy.yaml", s.node),
                None,
                format!("{key}: {e}"),
                false,
            );
        }
    }
    Ok(out)
}

fn nonempty(s: &str) -> &str {
    if s.is_empty() { "none" } else { s }
}

/// The `sanoid.conf` sections at or under `dataset` on `node`; none when
/// the node has no sanoid section in its policy or generates the file
/// (NixOS).
///
/// # Errors
///
/// A read that failed for any other reason.
pub async fn sanoid_sections(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    dataset: &str,
) -> Result<Vec<String>> {
    let ds = Dataset::parse(dataset).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let zfs = ctx.zfs(node, "project.scan").await?;
    let got = match zfs.sanoid_get(&ds).await {
        Ok(g) => g,
        Err(HlError::Denied { .. }) => return Ok(Vec::new()),
        Err(HlError::Helper { error, .. })
            if error.kind == hlctrl_priv::proto::ErrorKind::Unavailable =>
        {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };
    let prefix = format!("{dataset}/");
    Ok(got
        .sections
        .into_iter()
        .map(|s| s.name)
        .filter(|n| n == dataset || n.starts_with(&prefix))
        .collect())
}

/// `(kind, file, line, text)` of every other project on the node that
/// joins one of `s`'s networks as external, or binds a path under its
/// directory.
async fn other_projects(
    ctx: &LifecycleCtx<'_>,
    s: &Subject<'_>,
) -> Result<Vec<(String, String, Option<u32>, String)>> {
    let roots =
        crate::discovery::project_roots(ctx.runner.as_ref(), ctx.inv, ctx.cfg, s.node).await?;
    let others: Vec<ProjectName> = roots
        .keys()
        .filter(|p| p.as_str() != s.project.as_str())
        .filter_map(|p| ProjectName::parse(p).ok())
        .collect();
    let nets: BTreeSet<&str> = s.networks.iter().map(String::as_str).collect();
    let dir_prefix = format!("{}/", s.dir);
    let found = render_projects(ctx, s.node, others).await?;
    let mut out = Vec::new();
    for (p, check) in found {
        // A project that does not render is not this scan's to judge.
        let Ok(check) = check else { continue };
        for item in &check.items {
            if let Item::Bind { source, .. } = &item.item
                && (source == s.dir || source.starts_with(&dir_prefix))
            {
                out.push((
                    "bind_into_project".to_string(),
                    format!("project {p}"),
                    None,
                    format!(
                        "service {} binds {source}",
                        item.service.as_deref().unwrap_or("-")
                    ),
                ));
            }
        }
        let Some(src) = &check.standards else {
            continue;
        };
        for f in &src.files {
            for (line, name) in external_joins(&f.text) {
                if nets.contains(name.as_str()) {
                    out.push((
                        "external_network_consumer".to_string(),
                        f.path.clone(),
                        line,
                        format!("project {p} joins {name} as external"),
                    ));
                }
            }
            for (line, text) in text_references(&f.text, s.dir) {
                out.push((
                    "compose_reference".to_string(),
                    f.path.clone(),
                    Some(line),
                    text,
                ));
            }
        }
        let env = format!("{}/.env", src.project_dir);
        if let Some(text) = read_text(ctx, s.node, &env).await {
            for (line, _) in text_references(&text, s.dir) {
                out.push((
                    "env_reference".to_string(),
                    env.clone(),
                    Some(line),
                    env_line_name(&text, line),
                ));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The admin's render of each of `projects` on `node` as it stands, at most
/// [`RENDER_PARALLEL`] at once, in no particular order. One that does not
/// render is its error.
///
/// # Errors
///
/// `unknown_node`.
pub(super) async fn render_projects(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    projects: Vec<ProjectName>,
) -> Result<Vec<(ProjectName, Result<RenderCheck>)>> {
    let host = &ctx.entry(node)?.ssh_host;
    let user = &ctx.cfg.deploy_user;
    Ok(stream::iter(projects)
        .map(|p| async move {
            let check = crate::files::validate::dry_run(
                ctx.runner.as_ref(),
                host,
                user,
                &p,
                Role::Admin,
                None,
            )
            .await;
            (p, check)
        })
        .buffer_unordered(RENDER_PARALLEL)
        .collect::<Vec<_>>()
        .await)
}

/// The byte offsets in `text` where `path` occurs as a whole path: not
/// inside a longer name (`/srv/media` is not in `/srv/media-tools` or
/// `/x/srv/media`), and followed by nothing, a `/`, or a byte that cannot
/// be part of a file name's spelling here (quote, space, `:`, `}`, ...).
pub fn path_spans(text: &str, path: &str) -> Vec<usize> {
    let name = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-');
    text.match_indices(path)
        .map(|(i, _)| i)
        .filter(|&i| {
            let before = text[..i].chars().next_back();
            let after = text[i + path.len()..].chars().next();
            before.is_none_or(|c| !name(c) && c != '/') && after.is_none_or(|c| !name(c))
        })
        .collect()
}

/// `(line, text)` of every line of `text` that names `dir` ([`path_spans`]),
/// lines numbered from 1.
pub fn text_references(text: &str, dir: &str) -> Vec<(u32, String)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !path_spans(l, dir).is_empty())
        .filter_map(|(i, l)| Some((u32::try_from(i + 1).ok()?, l.to_string())))
        .collect()
}

/// `text` with every whole-path occurrence of `old` ([`path_spans`])
/// replaced by `new`, and how many there were.
pub fn replace_path(text: &str, old: &str, new: &str) -> (String, usize) {
    let spans = path_spans(text, old);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for &i in &spans {
        out.push_str(&text[at..i]);
        out.push_str(new);
        at = i + old.len();
    }
    out.push_str(&text[at..]);
    (out, spans.len())
}

/// What an `.env` line is shown as: its key only, never its value.
pub fn env_line_name(text: &str, line: u32) -> String {
    let l = text
        .lines()
        .nth(line.saturating_sub(1) as usize)
        .unwrap_or_default();
    let key = l.split('=').next().unwrap_or_default().trim();
    format!("{key}=… (names the old path)")
}

/// The file at `path` (absolute) as the admin reads it for a write, `None`
/// when it is absent, outside every root or unreadable.
pub async fn read_text(ctx: &LifecycleCtx<'_>, node: &str, path: &str) -> Option<String> {
    let policy = ctx.client(node).ok()?.policy().await.ok()?;
    let pref = policy.path_ref_str(path).ok()?;
    let resolved = crate::files::target::resolve_root_file(
        ctx.runner.as_ref(),
        ctx.inv,
        ctx.cfg,
        crate::caller::CallerRole::Admin,
        node,
        &pref.root,
        &crate::files::target::FileSelector::Relative(pref.rel.to_string()),
        crate::fs::guard::Operation::Read,
    )
    .await
    .ok()?;
    if !resolved.exists {
        return None;
    }
    crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
        .await
        .ok()
        .map(|r| r.content)
}

/// `(project, file, line)` of every project on `node` but `exclude` whose
/// raw compose files join one of `networks` as external.
///
/// # Errors
///
/// As [`dependents`]'s project listing.
pub async fn external_consumers(
    ctx: &LifecycleCtx<'_>,
    node: &str,
    exclude: &[ProjectName],
    networks: &[String],
) -> Result<Vec<(ProjectName, String, Option<u32>)>> {
    let roots =
        crate::discovery::project_roots(ctx.runner.as_ref(), ctx.inv, ctx.cfg, node).await?;
    let others: Vec<ProjectName> = roots
        .keys()
        .filter_map(|p| ProjectName::parse(p).ok())
        .filter(|p| !exclude.contains(p))
        .collect();
    let found = render_projects(ctx, node, others).await?;
    let mut out = Vec::new();
    for (p, check) in found {
        let Some(src) = check.ok().and_then(|c| c.standards) else {
            continue;
        };
        for f in &src.files {
            for (line, name) in external_joins(&f.text) {
                if networks.contains(&name) {
                    out.push((p.clone(), f.path.clone(), line));
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The networks a compose file declares `external` (by `name:`, else by
/// key), each with the line of its key when it can be placed.
pub fn external_joins(text: &str) -> Vec<(Option<u32>, String)> {
    let Ok(doc) = hlctrl_priv::yaml::value(text) else {
        return Vec::new();
    };
    let Some(nets) = doc.get("networks").and_then(Yaml::as_mapping) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in nets {
        let Some(key) = k.as_str() else { continue };
        if v.get("external").and_then(Yaml::as_bool) != Some(true) {
            continue;
        }
        let name = v
            .get("name")
            .and_then(Yaml::as_str)
            .unwrap_or(key)
            .to_string();
        let line = text
            .lines()
            .position(|l| l.trim_start().starts_with(&format!("{key}:")))
            .and_then(|i| u32::try_from(i + 1).ok());
        out.push((line, name));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_matches_only_as_a_whole_path() {
        let dir = "/srv/apps/media";
        for (text, hits) in [
            ("- /srv/apps/media/data:/data", 1),
            ("- /srv/apps/media:/m", 1),
            ("X=\"/srv/apps/media\"", 1),
            ("/srv/apps/media", 1),
            ("- /srv/apps/media-tools:/t", 0),
            ("- /x/srv/apps/media:/m", 0),
            ("/srv/apps/mediaX /srv/apps/media/a", 1),
        ] {
            assert_eq!(path_spans(text, dir).len(), hits, "{text}");
        }
        assert_eq!(
            replace_path(
                "a /srv/apps/media/x /srv/apps/media-y",
                dir,
                "/srv/apps/films"
            ),
            ("a /srv/apps/films/x /srv/apps/media-y".to_string(), 1)
        );
        assert_eq!(
            text_references("x: 1\n  - /srv/apps/media:/m\n", dir),
            vec![(2, "  - /srv/apps/media:/m".to_string())]
        );
        assert_eq!(
            env_line_name("A=1\nDATA=/srv/apps/media/d\n", 2),
            "DATA=… (names the old path)"
        );
    }

    #[test]
    fn external_joins_name_the_docker_network_and_its_line() {
        let text = "services: {}\nnetworks:\n  rp:\n    name: net-rp-foo\n    external: true\n  net-foo:\n    external: true\n  own:\n    name: net-own\n";
        assert_eq!(
            external_joins(text),
            vec![
                (Some(3), "net-rp-foo".to_string()),
                (Some(6), "net-foo".to_string())
            ]
        );
        assert!(external_joins("[").is_empty());
    }

    // ── YAML characterization of external_joins ──────────────────────────────

    #[test]
    fn external_joins_of_empty_or_unusable_input_is_empty() {
        for text in [
            "",
            "---\n",
            "# c\n",
            "networks:\n",
            "networks: ~\n",
            "networks: []\n",
            "networks: x\n",
            "- a\n- b\n",
            "just text\n",
            "networks:\n  a: ~\n  b:\n",
        ] {
            assert!(external_joins(text).is_empty(), "{text:?}");
        }
    }

    #[test]
    fn external_must_be_the_boolean_true() {
        let text = "networks:\n  a:\n    external: true\n  b:\n    external: 'true'\n  c:\n    external: yes\n  d:\n    external: 1\n  e:\n    external: false\n  f:\n    external:\n  g:\n    external: {name: x}\n";
        // characterized: `yes`, `1` and quoted `true` are not booleans.
        assert_eq!(external_joins(text), vec![(Some(2), "a".to_string())]);
    }

    #[test]
    fn a_non_string_name_falls_back_to_the_key() {
        let text = "networks:\n  a:\n    external: true\n    name: 5\n  b:\n    external: true\n    name: [x]\n  c:\n    external: true\n    name: null\n";
        assert_eq!(
            external_joins(text),
            vec![
                (Some(2), "a".to_string()),
                (Some(5), "b".to_string()),
                (Some(8), "c".to_string())
            ]
        );
    }

    #[test]
    fn non_string_network_keys_are_skipped() {
        let text = "networks:\n  1:\n    external: true\n  true:\n    external: true\n  ~:\n    external: true\n  ok:\n    external: true\n";
        assert_eq!(external_joins(text), vec![(Some(8), "ok".to_string())]);
    }

    #[test]
    fn a_merge_key_is_not_applied_so_a_merged_external_is_missed() {
        // characterized: `<<` is an ordinary key to the reader.
        let text = "x-ext: &e\n  external: true\nnetworks:\n  a:\n    <<: *e\n  b:\n    <<: *e\n    external: true\n";
        assert_eq!(external_joins(text), vec![(Some(6), "b".to_string())]);
    }

    #[test]
    fn an_aliased_network_is_read_whole() {
        let text = "x: &e\n  external: true\n  name: net-x\nnetworks:\n  a: *e\n";
        assert_eq!(external_joins(text), vec![(Some(5), "net-x".to_string())]);
    }

    #[test]
    fn a_tagged_network_value_is_read_through_its_tag() {
        // characterized: `get` and `as_bool` look through a custom tag (unlike a
        // direct match on the value kind), so a tagged mapping or flag is still seen.
        let text =
            "networks:\n  a: !custom\n    external: true\n  b:\n    external: !custom true\n";
        assert_eq!(
            external_joins(text),
            vec![(Some(2), "a".to_string()), (Some(4), "b".to_string())]
        );
    }

    #[test]
    fn a_duplicate_key_or_second_document_is_unusable() {
        assert!(
            external_joins("networks:\n  a:\n    external: true\n  a:\n    external: true\n")
                .is_empty()
        );
        assert!(external_joins("networks:\n  a:\n    external: true\n---\nx: 1\n").is_empty());
    }

    #[test]
    fn the_line_is_the_first_line_starting_with_the_key() {
        // characterized: placement is textual (`<key>:` after the indent), so a
        // flow-style declaration is still placed.
        let text = "networks: {a: {external: true}}\n";
        assert_eq!(external_joins(text), vec![(None, "a".to_string())]);
        let text = "networks:\n  a:\n    external: true\n    name: a\n";
        assert_eq!(external_joins(text), vec![(Some(2), "a".to_string())]);
    }
}

#[cfg(test)]
mod scan_tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use hlctrl_priv::baseline::item::Item;
    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::docker_ops::{
        ComposeDiscover, ConfigReport, DiscoverResult, DiscoveredProject, DockerPs, ItemStatus,
        NetworkMember, NetworkRow, ProjectSource, RenderItem, StandardsFile, StandardsSources,
    };
    use hlctrl_priv::proto::host_ops::{Managed, RefMatch, RefScanResult};
    use hlctrl_priv::proto::sanoid_ops::{SanoidGet, SanoidGetResult};
    use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};

    use super::*;
    use crate::lifecycle::testing::Parts;
    use crate::priv_client::testing::{FakeHelper, policy};

    fn helper() -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("apps", "/srv", true)],
            FsSection {
                allow_paths: vec!["/srv/**".into(), "/srv/foo/data/**".into()],
                allow_datasets: vec!["tank/apps/foo".into()],
                ..Default::default()
            },
        ));
        h.with_ref_scan(RefScanResult {
            matches: vec![
                RefMatch {
                    scope: RefScope::SystemdUnits,
                    path: "/etc/systemd/system/drip.service".into(),
                    line: 3,
                    text: "ExecStart=/srv/foo/run".into(),
                    needles: vec![0],
                    managed: None,
                },
                RefMatch {
                    scope: RefScope::SystemdUnits,
                    path: "/etc/systemd/system/nix.service".into(),
                    line: 1,
                    text: "/srv/foo".into(),
                    needles: vec![0],
                    managed: Some(Managed::Nix),
                },
            ],
            ..RefScanResult::default()
        });
        h.on::<SanoidGet, _>(|_| {
            Ok(
                serde_json::from_value::<SanoidGetResult>(serde_json::json!({
                    "sha256": "0".repeat(64),
                    "sections": [
                        {"name": "tank/apps/foo", "keys": []},
                        {"name": "tank/apps/foobar", "keys": []},
                    ],
                    "templates": [],
                }))
                .unwrap(),
            )
        });
        h.with_networks(vec![NetworkRow {
            name: "net-foo".into(),
            members: vec![
                NetworkMember {
                    container: "foo-app-1".into(),
                    ipv4: None,
                },
                NetworkMember {
                    container: "bar-app-1".into(),
                    ipv4: None,
                },
            ],
            ..NetworkRow::default()
        }]);
        let label = |p: &str| BTreeMap::from([(WellKnownLabel::ComposeProject, p.to_string())]);
        h.with_container_labels(vec![
            ("foo-app-1".into(), label("foo")),
            ("bar-app-1".into(), label("bar")),
        ]);
        h.on::<DockerPs, _>(|_| Ok(Vec::new()));
        h.with_volumes(&[("foo", "foo_db")]);
        h.on::<ComposeDiscover, _>(|_| {
            let proj = |n: &str| DiscoveredProject {
                project: ProjectName::parse(n).unwrap(),
                root: RootName::parse("apps").unwrap(),
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse(n).unwrap(),
                },
                files: vec![RelPath::parse("compose.yaml").unwrap()],
                from: ProjectSource::Probe,
            };
            Ok(DiscoverResult {
                projects: vec![proj("foo"), proj("bar")],
                skipped: vec![],
            })
        });
        h.with_config_report(ConfigReport {
            ok: true,
            items: vec![RenderItem {
                service: Some("app".into()),
                item: Item::Bind {
                    source: "/srv/foo/data".into(),
                    rw: false,
                },
                elevated: false,
                rule: "bind:outside_project".into(),
                status: ItemStatus::New,
            }],
            standards: Some(StandardsSources {
                project_dir: "/srv/bar".into(),
                files: vec![StandardsFile {
                    path: "/srv/bar/compose.yaml".into(),
                    text: "services: {}\nnetworks:\n  net-foo:\n    external: true\n".into(),
                    ..StandardsFile::default()
                }],
                render: serde_json::Value::Null,
                omitted: vec![],
                networks: Default::default(),
                image_healthchecks: Default::default(),
                image_tools: Default::default(),
            }),
            ..ConfigReport::default()
        });
        h
    }

    #[tokio::test]
    async fn dependents_come_from_every_source() {
        let parts = Parts::new(helper());
        let ctx = parts.ctx();
        let foo = ProjectName::parse("foo").unwrap();
        let nets = vec!["net-foo".to_string()];
        let deps = dependents(
            &ctx,
            &Subject {
                node: "box4",
                project: &foo,
                dir: "/srv/foo",
                dataset: Some("tank/apps/foo"),
                networks: &nets,
            },
        )
        .await
        .unwrap();
        let kinds: Vec<(&str, &str, bool)> = deps
            .iter()
            .map(|d| (d.kind.as_str(), d.text.as_str(), d.fixable))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("host_reference", "ExecStart=/srv/foo/run", true),
                ("host_reference", "/srv/foo", false),
                ("sanoid_section", "tank/apps/foo", false),
                (
                    "foreign_attachment",
                    "container bar-app-1 (project bar)",
                    false
                ),
                ("named_volume", "driver local", false),
                (
                    "bind_into_project",
                    "service app binds /srv/foo/data",
                    false
                ),
                (
                    "external_network_consumer",
                    "project bar joins net-foo as external",
                    false
                ),
                ("policy_entry", "fs.allow_paths: /srv/foo/data/**", false),
                ("policy_entry", "fs.allow_datasets: tank/apps/foo", false),
            ]
        );
        assert_eq!(deps[0].id, "ref-1");
        assert_eq!(deps[6].line, Some(3));
    }
}
