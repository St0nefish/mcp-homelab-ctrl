//! A node's policy as its helper reports it (`meta.policy_get`, §5.5 of
//! `docs/decisions/node-privileged-helper.md`).
//!
//! The policy lives on the node (`/etc/hlctrl/policy.yaml`); `nodes.yaml` no
//! longer carries `fs_rules`. The controller fetches the policy once per
//! pooled session ([`crate::priv_client::PrivClient::policy`]), re-validates
//! it with the helper's own validator ([`Policy::from_file`]), and builds
//! from it:
//!
//! - the controller's [`PathGuard`] — early errors only: the helper is
//!   authoritative and re-checks every path itself;
//! - the redaction rules (`fs.redact`), which only the controller evaluates;
//! - the mapping from an absolute path to a [`PathRef`] (`root` + `rel`),
//!   which is how every path reaches the helper.
//!
//! The policy carries only the node's facts and the floor every caller
//! shares (roots, `fs`, the pull budget). What a tenant may use outside its
//! project is its grant's allowance, which the server holds; an admin needs
//! no node-policy entry. So nothing here judges compose content, and no
//! compose section can fail a node's calls.

use std::collections::BTreeMap;

use hlctrl_priv::policy::schema::FsSection;
use hlctrl_priv::policy::{Policy, Root};
use hlctrl_priv::proto::ops::PolicyGetResult;
use hlctrl_priv::proto::types::{PathRef, RelPath, RootName};

use crate::error::{HlError, Result};
use crate::files::redact::RedactSpec;
use crate::fs::guard::{Namespace, PathGuard, PatternError};
use crate::fs::path::NormPath;

/// Where the node policy lives on a node by default (a node's helper may read
/// it from elsewhere via `HLCTRL_POLICY_PATH`); named in errors that tell an
/// operator where a setting moved to.
pub const NODE_POLICY_PATH: &str = "/etc/hlctrl/policy.yaml";

/// One node's validated policy and what the controller derives from it.
#[derive(Debug, Clone)]
pub struct NodePolicy {
    node: String,
    digest: String,
    policy: Policy,
    guard: PathGuard,
}

impl NodePolicy {
    /// Validate `meta.policy_get`'s result and derive the guard from it.
    ///
    /// # Errors
    ///
    /// [`HlError::NodePolicy`] when the node's policy does not pass the
    /// helper's own validation (a helper and a controller of different
    /// versions can disagree), and [`HlError::Config`] when a redact rule's
    /// globs do not compile (`fs.redact` globs are the controller's to
    /// validate, §5.2).
    pub fn from_result(node: &str, result: PolicyGetResult) -> Result<Self> {
        let digest = result.digest.clone();
        let policy = Policy::from_file(result.to_file()).map_err(|source| HlError::NodePolicy {
            node: node.to_string(),
            source: Box::new(source),
        })?;
        let guard = build_guard(&policy.file().fs)?;
        Ok(Self {
            node: node.to_string(),
            digest,
            policy,
            guard,
        })
    }

    /// The node this policy came from.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// `sha256:<hex>` of the policy file's bytes.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The validated policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The controller's guard over the policy's `fs` table.
    pub fn guard(&self) -> &PathGuard {
        &self.guard
    }

    /// The policy's roots.
    pub fn roots(&self) -> &BTreeMap<RootName, Root> {
        self.policy.roots()
    }

    /// The [`PathRef`] for an absolute path: the root it lies strictly
    /// beneath, and the rest. Roots never overlap (§5.4), so at most one
    /// matches.
    ///
    /// # Errors
    ///
    /// [`HlError::Denied`] when the path is a root itself or lies under none:
    /// the helper can reach nothing there.
    pub fn path_ref(&self, path: &NormPath) -> Result<PathRef> {
        for (name, root) in self.roots() {
            let base = root.path.components();
            let comps = path.components();
            if comps.len() > base.len() && comps[..base.len()] == *base {
                let rel = comps[base.len()..].join("/");
                let rel = RelPath::parse(&rel).map_err(|e| HlError::InvalidInput {
                    message: format!("{path}: {e}"),
                })?;
                return Ok(PathRef {
                    root: name.clone(),
                    rel,
                });
            }
        }
        Err(HlError::Denied {
            data: Default::default(),
            message: format!(
                "{path} lies beneath no root of node {}'s policy ({NODE_POLICY_PATH})",
                self.node
            ),
        })
    }

    /// [`path_ref`](Self::path_ref) for a read-only op, which may also name a
    /// root itself: that is `rel: "."` (`RelPath::ROOT`), which the helper
    /// accepts for reads and refuses (`denied`, `root_itself`) for every
    /// mutation.
    ///
    /// # Errors
    ///
    /// As [`path_ref`](Self::path_ref), but not for a root itself.
    pub fn path_ref_for_read(&self, path: &NormPath) -> Result<PathRef> {
        if let Some((name, _)) = self
            .roots()
            .iter()
            .find(|(_, root)| root.path.components() == path.components())
        {
            return Ok(PathRef {
                root: name.clone(),
                rel: RelPath::root(),
            });
        }
        self.path_ref(path)
    }

    /// [`path_ref`](Self::path_ref) for a path given as text.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a path that does not parse, otherwise as
    /// [`path_ref`](Self::path_ref).
    pub fn path_ref_str(&self, path: &str) -> Result<PathRef> {
        let norm = NormPath::parse(path).map_err(|e| HlError::InvalidInput {
            message: format!("invalid path {path}: {e}"),
        })?;
        self.path_ref(&norm)
    }

    /// The absolute path a [`PathRef`] names on the node, or `None` when its
    /// root is not in this policy.
    pub fn abs_path(&self, r: &PathRef) -> Option<String> {
        let root = self.policy.root(&r.root)?;
        Some(format!("{}/{}", root.path, r.rel))
    }
}

/// Compile an `fs` table into the controller's [`PathGuard`]: the path and
/// dataset allow/block entries, and the redact rules.
///
/// # Errors
///
/// [`HlError::Config`] when an entry is not a valid pattern for its
/// namespace, or a redact rule's globs do not compile. A malformed entry
/// fails the build rather than being dropped: a dropped block entry would
/// fail open.
pub fn build_guard(fs: &FsSection) -> Result<PathGuard> {
    let bad = |e: PatternError| HlError::Config(format!("fs: {e}"));
    let mut builder = PathGuard::builder()
        .allow_all(Namespace::Dataset, &fs.allow_datasets)
        .map_err(bad)?
        .block_all(Namespace::Dataset, &fs.block_datasets)
        .map_err(bad)?
        .allow_all(Namespace::Path, &fs.allow_paths)
        .map_err(bad)?
        .block_all(Namespace::Path, &fs.block_paths)
        .map_err(bad)?;
    for rule in &fs.redact {
        let spec = RedactSpec::from_rule(rule)
            .map_err(|e| HlError::Config(format!("fs.redact rule {:?}: {e}", rule.path)))?;
        builder = builder.redact(&rule.path, spec).map_err(bad)?;
    }
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_priv::policy::schema::RootEntry;

    fn result(roots: &[(&str, &str, bool)], fs: FsSection) -> PolicyGetResult {
        PolicyGetResult {
            digest: "sha256:00".into(),
            peer_uid: 991,
            roots: roots
                .iter()
                .map(|(n, p, projects)| {
                    (
                        RootName::parse(n).unwrap(),
                        RootEntry {
                            path: (*p).to_string(),
                            projects: *projects,
                        },
                    )
                })
                .collect(),
            fs,
            compose: Default::default(),
        }
    }

    #[test]
    fn path_ref_finds_the_root_component_wise() {
        let p = NodePolicy::from_result(
            "n",
            result(
                &[
                    ("docker", "/pool1/docker", true),
                    ("data", "/pool3/data", false),
                ],
                FsSection::default(),
            ),
        )
        .unwrap();
        let r = p.path_ref_str("/pool1/docker/web/compose.yml").unwrap();
        assert_eq!(r.root.as_str(), "docker");
        assert_eq!(r.rel.as_str(), "web/compose.yml");
        assert_eq!(
            p.abs_path(&r).as_deref(),
            Some("/pool1/docker/web/compose.yml")
        );
        // A sibling sharing a string prefix is not beneath the root.
        assert!(matches!(
            p.path_ref_str("/pool1/docker-old/x"),
            Err(HlError::Denied { .. })
        ));
        // The root itself has no rel for a mutation; a read names it `.`.
        assert!(matches!(
            p.path_ref_str("/pool1/docker"),
            Err(HlError::Denied { .. })
        ));
        let root = NormPath::parse("/pool1/docker").unwrap();
        let r = p.path_ref_for_read(&root).unwrap();
        assert_eq!((r.root.as_str(), r.rel.as_str()), ("docker", "."));
        assert!(r.rel.is_root());
        let below = NormPath::parse("/pool1/docker/web").unwrap();
        assert_eq!(p.path_ref_for_read(&below).unwrap().rel.as_str(), "web");
        assert!(matches!(
            p.path_ref_for_read(&NormPath::parse("/pool1").unwrap()),
            Err(HlError::Denied { .. })
        ));
    }

    #[test]
    fn an_invalid_policy_keeps_its_typed_error() {
        let mut r = result(&[("etc", "/etc", false)], FsSection::default());
        r.peer_uid = 5;
        match NodePolicy::from_result("n", r) {
            Err(HlError::NodePolicy { node, source }) => {
                assert_eq!(node, "n");
                assert!(matches!(
                    *source,
                    hlctrl_priv::policy::PolicyError::RootForbidden { .. }
                ));
            }
            other => panic!("expected NodePolicy, got {other:?}"),
        }
    }

    #[test]
    fn invalid_redact_rules_fail_the_guard_build() {
        use crate::inventory::{InlineSecrets, RedactRule};
        let base = || RedactRule {
            path: "/x/y".into(),
            mask_keys: vec![],
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: InlineSecrets::Allow,
        };
        let build = |r: RedactRule| {
            build_guard(&FsSection {
                redact: vec![r],
                ..Default::default()
            })
        };
        assert!(build(base()).is_ok());
        for bad in [
            RedactRule {
                mask_keys: vec!["".into()],
                ..base()
            },
            RedactRule {
                unmask_keys: vec!["".into()],
                ..base()
            },
            RedactRule {
                mask_paths: vec!["a..b".into()],
                ..base()
            },
            RedactRule {
                unmask_paths: vec!["a..b".into()],
                ..base()
            },
            RedactRule {
                path: "relative/path".into(),
                ..base()
            },
        ] {
            let err = build(bad.clone()).expect_err(&format!("{bad:?} must fail"));
            assert!(matches!(err, HlError::Config(_)), "{err:?}");
        }
    }

    /// A malformed entry fails the build rather than being dropped.
    #[test]
    fn a_malformed_entry_fails_the_guard_build() {
        let err = build_guard(&FsSection {
            allow_datasets: vec!["/pool1/absolute-is-a-path-not-a-dataset".to_string()],
            ..Default::default()
        })
        .expect_err("must not compile");
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
    }

    /// An in-component glob is a block-only feature: it builds and blocks in
    /// `block_paths`, and fails the build in `allow_paths`.
    #[test]
    fn an_in_component_glob_builds_as_a_block_and_fails_as_an_allow() {
        use crate::fs::guard::{Operation, Target};
        let guard = build_guard(&FsSection {
            allow_paths: vec!["/srv".to_string()],
            block_paths: vec!["/**/*.env".to_string()],
            ..Default::default()
        })
        .expect("a block glob must compile");
        let target = NormPath::parse("/srv/app/db.env").unwrap();
        assert!(
            !guard
                .evaluate(Target::Path(&target), Operation::Mutate)
                .is_allowed()
        );
        build_guard(&FsSection {
            allow_paths: vec!["/**/*.env".to_string()],
            ..Default::default()
        })
        .expect_err("an allow glob must not compile");
    }

    #[test]
    fn dataset_rules_build_the_guard_they_describe() {
        use crate::fs::guard::{Operation, Target};
        use crate::fs::path::DatasetName;
        let guard = build_guard(&FsSection {
            allow_datasets: vec!["pool1/docker/data".into()],
            block_datasets: vec!["pool1/docker/data/hl-ctrl".into()],
            ..Default::default()
        })
        .unwrap();
        let allowed = DatasetName::parse("pool1/docker/data/media/movies").unwrap();
        let blocked = DatasetName::parse("pool1/docker/data/hl-ctrl/db").unwrap();
        let elsewhere = DatasetName::parse("pool1/other").unwrap();
        assert!(
            guard
                .evaluate(Target::Dataset(&allowed), Operation::Destroy)
                .is_allowed()
        );
        assert!(
            !guard
                .evaluate(Target::Dataset(&blocked), Operation::Destroy)
                .is_allowed()
        );
        assert!(
            !guard
                .evaluate(Target::Dataset(&elsewhere), Operation::Destroy)
                .is_allowed()
        );
    }

    #[test]
    fn the_guard_comes_from_the_fs_table() {
        use crate::fs::guard::{Decision, Operation, Target};
        let p = NodePolicy::from_result(
            "n",
            result(
                &[("docker", "/pool1/docker", true)],
                FsSection {
                    allow_paths: vec!["/pool1/docker/**".into()],
                    block_paths: vec!["/pool1/docker/hl-ctrl/**".into()],
                    ..FsSection::default()
                },
            ),
        )
        .unwrap();
        let ok = NormPath::parse("/pool1/docker/web/a").unwrap();
        let blocked = NormPath::parse("/pool1/docker/hl-ctrl/a").unwrap();
        assert_eq!(
            p.guard().evaluate(Target::Path(&ok), Operation::Mutate),
            Decision::Allow
        );
        assert!(matches!(
            p.guard().evaluate(Target::Path(&blocked), Operation::Read),
            Decision::Deny(_)
        ));
    }
}
