//! The `file_rules` section of `server.yaml`: files that must have a given
//! owner, group or mode wherever they sit.
//!
//! ```yaml
//! file_rules:
//!   - match: "/**/.kbackup.toml"   # absolute path pattern
//!     nodes: [charlie]               # optional; default every node
//!     owner: root                  # name or numeric id; each of the three optional
//!     group: root
//!     mode: "0644"
//!     enforce: true                # false: drift reporting only
//! ```
//!
//! `match` is a [`hlctrl_priv::guard::Pattern`] in the block grammar: whole
//! components, `**` for any number of them, and `*` or `?` inside a component
//! (`/**/*.env`). Matching is case-sensitive. The first rule that names the
//! node and matches the path decides.
//!
//! An `enforce: true` rule governs the file tools. A new file takes the rule's
//! values in place of its parent directory's. An edit of an existing file is
//! corrected to them after the write. `enforce: false` changes nothing on
//! write: the rule only shows in the `file_rules` drift check.
//!
//! **Who is refused.** The admin never is. An explicit owner, group or mode
//! that differs from an enforcing rule wins, and the response says so
//! ([`RuleNotice`]). A tenant's conflicting explicit value is refused
//! ([`RULE_ID`]); one equal to the rule, or none, is fine. Values are compared
//! as written: the account `root` and the id `0` differ. The rule's own
//! values need no `file.attrs` grant: the owner set them, not the tenant.
//! Only content writes are held to a rule; `file.attrs` is not.
//!
//! The section is validated whole when the file is loaded: an unknown key, a
//! pattern that does not parse, a rule that sets none of owner, group and
//! mode, or an invalid value refuses the file. No section is no rules.

use std::collections::BTreeSet;

use hlctrl_priv::guard::{CaseFold, Namespace, Pattern, Target};
use hlctrl_priv::path::NormPath;
use serde::{Deserialize, Serialize};

use crate::caller::CallerRole;
use crate::error::HlError;
use crate::files::attrs::{AttrName, AttrRequest};
use crate::standards::config::SectionError;

/// The key of the section in `server.yaml`.
pub const SECTION_KEY: &str = "file_rules";

/// The refusal rule id of a tenant's value that conflicts with an enforcing
/// rule.
pub const RULE_ID: &str = "file_rule";

/// One rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRule {
    /// The pattern as written, for messages and the drift report.
    pub source: String,
    pattern: Pattern,
    /// `None`: every node.
    nodes: Option<BTreeSet<String>>,
    /// What the rule requires.
    pub attrs: AttrRequest,
    /// Whether a write applies the rule (`false`: drift reporting only).
    pub enforce: bool,
}

impl FileRule {
    /// Whether this rule covers `path` on `node`.
    pub fn covers(&self, node: &str, path: &NormPath) -> bool {
        self.nodes.as_ref().is_none_or(|n| n.contains(node))
            && self
                .pattern
                .matches(Target::Path(path), CaseFold::Sensitive)
    }

    /// The nodes the rule names; `None` for every node.
    pub fn nodes(&self) -> Option<&BTreeSet<String>> {
        self.nodes.as_ref()
    }
}

/// What a write did with the rule that covered it, when the caller's explicit
/// value won.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleNotice {
    /// The rule's pattern.
    pub rule: String,
    /// The attributes whose explicit value differs from the rule's.
    pub attrs: Vec<AttrName>,
    pub message: String,
}

/// The attributes a write sends once the rules are applied.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Applied {
    pub request: AttrRequest,
    pub notices: Vec<RuleNotice>,
}

/// The validated section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileRules {
    rules: Vec<FileRule>,
}

impl FileRules {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[FileRule] {
        &self.rules
    }

    /// The first rule covering `path` on `node`. A path that is not a valid
    /// absolute path is covered by none.
    pub fn matching(&self, node: &str, path: &str) -> Option<&FileRule> {
        let path = NormPath::parse(path).ok()?;
        self.rules.iter().find(|r| r.covers(node, &path))
    }

    /// The attributes to send for a write of `path` on `node` that asks for
    /// `explicit`, `role` being the caller's.
    ///
    /// # Errors
    ///
    /// [`HlError::Denied`] (rule [`RULE_ID`]) for a tenant whose explicit
    /// owner, group or mode differs from an enforcing rule's.
    pub fn apply(
        &self,
        node: &str,
        path: &str,
        explicit: &AttrRequest,
        role: &CallerRole,
    ) -> Result<Applied, HlError> {
        let Some(rule) = self.matching(node, path).filter(|r| r.enforce) else {
            return Ok(Applied {
                request: explicit.clone(),
                notices: Vec::new(),
            });
        };
        let mut conflicts = Vec::new();
        let owner = pick(
            &explicit.owner,
            &rule.attrs.owner,
            AttrName::Owner,
            &mut conflicts,
        );
        let group = pick(
            &explicit.group,
            &rule.attrs.group,
            AttrName::Group,
            &mut conflicts,
        );
        let mode = pick(
            &explicit.mode,
            &rule.attrs.mode,
            AttrName::Mode,
            &mut conflicts,
        );
        let request = AttrRequest { owner, group, mode };
        if conflicts.is_empty() {
            return Ok(Applied {
                request,
                notices: Vec::new(),
            });
        }
        let names: Vec<&str> = conflicts
            .iter()
            .map(|a| match a {
                AttrName::Owner => "owner",
                AttrName::Group => "group",
                AttrName::Mode => "mode",
            })
            .collect();
        match role {
            CallerRole::Tenant(_) => Err(HlError::denied_by(
                RULE_ID,
                format!(
                    "{path} is covered by the file rule {:?}, which sets its {}; \
                     omit {} or give the rule's value",
                    rule.source,
                    describe(rule, &conflicts),
                    names.join(", "),
                ),
            )),
            CallerRole::Admin => Ok(Applied {
                request,
                notices: vec![RuleNotice {
                    rule: rule.source.clone(),
                    attrs: conflicts.clone(),
                    message: format!(
                        "{path} is covered by the file rule {:?} ({}); the {} you gave \
                         differs from it and was applied",
                        rule.source,
                        describe(rule, &conflicts),
                        names.join(", "),
                    ),
                }],
            }),
        }
    }
}

/// The value to send for one attribute: the explicit one when given, else the
/// rule's. A differing explicit value is recorded in `conflicts`.
fn pick<T: Clone + PartialEq>(
    explicit: &Option<T>,
    rule: &Option<T>,
    name: AttrName,
    conflicts: &mut Vec<AttrName>,
) -> Option<T> {
    match (explicit, rule) {
        (Some(e), Some(r)) if e != r => {
            conflicts.push(name);
            Some(e.clone())
        }
        (Some(e), _) => Some(e.clone()),
        (None, r) => r.clone(),
    }
}

/// The rule's value for each of `attrs`, as `owner root, mode 0644`.
fn describe(rule: &FileRule, attrs: &[AttrName]) -> String {
    attrs
        .iter()
        .filter_map(|a| match a {
            AttrName::Owner => rule.attrs.owner.as_ref().map(|o| format!("owner {o}")),
            AttrName::Group => rule.attrs.group.as_ref().map(|g| format!("group {g}")),
            AttrName::Mode => rule.attrs.mode.map(|m| format!("mode {m}")),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(rename = "match")]
    pattern: String,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    nodes: Vec<String>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    enforce: bool,
}

impl RawRule {
    fn validate(self, i: usize) -> Result<FileRule, String> {
        let at = format!("{SECTION_KEY}[{i}]");
        let pattern = Pattern::parse_block(Namespace::Path, &self.pattern)
            .map_err(|e| format!("{at}: match {:?}: {e}", self.pattern))?;
        let attrs = AttrRequest::parse(
            self.owner.as_deref(),
            self.group.as_deref(),
            self.mode.as_deref(),
        )
        .map_err(|e| format!("{at}: {e}"))?;
        if attrs.is_empty() {
            return Err(format!("{at}: set at least one of owner, group or mode"));
        }
        let nodes = if self.nodes.is_empty() {
            None
        } else {
            if let Some(n) = self.nodes.iter().find(|n| n.trim().is_empty()) {
                return Err(format!("{at}: nodes: {n:?} is not a node name"));
            }
            Some(self.nodes.into_iter().collect())
        };
        Ok(FileRule {
            source: self.pattern,
            pattern,
            nodes,
            attrs,
            enforce: self.enforce,
        })
    }
}

impl<'de> Deserialize<'de> for FileRules {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let raw: Vec<RawRule> = hlctrl_priv::yaml::null_default(d)?;
        let rules = raw
            .into_iter()
            .enumerate()
            .map(|(i, r)| r.validate(i))
            .collect::<Result<Vec<_>, _>>()
            .map_err(D::Error::custom)?;
        Ok(Self { rules })
    }
}

#[derive(Deserialize, Default)]
struct FileRulesOnly {
    #[serde(default)]
    file_rules: Option<FileRules>,
}

impl FileRules {
    /// The `file_rules` section of the `server.yaml` text `text`, ignoring
    /// every other key; `None` when there is none. Anchors, aliases and
    /// repeated keys are refused as the server refuses them.
    ///
    /// # Errors
    ///
    /// [`SectionError`] for text that is not YAML, an anchor, alias or
    /// repeated key, or an invalid section.
    pub fn from_server_yaml(text: &str) -> Result<Option<Self>, SectionError> {
        if let Some(at) = hlctrl_priv::yaml_guard::find_anchor_or_alias(text) {
            return Err(SectionError::Anchor(at));
        }
        hlctrl_priv::yaml_guard::check_duplicate_keys(text).map_err(|e| match e {
            hlctrl_priv::yaml_guard::KeyCheckError::Parse(e) => SectionError::Yaml(e),
            hlctrl_priv::yaml_guard::KeyCheckError::Duplicate { key } => {
                SectionError::DuplicateKey(key)
            }
        })?;
        let only: Option<FileRulesOnly> =
            hlctrl_priv::yaml::from_str_opt(text, hlctrl_priv::yaml::Profile::Config)?;
        Ok(only.unwrap_or_default().file_rules)
    }

    /// The section of the `server.yaml` at `path` (the CLI's config clone):
    /// `None` when the file is absent or has no section.
    ///
    /// # Errors
    ///
    /// [`SectionError::Io`] for a file that exists but cannot be read; as
    /// [`Self::from_server_yaml`] otherwise.
    pub fn load(path: &std::path::Path) -> Result<Option<Self>, SectionError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_server_yaml(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(SectionError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caller::TenantAllowance;

    const KBACKUP: &str = "\
loki:
  url: http://loki:3100
file_rules:
  - match: \"/**/.kbackup.toml\"
    owner: root
    group: root
    mode: \"0644\"
    enforce: true
  - match: \"/srv/**/*.env\"
    nodes: [charlie]
    mode: \"0600\"
    enforce: false
";

    fn rules(text: &str) -> FileRules {
        FileRules::from_server_yaml(text).unwrap().unwrap()
    }

    fn tenant() -> CallerRole {
        CallerRole::Tenant(TenantAllowance::none())
    }

    fn explicit(owner: Option<&str>, group: Option<&str>, mode: Option<&str>) -> AttrRequest {
        AttrRequest::parse(owner, group, mode).unwrap()
    }

    #[test]
    fn the_section_parses_and_ignores_the_rest_of_the_file() {
        let r = rules(KBACKUP);
        assert_eq!(r.rules().len(), 2);
        assert!(r.rules()[0].enforce);
        assert_eq!(r.rules()[0].attrs.mode.unwrap().to_string(), "0644");
        assert!(!r.rules()[1].enforce);
        assert!(r.rules()[1].nodes().unwrap().contains("charlie"));
    }

    #[test]
    fn no_section_is_no_rules() {
        assert!(FileRules::from_server_yaml("loki: {}\n").unwrap().is_none());
        assert!(
            FileRules::from_server_yaml("file_rules:\n")
                .unwrap()
                .is_none_or(|r| r.is_empty())
        );
    }

    #[test]
    fn an_invalid_section_refuses_the_file() {
        for bad in [
            // a relative pattern
            "file_rules:\n  - {match: \"a/b\", owner: root, enforce: true}\n",
            // a rule that sets nothing
            "file_rules:\n  - {match: \"/a\", enforce: true}\n",
            // a setuid mode
            "file_rules:\n  - {match: \"/a\", mode: \"4755\", enforce: true}\n",
            // an owner that is not an account name
            "file_rules:\n  - {match: \"/a\", owner: \"a:b\", enforce: true}\n",
            // an unknown key
            "file_rules:\n  - {match: \"/a\", owner: root, enforce: true, extra: 1}\n",
            // enforce is required
            "file_rules:\n  - {match: \"/a\", owner: root}\n",
            // an empty node name
            "file_rules:\n  - {match: \"/a\", owner: root, nodes: [\"\"], enforce: true}\n",
        ] {
            assert!(FileRules::from_server_yaml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_first_rule_that_names_the_node_and_matches_decides() {
        let r = rules(KBACKUP);
        let hit = r.matching("alpha", "/data/x/.kbackup.toml").unwrap();
        assert_eq!(hit.source, "/**/.kbackup.toml");
        // The env rule names charlie only.
        assert!(r.matching("alpha", "/srv/a/b.env").is_none());
        assert_eq!(
            r.matching("charlie", "/srv/a/b.env").unwrap().source,
            "/srv/**/*.env"
        );
        assert!(r.matching("charlie", "/data/x/.kbackup.toml.bak").is_none());
        assert!(r.matching("charlie", "not-absolute").is_none());
    }

    #[test]
    fn an_enforcing_rule_fills_what_the_caller_did_not_give() {
        let r = rules(KBACKUP);
        for role in [CallerRole::Admin, tenant()] {
            let a = r
                .apply(
                    "charlie",
                    "/d/.kbackup.toml",
                    &AttrRequest::default(),
                    &role,
                )
                .unwrap();
            assert_eq!(
                a.request,
                explicit(Some("root"), Some("root"), Some("0644"))
            );
            assert!(a.notices.is_empty());
        }
    }

    #[test]
    fn a_value_equal_to_the_rules_is_no_conflict() {
        let r = rules(KBACKUP);
        let a = r
            .apply(
                "charlie",
                "/d/.kbackup.toml",
                &explicit(Some("root"), None, Some("0644")),
                &tenant(),
            )
            .unwrap();
        assert_eq!(
            a.request,
            explicit(Some("root"), Some("root"), Some("0644"))
        );
    }

    #[test]
    fn an_admins_conflicting_value_wins_with_a_notice() {
        let r = rules(KBACKUP);
        let a = r
            .apply(
                "charlie",
                "/d/.kbackup.toml",
                &explicit(Some("data"), None, None),
                &CallerRole::Admin,
            )
            .unwrap();
        assert_eq!(
            a.request,
            explicit(Some("data"), Some("root"), Some("0644"))
        );
        assert_eq!(a.notices.len(), 1);
        assert_eq!(a.notices[0].attrs, vec![AttrName::Owner]);
        assert!(a.notices[0].message.contains("/**/.kbackup.toml"));
    }

    #[test]
    fn a_tenants_conflicting_value_is_refused() {
        let r = rules(KBACKUP);
        let e = r
            .apply(
                "charlie",
                "/d/.kbackup.toml",
                &explicit(None, None, Some("0666")),
                &tenant(),
            )
            .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
        assert!(e.to_string().contains("mode 0644"), "{e}");
    }

    #[test]
    fn a_report_only_rule_changes_nothing_on_write() {
        let r = rules(KBACKUP);
        let want = explicit(None, None, Some("0666"));
        let a = r
            .apply("charlie", "/srv/a/x.env", &want, &tenant())
            .unwrap();
        assert_eq!(a.request, want);
        assert!(a.notices.is_empty());
    }

    #[test]
    fn a_path_no_rule_covers_keeps_the_callers_request() {
        let r = rules(KBACKUP);
        let want = explicit(Some("data"), None, None);
        let a = r
            .apply("charlie", "/d/other.toml", &want, &tenant())
            .unwrap();
        assert_eq!(a.request, want);
    }
}
