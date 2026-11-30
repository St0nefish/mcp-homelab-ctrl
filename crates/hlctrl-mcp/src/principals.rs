//! The `principals` section of `server.yaml`: which OAuth clients may use the
//! operator route, and what each may do.
//!
//! ```yaml
//! principals:
//!   clients:
//!     mcp-hl-ctrl: owner          # the owner's client: every tool
//!     dbm-manager:                # a restricted client
//!       admin_tools: true         # may use the administration tools (grants, audit); default false
//!       allow:                    # a grant's `allow` rules, same shape and same matching
//!         - ops: [compose.up, compose.down]
//!           target: {type: project, node: charlie, project: dbm}
//! ```
//!
//! **Who it binds.** Only an operator signed in with an OAuth access token
//! ([`crate::principal::Principal::is_oauth_operator`]). A grant has its own
//! rules; the static token and the unauthenticated mode name no client and
//! are not judged here; the CLI does not pass through the server.
//!
//! **When it applies.** With no `clients` entry the section is not
//! configured and every OAuth client is the owner. Once one client is listed,
//! a client that is not listed (or a token that names no client) is refused:
//! the tool list is empty for it and a call is "tool not found", audited. At
//! least one entry must be `owner`, so the file cannot lock the owner out by
//! leaving them out. A restricted entry's `allow` is a [`GrantSpec`]'s rule
//! list, so it can never list an op only the owner may perform (`secret.set`
//! and the like): [`GrantSpec::new`] refuses it when the file is read, and the
//! whole file is refused. A rule may not name a `root` (a `root` target, or a
//! project target with a `root`): root rules are resolved only for grants.
//!
//! **What a restricted client is.** An operator limited to the ops and
//! targets of its `allow` list, checked by `authz::permits` on every target a
//! call resolves to. It is still an operator in every other respect: the
//! helper judges its changes as the owner's, approvals follow its gate
//! (`approval.gate`), and the tenant-side guards a grant carries (a required
//! `reason`, the changelog opt-out, self-target refusals, sanoid and dataset
//! property limits, concealed existence) do not apply to it. It is the owner's
//! tool for a client the owner trusts with less than everything, not a
//! tenant. `admin_tools: true` lets it mint grants and read the audit log
//! beyond its own `allow`.
//!
//! The section is read from the live policy, so a client is added, narrowed or
//! removed by a reload, with no restart; a call keeps the limit it was
//! admitted under. The env allowlist (`HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS`)
//! still refuses a client at the token check before any of this runs.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::Deserialize;
use serde::de::{self, MapAccess, Visitor};

use crate::grants::{AllowRule, GrantSpec};

/// What one client may do ([`PrincipalsSection::entry`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEntry {
    /// Everything an operator may do.
    Owner,
    /// Only what `allow` lists.
    Restricted {
        allow: Arc<GrantSpec>,
        /// Whether the administration tools (grants, the audit log) are
        /// listed and callable. They are not ops, so `allow` cannot name
        /// them.
        admin_tools: bool,
    },
}

/// How a client is judged for one call ([`PrincipalsSection::verdict`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The section is not configured, or the entry is `owner`: no
    /// restriction.
    Unrestricted,
    /// Limited to the entry.
    Restricted {
        allow: Arc<GrantSpec>,
        admin_tools: bool,
    },
    /// The section is configured and does not list the client.
    Unlisted,
}

/// A rule target that names a root: not supported for a client.
fn names_a_root(rule: &AllowRule) -> bool {
    // Fails closed: a rule that cannot be inspected is taken to name one.
    match serde_json::to_value(rule) {
        Ok(v) => {
            let target = &v["target"];
            target["type"] == "root" || target.get("root").is_some_and(|r| !r.is_null())
        }
        Err(_) => true,
    }
}

/// [`names_a_root`] for a deny rule: its root could not be resolved for a
/// client either, so the deny would never match.
fn deny_names_a_root(rule: &crate::grants::DenyRule) -> bool {
    match serde_json::to_value(rule) {
        Ok(v) => {
            let target = &v["target"];
            target["type"] == "root" || target.get("root").is_some_and(|r| !r.is_null())
        }
        Err(_) => true,
    }
}

/// An entry is the word `owner` or a map of `allow` and `admin_tools`. Read
/// by a visitor rather than an untagged enum, so a bad rule is reported as
/// itself.
struct EntryVisitor;

impl<'de> Visitor<'de> for EntryVisitor {
    type Value = ClientEntry;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("`owner`, or a map with `allow` (and optionally `deny`, `admin_tools`)")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<ClientEntry, E> {
        if v == "owner" {
            Ok(ClientEntry::Owner)
        } else {
            Err(E::custom(format!(
                "`{v}` is not an entry: write `owner`, or a map with `allow` (and optionally \
                 `admin_tools`)"
            )))
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ClientEntry, A::Error> {
        let mut allow: Option<Vec<AllowRule>> = None;
        let mut deny: Option<Vec<crate::grants::DenyRule>> = None;
        let mut admin_tools = false;
        let mut admin_tools_seen = false;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "allow" if allow.is_some() => return Err(de::Error::duplicate_field("allow")),
                "allow" => allow = Some(map.next_value()?),
                "deny" if deny.is_some() => return Err(de::Error::duplicate_field("deny")),
                "deny" => deny = Some(map.next_value()?),
                "admin_tools" if admin_tools_seen => {
                    return Err(de::Error::duplicate_field("admin_tools"));
                }
                "admin_tools" => {
                    admin_tools = map.next_value()?;
                    admin_tools_seen = true;
                }
                other => {
                    return Err(de::Error::unknown_field(
                        other,
                        &["allow", "deny", "admin_tools"],
                    ));
                }
            }
        }
        let allow = allow.ok_or_else(|| de::Error::missing_field("allow"))?;
        let deny = deny.unwrap_or_default();
        if allow.iter().any(names_a_root) || deny.iter().any(deny_names_a_root) {
            return Err(de::Error::custom(
                "a rule may not name a `root` (a `root` target, or a project target with a \
                 `root`): root rules are resolved for grants only",
            ));
        }
        let allow = GrantSpec::new(allow)
            .and_then(|s| s.with_deny(deny))
            .map_err(|e| de::Error::custom(e.to_string()))?;
        Ok(ClientEntry::Restricted {
            allow: Arc::new(allow),
            admin_tools,
        })
    }
}

impl<'de> Deserialize<'de> for ClientEntry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(EntryVisitor)
    }
}

/// `principals`: OAuth `client_id` to entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrincipalsSection {
    // A null `clients:` is no clients (`hlctrl_priv::yaml::null_default`).
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    clients: BTreeMap<String, ClientEntry>,
}

impl PrincipalsSection {
    /// The section's own checks, run when the file is read: a client id is
    /// not empty and holds no whitespace (the token's `client_id` is
    /// compared exactly, so such a key could never match), and a section that
    /// lists clients lists at least one `owner`.
    pub fn checked(self) -> Result<Self, String> {
        for id in self.clients.keys() {
            if id.is_empty() || id.chars().any(char::is_whitespace) {
                return Err(format!(
                    "principals.clients: `{id}` is not a client id (empty or holding whitespace)"
                ));
            }
        }
        if self.is_configured() && !self.clients.values().any(|e| *e == ClientEntry::Owner) {
            return Err(
                "principals.clients lists no `owner`: every client would be refused or \
                 restricted, and the owner's own session locked out"
                    .to_string(),
            );
        }
        Ok(self)
    }

    /// Whether any client is listed: the section is in force.
    pub fn is_configured(&self) -> bool {
        !self.clients.is_empty()
    }

    /// The entry for `client_id`, exact match.
    pub fn entry(&self, client_id: &str) -> Option<&ClientEntry> {
        self.clients.get(client_id)
    }

    /// The listed client ids.
    pub fn client_ids(&self) -> impl Iterator<Item = &str> {
        self.clients.keys().map(String::as_str)
    }

    /// How an OAuth operator whose token names `client_id` is judged. Not
    /// for the other principals: the caller applies it only to an OAuth
    /// operator.
    pub fn verdict(&self, client_id: Option<&str>) -> Verdict {
        if !self.is_configured() {
            return Verdict::Unrestricted;
        }
        match client_id.and_then(|c| self.entry(c)) {
            None => Verdict::Unlisted,
            Some(ClientEntry::Owner) => Verdict::Unrestricted,
            Some(ClientEntry::Restricted { allow, admin_tools }) => Verdict::Restricted {
                allow: Arc::clone(allow),
                admin_tools: *admin_tools,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The section read alone: an empty document is the default section.
    fn parse(yaml: &str) -> Result<PrincipalsSection, String> {
        match hlctrl_priv::yaml::from_str(yaml, hlctrl_priv::yaml::Profile::Config) {
            Err(hlctrl_priv::yaml::Error::Empty) => Ok(PrincipalsSection::default()),
            other => other,
        }
        .map_err(|e| e.to_string())
        .and_then(PrincipalsSection::checked)
    }

    const DBM: &str = "
clients:
  mcp-hl-ctrl: owner
  dbm-manager:
    admin_tools: true
    allow:
      - ops: [compose.up]
        target: {type: project, node: charlie, project: dbm}
";

    #[test]
    fn owner_and_restricted_entries_parse() {
        let s = parse(DBM).unwrap();
        assert!(s.is_configured());
        assert_eq!(s.entry("mcp-hl-ctrl"), Some(&ClientEntry::Owner));
        assert!(matches!(
            s.entry("dbm-manager"),
            Some(ClientEntry::Restricted {
                admin_tools: true,
                ..
            })
        ));
        assert_eq!(s.client_ids().count(), 2);
    }

    #[test]
    fn an_absent_section_restricts_nothing() {
        let s = parse("{}").unwrap();
        assert!(!s.is_configured());
        assert_eq!(s.verdict(None), Verdict::Unrestricted);
        assert_eq!(s.verdict(Some("anyone")), Verdict::Unrestricted);
    }

    #[test]
    fn a_configured_section_denies_the_unlisted_and_the_nameless() {
        let s = parse(DBM).unwrap();
        assert_eq!(s.verdict(Some("mcp-hl-ctrl")), Verdict::Unrestricted);
        assert_eq!(s.verdict(Some("stranger")), Verdict::Unlisted);
        assert_eq!(s.verdict(None), Verdict::Unlisted);
        assert!(matches!(
            s.verdict(Some("dbm-manager")),
            Verdict::Restricted {
                admin_tools: true,
                ..
            }
        ));
        // Exact match only.
        assert_eq!(s.verdict(Some("MCP-HL-CTRL")), Verdict::Unlisted);
    }

    /// A restricted client may carry an op class and `deny` rules, which its
    /// calls are judged by as a grant's are; a deny naming a root is refused,
    /// because a root is resolved for grants only and the deny would never
    /// match.
    #[test]
    fn a_restricted_client_takes_a_class_and_deny_rules() {
        let s = parse(
            "
clients:
  boss: owner
  reader:
    allow:
      - ops: ['@read']
        target: {type: node, node: charlie}
    deny:
      - target: {type: path, node: charlie, path: /fast/docker/data/courier}
",
        )
        .unwrap();
        let Verdict::Restricted { allow, .. } = s.verdict(Some("reader")) else {
            panic!("restricted");
        };
        let target = |p: &str| hlctrl_core::op_target::OpTarget::Path {
            node: "charlie".into(),
            project: None,
            path: p.into(),
            root: None,
            rel_in_root: None,
        };
        assert!(allow.allows("file.read", &target("/fast/docker/apps/a/compose.yaml")));
        assert!(!allow.allows("file.read", &target("/fast/docker/data/courier/.env")));
        assert!(!allow.allows("file.edit", &target("/fast/docker/apps/a/compose.yaml")));

        for bad in [
            "{type: root, node: charlie, root: docker}",
            "{type: project, node: charlie, project: p, root: docker}",
            "{type: global}",
        ] {
            let e = parse(&format!(
                "clients:\n  boss: owner\n  c:\n    allow:\n      - ops: ['@read']\n        \
                 target: {{type: node, node: charlie}}\n    deny:\n      - target: {bad}\n"
            ))
            .unwrap_err();
            assert!(!e.is_empty(), "{bad}");
        }
        assert!(
            parse(
                "clients:\n  boss: owner\n  c:\n    allow:\n      - ops: ['@read']\n        \
                 target: {type: node, node: charlie}\n    deny: []\n    deny2: []\n"
            )
            .is_err()
        );
    }

    #[test]
    fn admin_tools_default_off() {
        let s = parse(
            "
clients:
  boss: owner
  c:
    allow:
      - ops: [compose.up]
        target: {type: project, node: charlie, project: p}
",
        )
        .unwrap();
        assert!(matches!(
            s.verdict(Some("c")),
            Verdict::Restricted {
                admin_tools: false,
                ..
            }
        ));
    }

    #[test]
    fn bad_entries_are_refused() {
        assert!(
            parse("clients: {c: admin}")
                .unwrap_err()
                .contains("not an entry")
        );
        assert!(
            parse("clients: {c: {admin_tools: true}}").is_err(),
            "allow is required"
        );
        assert!(
            parse("clients: {c: {allow: [], admin_tools: true}}").is_err(),
            "an empty rule list is refused"
        );
        assert!(
            parse("clients: {c: {allow: [{ops: [compose.up], target: {type: global}}], extra: 1}}")
                .is_err(),
            "unknown key"
        );
        assert!(
            parse("clients: {c: owner}\nother: 1").is_err(),
            "unknown section key"
        );
        assert!(
            parse("clients: {'': owner}")
                .unwrap_err()
                .contains("not a client id")
        );
        assert!(
            parse("clients: {'a b': owner}")
                .unwrap_err()
                .contains("not a client id")
        );
    }

    #[test]
    fn an_op_only_the_owner_may_perform_is_refused() {
        let err = parse(
            "
clients:
  boss: owner
  c:
    allow:
      - ops: [secret.set]
        target: {type: project, node: charlie, project: p}
",
        )
        .unwrap_err();
        assert!(
            err.contains("secret.set"),
            "the real reason is shown: {err}"
        );
    }

    #[test]
    fn a_bad_rule_is_reported_as_itself() {
        let err = parse(
            "clients: {boss: owner, c: {allow: [{ops: [nope.nope], target: {type: global}}]}}",
        )
        .unwrap_err();
        assert!(err.contains("nope.nope"), "{err}");
        let err = parse("clients: {boss: owner, c: {allow: [{ops: [compose.up], target: {type: global}}], admin: true}}")
            .unwrap_err();
        assert!(err.contains("admin"), "{err}");
    }

    #[test]
    fn a_section_with_no_owner_is_refused() {
        let err = parse(
            "
clients:
  c:
    allow:
      - ops: [compose.up]
        target: {type: project, node: charlie, project: p}
",
        )
        .unwrap_err();
        assert!(err.contains("no `owner`"), "{err}");
    }

    #[test]
    fn a_root_rule_is_refused() {
        for target in [
            "{type: root, node: charlie, root: apps}",
            "{type: project, node: charlie, project: p, root: apps}",
        ] {
            let err = parse(&format!(
                "clients: {{boss: owner, c: {{allow: [{{ops: [compose.up], target: {target}}}]}}}}"
            ))
            .unwrap_err();
            assert!(err.contains("root"), "{target}: {err}");
        }
    }

    // Characterization of the YAML loading of the section (issue #347): what
    // `parse` accepts and refuses today, so a change of YAML parser keeps the
    // same behaviour. Substrings are serde's, never a parser's.

    #[test]
    fn characterize_empty_documents_are_an_unconfigured_section() {
        for y in [
            "",
            "# only a comment\n",
            "---\n",
            "{}",
            "clients:\n",
            "clients: {}\n",
        ] {
            assert!(!parse(y).unwrap().is_configured(), "{y:?}");
        }
        // characterized: an explicit null `clients` is no clients
        assert!(!parse("clients: ~\n").unwrap().is_configured());
        // an explicit null document is refused, as a document that is not a
        // mapping is
        // characterized: worded `expected mapping`
        for y in ["~\n", "[]\n", "3\n"] {
            assert!(parse(y).unwrap_err().contains("expected mapping"), "{y:?}");
        }
    }

    #[test]
    fn characterize_unknown_fields_name_the_field() {
        let e = parse("clients: {boss: owner}\nextra: 1\n").unwrap_err();
        assert!(e.contains("unknown field `extra`"), "{e}");
        let e = parse(
            "clients: {boss: {allow: [{ops: [compose.up], target: {type: global}}], \
             admin_tools: true, extra: 1}}",
        )
        .unwrap_err();
        assert!(e.contains("unknown field `extra`"), "{e}");
        let e = parse("clients: {boss: {1: 1}}").unwrap_err();
        assert!(e.contains("unknown field `1`"), "{e}");
    }

    #[test]
    fn characterize_missing_and_mistyped_fields_are_named() {
        let e = parse("clients: {boss: {admin_tools: true}}").unwrap_err();
        assert!(e.contains("missing field `allow`"), "{e}");
        let e = parse("clients: {boss: {allow: [{ops: [compose.up]}]}}").unwrap_err();
        assert!(e.contains("missing field `target`"), "{e}");
        let e = parse("clients: {boss: {allow: [{ops: [compose.up], target: {type: nope}}]}}")
            .unwrap_err();
        assert!(e.contains("unknown variant `nope`"), "{e}");
        let allow = "allow: [{ops: [compose.up], target: {type: global}}]";
        // characterized: worded `invalid boolean`
        for v in ["yes", "~"] {
            let e =
                parse(&format!("clients: {{boss: {{{allow}, admin_tools: {v}}}}}")).unwrap_err();
            assert!(e.contains("invalid boolean"), "{v}: {e}");
        }
        for y in [
            "clients: {boss: 3}",
            "clients: {boss: ~}",
            "clients: {boss: [owner]}",
            "clients: {boss: true}",
        ] {
            assert!(parse(y).unwrap_err().contains("invalid type"), "{y:?}");
        }
        // characterized: worded `expected mapping`, `expected
        // string scalar` and `expected sequence`
        let e = parse("clients: [a]").unwrap_err();
        assert!(e.contains("expected mapping"), "{e}");
        let e = parse("clients: {? [a]: owner}").unwrap_err();
        assert!(e.contains("expected string scalar"), "{e}");
        let e = parse("clients: {boss: {allow: ~}}").unwrap_err();
        assert!(e.contains("expected sequence"), "{e}");
    }

    #[test]
    fn characterize_an_entry_is_exactly_the_word_owner() {
        for y in [
            "clients: {boss: owner}",
            "clients: {boss: 'owner'}",
            "clients: {boss: \"owner\"}",
            "clients:\n  boss: >-\n    owner\n",
        ] {
            let s = parse(y).unwrap_or_else(|e| panic!("{y:?}: {e}"));
            assert_eq!(s.entry("boss"), Some(&ClientEntry::Owner), "{y:?}");
        }
        // characterized: a literal block scalar keeps its trailing newline, so it is not `owner`.
        let e = parse("clients:\n  boss: |\n    owner\n").unwrap_err();
        assert!(e.contains("is not an entry"), "{e}");
        let e = parse("clients: {boss: Owner}").unwrap_err();
        assert!(e.contains("is not an entry"), "{e}");
        // characterized: a tag is ignored, so a tagged `owner` is the entry
        let s = parse("clients: {boss: !foo owner}").unwrap();
        assert_eq!(s.entry("boss"), Some(&ClientEntry::Owner));
    }

    #[test]
    fn characterize_non_string_client_ids_are_read_as_text() {
        let s = parse("clients: {1: owner}").unwrap();
        assert_eq!(s.entry("1"), Some(&ClientEntry::Owner));
    }

    #[test]
    fn characterize_repeats_and_anchors_in_a_direct_parse() {
        // characterized: a repeated client id is refused by the section's own
        // parse; an anchor is accepted (the policy file's anchor guard refuses it).
        let e = parse("clients: {a: owner, a: owner}").unwrap_err();
        assert!(e.contains("duplicate"), "{e}");
        let s = parse("clients: &a {boss: owner}").unwrap();
        assert!(s.is_configured());
        // A repeated field of an entry is refused.
        let e = parse(
            "clients: {boss: {allow: [{ops: [compose.up], target: {type: global}}], allow: []}}",
        )
        .unwrap_err();
        // characterized: worded `duplicate mapping key`
        assert!(e.contains("duplicate mapping key `allow`"), "{e}");
    }

    #[test]
    fn characterize_documents_and_syntax() {
        // A trailing document end marker is fine; a second document is refused.
        assert!(
            parse("clients: {boss: owner}\n...\n")
                .unwrap()
                .is_configured()
        );
        assert!(
            !parse("clients: {boss: owner}\n---\nclients: {}\n")
                .unwrap_err()
                .is_empty()
        );
        assert!(!parse("clients: [\n").unwrap_err().is_empty());
        assert!(!parse("clients:\n\tboss: owner\n").unwrap_err().is_empty());
    }
}
