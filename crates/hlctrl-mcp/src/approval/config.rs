//! The `approval` section of `server.yaml`: which gate asks an admin
//! session's human, which tools ask, and what the `dynamic` tools ask about.
//!
//! ```yaml
//! approval:
//!   gate:
//!     default: auto              # auto | elicitation | approve_tool | link (never none)
//!     honours_flag: [claude-code]
//!     clients: {}                # oauth client_id -> elicitation | approve_tool | link | none
//!     static_token:              # unset | elicitation | approve_tool | link | none
//!     pending_ttl: 5m
//!     link_ttl: 10m
//!     unavailable:               # what a call does when no gate can ask in its session
//!       dynamic: allow           # allow | refuse: a call a trigger made ask
//!       always: refuse           # allow | refuse: a call of an `always` tool
//!     elicitation_max_lines: 3   # lines the elicitation dialog shows (D20)
//!   tools: {}                    # tool -> always | dynamic | never (over the compiled-in table)
//!   triggers:
//!     new_network: unshared      # unshared | any | never
//!     new_bind: outside_project  # outside_project | any | never
//!     elevated: ask              # ask | never, and so on
//!     write_unlisted_path: ask
//!     write_unlisted_dataset: ask
//!     exec_privileged: ask
//!     self_target: ask
//!     root_itself: ask
//!     secret_delete: ask
//!     dataset_props: ask
//!     rp_change: ask
//!     other: ask
//! ```
//!
//! Every key is optional and every level refuses an unknown key. A `tools`
//! key must be the current name of a registered tool (a former name,
//! `ops::TOOL_ALIASES`, is refused, naming the current one), `link_ttl` may
//! not be shorter than `pending_ttl`, `unavailable` is a map (a scalar is
//! refused), and `default: none` is refused: each is a parse error,
//! refusing the whole file. `none` (D19) is a gate only an authenticated
//! identity selects: an OAuth `client_id` under `clients`, or the static
//! token under `static_token`; it asks nothing, because that caller's
//! approval happened upstream. The compiled-in modes are
//! [`super::DEFAULT_MODES`].

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

/// `approval.gate.default`: a fixed gate, or `auto` (chosen per session from
/// what the client declared, [`super::gate::select`]). `none` is refused:
/// it would let every session that no other key names run unasked, and it
/// is a gate only for an authenticated identity (D19).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GateSetting {
    #[default]
    Auto,
    Elicitation,
    ApproveTool,
    Link,
}

impl<'de> Deserialize<'de> for GateSetting {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Raw {
            Auto,
            Elicitation,
            ApproveTool,
            Link,
            None,
        }
        Ok(match Raw::deserialize(d)? {
            Raw::Auto => GateSetting::Auto,
            Raw::Elicitation => GateSetting::Elicitation,
            Raw::ApproveTool => GateSetting::ApproveTool,
            Raw::Link => GateSetting::Link,
            Raw::None => {
                return Err(serde::de::Error::custom(
                    "approval.gate.default may not be `none`: it would run every session's \
                     calls unasked; set `none` for the one trusted identity instead, under \
                     approval.gate.clients.<client_id> or approval.gate.static_token",
                ));
            }
        })
    }
}

/// A gate: how the server asks the human, or (`none`) that it does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GateKind {
    /// MCP form elicitation from the tool call: the client shows the
    /// summary and a yes/no field, and the call waits for the answer.
    Elicitation,
    /// The call answers `approval_required`; the agent calls
    /// `homelab_approve`, which carries the client-side approval flag.
    ApproveTool,
    /// The server's own approval page. Not served by this version.
    Link,
    /// No gate (D19): the call runs with nothing asked, because the
    /// caller's approval happened upstream (agent-sandbox's `dbm`, approved
    /// at devbox creation). Each call that would have asked writes an audit
    /// row `approved_upstream` naming the client. Selected only by an
    /// authenticated identity: `approval.gate.clients.<client_id>` or
    /// `approval.gate.static_token`, never `default`, never a grant.
    None,
}

impl GateKind {
    /// The gate's name, as the config, the error envelopes and the audit
    /// rows spell it.
    pub const fn as_str(self) -> &'static str {
        match self {
            GateKind::Elicitation => "elicitation",
            GateKind::ApproveTool => "approve_tool",
            GateKind::Link => "link",
            GateKind::None => "none",
        }
    }
}

impl fmt::Display for GateKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one kind of call that needs approval does when no gate can ask in
/// its session (`link` selected, which is not served, or needs an OAuth
/// subject the caller lacks).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableGate {
    /// The call runs unasked: an audit row `no_gate_available` lists what it
    /// would have asked about, and the result carries `approval_warning`.
    #[default]
    Allow,
    /// The call is refused (`approval_unavailable`).
    Refuse,
}

/// `approval.gate.unavailable`: what a call that needs approval does when no
/// gate can ask in its session, by why it asks. A call whose reasons hold
/// its tool's `always` follows `always`; any other (a trigger fired) follows
/// `dynamic`. Written as a map; a scalar is refused, naming the map form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable {
    /// A call a trigger made ask. Default `allow`.
    pub dynamic: UnavailableGate,
    /// A call of an `always` tool (dataset destroy and rollback, snapshot
    /// destroy, grant create, helper update, ...). Default `refuse`.
    pub always: UnavailableGate,
}

impl Default for Unavailable {
    fn default() -> Self {
        Self {
            dynamic: UnavailableGate::Allow,
            always: UnavailableGate::Refuse,
        }
    }
}

impl Unavailable {
    /// The setting for a call whose reasons do (`always`) or do not hold
    /// its tool's `always`, and the key that names it.
    pub const fn for_call(&self, always: bool) -> (UnavailableGate, &'static str) {
        if always {
            (self.always, "approval.gate.unavailable.always")
        } else {
            (self.dynamic, "approval.gate.unavailable.dynamic")
        }
    }
}

impl<'de> Deserialize<'de> for Unavailable {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Split {
            #[serde(default = "allow")]
            dynamic: UnavailableGate,
            #[serde(default = "refuse")]
            always: UnavailableGate,
        }
        fn allow() -> UnavailableGate {
            UnavailableGate::Allow
        }
        fn refuse() -> UnavailableGate {
            UnavailableGate::Refuse
        }
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Unavailable;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of dynamic and always")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Unavailable, E> {
                Err(E::custom(format!(
                    "approval.gate.unavailable is a map, not the scalar `{v}`: write \
                     `unavailable: {{dynamic: {v}, always: {v}}}` (each key allow or refuse)"
                )))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                m: A,
            ) -> Result<Unavailable, A::Error> {
                let s = Split::deserialize(serde::de::value::MapAccessDeserializer::new(m))?;
                Ok(Unavailable {
                    dynamic: s.dynamic,
                    always: s.always,
                })
            }
        }
        d.deserialize_any(V)
    }
}

/// When an admin's call of a tool asks for approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolMode {
    /// Every call.
    Always,
    /// Only when a trigger fires ([`Triggers`]).
    Dynamic,
    /// Never.
    Never,
}

/// `triggers.new_network`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkTrigger {
    /// A network neither in `shared` nor in the baseline.
    #[default]
    Unshared,
    /// Every new network.
    Any,
    Never,
}

/// `triggers.new_bind`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindTrigger {
    /// A new bind source outside the project's directory.
    #[default]
    OutsideProject,
    /// Every new bind source.
    Any,
    Never,
}

/// A trigger that either asks or does not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ask {
    #[default]
    Ask,
    Never,
}

/// A time to live, written `<n>s`, `<n>m` or `<n>h`, from
/// [`ApprovalTtl::MIN`] to [`ApprovalTtl::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApprovalTtl(Duration);

impl ApprovalTtl {
    pub const MIN: Duration = Duration::from_secs(30);
    pub const MAX: Duration = Duration::from_secs(3600);

    /// Parse `<n>s|m|h`. A configured value, so it is taken exactly: no
    /// surrounding whitespace, no other unit, no sign.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (digits, unit) = text.split_at(text.len().saturating_sub(1));
        let scale = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            _ => return Err(format!("{text:?} is not <n>s, <n>m or <n>h")),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{text:?} is not <n>s, <n>m or <n>h"));
        }
        let n: u64 = digits
            .parse()
            .map_err(|_| format!("{text:?} is out of range"))?;
        let d = Duration::from_secs(n.saturating_mul(scale));
        if !(Self::MIN..=Self::MAX).contains(&d) {
            return Err(format!("{text:?} is outside 30s..1h"));
        }
        Ok(Self(d))
    }

    pub const fn duration(self) -> Duration {
        self.0
    }
}

impl<'de> Deserialize<'de> for ApprovalTtl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// `approval.gate`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GateSection {
    // A bare key (`default:`, `unavailable:`, `honours_flag:`, `clients:`) or
    // `~` reads as the type's default (`hlctrl_priv::yaml::null_default`).
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub default: GateSetting,
    /// The self-declared `clientInfo.name`s that honour the
    /// `anthropic/requiresUserInteraction` flag.
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub honours_flag: Vec<String>,
    /// OAuth `client_id` (from the verified access token) to the gate its
    /// sessions use; `auto` is not a value, `none` is (D19).
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub clients: BTreeMap<String, GateKind>,
    /// The gate of a session authenticated with the static token
    /// (`HOMELAB_MCP_TOKEN`); unset, `default` then `auto` decide, as for
    /// an OAuth client `clients` does not list. `none` is a value (D19).
    pub static_token: Option<GateKind>,
    /// How long a held call (`approve_tool`) waits, and how long an
    /// elicitation waits for its answer.
    pub pending_ttl: ApprovalTtl,
    /// How long an approval link stays usable.
    pub link_ttl: ApprovalTtl,
    /// What a call does when no gate can ask in its session.
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub unavailable: Unavailable,
    /// The most lines the client's elicitation dialog shows: in a session
    /// whose gate `auto` chose that can use both elicitation and
    /// `approve_tool`, a call whose summary is longer (or has a line wider
    /// than [`super::gate::DIALOG_WIDTH`]) asks through `approve_tool`
    /// (D20). `0` sends every such call to `approve_tool`.
    pub elicitation_max_lines: usize,
}

impl Default for GateSection {
    fn default() -> Self {
        Self {
            default: GateSetting::Auto,
            honours_flag: vec!["claude-code".to_string()],
            clients: BTreeMap::new(),
            static_token: None,
            pending_ttl: ApprovalTtl(Duration::from_secs(300)),
            link_ttl: ApprovalTtl(Duration::from_secs(600)),
            unavailable: Unavailable::default(),
            elicitation_max_lines: 3,
        }
    }
}

/// `approval.triggers`: what a `dynamic` tool asks an admin about. For a
/// tenant the same items are refusals, never prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Triggers {
    pub new_network: NetworkTrigger,
    pub new_bind: BindTrigger,
    pub elevated: Ask,
    pub write_unlisted_path: Ask,
    /// `homelab_dataset_create`: an admin's create of a dataset no
    /// `fs.allow_datasets` entry covers. The helper admits an admin's dataset
    /// mutation outside the entries; the other dataset mutations are `always`
    /// tools and ask on every call.
    pub write_unlisted_dataset: Ask,
    pub exec_privileged: Ask,
    pub self_target: Ask,
    pub root_itself: Ask,
    /// `homelab_secret_delete`: every admin delete asks.
    pub secret_delete: Ask,
    /// `homelab_dataset_create`: an admin's create that uses a property a tenant
    /// could not set (the node's reserved retention namespace, an admin-only native
    /// property, a wider `sharenfs`). A create of ordinary properties never asks.
    pub dataset_props: Ask,
    /// `homelab_project_route` (and a routed create): adding or removing a
    /// `net-rp-*` network on the node's traefik recreates traefik, which
    /// drops every routed connection for a moment.
    pub rp_change: Ask,
    /// Every other new out-of-scope compose item.
    pub other: Ask,
}

impl Default for Triggers {
    fn default() -> Self {
        Self {
            new_network: NetworkTrigger::Unshared,
            new_bind: BindTrigger::OutsideProject,
            elevated: Ask::Ask,
            write_unlisted_path: Ask::Ask,
            write_unlisted_dataset: Ask::Ask,
            exec_privileged: Ask::Ask,
            self_target: Ask::Ask,
            root_itself: Ask::Ask,
            secret_delete: Ask::Ask,
            dataset_props: Ask::Ask,
            rp_change: Ask::Ask,
            other: Ask::Ask,
        }
    }
}

/// The `approval` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalSection {
    // A null section is its default (`hlctrl_priv::yaml::null_default`).
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub gate: GateSection,
    /// Per tool, over [`super::DEFAULT_MODES`]; keys are current tool names
    /// ([`Self::checked`] refuses any other).
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub tools: BTreeMap<String, ToolMode>,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub triggers: Triggers,
}

impl ApprovalSection {
    /// The section, or why it is refused: a `tools` key that is a former
    /// tool name (`ops::TOOL_ALIASES`; the message names the current one),
    /// a key no tool answers to, `homelab_approve` (its handling is fixed),
    /// or `link_ttl` under `pending_ttl`.
    pub fn checked(self) -> Result<Self, String> {
        if self.gate.link_ttl < self.gate.pending_ttl {
            return Err("approval.gate.link_ttl may not be shorter than pending_ttl".to_string());
        }
        for key in self.tools.keys() {
            let current = crate::ops::current_tool_name(key);
            if current != key {
                return Err(format!(
                    "approval.tools.{key}: a former tool name; write approval.tools.{current}"
                ));
            }
            if crate::ops::for_tool(key).is_none() {
                return Err(format!("approval.tools.{key}: no tool has this name"));
            }
            if key == super::APPROVE_TOOL {
                return Err(format!(
                    "approval.tools.{key}: {} is not configurable",
                    super::APPROVE_TOOL
                ));
            }
        }
        Ok(self)
    }

    /// `tool`'s mode: the file's, else the compiled-in one.
    pub fn tool_mode(&self, tool: &str) -> ToolMode {
        self.tools
            .get(tool)
            .copied()
            .unwrap_or_else(|| super::default_mode(tool))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The section read alone: an empty document is the default section.
    fn parse(yaml: &str) -> Result<ApprovalSection, String> {
        match hlctrl_priv::yaml::from_str(yaml, hlctrl_priv::yaml::Profile::Config) {
            Err(hlctrl_priv::yaml::Error::Empty) => Ok(ApprovalSection::default()),
            other => other,
        }
        .map_err(|e| e.to_string())
        .and_then(ApprovalSection::checked)
    }

    #[test]
    fn a_bare_gate_key_loads_as_the_default() {
        let a = parse("gate:\n  honours_flag:\n  clients:\n  default:\n  unavailable:\n").unwrap();
        // a bare list or map is empty, as written
        assert!(a.gate.honours_flag.is_empty());
        assert!(a.gate.clients.is_empty());
        let d = GateSection::default();
        assert_eq!(a.gate.default, d.default);
        assert_eq!(a.gate.unavailable, d.unavailable);
        for y in ["gate:\n  default: ~\n", "gate:\n  unavailable: ~\n"] {
            let a = parse(y).unwrap_or_else(|e| panic!("{y:?}: {e}"));
            assert_eq!(a.gate, d, "{y:?}");
        }
    }

    #[test]
    fn defaults_are_the_documented_ones() {
        let a = parse("{}").unwrap();
        assert_eq!(a, ApprovalSection::default());
        assert_eq!(a.gate.default, GateSetting::Auto);
        assert_eq!(a.gate.honours_flag, ["claude-code"]);
        assert!(a.gate.clients.is_empty());
        assert_eq!(a.gate.pending_ttl.duration(), Duration::from_secs(300));
        assert_eq!(a.gate.link_ttl.duration(), Duration::from_secs(600));
        assert_eq!(a.gate.elicitation_max_lines, 3);
        assert_eq!(
            a.gate.unavailable,
            Unavailable {
                dynamic: UnavailableGate::Allow,
                always: UnavailableGate::Refuse,
            }
        );
        let t = a.triggers;
        assert_eq!(t.new_network, NetworkTrigger::Unshared);
        assert_eq!(t.new_bind, BindTrigger::OutsideProject);
        for ask in [
            t.elevated,
            t.write_unlisted_path,
            t.write_unlisted_dataset,
            t.exec_privileged,
            t.self_target,
            t.root_itself,
            t.secret_delete,
            t.dataset_props,
            t.rp_change,
            t.other,
        ] {
            assert_eq!(ask, Ask::Ask);
        }
    }

    #[test]
    fn every_key_parses() {
        let a = parse(
            "gate: {default: approve_tool, honours_flag: [], clients: {cc-headless: link, \
             cc: elicitation, dbm-id: none}, static_token: approve_tool, pending_ttl: 90s, \
             link_ttl: 1h, unavailable: {dynamic: refuse, always: refuse}, \
             elicitation_max_lines: 5}\n\
             tools: {homelab_dataset_destroy: never, homelab_docker_exec: always}\n\
             triggers: {new_network: any, new_bind: never, elevated: never, other: never, \
             dataset_props: never}\n",
        )
        .unwrap();
        assert_eq!(a.gate.default, GateSetting::ApproveTool);
        assert!(a.gate.honours_flag.is_empty());
        assert_eq!(a.gate.elicitation_max_lines, 5);
        assert_eq!(a.gate.clients["cc-headless"], GateKind::Link);
        assert_eq!(a.gate.clients["dbm-id"], GateKind::None);
        assert_eq!(a.gate.static_token, Some(GateKind::ApproveTool));
        assert_eq!(a.gate.pending_ttl.duration(), Duration::from_secs(90));
        assert_eq!(
            a.gate.unavailable,
            Unavailable {
                dynamic: UnavailableGate::Refuse,
                always: UnavailableGate::Refuse,
            }
        );
        assert_eq!(a.tool_mode("homelab_dataset_destroy"), ToolMode::Never);
        assert_eq!(a.tool_mode("homelab_docker_exec"), ToolMode::Always);
        assert_eq!(a.tool_mode("homelab_compose_remove"), ToolMode::Always);
        assert_eq!(a.triggers.other, Ask::Never);
        assert_eq!(a.triggers.exec_privileged, Ask::Ask);
        assert_eq!(a.triggers.dataset_props, Ask::Never);
    }

    #[test]
    fn refusals() {
        for (yaml, why) in [
            ("tools: {homelab_snapshot_rollback: always}", "no tool"),
            ("tools: {homelab_approve: never}", "not configurable"),
            (
                "tools: {homelab_dataset_inherit: never}",
                "a former tool name; write approval.tools.homelab_dataset_set",
            ),
            ("gate: {default: none}", "may not be `none`"),
            ("gate: {unavailable: allow}", "not the scalar `allow`"),
            ("gate: {unavailable: refuse}", "not the scalar `refuse`"),
            ("gate: {static_token: auto}", "unknown variant"),
            ("gate: {pending_ttl: 10m, link_ttl: 5m}", "shorter"),
            ("gate: {pending_ttl: 10s}", "outside"),
            ("gate: {pending_ttl: 2h}", "outside"),
            ("gate: {pending_ttl: 5 m}", "not <n>s"),
            ("gate: {pending_ttl: 5d}", "not <n>s"),
            ("gate: {pending_ttl: -5m}", "not <n>s"),
            ("gate: {clients: {cc: auto}}", "unknown variant"),
            ("gate: {default: sometimes}", "unknown variant"),
            ("gate: {unavailable: ask}", "a map"),
            ("gate: {unavailable: {always: ask}}", "unknown variant"),
            ("gate: {unavailable: {sometimes: allow}}", "unknown field"),
            ("gate: {unavailable: [allow]}", "dynamic and always"),
            ("tools: {homelab_compose: sometimes}", "unknown variant"),
            ("triggers: {exec_privileged: maybe}", "unknown variant"),
            ("triggers: {unknown: ask}", "unknown field"),
            ("gate: {deafult: auto}", "unknown field"),
            ("operator_approval: {}", "unknown field"),
        ] {
            let err = parse(yaml).expect_err(yaml);
            assert!(err.contains(why), "{yaml}: {err}");
        }
    }

    /// D17: the map form sets each kind and a missing key keeps its
    /// default; the scalar form is refused (`refusals`).
    #[test]
    fn unavailable_takes_a_map() {
        use UnavailableGate::{Allow, Refuse};
        for (yaml, dynamic, always) in [
            (
                "gate: {unavailable: {dynamic: refuse, always: allow}}",
                Refuse,
                Allow,
            ),
            ("gate: {unavailable: {dynamic: refuse}}", Refuse, Refuse),
            ("gate: {unavailable: {always: allow}}", Allow, Allow),
            ("gate: {unavailable: {}}", Allow, Refuse),
        ] {
            let a = parse(yaml).unwrap();
            assert_eq!(
                a.gate.unavailable,
                Unavailable { dynamic, always },
                "{yaml}"
            );
        }
        let u = Unavailable::default();
        assert_eq!(
            u.for_call(true),
            (Refuse, "approval.gate.unavailable.always")
        );
        assert_eq!(
            u.for_call(false),
            (Allow, "approval.gate.unavailable.dynamic")
        );
    }

    /// D19: `none` is a value of `clients` and `static_token`, never of
    /// `default`.
    #[test]
    fn none_is_a_gate_for_a_named_identity_only() {
        let a = parse("gate: {clients: {dbm-id: none}}").unwrap();
        assert_eq!(a.gate.clients["dbm-id"], GateKind::None);
        assert_eq!(a.gate.default, GateSetting::Auto);
        let a = parse("gate: {static_token: none}").unwrap();
        assert_eq!(a.gate.static_token, Some(GateKind::None));
        let err = parse("gate: {default: none}").unwrap_err();
        assert!(
            err.contains("approval.gate.default may not be `none`"),
            "{err}"
        );
        assert!(err.contains("approval.gate.clients"), "{err}");
    }

    // Characterization of the YAML loading of the section (issue #347): what
    // `parse` accepts and refuses today, so a change of YAML parser keeps the
    // same behaviour. Substrings are serde's, never a parser's.

    #[test]
    fn characterize_empty_documents_are_the_defaults() {
        for y in [
            "",
            "# only a comment\n",
            "---\n",
            "{}",
            "gate:\n",
            "gate: {}\n",
            "tools:\n",
        ] {
            assert_eq!(parse(y).unwrap(), ApprovalSection::default(), "{y:?}");
        }
        // characterized: an explicit null for a section is its default too
        for y in ["gate: ~\n", "tools: ~\n", "triggers: ~\n"] {
            assert_eq!(parse(y).unwrap(), ApprovalSection::default(), "{y:?}");
        }
        // a null document is not; neither is a document that is not a mapping
        // characterized: worded `expected mapping`
        for y in ["~\n", "[]\n", "3\n"] {
            let e = parse(y).unwrap_err();
            assert!(e.contains("expected mapping"), "{y:?}: {e}");
        }
        // a null `unavailable` is its default
        assert_eq!(
            parse("gate: {unavailable: ~}").unwrap(),
            ApprovalSection::default()
        );
        // Null is a value of an optional key.
        assert_eq!(
            parse("gate: {static_token: ~}").unwrap().gate.static_token,
            None
        );
    }

    #[test]
    fn characterize_unknown_fields_and_variants_are_named() {
        let e = parse("gate: {deafult: auto}").unwrap_err();
        assert!(e.contains("unknown field `deafult`"), "{e}");
        let e = parse("operator_approval: {}").unwrap_err();
        assert!(e.contains("unknown field `operator_approval`"), "{e}");
        let e = parse("triggers: {unknown: ask}").unwrap_err();
        assert!(e.contains("unknown field `unknown`"), "{e}");
        let e = parse("gate: {unavailable: {sometimes: allow}}").unwrap_err();
        assert!(e.contains("unknown field `sometimes`"), "{e}");
        let e = parse("gate: {default: sometimes}").unwrap_err();
        assert!(e.contains("unknown variant `sometimes`"), "{e}");
        let e = parse("tools: {homelab_compose: sometimes}").unwrap_err();
        assert!(e.contains("unknown variant `sometimes`"), "{e}");
        // Variants are exact: case matters and quoting does not.
        let e = parse("gate: {default: Auto}").unwrap_err();
        assert!(e.contains("unknown variant `Auto`"), "{e}");
        assert_eq!(
            parse("gate: {default: \"auto\"}").unwrap().gate.default,
            GateSetting::Auto
        );
    }

    #[test]
    fn characterize_a_scalar_that_is_not_text_is_an_unknown_variant() {
        // characterized: an int, null or bool where an enum is expected is
        // reported as an unknown variant spelled as its source text, except
        // a null `gate.default`, which is its default.
        assert_eq!(
            parse("gate: {default: ~}").unwrap().gate.default,
            GateSetting::Auto
        );
        for (y, text) in [
            ("gate: {default: 3}", "3"),
            ("gate: {default: true}", "true"),
            ("triggers: {other: yes}", "yes"),
            ("triggers: {other: ~}", "~"),
            ("tools: {homelab_compose: ~}", "~"),
        ] {
            let e = parse(y).unwrap_err();
            assert!(e.contains(&format!("unknown variant `{text}`")), "{y}: {e}");
        }
        // A sequence where a gate kind is expected has no sensible message.
        assert!(parse("gate: {clients: {cc: [link]}}").is_err());
    }

    #[test]
    fn characterize_scalar_shapes() {
        // characterized: an int may be written in hex; a float, a quoted
        // string and a negative number are not a usize.
        assert_eq!(
            parse("gate: {elicitation_max_lines: 0x3}")
                .unwrap()
                .gate
                .elicitation_max_lines,
            3
        );
        // characterized: worded `invalid u64`, and a quoted number is read into
        // the integer
        for v in ["3.0", "-1"] {
            let e = parse(&format!("gate: {{elicitation_max_lines: {v}}}")).unwrap_err();
            assert!(e.contains("invalid u64"), "{v}: {e}");
        }
        assert_eq!(
            parse("gate: {elicitation_max_lines: \"3\"}")
                .unwrap()
                .gate
                .elicitation_max_lines,
            3
        );
        // A duration is text: a bare number is refused, a quoted one is the same as unquoted.
        let e = parse("gate: {pending_ttl: 300}").unwrap_err();
        assert!(e.contains("not <n>s"), "{e}");
        for y in ["gate: {pending_ttl: 90s}", "gate: {pending_ttl: \"90s\"}"] {
            assert_eq!(
                parse(y).unwrap().gate.pending_ttl.duration(),
                Duration::from_secs(90)
            );
        }
        // characterized: a number in a list of strings is read as its text.
        assert_eq!(
            parse("gate: {honours_flag: [1]}")
                .unwrap()
                .gate
                .honours_flag,
            ["1"]
        );
        // characterized: worded `expected sequence`
        let e = parse("gate: {honours_flag: claude-code}").unwrap_err();
        assert!(e.contains("expected sequence"), "{e}");
    }

    #[test]
    fn characterize_non_string_map_keys_are_read_as_text() {
        let a = parse("gate: {clients: {1: link}}").unwrap();
        assert_eq!(a.gate.clients["1"], GateKind::Link);
        // The key is then checked as a tool name.
        let e = parse("tools: {1: always}").unwrap_err();
        assert!(e.contains("no tool has this name"), "{e}");
    }

    #[test]
    fn characterize_repeats_anchors_tags_and_documents() {
        // characterized: a repeated key of a free map is refused by the section's
        // own parse; a repeated field of a struct is refused.
        let e = parse("gate: {clients: {cc: link, cc: link}}").unwrap_err();
        assert!(e.contains("duplicate"), "{e}");
        let e = parse("gate: {pending_ttl: 5m, pending_ttl: 6m}").unwrap_err();
        // characterized: worded `duplicate mapping key`
        assert!(e.contains("duplicate mapping key `pending_ttl`"), "{e}");
        // Anchors and tags are accepted here too (the policy file's guard refuses anchors).
        parse("gate: &a {}").unwrap();
        parse("gate: !foo {}").unwrap();
        parse("gate: {default: !!str auto}").unwrap();
        // A trailing document end marker is fine; a second document is refused.
        parse("gate: {}\n...\n").unwrap();
        assert!(!parse("gate: {}\n---\ntools: {}\n").unwrap_err().is_empty());
        // An empty flow value is a null `default`, its default.
        assert_eq!(
            parse("gate: {default:}").unwrap().gate.default,
            GateSetting::Auto
        );
        // A syntax error.
        assert!(!parse("gate: [\n").unwrap_err().is_empty());
    }
}
