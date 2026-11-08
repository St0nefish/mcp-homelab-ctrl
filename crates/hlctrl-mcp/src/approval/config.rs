//! The `approval` section of `server.yaml`: which gate asks an admin
//! session's human, which tools ask, and what the `dynamic` tools ask about.
//!
//! ```yaml
//! approval:
//!   gate:
//!     default: auto              # auto | elicitation | approve_tool | link
//!     honours_flag: [claude-code]
//!     clients: {}                # oauth client_id -> elicitation | approve_tool | link
//!     pending_ttl: 5m
//!     link_ttl: 10m
//!     unavailable:               # what a call does when no gate can ask in its session
//!       dynamic: allow           # allow | refuse: a call a trigger made ask
//!       always: refuse           # allow | refuse: a call of an `always` tool
//!   tools: {}                    # tool -> always | dynamic | never (over the compiled-in table)
//!   triggers:
//!     new_network: unshared      # unshared | any | never
//!     new_bind: outside_project  # outside_project | any | never
//!     elevated: ask              # ask | never, and so on
//!     write_outside_roots: ask
//!     exec_privileged: ask
//!     self_target: ask
//!     root_itself: ask
//!     secret_delete: ask
//!     dataset_props: ask
//!     other: ask
//! ```
//!
//! Every key is optional and every level refuses an unknown key. A `tools`
//! key must name a registered tool (a former name, `ops::TOOL_ALIASES`, is
//! read as its current one), and `link_ttl` may not be shorter than
//! `pending_ttl`: both are parse errors, refusing the whole file. The
//! scalar `unavailable: allow|refuse` sets both of its keys. The
//! compiled-in modes are [`super::DEFAULT_MODES`].

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

/// `approval.gate.default`: a fixed gate, or `auto` (chosen per session from
/// what the client declared, [`super::gate::select`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateSetting {
    #[default]
    Auto,
    Elicitation,
    ApproveTool,
    Link,
}

/// A gate: how the server asks the human.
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
}

impl GateKind {
    /// The gate's name, as the config, the error envelopes and the audit
    /// rows spell it.
    pub const fn as_str(self) -> &'static str {
        match self {
            GateKind::Elicitation => "elicitation",
            GateKind::ApproveTool => "approve_tool",
            GateKind::Link => "link",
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
/// `dynamic`. Written as a map, or as one scalar that sets both.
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
    /// Both kinds set to `v` (the scalar form).
    pub const fn both(v: UnavailableGate) -> Self {
        Self {
            dynamic: v,
            always: v,
        }
    }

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
                f.write_str("allow, refuse, or a map of dynamic and always")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Unavailable, E> {
                UnavailableGate::deserialize(serde::de::value::StrDeserializer::<E>::new(v))
                    .map(Unavailable::both)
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
    pub default: GateSetting,
    /// The self-declared `clientInfo.name`s that honour the
    /// `anthropic/requiresUserInteraction` flag.
    pub honours_flag: Vec<String>,
    /// OAuth `client_id` to the gate its sessions use; `auto` is not a value.
    pub clients: BTreeMap<String, GateKind>,
    /// How long a held call (`approve_tool`) waits, and how long an
    /// elicitation waits for its answer.
    pub pending_ttl: ApprovalTtl,
    /// How long an approval link stays usable.
    pub link_ttl: ApprovalTtl,
    /// What a call does when no gate can ask in its session.
    pub unavailable: Unavailable,
}

impl Default for GateSection {
    fn default() -> Self {
        Self {
            default: GateSetting::Auto,
            honours_flag: vec!["claude-code".to_string()],
            clients: BTreeMap::new(),
            pending_ttl: ApprovalTtl(Duration::from_secs(300)),
            link_ttl: ApprovalTtl(Duration::from_secs(600)),
            unavailable: Unavailable::default(),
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
    pub write_outside_roots: Ask,
    pub exec_privileged: Ask,
    pub self_target: Ask,
    pub root_itself: Ask,
    /// `homelab_secret_delete`: every admin delete asks.
    pub secret_delete: Ask,
    /// `homelab_dataset_create`: an admin's create that uses a property a tenant
    /// could not set (the reserved `dredge:` namespace, an admin-only native
    /// property, a wider `sharenfs`). A create of ordinary properties never asks.
    pub dataset_props: Ask,
    /// Every other new out-of-scope compose item.
    pub other: Ask,
}

impl Default for Triggers {
    fn default() -> Self {
        Self {
            new_network: NetworkTrigger::Unshared,
            new_bind: BindTrigger::OutsideProject,
            elevated: Ask::Ask,
            write_outside_roots: Ask::Ask,
            exec_privileged: Ask::Ask,
            self_target: Ask::Ask,
            root_itself: Ask::Ask,
            secret_delete: Ask::Ask,
            dataset_props: Ask::Ask,
            other: Ask::Ask,
        }
    }
}

/// The `approval` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalSection {
    pub gate: GateSection,
    /// Per tool, over [`super::DEFAULT_MODES`]; keys are current tool names
    /// once [`Self::checked`] ran.
    pub tools: BTreeMap<String, ToolMode>,
    pub triggers: Triggers,
}

impl ApprovalSection {
    /// The section with every `tools` key a current tool name, or why it is
    /// refused: a key no tool answers to, `homelab_approve` (its handling is
    /// fixed), two keys naming one tool, or `link_ttl` under `pending_ttl`.
    pub fn checked(mut self) -> Result<Self, String> {
        if self.gate.link_ttl < self.gate.pending_ttl {
            return Err("approval.gate.link_ttl may not be shorter than pending_ttl".to_string());
        }
        let mut tools = BTreeMap::new();
        for (key, mode) in std::mem::take(&mut self.tools) {
            let current = crate::ops::current_tool_name(&key);
            if crate::ops::for_tool(current).is_none() {
                return Err(format!("approval.tools.{key}: no tool has this name"));
            }
            if current == super::APPROVE_TOOL {
                return Err(format!(
                    "approval.tools.{key}: {} is not configurable",
                    super::APPROVE_TOOL
                ));
            }
            if tools.insert(current.to_string(), mode).is_some() {
                return Err(format!(
                    "approval.tools.{key}: {current} is already set under another name"
                ));
            }
        }
        self.tools = tools;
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

    fn parse(yaml: &str) -> Result<ApprovalSection, String> {
        serde_yaml_ng::from_str::<ApprovalSection>(yaml)
            .map_err(|e| e.to_string())
            .and_then(ApprovalSection::checked)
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
            t.write_outside_roots,
            t.exec_privileged,
            t.self_target,
            t.root_itself,
            t.secret_delete,
            t.dataset_props,
            t.other,
        ] {
            assert_eq!(ask, Ask::Ask);
        }
    }

    #[test]
    fn every_key_parses() {
        let a = parse(
            "gate: {default: approve_tool, honours_flag: [], clients: {cc-headless: link, \
             cc: elicitation}, pending_ttl: 90s, link_ttl: 1h, unavailable: refuse}\n\
             tools: {homelab_dataset_destroy: never, homelab_docker_exec: always}\n\
             triggers: {new_network: any, new_bind: never, elevated: never, other: never, \
             dataset_props: never}\n",
        )
        .unwrap();
        assert_eq!(a.gate.default, GateSetting::ApproveTool);
        assert!(a.gate.honours_flag.is_empty());
        assert_eq!(a.gate.clients["cc-headless"], GateKind::Link);
        assert_eq!(a.gate.pending_ttl.duration(), Duration::from_secs(90));
        assert_eq!(
            a.gate.unavailable,
            Unavailable::both(UnavailableGate::Refuse)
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
                "tools: {homelab_dataset_set: never, homelab_dataset_inherit: always}",
                "already",
            ),
            ("gate: {pending_ttl: 10m, link_ttl: 5m}", "shorter"),
            ("gate: {pending_ttl: 10s}", "outside"),
            ("gate: {pending_ttl: 2h}", "outside"),
            ("gate: {pending_ttl: 5 m}", "not <n>s"),
            ("gate: {pending_ttl: 5d}", "not <n>s"),
            ("gate: {pending_ttl: -5m}", "not <n>s"),
            ("gate: {clients: {cc: auto}}", "unknown variant"),
            ("gate: {default: sometimes}", "unknown variant"),
            ("gate: {unavailable: ask}", "unknown variant"),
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

    /// D17: the map form sets each kind, a missing key keeps its default,
    /// and the D13 scalar form sets both.
    #[test]
    fn unavailable_takes_a_map_or_the_scalar_of_both() {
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
            ("gate: {unavailable: allow}", Allow, Allow),
            ("gate: {unavailable: refuse}", Refuse, Refuse),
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

    #[test]
    fn a_former_tool_name_sets_its_current_tool() {
        let a = parse("tools: {homelab_dataset_inherit: never}").unwrap();
        assert_eq!(a.tool_mode("homelab_dataset_set"), ToolMode::Never);
        assert!(!a.tools.contains_key("homelab_dataset_inherit"));
    }
}
