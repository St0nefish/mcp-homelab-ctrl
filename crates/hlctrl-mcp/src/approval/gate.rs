//! Which gate asks an admin session's human ([`select`]), and whether it
//! can ([`Selected::usable`]).
//!
//! The order is the design record's: `approval.gate.clients[<client_id>]`,
//! then `approval.gate.default` unless it is `auto`, then `auto`, which picks
//! elicitation when the client declared form elicitation at `initialize`,
//! else `approve_tool` when its self-declared `clientInfo.name` is in
//! `honours_flag`, else `link`. The self-declared name only chooses among
//! gates; it never skips one. Selection is computed per call from the
//! session's `initialize` (fixed for the session) and the policy in force,
//! so nothing is kept per session.

use rmcp::RoleServer;
use rmcp::service::Peer;

use super::config::{GateKind, GateSection, GateSetting};

/// What a session declared at `initialize` that selection reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionView {
    /// `clientInfo.name`, self-declared.
    pub client_name: Option<String>,
    /// The client declared form elicitation (an empty `elicitation: {}`
    /// from before 2025-11-25 counts as form).
    pub form_elicitation: bool,
}

impl SessionView {
    /// The view of `peer`'s `initialize`; the default (no name, no
    /// elicitation) when the session has none, as on the stateless transport.
    pub fn of(peer: &Peer<RoleServer>) -> Self {
        let Some(info) = peer.peer_info() else {
            return Self::default();
        };
        Self {
            client_name: Some(info.client_info.name.clone()),
            form_elicitation: peer
                .supported_elicitation_modes()
                .contains(&rmcp::service::ElicitationMode::Form),
        }
    }
}

/// Which setting selected the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateSource {
    /// `approval.gate.clients[<client_id>]`.
    Client,
    /// `approval.gate.default`.
    Default,
    /// `auto`, from what the client declared.
    Auto,
}

/// The gate a session uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selected {
    pub kind: GateKind,
    pub source: GateSource,
}

/// Select the gate of a session whose OAuth client is `client_id` (`None`
/// for the static token and the unauthenticated mode) and which declared
/// `view`.
pub fn select(client_id: Option<&str>, view: &SessionView, cfg: &GateSection) -> Selected {
    if let Some(kind) = client_id.and_then(|c| cfg.clients.get(c)) {
        return Selected {
            kind: *kind,
            source: GateSource::Client,
        };
    }
    let fixed = match cfg.default {
        GateSetting::Auto => None,
        GateSetting::Elicitation => Some(GateKind::Elicitation),
        GateSetting::ApproveTool => Some(GateKind::ApproveTool),
        GateSetting::Link => Some(GateKind::Link),
    };
    if let Some(kind) = fixed {
        return Selected {
            kind,
            source: GateSource::Default,
        };
    }
    let kind = if view.form_elicitation {
        GateKind::Elicitation
    } else if honours_flag(view, cfg) {
        GateKind::ApproveTool
    } else {
        GateKind::Link
    };
    Selected {
        kind,
        source: GateSource::Auto,
    }
}

/// Whether the session's self-declared name is one `honours_flag` lists.
pub fn honours_flag(view: &SessionView, cfg: &GateSection) -> bool {
    view.client_name
        .as_deref()
        .is_some_and(|n| cfg.honours_flag.iter().any(|h| h == n))
}

/// Why a selected gate cannot ask: the `approval_unavailable` envelope's
/// `reason`, message and the setting to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable {
    pub reason: &'static str,
    pub message: String,
    pub config: Option<String>,
}

impl Selected {
    /// The gate, when it can ask. `link` cannot in this version (the
    /// approval page is not served), and never without an OAuth subject
    /// (`has_sub`), which is what a link approval is checked against.
    pub fn usable(&self, client_id: Option<&str>, has_sub: bool) -> Result<GateKind, Unavailable> {
        if self.kind != GateKind::Link {
            return Ok(self.kind);
        }
        let config = match (self.source, client_id) {
            (GateSource::Client, Some(c)) => format!("approval.gate.clients.{c}"),
            (GateSource::Default, _) => "approval.gate.default".to_string(),
            (_, Some(c)) => format!("approval.gate.clients.{c} or approval.gate.default"),
            (_, None) => "approval.gate.default".to_string(),
        };
        if !has_sub {
            return Err(Unavailable {
                reason: "no_subject",
                message: "this session's gate is `link`, which needs an OAuth subject to check \
                          the approval against, and this caller has none (static token or no \
                          auth); use a gate that asks in the session (elicitation or \
                          approve_tool)"
                    .to_string(),
                config: Some(config),
            });
        }
        let why = match self.source {
            GateSource::Auto => {
                "the client declared no form elicitation and its clientInfo.name is not in \
                 approval.gate.honours_flag, so this session's gate is `link`"
            }
            GateSource::Client | GateSource::Default => "this session's gate is set to `link`",
        };
        Err(Unavailable {
            reason: "link_unavailable",
            message: format!(
                "{why}, and this server does not serve the approval page yet; set the gate to \
                 elicitation or approve_tool"
            ),
            config: Some(config),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(name: Option<&str>, form: bool) -> SessionView {
        SessionView {
            client_name: name.map(str::to_string),
            form_elicitation: form,
        }
    }

    fn cfg(default: GateSetting, clients: &[(&str, GateKind)]) -> GateSection {
        GateSection {
            default,
            clients: clients
                .iter()
                .map(|(c, k)| ((*c).to_string(), *k))
                .collect(),
            ..GateSection::default()
        }
    }

    #[test]
    fn auto_picks_elicitation_then_the_flag_then_link() {
        let c = cfg(GateSetting::Auto, &[]);
        let pick = |v: &SessionView| select(Some("cc"), v, &c);
        let auto = |kind| Selected {
            kind,
            source: GateSource::Auto,
        };
        assert_eq!(
            pick(&view(Some("claude-code"), true)),
            auto(GateKind::Elicitation)
        );
        assert_eq!(
            pick(&view(Some("other"), true)),
            auto(GateKind::Elicitation)
        );
        assert_eq!(
            pick(&view(Some("claude-code"), false)),
            auto(GateKind::ApproveTool)
        );
        assert_eq!(pick(&view(Some("other"), false)), auto(GateKind::Link));
        assert_eq!(pick(&view(None, false)), auto(GateKind::Link));
    }

    #[test]
    fn clients_beat_default_which_beats_auto() {
        let c = cfg(
            GateSetting::ApproveTool,
            &[
                ("cc-headless", GateKind::Link),
                ("cc", GateKind::Elicitation),
            ],
        );
        let v = view(Some("claude-code"), false);
        assert_eq!(
            select(Some("cc-headless"), &v, &c),
            Selected {
                kind: GateKind::Link,
                source: GateSource::Client
            }
        );
        assert_eq!(select(Some("cc"), &v, &c).kind, GateKind::Elicitation);
        assert_eq!(
            select(Some("unlisted"), &view(None, true), &c),
            Selected {
                kind: GateKind::ApproveTool,
                source: GateSource::Default
            }
        );
        // No client id (static token): `clients` cannot apply.
        assert_eq!(
            select(None, &v, &c).source,
            GateSource::Default,
            "the default applies"
        );
        let auto = cfg(GateSetting::Auto, &[("cc", GateKind::ApproveTool)]);
        assert_eq!(
            select(None, &view(Some("claude-code"), true), &auto).kind,
            GateKind::Elicitation
        );
    }

    #[test]
    fn an_empty_honours_flag_never_picks_approve_tool() {
        let c = GateSection {
            honours_flag: vec![],
            ..GateSection::default()
        };
        assert_eq!(
            select(None, &view(Some("claude-code"), false), &c).kind,
            GateKind::Link
        );
    }

    #[test]
    fn link_is_unavailable_and_names_the_setting() {
        let auto_link = Selected {
            kind: GateKind::Link,
            source: GateSource::Auto,
        };
        let e = auto_link.usable(Some("cc"), true).unwrap_err();
        assert_eq!(e.reason, "link_unavailable");
        assert_eq!(
            e.config.as_deref(),
            Some("approval.gate.clients.cc or approval.gate.default")
        );
        let e = auto_link.usable(None, false).unwrap_err();
        assert_eq!(e.reason, "no_subject");
        let forced = Selected {
            kind: GateKind::Link,
            source: GateSource::Client,
        };
        assert_eq!(
            forced
                .usable(Some("cc"), true)
                .unwrap_err()
                .config
                .as_deref(),
            Some("approval.gate.clients.cc")
        );
        for kind in [GateKind::Elicitation, GateKind::ApproveTool] {
            let s = Selected {
                kind,
                source: GateSource::Auto,
            };
            assert_eq!(s.usable(None, false), Ok(kind), "no sub needed");
        }
    }
}
