//! Which gate asks an admin session's human ([`select`]), and whether it
//! can ([`Selected::usable`]).
//!
//! The order is the design record's: `approval.gate.clients[<client_id>]`
//! (for an OAuth operator, keyed by the verified token's client) or
//! `approval.gate.static_token` (for the static token), then
//! `approval.gate.default` unless it is `auto`, then `auto`, which picks
//! elicitation when the client declared form elicitation (at `initialize`,
//! or in the `_meta` of a 2026-07-28 request),
//! else `approve_tool` when its self-declared `clientInfo.name` is in
//! `honours_flag`, else `link`. The self-declared name only chooses among
//! gates; it never skips one, and never selects `none` (D19), which only
//! those two authenticated keys can name ([`select_for`]). Selection is
//! computed per call from what the client declared ([`SessionView::of`]:
//! the request's own `_meta` on 2026-07-28, the session's `initialize` before
//! it) and the policy in force, so nothing is kept per session.
//!
//! **Per-call choice (D20).** When `auto` picks elicitation for a client
//! whose name is in `honours_flag`, the session can use both gates, and
//! each ask chooses ([`Selected::for_summary`]): elicitation when the whole
//! summary fits the dialog ([`fits_dialog`]: at most
//! `approval.gate.elicitation_max_lines` lines, each at most
//! [`DIALOG_WIDTH`] columns), else `approve_tool`, whose prompt shows the
//! whole text. Claude Code's dialog shows only the first three lines of a
//! message and cuts each at the terminal width, with no way to expand it:
//! a summary that does not fit would ask the human to approve detail they
//! cannot read. A gate forced by `clients`, `static_token` or `default`
//! is never changed per call.

use rmcp::RoleServer;
use rmcp::service::RequestContext;

use super::config::{GateKind, GateSection, GateSetting};
use crate::principal::{OperatorCredential, Principal};

/// What a client declared that selection reads: in its request's `_meta`
/// (2026-07-28 and later, which have no `initialize`) or in the
/// `initialize` of its MCP session (before that).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionView {
    /// `clientInfo.name`, self-declared.
    pub client_name: Option<String>,
    /// The client declared form elicitation (an empty `elicitation: {}`
    /// from before 2025-11-25 counts as form).
    pub form_elicitation: bool,
}

/// Whether `ctx` is a 2026-07-28 (or later) request: it declares its
/// protocol version in its own `_meta`, carries no session, and is answered
/// by returning results (an `InputRequiredResult` to ask), never by a
/// request to the client. Only the request's `_meta` decides: rmcp's
/// fallback to the session's handshake would read the stand-in `peer_info`
/// of a stateless older request.
pub fn is_mrtr(ctx: &RequestContext<RoleServer>) -> bool {
    ctx.meta
        .protocol_version()
        .is_some_and(|v| !v.has_initialize())
}

/// Whether `caps` declares form elicitation: a `form` entry, or the empty
/// `elicitation: {}` of before 2025-11-25.
fn declares_form(caps: &rmcp::model::ClientCapabilities) -> bool {
    caps.elicitation
        .as_ref()
        .is_some_and(|e| e.form.is_some() || e.url.is_none())
}

impl SessionView {
    /// What the client of `ctx` declared.
    ///
    /// A 2026-07-28 request ([`is_mrtr`]) declares it in its `_meta`
    /// (`clientInfo`, `clientCapabilities`); a client that sent none has
    /// declared nothing. An older request is read from the `initialize` of
    /// the MCP session it came on, and is the default (no name, no
    /// elicitation) outside a session (no `Mcp-Session-Id`, as on the
    /// stateless transport): rmcp gives such a request a stand-in
    /// `peer_info` whose `clientInfo` is rmcp's own build identity (`rmcp`)
    /// with no capabilities, nothing a client declared, so it is never read.
    pub fn of(ctx: &RequestContext<RoleServer>) -> Self {
        if is_mrtr(ctx) {
            return Self {
                client_name: ctx.meta.client_info().map(|i| i.name),
                form_elicitation: ctx
                    .meta
                    .client_capabilities()
                    .is_some_and(|c| declares_form(&c)),
            };
        }
        if crate::sessions::session_id(ctx).is_none() {
            return Self::default();
        }
        let peer = &ctx.peer;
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
    /// `approval.gate.static_token`.
    StaticToken,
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
    /// The gate an ask whose summary does not fit `kind`'s dialog uses
    /// instead: `approve_tool` when `auto` chose elicitation for a client in
    /// `honours_flag` (D20); `None` otherwise, a forced gate always.
    pub overflow: Option<GateKind>,
}

/// The widest line, in terminal columns, that the elicitation dialog is
/// taken to show whole. Claude Code cuts a dialog line at the terminal
/// width; 76 is an 80-column terminal, the narrowest in common use, less
/// the dialog's border and padding. A non-ASCII character counts as two
/// columns, the most one takes.
pub const DIALOG_WIDTH: usize = 76;

/// The columns `line` takes in the elicitation dialog: one for an ASCII
/// character, two for anything else, the most one character takes.
pub fn dialog_columns(line: &str) -> usize {
    line.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

/// Whether `summary` shows whole in the elicitation dialog: at most
/// `max_lines` lines (every `\n` starts one, a trailing one too), none
/// wider than [`DIALOG_WIDTH`].
pub fn fits_dialog(summary: &str, max_lines: usize) -> bool {
    let lines: Vec<&str> = summary.split('\n').collect();
    lines.len() <= max_lines && lines.iter().all(|l| dialog_columns(l) <= DIALOG_WIDTH)
}

/// Select the gate of `principal`'s session, which declared `view`: an
/// OAuth operator's by its verified `client_id`, the static token's by
/// `static_token`, then the default. A grant and the unauthenticated mode
/// name no key, so they are never `none`; a grant never meets a gate at all.
pub fn select_for(principal: &Principal, view: &SessionView, cfg: &GateSection) -> Selected {
    match principal {
        Principal::Operator {
            credential: OperatorCredential::OAuth,
            client_id,
            ..
        } => select(client_id.as_deref(), view, cfg),
        Principal::Operator {
            credential: OperatorCredential::StaticToken,
            ..
        } => match cfg.static_token {
            Some(kind) => Selected {
                kind,
                source: GateSource::StaticToken,
                overflow: None,
            },
            None => select(None, view, cfg),
        },
        Principal::Operator {
            credential: OperatorCredential::Unauthenticated,
            ..
        }
        | Principal::Grant(_) => select(None, view, cfg),
    }
}

/// Select the gate of a session whose OAuth client is `client_id` (`None`
/// when the caller has no verified client) and which declared `view`.
/// Without a `clients` entry it is never `none`: `default` cannot be.
pub fn select(client_id: Option<&str>, view: &SessionView, cfg: &GateSection) -> Selected {
    if let Some(kind) = client_id.and_then(|c| cfg.clients.get(c)) {
        return Selected {
            kind: *kind,
            source: GateSource::Client,
            overflow: None,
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
            overflow: None,
        };
    }
    let flag = honours_flag(view, cfg);
    let kind = if view.form_elicitation {
        GateKind::Elicitation
    } else if flag {
        GateKind::ApproveTool
    } else {
        GateKind::Link
    };
    Selected {
        kind,
        source: GateSource::Auto,
        overflow: (kind == GateKind::Elicitation && flag).then_some(GateKind::ApproveTool),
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
    /// Whether the session can be asked through `approve_tool`, so lists
    /// `homelab_approve`: its gate, or its overflow gate.
    pub fn offers_approve_tool(&self) -> bool {
        self.kind == GateKind::ApproveTool || self.overflow == Some(GateKind::ApproveTool)
    }

    /// The gate one ask uses, its usable gate being `usable` and its summary
    /// `summary`: the overflow gate when `usable` is elicitation and the
    /// summary does not fit the dialog ([`fits_dialog`]), else `usable`.
    pub fn for_summary(&self, usable: GateKind, summary: &str, max_lines: usize) -> GateKind {
        match self.overflow {
            Some(o) if usable == GateKind::Elicitation && !fits_dialog(summary, max_lines) => o,
            _ => usable,
        }
    }

    /// The gate, when it can ask (`none` asks nothing, so it always can).
    /// `link` cannot in this version (the approval page is not served), and
    /// never without an OAuth subject (`has_sub`), which is what a link
    /// approval is checked against.
    pub fn usable(&self, client_id: Option<&str>, has_sub: bool) -> Result<GateKind, Unavailable> {
        if self.kind != GateKind::Link {
            return Ok(self.kind);
        }
        let config = match (self.source, client_id) {
            (GateSource::StaticToken, _) => "approval.gate.static_token".to_string(),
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
            GateSource::Client | GateSource::StaticToken | GateSource::Default => {
                "this session's gate is set to `link`"
            }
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
            overflow: None,
        };
        // Both gates usable: elicitation, overflowing to approve_tool (D20).
        assert_eq!(
            pick(&view(Some("claude-code"), true)),
            Selected {
                overflow: Some(GateKind::ApproveTool),
                ..auto(GateKind::Elicitation)
            }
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
                source: GateSource::Client,
                overflow: None,
            }
        );
        assert_eq!(select(Some("cc"), &v, &c).kind, GateKind::Elicitation);
        assert_eq!(
            select(Some("unlisted"), &view(None, true), &c),
            Selected {
                kind: GateKind::ApproveTool,
                source: GateSource::Default,
                overflow: None,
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

    /// D19: `none` comes only from an authenticated identity's key: the
    /// verified OAuth client, or the static token. The self-declared
    /// `clientInfo.name` never selects it, nor does a grant or the
    /// unauthenticated mode.
    #[test]
    fn none_is_selected_only_by_an_authenticated_identity() {
        let c = GateSection {
            clients: [("dbm-id".to_string(), GateKind::None)].into(),
            static_token: Some(GateKind::None),
            ..GateSection::default()
        };
        let oauth = |client: &str| Principal::Operator {
            credential: OperatorCredential::OAuth,
            sub: Some("me".into()),
            client_id: Some(client.into()),
        };
        let v = view(Some("dbm-id"), false);
        assert_eq!(
            select_for(&oauth("dbm-id"), &v, &c),
            Selected {
                kind: GateKind::None,
                source: GateSource::Client,
                overflow: None,
            }
        );
        let st = Principal::Operator {
            credential: OperatorCredential::StaticToken,
            sub: None,
            client_id: None,
        };
        assert_eq!(
            select_for(&st, &v, &c),
            Selected {
                kind: GateKind::None,
                source: GateSource::StaticToken,
                overflow: None,
            }
        );
        // Another client that calls itself dbm-id (or anything else).
        for name in ["dbm-id", "dbm", "claude-code"] {
            let s = select_for(&oauth("cc"), &view(Some(name), false), &c);
            assert_ne!(s.kind, GateKind::None, "{name}");
        }
        let unauth = Principal::Operator {
            credential: OperatorCredential::Unauthenticated,
            sub: None,
            client_id: Some("dbm-id".into()),
        };
        assert_ne!(select_for(&unauth, &v, &c).kind, GateKind::None);
        // The static token's key is its own: without it, no `none`.
        let only_clients = GateSection {
            static_token: None,
            ..c.clone()
        };
        assert_ne!(select_for(&st, &v, &only_clients).kind, GateKind::None);
        assert_eq!(
            Selected {
                kind: GateKind::None,
                source: GateSource::Client,
                overflow: None,
            }
            .usable(Some("dbm-id"), false),
            Ok(GateKind::None)
        );
    }

    #[test]
    fn a_summary_fits_the_dialog_by_lines_and_width() {
        let three =
            "Destroy snapshot tank/a@b on box1\nWhy it asks: this tool always asks\nTool: x";
        assert!(fits_dialog(three, 3));
        assert!(!fits_dialog(three, 2));
        assert!(
            !fits_dialog(&format!("{three}\n"), 3),
            "a trailing newline is a line"
        );
        assert!(!fits_dialog(&format!("{three}\nmore"), 3));
        assert!(fits_dialog(&"x".repeat(DIALOG_WIDTH), 1));
        assert!(!fits_dialog(&"x".repeat(DIALOG_WIDTH + 1), 1));
        assert!(
            !fits_dialog(&"é".repeat(DIALOG_WIDTH / 2 + 1), 1),
            "two columns each"
        );
        assert!(!fits_dialog("", 0));
    }

    /// D20: in a session that can use both, each ask picks by its summary;
    /// a forced gate never changes.
    #[test]
    fn the_gate_is_chosen_per_summary_only_when_auto_offers_both() {
        let short = "line one\nline two\nline three";
        let long = "1\n2\n3\n4";
        let wide = "x".repeat(DIALOG_WIDTH + 1);
        let c = cfg(GateSetting::Auto, &[]);
        let both = select(None, &view(Some("claude-code"), true), &c);
        assert!(both.offers_approve_tool());
        let pick = |s: &Selected, summary: &str| s.for_summary(s.kind, summary, 3);
        assert_eq!(pick(&both, short), GateKind::Elicitation);
        assert_eq!(pick(&both, long), GateKind::ApproveTool);
        assert_eq!(pick(&both, &wide), GateKind::ApproveTool);
        assert_eq!(both.for_summary(both.kind, long, 4), GateKind::Elicitation);
        // Elicitation for a client outside honours_flag: no approve_tool.
        let only = select(None, &view(Some("other"), true), &c);
        assert!(!only.offers_approve_tool());
        assert_eq!(pick(&only, long), GateKind::Elicitation);
        // Forced elicitation, by `clients`, `static_token` or `default`.
        let forced_client = cfg(GateSetting::Auto, &[("cc", GateKind::Elicitation)]);
        let forced_default = cfg(GateSetting::Elicitation, &[]);
        let forced_static = GateSection {
            static_token: Some(GateKind::Elicitation),
            ..GateSection::default()
        };
        let st = Principal::Operator {
            credential: OperatorCredential::StaticToken,
            sub: None,
            client_id: None,
        };
        let v = view(Some("claude-code"), true);
        for s in [
            select(Some("cc"), &v, &forced_client),
            select(None, &v, &forced_default),
            select_for(&st, &v, &forced_static),
        ] {
            assert_eq!(s.overflow, None, "{s:?}");
            assert!(!s.offers_approve_tool());
            assert_eq!(pick(&s, long), GateKind::Elicitation, "{s:?}");
        }
        // Forced approve_tool lists homelab_approve and stays approve_tool.
        let at = select(None, &v, &cfg(GateSetting::ApproveTool, &[]));
        assert!(at.offers_approve_tool());
        assert_eq!(pick(&at, short), GateKind::ApproveTool);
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
            overflow: None,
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
            overflow: None,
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
                overflow: None,
            };
            assert_eq!(s.usable(None, false), Ok(kind), "no sub needed");
        }
    }
}

/// What [`SessionView::of`] reads off real rmcp transports: a request
/// outside an MCP session carries rmcp's stand-in `peer_info` (client
/// `rmcp`, no capabilities), which must never count as a client identity.
#[cfg(test)]
mod transport_tests {
    use std::sync::Arc;

    use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock};
    use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
    use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
    use serde_json::{Value, json};

    use super::*;

    /// Gates keyed on the stand-in's name: `none` for an OAuth client id
    /// `rmcp`, `approve_tool` for a self-declared `rmcp`. Neither may apply
    /// to a caller whose verified client id is `cc`.
    fn bait() -> GateSection {
        GateSection {
            clients: [("rmcp".to_string(), GateKind::None)].into(),
            honours_flag: vec!["rmcp".to_string(), "claude-code".to_string()],
            ..GateSection::default()
        }
    }

    /// One tool that answers with the view of its request and the gate it
    /// selects for an OAuth operator whose verified client is `cc`.
    #[derive(Clone)]
    struct Viewer;

    impl rmcp::ServerHandler for Viewer {
        async fn call_tool(
            &self,
            _request: CallToolRequestParams,
            ctx: RequestContext<RoleServer>,
        ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
            let view = SessionView::of(&ctx);
            let principal = Principal::Operator {
                credential: OperatorCredential::OAuth,
                sub: Some("me".into()),
                client_id: Some("cc".into()),
            };
            let selected = select_for(&principal, &view, &bait());
            let body = json!({
                "name": view.client_name,
                "form": view.form_elicitation,
                "gate": format!("{:?}", selected.kind),
            });
            Ok(CallToolResult::success(vec![ContentBlock::text(body.to_string())]).into())
        }
    }

    /// Serve [`Viewer`]; `sessions` is rmcp's legacy session mode.
    async fn serve(sessions: bool) -> String {
        let service = StreamableHttpService::new(
            || Ok(Viewer),
            Arc::new(LocalSessionManager::default()),
            StreamableHttpServerConfig::default()
                .disable_allowed_hosts()
                .with_legacy_session_mode(sessions),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
        let app = axum::Router::new().fallback_service(service);
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    /// POST `body` with `headers`; the response's session id and the
    /// JSON-RPC message answering it (a JSON body or an SSE event).
    async fn post(url: &str, headers: &[(&str, &str)], body: Value) -> (Option<String>, Value) {
        let mut req = reqwest::Client::new()
            .post(url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .body(body.to_string());
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.expect("POST");
        let session = resp
            .headers()
            .get("mcp-session-id")
            .map(|v| v.to_str().expect("ASCII").to_string());
        let text = resp.text().await.expect("body");
        let message = if text.trim_start().starts_with('{') {
            serde_json::from_str(&text).expect("JSON body")
        } else {
            text.lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .filter_map(|d| serde_json::from_str::<Value>(d.trim_start()).ok())
                .find(|m| m.get("id").is_some())
                .expect("an SSE response message")
        };
        (session, message)
    }

    /// The tool's answer in a `tools/call` response.
    fn answer(message: &Value) -> Value {
        let text = message["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("a tool result: {message}"));
        serde_json::from_str(text).expect("tool body")
    }

    fn call() -> Value {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "view", "arguments": {}}})
    }

    /// No session: neither the stand-in name nor the auto gate it would
    /// pick, and `none` only by the verified client id, which is `cc`.
    fn assert_no_identity(got: &Value) {
        assert_eq!(got["name"], Value::Null, "{got}");
        assert_eq!(got["form"], false, "{got}");
        assert_eq!(got["gate"], "Link", "{got}");
    }

    #[tokio::test]
    async fn a_stateless_request_has_no_client_identity() {
        let url = serve(false).await;
        let (session, message) =
            post(&url, &[("MCP-Protocol-Version", "2025-11-25")], call()).await;
        assert_eq!(session, None);
        assert_no_identity(&answer(&message));
    }

    /// A 2026-07-28 request (per-request `_meta`, no session) as `viewer`
    /// answers it, declaring `capabilities` and, when `name` is `Some`, a
    /// client name.
    async fn as_2026(name: Option<&str>, capabilities: Option<Value>) -> Value {
        answer(&raw_2026(name, capabilities).await)
    }

    /// The JSON-RPC message answering [`as_2026`]'s request.
    async fn raw_2026(name: Option<&str>, capabilities: Option<Value>) -> Value {
        let url = serve(true).await;
        let mut body = call();
        let mut meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28"});
        if let Some(name) = name {
            meta["io.modelcontextprotocol/clientInfo"] = json!({"name": name, "version": "1"});
        }
        if let Some(caps) = capabilities {
            meta["io.modelcontextprotocol/clientCapabilities"] = caps;
        }
        body["params"]["_meta"] = meta;
        let headers = [
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "view"),
        ];
        let (session, message) = post(&url, &headers, body).await;
        assert_eq!(session, None);
        message
    }

    /// A 2026-07-28 request declares its client name and form elicitation
    /// in its own `_meta`: they are read, with no session.
    #[tokio::test]
    async fn a_2026_request_is_read_from_its_meta() {
        let got = as_2026(
            Some("claude-code"),
            Some(json!({"elicitation": {"form": {}}})),
        )
        .await;
        assert_eq!(got["name"], "claude-code", "{got}");
        assert_eq!(got["form"], true, "{got}");
        assert_eq!(got["gate"], "Elicitation", "{got}");
    }

    /// The empty `elicitation: {}` of before 2025-11-25 counts as form; a
    /// url-only client cannot show the form, and one that declares no
    /// elicitation has declared none: the gate is `approve_tool` for a name
    /// that honours the flag, else `link`.
    #[tokio::test]
    async fn a_2026_request_reads_the_form_capability_as_a_session_does() {
        let legacy = as_2026(Some("claude-code"), Some(json!({"elicitation": {}}))).await;
        assert_eq!(legacy["form"], true, "{legacy}");
        let url_only = as_2026(
            Some("claude-code"),
            Some(json!({"elicitation": {"url": {}}})),
        )
        .await;
        assert_eq!(url_only["form"], false, "{url_only}");
        assert_eq!(url_only["gate"], "ApproveTool", "{url_only}");
        let none = as_2026(Some("someone"), Some(json!({}))).await;
        assert_eq!(none["name"], "someone", "{none}");
        assert_eq!(none["form"], false, "{none}");
        assert_eq!(none["gate"], "Link", "{none}");
    }

    /// rmcp refuses a 2026-07-28 request whose `_meta` omits the client
    /// identity or capabilities, so a handler never sees one: nothing is
    /// read from a stand-in.
    #[tokio::test]
    async fn a_2026_request_without_its_client_meta_is_refused() {
        for (name, caps) in [(None, None), (Some("claude-code"), None)] {
            let message = raw_2026(name, caps).await;
            assert_eq!(message["error"]["code"], -32602, "{message}");
        }
    }

    /// In a session the client's own `initialize` is read: its name and
    /// form elicitation pick elicitation (the stand-in never shows).
    #[tokio::test]
    async fn a_session_reads_its_initialize() {
        let url = serve(true).await;
        let init = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25",
                       "capabilities": {"elicitation": {"form": {}}},
                       "clientInfo": {"name": "claude-code", "version": "1"}}});
        let (session, _) = post(&url, &[], init).await;
        let session = session.expect("a session id");
        let sid = [("Mcp-Session-Id", session.as_str())];
        reqwest::Client::new()
            .post(&url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .header("Mcp-Session-Id", session.as_str())
            .body(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string())
            .send()
            .await
            .expect("initialized");
        let (_, message) = post(&url, &sid, call()).await;
        let got = answer(&message);
        assert_eq!(got["name"], "claude-code", "{got}");
        assert_eq!(got["form"], true, "{got}");
        assert_eq!(got["gate"], "Elicitation", "{got}");
    }
}
