//! Error types for homelab-ctrl.
//!
//! The variant names in `#[error("...")]` strings are the TOOLS.md contract:
//! `not_found`, `ambiguous`, `unreachable`, `reason_required`, `schema`,
//! `unknown_node`, `unreadable`.  Keep them exactly.

/// The `kind` of an [`HlError::Wiki`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WikiKind {
    /// 401 or 403: the token is missing or wrong.
    Unauthorized,
    /// 404: no wiki at the configured URL.
    NotFound,
    /// 429: the wiki's rate limit.
    RateLimited,
    /// 400 or 422, or the wiki refused the query itself (a filter on a field
    /// its schema does not index, an invalid argument).
    BadQuery,
    /// 5xx, or a JSON-RPC error that is not about the query.
    Server,
    /// The wiki could not embed the query: the embedding service is down or
    /// unreachable from the wiki. Distinct from `server` so a caller can tell
    /// it from a fault of the wiki itself.
    EmbeddingUnavailable,
    /// A body that is not a `search` result, or a status this client does
    /// not expect (a redirect, which it does not follow).
    BadResponse,
}

impl WikiKind {
    pub fn as_str(self) -> &'static str {
        match self {
            WikiKind::Unauthorized => "unauthorized",
            WikiKind::NotFound => "not_found",
            WikiKind::RateLimited => "rate_limited",
            WikiKind::BadQuery => "bad_query",
            WikiKind::Server => "server",
            WikiKind::EmbeddingUnavailable => "embedding_unavailable",
            WikiKind::BadResponse => "bad_response",
        }
    }

    /// The kind of an HTTP failure status.
    pub fn of_status(status: u16) -> Self {
        match status {
            401 | 403 => WikiKind::Unauthorized,
            404 => WikiKind::NotFound,
            429 => WikiKind::RateLimited,
            400 | 422 => WikiKind::BadQuery,
            500..=599 => WikiKind::Server,
            _ => WikiKind::BadResponse,
        }
    }
}

impl std::fmt::Display for WikiKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    /// SSH transport-level connection failure (refused, timeout, exit 255, etc.).
    ///
    /// `message` is the transport's own short text; `source` is the underlying
    /// cause (for `openssh`, the text of the `io::Error` carrying ssh's stderr,
    /// e.g. "Could not resolve hostname"). `Display` prints only the outer
    /// text — [`error_chain`] renders the cause at the edge where the error is
    /// shown.
    #[error("connection failed (node {node}): {message}")]
    Connection {
        node: String,
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// Remote command exited with a non-zero status code.
    #[error("remote command failed on {node} (exit {code}): {stderr}")]
    RemoteExit {
        node: String,
        code: i32,
        stderr: String,
    },
    /// Remote process was killed by a signal (exit status absent).
    #[error("remote process signaled on {node}")]
    Signaled { node: String },
    /// Failed to spawn the remote command (local or mux-level error).
    #[error("failed to spawn remote command on {node}: {reason}")]
    Spawn { node: String, reason: String },
    /// Remote command timed out.
    #[error("remote command timed out on {node}")]
    Timeout { node: String },
    #[error("quote error: {0}")]
    Quote(String),
}

impl SshError {
    /// A `Connection` failure with no underlying cause to keep.
    pub fn connection(node: impl Into<String>, message: impl Into<String>) -> Self {
        SshError::Connection {
            node: node.into(),
            message: message.into(),
            source: None,
        }
    }
}

/// Render an error and its whole `source()` chain as one line, joined with
/// `": "`. A cause whose text the previous link already contains is skipped,
/// so wrappers that interpolate their source do not print it twice.
///
/// This is an edge helper: call it where an error becomes text for a human or
/// an agent, never to build a replacement for a typed error.
pub fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    join_chain(e.to_string(), e.source())
}

fn join_chain(head: String, mut next: Option<&(dyn std::error::Error + 'static)>) -> String {
    let mut out = head;
    let mut last = out.clone();
    while let Some(err) = next {
        let text = err.to_string();
        if !last.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        last = text;
        next = err.source();
    }
    out
}

/// The `message` a `Connection` failure carries once classified as
/// [`HlError::Unreachable`]: the transport text plus the underlying cause.
fn connection_text(
    message: &str,
    source: &Option<Box<dyn std::error::Error + Send + Sync>>,
) -> String {
    let cause = source
        .as_deref()
        .map(|c| c as &(dyn std::error::Error + 'static));
    join_chain(message.to_string(), cause)
}

/// The structured detail a helper attached to an error (`error.data`, §4.5):
/// a `denied`'s `rule` and `target`, a `not_found`'s `target`. Empty for an
/// error raised on the controller.
pub type ErrorData = serde_json::Map<String, serde_json::Value>;

pub use hlctrl_priv::proto::ops::LockHolder;

use serde_json::{Value, json};

/// What an `approval_mismatch` for a differing summary hands back, so the
/// agent can retry `homelab_approve` with the server's own text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MismatchRetry {
    pub approval_id: String,
    /// The summary the server built, byte for byte.
    pub summary: String,
    /// How many more mismatches the held call survives; the next one past
    /// that discards it (`approval_stale`).
    pub mismatches_left: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum HlError {
    #[error("not_found: {message}")]
    NotFound { message: String, data: ErrorData },
    #[error("ambiguous: {message}")]
    Ambiguous {
        message: String,
        candidates: Vec<serde_json::Value>,
    },
    /// The node was not reached, or the connection to it was lost.
    ///
    /// `outcome_unknown` is set when the connection was lost after the
    /// request was sent and before its answer arrived: the node may have
    /// carried the operation out, so a mutation must be re-read, never
    /// assumed undone (nor done).
    #[error("unreachable: {node}: {message}{}", outcome_note(*.outcome_unknown))]
    Unreachable {
        node: String,
        message: String,
        outcome_unknown: bool,
    },
    /// Every relay channel to the node (`cap` of them) stayed in use for the
    /// whole wait, so the call was not started: nothing was sent, and
    /// retrying later is safe.
    #[error("channels_exhausted: {node}: all {cap} channels were in use for {waited_secs}s")]
    Busy {
        node: String,
        cap: usize,
        waited_secs: u64,
    },
    /// A lock is held by another holder: the helper's (§9.5), or the
    /// controller's deploy mutex. `holders` is the helper's report of who
    /// holds it (empty when it has none); `data` is the rest of the helper's
    /// `error.data` as sent — the `key` it could not take, `holders_known`,
    /// `holders_error`, a `reason` such as `keys_grew`.
    #[error("locked: {message}{}", render_holders(.holders, .data))]
    Locked {
        message: String,
        holders: Vec<LockHolder>,
        data: ErrorData,
    },
    #[error("reason_required")]
    ReasonRequired,
    #[error("schema: {field}: {message}")]
    Schema { field: String, message: String },
    #[error("invalid_input: {message}")]
    InvalidInput { message: String },
    /// The path guard refused the target. Carries the guard's own reason so the
    /// caller learns *why* (hardcoded floor, a block entry, or nothing allowed
    /// it) rather than only that it was refused.
    #[error("denied: {message}")]
    Denied { message: String, data: ErrorData },
    /// The operation would act on the MCP server's own compose project.
    /// Recreating or stopping that container kills the process running the
    /// operation, so the server refuses instead of attempting it.
    #[error("self_target: {message}")]
    SelfTarget { message: String },
    /// A removal reported success and the read-back after it found the thing
    /// still there. Nothing more was changed by the read-back, and nothing
    /// was undone: the caller must re-check the target rather than assume the
    /// removal happened. `data` always carries `what` (what the call was
    /// removing) and `exists: true`, plus what the call named (`path`, `name`
    /// and `key`, or `snapshot`). It is raised for both callers, from the
    /// shared core function, so the MCP tool and the CLI answer alike.
    #[error("verify_failed: {message}")]
    VerifyFailed { message: String, data: ErrorData },
    /// The compose operation would remove or recreate a docker network the
    /// MCP server's own container is attached to (`self_network`), or the
    /// server could not rule that out. The server would lose its connection
    /// to the node mid-operation, so it refuses for every caller. `data`
    /// names the node, project, op, `reason` (`removes`, `recreates` or
    /// `unknown`) and the networks.
    #[error("self_network: {message}")]
    SelfNetwork { message: String, data: ErrorData },
    /// The caller is a grant, and `op` on what the call named is not covered
    /// by any of its allow rules — or what the call named does not exist. The
    /// two are deliberately one answer: the error carries no target, so a
    /// grant cannot learn from it whether something outside its scope
    /// exists, where, or what it resolved to. Nothing was changed. The audit
    /// log records the real reason and target.
    #[error("forbidden_by_grant: the grant does not allow {op} on what the call named")]
    ForbiddenByGrant { op: String },
    /// A write was submitted against content the caller had not read, or had
    /// read before someone else changed it. `expected`/`actual` are the
    /// caller-supplied and current content hashes.
    #[error("stale_read: {message}")]
    StaleRead {
        message: String,
        expected: String,
        actual: String,
    },
    /// Candidate content failed its format check (YAML/TOML/JSON parse,
    /// `docker compose config`, `.env` syntax). The file is unchanged.
    #[error("validation_failed: {message}")]
    ValidationFailed { message: String },
    /// The 1Password CLI is absent, or its service-account token is missing,
    /// malformed or rejected. The backend cannot serve any reference.
    #[error("secret_backend_unavailable: {message}")]
    SecretBackendUnavailable { message: String },
    /// The 1Password CLI did not answer within its timeout.
    #[error("secret_backend_timeout: {message}")]
    SecretBackendTimeout { message: String },
    /// The 1Password CLI failed for a reason this code does not classify
    /// further. `op` exits `1` for everything, so the specific causes — a
    /// vault the service account was not granted, an item or field that does
    /// not exist, a rate limit — are not distinguished. Their stderr wording
    /// needs a live service account to capture.
    #[error("secret_backend_failed: {message}")]
    SecretBackendFailed { message: String },
    #[error("unknown_node: {node}")]
    UnknownNode { node: String },
    /// An SSH failure that is *not* a "we never reached the node" failure.
    ///
    /// Connection- and timeout-class failures are classified as
    /// [`HlError::Unreachable`] by the `From<SshError>` impl below; this
    /// variant carries the rest (remote command exits, signals, spawn and
    /// quoting failures).
    #[error("ssh: {0}")]
    Ssh(#[source] SshError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("gitea: {0}")]
    Gitea(String),
    /// Loki answered a query with a failure, or with a body that is not a
    /// `streams` result ([`crate::loki`]). `status` is the HTTP status when
    /// Loki answered with one; `message` is Loki's own text, at most 512
    /// bytes, and never carries Loki's URL or token; `source` is the cause
    /// when there was one (the HTTP client's error with its URL removed, or
    /// the JSON decoder's). A connection
    /// failure or a timeout is [`HlError::Unreachable`] instead.
    #[error("loki: {kind}: {message}")]
    Loki {
        kind: crate::loki::LokiErrorKind,
        status: Option<u16>,
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// The request needs Loki ([`crate::loki`]) and none is configured
    /// (no `loki.url` in `server.yaml`). Nothing was asked of any node or of Loki.
    #[error("loki_unavailable: {message}")]
    LokiUnavailable { message: String },
    /// The wiki answered a changelog search with a failure, or with a body
    /// that is not a `search` result ([`crate::changelog::search`]). `status`
    /// is the HTTP status when the wiki answered with one; `message` is the
    /// wiki's own text, at most 512 bytes, and never carries the wiki's URL or
    /// token; `source` is the cause when there was one (the HTTP client's
    /// error with its URL removed, or the JSON decoder's). A connection
    /// failure or a timeout is [`HlError::Unreachable`] instead.
    #[error("wiki: {kind}: {message}")]
    Wiki {
        kind: WikiKind,
        status: Option<u16>,
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// Lines read from Loki could not be scrubbed of the node's secret values
    /// (the helper's `secret.scrub` failed), so none are returned. `source`
    /// is why, kept whole: an unreachable node, a set the helper could not
    /// establish, a tenant refused the node-wide set.
    #[error("scrub_unavailable: {node}: {message}: {source}")]
    ScrubUnavailable {
        node: String,
        message: String,
        #[source]
        source: Box<HlError>,
    },
    #[error("git: {0}")]
    Git(String),
    /// A tool commit the write guard refused before it was made
    /// (`hlctrl_core::git::judge_diff`): it changed a path outside the
    /// tool-owned directories of the state repo, or wrote something other than
    /// a regular file. Nothing was pushed.
    #[error("write_refused: {0}")]
    WriteRefused(#[source] Box<crate::git::WriteRefused>),
    #[error("config: {0}")]
    Config(String),
    #[error("compose: {0}")]
    Compose(String),
    /// A compose operation named `services` and not one of them has a
    /// container: nothing was acted on, so the call is not a success. The
    /// whole-project form of the same operation (no services named) is never
    /// this error.
    #[error("no_matching_containers: no container of {}", services.join(", "))]
    NoMatchingContainers { services: Vec<String> },
    /// A remote command could not open a file it needed because the SSH user
    /// lacks read permission on it. `path` is the file the command named;
    /// `source` is the command failure it was recognised in, kept whole.
    ///
    /// Raised for `docker compose` reads, which open the project's compose
    /// file, `.env` and every `env_file` entry as the SSH user.
    #[error("unreadable: SSH user '{user}' cannot read {path} on {node}: {source}")]
    Unreadable {
        node: String,
        user: String,
        path: String,
        /// Boxed only to keep `HlError` small (`clippy::result_large_err`).
        #[source]
        source: Box<SshError>,
    },
    /// Filesystem-layer error (`hlctrl_core::fs`), flattened to its display
    /// text — this is the edge where an `FsError` becomes prose.
    ///
    /// `From<FsError>` re-classifies transport failures via the same
    /// `SshError` -> `HlError` path as everything else (see
    /// `From<SshError> for HlError` below) rather than routing them through
    /// this variant, so a filesystem-layer connection/timeout failure still
    /// reports as `unreachable` — whether it arrived bare (`FsError::Ssh`) or
    /// wrapped in a contextual variant (`FsError::ZfsOp`/`BtrfsOp`).
    ///
    /// The text stored here is the `FsError`'s own `Display`, which for the
    /// contextual variants is `ZFS: {context}: {source}` and for the `Multi`
    /// ones is the summary plus one line per failed item. So the whole chain
    /// — context *and* cause — reaches the operator, not just the outermost
    /// message.
    #[error("fs: {0}")]
    Fs(String),
    /// The node's helper (`hlctrl-priv`) does not serve `op`: it answered
    /// `-32601`. The one helper answer a client fails on by itself (§4.6 of
    /// `docs/decisions/node-privileged-helper.md`).
    #[error("unsupported_operation: {node}: {op}")]
    UnsupportedOperation { node: String, op: String },
    /// The node's declared filesystem cannot serve `capability`
    /// ([`crate::fs::capability::Filesystem::supports`]), so nothing was
    /// asked of it. `node` is `None` when no enabled node of the inventory
    /// serves the capability at all. Not retryable: only an inventory change
    /// alters it.
    #[error(
        "unsupported: {}",
        unsupported_message(node.as_deref(), *filesystem, *capability)
    )]
    Unsupported {
        node: Option<String>,
        filesystem: Option<crate::fs::capability::Filesystem>,
        capability: crate::fs::capability::Capability,
    },
    /// The client refused to call `op` on `node`'s helper because their
    /// schemas for it differ (§4.6): the helper's `meta.hello` reported a
    /// params digest (`params`), or a result digest this client cannot
    /// tolerate (`result`), other than this build's. Nothing was sent.
    #[error(
        "helper_schema_mismatch: {node}: {}: the helper (hlctrl-priv {helper_version}) \
         and this client ({client_version}) differ on its {} schema; refused before sending",
        .op.as_str(),
        hlctrl_priv::proto::version::schema_parts(*.params, *.result)
    )]
    HelperSchemaMismatch {
        node: String,
        op: hlctrl_priv::proto::Method,
        helper_version: String,
        client_version: String,
        params: bool,
        result: bool,
    },
    /// Any other helper failure without a dedicated variant, kept whole:
    /// code, kind, message and data (see
    /// [`crate::priv_client::map_helper_error`]).
    #[error("helper: {node}: {error}")]
    Helper {
        node: String,
        #[source]
        error: Box<hlctrl_priv::proto::HelperError>,
    },
    /// The policy `node`'s helper reported (`meta.policy_get`) does not pass
    /// validation on the controller. The node's policy is the source of its
    /// path guard and its roots, so nothing path-shaped can be sent to it.
    #[error("node_policy: {node}: {source}")]
    NodePolicy {
        node: String,
        #[source]
        source: Box<hlctrl_priv::policy::PolicyError>,
    },
    /// Reading the caller's own input stream (the local source of a helper
    /// call's stream 0) failed. The call is abandoned; nothing on `node`
    /// went wrong.
    #[error("input_stream: {node}: reading the input stream failed: {source}")]
    InputStream {
        node: String,
        #[source]
        source: std::io::Error,
    },
    /// A dataset destroy that failed at or after a step, kept whole: the
    /// steps it completed, the blockers it found, and the typed cause of the
    /// step that failed. Its code is its cause's (`From<DestroyError>`).
    #[error("{0}")]
    Destroy(#[source] Box<crate::fs::destroy::DestroyError>),
    /// A project lifecycle (`homelab_project_*`, `hlctrl project-*`) that
    /// stopped at a failed step: the whole journal (what ran, what did not,
    /// what is left) and the failed step's typed cause. Code
    /// `lifecycle_incomplete`, the journal in `data`, the cause's own
    /// envelope in `cause`.
    #[error("lifecycle_incomplete: {0}")]
    Lifecycle(#[source] Box<crate::lifecycle::LifecycleError>),
    /// An admin call needs the human's approval before it runs, and the
    /// session's gate is `approve_tool`: nothing ran. The call is held
    /// under `approval_id` until it expires; `homelab_approve` with this id
    /// and `summary` (byte for byte) runs it. `gate` names the gate; `url`
    /// is the approval page of a `link` gate.
    #[error("approval_required: {approval_id}: {summary}")]
    ApprovalRequired {
        approval_id: String,
        summary: String,
        gate: &'static str,
        url: Option<String>,
    },
    /// The human did not approve the call: `answer` is how (`declined`,
    /// `cancelled`, `no_content`, `not_approved`, `timeout`, `failed`). The
    /// answer is final: no other gate is tried. Nothing ran.
    #[error("approval_declined: {gate}: {answer}")]
    ApprovalDeclined {
        gate: &'static str,
        answer: &'static str,
    },
    /// The held call is gone: it expired, was used, or the server restarted
    /// since it was held. Nothing ran; redo the call.
    #[error("approval_expired: {message}")]
    ApprovalExpired { message: String },
    /// The approved call no longer asks the same thing (what it would act on
    /// changed between the approval and its run). Nothing ran; redo the call.
    #[error("approval_stale: {message}")]
    ApprovalStale { message: String },
    /// `homelab_approve` named a held call it may not run: the summary
    /// differs from the one the server built, or the call was held for
    /// another caller or session. The held call stays held. For a summary
    /// that differs, `retry` carries the held call's id and the summary the
    /// server built, to pass back verbatim, and how many more mismatches the
    /// call stays held for; for another caller or session it is `None`.
    #[error("approval_mismatch: {message}")]
    ApprovalMismatch {
        message: String,
        retry: Option<MismatchRetry>,
    },
    /// The call needs approval and this session has no gate that can ask
    /// for it. `reason` is a code (`link_unavailable`, `no_subject`,
    /// `no_call`, `too_many_pending`, `too_many_items`: the summary cannot
    /// show an elevated new item); `config` names the setting that
    /// changes the answer, when one does. Nothing ran.
    #[error("approval_unavailable: {reason}: {message}")]
    ApprovalUnavailable {
        reason: &'static str,
        message: String,
        config: Option<String>,
    },
    /// The caller is a grant whose rules give `op` on what the call
    /// resolved to as `approval: propose`: the grant may only propose the
    /// call (`homelab_propose`), never make it. Raised only for a target the
    /// grant's rules cover, so it tells the grant nothing it could not
    /// already name. Nothing ran.
    #[error("propose_only: the grant may only propose {op}: call homelab_propose with this call")]
    ProposeOnly { op: String },
    /// Internal to the MCP server: a call made to capture a proposal step
    /// reached its approval point and was stopped there, before acting. The
    /// proposal tool reads what the call would have asked; this error never
    /// reaches an agent as such. Nothing ran.
    #[error("proposal_captured: the call was captured for a proposal and not run")]
    ProposalCaptured,
}

impl HlError {
    /// `not_found` raised on the controller, with no helper data.
    pub fn not_found(message: impl Into<String>) -> Self {
        HlError::NotFound {
            message: message.into(),
            data: ErrorData::new(),
        }
    }

    /// `denied` raised on the controller, with no helper data.
    pub fn denied(message: impl Into<String>) -> Self {
        HlError::Denied {
            message: message.into(),
            data: ErrorData::new(),
        }
    }

    /// `denied` raised on the controller by the rule whose wire id is
    /// `rule` (`data.rule`, as a helper's denial carries it).
    pub fn denied_by(rule: &str, message: impl Into<String>) -> Self {
        let mut data = ErrorData::new();
        data.insert("rule".into(), rule.into());
        HlError::Denied {
            message: message.into(),
            data,
        }
    }

    /// `verify_failed`: a removal reported success and the read-back after it
    /// found `what` still there. `data` carries `what`, `exists: true`, and
    /// every name in `named` — what the call was removing (`path`, `name` and
    /// `key`, or `snapshot`), so the caller does not have to re-read its own
    /// request to know which target is still there.
    pub fn verify_failed(
        what: impl Into<String>,
        message: impl Into<String>,
        named: &[(&str, Value)],
    ) -> Self {
        let mut data = ErrorData::new();
        data.insert("what".into(), Value::String(what.into()));
        data.insert("exists".into(), Value::Bool(true));
        for (key, value) in named {
            data.insert((*key).to_string(), value.clone());
        }
        HlError::VerifyFailed {
            message: message.into(),
            data,
        }
    }

    /// `locked` with no holder report.
    pub fn locked(message: impl Into<String>) -> Self {
        HlError::Locked {
            message: message.into(),
            holders: Vec::new(),
            data: ErrorData::new(),
        }
    }

    /// `unreachable`: the node was not reached, so nothing ran.
    pub fn unreachable(node: impl Into<String>, message: impl Into<String>) -> Self {
        HlError::Unreachable {
            node: node.into(),
            message: message.into(),
            outcome_unknown: false,
        }
    }

    /// `unsupported`: `node`, on `filesystem`, cannot serve `capability`.
    pub fn unsupported(
        node: impl Into<String>,
        filesystem: crate::fs::capability::Filesystem,
        capability: crate::fs::capability::Capability,
    ) -> Self {
        HlError::Unsupported {
            node: Some(node.into()),
            filesystem: Some(filesystem),
            capability,
        }
    }

    /// `unsupported`: no enabled node of the inventory serves `capability`.
    pub fn unsupported_anywhere(capability: crate::fs::capability::Capability) -> Self {
        HlError::Unsupported {
            node: None,
            filesystem: None,
            capability,
        }
    }
}

/// The prose of an [`HlError::Unsupported`].
fn unsupported_message(
    node: Option<&str>,
    filesystem: Option<crate::fs::capability::Filesystem>,
    capability: crate::fs::capability::Capability,
) -> String {
    match (node, filesystem) {
        (Some(node), Some(fs)) => format!(
            "node {node:?} is declared `filesystem: {fs}`, which does not support {capability}"
        ),
        (Some(node), None) => format!("node {node:?} does not support {capability}"),
        (None, Some(fs)) => format!("`filesystem: {fs}` does not support {capability}"),
        (None, _) => {
            format!("no enabled node in the inventory has a filesystem that supports {capability}")
        }
    }
}

fn outcome_note(outcome_unknown: bool) -> &'static str {
    if outcome_unknown {
        " (the connection was lost mid-call; whether the operation took effect is unknown)"
    } else {
        ""
    }
}

/// How long ago an RFC 3339 `since` was, as `3m12s`; `None` when it does not
/// parse.
pub fn holder_age(since: &str, now: jiff::Timestamp) -> Option<String> {
    let at: jiff::Timestamp = since.parse().ok()?;
    let secs = now.duration_since(at).as_secs().max(0);
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    Some(if h > 0 {
        format!("{h}h{m:02}m")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    })
}

/// One holder as text: `mcp zfs.destroy (pid 412, 3m12s)`, with whatever of
/// the tool, op, pid and age the report has.
pub fn render_holder(h: &LockHolder, now: jiff::Timestamp) -> String {
    use hlctrl_priv::proto::ops::HolderTool;
    let mut out = String::new();
    match &h.holder {
        Some(who) => {
            out.push_str(match who.tool {
                HolderTool::Mcp => "mcp",
                HolderTool::Cli => "cli",
            });
            out.push(' ');
            out.push_str(&who.op);
        }
        None => out.push_str("unknown holder"),
    }
    out.push_str(&format!(" (pid {}", h.pid));
    if let Some(age) = h.since.as_deref().and_then(|s| holder_age(s, now)) {
        out.push_str(&format!(", {age}"));
    }
    out.push(')');
    if let Some(reason) = h.holder.as_ref().and_then(|w| w.reason.as_deref()) {
        out.push_str(&format!(": {reason}"));
    }
    out
}

/// The holders of a `locked`, as the tail of its message: who holds it, or
/// that the helper could not tell; empty when it reported neither.
fn render_holders(holders: &[LockHolder], data: &ErrorData) -> String {
    if holders.is_empty() {
        let unknown = data.get("holders_known") == Some(&Value::Bool(false));
        return match data.get("holders_error").and_then(|e| e.get("message")) {
            Some(Value::String(why)) => format!("; holders unknown: {why}"),
            _ if unknown => "; holders unknown".to_string(),
            _ => String::new(),
        };
    }
    let now = jiff::Timestamp::now();
    let list: Vec<String> = holders.iter().map(|h| render_holder(h, now)).collect();
    format!("; held by {}", list.join(", "))
}

/// Classify an [`SshError`] on its way into [`HlError`].
///
/// `Connection` and `Timeout` mean the command never ran — the node was not
/// reached — which is a distinct, machine-actionable condition from "the
/// command ran and failed". They become [`HlError::Unreachable`], the
/// `unreachable` code documented in TOOLS.md; everything else stays
/// [`HlError::Ssh`].
///
/// This is a hand-written impl rather than `#[from]` precisely so the
/// classification happens once, at the single conversion boundary, instead of
/// being re-derived at each call site.
///
/// Note that sites which construct `HlError::Ssh(..)` explicitly (rather than
/// via `?` / `.into()`) deliberately bypass this classification and report the
/// error exactly as received.
impl From<SshError> for HlError {
    fn from(e: SshError) -> Self {
        match e {
            SshError::Connection {
                node,
                message,
                source,
            } => HlError::Unreachable {
                message: connection_text(&message, &source),
                node,
                outcome_unknown: false,
            },
            SshError::Timeout { node } => HlError::Unreachable {
                node,
                message: "remote command timed out".to_string(),
                outcome_unknown: false,
            },
            other => HlError::Ssh(other),
        }
    }
}

/// Classify a [`crate::fs::error::FsError`] on its way into [`HlError`].
///
/// Classification follows the *cause*, never the wrapper, so adding context to
/// a failure never costs a caller the `unreachable` code:
///
/// - `FsError::Ssh` — a bare transport failure — is routed through
///   `From<SshError> for HlError` above, so a filesystem-layer connection or
///   timeout failure classifies as [`HlError::Unreachable`].
/// - `FsError::ZfsOp` / `FsError::BtrfsOp` carry a context *and* an
///   `SshError` cause. A nested `Connection`/`Timeout` classifies as
///   [`HlError::Unreachable`] exactly like the bare form, with the context
///   prefixed onto the message so neither half is lost — the failure this
///   guards against is an operator reading "failed to create dataset
///   tank/app" with no "connection refused", or an agent reading
///   "connection refused" with no idea which dataset.
/// - Everything else becomes [`HlError::Fs`], whose display text is the
///   `FsError`'s own and therefore already contains context *and* cause for
///   the contextual variants (`ZFS: {context}: {source}`) and every per-item
///   cause for the `Multi` ones. `HlError::Ssh` is deliberately *not* used for
///   a contextual non-transport cause: it would keep the `SshError` variant
///   but throw the context away, which is the substitution the rule forbids.
impl From<crate::fs::error::FsError> for HlError {
    fn from(e: crate::fs::error::FsError) -> Self {
        use crate::fs::error::FsError;

        // Decided on a borrow first: the `ZFS:`/`Btrfs:` label lives in the
        // variant, so destructuring before knowing the answer would lose it.
        let reached_nobody = match &e {
            FsError::ZfsOp { context, source } | FsError::BtrfsOp { context, source } => {
                match source {
                    SshError::Connection {
                        node,
                        message,
                        source,
                    } => Some(HlError::unreachable(
                        node.clone(),
                        format!("{context}: {}", connection_text(message, source)),
                    )),
                    SshError::Timeout { node } => Some(HlError::unreachable(
                        node.clone(),
                        format!("{context}: remote command timed out"),
                    )),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(unreachable) = reached_nobody {
            return unreachable;
        }

        match e {
            FsError::Ssh(ssh) => ssh.into(),
            FsError::Helper {
                label,
                context,
                source,
            } => with_context(&format!("{label}: {context}"), *source),
            other => HlError::Fs(other.to_string()),
        }
    }
}

/// Add `context` to an [`HlError`] without changing what it is: the variant,
/// and every structured field, are kept; the context is prefixed to the
/// message. Used where a layer that knows *what* was being attempted wraps a
/// cause that knows *why* it failed (an `FsError::Helper`).
pub fn with_context(context: &str, e: HlError) -> HlError {
    let at = |message: String| format!("{context}: {message}");
    match e {
        HlError::Unreachable {
            node,
            message,
            outcome_unknown,
        } => HlError::Unreachable {
            node,
            message: at(message),
            outcome_unknown,
        },
        HlError::NotFound { message, data } => HlError::NotFound {
            message: at(message),
            data,
        },
        HlError::Denied { message, data } => HlError::Denied {
            message: at(message),
            data,
        },
        HlError::Locked {
            message,
            holders,
            data,
        } => HlError::Locked {
            message: at(message),
            holders,
            data,
        },
        HlError::InvalidInput { message } => HlError::InvalidInput {
            message: at(message),
        },
        HlError::ValidationFailed { message } => HlError::ValidationFailed {
            message: at(message),
        },
        HlError::Schema { field, message } => HlError::Schema {
            field,
            message: at(message),
        },
        HlError::StaleRead {
            message,
            expected,
            actual,
        } => HlError::StaleRead {
            message: at(message),
            expected,
            actual,
        },
        HlError::Helper { node, mut error } => {
            error.message = at(std::mem::take(&mut error.message));
            HlError::Helper { node, error }
        }
        other => other,
    }
}

/// Map an [`HlError`] to the structured JSON error body of TOOLS.md:
/// `{"error": "<code>", "message": ..., <the variant's own fields>}`.
///
/// **This is the edge** `CLAUDE.md`'s *Errors Keep Their Structure* allows a
/// typed error to become text: the MCP envelope and the compose engine's
/// `RunEvent` stream both render through it. Everything below it keeps its
/// variant; here the variant becomes the `error` code an agent branches on,
/// and the message becomes prose.
///
/// - The code comes from the *cause*, not the wrapper: `From<FsError>`
///   classifies a nested transport failure as `unreachable` even when a
///   backend added "which dataset" on the way up.
/// - The message carries the whole chain.
/// - A helper's data travels: a `denied`'s `rule` (and `data`), a `locked`'s
///   `holders` (each with its `age`), an `unreachable`'s `outcome_unknown`.
/// - A policy refusal whose rule has a hint ([`crate::hints`]) carries
///   `hints` (`[{rule, usage_section, text}]`, one per distinct rule, in the
///   order the rules appear) and `hints_note`, beside its own fields. So does
///   every `unsupported_operation`, with the op as its rule: the node's
///   helper is older than this server and is to be updated
///   (`homelab_helper_update`, `hlctrl privileges --update`).
pub fn envelope(e: &HlError) -> Value {
    let mut body = body(e);
    let hints = crate::hints::hints_for(e);
    if !hints.is_empty() {
        body["hints"] = serde_json::to_value(&hints).unwrap_or(Value::Null);
        body["hints_note"] = Value::String(crate::hints::note_for(e).to_string());
    }
    body
}

/// [`envelope`] without the hints.
fn body(e: &HlError) -> Value {
    match e {
        HlError::NotFound { message, data } => with_data(
            json!({
                "error": "not_found",
                "message": message,
            }),
            data,
        ),
        HlError::Ambiguous {
            message,
            candidates,
        } => json!({
            "error": "ambiguous",
            "message": message,
            "candidates": candidates,
        }),
        HlError::Unreachable {
            node,
            message,
            outcome_unknown,
        } => {
            let mut body = json!({
                "error": "unreachable",
                "node": node,
                "message": message,
            });
            if *outcome_unknown {
                body["outcome_unknown"] = Value::Bool(true);
            }
            body
        }
        HlError::Busy {
            node,
            cap,
            waited_secs,
        } => json!({
            "error": "channels_exhausted",
            "node": node,
            "cap": cap,
            "waited_secs": waited_secs,
        }),
        HlError::ReasonRequired => json!({
            "error": "reason_required",
            "message": "a reason must be supplied for this operation",
        }),
        HlError::Schema { field, message } => json!({
            "error": "schema",
            "field": field,
            "message": message,
        }),
        HlError::UnknownNode { node } => json!({
            "error": "unknown_node",
            "node": node,
        }),
        HlError::Locked {
            message,
            holders,
            data,
        } => {
            let now = jiff::Timestamp::now();
            let rendered: Vec<Value> = holders
                .iter()
                .map(|h| {
                    let mut v = serde_json::to_value(h).unwrap_or(Value::Null);
                    if let Some(age) = h.since.as_deref().and_then(|s| holder_age(s, now)) {
                        v["age"] = Value::String(age);
                    }
                    v
                })
                .collect();
            let mut body = json!({
                "error": "locked",
                "message": format!("{message}{}", render_holders(holders, data)),
                "holders": rendered,
            });
            let mut rest = data.clone();
            rest.remove("holders");
            with_data(body.take(), &rest)
        }
        HlError::Gitea(msg) => json!({
            "error": "gitea",
            "message": msg,
        }),
        HlError::Loki {
            kind,
            status,
            message,
            source,
        } => {
            let mut body = json!({
                "error": "loki",
                "kind": kind.as_str(),
                "message": match source {
                    Some(s) => format!("{message}: {}", error_chain(s.as_ref())),
                    None => message.clone(),
                },
            });
            if let Some(status) = status {
                body["status"] = json!(status);
            }
            body
        }
        HlError::LokiUnavailable { message } => json!({
            "error": "loki_unavailable",
            "message": message,
        }),
        HlError::Wiki {
            kind,
            status,
            message,
            source,
        } => {
            let mut body = json!({
                "error": "wiki",
                "kind": kind.as_str(),
                "message": match source {
                    Some(s) => format!("{message}: {}", error_chain(s.as_ref())),
                    None => message.clone(),
                },
            });
            if let Some(status) = status {
                body["status"] = json!(status);
            }
            body
        }
        HlError::ScrubUnavailable {
            node,
            message,
            source,
        } => json!({
            "error": "scrub_unavailable",
            "message": format!("{node}: {message}: {source}"),
            "node": node,
            "cause": body(source),
        }),
        HlError::ApprovalRequired {
            approval_id,
            summary,
            gate,
            url,
        } => {
            let mut data = json!({
                "approval_id": approval_id,
                "summary": summary,
                "gate": gate,
            });
            if let Some(url) = url {
                data["url"] = json!(url);
            }
            json!({
                "error": "approval_required",
                "message": "this call needs the human's approval: call homelab_approve with \
                            data.approval_id and data.summary exactly as given",
                "data": data,
            })
        }
        HlError::ApprovalDeclined { gate, answer } => json!({
            "error": "approval_declined",
            "gate": gate,
            "answer": answer,
            "message": format!(
                "the approval asked by {gate} was not given ({answer}); nothing ran"
            ),
        }),
        HlError::ApprovalExpired { message } => json!({
            "error": "approval_expired",
            "message": message,
        }),
        HlError::ApprovalStale { message } => json!({
            "error": "approval_stale",
            "message": message,
        }),
        HlError::ProposeOnly { op } => json!({
            "error": "propose_only",
            "op": op,
            "message": format!(
                "the grant may only propose {op}, not call it: call homelab_propose with this \
                 call as a step, and the owner's approval runs it; nothing ran"
            ),
        }),
        HlError::ProposalCaptured => json!({
            "error": "proposal_captured",
            "message": "the call was captured for a proposal and not run",
        }),
        HlError::ApprovalMismatch { message, retry } => {
            let mut body = json!({
                "error": "approval_mismatch",
                "message": message,
            });
            if let Some(r) = retry {
                body["data"] = json!({
                    "approval_id": r.approval_id,
                    "summary": r.summary,
                    "mismatches_left": r.mismatches_left,
                });
            }
            body
        }
        HlError::ApprovalUnavailable {
            reason,
            message,
            config,
        } => {
            let mut body = json!({
                "error": "approval_unavailable",
                "reason": reason,
                "message": message,
            });
            if let Some(config) = config {
                body["config"] = json!(config);
            }
            body
        }
        HlError::Git(msg) => json!({
            "error": "git",
            "message": msg,
        }),
        HlError::WriteRefused(refused) => json!({
            "error": "write_refused",
            "path": refused.path,
            "reason": refused.reason.code(),
            "message": refused.to_string(),
        }),
        HlError::Config(msg) => json!({
            "error": "config",
            "message": msg,
        }),
        HlError::Ssh(ssh_err) => json!({
            "error": "ssh",
            "message": error_chain(ssh_err),
        }),
        HlError::Io(io_err) => json!({
            "error": "io",
            "message": io_err.to_string(),
        }),
        HlError::Compose(msg) => json!({
            "error": "compose",
            "message": msg,
        }),
        HlError::NoMatchingContainers { services } => json!({
            "ok": false,
            "error": "no_matching_containers",
            "reason": "no_matching_containers",
            "services": services,
            "message": format!(
                "no container of {} exists in the project, so nothing was acted on",
                services.join(", ")
            ),
        }),
        HlError::Unreadable {
            node,
            user,
            path,
            source,
        } => json!({
            "error": "unreadable",
            "node": node,
            "user": user,
            "path": path,
            "message": format!(
                "SSH user '{user}' cannot read {path}: {}",
                error_chain(&**source)
            ),
        }),
        HlError::InvalidInput { message } => json!({
            "error": "invalid_input",
            "message": message,
        }),
        HlError::Fs(msg) => json!({
            "error": "fs",
            "message": msg,
        }),
        HlError::Denied { message, data } => {
            let mut body = json!({
                "error": "denied",
                "message": message,
            });
            if let Some(rule) = data.get("rule") {
                body["rule"] = rule.clone();
            }
            with_data(body, data)
        }
        HlError::SelfTarget { message } => json!({
            "error": "self_target",
            "message": message,
        }),
        HlError::SelfNetwork { message, data } => with_data(
            json!({
                "error": "self_network",
                "message": message,
            }),
            data,
        ),
        // The read-back's own findings travel as `data`, so a caller can tell
        // "still there" from "still there, and here is the size it has".
        HlError::VerifyFailed { message, data } => with_data(
            json!({
                "error": "verify_failed",
                "message": message,
            }),
            data,
        ),
        HlError::ForbiddenByGrant { op } => json!({
            "error": "forbidden_by_grant",
            "op": op,
            "message": format!("the grant does not allow {op} on what the call named"),
        }),
        // Both hashes travel: an agent that re-reads needs to know the value it
        // presented was stale, not malformed, and an operator diagnosing a
        // concurrent write needs to see the two differ.
        HlError::StaleRead {
            message,
            expected,
            actual,
        } => json!({
            "error": "stale_read",
            "message": message,
            "expected": expected,
            "actual": actual,
        }),
        HlError::ValidationFailed { message } => json!({
            "error": "validation_failed",
            "message": message,
        }),
        // The secret backend's messages are classified, never `op`'s own
        // stderr: it echoes the reference back in its error text.
        HlError::SecretBackendUnavailable { message } => json!({
            "error": "secret_backend_unavailable",
            "message": message,
        }),
        HlError::SecretBackendTimeout { message } => json!({
            "error": "secret_backend_timeout",
            "message": message,
        }),
        HlError::SecretBackendFailed { message } => json!({
            "error": "secret_backend_failed",
            "message": message,
        }),
        HlError::UnsupportedOperation { node, op } => json!({
            "error": "unsupported_operation",
            "node": node,
            "op": op,
            "message": format!("the helper on {node} does not serve {op}"),
        }),
        HlError::Unsupported {
            node,
            filesystem,
            capability,
        } => json!({
            "error": "unsupported",
            "node": node,
            "filesystem": filesystem,
            "capability": capability,
            "message": unsupported_message(node.as_deref(), *filesystem, *capability),
        }),
        HlError::HelperSchemaMismatch {
            node,
            op,
            helper_version,
            client_version,
            params,
            result,
        } => json!({
            "error": "helper_schema_mismatch",
            "node": node,
            "op": op.as_str(),
            "helper_version": helper_version,
            "client_version": client_version,
            "params": params,
            "result": result,
            "message": e.to_string(),
        }),
        // The helper's own kind, code and data travel intact; only the
        // message is text.
        HlError::Helper { node, error } => json!({
            "error": "helper",
            "node": node,
            "kind": error.kind.as_str(),
            "code": error.code,
            "data": error.data,
            "message": error.message,
        }),
        HlError::InputStream { node, source } => json!({
            "error": "input_stream",
            "node": node,
            "message": error_chain(source),
        }),
        HlError::NodePolicy { node, source } => json!({
            "error": "node_policy",
            "node": node,
            "message": error_chain(source),
        }),
        // The cause's own code and data, with the destroy's whole message
        // (what completed, what may be gone) in place of the cause's.
        HlError::Lifecycle(l) => json!({
            "error": "lifecycle_incomplete",
            "message": e.to_string(),
            "data": l.journal.to_value(),
            "cause": envelope(&l.source),
        }),
        HlError::Destroy(d) => {
            let mut body = match d.helper_cause() {
                Some(cause) => body(cause),
                None => json!({ "error": "fs" }),
            };
            body["message"] = Value::String(d.to_string());
            body
        }
    }
}

/// `body` with a helper's `data` under `"data"`, when it has any.
fn with_data(mut body: Value, data: &ErrorData) -> Value {
    if !data.is_empty() {
        body["data"] = Value::Object(data.clone());
    }
    body
}

pub type Result<T> = std::result::Result<T, HlError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_display_contains_code() {
        let e = HlError::not_found("no such service");
        assert!(e.to_string().contains("not_found"), "got: {e}");
    }

    #[test]
    fn self_target_display_contains_code() {
        let e = HlError::SelfTarget {
            message: "mcp-hl-ctrl is this server".into(),
        };
        assert!(e.to_string().contains("self_target"), "got: {e}");
    }

    #[test]
    fn ambiguous_display_contains_code() {
        let e = HlError::Ambiguous {
            message: "multiple matches".into(),
            candidates: vec![],
        };
        assert!(e.to_string().contains("ambiguous"), "got: {e}");
    }

    #[test]
    fn unreachable_display_contains_code() {
        let e = HlError::unreachable("box4", "timeout");
        assert!(e.to_string().contains("unreachable"), "got: {e}");
        assert!(!e.to_string().contains("mid-call"), "got: {e}");
    }

    #[test]
    fn a_connection_lost_mid_call_says_the_outcome_is_unknown() {
        let e = HlError::Unreachable {
            node: "box4".into(),
            message: "the connection to the helper was lost".into(),
            outcome_unknown: true,
        };
        assert!(e.to_string().contains("unknown"), "got: {e}");
        let body = envelope(&e);
        assert_eq!(body["error"], "unreachable");
        assert_eq!(body["outcome_unknown"], true);
        assert!(
            envelope(&HlError::unreachable("a", "b"))
                .get("outcome_unknown")
                .is_none()
        );
    }

    #[test]
    fn unsupported_envelope_names_the_node_filesystem_and_capability() {
        use crate::fs::capability::{Capability, Filesystem};
        let e = HlError::unsupported("host-a", Filesystem::Directory, Capability::Snapshots);
        assert!(e.to_string().starts_with("unsupported: "), "got: {e}");
        let body = envelope(&e);
        assert_eq!(body["error"], "unsupported");
        assert_eq!(body["node"], "host-a");
        assert_eq!(body["filesystem"], "directory");
        assert_eq!(body["capability"], "snapshots");
        let msg = body["message"].as_str().unwrap();
        assert!(msg.contains("filesystem: directory"), "{msg}");

        let anywhere = envelope(&HlError::unsupported_anywhere(Capability::Datasets));
        assert_eq!(anywhere["error"], "unsupported");
        assert_eq!(anywhere["node"], Value::Null);
        assert_eq!(anywhere["capability"], "datasets");
    }

    #[test]
    fn busy_envelope_is_channels_exhausted_with_host_and_cap() {
        let e = HlError::Busy {
            node: "box4".into(),
            cap: 8,
            waited_secs: 60,
        };
        assert!(e.to_string().starts_with("channels_exhausted"), "got: {e}");
        let body = envelope(&e);
        assert_eq!(body["error"], "channels_exhausted");
        assert_eq!(body["node"], "box4");
        assert_eq!(body["cap"], 8);
        assert_eq!(body["waited_secs"], 60);
    }

    fn holder(pid: u32, op: &str, since: Option<&str>) -> LockHolder {
        use hlctrl_priv::proto::ops::{Holder, HolderTool, LockKind, LockMode, LockRef};
        LockHolder {
            key: LockRef {
                kind: LockKind::Project,
                name: "web".into(),
            },
            mode: LockMode::Ex,
            pid,
            peer_uid: Some(991),
            holder: Some(Holder {
                tool: HolderTool::Mcp,
                op: op.into(),
                reason: Some("redeploy".into()),
            }),
            since: since.map(str::to_string),
        }
    }

    #[test]
    fn locked_holders_render_tool_op_pid_and_age() {
        let now: jiff::Timestamp = "2026-10-06T12:03:12Z".parse().unwrap();
        assert_eq!(
            render_holder(
                &holder(412, "compose.up", Some("2026-10-06T12:00:00Z")),
                now
            ),
            "mcp compose.up (pid 412, 3m12s): redeploy"
        );
        let mut bare = holder(7, "x", None);
        bare.holder = None;
        assert_eq!(render_holder(&bare, now), "unknown holder (pid 7)");

        let e = HlError::Locked {
            message: "project web is held".into(),
            holders: vec![holder(412, "compose.up", Some("2026-10-06T12:00:00Z"))],
            data: serde_json::from_value(json!({
                "key": {"kind": "project", "name": "web", "mode": "ex"},
                "holders_known": true
            }))
            .unwrap(),
        };
        let text = e.to_string();
        assert!(text.contains("held by mcp compose.up (pid 412"), "{text}");
        let body = envelope(&e);
        assert_eq!(body["error"], "locked");
        assert_eq!(body["holders"][0]["pid"], 412);
        assert_eq!(body["holders"][0]["holder"]["op"], "compose.up");
        assert!(body["holders"][0]["age"].is_string(), "{body}");
        assert!(
            body["message"].as_str().unwrap().contains("pid 412"),
            "{body}"
        );
        assert_eq!(body["data"]["key"]["name"], "web", "{body}");

        let unknown = HlError::Locked {
            message: "project web is held".into(),
            holders: Vec::new(),
            data: serde_json::from_value(json!({
                "holders_known": false,
                "holders_error": {"kind": "io", "message": "/proc/locks unreadable"},
                "reason": "keys_grew"
            }))
            .unwrap(),
        };
        let text = unknown.to_string();
        assert!(
            text.contains("holders unknown: /proc/locks unreadable"),
            "{text}"
        );
        assert_eq!(envelope(&unknown)["data"]["reason"], "keys_grew");
    }

    #[test]
    fn forbidden_by_grant_carries_the_op_and_no_target() {
        let e = HlError::ForbiddenByGrant {
            op: "compose.restart".into(),
        };
        let text = e.to_string();
        assert!(text.starts_with("forbidden_by_grant: "), "{text}");
        assert!(text.contains("compose.restart"), "{text}");
        let body = envelope(&e);
        assert_eq!(body["error"], "forbidden_by_grant");
        assert_eq!(body["op"], "compose.restart");
        // The shape is the whole answer: nothing about any target.
        let mut keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["error", "message", "op"]);
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("compose.restart")
        );
        // Context never rewrites it: the op is the whole answer.
        assert!(matches!(
            with_context("ctx", e),
            HlError::ForbiddenByGrant { .. }
        ));
    }

    #[test]
    fn helper_schema_mismatch_keeps_op_and_versions() {
        let e = HlError::HelperSchemaMismatch {
            node: "box4".into(),
            op: hlctrl_priv::proto::Method::NfsdClients,
            helper_version: "0.3.4".into(),
            client_version: "0.3.8".into(),
            params: true,
            result: false,
        };
        let text = e.to_string();
        assert!(
            text.starts_with("helper_schema_mismatch: box4: nfsd.clients:"),
            "{text}"
        );
        assert!(
            text.contains("0.3.4") && text.contains("params schema"),
            "{text}"
        );
        let body = envelope(&e);
        assert_eq!(body["error"], "helper_schema_mismatch");
        assert_eq!(body["node"], "box4");
        assert_eq!(body["op"], "nfsd.clients");
        assert_eq!(body["helper_version"], "0.3.4");
        assert_eq!(body["client_version"], "0.3.8");
        assert_eq!(body["params"], true);
        assert_eq!(body["result"], false);
    }

    #[test]
    fn denied_and_not_found_keep_the_helpers_data() {
        let mut data = ErrorData::new();
        data.insert("rule".into(), "block_paths".into());
        data.insert("target".into(), "/srv/x".into());
        let body = envelope(&HlError::Denied {
            message: "blocked".into(),
            data: data.clone(),
        });
        assert_eq!(body["error"], "denied");
        assert_eq!(body["rule"], "block_paths");
        assert_eq!(body["data"]["target"], "/srv/x");
        let body = envelope(&HlError::NotFound {
            message: "gone".into(),
            data,
        });
        assert_eq!(body["data"]["target"], "/srv/x");
        assert!(envelope(&HlError::denied("x")).get("data").is_none());
    }

    // ---- refusal hints ------------------------------------------------------

    fn bind_denied(rules: &[&str]) -> HlError {
        let violations: Vec<Value> = rules
            .iter()
            .enumerate()
            .map(|(i, r)| json!({"service": "app", "kind": "bind", "path": format!("/p{i}"), "rule": r}))
            .collect();
        HlError::Helper {
            node: "box4".into(),
            error: Box::new(
                hlctrl_priv::proto::HelperError::new(
                    hlctrl_priv::proto::error::ErrorKind::BindDenied,
                    "the bind policy refuses: ...",
                )
                .with("violations", Value::Array(violations)),
            ),
        }
    }

    #[test]
    fn bind_denied_carries_one_hint_per_distinct_rule_in_order() {
        let e = bind_denied(&[
            "floor:secret_dir",
            "not_allowed",
            "floor:secret_dir",
            "io",
            "capability:privileged",
            "not_allowed",
        ]);
        let body = envelope(&e);
        // The helper's own fields are untouched.
        assert_eq!(body["error"], "helper");
        assert_eq!(body["kind"], "bind_denied");
        assert_eq!(body["data"]["violations"].as_array().unwrap().len(), 6);
        assert_eq!(body["message"], "the bind policy refuses: ...");
        let rules: Vec<&str> = body["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["rule"].as_str().unwrap())
            .collect();
        // `io` has no hint; repeats collapse onto their first appearance.
        assert_eq!(
            rules,
            ["floor:secret_dir", "not_allowed", "capability:privileged"]
        );
        assert_eq!(body["hints"][0]["usage_section"], "secrets");
        assert_eq!(
            body["hints"][0]["text"],
            crate::hints::hint(crate::hints::Refusal::BindDenied, "floor:secret_dir")
                .unwrap()
                .text
        );
        assert_eq!(body["hints_note"], crate::hints::POLICY_NOTE);
    }

    /// A tenant's `bind_denied`, annotated with what its call consulted,
    /// keeps each violation's `lift`, carries `data.allowance` and ends its
    /// hints with the one that points at it.
    #[test]
    fn a_tenant_bind_denied_envelope_carries_lift_and_allowance() {
        let mut e = bind_denied(&["floor:foreign_secret", "not_allowed"]);
        if let HlError::Helper { error, .. } = &mut e {
            error.data["violations"][0]["lift"] = json!("floor");
            error.data["violations"][1]["lift"] = json!("allowance:binds");
        }
        crate::consulted::annotate(
            &mut e,
            &crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none()),
            "box4",
            "app",
        );
        let body = envelope(&e);
        assert_eq!(body["data"]["violations"][0]["lift"], "floor");
        assert_eq!(body["data"]["violations"][1]["lift"], "allowance:binds");
        assert_eq!(body["data"]["allowance"]["entries"], json!([]));
        let rules: Vec<&str> = body["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["rule"].as_str().unwrap())
            .collect();
        assert_eq!(rules, ["floor:foreign_secret", "not_allowed", "allowance"]);
        assert_eq!(body["hints_note"], crate::hints::POLICY_NOTE);
    }

    #[test]
    fn denied_secret_dir_carries_its_hint_beside_its_rule_and_data() {
        let mut data = ErrorData::new();
        data.insert("rule".into(), "secret_dir".into());
        data.insert("target".into(), "/srv/app/secrets/x".into());
        let body = envelope(&HlError::Denied {
            message: "secret".into(),
            data,
        });
        assert_eq!(body["rule"], "secret_dir");
        assert_eq!(body["data"]["target"], "/srv/app/secrets/x");
        assert_eq!(body["message"], "secret");
        assert_eq!(
            body["hints"],
            json!([{
                "rule": "secret_dir",
                "usage_section": "secrets",
                "text": crate::hints::hint(crate::hints::Refusal::Denied, "secret_dir")
                    .unwrap()
                    .text,
            }])
        );
        assert_eq!(body["hints_note"], crate::hints::POLICY_NOTE);
    }

    #[test]
    fn refusals_without_a_known_rule_carry_no_hints() {
        for e in [
            HlError::denied("x"),
            HlError::denied_by("hard_block", "x"),
            bind_denied(&["io", "something_new"]),
            HlError::not_found("x"),
        ] {
            let body = envelope(&e);
            assert!(body.get("hints").is_none(), "{body}");
            assert!(body.get("hints_note").is_none(), "{body}");
        }
    }

    // ---- FsError::Helper keeps its cause's class ----------------------------

    #[test]
    fn a_helper_call_failure_keeps_its_class_and_gains_context() {
        use crate::fs::error::FsError;
        use hlctrl_priv::proto::{ErrorKind, HelperError};

        let down: HlError = SshError::connection("box4", "refused").into();
        match HlError::from(FsError::zfs_call("snapshot tank/app", down)) {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, "box4");
                assert!(message.contains("ZFS: snapshot tank/app"), "{message}");
                assert!(message.contains("refused"), "{message}");
            }
            other => panic!("expected unreachable, got {other:?}"),
        }

        let helper = HlError::Helper {
            node: "box4".into(),
            error: Box::new(HelperError::new(ErrorKind::Conflict, "busy").with("reason", "busy")),
        };
        match HlError::from(FsError::btrfs_call("snapshot /srv/a", helper)) {
            HlError::Helper { node, error } => {
                assert_eq!(node, "box4");
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data_str("reason"), Some("busy"));
                assert!(error.message.starts_with("Btrfs: snapshot /srv/a: "));
            }
            other => panic!("expected helper, got {other:?}"),
        }

        let gone = HlError::not_found("tank/x");
        assert!(matches!(
            HlError::from(FsError::zfs_call("get tank/x", gone)),
            HlError::NotFound { .. }
        ));
    }

    // ---- From<SshError> classification ------------------------------------

    #[test]
    fn connection_error_classifies_as_unreachable() {
        let e: HlError =
            SshError::connection("box4", "failed to connect to the remote host").into();
        match &e {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, "box4");
                assert_eq!(message, "failed to connect to the remote host");
            }
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
        // The `unreachable` code is the TOOLS.md contract.
        assert!(e.to_string().contains("unreachable"), "got: {e}");
    }

    #[test]
    fn timeout_classifies_as_unreachable() {
        let e: HlError = SshError::Timeout {
            node: "box1".into(),
        }
        .into();
        match &e {
            HlError::Unreachable { node, .. } => assert_eq!(node, "box1"),
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    #[test]
    fn remote_exit_stays_ssh_and_keeps_stderr() {
        // The command ran — that is NOT an unreachable node, and the stderr
        // must survive the conversion.
        let e: HlError = SshError::RemoteExit {
            node: "box4".into(),
            code: 1,
            stderr: "mkdir: Permission denied".into(),
        }
        .into();
        match &e {
            HlError::Ssh(SshError::RemoteExit { code, stderr, .. }) => {
                assert_eq!(*code, 1);
                assert!(stderr.contains("Permission denied"), "got: {stderr}");
            }
            other => panic!("expected HlError::Ssh(RemoteExit); got: {other:?}"),
        }
        assert!(
            !e.to_string().contains("unreachable"),
            "a failed remote command must not be reported as unreachable; got: {e}"
        );
    }

    #[test]
    fn spawn_and_signaled_stay_ssh() {
        // Spawn is a heterogeneous bucket (it also covers pipe I/O errors that
        // can occur after a connection was established), so it is deliberately
        // NOT classified as unreachable.
        let spawn: HlError = SshError::Spawn {
            node: "box4".into(),
            reason: "child I/O error".into(),
        }
        .into();
        assert!(
            matches!(spawn, HlError::Ssh(SshError::Spawn { .. })),
            "got: {spawn:?}"
        );

        let signaled: HlError = SshError::Signaled {
            node: "box4".into(),
        }
        .into();
        assert!(
            matches!(signaled, HlError::Ssh(SshError::Signaled { .. })),
            "got: {signaled:?}"
        );
    }

    #[test]
    fn reason_required_display_contains_code() {
        let e = HlError::ReasonRequired;
        assert!(e.to_string().contains("reason_required"), "got: {e}");
    }

    #[test]
    fn schema_display_contains_code() {
        let e = HlError::Schema {
            field: "date".into(),
            message: "invalid format".into(),
        };
        assert!(e.to_string().contains("schema"), "got: {e}");
    }

    #[test]
    fn unknown_node_display_contains_code() {
        let e = HlError::UnknownNode {
            node: "bogus".into(),
        };
        assert!(e.to_string().contains("unknown_node"), "got: {e}");
    }

    fn connection_with_cause(cause: &str) -> SshError {
        SshError::Connection {
            node: "box4".into(),
            message: "failed to connect to the remote host".into(),
            source: Some(Box::<dyn std::error::Error + Send + Sync>::from(cause)),
        }
    }

    #[test]
    fn error_chain_joins_sources_and_skips_repeats() {
        let e = connection_with_cause("ssh: Could not resolve hostname box4");
        // `Display` alone is the outer text; the chain adds the cause.
        assert_eq!(
            error_chain(&e),
            "connection failed (node box4): failed to connect to the remote host: \
             ssh: Could not resolve hostname box4"
        );
        let bare = SshError::connection("box4", "refused");
        assert_eq!(error_chain(&bare), bare.to_string());
    }

    #[test]
    fn connection_cause_reaches_the_unreachable_message() {
        let e: HlError = connection_with_cause("ssh: Could not resolve hostname box4").into();
        match &e {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, "box4");
                assert_eq!(
                    message,
                    "failed to connect to the remote host: ssh: Could not resolve hostname box4"
                );
            }
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    #[test]
    fn connection_cause_survives_a_contextual_fs_error() {
        let fs_err = crate::fs::error::FsError::zfs_op(
            "Failed to create dataset tank/app",
            connection_with_cause("ssh: connect to host box4 port 22: Connection refused"),
        );
        match HlError::from(fs_err) {
            HlError::Unreachable { message, .. } => {
                assert!(
                    message.contains("Failed to create dataset tank/app"),
                    "{message}"
                );
                assert!(message.contains("Connection refused"), "{message}");
            }
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    #[test]
    fn ssh_connection_display() {
        let e = SshError::connection("box4", "refused");
        assert!(e.to_string().contains("connection failed"), "got: {e}");
    }

    #[test]
    fn ssh_remote_exit_display() {
        let e = SshError::RemoteExit {
            node: "box4".into(),
            code: 1,
            stderr: "err".into(),
        };
        assert!(e.to_string().contains("remote command failed"), "got: {e}");
        assert!(e.to_string().contains("exit 1"), "got: {e}");
    }

    #[test]
    fn ssh_signaled_display() {
        let e = SshError::Signaled {
            node: "box4".into(),
        };
        assert!(e.to_string().contains("signaled"), "got: {e}");
    }

    #[test]
    fn ssh_spawn_display() {
        let e = SshError::Spawn {
            node: "box4".into(),
            reason: "mux error".into(),
        };
        assert!(e.to_string().contains("spawn"), "got: {e}");
    }

    #[test]
    fn ssh_timeout_display() {
        let e = SshError::Timeout {
            node: "box4".into(),
        };
        assert!(e.to_string().contains("timed out"), "got: {e}");
    }

    #[test]
    fn hlerror_ssh_from() {
        let ssh = SshError::Quote("bad char".into());
        let hl: HlError = ssh.into();
        assert!(hl.to_string().contains("ssh:"), "got: {hl}");
    }

    #[test]
    fn fs_display_contains_code() {
        let e = HlError::Fs("ZFS: pool tank not found".into());
        assert!(e.to_string().contains("fs:"), "got: {e}");
        assert!(e.to_string().contains("pool tank not found"), "got: {e}");
    }

    #[test]
    fn fs_error_zfs_flattens_to_fs_variant() {
        let hl: HlError = crate::fs::error::FsError::Zfs("boom".into()).into();
        match &hl {
            HlError::Fs(msg) => assert_eq!(msg, "ZFS: boom"),
            other => panic!("expected HlError::Fs; got: {other:?}"),
        }
    }

    #[test]
    fn fs_error_ssh_connection_preserves_unreachable_classification() {
        // A filesystem-layer SSH connection failure must classify exactly
        // like a bare SshError::Connection — HlError::Unreachable, not
        // HlError::Fs — so downstream `unreachable` handling still applies.
        let fs_err = crate::fs::error::FsError::Ssh(SshError::connection("box4", "refused"));
        let hl: HlError = fs_err.into();
        match &hl {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, "box4");
                assert_eq!(message, "refused");
            }
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    #[test]
    fn fs_error_ssh_remote_exit_stays_ssh_not_fs() {
        let fs_err = crate::fs::error::FsError::Ssh(SshError::RemoteExit {
            node: "box4".into(),
            code: 1,
            stderr: "denied".into(),
        });
        let hl: HlError = fs_err.into();
        assert!(
            matches!(hl, HlError::Ssh(SshError::RemoteExit { .. })),
            "got: {hl:?}"
        );
    }

    // ---- contextual FsError variants classify on their *cause* -------------
    //
    // These are the tests the whole `ZfsOp`/`BtrfsOp` shape exists for. A bare
    // `FsError::Ssh(Connection)` classifying as `unreachable` was already
    // covered above; what regressed repeatedly was the *wrapped* case, where a
    // caller added "which dataset" and the node-was-never-reached signal went
    // out with the typed error.

    #[test]
    fn fs_error_zfs_op_connection_still_classifies_as_unreachable() {
        let fs_err = crate::fs::error::FsError::zfs_op(
            "Failed to create dataset tank/app",
            SshError::connection("box4", "connection refused"),
        );
        let hl: HlError = fs_err.into();
        match &hl {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, "box4");
                // Context *and* cause: an operator told only "failed to create
                // dataset tank/app" is worse off than one who also sees the cause.
                assert!(
                    message.contains("Failed to create dataset tank/app"),
                    "the added context must survive: {message}"
                );
                assert!(
                    message.contains("connection refused"),
                    "the cause must survive: {message}"
                );
            }
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
        assert!(hl.to_string().contains("unreachable"), "got: {hl}");
    }

    #[test]
    fn fs_error_btrfs_op_timeout_still_classifies_as_unreachable() {
        let fs_err = crate::fs::error::FsError::btrfs_op(
            "Failed to create subvolume /data/app",
            SshError::Timeout {
                node: "box1".into(),
            },
        );
        let hl: HlError = fs_err.into();
        match &hl {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, "box1");
                assert!(
                    message.contains("Failed to create subvolume /data/app"),
                    "the added context must survive: {message}"
                );
                assert!(
                    message.contains("timed out"),
                    "the cause must survive: {message}"
                );
            }
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    /// A command that *ran* and failed is not an unreachable node — and the
    /// flattened message must still carry both halves.
    #[test]
    fn fs_error_zfs_op_remote_exit_is_not_unreachable_and_keeps_both_halves() {
        let fs_err = crate::fs::error::FsError::zfs_op(
            "Failed to create dataset tank/app",
            SshError::RemoteExit {
                node: "box4".into(),
                code: 1,
                stderr: "permission denied".into(),
            },
        );
        let hl: HlError = fs_err.into();
        match &hl {
            HlError::Fs(msg) => {
                assert!(
                    msg.contains("Failed to create dataset tank/app"),
                    "context lost: {msg}"
                );
                assert!(msg.contains("permission denied"), "cause lost: {msg}");
            }
            other => panic!("expected HlError::Fs; got: {other:?}"),
        }
        assert!(
            !hl.to_string().contains("unreachable"),
            "a failed remote command must not be reported as unreachable; got: {hl}"
        );
    }

    /// The `Multi` variants have one cause per item, so they do not classify
    /// to a single node — but every item's context and cause must reach the
    /// rendered message.
    #[test]
    fn fs_error_multi_flattens_with_every_item_intact() {
        use crate::fs::error::{FsError, FsFailure};

        let fs_err = FsError::ZfsMulti {
            summary: "snapshot cleanup: 2 destroy(s) failed (deleted 0 successfully)".into(),
            failures: vec![
                FsFailure::new(
                    "destroy snapshot pool/a@deploy-x",
                    SshError::RemoteExit {
                        node: "box4".into(),
                        code: 1,
                        stderr: "dataset is busy".into(),
                    },
                ),
                FsFailure::new(
                    "destroy snapshot pool/b@deploy-y",
                    SshError::connection("box4", "connection refused"),
                ),
            ],
        };
        let hl: HlError = fs_err.into();
        match &hl {
            HlError::Fs(msg) => {
                assert!(msg.contains("pool/a@deploy-x"), "item 1 lost: {msg}");
                assert!(msg.contains("dataset is busy"), "cause 1 lost: {msg}");
                assert!(msg.contains("pool/b@deploy-y"), "item 2 lost: {msg}");
                assert!(msg.contains("connection refused"), "cause 2 lost: {msg}");
            }
            other => panic!("expected HlError::Fs; got: {other:?}"),
        }
    }
}
