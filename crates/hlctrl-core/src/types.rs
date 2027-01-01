//! JSON return types for homelab-ctrl tools.
//!
//! All structs derive Serialize/Deserialize and match the shapes in TOOLS.md.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// homelab_which
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhichResult {
    pub query: String,
    pub matches: Vec<ServiceMatch>,
    /// What matched on the nodes that run k3s ([`crate::kube::which`]),
    /// never mixed into `matches`. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kubernetes: Vec<crate::kube::KubeMatch>,
    /// Nodes the search could not reach and so did not cover. Omitted when
    /// empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedNode>,
    /// What a reachable node could not answer: its helper failed to say
    /// whether it defines the project (it is then not counted as defining
    /// it), or a match's compose path stayed root-relative because the node
    /// policy could not be read. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A node a multi-node search stepped over because it was unreachable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkippedNode {
    pub node: String,
    /// Why the node could not be reached (`error_chain` of the failure).
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceMatch {
    /// The compose project this container belongs to, from the
    /// `com.docker.compose.project` label.  Every container in a project
    /// carries the same value; `service` distinguishes them within it.
    pub project: String,
    pub service: String,
    pub node: String,
    pub container: String,
    pub state: String,
    pub status: String,
    pub image: String,
    pub compose_path: String,
    pub ports: Vec<String>,
    /// The node policy root the project lives in, as the node's helper
    /// reports it ([`crate::discovery::project_roots`], or `compose.locate`
    /// for a project with no container). Filled only where it is needed:
    /// the MCP server's authorization of a grant with a `root` rule. Not
    /// part of the result shape.
    #[serde(skip)]
    pub root: Option<String>,
}

// ---------------------------------------------------------------------------
// homelab_status
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResult {
    pub nodes: Vec<NodeStatus>,
}

/// Single-struct form for NodeStatus.
///
/// Choice: a flat struct with `reachable: bool` and optional `containers`/`error`
/// fields matches the TOOLS.md JSON example exactly without the ceremony of an
/// untagged enum (which would require two separate structs and still rely on
/// field presence for disambiguation).  `#[serde(skip_serializing_if)]` keeps
/// absent fields out of the output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers: Option<Vec<ContainerInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// What the node's k3s runs ([`crate::kube::add_status`]). Omitted on a
    /// node without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<Vec<crate::kube::KubeWorkload>>,
    /// Why `kubernetes` is missing or incomplete; `reachable` and
    /// `containers` are about Docker alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: Vec<String>,
}

// ---------------------------------------------------------------------------
// homelab_nodes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodesResult {
    pub nodes: Vec<NodeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub ssh_host: String,
    pub ssh_user: String,
    #[serde(default)]
    pub ssh_aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker_root: Option<String>,
    /// What the node's project roots live on, as the inventory declares it
    /// (`directory` when it declares nothing).
    pub filesystem: crate::fs::capability::Filesystem,
    /// What `filesystem` lets the node do
    /// ([`crate::fs::capability::Filesystem::capabilities`]); empty for a
    /// `directory` node, which has no snapshot to roll back to.
    pub capabilities: Vec<crate::fs::capability::Capability>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub enabled: bool,
    /// The node runs k3s, beside Docker or alone. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kubernetes: bool,
}

// ---------------------------------------------------------------------------
// homelab_logs
// ---------------------------------------------------------------------------

/// The log source a `homelab_logs` read came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogsSource {
    /// The node helper's `docker.logs`: the container's current logs.
    #[default]
    Docker,
    /// Loki's `query_range` ([`crate::loki`]).
    Loki,
    /// The node helper's `kube.logs`: a k3s container's current logs.
    Kubernetes,
}

pub(crate) fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One log read. A container read carries `service`; a host read carries
/// `unit` when it named one and neither when it read the whole journal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsResult {
    /// The compose service of the container read. Omitted for host logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub node: String,
    /// The systemd unit of a host read. Omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub source: LogsSource,
    /// Oldest first, each line whole and untrimmed.
    pub lines: Vec<String>,
    /// Loki only: each line's timestamp (RFC 3339 UTC, nanoseconds) at the
    /// same index. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timestamps: Vec<String>,
    /// Loki only: the limit was reached, so the window may hold more lines.
    /// Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// How many secret values the node replaced by `<redacted>` in `lines`
    /// (`docker.logs`' scrub). Always 0 for a Loki read, which the node does
    /// not scrub. Omitted when 0.
    #[serde(default, skip_serializing_if = "crate::types::is_zero")]
    pub redactions: u32,
    /// The node's scrub set was incomplete: a project or an entry it needed
    /// could not be read and was skipped (logged on the node). A value it held
    /// may be in `lines` in clear. Never set for a Loki read. Omitted when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scrub_incomplete: bool,
    /// What to know about the answer: an engine that could not be asked, or
    /// lines of more than the container named. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// homelab_inspect
// ---------------------------------------------------------------------------

/// One container's state as `homelab_inspect` and `hlctrl inspect` show it:
/// the helper's `docker.container_detail` subset, flattened. Env values the
/// helper withheld, and those a name and value-shape heuristic flags, are
/// replaced by the redaction token; other values are shown. Health-probe
/// output is masked as free text (`files::redact::mask_text`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectResult {
    pub service: String,
    pub node: String,
    #[serde(flatten)]
    pub detail: hlctrl_priv::proto::docker_ops::ContainerDetail,
    /// How many env values were masked.
    pub env_masked: usize,
}

// ---------------------------------------------------------------------------
// homelab_compose_read
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeReadResult {
    pub service: String,
    pub node: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub content: String,
}

// ---------------------------------------------------------------------------
// homelab_changelog_add / homelab_changelog_list
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogAddResult {
    pub file: String,
    pub landed: bool,
    pub via: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Markdown rules that auto-fix applied to the body before writing, e.g.
    /// `["MD009", "MD032"]`.  Empty (and omitted from JSON) when the entry was
    /// already clean.
    ///
    /// Surfaced because the stored entry may differ from what the caller
    /// submitted — an MCP client that sent a body with trailing whitespace gets
    /// told it was rewritten rather than having to diff the file to find out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules_applied: Vec<String>,
    /// `true` when the state repo could not be reached and the entry was
    /// written to the local outbox instead (`landed` is then `false`, `via`
    /// is `"queued"`, and `file` is the path the entry will take unless a
    /// file of that name appears on the remote first). The outbox pushes it
    /// when the remote is back; nothing is lost. Omitted when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub queued: bool,
    /// The outbox id of a queued entry (`homelab_changelog_list`'s `queued`
    /// rows carry the same id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_id: Option<String>,
    /// Why the entry could not be pushed now (the git failure), for a queued entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogListResult {
    pub count: usize,
    pub entries: Vec<ChangelogEntrySummary>,
    /// Entries written to the local outbox that are not on the remote yet
    /// (see [`ChangelogAddResult::queued`]); not part of `count` or `entries`,
    /// which list the clone's `changes/`. Omitted when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub queued: Vec<QueuedEntry>,
}

/// One entry waiting in the changelog outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedEntry {
    /// The outbox id.
    pub id: String,
    pub date: String,
    pub summary: String,
    /// When it was queued (RFC 3339).
    pub queued_at: String,
    /// Pushes tried since it was queued.
    pub attempts: u32,
    /// The failure of the last push, if one was tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// One changelog entry a search matched: the entry's own fields from the
/// local clone, the wiki's best-scoring `snippet` and its `score`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogSearchHit {
    pub file: String,
    pub date: String,
    pub summary: String,
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub snippet: String,
    /// The wiki's score for the passage. Absent on a keyword (degraded) hit:
    /// a keyword rank is not on the wiki's scale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
}

/// Why a search answered from the keyword fallback instead of the wiki.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradedReason {
    /// The wiki could not embed the query ([`crate::error::WikiKind::EmbeddingUnavailable`]).
    EmbeddingUnavailable,
    /// The wiki did not answer (connection failure or timeout).
    Unreachable,
    /// The wiki answered a server failure.
    Server,
    /// No wiki is configured, so there was nothing to ask.
    NotConfigured,
}

/// Marks a search answered by the controller's keyword fallback: the hits
/// are lower quality than the wiki's. Its text is fixed, never the wiki's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Degraded {
    /// Always `keyword`.
    pub mode: String,
    pub reason: DegradedReason,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogSearchResult {
    pub count: usize,
    pub hits: Vec<ChangelogSearchHit>,
    /// Present only when the keyword fallback answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded: Option<Degraded>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogEntrySummary {
    pub file: String,
    pub date: String,
    pub summary: String,
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub issues: Vec<u64>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_result_reachable_and_unreachable_roundtrip() {
        let result = StatusResult {
            nodes: vec![
                NodeStatus {
                    node: "box4".into(),
                    reachable: true,
                    containers: Some(vec![ContainerInfo {
                        name: "jellyfin".into(),
                        image: "jellyfin/jellyfin:10.9.6".into(),
                        state: "running".into(),
                        status: "Up 3 days".into(),
                        ports: vec!["8096/tcp".into()],
                    }]),
                    error: None,
                    kubernetes: None,
                    kubernetes_error: None,
                },
                NodeStatus {
                    node: "box2".into(),
                    reachable: false,
                    containers: None,
                    error: Some("ssh: timeout".into()),
                    kubernetes: None,
                    kubernetes_error: None,
                },
            ],
        };

        let json = serde_json::to_string(&result).expect("serialize");

        // Reachable node has reachable:true
        assert!(
            json.contains("\"reachable\":true"),
            "missing reachable:true in {json}"
        );
        // Unreachable node has reachable:false
        assert!(
            json.contains("\"reachable\":false"),
            "missing reachable:false in {json}"
        );
        // Unreachable node has error field
        assert!(json.contains("\"error\""), "missing error field in {json}");
        // Unreachable node does NOT have a containers field
        assert!(
            !json.contains("\"containers\":null"),
            "should skip null containers: {json}"
        );

        // Round-trip
        let back: StatusResult = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.nodes.len(), 2);
        assert!(back.nodes[0].reachable);
        assert!(!back.nodes[1].reachable);
        assert!(back.nodes[1].error.is_some());
    }

    #[test]
    fn changelog_add_result_optional_fields_skipped() {
        let r = ChangelogAddResult {
            file: "changes/2026-06-02-build-devbox.md".into(),
            landed: true,
            via: "direct".into(),
            pr_number: None,
            url: None,
            rules_applied: Vec::new(),
            queued: false,
            queue_id: None,
            queue_error: None,
        };
        let json = serde_json::to_string(&r).expect("serialize");
        assert!(
            !json.contains("pr_number"),
            "should skip None pr_number: {json}"
        );
        assert!(!json.contains("\"url\""), "should skip None url: {json}");
    }

    #[test]
    fn which_result_roundtrip() {
        let r = WhichResult {
            query: "jellyfin".into(),
            kubernetes: vec![],
            matches: vec![ServiceMatch {
                project: "jellyfin".into(),
                service: "jellyfin".into(),
                node: "box4".into(),
                container: "jellyfin".into(),
                state: "running".into(),
                status: "Up 3 days (healthy)".into(),
                image: "jellyfin/jellyfin:10.9.6".into(),
                compose_path: "/pool1/docker/data/jellyfin/compose.yaml".into(),
                ports: vec!["8096/tcp".into()],
                root: None,
            }],
            skipped: Vec::new(),
            notes: Vec::new(),
        };
        let json = serde_json::to_string(&r).expect("serialize");
        let back: WhichResult = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.query, "jellyfin");
        assert_eq!(back.matches.len(), 1);
    }
}
