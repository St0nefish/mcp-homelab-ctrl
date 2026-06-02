use serde::{Deserialize, Serialize};

/// A single homelab node as represented in `nodes.yaml`.
///
/// The `name` field is not present in the YAML value; it is injected from the
/// map key when the inventory is loaded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    /// Injected from map key — not in the YAML value itself.
    #[serde(skip_deserializing, default)]
    pub name: String,

    /// Docker context name, or `null` for non-docker nodes (e.g. firewall).
    pub context: Option<String>,

    /// Primary hostname used for SSH connections.
    pub ssh_host: String,

    /// SSH login user (e.g. `stonefish` on workstations, `deploy` in containers).
    pub ssh_user: String,

    /// Alternative hostnames / IPs for this node (used by permission-manager allowlists).
    #[serde(default)]
    pub ssh_aliases: Vec<String>,

    /// Absolute path to the Docker data root on the node, or `null` for non-docker nodes.
    pub docker_root: Option<String>,

    /// `true` if `docker_root` is on ZFS — ZFS snapshots/datasets are available,
    /// so `.bak` files are forbidden; snapshot before risky edits instead.
    #[serde(default)]
    pub zfs: bool,

    /// High-level classification of the workload types on this node.
    /// Not a service list — the live list comes from `hl which` / `hl status`.
    #[serde(default)]
    pub roles: Vec<String>,

    /// Whether this node is included in tooling and allowlists.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

/// Response type for the `nodes` tool / `hl nodes` command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodesResponse {
    pub nodes: Vec<Node>,
}

// ---------------------------------------------------------------------------
// Tool response types (Phase 2 — finalized contract)
//
// These are the structured shapes returned by `hl-core` and serialized
// verbatim by both the `hl` CLI and the MCP server. Field names match
// docs/TOOLS.md. Empty optional collections are omitted from JSON so the
// wire format stays clean (and snapshot tests stay stable).
// ---------------------------------------------------------------------------

/// A single container match for `which` (one running/stopped container that
/// matched the query on a node).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceMatch {
    /// Service name (the matched container's name).
    pub service: String,
    /// Node the container lives on.
    pub node: String,
    /// Container name as reported by `docker ps`.
    pub container: String,
    /// `running`, `exited`, `created`, etc. (the `docker ps` `State`).
    pub state: String,
    /// Human-readable status line (e.g. `Up 3 days (healthy)`).
    pub status: String,
    /// Image reference.
    pub image: String,
    /// Convention-derived compose path (`<docker_root>/<container>/compose.yaml`),
    /// ready to hand to compose tooling. `None` when the node has no `docker_root`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_path: Option<String>,
    /// Published ports, normalized (e.g. `["8096/tcp"]`).
    pub ports: Vec<String>,
}

/// Response for `which` — locate a service across nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhichResponse {
    pub query: String,
    pub matches: Vec<ServiceMatch>,
}

/// One container in a `status` listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: Vec<String>,
}

/// Per-node entry in a `status` response. Either `containers` (reachable) or
/// `error` (unreachable) is populated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers: Option<Vec<ContainerInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response for `status` — multi-node container listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    pub nodes: Vec<NodeStatus>,
}

/// Response for `logs` — tailed container log lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsResponse {
    pub service: String,
    pub node: String,
    pub lines: Vec<String>,
}

/// Response for `compose_read` — a compose file or a targeted portion of one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeReadResponse {
    pub service: String,
    pub node: String,
    pub path: String,
    /// A label describing the extracted target (e.g. `service:daedalus`),
    /// or `None` when the whole file is returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub content: String,
}

/// One entry in a changelog listing (frontmatter summary, no body).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogEntrySummary {
    /// Repo-relative path, e.g. `changes/2026-05-30-foo.md`.
    pub file: String,
    pub date: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<u64>,
}

/// Response for changelog `list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogListResponse {
    pub count: usize,
    pub entries: Vec<ChangelogEntrySummary>,
}

/// Response for changelog `show` — full entry incl. parsed frontmatter, the
/// markdown body (if any), and the raw file content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogShowResponse {
    pub file: String,
    pub date: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<u64>,
    /// Markdown body after the closing `---` (without the leading H1), if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The raw file content, verbatim.
    pub content: String,
}

/// Response for changelog `add`.
///
/// **v1 is write-only** — the entry file is written to disk but NOT committed
/// or pushed (matching the existing `hl changelog add` convention: "commits are
/// the user's call"). `landed` is therefore `false` and `via` is `"write-only"`
/// in v1; the fields exist so a future PR/auto-merge landing can populate them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogAddResponse {
    /// Repo-relative path of the written entry, e.g. `changes/2026-06-02-153000-foo.md`.
    pub file: String,
    /// Whether the entry was landed in git. Always `false` in v1 (write-only).
    pub landed: bool,
    /// How it was landed: `"write-only"` in v1.
    pub via: String,
}
