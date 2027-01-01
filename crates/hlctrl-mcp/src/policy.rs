//! The server policy, `server.yaml`: the per-operation `require_reason` and
//! `changelog` policy ([The `changelog` key](#the-changelog-key)), the
//! optional `loki` section ([The `loki` section](#the-loki-section))
//! and the `shared` set ([The `shared` section](#the-shared-section)).
//!
//! Generalizes the hardcoded compose-only `require_reason` check in
//! `main.rs` (see `docs/TOOLS.md` §Configuration) to every MCP tool, per
//! `docs/file-management-design.md` §7 ("Everything is gateable"): every
//! operation — reads included — has a `require_reason` setting, with
//! per-project overrides so a project can be locked down harder than the
//! global default.
//!
//! It also carries the `principals` section (`crate::principals`): which OAuth
//! clients may use the operator route and what each may do; and the `approval`
//! section (`crate::approval::config`): which
//! gate asks an admin session's human, and which tools ask. Separately,
//! `require_reason` is a server-enforced gate: a write tool called without a
//! `reason` fails before anything else happens. Its `shared` set feeds the
//! tenant allowance a grant's calls carry (`crate::role`).
//!
//! # Config file format
//!
//! The policy is `server.yaml` in the state clone
//! ([`SERVER_CONFIG_PATH`]), parsed as **YAML** by [`PolicyConfig::from_yaml`]
//! (anchors and aliases refused) and read by [`SharedPolicy::load`]. YAML is the
//! only format: no other file name is read.
//!
//! ```yaml
//! default:
//!   require_reason: false
//!
//! ops:
//!   compose.up:
//!     require_reason: true
//!
//! projects:
//!   hlctrl-mcp:
//!     default:
//!       require_reason: true
//!   scratch:
//!     default:
//!       changelog: never
//! ```
//!
//! The server reads it at startup and again after every push whose digest
//! differs from the last successful load; the live value is a
//! [`SharedPolicy`], swapped only after the new file parsed, so an invalid
//! file keeps the previous policy in force. An invalid or unreadable file at
//! startup stops the server.
//!
//! Absence means the same at startup and at a reload: once a file has been
//! loaded, its policy stays in force until a file that parses replaces it.
//! Every successful load copies the file to the [`last_good_file`] in
//! `HOMELAB_MCP_STATE_DIR`; a startup that finds the file absent loads that
//! copy, and a reload that finds it absent keeps the policy in memory and
//! fails (`absent`). Only when no file was ever loaded (no copy) are the
//! built-in defaults in force, and then absence is their steady state, not
//! an error. Without a state directory there is no copy, so a restart with
//! the file absent starts on the defaults. An empty file puts the defaults
//! back on purpose. `/healthz` reports which of the three is in force
//! ([`PolicySource`]).
//!
//! Every field at every level is optional; omitted fields fall through to the
//! next level in the precedence chain (see below). An empty config
//! file is `PolicyConfig::defaults()`: no op requires a reason. An unrecognized key at any level — including a
//! stale `auth_policy` or a typo such as `require_resaon` — is a parse error,
//! so a bad file never replaces the policy in force.
//!
//! # The `changelog` key
//!
//! Every level that takes `require_reason` also takes `changelog:`, the
//! owner's setting for whether a call's change is written to the changelog
//! ([`hlctrl_core::changelog::ChangelogPolicy`]):
//!
//! - `record`: record by default, a routine operation included;
//! - `on_request`: record only when the call passes `changelog: true`;
//! - `never`: record nothing, even with `changelog: true` (the outcome is
//!   `{"logged": false, "reason": "policy"}`).
//!
//! Unset at every level, the built-in default holds: the routine operations
//! (`hlctrl_core::changelog::ROUTINE_OPS`: `docker exec` and compose `stop`,
//! `restart`, `start`, `pull`, `rm`, `rmi`) record on request, every other one
//! by default. It resolves through the same four levels as `require_reason`
//! ([Precedence](#precedence)), on the same op key and resolved project.
//!
//! It applies to every caller alike, admin (operator) and tenant (grant): the
//! owner sets it, so a `never` is not a grant hiding its own changes, and the
//! audit log still records the call. A call's own `changelog: false` stays
//! operator-only. It is read by this server only: the `hlctrl` CLI reads no
//! `server.yaml` and keeps the built-in defaults.
//!
//! # The `loki` section
//!
//! `server.yaml` also holds the optional, non-secret Loki setting:
//!
//! ```yaml
//! loki:
//!   url: http://loki:3100
//! ```
//!
//! [`hlctrl_core::loki::LokiSection`] defines and validates it (required
//! `url`, `http`/`https`, no credentials, query or fragment, no other key);
//! an invalid section is an invalid file, refused like any other parse
//! error. Without the section Loki is not configured. The server's Loki
//! client ([`crate::authz::LiveLoki`], attached by
//! [`SharedPolicy::attach_loki`]) is rebuilt from the section of every
//! policy put in force and from nothing else. The client is built before
//! anything is swapped, and a file whose client cannot be built is refused
//! as an invalid one, so a reload that fails keeps both the policy and the
//! client. Reloads run one at a time under one lock, held from the client
//! build to the client swap; the policy and the client change under that
//! lock, one store after the other, so a `homelab_logs` call racing a
//! reload sees the old pair or the new section, with at most one call
//! straddling the two stores. Readers never take that lock. A client that
//! cannot be built at startup leaves Loki disabled (logged; every other tool
//! works) until a reload of a changed file or a restart. The bearer token is not
//! here: it is `LOKI_TOKEN`/`LOKI_TOKEN_FILE`, read once at startup.
//!
//! # The `shared` section
//!
//! What every tenant may use outside its projects, on every node (`all`)
//! or on one (`nodes.<node>`), on top of its grant's own allowance: the
//! "typically allowed" items, such as the reverse proxy's network.
//!
//! ```yaml
//! shared:
//!   nodes:
//!     nas: {networks: [net-traefik, net-internet]}
//! ```
//!
//! Each entry is an [`AllowanceFields`] of the helper's role protocol
//! (`hlctrl_priv::proto::role`), so it is validated by the same newtypes:
//! no wildcard, bounded lists, no unknown key. Networks are what it is for;
//! the other non-elevated kinds (volumes, binds, log drivers, the
//! contained capabilities, ...) are accepted the same way. Because it widens
//! every tenant at once, an elevated key is refused and the whole file with
//! it ([`ParseCause::Shared`]). Elevated is the helper's one definition
//! (`hlctrl_priv::baseline::item::elevated`, applied to the items each key
//! admits by `elevated_allowance`): `privileged`, `host_network`,
//! `host_namespaces`, `security_opt`, `device_cgroup_rules`, `devices`,
//! a root-equivalent `cap_add`, a bind (or bind
//! class) of the docker socket or a host directory, and a writable bind of a
//! benign host path; and `secret_mounts`, which admits no item of its
//! own. The server does not know a node's roots, so a bind grant
//! is judged only by what is elevated wherever they lie.
//! A node name the inventory does not have is warned about at each load
//! ([`PolicyConfig::unknown_shared_nodes`]), not refused. It is reloaded with
//! the rest of the file.
//!
//! # The `trusted_projects` section
//!
//! The projects the owner puts in trusted (dev/test) mode, for grant-token
//! tenants only:
//!
//! ```yaml
//! trusted_projects:
//!   - node: node6
//!     project: media-curator-test
//!     reason: LAN-only test setup; every secret in it is the test's own
//!     until: 2026-12-31T23:59:59Z
//! ```
//!
//! Each entry names a node and a compose project (keyed together), a
//! `reason` (required, non-empty) and an optional `until` (an RFC 3339
//! timestamp); no other key. A node and project listed twice, an invalid
//! project name or timestamp, or an empty reason refuses the file. An entry
//! whose `until` has passed is ignored from that moment, judged per call
//! (no reload needed). For a grant call on a listed project (every project
//! of the call listed: a call spanning two projects is trusted only when
//! both are), the tenant role's allowance carries `trusted`
//! (`crate::role`), and the helper's compose decider admits a host path of
//! the project's own tree that only its place there kept out; every floor,
//! secret check and item that names no path still holds, and the compose
//! standards are unaffected. An operator (admin) is never affected. No tool
//! writes it, and a grant cannot set it. A node name the inventory does not
//! have is warned about at each load
//! ([`PolicyConfig::unknown_trusted_nodes`]), not refused.
//!
//! # The `proposals` section
//!
//! The optional switch for durable proposals: a grant that may only
//! *propose* an op (its rule's `approval: propose`) leaves a request for the
//! owner to approve, which the server then replays.
//!
//! ```yaml
//! proposals:
//!   dashboard_bind: 0.0.0.0:8081   # reachable from the proxy's network; publish no port
//!   public_base_url: https://triage.example.org
//!   dashboard_users: [owner]
//!   pending_ttl: 7d
//!   deny_cooloff: 24h
//!   flap_window: 15m
//!   rate_cap: 20
//!   callback_allowlist:
//!     - https://courier.example.org/hooks/
//!   callbacks:
//!     courier: https://courier.example.org/hooks/triage
//! ```
//!
//! Without the section, proposals are off and their tools are not offered;
//! `proposals: {}` turns them on with every default below. Every key is
//! optional and no other key is accepted ([`ProposalsSection`]):
//!
//! - `enabled` (default `true`): `false` keeps the section but turns
//!   proposals off.
//! - `dashboard_bind`: the `ip:port` the owner's dashboard listens on
//!   (`proposals/dashboard.rs`); read once at startup (a listener cannot
//!   move on a reload). With it set, the server refuses to start without
//!   the reverse proxy's shared secret `HL_PROPOSALS_PROXY_SECRET`.
//! - `public_base_url`: the `http` or `https` origin the owner reaches the
//!   dashboard at, for links, the `Host` check and the `Origin` check of
//!   its forms; no credentials, query or fragment. A dashboard behind TLS
//!   must set it: without it the forms expect `Origin: http://<Host>`.
//! - `dashboard_users`: the `Remote-User` names the dashboard admits, matched
//!   exactly; empty or absent admits every user the proxy vouches for (so
//!   the proxy's access rule must admit only the owner). Each name is 1 to
//!   128 characters with no control character and no surrounding
//!   whitespace. Read on every request, so a reload applies at once.
//! - `pending_ttl` (default `7d`): how long a proposal waits for the owner
//!   before it expires.
//! - `deny_cooloff` (default `24h`): how long after a denial the same
//!   steps for the same source and `dedupe_key` may not be proposed again
//!   (other steps may).
//! - `flap_window` (default `15m`): how long after a source reports a
//!   proposal resolved a repeat of the same steps reopens it with its
//!   history kept.
//! - `rate_cap` (default `20`, 1 to 1000): the most proposals one grant may
//!   create in an hour.
//! - `callback_allowlist`: `http` or `https` URL prefixes a proposal's
//!   outcome may be posted to. A prefix carries no credentials, query or
//!   fragment.
//! - `callbacks`: source name to the URL the outcome of that source's
//!   proposals is posted to, signed (`proposals/notify.rs`). It is set here
//!   and nowhere else: a grant does not carry one. Each URL must be an
//!   `http` or `https` URL with a host and no credentials or fragment, and
//!   must lie under an allowlist prefix: the same scheme, host and port,
//!   and a path that begins with the prefix's path segments (a whole
//!   segment, so `https://a.example/hooks/` admits `https://a.example/hooks/x`
//!   but not `https://a.example/hooks-evil/` or `https://a.example.evil.com/`),
//!   with no `.`, `..`, encoded slash or backslash in it. The same check
//!   runs again at each send, so a reload that narrows the allowlist stops
//!   a callback. It is checked when the file is read
//!   ([`ProposalsSection::callback_url`]).
//!
//! The three durations are `<n>s`, `<n>m`, `<n>h` or `<n>d`, from 30 seconds
//! to 90 days. They are not [`crate::approval::config::ApprovalTtl`]s, whose
//! hour-long ceiling suits a prompt a person is looking at, not a request
//! that waits days. Every value is checked when the file is read
//! ([`ProposalsSection::checked`], [`ParseCause::Proposals`]); a bad one
//! refuses the whole file.
//!
//! # Operation key scheme
//!
//! Keys are `"<category>.<action>"`, category-first for readability; one
//! tool may perform several (its arguments pick which). The full set of
//! keys, every tool's assignment and the target kind each resolves to are in
//! `ops.rs` (`TOOL_OPS`); a key this module has no default for falls back to
//! the global default. The keys with built-in defaults:
//!
//! - `compose.{up,start,stop,restart,pull,rebuild,kill}` — `homelab_compose` with
//!   that `operation`; `compose.{down,rm,rmi}` — `homelab_compose_remove`
//!   with that `operation`.
//! - `file.{edit,write,attrs,remove,rename}` and `dir.{create,remove,remove_tree}` —
//!   the `homelab_file_*` tools (`dir.create` is `homelab_file_write`,
//!   `dir.remove` `homelab_file_remove` with kind `dir`, and `dir.remove_tree`
//!   that with `recursive`).
//! - `secret.{list,set}` — the `homelab_secret_*` tools.
//! - `dataset.destroy` — `homelab_dataset_destroy`. It has no project, so
//!   only the global `ops` overrides apply.
//! - `dataset.{create,share,rollback}` — the `homelab_dataset_*` tools of
//!   those names; `dataset.set` and `dataset.inherit` — `homelab_dataset_set`
//!   with and without a `value`; `snapshot.create` and `snapshot.hold` —
//!   `homelab_snapshot_create` without and with an existing `snapshot`;
//!   `snapshot.destroy` and `snapshot.release` — `homelab_snapshot_destroy`
//!   without and with `release_hold`;
//!   `docker.image_prune` — `homelab_docker_image_prune`;
//!   `docker.volume_remove` — `homelab_docker_volume_remove`;
//!   `helper.update` — `homelab_helper_update`; `sanoid.set` and `sanoid.remove` —
//!   `homelab_sanoid_set` and `homelab_sanoid_remove`. None has a project.
//!   (The read tools `docker.image_ls`, `docker.df`, `docker.volume_ls`, `helper.status`, `lock.status`, `node.stats`, `node.dataset_for_path`, `describe.read`, `describe.dataset` and `sanoid.get`, and
//!   the container reads `logs.read` and `container.inspect`, and the host
//!   journal read `logs.host_read`, are untracked and fall back to the global
//!   default.)
//! - `docker.exec` — `homelab_docker_exec`. Its project is the resolved
//!   container's compose project.
//! - `docker.copy_in` — `homelab_docker_copy_in`. Its project is the resolved
//!   container's compose project.
//! - `compose.oneshot` — `homelab_compose_run`. Its project is the resolved
//!   compose project.
//! - `compose.job` — `homelab_job_start`. Its project is the resolved
//!   compose project.
//! - `job.read` — `homelab_job_status`. Its project is the resolved compose
//!   project.
//! - `job.remove` — `homelab_job_remove`. Its project is the resolved compose
//!   project.
//! - `kube.apply`, `kube.scale`, `kube.remove`, `kube.exec`,
//!   `kube.copy_in`, `kube.pull`, `kube.create`, `kube.build`, `kube.job`, `kube.job_remove` — the `homelab_k3s_*` tools. They have no project.
//! - `changelog.add` — `homelab_changelog_add`. (`changelog.list`/`.show` are
//!   read-only and untracked here; they fall back to the global default,
//!   which matches their current unauthenticated behaviour.)
//!
//! # Precedence
//!
//! `require_reason` resolution (and, separately, `changelog` resolution)
//! walks a four-level chain and stops at the first level that sets it:
//!
//! 1. `projects[<project>].ops[<op>]` — per-project, per-op override.
//! 2. `projects[<project>].default` — per-project default (applies to every
//!    op in that project unless overridden by 1).
//! 3. `ops[<op>]` — global per-op override.
//! 4. `default` — global default.
//!
//! Note step 2 outranks step 3: a project's blanket default beats a *global*
//! per-op setting, but loses to that *same project's* own per-op override.
//! This is intentional — see `project_default_beats_global_per_op` below —
//! and is what makes "lock this whole project down" (design §7's
//! `hlctrl-mcp`-own-project case) actually stick without having to restate it
//! per op.
//!
//! `project` is the compose project the call's service RESOLVED to (the
//! `com.docker.compose.project` label discovery reported, or the project the
//! node's helper located), never the caller's own string: a fuzzy or aliased
//! service name resolving to a project is held to that project's overrides.
//! It is `None` when the call isn't associated with a project (most calls);
//! only steps 3-4 apply in that case. An unknown op key simply misses
//! every map lookup and falls through to the global default — it never
//! panics.
//!
//! # Defaults
//!
//! Every op defaults to `require_reason: false`, for every caller:
//! `server.yaml` opts an op or a project in. A grant's change needs a
//! `reason` whatever this policy says (`main.rs` `grant_reason_missing`).
//! No op has a `changelog` setting by default (the built-in routine set
//! decides, [The `changelog` key](#the-changelog-key)).
//! `homelab_changelog_add`'s `reason` is a mandatory schema field of its
//! own, not gated through this mechanism.

use hlctrl_core::file_rules::FileRules;
use hlctrl_core::standards::StandardsConfig;
use std::{
    collections::HashMap,
    fmt, fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use hlctrl_core::changelog::ChangelogPolicy;
use hlctrl_core::loki::LokiSection;
use hlctrl_priv::proto::role::AllowanceFields;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::approval::config::ApprovalSection;
use crate::principals::PrincipalsSection;
use crate::propagate::file_digest;

/// Where the server's policy lives, relative to the state clone.
pub const SERVER_CONFIG_PATH: &str = hlctrl_core::config::SERVER_CONFIG_FILE;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// The resolved policy for one operation call: whether a `reason` argument is
/// required, and the owner's changelog setting for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpPolicy {
    pub require_reason: bool,
    /// The `changelog:` setting ([The `changelog` key](#the-changelog-key));
    /// `None` when no level sets one, and the built-in default
    /// ([`hlctrl_core::changelog::ROUTINE_OPS`]) decides.
    pub changelog: Option<ChangelogPolicy>,
}

/// A partial policy override: a field left `None` falls through to the next
/// level in the precedence chain. This is the shape used for `default` and
/// every entry in `ops` / `projects.*.ops` in the config file.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct OpOverride {
    require_reason: Option<bool>,
    changelog: Option<ChangelogPolicy>,
}

impl OpOverride {
    /// Merge `other` on top of `self`: fields set in `other` win, fields left
    /// `None` in `other` keep `self`'s value.
    fn merged_with(self, other: OpOverride) -> OpOverride {
        OpOverride {
            require_reason: other.require_reason.or(self.require_reason),
            changelog: other.changelog.or(self.changelog),
        }
    }
}

/// Per-project policy: a project-wide default plus per-op overrides scoped
/// to that project.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ProjectPolicy {
    // A null section (`default:` with no value) is its default, as an absent
    // one is (`hlctrl_priv::yaml::null_default`).
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    default: OpOverride,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    ops: HashMap<String, OpOverride>,
}

/// Raw, on-disk shape of the config file (before merging onto the built-in
/// defaults). Every field is optional so an empty `{}` is a valid config that
/// reproduces the built-in defaults untouched.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPolicyConfig {
    // A null section (`ops:` with no value, or `ops: ~`) is its default, as
    // an absent one is (`hlctrl_priv::yaml::null_default`).
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    default: OpOverride,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    ops: HashMap<String, OpOverride>,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    projects: HashMap<String, ProjectPolicy>,
    loki: Option<LokiSection>,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    shared: SharedSection,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    approval: ApprovalSection,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    principals: PrincipalsSection,
    standards: Option<StandardsConfig>,
    file_rules: Option<FileRules>,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    trusted_projects: Vec<RawTrustedProject>,
    proposals: Option<ProposalsSection>,
}

/// A span of time in the `proposals` section: `<n>s`, `<n>m`, `<n>h` or
/// `<n>d`, from [`ProposalDuration::MIN`] to [`ProposalDuration::MAX`].
/// Read exactly as written: no whitespace, no other unit, no sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProposalDuration(std::time::Duration);

impl ProposalDuration {
    pub const MIN: std::time::Duration = std::time::Duration::from_secs(30);
    pub const MAX: std::time::Duration = std::time::Duration::from_secs(90 * 86_400);

    pub const fn from_secs(secs: u64) -> Self {
        Self(std::time::Duration::from_secs(secs))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("{text:?} is not <n>s, <n>m, <n>h or <n>d");
        let Some(unit) = text.chars().last() else {
            return Err(bad());
        };
        let digits = &text[..text.len() - unit.len_utf8()];
        let scale = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(bad()),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let n: u64 = digits
            .parse()
            .map_err(|_| format!("{text:?} is out of range"))?;
        let d = std::time::Duration::from_secs(n.saturating_mul(scale));
        if !(Self::MIN..=Self::MAX).contains(&d) {
            return Err(format!("{text:?} is outside 30s..90d"));
        }
        Ok(Self(d))
    }

    pub const fn duration(self) -> std::time::Duration {
        self.0
    }
}

impl<'de> Deserialize<'de> for ProposalDuration {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The `proposals` section (see the module doc). Its presence is what turns
/// proposals on; every key is optional.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProposalsSection {
    /// `false` keeps the section and turns proposals off.
    pub enabled: bool,
    /// Where the owner's dashboard listens. Startup-only.
    pub dashboard_bind: Option<std::net::SocketAddr>,
    /// The origin the owner reaches the dashboard at.
    pub public_base_url: Option<String>,
    /// The `Remote-User` names the dashboard admits; empty admits any.
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub dashboard_users: Vec<String>,
    /// How long a proposal waits for the owner before it expires.
    pub pending_ttl: ProposalDuration,
    /// How long after a denial the same steps for the same source and key may
    /// not be proposed again.
    pub deny_cooloff: ProposalDuration,
    /// How long after a resolve a repeat of the same steps reopens the
    /// proposal.
    pub flap_window: ProposalDuration,
    /// The most proposals one grant may create per hour.
    pub rate_cap: u32,
    /// URL prefixes a proposal's outcome may be posted to.
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub callback_allowlist: Vec<String>,
    /// Source name to the URL its proposals' outcomes are posted to; each
    /// must lie under a `callback_allowlist` prefix.
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub callbacks: std::collections::BTreeMap<String, String>,
}

/// The most `rate_cap` may be.
const MAX_PROPOSAL_RATE_CAP: u32 = 1000;

impl Default for ProposalsSection {
    fn default() -> Self {
        Self {
            enabled: true,
            dashboard_bind: None,
            public_base_url: None,
            dashboard_users: Vec::new(),
            pending_ttl: ProposalDuration::from_secs(7 * 86_400),
            deny_cooloff: ProposalDuration::from_secs(86_400),
            flap_window: ProposalDuration::from_secs(15 * 60),
            rate_cap: 20,
            callback_allowlist: Vec::new(),
            callbacks: std::collections::BTreeMap::new(),
        }
    }
}

/// Whether `url` lies under `prefix`: the same scheme, host and port, and
/// the prefix's path segments as the first segments of the URL's path. Both
/// are parsed URLs, so the host is compared as the client will connect to
/// it (lowercased, IDNA, IP literals normalized) and `..` segments are
/// already resolved.
fn under_prefix(url: &reqwest::Url, prefix: &reqwest::Url) -> bool {
    fn segments(u: &reqwest::Url) -> Vec<&str> {
        let mut s: Vec<&str> = u.path_segments().map(Iterator::collect).unwrap_or_default();
        while s.last() == Some(&"") {
            s.pop();
        }
        s
    }
    url.scheme() == prefix.scheme()
        && url.host_str().is_some()
        && url.host_str() == prefix.host_str()
        && url.port_or_known_default() == prefix.port_or_known_default()
        && segments(url).starts_with(&segments(prefix))
}

impl ProposalsSection {
    /// The URL a proposal of `source` is posted to: `Ok(None)` when no
    /// callback is configured for it, the parsed URL when it is valid and
    /// allowed, and the reason when it is not. The one place a callback URL
    /// is judged: [`Self::checked`] runs it for every entry when the file is
    /// read, and the sender runs it again before each send, on the policy
    /// then in force.
    pub fn callback_url(&self, source: &str) -> Result<Option<reqwest::Url>, String> {
        let Some(raw) = self.callbacks.get(source) else {
            return Ok(None);
        };
        let bad = |why: &str| format!("proposals.callbacks[{source}] {raw:?}: {why}");
        crate::grant_report::ReportLink::parse(raw)?;
        // Fail closed on what a URL parser would normalize away or read
        // differently from a person: a backslash or an encoded dot, slash or
        // backslash in the path is refused, not resolved.
        let lower = raw.to_ascii_lowercase();
        if raw.contains('\\')
            || lower.contains("%2e")
            || lower.contains("%2f")
            || lower.contains("%5c")
        {
            return Err(bad(
                "a path must not hold a backslash or an encoded dot or slash",
            ));
        }
        let url = reqwest::Url::parse(raw).map_err(|e| bad(&e.to_string()))?;
        if url.fragment().is_some() {
            return Err(bad("must not carry a fragment"));
        }
        let allowed = self
            .callback_allowlist
            .iter()
            .filter_map(|p| reqwest::Url::parse(p).ok())
            .any(|p| under_prefix(&url, &p));
        if !allowed {
            return Err(bad("is not under any proposals.callback_allowlist prefix"));
        }
        Ok(Some(url))
    }

    /// The section, or why it is refused: a `public_base_url` or
    /// `callback_allowlist` entry that is not an `http` or `https` URL with a
    /// host and no credentials (a `public_base_url` also no query or
    /// fragment, and an allowlist entry neither), a `callbacks` entry that is
    /// not a valid URL under an allowlist prefix ([`Self::callback_url`]), a
    /// `dashboard_users` entry that is not a valid approver name, or a
    /// `rate_cap` outside 1 to 1000.
    pub fn checked(self) -> Result<Self, String> {
        for user in &self.dashboard_users {
            crate::proposals::executor::approver(user)
                .map_err(|e| format!("proposals.dashboard_users {user:?}: {e}"))?;
        }
        if let Some(url) = &self.public_base_url {
            let parsed = http_url("proposals.public_base_url", url)?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(format!(
                    "proposals.public_base_url {url:?} must not carry a query or fragment"
                ));
            }
        }
        for prefix in &self.callback_allowlist {
            let parsed = http_url("proposals.callback_allowlist", prefix)?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(format!(
                    "proposals.callback_allowlist {prefix:?} must not carry a query or fragment"
                ));
            }
        }
        for source in self.callbacks.keys() {
            crate::proposals::tools::Source::parse(source)
                .map_err(|why| format!("proposals.callbacks key {source:?}: {why}"))?;
            self.callback_url(source)?;
        }
        if !(1..=MAX_PROPOSAL_RATE_CAP).contains(&self.rate_cap) {
            return Err(format!(
                "proposals.rate_cap {} is outside 1..={MAX_PROPOSAL_RATE_CAP}",
                self.rate_cap
            ));
        }
        Ok(self)
    }
}

/// `value` as an absolute `http` or `https` URL with a host and no user name
/// or password, or why `key` refuses it.
fn http_url(key: &str, value: &str) -> Result<reqwest::Url, String> {
    let bad = |why: &str| format!("{key} {value:?} is invalid: {why}");
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("contains whitespace or a control character"));
    }
    let url = reqwest::Url::parse(value).map_err(|e| bad(&e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(bad("the scheme must be http or https"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(bad("no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("must not carry a user name or password"));
    }
    Ok(url)
}

/// One `trusted_projects` entry as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrustedProject {
    node: String,
    project: String,
    reason: String,
    #[serde(default)]
    until: Option<String>,
}

/// One project in trusted (dev/test) mode
/// ([The `trusted_projects` section](#the-trusted_projects-section)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProject {
    pub node: String,
    pub project: String,
    /// Why the owner trusts it; never empty.
    pub reason: String,
    /// When the mode ends; `None`: it does not.
    pub until: Option<Timestamp>,
}

impl TrustedProject {
    /// Whether the mode is in force at `now`: it has no end, or `now` is
    /// before it.
    pub fn active(&self, now: Timestamp) -> bool {
        self.until.is_none_or(|u| now < u)
    }
}

/// The validated `trusted_projects` entries, in file order: each names a
/// node and a project (a compose project name), a non-empty `reason` and
/// an optional RFC 3339 `until`; a node and project listed twice is
/// refused.
fn trusted_projects(raw: Vec<RawTrustedProject>) -> Result<Vec<TrustedProject>, String> {
    let mut out: Vec<TrustedProject> = Vec::new();
    for (i, e) in raw.into_iter().enumerate() {
        let at = format!("trusted_projects[{i}]");
        if e.node.is_empty() || e.node.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("{at}: node {:?} is not a node name", e.node));
        }
        hlctrl_priv::proto::types::ProjectName::parse(&e.project)
            .map_err(|why| format!("{at}: project {:?}: {why}", e.project))?;
        if e.reason.trim().is_empty() {
            return Err(format!("{at}: reason must say why"));
        }
        let until = e
            .until
            .as_deref()
            .map(|u| {
                u.parse::<Timestamp>()
                    .map_err(|why| format!("{at}: until {u:?} is not an RFC 3339 timestamp: {why}"))
            })
            .transpose()?;
        if out
            .iter()
            .any(|t| t.node == e.node && t.project == e.project)
        {
            return Err(format!("{at}: {}/{} is listed twice", e.node, e.project));
        }
        out.push(TrustedProject {
            node: e.node,
            project: e.project,
            reason: e.reason,
            until,
        });
    }
    Ok(out)
}

/// The `shared` section ([The `shared` section](#the-shared-section)):
/// allowance fields for every node and per node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SharedSection {
    // A bare `all:` or `nodes:` is its default, as an absent one is. The
    // allowance lists inside an entry are the wire type's and must be given
    // a value.
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    all: AllowanceFields,
    #[serde(deserialize_with = "hlctrl_priv::yaml::null_default")]
    nodes: std::collections::BTreeMap<String, AllowanceFields>,
}

impl SharedSection {
    /// The first elevated key an entry sets, as `<where>: <key>`; `None`
    /// when there is none. Judged by the helper's one definition
    /// (`hlctrl_priv::baseline::item::elevated_allowance`).
    fn elevated(&self) -> Option<String> {
        std::iter::once(("all".to_string(), &self.all))
            .chain(self.nodes.iter().map(|(n, f)| (format!("nodes.{n}"), f)))
            .find_map(|(at, f)| {
                hlctrl_priv::baseline::item::elevated_allowance(f).map(|key| format!("{at}: {key}"))
            })
    }
}

/// Resolved policy configuration: a global default, global per-op overrides,
/// and per-project overrides. See the module doc for the config file format,
/// the op-key scheme, precedence, and the default table.
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    default: OpPolicy,
    ops: HashMap<String, OpOverride>,
    projects: HashMap<String, ProjectPolicy>,
    /// The `loki` section: where `homelab_logs` reads Loki. `None`: Loki is
    /// not configured.
    loki: Option<LokiSection>,
    /// The `shared` section.
    shared: SharedSection,
    /// The `approval` section, its `tools` keys current tool names.
    approval: ApprovalSection,
    /// The `principals` section: which OAuth clients may use the operator route.
    principals: PrincipalsSection,
    /// The `standards` section (`hlctrl_core::standards`): `None` when the
    /// file has none (the checks are off).
    standards: Option<StandardsConfig>,
    /// The `file_rules` section (`hlctrl_core::file_rules`): `None` when the
    /// file has none (no rules).
    file_rules: Option<FileRules>,
    /// The `trusted_projects` section, expired entries included: expiry is
    /// judged per call ([`Self::trusted`]).
    trusted_projects: Vec<TrustedProject>,
    /// The `proposals` section: `None` when the file has none (proposals
    /// are off).
    proposals: Option<ProposalsSection>,
}

/// Why a policy file did not parse; the typed cause of [`PolicyError::Parse`].
#[derive(Debug)]
pub enum ParseCause {
    Yaml(hlctrl_priv::yaml::Error),
    /// An anchor or alias, refused before the YAML parser sees it.
    Anchor(hlctrl_priv::yaml_guard::AnchorAt),
    /// A repeated map key, refused before the typed parse.
    DuplicateKey(String),
    /// An elevated key in `shared`, which may not widen every tenant.
    Shared(String),
    /// An `approval` value the section's own checks refuse
    /// ([`ApprovalSection::checked`]).
    Approval(String),
    /// A `principals` value the section's own checks refuse
    /// ([`PrincipalsSection::checked`]).
    Principals(String),
    /// A `trusted_projects` entry that does not validate.
    TrustedProjects(String),
    /// A `proposals` value the section's own checks refuse
    /// ([`ProposalsSection::checked`]).
    Proposals(String),
}

impl fmt::Display for ParseCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseCause::Yaml(e) => e.fmt(f),
            ParseCause::Anchor(a) => a.fmt(f),
            ParseCause::DuplicateKey(k) => write!(f, "duplicate map key `{k}`"),
            ParseCause::Shared(at) => write!(
                f,
                "shared.{at} is refused: the shared set widens every tenant, so it may not \
                 hold an elevated item (grant it to the one grant that needs it instead)"
            ),
            ParseCause::Approval(why)
            | ParseCause::Principals(why)
            | ParseCause::TrustedProjects(why)
            | ParseCause::Proposals(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ParseCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ParseCause::Yaml(e) => Some(e),
            ParseCause::Anchor(_)
            | ParseCause::DuplicateKey(_)
            | ParseCause::Shared(_)
            | ParseCause::Approval(_)
            | ParseCause::Principals(_)
            | ParseCause::TrustedProjects(_)
            | ParseCause::Proposals(_) => None,
        }
    }
}

/// Error loading or parsing a [`PolicyConfig`].
#[derive(Debug)]
pub enum PolicyError {
    /// Failed to read the config file from disk.
    Io(std::io::Error),
    /// Failed to parse the config file contents (malformed text, an anchor or
    /// alias, an unknown key, or a value of the wrong type).
    Parse(ParseCause),
    /// The file is gone, but a policy read from it (or from its last-good
    /// copy) is in force: that policy is kept.
    Absent,
    /// The last-good copy (see [`SharedPolicy::load`]) could not be read or
    /// does not parse; `path` is the copy.
    LastGood {
        path: PathBuf,
        source: Box<PolicyError>,
    },
    /// The Loki client for the file's `loki` section cannot be built: the
    /// file is refused as an invalid one.
    Loki(hlctrl_core::loki::ConfigError),
}

impl PolicyError {
    /// The error's code, as a `server_config` step reports it.
    pub fn code(&self) -> &'static str {
        match self {
            PolicyError::Io(_) => "io",
            PolicyError::Parse(_) => "parse",
            PolicyError::Absent => "absent",
            PolicyError::LastGood { .. } => "last_good",
            PolicyError::Loki(_) => "loki",
        }
    }
}

/// Where the policy in force came from, as `/healthz` reports it
/// (`checks.server_config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// The server policy file, as last successfully loaded.
    File,
    /// The last-good copy of a server policy file that has since
    /// disappeared from the clone: the file was absent at startup.
    LastGood,
    /// The built-in defaults: no server policy file was ever loaded.
    Defaults,
}

/// The value behind a [`SharedPolicy`]: swapped as a whole.
#[derive(Debug)]
struct Loaded {
    policy: Arc<PolicyConfig>,
    /// `sha256:<hex>` of the bytes the policy was parsed from; `None` for
    /// the defaults.
    digest: Option<String>,
    source: PolicySource,
}

/// The live policy: a handle every clone of the server shares, whose value
/// a state-repo push replaces while tool calls read it
/// ([`current`](Self::current)). A reader holds the lock only to clone the
/// `Arc`, so a swap never waits on a running call, and a call keeps the
/// policy it read for its whole run.
///
/// It also holds the digest (`sha256:<hex>`) of the file bytes it was last
/// successfully loaded from, so a reload can tell whether the file changed,
/// and where the policy came from ([`PolicySource`]).
///
/// The file's absence means one thing whether the server is running or
/// restarting: once a server policy file has been loaded, its policy stays
/// in force until a file that parses replaces it. A running server keeps it
/// in memory; a restart reads the last-good copy, which every successful
/// load writes to the state directory (`HOMELAB_MCP_STATE_DIR`). The built-in
/// defaults are in force only when no file was ever loaded; an empty
/// file is how the defaults are put back on purpose.
#[derive(Debug, Clone)]
pub struct SharedPolicy {
    loaded: Arc<RwLock<Loaded>>,
    /// Where each successfully loaded file is copied ([`last_good_file`]);
    /// `None` without a state directory, when a restart cannot know an
    /// earlier file was loaded.
    state_dir: Option<Arc<PathBuf>>,
    /// The Loki client that follows the `loki` section ([`Self::attach_loki`]):
    /// rebuilt from every policy a reload puts in force; a reloaded policy
    /// whose client cannot be built is not put in force.
    loki: Arc<std::sync::OnceLock<crate::authz::LiveLoki>>,
    /// The reload lock ([`Self::lock_reload`]): one reload at a time, so
    /// the policy and the Loki client change under one lock.
    reload: Arc<std::sync::Mutex<()>>,
}

/// The last-good copy's file name in the state directory.
pub const fn last_good_file() -> &'static str {
    "server.yaml.last-good"
}

/// The last-good copy in `state_dir`, if any: its path and text.
fn read_last_good(state_dir: &Path) -> Result<Option<(PathBuf, String)>, PolicyError> {
    let p = state_dir.join(last_good_file());
    match fs::read_to_string(&p) {
        Ok(text) => Ok(Some((p, text))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(PolicyError::LastGood {
            path: p,
            source: Box::new(PolicyError::Io(e)),
        }),
    }
}

impl SharedPolicy {
    /// A policy not read from a file: no digest, so the first
    /// [`reload_if_changed`](Self::reload_if_changed) loads the file.
    #[cfg(test)]
    pub fn new(policy: PolicyConfig) -> Self {
        Self {
            loaded: Arc::new(RwLock::new(Loaded {
                policy: Arc::new(policy),
                digest: None,
                source: PolicySource::File,
            })),
            state_dir: None,
            loki: Arc::default(),
            reload: Arc::default(),
        }
    }

    /// Read and parse the file at `path`;
    /// when it loads, copy it to the last-good file in `state_dir`. When the
    /// file is absent, the last-good copy is in force if there is one
    /// ([`PolicySource::LastGood`]: a file was loaded before and has since
    /// been removed), and the built-in defaults otherwise
    /// ([`PolicySource::Defaults`]). An unreadable or invalid file, or a
    /// last-good copy that cannot be read or parsed, is an error.
    pub fn load(path: &Path, state_dir: Option<&Path>) -> Result<Self, PolicyError> {
        let shared = |loaded: Loaded| Self {
            loaded: Arc::new(RwLock::new(loaded)),
            state_dir: state_dir.map(|p| Arc::new(p.to_path_buf())),
            loki: Arc::default(),
            reload: Arc::default(),
        };
        match fs::read_to_string(path) {
            Ok(text) => {
                let policy = PolicyConfig::from_yaml(&text)?;
                let this = shared(Loaded {
                    policy: Arc::new(policy),
                    digest: Some(file_digest(text.as_bytes())),
                    source: PolicySource::File,
                });
                this.save_last_good(&text);
                Ok(this)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let copy = match state_dir {
                    Some(dir) => read_last_good(dir)?,
                    None => None,
                };
                match copy {
                    Some((p, text)) => {
                        let policy =
                            PolicyConfig::from_yaml(&text).map_err(|e| PolicyError::LastGood {
                                path: p.clone(),
                                source: Box::new(e),
                            })?;
                        tracing::error!(
                            path = %path.display(),
                            last_good = %p.display(),
                            "the server policy file is absent — the last policy loaded from it \
                             stays in force (its last-good copy); commit the file again, or an \
                             empty one to return to the built-in defaults"
                        );
                        Ok(shared(Loaded {
                            policy: Arc::new(policy),
                            digest: Some(file_digest(text.as_bytes())),
                            source: PolicySource::LastGood,
                        }))
                    }
                    None => {
                        tracing::warn!(
                            path = %path.display(),
                            "the server policy file is absent and none was loaded before — the \
                             built-in default policy is in force until the file exists"
                        );
                        Ok(shared(Loaded {
                            policy: Arc::new(PolicyConfig::defaults()),
                            digest: None,
                            source: PolicySource::Defaults,
                        }))
                    }
                }
            }
            Err(e) => Err(PolicyError::Io(e)),
        }
    }

    /// Drive `loki` from this policy, for every clone of it: the client is
    /// built from the `loki` section in force now, and rebuilt from the
    /// section of every policy a reload puts in force. A reload whose client
    /// cannot be built is refused. Attached once; a second holder is refused
    /// (logged) and the first stays.
    ///
    /// Loki is optional, so a client that cannot be built for the section in
    /// force does not stop the caller: the holder is attached with Loki
    /// disabled and the policy stays as loaded, and the failure is returned
    /// for the caller to log. A later reload of a changed file tries again.
    #[must_use = "a returned error means Loki is disabled; log it"]
    pub fn attach_loki(&self, loki: crate::authz::LiveLoki) -> Option<PolicyError> {
        let _reload = self.lock_reload();
        if self.loki.set(loki.clone()).is_err() {
            tracing::error!("internal: a Loki client is already attached to the server policy");
            return None;
        }
        match loki.prepare(self.current().loki()) {
            Ok(prepared) => {
                loki.commit(prepared);
                None
            }
            Err(e) => Some(PolicyError::Loki(e)),
        }
    }

    /// The reload lock: held across a whole reload (prepare the Loki client,
    /// put the policy in force, commit the client), so two reloads never
    /// interleave. Readers ([`Self::current`]) never take it.
    fn lock_reload(&self) -> std::sync::MutexGuard<'_, ()> {
        // A poisoned lock guards no data: the unit it holds is whole.
        self.reload
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Put `policy` in force (with `digest` and `source`), and its `loki`
    /// section into the attached client; the caller holds the reload lock.
    /// The client is built first, with no lock held: when it cannot be,
    /// nothing changes (neither the policy nor the client). Otherwise the
    /// policy is stored, then the client: two steps under the reload lock.
    fn put(
        &self,
        policy: PolicyConfig,
        digest: Option<String>,
        source: PolicySource,
    ) -> Result<(), PolicyError> {
        let prepared = match self.loki.get() {
            Some(loki) => Some(loki.prepare(policy.loki()).map_err(PolicyError::Loki)?),
            None => None,
        };
        *self
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Loaded {
            policy: Arc::new(policy),
            digest,
            source,
        };
        if let (Some(loki), Some(prepared)) = (self.loki.get(), prepared) {
            loki.commit(prepared);
        }
        Ok(())
    }

    /// The policy in force now.
    pub fn current(&self) -> Arc<PolicyConfig> {
        // A poisoned lock still holds a whole value: the swap is one store.
        self.loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .policy
            .clone()
    }

    /// Where the policy in force came from.
    pub fn source(&self) -> PolicySource {
        self.loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .source
    }

    /// Put `policy` in force for every call that starts from now on.
    #[cfg(test)]
    pub fn replace(&self, policy: PolicyConfig) {
        let _reload = self.lock_reload();
        self.put(policy, None, PolicySource::File)
            .expect("the Loki client builds");
    }

    /// Read `path`; when its digest differs from the one last loaded (or the
    /// policy in force did not come from it), parse it, put it in force and
    /// copy it to the last-good file (`Ok(true)`). An unchanged file is not
    /// parsed (`Ok(false)`).
    ///
    /// An absent file is `Ok(false)` while the defaults are in force (no
    /// file was ever loaded: absence is that steady state), and
    /// [`PolicyError::Absent`] otherwise. A file whose `loki` section's
    /// client cannot be built is refused as an invalid one
    /// ([`PolicyError::Loki`]). On any error the policy, its digest and the
    /// Loki client in force are kept, so the same file is tried again at the
    /// next call.
    ///
    /// The whole reload runs under the reload lock: two reloads never
    /// interleave. The policy and the client are stored one after the other
    /// within the call, so a reader racing it sees the old pair or the new
    /// section, and at most one read sees the new policy with the old client.
    /// Readers do not take that lock.
    pub fn reload_if_changed(&self, path: &Path) -> Result<bool, PolicyError> {
        let _reload = self.lock_reload();
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return match self.source() {
                    PolicySource::Defaults => Ok(false),
                    PolicySource::File | PolicySource::LastGood => Err(PolicyError::Absent),
                };
            }
            Err(e) => return Err(PolicyError::Io(e)),
        };
        let digest = file_digest(text.as_bytes());
        {
            let loaded = self
                .loaded
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if loaded.source == PolicySource::File
                && loaded.digest.as_deref() == Some(digest.as_str())
            {
                return Ok(false);
            }
        }
        let policy = PolicyConfig::from_yaml(&text)?;
        self.put(policy, Some(digest), PolicySource::File)?;
        self.save_last_good(&text);
        Ok(true)
    }

    /// Copy a file that loaded to the last-good file, replacing it whole
    /// (written beside it, then renamed). A failure is logged: the policy is
    /// in force either way, only a restart without the file would miss it.
    fn save_last_good(&self, text: &str) {
        let Some(dir) = &self.state_dir else {
            return;
        };
        let path = dir.join(last_good_file());
        let tmp = path.with_extension("tmp");
        let result = fs::write(&tmp, text).and_then(|()| fs::rename(&tmp, &path));
        if let Err(e) = result {
            tracing::error!(
                path = %path.display(),
                error = %e,
                "could not save the last-good copy of the server policy — a restart while \
                 the file is absent would start on the built-in defaults"
            );
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Io(e) => write!(f, "failed to read policy config: {e}"),
            PolicyError::Parse(e) => write!(f, "failed to parse policy config: {e}"),
            PolicyError::Absent => write!(
                f,
                "the policy config is absent; the policy last loaded from it stays in force"
            ),
            PolicyError::LastGood { path, source } => write!(
                f,
                "the last-good policy copy {} cannot be used: {source}",
                path.display()
            ),
            PolicyError::Loki(e) => write!(f, "the loki section is refused: {e}"),
        }
    }
}

impl std::error::Error for PolicyError {
    /// `LastGood` and `Loki` print their wrapped error in their own text, so
    /// their `source()` starts at that error's own source: a chain walk
    /// (`{:#}`) then prints each cause once.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PolicyError::Io(e) => Some(e),
            PolicyError::Parse(e) => Some(e),
            PolicyError::Absent => None,
            PolicyError::LastGood { source, .. } => std::error::Error::source(source.as_ref()),
            PolicyError::Loki(e) => std::error::Error::source(e),
        }
    }
}

/// Warn about each node `policy`'s `shared.nodes` and `trusted_projects`
/// name that `inv` does not have: the entry applies to nothing, which is
/// likely a typo. It is still accepted. Called after each load.
pub fn warn_unknown_nodes(policy: &PolicyConfig, inv: &hlctrl_core::inventory::Inventory) {
    for node in policy.unknown_shared_nodes(|n| inv.get(n).is_some()) {
        tracing::warn!(
            node,
            "server.yaml shared.nodes names a node the inventory does not have"
        );
    }
    for (node, project) in policy.unknown_trusted_nodes(|n| inv.get(n).is_some()) {
        tracing::warn!(
            node,
            project,
            "server.yaml trusted_projects names a node the inventory does not have"
        );
    }
}

/// Warn, once at startup, about what the `principals` section leaves open
/// with OAuth on: without it every OAuth client is the owner, and a listed
/// client the env allowlist (`HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS`, when
/// set) does not admit never reaches the section.
pub fn warn_principals(policy: &PolicyConfig, oauth_allowed_client_ids: &[String]) {
    let principals = policy.principals();
    if !principals.is_configured() {
        tracing::info!(
            "server.yaml has no principals section: every OAuth client the token check admits \
             is the owner (list the owner's client as `owner` to restrict the rest)"
        );
        return;
    }
    if oauth_allowed_client_ids.is_empty() {
        return;
    }
    for id in principals.client_ids() {
        if !oauth_allowed_client_ids.iter().any(|a| a == id) {
            tracing::warn!(
                client_id = id,
                "server.yaml principals lists a client that HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS \
                 does not admit: its tokens are refused at the token check"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

impl PolicyConfig {
    /// Built-in defaults: no op requires a reason.
    pub fn defaults() -> Self {
        PolicyConfig {
            default: OpPolicy {
                require_reason: false,
                changelog: None,
            },
            ops: HashMap::new(),
            projects: HashMap::new(),
            loki: None,
            shared: SharedSection::default(),
            approval: ApprovalSection::default(),
            principals: PrincipalsSection::default(),
            standards: None,
            file_rules: None,
            trusted_projects: Vec::new(),
            proposals: None,
        }
    }

    /// Parse a policy config from YAML, merged onto [`Self::defaults`].
    /// Anchors, aliases and duplicate map keys are refused; an empty (or comment-only) document
    /// is the defaults.
    pub fn from_yaml(text: &str) -> Result<Self, PolicyError> {
        if let Some(at) = hlctrl_priv::yaml_guard::find_anchor_or_alias(text) {
            return Err(PolicyError::Parse(ParseCause::Anchor(at)));
        }
        // The same duplicate-key pre-pass as the helper's `parse_policy`.
        hlctrl_priv::yaml_guard::check_duplicate_keys(text).map_err(|e| {
            PolicyError::Parse(match e {
                hlctrl_priv::yaml_guard::KeyCheckError::Parse(e) => ParseCause::Yaml(e),
                hlctrl_priv::yaml_guard::KeyCheckError::Duplicate { key } => {
                    ParseCause::DuplicateKey(key)
                }
            })
        })?;
        let raw: Option<RawPolicyConfig> =
            hlctrl_priv::yaml::from_str_opt(text, hlctrl_priv::yaml::Profile::Config)
                .map_err(|e| PolicyError::Parse(ParseCause::Yaml(e)))?;
        let mut raw = raw.unwrap_or_default();
        if let Some(at) = raw.shared.elevated() {
            return Err(PolicyError::Parse(ParseCause::Shared(at)));
        }
        raw.approval = std::mem::take(&mut raw.approval)
            .checked()
            .map_err(|why| PolicyError::Parse(ParseCause::Approval(why)))?;
        raw.principals = std::mem::take(&mut raw.principals)
            .checked()
            .map_err(|why| PolicyError::Parse(ParseCause::Principals(why)))?;
        raw.proposals = raw
            .proposals
            .take()
            .map(ProposalsSection::checked)
            .transpose()
            .map_err(|why| PolicyError::Parse(ParseCause::Proposals(why)))?;
        let trusted = trusted_projects(std::mem::take(&mut raw.trusted_projects))
            .map_err(|why| PolicyError::Parse(ParseCause::TrustedProjects(why)))?;
        let mut policy = Self::from_raw(raw);
        policy.trusted_projects = trusted;
        Ok(policy)
    }

    /// Merge a parsed file onto [`Self::defaults`].
    fn from_raw(raw: RawPolicyConfig) -> Self {
        let base = Self::defaults();
        let default = OpPolicy {
            require_reason: raw
                .default
                .require_reason
                .unwrap_or(base.default.require_reason),
            changelog: raw.default.changelog.or(base.default.changelog),
        };

        let mut ops = base.ops;
        for (key, over) in raw.ops {
            ops.entry(key)
                .and_modify(|existing| *existing = existing.merged_with(over))
                .or_insert(over);
        }

        PolicyConfig {
            default,
            ops,
            projects: raw.projects,
            loki: raw.loki,
            shared: raw.shared,
            approval: raw.approval,
            principals: raw.principals,
            standards: raw.standards,
            file_rules: raw.file_rules,
            trusted_projects: Vec::new(),
            proposals: raw.proposals,
        }
    }

    /// The `trusted_projects` entry of `project` on `node` in force at
    /// `now`; `None` when there is none or it has expired.
    pub fn trusted(&self, node: &str, project: &str, now: Timestamp) -> Option<&TrustedProject> {
        self.trusted_projects
            .iter()
            .find(|t| t.node == node && t.project == project)
            .filter(|t| t.active(now))
    }

    /// Every `trusted_projects` entry, expired ones included.
    pub fn trusted_projects(&self) -> &[TrustedProject] {
        &self.trusted_projects
    }

    /// The `standards` section, when the file has one.
    pub fn standards(&self) -> Option<&StandardsConfig> {
        self.standards.as_ref()
    }

    /// The `file_rules` section, when the file has one.
    pub fn file_rules(&self) -> Option<&FileRules> {
        self.file_rules.as_ref()
    }

    /// The `proposals` section, when the file has one (it may have
    /// `enabled: false`; [`ProposalsSection::enabled`]).
    pub fn proposals(&self) -> Option<&ProposalsSection> {
        self.proposals.as_ref()
    }

    /// This policy with `section` as its `proposals` section, not run
    /// through [`ProposalsSection::checked`]: what a test uses to stand for a
    /// policy whose section the send-time checks must still judge.
    #[cfg(test)]
    pub fn with_proposals_unchecked(mut self, section: ProposalsSection) -> Self {
        self.proposals = Some(section);
        self
    }

    /// The `approval` section ([`crate::approval`]).
    pub fn approval(&self) -> &ApprovalSection {
        &self.approval
    }

    /// The `principals` section ([`crate::principals`]).
    pub fn principals(&self) -> &PrincipalsSection {
        &self.principals
    }

    /// The shared set on `node`: `shared.all` ∪ `shared.nodes[node]`.
    pub fn shared_for(&self, node: &str) -> AllowanceFields {
        let mut out = self.shared.all.clone();
        if let Some(f) = self.shared.nodes.get(node) {
            crate::grants::union_fields(&mut out, f);
        }
        out
    }

    /// The nodes `shared.nodes` names that `known` does not: warned about
    /// at each load, never an error.
    pub fn unknown_shared_nodes(&self, known: impl Fn(&str) -> bool) -> Vec<&str> {
        self.shared
            .nodes
            .keys()
            .map(String::as_str)
            .filter(|n| !known(n))
            .collect()
    }

    /// The `trusted_projects` entries (node, project) whose node `known`
    /// does not have, in file order: warned about at each load, never an
    /// error.
    pub fn unknown_trusted_nodes(&self, known: impl Fn(&str) -> bool) -> Vec<(&str, &str)> {
        self.trusted_projects
            .iter()
            .filter(|t| !known(&t.node))
            .map(|t| (t.node.as_str(), t.project.as_str()))
            .collect()
    }

    /// The `loki` section, when the file has one.
    pub fn loki(&self) -> Option<&LokiSection> {
        self.loki.as_ref()
    }

    /// Resolve the effective policy for `op` (see the module doc for the
    /// op-key scheme), optionally scoped to `project`.
    ///
    /// `require_reason` and `changelog` each resolve via the four-level
    /// precedence chain documented on the module, independently: a level that
    /// sets one and not the other passes the other on. An unknown `op` key, or
    /// `project` with no matching entry, simply falls through — this never
    /// panics.
    pub fn for_op(&self, op: &str, project: Option<&str>) -> OpPolicy {
        let project_policy = project.and_then(|p| self.projects.get(p));

        let require_reason = project_policy
            .and_then(|proj| proj.ops.get(op))
            .and_then(|o| o.require_reason)
            .or_else(|| project_policy.and_then(|proj| proj.default.require_reason))
            .or_else(|| self.ops.get(op).and_then(|o| o.require_reason))
            .unwrap_or(self.default.require_reason);
        let changelog = project_policy
            .and_then(|proj| proj.ops.get(op))
            .and_then(|o| o.changelog)
            .or_else(|| project_policy.and_then(|proj| proj.default.changelog))
            .or_else(|| self.ops.get(op).and_then(|o| o.changelog))
            .or(self.default.changelog);

        OpPolicy {
            require_reason,
            changelog,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals_section_parses_and_a_bad_one_refuses_the_file() {
        let p = PolicyConfig::from_yaml("principals:\n  clients:\n    boss: owner\n").unwrap();
        assert!(p.principals().is_configured());
        assert!(!PolicyConfig::defaults().principals().is_configured());
        for bad in [
            "principals:\n  clients:\n    boss: root\n",
            "principals:\n  clients:\n    'a b': owner\n",
            "principals:\n  clients: {}\n  extra: 1\n",
        ] {
            assert!(PolicyConfig::from_yaml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn file_rules_section_parses_and_a_bad_one_refuses_the_file() {
        let good = "file_rules:\n  - {match: \"/**/.kbackup.toml\", owner: root, mode: \"0644\", enforce: true}\n";
        let p = PolicyConfig::from_yaml(good).unwrap();
        assert_eq!(p.file_rules().unwrap().rules().len(), 1);
        assert!(PolicyConfig::defaults().file_rules().is_none());
        assert!(
            PolicyConfig::from_yaml("file_rules:\n")
                .unwrap()
                .file_rules()
                .is_none()
        );
        for bad in [
            "file_rules:\n  - {match: \"relative\", owner: root, enforce: true}\n",
            "file_rules:\n  - {match: \"/a\", enforce: true}\n",
            "file_rules:\n  - {match: \"/a\", owner: root}\n",
            "file_rules:\n  - {match: \"/a\", owner: root, enforce: true, extra: 1}\n",
        ] {
            assert!(PolicyConfig::from_yaml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bad_file_rules_edit_keeps_the_running_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(
            &path,
            "file_rules:\n  - {match: \"/a\", owner: root, enforce: true}\n",
        )
        .unwrap();
        let shared = SharedPolicy::load(&path, None).unwrap();
        std::fs::write(&path, "file_rules:\n  - {match: \"/a\", enforce: true}\n").unwrap();
        assert!(shared.reload_if_changed(&path).is_err());
        assert!(shared.current().file_rules().is_some());
    }

    #[test]
    fn a_bad_principals_edit_keeps_the_running_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(&path, "principals:\n  clients:\n    boss: owner\n").unwrap();
        let shared = SharedPolicy::load(&path, None).unwrap();
        std::fs::write(&path, "principals:\n  clients:\n    boss: nobody\n").unwrap();
        assert!(shared.reload_if_changed(&path).is_err());
        assert!(shared.current().principals().entry("boss").is_some());
    }

    /// No op requires a reason by default: compose, secrets, sanoid and
    /// exec included.
    #[test]
    fn no_op_requires_a_reason_by_default() {
        let cfg = PolicyConfig::defaults();
        assert!(cfg.ops.is_empty());
        for op in crate::ops::TOOL_OPS.iter().flat_map(|e| e.ops.iter()) {
            assert!(!cfg.for_op(op, None).require_reason, "{op}");
            assert!(!cfg.for_op(op, Some("p")).require_reason, "{op}");
        }
    }

    /// `file.attrs` defaults to no `reason` requirement, same as the other
    /// file-write ops.
    #[test]
    fn file_attrs_defaults_to_no_reason_required() {
        let cfg = PolicyConfig::defaults();
        assert_eq!(
            cfg.for_op("file.attrs", None),
            OpPolicy {
                require_reason: false,
                changelog: None,
            }
        );
    }

    /// changelog.add keeps its current gating: `require_reason` false,
    /// because `reason` is already a mandatory schema field on that tool.
    #[test]
    fn changelog_add_keeps_current_gating() {
        let cfg = PolicyConfig::defaults();
        let p = cfg.for_op("changelog.add", None);
        assert!(!p.require_reason);
    }

    /// A read op defaults to no reason required.
    #[test]
    fn read_defaults_to_no_reason_required() {
        let cfg = PolicyConfig::defaults();
        assert!(!cfg.for_op("file.read", None).require_reason);
        assert!(!cfg.for_op("file.list", None).require_reason);
        assert!(!cfg.for_op("secret.list", None).require_reason);
    }

    /// File and secret writes require no reason by default; `server.yaml`
    /// opts them in.
    #[test]
    fn file_and_secret_write_defaults() {
        let cfg = PolicyConfig::defaults();
        for op in [
            "file.edit",
            "file.write",
            "secret.set",
            "secret.generate",
            "secret.copy",
            "secret.delete",
            "secret.wire",
            "dataset.destroy",
        ] {
            assert!(!cfg.for_op(op, None).require_reason, "{op}");
        }
        let cfg = PolicyConfig::from_yaml("ops: {secret.copy: {require_reason: true}}").unwrap();
        assert!(cfg.for_op("secret.copy", None).require_reason);
        assert!(!cfg.for_op("secret.generate", None).require_reason);
    }

    /// A global per-op override in the config file applies — including to a
    /// read op ("everything is gateable").
    #[test]
    fn global_per_op_override_applies_even_to_a_read() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            ops:
              file.read:
                require_reason: true
            "#,
        )
        .expect("valid config");
        assert!(cfg.for_op("file.read", None).require_reason);
    }

    /// A per-project, per-op override beats the global per-op override for
    /// that same op.
    #[test]
    fn per_project_op_override_beats_global_per_op() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            ops:
              compose.up:
                require_reason: true
            projects:
              sandbox:
                ops:
                  compose.up:
                    require_reason: false
            "#,
        )
        .expect("valid config");

        // The global per-op setting is require_reason: true; the project
        // override wins.
        assert!(!cfg.for_op("compose.up", Some("sandbox")).require_reason);
        // Unaffected for calls outside that project.
        assert!(cfg.for_op("compose.up", None).require_reason);
    }

    /// A per-project *default* beats a *global* per-op override, per the
    /// documented precedence (project default is step 2, global per-op is
    /// step 3) — but loses to that project's own per-op override (step 1).
    #[test]
    fn project_default_beats_global_per_op() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            projects:
              hlctrl-mcp:
                default:
                  require_reason: true
                ops:
                  compose.up:
                    require_reason: false
            "#,
        )
        .expect("valid config");

        // compose.start has a global per-op default (false) but no
        // project-level per-op override: project default wins.
        assert!(
            cfg.for_op("compose.start", Some("hlctrl-mcp"))
                .require_reason
        );
        // compose.up has an explicit project-level per-op override: that
        // wins over the project default.
        assert!(!cfg.for_op("compose.up", Some("hlctrl-mcp")).require_reason);
    }

    /// design §7's hlctrl-mcp-own-project case: a project-wide `true`
    /// default makes every op in that project require a reason, reads
    /// included, with zero per-op entries.
    #[test]
    fn whole_project_default_covers_every_op() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            projects:
              hlctrl-mcp:
                default:
                  require_reason: true
            "#,
        )
        .expect("valid config");

        for op in [
            "file.read",
            "file.list",
            "file.edit",
            "compose.up",
            "secret.set",
        ] {
            assert!(
                cfg.for_op(op, Some("hlctrl-mcp")).require_reason,
                "op {op} should require a reason under the whole-project override"
            );
        }
        // Other projects (and no project) are unaffected.
        assert!(!cfg.for_op("file.read", None).require_reason);
        assert!(
            !cfg.for_op("file.read", Some("other-project"))
                .require_reason
        );
    }

    /// An unknown op key falls back to the global default rather than
    /// panicking.
    #[test]
    fn unknown_op_falls_back_to_global_default() {
        let cfg = PolicyConfig::defaults();
        let p = cfg.for_op("no.such.op", None);
        assert!(!p.require_reason);

        // Also true with an unknown project.
        let p = cfg.for_op("no.such.op", Some("no-such-project"));
        assert!(!p.require_reason);
    }

    /// `require_reason` resolution walks the documented precedence chain.
    #[test]
    fn require_reason_resolution() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            default:
              require_reason: true
            ops:
              file.write:
                require_reason: false
            projects:
              audited:
                default:
                  require_reason: true
            "#,
        )
        .expect("valid config");

        // Global default flips require_reason on for everything unlisted.
        assert!(cfg.for_op("file.read", None).require_reason);
        // A global per-op override for require_reason wins over the new
        // global default.
        assert!(!cfg.for_op("file.write", None).require_reason);
        // A project default for require_reason applies even though this
        // project sets nothing else.
        assert!(cfg.for_op("compose.start", Some("audited")).require_reason);
        // compose.up's own require_reason stays true regardless (already
        // true in the global per-op table, untouched by any override here).
        assert!(cfg.for_op("compose.up", None).require_reason);
    }

    /// `changelog` resolves through the same four levels as
    /// `require_reason`, independently of it, and a bad value is a parse
    /// error.
    #[test]
    fn changelog_resolution() {
        use ChangelogPolicy::{Never, OnRequest, Record};
        let cfg = PolicyConfig::from_yaml(
            r#"
            default:
              changelog: on_request
            ops:
              docker.exec:
                changelog: record
              file.write:
                require_reason: true
            projects:
              quiet:
                default:
                  changelog: never
                ops:
                  compose.up:
                    changelog: record
              loud:
                ops:
                  docker.exec:
                    require_reason: true
            "#,
        )
        .expect("valid config");

        assert_eq!(cfg.for_op("file.edit", None).changelog, Some(OnRequest));
        assert_eq!(cfg.for_op("docker.exec", None).changelog, Some(Record));
        // A level that sets only require_reason passes changelog on.
        assert_eq!(cfg.for_op("file.write", None).changelog, Some(OnRequest));
        assert_eq!(
            cfg.for_op("docker.exec", Some("loud")).changelog,
            Some(Record)
        );
        // The project default beats the global per-op setting; the
        // project's own per-op setting beats both.
        assert_eq!(
            cfg.for_op("docker.exec", Some("quiet")).changelog,
            Some(Never)
        );
        assert_eq!(
            cfg.for_op("compose.up", Some("quiet")).changelog,
            Some(Record)
        );
        // Nothing set anywhere: the built-in default decides.
        assert_eq!(
            PolicyConfig::defaults()
                .for_op("docker.exec", None)
                .changelog,
            None
        );
        let cfg = PolicyConfig::from_yaml("ops: {compose.up: {require_reason: true}}").unwrap();
        assert_eq!(cfg.for_op("compose.up", None).changelog, None);

        for bad in [
            "default: {changelog: always}",
            "ops: {docker.exec: {changelog: true}}",
            "projects: {p: {default: {changelog: on-request}}}",
        ] {
            assert!(
                matches!(PolicyConfig::from_yaml(bad), Err(PolicyError::Parse(_))),
                "{bad:?} must not parse"
            );
        }
    }

    /// Malformed YAML, and a well-formed file whose value has the wrong
    /// type, are parse errors — never the defaults.
    #[test]
    fn invalid_yaml_is_a_parse_error() {
        for bad in [
            "ops: [",
            "ops:\n  compose.up:\n    require_reason: \"yes\"",
            "default: 3",
            "ops:\n  compose.up: 3\n",
        ] {
            assert!(
                matches!(PolicyConfig::from_yaml(bad), Err(PolicyError::Parse(_))),
                "{bad:?} must not parse"
            );
        }
    }

    /// An unknown key at any level is rejected, not ignored.
    #[test]
    fn unknown_keys_are_parse_errors() {
        for bad in [
            "require_resaon: true",
            "default:\n  require_resaon: true",
            "ops:\n  compose.up:\n    require_resaon: true",
            "projects:\n  p:\n    require_resaon: true",
            "projects:\n  p:\n    default:\n      require_resaon: true",
            "projects:\n  p:\n    ops:\n      compose.up:\n        require_resaon: true",
        ] {
            assert!(
                matches!(PolicyConfig::from_yaml(bad), Err(PolicyError::Parse(_))),
                "{bad:?} must not parse"
            );
        }
    }

    /// No `proposals` section is no proposals; a bare or empty one is the
    /// defaults, and a full one is read as written.
    #[test]
    fn the_proposals_section_is_absent_empty_or_full() {
        assert!(PolicyConfig::defaults().proposals().is_none());
        assert!(PolicyConfig::from_yaml("{}").unwrap().proposals().is_none());
        assert!(
            PolicyConfig::from_yaml("proposals:\n")
                .unwrap()
                .proposals()
                .is_none(),
            "a null section is an absent one"
        );

        let day = |n: u64| std::time::Duration::from_secs(n * 86_400);
        let d = PolicyConfig::from_yaml("proposals: {}\n").unwrap();
        let d = d.proposals().unwrap();
        assert_eq!(d, &ProposalsSection::default());
        assert!(d.enabled);
        assert_eq!(d.dashboard_bind, None);
        assert_eq!(d.public_base_url, None);
        assert_eq!(d.pending_ttl.duration(), day(7));
        assert_eq!(d.deny_cooloff.duration(), day(1));
        assert_eq!(
            d.flap_window.duration(),
            std::time::Duration::from_secs(900)
        );
        assert_eq!(d.rate_cap, 20);
        assert!(d.callback_allowlist.is_empty());

        let full = PolicyConfig::from_yaml(
            "proposals:\n  enabled: false\n  dashboard_bind: 127.0.0.1:8081\n  \
             public_base_url: https://triage.example.org\n  pending_ttl: 3d\n  \
             deny_cooloff: 2h\n  flap_window: 90s\n  rate_cap: 5\n  \
             callback_allowlist:\n    - https://courier.example.org/hooks/\n    - http://10.0.0.2:8080\n",
        )
        .unwrap();
        let p = full.proposals().unwrap();
        assert!(!p.enabled);
        assert_eq!(p.dashboard_bind, Some("127.0.0.1:8081".parse().unwrap()));
        assert_eq!(
            p.public_base_url.as_deref(),
            Some("https://triage.example.org")
        );
        assert_eq!(p.pending_ttl.duration(), day(3));
        assert_eq!(
            p.deny_cooloff.duration(),
            std::time::Duration::from_secs(7200)
        );
        assert_eq!(p.flap_window.duration(), std::time::Duration::from_secs(90));
        assert_eq!(p.rate_cap, 5);
        assert_eq!(
            p.callback_allowlist,
            ["https://courier.example.org/hooks/", "http://10.0.0.2:8080"]
        );
        // A bare list key is empty.
        let bare = PolicyConfig::from_yaml("proposals:\n  callback_allowlist:\n").unwrap();
        assert!(bare.proposals().unwrap().callback_allowlist.is_empty());
        assert!(d.dashboard_users.is_empty());
        let users =
            PolicyConfig::from_yaml("proposals:\n  dashboard_users: [owner, 'a b']\n").unwrap();
        assert_eq!(users.proposals().unwrap().dashboard_users, ["owner", "a b"]);
    }

    /// A duration ending in a multibyte character is an error, not a panic.
    #[test]
    fn a_duration_ending_in_a_multibyte_character_is_refused() {
        for text in ["7日", "日", "5é", "", "d"] {
            assert!(ProposalDuration::parse(text).is_err(), "{text:?}");
        }
        assert_eq!(
            ProposalDuration::parse("7d").unwrap().duration().as_secs(),
            7 * 86_400
        );
    }

    /// An unknown key or a bad value in `proposals` refuses the whole file,
    /// with the key named for the owner.
    #[test]
    fn a_bad_proposals_section_refuses_the_file() {
        for (bad, says) in [
            ("proposals:\n  enabeld: true\n", "enabeld"),
            (
                "proposals:\n  dashboard_bind: localhost\n",
                "socket address",
            ),
            (
                "proposals:\n  dashboard_bind: 127.0.0.1\n",
                "socket address",
            ),
            ("proposals:\n  pending_ttl: 7\n", "<n>s, <n>m, <n>h or <n>d"),
            (
                "proposals:\n  pending_ttl: 7w\n",
                "<n>s, <n>m, <n>h or <n>d",
            ),
            (
                "proposals:\n  pending_ttl: ' 7d'\n",
                "<n>s, <n>m, <n>h or <n>d",
            ),
            (
                "proposals:\n  pending_ttl: -1d\n",
                "<n>s, <n>m, <n>h or <n>d",
            ),
            ("proposals:\n  deny_cooloff: 10s\n", "outside 30s..90d"),
            ("proposals:\n  flap_window: 91d\n", "outside 30s..90d"),
            ("proposals:\n  rate_cap: 0\n", "rate_cap"),
            ("proposals:\n  rate_cap: 1001\n", "rate_cap"),
            ("proposals:\n  rate_cap: -1\n", "invalid u32"),
            (
                "proposals:\n  public_base_url: ftp://triage.example.org\n",
                "http or https",
            ),
            (
                "proposals:\n  public_base_url: https://u:p@triage.example.org\n",
                "user name or password",
            ),
            (
                "proposals:\n  public_base_url: https://triage.example.org/?a=1\n",
                "query or fragment",
            ),
            (
                "proposals:\n  public_base_url: https://triage.example.org/#x\n",
                "query or fragment",
            ),
            (
                "proposals:\n  public_base_url: not a url\n",
                "public_base_url",
            ),
            (
                "proposals:\n  callback_allowlist: ['file:///etc/passwd']\n",
                "callback_allowlist",
            ),
            (
                "proposals:\n  callback_allowlist: ['https://u:p@h.example.org/']\n",
                "user name or password",
            ),
            (
                "proposals:\n  callback_allowlist: ['']\n",
                "callback_allowlist",
            ),
            (
                "proposals:\n  dashboard_users: [' owner']\n",
                "dashboard_users",
            ),
            ("proposals:\n  dashboard_users: ['']\n", "dashboard_users"),
            (
                "proposals:\n  dashboard_users: [\"own\\ter\"]\n",
                "dashboard_users",
            ),
            (
                "proposals:\n  pending_ttl: 7日\n",
                "<n>s, <n>m, <n>h or <n>d",
            ),
            (
                "proposals:\n  pending_ttl: 日\n",
                "<n>s, <n>m, <n>h or <n>d",
            ),
            (
                "proposals:\n  flap_window: 5é\n",
                "<n>s, <n>m, <n>h or <n>d",
            ),
            ("proposals: yes\n", ""),
        ] {
            let e = PolicyConfig::from_yaml(bad).unwrap_err();
            assert!(matches!(e, PolicyError::Parse(_)), "{bad:?}: {e:?}");
            assert!(e.to_string().contains(says), "{bad:?}: {e}");
        }
        // The values `checked` refuses surface as the typed cause.
        let e = PolicyConfig::from_yaml("proposals:\n  rate_cap: 0\n").unwrap_err();
        assert!(
            matches!(e, PolicyError::Parse(ParseCause::Proposals(_))),
            "{e:?}"
        );
    }

    /// A section with `allow` as its prefixes and `url` as the callback of
    /// source `s`.
    fn callback_section(allow: &[&str], url: &str) -> ProposalsSection {
        ProposalsSection {
            callback_allowlist: allow.iter().map(|s| s.to_string()).collect(),
            callbacks: [("s".to_string(), url.to_string())].into(),
            ..ProposalsSection::default()
        }
    }

    /// The callback URL of source `s`, or why it is refused.
    fn callback_ok(allow: &[&str], url: &str) -> Result<(), String> {
        callback_section(allow, url)
            .callback_url("s")
            .map(|u| assert!(u.is_some()))
    }

    #[test]
    fn a_callback_url_must_lie_under_an_allowlist_prefix() {
        let allow = ["https://good.example/hooks/", "http://10.0.0.5:8080"];
        for ok in [
            "https://good.example/hooks/triage",
            "https://good.example/hooks/",
            "https://good.example/hooks",
            "https://GOOD.example/hooks/a/b?x=1",
            "https://good.example:443/hooks/a",
            "http://10.0.0.5:8080/anything/at/all",
        ] {
            assert_eq!(callback_ok(&allow, ok), Ok(()), "{ok}");
        }
        for (bad, why) in [
            // The userinfo trick: the host is what follows the `@`.
            ("https://good.example@evil.com/hooks/a", "user name"),
            ("https://good.example:pw@good.example/hooks/a", "user name"),
            // A longer host that merely starts with the allowed one.
            ("https://good.example.evil.com/hooks/a", "allowlist"),
            ("https://evil.com/good.example/hooks/a", "allowlist"),
            ("https://notgood.example/hooks/a", "allowlist"),
            // The port, the scheme, and the default port of the other one.
            ("https://good.example:8443/hooks/a", "allowlist"),
            ("http://good.example/hooks/a", "allowlist"),
            ("http://10.0.0.5/x", "allowlist"),
            ("https://10.0.0.5:8080/x", "allowlist"),
            // Path prefixes stop at a segment.
            ("https://good.example/hooks-evil/a", "allowlist"),
            ("https://good.example/hooksevil", "allowlist"),
            ("https://good.example/", "allowlist"),
            ("https://good.example/other/hooks/a", "allowlist"),
            // Dot segments, in the open and encoded.
            ("https://good.example/hooks/../admin", "allowlist"),
            ("https://good.example/hooks/%2e%2e/admin", "encoded"),
            ("https://good.example/hooks/%2E%2E/admin", "encoded"),
            ("https://good.example/hooks%2f..%2fadmin", "encoded"),
            ("https://good.example/hooks/a%5cb", "encoded"),
            ("https://good.example\\@evil.com/hooks/a", "encoded"),
            ("https://good.example/hooks/a#frag", "fragment"),
            // An IP literal that is not listed, in its other spellings.
            ("http://127.0.0.1:8080/x", "allowlist"),
            ("http://[::1]:8080/x", "allowlist"),
            ("http://2130706433:8080/x", "allowlist"),
            ("http://0x7f.1:8080/x", "allowlist"),
            // Not a URL a callback may use.
            ("file:///etc/passwd", "http or https"),
            ("ftp://good.example/hooks/a", "http or https"),
            ("https://good.example/hooks/a b", "whitespace"),
            ("", "bytes"),
        ] {
            let e = callback_ok(&allow, bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
        // No allowlist, no callback.
        assert!(callback_ok(&[], "https://good.example/hooks/a").is_err());
        // An IP-literal prefix admits only that IP.
        assert_eq!(
            callback_ok(&["http://10.0.0.5:8080/"], "http://10.0.0.5:8080/x"),
            Ok(())
        );
        assert!(callback_ok(&["http://10.0.0.5:8080/"], "http://10.0.0.50:8080/x").is_err());
        // A source with no entry has no callback.
        assert_eq!(
            callback_section(&allow, "https://good.example/hooks/a").callback_url("other"),
            Ok(None)
        );
    }

    /// `callbacks` is read from `server.yaml` only and judged when the file is
    /// read: a URL the allowlist does not admit refuses the whole file.
    #[test]
    fn callbacks_are_validated_at_load() {
        let ok = PolicyConfig::from_yaml(
            "proposals:\n  callback_allowlist: ['https://courier.example.org/hooks/']\n  \
             callbacks:\n    courier: https://courier.example.org/hooks/triage\n    \
             'agent two': https://courier.example.org/hooks/two\n",
        )
        .unwrap();
        let p = ok.proposals().unwrap();
        assert_eq!(p.callbacks.len(), 2);
        assert!(p.callback_url("courier").unwrap().is_some());
        assert!(p.callback_url("agent two").unwrap().is_some());
        let bare = PolicyConfig::from_yaml("proposals:\n  callbacks:\n").unwrap();
        assert!(bare.proposals().unwrap().callbacks.is_empty());

        for (bad, says) in [
            (
                "proposals:\n  callbacks:\n    s: https://courier.example.org/hooks/x\n",
                "callback_allowlist prefix",
            ),
            (
                "proposals:\n  callback_allowlist: ['https://courier.example.org/hooks/']\n  \
                 callbacks:\n    s: https://courier.example.org.evil.com/hooks/x\n",
                "callback_allowlist prefix",
            ),
            (
                "proposals:\n  callback_allowlist: ['https://h.example/']\n  \
                 callbacks:\n    s: https://u:p@h.example/x\n",
                "user name or password",
            ),
            (
                "proposals:\n  callback_allowlist: ['https://h.example/']\n  \
                 callbacks:\n    ' s': https://h.example/x\n",
                "leading or trailing whitespace",
            ),
            (
                "proposals:\n  callback_allowlist: ['https://h.example/?q=1']\n",
                "query or fragment",
            ),
            (
                "proposals:\n  callback_allowlist: ['https://h.example/']\n  callbacks:\n    s: 7\n",
                "",
            ),
            (
                "proposals:\n  callback_allowlist: ['https://h.example/']\n  callbacks: [a]\n",
                "",
            ),
        ] {
            let e = PolicyConfig::from_yaml(bad).unwrap_err();
            assert!(matches!(e, PolicyError::Parse(_)), "{bad:?}: {e:?}");
            assert!(e.to_string().contains(says), "{bad:?}: {e}");
        }
        // `enabled: false` does not skip the check.
        assert!(
            PolicyConfig::from_yaml(
                "proposals:\n  enabled: false\n  callbacks:\n    s: https://x.example/y\n"
            )
            .is_err()
        );
    }

    /// `trusted_projects` is keyed by node and project, needs a reason, and
    /// an entry whose `until` has passed is ignored, judged at each call.
    #[test]
    fn trusted_projects_parse_and_expire() {
        let p = PolicyConfig::from_yaml(
            "trusted_projects:\n  - {node: node6, project: curator-test, reason: lan test}\n  - node: box4\n    project: app\n    reason: dev\n    until: 2026-12-01T00:00:00Z\n",
        )
        .unwrap();
        let ts = |s: &str| s.parse::<Timestamp>().unwrap();
        let before = ts("2026-11-30T23:59:59Z");
        let after = ts("2026-12-01T00:00:00Z");
        let t = p.trusted("node6", "curator-test", after).unwrap();
        assert_eq!(t.reason, "lan test");
        assert_eq!(t.until, None);
        assert_eq!(
            p.trusted("box4", "app", before).unwrap().until,
            Some(ts("2026-12-01T00:00:00Z"))
        );
        // Expired: ignored, though still listed.
        assert!(p.trusted("box4", "app", after).is_none());
        assert_eq!(p.trusted_projects().len(), 2);
        // Keyed by node and project together.
        assert!(p.trusted("box4", "curator-test", before).is_none());
        assert!(p.trusted("node6", "app", before).is_none());
        // A node the inventory does not have is accepted, and named for the
        // load's warning.
        assert_eq!(
            p.unknown_trusted_nodes(|n| n == "box4"),
            [("node6", "curator-test")]
        );
        assert!(p.unknown_trusted_nodes(|_| true).is_empty());
        assert!(PolicyConfig::defaults().trusted_projects().is_empty());
        assert!(
            PolicyConfig::from_yaml("trusted_projects:\n")
                .unwrap()
                .trusted_projects()
                .is_empty()
        );
    }

    #[test]
    fn a_bad_trusted_projects_entry_refuses_the_file() {
        for (bad, says) in [
            (
                "trusted_projects:\n  - {node: node6, project: app}\n",
                "reason",
            ),
            (
                "trusted_projects:\n  - {node: node6, project: app, reason: '  '}\n",
                "reason must say why",
            ),
            (
                "trusted_projects:\n  - {node: node6, project: app, reason: r, bogus: 1}\n",
                "bogus",
            ),
            ("trusted_projects:\n  - {project: app, reason: r}\n", "node"),
            (
                "trusted_projects:\n  - {node: node6, project: 'Not A Project', reason: r}\n",
                "project",
            ),
            (
                "trusted_projects:\n  - {node: node6, project: app, reason: r, until: tomorrow}\n",
                "RFC 3339",
            ),
            (
                "trusted_projects:\n  - {node: node6, project: app, reason: r}\n  - {node: node6, project: app, reason: s}\n",
                "listed twice",
            ),
            ("trusted_projects: {node: node6}\n", ""),
        ] {
            let e = PolicyConfig::from_yaml(bad).unwrap_err();
            assert!(matches!(e, PolicyError::Parse(_)), "{bad:?}: {e:?}");
            assert!(e.to_string().contains(says), "{bad:?}: {e}");
        }
    }

    /// A bad `trusted_projects` edit keeps the running policy.
    #[test]
    fn a_bad_trusted_projects_edit_keeps_the_running_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(
            &path,
            "trusted_projects:\n  - {node: node6, project: app, reason: r}\n",
        )
        .unwrap();
        let shared = SharedPolicy::load(&path, None).unwrap();
        std::fs::write(
            &path,
            "trusted_projects:\n  - {node: node6, project: app}\n",
        )
        .unwrap();
        assert!(shared.reload_if_changed(&path).is_err());
        assert!(
            shared
                .current()
                .trusted("node6", "app", Timestamp::now())
                .is_some()
        );
    }

    /// `shared` parses into allowance fields per node and for all nodes,
    /// and `shared_for` is their union.
    #[test]
    fn the_shared_section_parses_and_merges() {
        let p = PolicyConfig::from_yaml(
            "shared:\n  all:\n    log_drivers: [local]\n  nodes:\n    nas: {networks: [net-traefik, net-internet]}\n    box4:\n      networks: [net-traefik]\n      volumes: [{name: media, mode: ro}]\n",
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(p.shared_for("nas")).unwrap(),
            serde_json::json!({"networks": ["net-traefik", "net-internet"],
                               "log_drivers": ["local"]})
        );
        assert_eq!(
            serde_json::to_value(p.shared_for("elsewhere")).unwrap(),
            serde_json::json!({"log_drivers": ["local"]})
        );
        assert!(PolicyConfig::defaults().shared_for("nas").is_empty());
        assert_eq!(p.unknown_shared_nodes(|n| n == "nas"), ["box4"]);
        // Non-elevated items other than networks are accepted too.
        PolicyConfig::from_yaml("shared:\n  nodes:\n    nas: {cap_add: [NET_ADMIN, SYS_NICE], binds: [{source: /etc/localtime, mode: ro}]}\n").unwrap();
    }

    /// An elevated item, an unknown key or a wildcard in `shared` refuses
    /// the whole file.
    #[test]
    fn the_shared_section_refuses_elevated_and_unknown_keys() {
        for bad in [
            "shared:\n  all: {privileged: true}",
            "shared:\n  nodes:\n    nas: {host_network: true}",
            "shared:\n  nodes:\n    nas: {host_namespaces: [pid]}",
            "shared:\n  nodes:\n    nas: {security_opt: [apparmor=unconfined]}",
            "shared:\n  nodes:\n    nas: {secret_mounts: true}",
            "shared:\n  nodes:\n    nas: {cap_add: [SYS_ADMIN]}",
            "shared:\n  nodes:\n    nas: {cap_add: [NET_ADMIN, DAC_OVERRIDE]}",
            "shared:\n  nodes:\n    nas: {cap_add: [SYS_TIME]}",
            "shared:\n  nodes:\n    nas: {cap_add: [MKNOD]}",
            "shared:\n  nodes:\n    nas: {devices: [/dev/dri/renderD128]}",
            "shared:\n  nodes:\n    nas: {device_cgroup_rules: [\"c 1:3 r\"]}",
            "shared:\n  nodes:\n    nas: {binds: [{source: /etc/localtime, mode: rw}]}",
            "shared:\n  nodes:\n    nas: {binds: [{source: /run/docker.sock, mode: ro}]}",
        ] {
            let e = PolicyConfig::from_yaml(bad).expect_err(bad);
            assert!(
                matches!(e, PolicyError::Parse(ParseCause::Shared(_))),
                "{bad:?}: {e}"
            );
            assert!(e.to_string().contains("shared."), "{bad:?}: {e}");
        }
        for bad in [
            "shared:\n  nodes:\n    nas: {netwroks: [a]}",
            "shared:\n  everywhere: {networks: [a]}",
            "shared:\n  nodes:\n    nas: {networks: [\"net-*\"]}",
            "shared:\n  nodes:\n    nas: {cap_add: [ALL]}",
            "shared:\n  nodes:\n    nas: {image: nginx}",
            "shared:\n  nodes:\n    nas: {socket_proxy: read}",
            "shared:\n  nodes:\n    nas: {socket_proxy: write}",
        ] {
            assert!(
                matches!(PolicyConfig::from_yaml(bad), Err(PolicyError::Parse(_))),
                "{bad:?} must not parse"
            );
        }
        // The removed fields are named in the refusal.
        for key in ["image: nginx", "socket_proxy: read"] {
            let e = PolicyConfig::from_yaml(&format!("shared:\n  nodes:\n    nas: {{{key}}}"))
                .unwrap_err();
            assert!(
                e.to_string().contains(key.split(':').next().unwrap()),
                "{e}"
            );
        }
    }

    /// `shared` refuses exactly what the helper's one elevated definition
    /// does (`elevated_allowance`), keyed by where the entry is.
    #[test]
    fn the_shared_section_uses_the_helpers_elevated_definition() {
        for fields in [
            serde_json::json!({"cap_add": ["NET_ADMIN"]}),
            serde_json::json!({"cap_add": ["NET_ADMIN"], "host_network": true}),
            serde_json::json!({"cap_add": ["PERFMON"]}),
            serde_json::json!({"cap_add": ["SYS_NICE", "IPC_LOCK"]}),
            serde_json::json!({"binds": [{"source": "/etc/ssl/certs", "mode": "ro"}]}),
            serde_json::json!({"binds": [{"source": "/etc/ssl/certs", "mode": "rw"}]}),
            serde_json::json!({"bind_classes": ["gpu"]}),
            serde_json::json!({"volumes": [{"name": "media", "mode": "ro"}]}),
        ] {
            let f: AllowanceFields = serde_json::from_value(fields.clone()).unwrap();
            let want = hlctrl_priv::baseline::item::elevated_allowance(&f);
            let section = SharedSection {
                all: AllowanceFields::default(),
                nodes: [("nas".to_string(), f)].into(),
            };
            assert_eq!(
                section.elevated(),
                want.map(|k| format!("nodes.nas: {k}")),
                "{fields}"
            );
        }
    }

    /// An empty file is the built-in defaults.
    #[test]
    fn empty_yaml_reproduces_defaults() {
        let cfg = PolicyConfig::from_yaml("").expect("empty is valid");
        assert!(cfg.ops.is_empty() && cfg.projects.is_empty());
        assert!(!cfg.for_op("compose.down", None).require_reason);
        assert!(!cfg.for_op("file.read", None).require_reason);
    }

    /// No file and no last-good copy: the defaults, with no digest; absence
    /// is their steady state at a reload, and a later reload picks the file
    /// up. An unreadable or invalid file is an error.
    #[test]
    fn load_absent_file_is_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        let last_good = dir.path();
        let shared = SharedPolicy::load(&path, Some(last_good)).expect("absent is the defaults");
        assert!(shared.loaded.read().unwrap().digest.is_none());
        assert_eq!(shared.source(), PolicySource::Defaults);
        assert!(shared.current().ops.is_empty());
        assert!(!shared.current().for_op("file.read", None).require_reason);
        // Still absent at reload: nothing to do, not an error.
        assert!(
            !shared
                .reload_if_changed(&path)
                .expect("absent stays the defaults")
        );
        assert_eq!(shared.source(), PolicySource::Defaults);

        std::fs::write(&path, "ops:\n  file.read:\n    require_reason: true\n").unwrap();
        assert!(shared.reload_if_changed(&path).expect("appeared"));
        assert!(shared.current().for_op("file.read", None).require_reason);
        assert_eq!(shared.source(), PolicySource::File);
        assert!(
            last_good.join(last_good_file()).exists(),
            "a load writes the last-good copy"
        );

        // A directory where the file should be cannot be read.
        let err = SharedPolicy::load(dir.path(), None).expect_err("a directory is not a file");
        assert!(matches!(err, PolicyError::Io(_)));
        // An invalid file stops startup.
        std::fs::write(&path, "ops: [\n").unwrap();
        let err = SharedPolicy::load(&path, None).expect_err("invalid");
        assert!(matches!(err, PolicyError::Parse(_)));
    }

    /// The file's removal keeps the stricter policy in force both on a
    /// running server and across a restart: nothing relaxes because the
    /// file disappeared.
    #[test]
    fn a_removed_file_keeps_its_policy_running_and_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        let last_good = dir.path();
        std::fs::write(&path, "default:\n  require_reason: true\n").unwrap();
        let running = SharedPolicy::load(&path, Some(last_good)).unwrap();
        assert!(running.current().for_op("file.read", None).require_reason);

        std::fs::remove_file(&path).unwrap();
        // Running: kept, and the reload fails as `absent`.
        let err = running.reload_if_changed(&path).expect_err("absent");
        assert!(matches!(err, PolicyError::Absent));
        assert_eq!(err.code(), "absent");
        assert!(running.current().for_op("file.read", None).require_reason);
        assert_eq!(running.source(), PolicySource::File);

        // Restarted: the last-good copy, and the reload fails the same way.
        let restarted = SharedPolicy::load(&path, Some(last_good)).unwrap();
        assert_eq!(restarted.source(), PolicySource::LastGood);
        assert!(restarted.current().for_op("file.read", None).require_reason);
        assert!(matches!(
            restarted.reload_if_changed(&path),
            Err(PolicyError::Absent)
        ));

        // The same file back: in force from the file again, nothing to parse
        // differently but the source changes.
        std::fs::write(&path, "default:\n  require_reason: true\n").unwrap();
        assert!(restarted.reload_if_changed(&path).unwrap());
        assert_eq!(restarted.source(), PolicySource::File);
        assert!(!restarted.reload_if_changed(&path).unwrap(), "unchanged");

        // An empty file is how the defaults come back.
        std::fs::write(&path, "").unwrap();
        assert!(restarted.reload_if_changed(&path).unwrap());
        assert!(!restarted.current().for_op("file.read", None).require_reason);
        std::fs::remove_file(&path).unwrap();
        let again = SharedPolicy::load(&path, Some(last_good)).unwrap();
        assert_eq!(again.source(), PolicySource::LastGood);
        assert!(!again.current().for_op("file.read", None).require_reason);
    }

    /// A last-good copy that does not parse stops startup rather than
    /// falling back to the defaults.
    #[test]
    fn an_invalid_last_good_copy_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        let last_good = dir.path();
        std::fs::write(last_good.join(last_good_file()), "ops: [\n").unwrap();
        let err = SharedPolicy::load(&path, Some(last_good)).expect_err("invalid copy");
        assert!(matches!(err, PolicyError::LastGood { .. }), "{err:?}");
    }

    /// A changed file is swapped in; an invalid one leaves the policy and
    /// the digest in force untouched and fails again until fixed; an
    /// unchanged file is not reloaded.
    #[test]
    fn reload_if_changed_follows_the_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(&path, "default:\n  require_reason: false\n").unwrap();
        let shared = SharedPolicy::load(&path, None).expect("valid");
        let held = shared.current();
        assert!(!shared.reload_if_changed(&path).unwrap(), "unchanged");

        std::fs::write(&path, "ops:\n  file.read:\n    require_reason: true\n").unwrap();
        assert!(shared.reload_if_changed(&path).expect("valid"));
        assert!(shared.current().for_op("file.read", None).require_reason);
        assert!(
            !held.for_op("file.read", None).require_reason,
            "a call keeps the policy it read"
        );
        assert!(!shared.reload_if_changed(&path).unwrap(), "unchanged");

        std::fs::write(&path, "ops: [\n").unwrap();
        for _ in 0..2 {
            let err = shared.reload_if_changed(&path).expect_err("invalid");
            assert!(matches!(err, PolicyError::Parse(_)));
        }
        assert!(
            shared.current().for_op("file.read", None).require_reason,
            "the previous policy stays in force"
        );

        std::fs::remove_file(&path).unwrap();
        let err = shared.reload_if_changed(&path).expect_err("missing");
        assert!(matches!(err, PolicyError::Absent));
        assert!(
            shared.current().for_op("file.read", None).require_reason,
            "the previous policy stays in force"
        );
    }

    /// YAML parses; a comment-only document is
    /// the defaults; an anchor or alias is refused with its position.
    #[test]
    fn yaml_refuses_duplicate_keys() {
        let dup = "ops:\n  compose.up:\n    require_reason: true\n  compose.up:\n    require_reason: false\n";
        assert!(matches!(
            PolicyConfig::from_yaml(dup),
            Err(PolicyError::Parse(_))
        ));
        // A repeated `loki` key is refused too, as the CLI's
        // `LokiSection::from_server_yaml` refuses it.
        let loki = "loki:\n  url: http://a:3100\nloki:\n  url: http://b:3100\n";
        assert!(matches!(
            PolicyConfig::from_yaml(loki),
            Err(PolicyError::Parse(_))
        ));
        let typed = "ops:\n  g: {true: {}, \"true\": {}}\n";
        assert!(matches!(
            PolicyConfig::from_yaml(typed),
            Err(PolicyError::Parse(ParseCause::DuplicateKey(_)))
        ));
    }

    #[test]
    fn yaml_parses_validates_and_refuses_anchors() {
        let cfg = PolicyConfig::from_yaml(
            "default:\n  require_reason: false\nops:\n  file.read:\n    require_reason: true\n\
             projects:\n  p:\n    ops:\n      compose.up:\n        require_reason: false\n",
        )
        .expect("valid");
        assert!(cfg.for_op("file.read", None).require_reason);
        assert!(!cfg.for_op("compose.up", Some("p")).require_reason);
        for empty in ["", "# only a comment\n", "---\n", "~\n"] {
            let cfg = PolicyConfig::from_yaml(empty).expect("empty is the defaults");
            assert!(cfg.ops.is_empty() && cfg.projects.is_empty(), "{empty:?}");
        }
        for bad in [
            "require_resaon: true",
            "default:\n  require_resaon: true",
            "ops:\n  compose.up:\n    require_reason: \"yes\"",
            "default: 3",
            "ops: [",
        ] {
            assert!(
                matches!(PolicyConfig::from_yaml(bad), Err(PolicyError::Parse(_))),
                "{bad:?} must not parse"
            );
        }
        let err = PolicyConfig::from_yaml("a: &x 1\nb: *x\n").expect_err("anchor");
        assert!(matches!(
            err,
            PolicyError::Parse(ParseCause::Anchor(a)) if a.line == 1 && a.column == 4
        ));
        assert!(err.to_string().contains("line 1, column 4"), "{err}");
    }

    /// A `server.toml` is never read: with no `server.yaml` the policy is the
    /// defaults, and a stale `server.toml.last-good` is not a last-good copy.
    #[test]
    fn toml_files_are_never_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("server.toml"),
            "[default]\nrequire_reason = true\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("server.toml.last-good"),
            "[default]\nrequire_reason = true\n",
        )
        .unwrap();
        let shared = SharedPolicy::load(&dir.path().join("server.yaml"), Some(dir.path())).unwrap();
        assert_eq!(shared.source(), PolicySource::Defaults);
        assert!(!shared.current().for_op("file.read", None).require_reason);
    }

    /// TOML text under the YAML name is a parse error, never the defaults.
    #[test]
    fn toml_text_is_refused_as_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(&path, "[ops.\"file.read\"]\nrequire_reason = true\n").unwrap();
        assert!(matches!(
            SharedPolicy::load(&path, None),
            Err(PolicyError::Parse(_))
        ));
    }

    /// The `loki` section is part of the file: valid, it is read with the
    /// rest; invalid, the whole file is (as any bad server.yaml); absent,
    /// Loki is not configured.
    #[test]
    fn the_loki_section_is_validated_with_the_file() {
        let cfg = PolicyConfig::from_yaml(
            "default:\n  require_reason: true\nloki:\n  url: http://loki:3100/\n",
        )
        .expect("valid");
        assert_eq!(cfg.loki().map(LokiSection::url), Some("http://loki:3100"));
        assert!(cfg.for_op("file.read", None).require_reason);
        assert!(PolicyConfig::from_yaml("").unwrap().loki().is_none());
        assert!(PolicyConfig::defaults().loki().is_none());
        assert!(
            PolicyConfig::from_yaml("default:\n  require_reason: true\n")
                .unwrap()
                .loki()
                .is_none()
        );
        for bad in [
            "loki: {}\n",
            "loki:\n  url: http://loki:3100\n  token: s3cret\n",
            "loki:\n  url: http://user:pw@loki:3100\n",
            "loki:\n  url: file:///etc/passwd\n",
            "loki:\n  url: http://loki:3100/?x=1\n",
            "loki: http://user:pw@loki:3100\n",
            "loki:\n  url: ''\n",
        ] {
            let err = PolicyConfig::from_yaml(bad).expect_err(bad);
            assert!(matches!(err, PolicyError::Parse(_)), "{bad}: {err:?}");
            assert!(!err.to_string().contains("pw"), "{bad}: {err}");
        }

        // A bad section on reload keeps the policy in force.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(&path, "loki:\n  url: http://loki:3100\n").unwrap();
        let shared = SharedPolicy::load(&path, None).unwrap();
        std::fs::write(&path, "loki:\n  url: gopher://loki\n").unwrap();
        assert!(matches!(
            shared.reload_if_changed(&path),
            Err(PolicyError::Parse(_))
        ));
        assert_eq!(
            shared.current().loki().map(LokiSection::url),
            Some("http://loki:3100")
        );
        // ... and at startup it is an error, as any invalid file.
        assert!(SharedPolicy::load(&path, None).is_err());
    }

    /// The attached Loki holder follows every policy put in force, logs a
    /// change only, and keeps its client when a reload fails.
    #[test]
    fn the_attached_loki_follows_the_policy() {
        use crate::authz::{LiveLoki, LokiChange};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        let cfg = Arc::new(hlctrl_core::config::Config::with_state_root("/tmp/state"));

        // No section at startup: disabled.
        std::fs::write(&path, "default:\n  require_reason: false\n").unwrap();
        let shared = SharedPolicy::load(&path, None).unwrap();
        let live = LiveLoki::new(Arc::clone(&cfg), None);
        assert!(shared.attach_loki(live.clone()).is_none());
        assert!(live.current().is_none());

        // Every clone of the policy drives the one holder.
        let clone = shared.clone();
        std::fs::write(&path, "loki:\n  url: http://a:3100\n").unwrap();
        assert!(clone.reload_if_changed(&path).unwrap());
        let first = live.current().expect("enabled");
        assert_eq!(
            live.apply(clone.current().loki()).unwrap(),
            LokiChange::Unchanged,
            "same section"
        );
        assert!(Arc::ptr_eq(&first, &live.current().unwrap()), "not rebuilt");

        // A failed reload changes nothing.
        std::fs::write(&path, "loki:\n  url: nope\n").unwrap();
        assert!(shared.reload_if_changed(&path).is_err());
        assert!(Arc::ptr_eq(&first, &live.current().unwrap()));

        std::fs::write(&path, "loki:\n  url: http://b:3100\n").unwrap();
        assert!(shared.reload_if_changed(&path).unwrap());
        assert!(!Arc::ptr_eq(&first, &live.current().unwrap()), "rebuilt");

        std::fs::write(&path, "").unwrap();
        assert!(shared.reload_if_changed(&path).unwrap());
        assert!(
            live.current().is_none(),
            "the section removed disables Loki"
        );

        // The changes apply reports.
        let live = LiveLoki::new(cfg, None);
        let s = |u: &str| LokiSection::new(u).unwrap();
        assert_eq!(live.apply(None).unwrap(), LokiChange::Disabled);
        assert_eq!(live.apply(None).unwrap(), LokiChange::Unchanged);
        assert_eq!(
            live.apply(Some(&s("http://a:3100"))).unwrap(),
            LokiChange::Enabled("a:3100".into())
        );
        assert_eq!(
            live.apply(Some(&s("https://b"))).unwrap(),
            LokiChange::Moved("b".into())
        );
        assert_eq!(live.apply(None).unwrap(), LokiChange::Disabled);
    }

    /// A holder whose builds fail while `fail` is set, and wait while `gate`
    /// is held; `inflight`/`max` count the builds running at once.
    struct Hooked {
        live: crate::authz::LiveLoki,
        fail: Arc<std::sync::atomic::AtomicBool>,
        gate: Arc<std::sync::Mutex<()>>,
        started: Arc<std::sync::atomic::AtomicUsize>,
        max: Arc<std::sync::atomic::AtomicUsize>,
    }

    fn hooked() -> Hooked {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let fail = Arc::new(AtomicBool::new(false));
        let gate = Arc::new(std::sync::Mutex::new(()));
        let started = Arc::new(AtomicUsize::new(0));
        let inflight = Arc::new(AtomicUsize::new(0));
        let max = Arc::new(AtomicUsize::new(0));
        let hook: crate::authz::BuildHook = {
            let (fail, gate, started, max) = (
                Arc::clone(&fail),
                Arc::clone(&gate),
                Arc::clone(&started),
                Arc::clone(&max),
            );
            Arc::new(move |_| {
                let now = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                max.fetch_max(now, Ordering::SeqCst);
                started.fetch_add(1, Ordering::SeqCst);
                drop(
                    gate.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                std::thread::yield_now();
                inflight.fetch_sub(1, Ordering::SeqCst);
                if fail.load(Ordering::SeqCst) {
                    Err(hlctrl_core::loki::ConfigError::Url {
                        why: "test: the build fails".into(),
                    })
                } else {
                    Ok(())
                }
            })
        };
        let cfg = Arc::new(hlctrl_core::config::Config::with_state_root("/tmp/state"));
        Hooked {
            live: crate::authz::LiveLoki::new(cfg, None).with_build_hook(hook),
            fail,
            gate,
            started,
            max,
        }
    }

    /// A reload whose Loki client cannot be built is refused as an invalid
    /// file: neither the policy, its digest nor the client changes, and the
    /// next reload of the same file tries again.
    #[test]
    fn a_failed_client_build_refuses_the_reload() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(&path, "loki:\n  url: http://a:3100\n").unwrap();
        let shared = SharedPolicy::load(&path, Some(dir.path())).unwrap();
        let h = hooked();
        assert!(shared.attach_loki(h.live.clone()).is_none());
        let first = h.live.current().expect("enabled");

        h.fail.store(true, Ordering::SeqCst);
        std::fs::write(
            &path,
            "default:\n  require_reason: true\nloki:\n  url: http://b:3100\n",
        )
        .unwrap();
        let err = shared.reload_if_changed(&path).expect_err("refused");
        assert!(matches!(err, PolicyError::Loki(_)), "{err:?}");
        assert_eq!(err.code(), "loki");
        assert_eq!(
            shared.current().loki().map(LokiSection::url),
            Some("http://a:3100"),
            "the policy in force is kept"
        );
        assert!(!shared.current().default.require_reason, "the whole policy");
        assert!(
            Arc::ptr_eq(&first, &h.live.current().unwrap()),
            "client kept"
        );
        let last_good = std::fs::read_to_string(dir.path().join(last_good_file())).unwrap();
        assert!(
            last_good.contains("http://a:3100"),
            "not saved as last-good"
        );

        // The digest was not recorded: the same file is tried again, and
        // loads once the client builds.
        let tries = h.started.load(Ordering::SeqCst);
        assert!(shared.reload_if_changed(&path).is_err());
        assert_eq!(h.started.load(Ordering::SeqCst), tries + 1, "retried");
        h.fail.store(false, Ordering::SeqCst);
        assert!(shared.reload_if_changed(&path).unwrap());
        assert_eq!(
            shared.current().loki().map(LokiSection::url),
            Some("http://b:3100")
        );
        assert_eq!(
            h.live.section().as_ref().map(LokiSection::url),
            Some("http://b:3100")
        );

        // At attach, a client that cannot be built leaves Loki disabled and
        // the policy as loaded; a later reload of a changed file retries.
        let other = SharedPolicy::load(&path, None).unwrap();
        let h2 = hooked();
        h2.fail.store(true, Ordering::SeqCst);
        assert!(matches!(
            other.attach_loki(h2.live.clone()),
            Some(PolicyError::Loki(_))
        ));
        assert!(h2.live.current().is_none());
        assert_eq!(
            other.current().loki().map(LokiSection::url),
            Some("http://b:3100"),
            "the policy stays as loaded"
        );
        h2.fail.store(false, Ordering::SeqCst);
        std::fs::write(&path, "loki:\n  url: http://c:3100\n").unwrap();
        assert!(other.reload_if_changed(&path).unwrap());
        assert_eq!(
            h2.live.section().as_ref().map(LokiSection::url),
            Some("http://c:3100")
        );
    }

    /// Overlapping reloads run one at a time, so the client in force always
    /// ends on the section of the policy in force.
    #[test]
    fn overlapping_reloads_keep_the_client_with_the_policy() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let shared = SharedPolicy::new(PolicyConfig::defaults());
        let h = hooked();
        assert!(shared.attach_loki(h.live.clone()).is_none());
        let paths: Vec<_> = (0..8)
            .map(|i| {
                let p = dir.path().join(format!("server-{i}.yaml"));
                std::fs::write(&p, format!("loki:\n  url: http://loki-{i}:3100\n")).unwrap();
                p
            })
            .collect();
        for _ in 0..5 {
            std::thread::scope(|scope| {
                for p in &paths {
                    let shared = shared.clone();
                    scope.spawn(move || shared.reload_if_changed(p).expect("valid"));
                }
            });
            assert_eq!(
                h.live.section(),
                shared.current().loki().cloned(),
                "the client follows the policy in force"
            );
        }
        assert_eq!(h.max.load(Ordering::SeqCst), 1, "one build at a time");
    }

    /// A build in progress holds no lock a reader takes: the policy and the
    /// client in force are read while it waits.
    #[test]
    fn reads_do_not_wait_on_a_client_build() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        std::fs::write(&path, "loki:\n  url: http://a:3100\n").unwrap();
        let shared = SharedPolicy::load(&path, None).unwrap();
        let h = hooked();
        assert!(shared.attach_loki(h.live.clone()).is_none());
        let first = h.live.current().expect("enabled");
        std::fs::write(&path, "loki:\n  url: http://b:3100\n").unwrap();

        let before = h.started.load(Ordering::SeqCst);
        std::thread::scope(|scope| {
            // Owned by this closure, so a failing assertion drops it while
            // unwinding, before the scope waits for the reload thread.
            let mut held = Some(h.gate.lock().unwrap());
            let reload = {
                let shared = shared.clone();
                let path = path.clone();
                scope.spawn(move || shared.reload_if_changed(&path))
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while h.started.load(Ordering::SeqCst) == before {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the reload never started its client build"
                );
                std::thread::yield_now();
            }
            // The build is waiting on the gate: reads still answer, with
            // what is in force.
            assert_eq!(
                shared.current().loki().map(LokiSection::url),
                Some("http://a:3100")
            );
            assert!(Arc::ptr_eq(&first, &h.live.current().unwrap()));
            assert_eq!(shared.source(), PolicySource::File);
            drop(held.take());
            assert!(reload.join().unwrap().unwrap());
        });
        assert_eq!(
            h.live.section().as_ref().map(LokiSection::url),
            Some("http://b:3100")
        );
    }
}

/// Characterization of the YAML loading of `server.yaml` (issue #347): pins
/// what [`PolicyConfig::from_yaml`] accepts and refuses today, through the
/// public entry point only, so a change of YAML parser keeps the same
/// behaviour. Error text is matched by serde's own substrings, never by a
/// parser's message or position.
#[cfg(test)]
mod yaml_characterization {
    use super::*;

    fn err(yaml: &str) -> String {
        match PolicyConfig::from_yaml(yaml) {
            Ok(_) => panic!("{yaml:?} must not parse"),
            Err(e) => {
                assert_eq!(e.code(), "parse", "{yaml:?}");
                let msg = e.to_string();
                assert!(!msg.is_empty());
                msg
            }
        }
    }

    fn ok(yaml: &str) -> PolicyConfig {
        PolicyConfig::from_yaml(yaml).unwrap_or_else(|e| panic!("{yaml:?}: {e}"))
    }

    #[test]
    fn empty_documents_give_the_defaults() {
        for y in [
            "",
            "# only a comment\n",
            "---\n",
            "~\n",
            "null\n",
            "{}\n",
            "---\n...\n",
        ] {
            let c = ok(y);
            assert!(c.ops.is_empty() && c.projects.is_empty(), "{y:?}");
            assert!(!c.for_op("compose.up", None).require_reason, "{y:?}");
            assert!(!c.principals().is_configured(), "{y:?}");
        }
        // characterized: a bare document end marker with no document is an empty
        // document, the defaults.
        let c = ok("...\n");
        assert!(c.ops.is_empty() && c.projects.is_empty());
        // A trailing `...` after a document is fine.
        ok("default: {}\n...\n");
    }

    #[test]
    fn a_document_that_is_not_a_map_is_refused() {
        // characterized: worded `expected mapping`
        for y in ["[]\n", "foo\n", "3\n"] {
            assert!(err(y).contains("expected mapping"), "{y:?}");
        }
    }

    #[test]
    fn unknown_fields_are_refused_by_name() {
        let e = err("bogus: 1\n");
        assert!(e.contains("unknown field `bogus`"), "{e}");
        let e = err("default:\n  require_reason: true\n  bogus: 1\n");
        assert!(e.contains("unknown field `bogus`"), "{e}");
        let e = err("ops:\n  compose.up:\n    require_resaon: true\n");
        assert!(e.contains("unknown field `require_resaon`"), "{e}");
        let e = err("projects:\n  p:\n    bogus: {}\n");
        assert!(e.contains("unknown field"), "{e}");
    }

    #[test]
    fn unknown_variants_and_missing_fields_are_named() {
        let e = err("approval:\n  gate:\n    default: sometimes\n");
        assert!(e.contains("unknown variant `sometimes`"), "{e}");
        let e = err("approval:\n  gate: {static_token: auto}\n");
        assert!(e.contains("unknown variant `auto`"), "{e}");
        let e = err("approval:\n  triggers: {exec_privileged: maybe}\n");
        assert!(e.contains("unknown variant"), "{e}");
        let e = err("principals:\n  clients: {boss: owner, c: {admin_tools: true}}\n");
        assert!(e.contains("missing field `allow`"), "{e}");
        let e = err("principals:\n  clients: {boss: owner, c: {allow: [{ops: [compose.up]}]}}\n");
        assert!(e.contains("missing field `target`"), "{e}");
    }

    #[test]
    fn a_bool_is_only_a_yaml_core_schema_bool() {
        for y in [
            "default:\n  require_reason: true\n",
            "default:\n  require_reason: True\n",
            "default:\n  require_reason: TRUE\n",
            "default:\n  require_reason: !!bool true\n",
            "default:\n  require_reason: ~\n",
            "default:\n  require_reason:\n",
        ] {
            ok(y);
        }
        // characterized: the YAML 1.1 words (`yes`, `Yes`, `on`) are
        // strings, so a bool field refuses them.
        // characterized: worded `invalid boolean`
        for v in ["yes", "Yes", "on", "\"yes\"", "1"] {
            let e = err(&format!("default:\n  require_reason: {v}\n"));
            assert!(e.contains("invalid boolean"), "{v}: {e}");
        }
        let e = err("ops:\n  g: {require_reason: yes}\n");
        assert!(e.contains("invalid boolean"), "{e}");
        // characterized: a quoted boolean is read into the typed field
        assert!(
            ok("default:\n  require_reason: \"true\"\n")
                .for_op("compose.up", None)
                .require_reason
        );
    }

    #[test]
    fn a_section_of_the_wrong_type_is_refused() {
        for y in [
            "default: 3\n",
            "default: []\n",
            "default: foo\n",
            "ops:\n  compose.up: 3\n",
        ] {
            // characterized: worded `expected mapping`
            assert!(err(y).contains("expected mapping"), "{y:?}");
        }
    }

    #[test]
    fn a_null_section_is_its_default() {
        // characterized: a key with no value (`ops:`) leaves the section at
        // its default.
        // characterized: so does an explicit `~`: the library reads both as null, and
        // a section field reads null as its default
        // (`hlctrl_priv::yaml::null_default`).
        for y in [
            "default:\n",
            "ops:\n",
            "approval:\n",
            "principals:\n",
            "default: ~\n",
            "ops: ~\n",
            "approval: ~\n",
            "principals: ~\n",
        ] {
            ok(y);
        }
        // characterized: a null entry of the `projects` map is refused, bare or `~`
        for y in ["projects:\n  p:\n", "projects:\n  p: ~\n"] {
            assert!(err(y).contains("expected mapping"), "{y:?}");
        }
    }

    #[test]
    fn a_bare_shared_section_key_loads_as_the_default() {
        for y in [
            "shared:\n",
            "shared:\n  all:\n",
            "shared:\n  nodes:\n",
            "shared:\n  all:\n  nodes:\n",
            "shared:\n  all: ~\n  nodes: ~\n",
        ] {
            ok(y);
        }
        // an allowance list inside an entry must be given a value, as must a
        // node's entry itself
        for y in [
            "shared:\n  all:\n    networks:\n",
            "shared:\n  all:\n    networks: ~\n",
            "shared:\n  nodes:\n    n1:\n",
        ] {
            let _ = err(y);
        }
    }

    #[test]
    fn a_key_repeated_across_scalar_types_is_the_duplicate_key_error() {
        for y in [
            "ops:\n  g: {true: {}, \"true\": {}}\n",
            "ops:\n  true: {}\n  \"true\": {}\n",
            "ops:\n  1: {}\n  \"1\": {}\n",
        ] {
            let e = PolicyConfig::from_yaml(y).expect_err(y);
            assert!(
                matches!(e, PolicyError::Parse(ParseCause::DuplicateKey(_))),
                "{y:?}: {e}"
            );
            assert!(e.to_string().contains("duplicate map key"), "{y:?}: {e}");
        }
        // The same-typed repeat is refused by the YAML parser's own check.
        let e = err("ops:\n  a: {}\n  a: {}\n");
        assert!(e.contains("duplicate"), "{e}");
    }

    #[test]
    fn non_string_scalar_keys_are_read_as_text() {
        // characterized: an int or bool key is accepted in a string-keyed map.
        for (y, key) in [
            ("ops:\n  1: {}\n", "1"),
            ("ops:\n  true: {require_reason: true}\n", "true"),
        ] {
            assert!(ok(y).ops.contains_key(key), "{y:?}");
        }
        // characterized: a null key is refused
        assert!(err("ops:\n  ~: {}\n").contains("null is not allowed"));
        // characterized: worded `expected string scalar`
        assert!(err("ops:\n  ? [a]\n  : {}\n").contains("expected string scalar"));
    }

    #[test]
    fn anchors_and_aliases_are_refused_with_their_position() {
        for (y, line, column, mark) in [
            ("a: &x 1\nb: *x\n", 1, 4, '&'),
            ("a: &x 1\n", 1, 4, '&'),
            ("ops: *x\n", 1, 6, '*'),
        ] {
            let e = PolicyConfig::from_yaml(y).expect_err(y);
            assert!(
                matches!(
                    &e,
                    PolicyError::Parse(ParseCause::Anchor(a))
                        if (a.line, a.column, a.mark) == (line, column, mark)
                ),
                "{y:?}: {e}"
            );
            assert!(
                e.to_string()
                    .contains(&format!("line {line}, column {column}")),
                "{e}"
            );
        }
    }

    #[test]
    fn syntax_errors_are_parse_errors() {
        for y in [
            "ops: [\n",
            "ops: {\n",
            "ops:\n\tx: {}\n",
            "ops:\n  x: {require_reason: true\n",
        ] {
            assert!(!err(y).is_empty(), "{y:?}");
        }
    }

    #[test]
    fn more_than_one_document_is_refused() {
        // characterized: a multi-document stream is a parse error.
        err("---\ndefault: {}\n---\nops: {}\n");
        err("default: {}\n---\n");
    }

    #[test]
    fn tags_and_a_byte_order_mark_are_accepted() {
        ok("ops:\n  x: !foo {}\n");
        ok("default: !!map {}\n");
        ok("\u{feff}default: {}\n");
    }

    #[test]
    fn approval_section_errors_are_reported_through_the_file() {
        let e = err("approval:\n  gate: {deafult: auto}\n");
        assert!(e.contains("unknown field `deafult`"), "{e}");
        let e = err("approval:\n  operator_approval: {}\n");
        assert!(e.contains("unknown field `operator_approval`"), "{e}");
        let e = err("approval:\n  gate: {default: none}\n");
        assert!(e.contains("may not be `none`"), "{e}");
    }

    #[test]
    fn principals_section_errors_are_reported_through_the_file() {
        let e = err("principals:\n  clients: {boss: nope}\n");
        assert!(e.contains("is not an entry"), "{e}");
        // characterized: a `clients` that is not a mapping is
        // worded `expected mapping`
        for y in [
            "principals:\n  clients: [a]\n",
            "principals:\n  clients: 3\n",
        ] {
            assert!(err(y).contains("expected mapping"), "{y:?}");
        }
        for y in [
            "principals:\n  clients: {boss: 3}\n",
            "principals:\n  clients: {boss: ~}\n",
            "principals:\n  clients: {boss: [owner]}\n",
            "principals:\n  clients: {boss: true}\n",
        ] {
            assert!(err(y).contains("invalid type"), "{y:?}");
        }
        let e = err("principals:\n  clients:\n    boss: owner\n    boss: owner\n");
        assert!(e.contains("duplicate"), "{e}");
        let allow = "allow: [{ops: [compose.up], target: {type: global}}]";
        // characterized: worded `invalid boolean`; a quoted `"true"` is read as the
        // boolean
        let e = err(&format!(
            "principals:\n  clients: {{boss: owner, c: {{{allow}, admin_tools: yes}}}}\n"
        ));
        assert!(e.contains("invalid boolean"), "{e}");
        let e = err(&format!(
            "principals:\n  clients: {{boss: owner, c: {{{allow}, admin_tools: true, admin_tools: false}}}}\n"
        ));
        assert!(e.contains("duplicate"), "{e}");
        let e = err(
            "principals:\n  clients: {boss: owner, c: {allow: [{ops: [compose.up], target: {type: nope}}]}}\n",
        );
        assert!(e.contains("unknown variant `nope`"), "{e}");
        // characterized: a numeric or boolean client id is read as its text.
        ok("principals:\n  clients: {1: owner}\n");
        ok("principals:\n  clients: {true: owner}\n");
    }
}
