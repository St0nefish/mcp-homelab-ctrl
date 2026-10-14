//! Configurable per-operation `require_reason` policy.
//!
//! Generalizes the hardcoded compose-only `require_reason` check in
//! `main.rs` (see `docs/TOOLS.md` §Configuration) to every MCP tool, per
//! `docs/file-management-design.md` §7 ("Everything is gateable"): every
//! operation — reads included — has a `require_reason` setting, with
//! per-project overrides so a project can be locked down harder than the
//! global default.
//!
//! Approval (whether a write prompts the human before it runs) is no longer
//! this module's concern — it is enforced client-side via the MCP
//! `_meta["anthropic/requiresUserInteraction"]` flag on the relevant tools.
//! This module only ever governs `require_reason`, which is a separate,
//! server-enforced mechanism: a write tool called without a `reason` fails
//! before anything else happens.
//!
//! # Config file format
//!
//! The policy is `config/server.toml` in the state clone
//! ([`SERVER_CONFIG_PATH`]), parsed as **TOML** by [`PolicyConfig::from_toml`]
//! and read by [`PolicyConfig::load_file`]. Op keys contain a `.`, so they are
//! quoted:
//!
//! ```toml
//! [default]
//! require_reason = false
//!
//! [ops."compose.up"]
//! require_reason = true
//!
//! [projects.hlctrl-mcp.default]
//! require_reason = true
//! ```
//!
//! The server reads it at startup and again after every push whose digest
//! differs from the last successful load; the live value is a
//! [`SharedPolicy`], swapped only after the new file parsed, so an invalid
//! file keeps the previous policy in force. A file absent at startup leaves
//! the built-in defaults in force (a degraded start, logged, like a missing
//! state repo); an invalid or unreadable one stops the server. A reload that
//! finds the file missing or invalid keeps the previous policy and fails.
//!
//! Every field at every level is optional; omitted fields fall through to the
//! next level in the precedence chain (see below). An empty config
//! file (`PolicyConfig::defaults()`) reproduces
//! today's documented compose behaviour exactly. An unrecognized key at any level — including a
//! stale `auth_policy` or a typo such as `require_resaon` — is a parse error,
//! so a bad file never replaces the policy in force.
//!
//! # Operation key scheme
//!
//! Keys are `"<category>.<action>"`, matching the tool-name suffix after the
//! `homelab_` prefix, category-first for readability. The full set of keys,
//! every tool's assignment and the target kind each resolves to are in
//! `ops.rs` (`TOOL_OPS`); a key this module has no default for falls back to
//! the global default. The keys with built-in defaults:
//!
//! - `compose.{up,down,start,stop,restart}` — `homelab_compose` with that
//!   `operation`.
//! - `file.{list,read,edit,write,attrs,remove,rename}` and `dir.remove` — the
//!   `homelab_file_*` and `homelab_dir_remove` tools.
//! - `secret.{list,set}` — the `homelab_secret_*` tools.
//! - `dataset.destroy` — `homelab_dataset_destroy`. It has no project, so
//!   only the global `ops` overrides apply.
//! - `dataset.{create,set,inherit,share,rollback}` — the `homelab_dataset_*`
//!   tools of those names; `snapshot.destroy` — `homelab_snapshot_destroy`;
//!   `docker.image_prune` — `homelab_docker_image_prune`. None has a project.
//!   (The read tools `docker.image_ls`, `docker.df` and `lock.status` are
//!   untracked and fall back to the global default.)
//! - `changelog.add` — `homelab_changelog_add`. (`changelog.list`/`.show` are
//!   read-only and untracked here; they fall back to the global default,
//!   which matches their current unauthenticated behaviour.)
//!
//! # Precedence
//!
//! `require_reason` resolution walks a four-level chain and stops at the
//! first level that sets it:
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
//! # Defaults (today's documented compose behaviour, preserved exactly)
//!
//! | op key           | `require_reason` |
//! |------------------|-------------------|
//! | `compose.up`     | `true`            |
//! | `compose.down`   | `true`            |
//! | `compose.start`  | `false`           |
//! | `compose.stop`   | `false`           |
//! | `compose.restart`| `false`           |
//! | `changelog.add`  | `false`           |
//! | `file.edit`      | `false`           |
//! | `file.write`     | `false`           |
//! | `file.attrs`     | `false`           |
//! | `secret.set`     | `false`           |
//! | `dataset.destroy` | `false`          |
//! | `file.remove`, `dir.remove`, `file.rename` | `false` |
//! | `dataset.create`, `.set`, `.inherit`, `.share`, `.rollback` | `false` |
//! | `snapshot.destroy`, `docker.image_prune` | `false` |
//! | *(everything else)* | `false`        |
//!
//! `changelog.add`'s `require_reason` is `false` here because its `reason`
//! field is already a mandatory schema field on that tool (see
//! `ChangelogAddParams_` in `main.rs`), not gated through the
//! `require_reason` mechanism — this table only tracks the latter.

use std::{
    collections::HashMap,
    fmt, fs,
    path::Path,
    sync::{Arc, RwLock},
};

use serde::Deserialize;

use crate::propagate::file_digest;

/// Where the server's policy lives, relative to the state clone.
pub const SERVER_CONFIG_PATH: &str = "config/server.toml";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// The resolved policy for one operation call: whether a `reason` argument is
/// required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpPolicy {
    pub require_reason: bool,
}

/// A partial policy override: a field left `None` falls through to the next
/// level in the precedence chain. This is the shape used for `default` and
/// every entry in `ops` / `projects.*.ops` in the config file.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct OpOverride {
    require_reason: Option<bool>,
}

impl OpOverride {
    /// Merge `other` on top of `self`: fields set in `other` win, fields left
    /// `None` in `other` keep `self`'s value.
    fn merged_with(self, other: OpOverride) -> OpOverride {
        OpOverride {
            require_reason: other.require_reason.or(self.require_reason),
        }
    }
}

/// Per-project policy: a project-wide default plus per-op overrides scoped
/// to that project.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ProjectPolicy {
    default: OpOverride,
    ops: HashMap<String, OpOverride>,
}

/// Raw, on-disk shape of the config file (before merging onto the built-in
/// defaults). Every field is optional so an empty `{}` is a valid config that
/// reproduces the built-in defaults untouched.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPolicyConfig {
    default: OpOverride,
    ops: HashMap<String, OpOverride>,
    projects: HashMap<String, ProjectPolicy>,
}

/// Resolved policy configuration: a global default, global per-op overrides,
/// and per-project overrides. See the module doc for the config file format,
/// the op-key scheme, precedence, and the default table.
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    default: OpPolicy,
    ops: HashMap<String, OpOverride>,
    projects: HashMap<String, ProjectPolicy>,
}

/// Error loading or parsing a [`PolicyConfig`].
#[derive(Debug)]
pub enum PolicyError {
    /// Failed to read the config file from disk.
    Io(std::io::Error),
    /// Failed to parse the config file contents (malformed TOML, or a value
    /// of the wrong type).
    Parse(toml::de::Error),
}

/// The live policy: a handle every clone of the server shares, whose value
/// a state-repo push replaces ([`replace`](Self::replace)) while tool calls
/// read it ([`current`](Self::current)). A reader holds the lock only to
/// clone the `Arc`, so a swap never waits on a running call, and a call
/// keeps the policy it read for its whole run.
///
/// It also holds the digest (`sha256:<hex>`) of the file bytes it was last
/// successfully loaded from, so a reload can tell whether the file changed.
#[derive(Debug, Clone)]
pub struct SharedPolicy(Arc<RwLock<(Arc<PolicyConfig>, Option<String>)>>);

impl SharedPolicy {
    /// A policy not read from a file: no digest, so the first
    /// [`reload_if_changed`](Self::reload_if_changed) loads the file.
    #[cfg(test)]
    pub fn new(policy: PolicyConfig) -> Self {
        Self(Arc::new(RwLock::new((Arc::new(policy), None))))
    }

    /// Read and parse the file at `path`. An absent file starts the server
    /// on the built-in defaults with no digest (so the first
    /// [`reload_if_changed`](Self::reload_if_changed) that finds the file
    /// loads it); an unreadable or invalid file is an error.
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::warn!(
                    path = %path.display(),
                    "config/server.toml is absent — the built-in default policy is in force \
                     until the file exists"
                );
                return Ok(Self(Arc::new(RwLock::new((
                    Arc::new(PolicyConfig::defaults()),
                    None,
                )))));
            }
            Err(e) => return Err(PolicyError::Io(e)),
        };
        let policy = PolicyConfig::from_toml(&text)?;
        Ok(Self(Arc::new(RwLock::new((
            Arc::new(policy),
            Some(file_digest(text.as_bytes())),
        )))))
    }

    /// The policy in force now.
    pub fn current(&self) -> Arc<PolicyConfig> {
        // A poisoned lock still holds a whole `Arc`: the swap is one store.
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .clone()
    }

    /// Put `policy` in force for every call that starts from now on.
    #[cfg(test)]
    pub fn replace(&self, policy: PolicyConfig) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (Arc::new(policy), None);
    }

    /// Read `path`; when its digest differs from the one last loaded, parse
    /// it and put it in force (`Ok(true)`). An unchanged file is not parsed
    /// (`Ok(false)`). On any error the policy and digest in force are kept,
    /// so the same file fails again at the next call.
    pub fn reload_if_changed(&self, path: &Path) -> Result<bool, PolicyError> {
        let text = fs::read_to_string(path).map_err(PolicyError::Io)?;
        let digest = file_digest(text.as_bytes());
        if self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .as_deref()
            == Some(digest.as_str())
        {
            return Ok(false);
        }
        let policy = PolicyConfig::from_toml(&text)?;
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (Arc::new(policy), Some(digest));
        Ok(true)
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Io(e) => write!(f, "failed to read policy config: {e}"),
            PolicyError::Parse(e) => write!(f, "failed to parse policy config: {e}"),
        }
    }
}

impl std::error::Error for PolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PolicyError::Io(e) => Some(e),
            PolicyError::Parse(e) => Some(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Built-in defaults
// ---------------------------------------------------------------------------

/// The `(op_key, require_reason)` table this module preserves exactly from
/// today's hardcoded compose gating. See the module doc's default table for
/// the human-readable version of this list.
const BUILTIN_OPS: &[(&str, bool)] = &[
    ("compose.up", true),
    ("compose.down", true),
    ("compose.start", false),
    ("compose.stop", false),
    ("compose.restart", false),
    ("changelog.add", false),
    ("file.edit", false),
    ("file.write", false),
    ("file.attrs", false),
    ("secret.set", false),
    ("dataset.destroy", false),
    ("file.remove", false),
    ("dir.remove", false),
    ("file.rename", false),
    ("dataset.create", false),
    ("dataset.set", false),
    ("dataset.inherit", false),
    ("dataset.share", false),
    ("dataset.rollback", false),
    ("snapshot.destroy", false),
    ("docker.image_prune", false),
];

/// The op keys [`BUILTIN_OPS`] sets a default for.
#[cfg(test)]
pub(crate) fn builtin_op_keys() -> impl Iterator<Item = &'static str> {
    BUILTIN_OPS.iter().map(|(key, _)| *key)
}

fn builtin_ops() -> HashMap<String, OpOverride> {
    BUILTIN_OPS
        .iter()
        .map(|(key, require_reason)| {
            (
                (*key).to_string(),
                OpOverride {
                    require_reason: Some(*require_reason),
                },
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

impl PolicyConfig {
    /// Built-in defaults: reproduces today's documented compose/changelog
    /// behaviour exactly, everything else defaulting to
    /// `require_reason: false`.
    pub fn defaults() -> Self {
        PolicyConfig {
            default: OpPolicy {
                require_reason: false,
            },
            ops: builtin_ops(),
            projects: HashMap::new(),
        }
    }

    /// Parse a policy config from TOML, merged onto [`Self::defaults`].
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let raw: RawPolicyConfig = toml::from_str(text).map_err(PolicyError::Parse)?;

        let base = Self::defaults();
        let default = OpPolicy {
            require_reason: raw
                .default
                .require_reason
                .unwrap_or(base.default.require_reason),
        };

        let mut ops = base.ops;
        for (key, over) in raw.ops {
            ops.entry(key)
                .and_modify(|existing| *existing = existing.merged_with(over))
                .or_insert(over);
        }

        Ok(PolicyConfig {
            default,
            ops,
            projects: raw.projects,
        })
    }

    /// Resolve the effective policy for `op` (see the module doc for the
    /// op-key scheme), optionally scoped to `project`.
    ///
    /// `require_reason` resolves via the four-level precedence chain
    /// documented on the module. An unknown `op` key, or `project` with no
    /// matching entry, simply falls through — this never panics.
    pub fn for_op(&self, op: &str, project: Option<&str>) -> OpPolicy {
        let project_policy = project.and_then(|p| self.projects.get(p));

        let require_reason = project_policy
            .and_then(|proj| proj.ops.get(op))
            .and_then(|o| o.require_reason)
            .or_else(|| project_policy.and_then(|proj| proj.default.require_reason))
            .or_else(|| self.ops.get(op).and_then(|o| o.require_reason))
            .unwrap_or(self.default.require_reason);

        OpPolicy { require_reason }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Defaults match the documented compose table in `docs/TOOLS.md`
    /// §Configuration exactly.
    #[test]
    fn defaults_match_documented_compose_table() {
        let cfg = PolicyConfig::defaults();
        assert_eq!(
            cfg.for_op("compose.up", None),
            OpPolicy {
                require_reason: true
            }
        );
        assert_eq!(
            cfg.for_op("compose.down", None),
            OpPolicy {
                require_reason: true
            }
        );
        assert_eq!(
            cfg.for_op("compose.start", None),
            OpPolicy {
                require_reason: false
            }
        );
        assert_eq!(
            cfg.for_op("compose.stop", None),
            OpPolicy {
                require_reason: false
            }
        );
        assert_eq!(
            cfg.for_op("compose.restart", None),
            OpPolicy {
                require_reason: false
            }
        );
    }

    /// `file.attrs` defaults to no `reason` requirement, same as the other
    /// file-write ops.
    #[test]
    fn file_attrs_defaults_to_no_reason_required() {
        let cfg = PolicyConfig::defaults();
        assert_eq!(
            cfg.for_op("file.attrs", None),
            OpPolicy {
                require_reason: false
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

    /// File edits/writes and secret.set match their stated defaults.
    #[test]
    fn file_and_secret_write_defaults() {
        let cfg = PolicyConfig::defaults();
        assert!(!cfg.for_op("file.edit", None).require_reason);
        assert!(!cfg.for_op("file.write", None).require_reason);
        assert!(!cfg.for_op("secret.set", None).require_reason);
        assert!(!cfg.for_op("dataset.destroy", None).require_reason);
    }

    /// A global per-op override in the config file applies — including to a
    /// read op ("everything is gateable").
    #[test]
    fn global_per_op_override_applies_even_to_a_read() {
        let cfg = PolicyConfig::from_toml(
            r#"
            [ops."file.read"]
            require_reason = true
            "#,
        )
        .expect("valid config");
        assert!(cfg.for_op("file.read", None).require_reason);
    }

    /// A per-project, per-op override beats the global per-op override for
    /// that same op.
    #[test]
    fn per_project_op_override_beats_global_per_op() {
        let cfg = PolicyConfig::from_toml(
            r#"
            [projects.sandbox.ops."compose.up"]
            require_reason = false
            "#,
        )
        .expect("valid config");

        // Global default for compose.up is require_reason: true; the project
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
        let cfg = PolicyConfig::from_toml(
            r#"
            [projects.hlctrl-mcp.default]
            require_reason = true
            [projects.hlctrl-mcp.ops."compose.up"]
            require_reason = false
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
        let cfg = PolicyConfig::from_toml(
            r#"
            [projects.hlctrl-mcp.default]
            require_reason = true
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
        let cfg = PolicyConfig::from_toml(
            r#"
            [default]
            require_reason = true
            [ops."file.write"]
            require_reason = false
            [projects.audited.default]
            require_reason = true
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

    /// Malformed TOML, and a well-formed file whose value has the wrong
    /// type, are parse errors — never the defaults.
    #[test]
    fn invalid_toml_is_a_parse_error() {
        for bad in [
            "[ops.\"compose.up\"\nrequire_reason = true",
            "[ops.\"compose.up\"]\nrequire_reason = \"yes\"",
            "default = 3",
            "ops:\n  compose.up:\n    require_reason: true\n",
        ] {
            assert!(
                matches!(PolicyConfig::from_toml(bad), Err(PolicyError::Parse(_))),
                "{bad:?} must not parse"
            );
        }
    }

    /// An unknown key at any level is rejected, not ignored.
    #[test]
    fn unknown_keys_are_parse_errors() {
        for bad in [
            "require_resaon = true",
            "[default]\nrequire_resaon = true",
            "[ops.\"compose.up\"]\nrequire_resaon = true",
            "[projects.p]\nrequire_resaon = true",
            "[projects.p.default]\nrequire_resaon = true",
            "[projects.p.ops.\"compose.up\"]\nrequire_resaon = true",
        ] {
            assert!(
                matches!(PolicyConfig::from_toml(bad), Err(PolicyError::Parse(_))),
                "{bad:?} must not parse"
            );
        }
    }

    /// An empty file is the built-in defaults.
    #[test]
    fn empty_toml_reproduces_defaults() {
        let cfg = PolicyConfig::from_toml("").expect("empty is valid");
        assert!(cfg.for_op("compose.down", None).require_reason);
        assert!(!cfg.for_op("file.read", None).require_reason);
    }

    /// An absent file starts on the defaults with no digest, and a later
    /// reload picks the file up; an unreadable or invalid one is an error.
    #[test]
    fn load_absent_file_is_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let shared = SharedPolicy::load(&path).expect("absent is the defaults");
        assert!(shared.0.read().unwrap().1.is_none());
        assert!(shared.current().for_op("compose.down", None).require_reason);
        assert!(!shared.current().for_op("file.read", None).require_reason);
        // Still absent at reload: an error, the defaults stay.
        let err = shared.reload_if_changed(&path).expect_err("missing");
        assert!(matches!(err, PolicyError::Io(_)));

        std::fs::write(&path, "[ops.\"file.read\"]\nrequire_reason = true\n").unwrap();
        assert!(shared.reload_if_changed(&path).expect("appeared"));
        assert!(shared.current().for_op("file.read", None).require_reason);

        // A directory where the file should be cannot be read.
        let err = SharedPolicy::load(dir.path()).expect_err("a directory is not a file");
        assert!(matches!(err, PolicyError::Io(_)));
        // An invalid file stops startup.
        std::fs::write(&path, "[ops.\"file.read\"\n").unwrap();
        let err = SharedPolicy::load(&path).expect_err("invalid");
        assert!(matches!(err, PolicyError::Parse(_)));
    }

    /// A changed file is swapped in; an invalid one leaves the policy and
    /// the digest in force untouched and fails again until fixed; an
    /// unchanged file is not reloaded.
    #[test]
    fn reload_if_changed_follows_the_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        std::fs::write(&path, "[default]\nrequire_reason = false\n").unwrap();
        let shared = SharedPolicy::load(&path).expect("valid");
        let held = shared.current();
        assert!(!shared.reload_if_changed(&path).unwrap(), "unchanged");

        std::fs::write(&path, "[ops.\"file.read\"]\nrequire_reason = true\n").unwrap();
        assert!(shared.reload_if_changed(&path).expect("valid"));
        assert!(shared.current().for_op("file.read", None).require_reason);
        assert!(
            !held.for_op("file.read", None).require_reason,
            "a call keeps the policy it read"
        );
        assert!(!shared.reload_if_changed(&path).unwrap(), "unchanged");

        std::fs::write(&path, "[ops.\"file.read\"\nrequire_reason = false\n").unwrap();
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
        assert!(matches!(err, PolicyError::Io(_)));
    }
}
