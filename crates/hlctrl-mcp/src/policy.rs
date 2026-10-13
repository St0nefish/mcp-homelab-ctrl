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
//! [`PolicyConfig::load`] and [`PolicyConfig::from_yaml`] parse the config
//! file as **YAML**, matching this repo's configuration convention
//! (`nodes.yaml`, compose files). YAML is a superset of JSON, so an
//! all-JSON document (as might come from a generator, or an older config
//! written before this change) still parses without a second code path.
//!
//! ```yaml
//! default:
//!   require_reason: false
//! ops:
//!   compose.up:
//!     require_reason: true
//! projects:
//!   hlctrl-mcp:
//!     default:
//!       require_reason: true
//! ```
//!
//! Every field at every level is optional; omitted fields fall through to the
//! next level in the precedence chain (see below). An empty/absent config
//! file (`PolicyConfig::load(None)` or `PolicyConfig::defaults()`) reproduces
//! today's documented compose behaviour exactly. An unrecognized top-level or
//! per-op key — including a stale `auth_policy:` left over from a config
//! written before that mechanism was removed — is silently ignored rather
//! than a parse error, since neither `OpOverride` nor `RawPolicyConfig`
//! denies unknown fields.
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

use std::{collections::HashMap, fmt, fs, path::Path};

use serde::Deserialize;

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
#[serde(default)]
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
#[serde(default)]
struct ProjectPolicy {
    default: OpOverride,
    ops: HashMap<String, OpOverride>,
}

/// Raw, on-disk shape of the config file (before merging onto the built-in
/// defaults). Every field is optional so an empty `{}` is a valid config that
/// reproduces the built-in defaults untouched.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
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
    /// Failed to parse the config file contents (malformed YAML).
    Parse(serde_yaml_ng::Error),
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
    /// `require_reason: false`. Equivalent to `Self::load(None).unwrap()`.
    pub fn defaults() -> Self {
        PolicyConfig {
            default: OpPolicy {
                require_reason: false,
            },
            ops: builtin_ops(),
            projects: HashMap::new(),
        }
    }

    /// Load a policy config from `path`, merged onto [`Self::defaults`]. A
    /// missing `path` (`None`) returns the built-in defaults untouched.
    ///
    /// The file is parsed as **YAML** (see the module doc).
    pub fn load(path: Option<&Path>) -> Result<Self, PolicyError> {
        let Some(path) = path else {
            return Ok(Self::defaults());
        };
        let text = fs::read_to_string(path).map_err(PolicyError::Io)?;
        Self::from_yaml(&text)
    }

    /// Parse a policy config from a YAML string, merged onto
    /// [`Self::defaults`]. Exposed separately from [`Self::load`] so callers
    /// that already have the content in hand (env var, embedded default,
    /// tests) don't need a file on disk.
    pub fn from_yaml(text: &str) -> Result<Self, PolicyError> {
        let raw: RawPolicyConfig = serde_yaml_ng::from_str(text).map_err(PolicyError::Parse)?;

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
            projects:
              sandbox:
                ops:
                  compose.up:
                    require_reason: false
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

    /// An unknown key in the config file — such as a stale `auth_policy:`
    /// left over from a config written before that mechanism was removed —
    /// is ignored rather than a parse error.
    #[test]
    fn unknown_keys_are_ignored_not_a_parse_error() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            ops:
              compose.up:
                auth_policy: fresh
                require_reason: false
            "#,
        )
        .expect("unknown keys must not cause a parse error");
        assert!(!cfg.for_op("compose.up", None).require_reason);
    }

    /// YAML is a superset of JSON: an all-JSON config document (the format
    /// this module used before the switch to YAML) still parses correctly
    /// through `from_yaml`, with no separate JSON code path needed.
    #[test]
    fn json_shaped_document_still_parses_as_yaml() {
        let cfg =
            PolicyConfig::from_yaml(r#"{ "ops": { "file.read": { "require_reason": true } } }"#)
                .expect("JSON is valid YAML");
        assert!(cfg.for_op("file.read", None).require_reason);
    }

    /// `load(None)` reproduces the built-in defaults.
    #[test]
    fn load_none_reproduces_defaults() {
        let loaded = PolicyConfig::load(None).expect("load(None) never fails");
        let defaults = PolicyConfig::defaults();
        assert_eq!(
            loaded.for_op("compose.down", None),
            defaults.for_op("compose.down", None)
        );
    }

    /// `load` surfaces an I/O error for a missing file rather than silently
    /// falling back to defaults.
    #[test]
    fn load_missing_file_errors() {
        let err = PolicyConfig::load(Some(Path::new(
            "/nonexistent/path/hlctrl-mcp-policy-test.yaml",
        )))
        .expect_err("missing file must error");
        assert!(matches!(err, PolicyError::Io(_)));
    }
}
