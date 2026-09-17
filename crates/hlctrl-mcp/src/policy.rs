//! Configurable per-operation approval policy.
//!
//! Generalizes the hardcoded compose-only `op_class`/`require_reason` pair in
//! `main.rs` (see `docs/TOOLS.md` §Configuration) to every MCP tool, per
//! `docs/file-management-design.md` §7 ("Everything is gateable"): every
//! operation — reads included — has an `auth_policy`, with per-project
//! overrides so a project can be locked down harder than the global default.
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
//!   file.read:
//!     auth_policy: fresh
//! projects:
//!   hlctrl-mcp:
//!     default:
//!       auth_policy: fresh
//! ```
//!
//! Every field at every level is optional; omitted fields fall through to the
//! next level in the precedence chain (see below). An empty/absent config
//! file (`PolicyConfig::load(None)` or `PolicyConfig::defaults()`) reproduces
//! today's documented compose behaviour exactly.
//!
//! # Operation key scheme
//!
//! Keys are `"<category>.<action>"`, matching the tool-name suffix after the
//! `homelab_` prefix, category-first for readability:
//!
//! - `compose.{up,down,start,stop,restart}` — `homelab_compose` with that
//!   `operation`.
//! - `file.{list,read,edit,write,attrs}` — the `homelab_file_*` tools.
//! - `secret.{list,set}` — the `homelab_secret_*` tools.
//! - `changelog.add` — `homelab_changelog_add`. (`changelog.list`/`.show` are
//!   read-only and untracked here; they fall back to the global default,
//!   which matches their current unauthenticated behaviour.)
//!
//! `file.attrs` is gated like `file.edit`/`file.write` rather than like a
//! read: changing a file's owner or mode is a mutation, and one that can make
//! a service's config world-readable or unreadable to the container that
//! needs it. Defaulting it to `none` because it writes no *content* would be
//! a gap, so it defaults to `window`.
//!
//! # Precedence
//!
//! Resolution is **field-independent**: `auth_policy` and `require_reason`
//! each walk the same four-level chain and stop at the first level that sets
//! *that field*, independently of what the other field resolved to. This is
//! what lets a project-wide `default` (e.g. "everything in this project is
//! `fresh`") apply to `auth_policy` for an op while `require_reason` still
//! falls through further down the chain, and it's what lets a per-op
//! override touch only one field.
//!
//! For each field, in order:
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
//! `project` is `None` when the call isn't associated with a project (most
//! calls); only steps 3-4 apply in that case. An unknown op key simply misses
//! every map lookup and falls through to the global default — it never
//! panics. An unrecognized `auth_policy` string in the config, by contrast,
//! is a hard parse error (via `serde`'s enum deserialization) — never
//! silently coerced to a default.
//!
//! # Defaults (today's documented compose behaviour, preserved exactly)
//!
//! | op key           | `auth_policy` | `require_reason` |
//! |------------------|---------------|-------------------|
//! | `compose.up`     | `window`      | `true`            |
//! | `compose.down`   | `fresh`       | `true`            |
//! | `compose.start`  | `window`      | `false`           |
//! | `compose.stop`   | `window`      | `false`           |
//! | `compose.restart`| `window`      | `false`           |
//! | `changelog.add`  | `fresh`       | `false`           |
//! | `file.edit`      | `window`      | `false`           |
//! | `file.write`     | `window`      | `false`           |
//! | `secret.set`     | `fresh`       | `false`           |
//! | *(everything else)* | `none`     | `false`           |
//!
//! `changelog.add`'s `require_reason` is `false` here because its `reason`
//! field is already a mandatory schema field on that tool (see
//! `ChangelogAddParams_` in `main.rs`), not gated through the
//! `require_reason` mechanism — this table only tracks the latter.

use std::{collections::HashMap, fmt, fs, path::Path};

use serde::Deserialize;

use crate::otp::OtpClass;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Per-operation authorization class. Serializes/deserializes in
/// `snake_case` (`"none"`, `"window"`, `"fresh"`) for the config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthPolicy {
    /// No OTP required at all.
    None,
    /// Sliding-window eligible: an empty `otp` rides an open window; a valid
    /// `otp` opens/refreshes one. See [`OtpClass::Window`].
    Window,
    /// A fresh `otp` is required on every call, even with an open window.
    /// See [`OtpClass::Fresh`].
    Fresh,
}

/// The resolved policy for one operation call: what auth class applies, and
/// whether a `reason` argument is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpPolicy {
    pub auth_policy: AuthPolicy,
    pub require_reason: bool,
}

/// Map a resolved [`OpPolicy`] to the OTP gate class the caller should check
/// with, or `None` if the call requires no OTP at all.
///
/// `main.rs` calls this after resolving a policy so it only invokes
/// `OtpGate::check_or_open` when required:
///
/// ```ignore
/// let policy = self.policy.for_op("compose.up", None);
/// if let Some(class) = otp_class(&policy) {
///     gate.check_or_open(&session_id, class, &p.otp)?;
/// }
/// ```
pub fn otp_class(p: &OpPolicy) -> Option<OtpClass> {
    match p.auth_policy {
        AuthPolicy::None => None,
        AuthPolicy::Window => Some(OtpClass::Window),
        AuthPolicy::Fresh => Some(OtpClass::Fresh),
    }
}

/// A partial policy override: any field left `None` falls through to the
/// next level in the precedence chain. This is the shape used for `default`
/// and every entry in `ops` / `projects.*.ops` in the config file.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default)]
struct OpOverride {
    auth_policy: Option<AuthPolicy>,
    require_reason: Option<bool>,
}

impl OpOverride {
    /// Merge `other` on top of `self`: fields set in `other` win, fields left
    /// `None` in `other` keep `self`'s value.
    fn merged_with(self, other: OpOverride) -> OpOverride {
        OpOverride {
            auth_policy: other.auth_policy.or(self.auth_policy),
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
    /// Failed to parse the config file contents (includes an invalid
    /// `auth_policy` value, an unknown top-level field with `deny_unknown_fields`
    /// were it enabled, or malformed YAML).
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

/// The `(op_key, auth_policy, require_reason)` table this module preserves
/// exactly from today's hardcoded `op_class`/`require_reason` in `main.rs`
/// (compose) plus the always-`Fresh` gating already live for
/// `homelab_changelog_add`. See the module doc's default table for the
/// human-readable version of this list.
const BUILTIN_OPS: &[(&str, AuthPolicy, bool)] = &[
    ("compose.up", AuthPolicy::Window, true),
    ("compose.down", AuthPolicy::Fresh, true),
    ("compose.start", AuthPolicy::Window, false),
    ("compose.stop", AuthPolicy::Window, false),
    ("compose.restart", AuthPolicy::Window, false),
    ("changelog.add", AuthPolicy::Fresh, false),
    ("file.edit", AuthPolicy::Window, false),
    ("file.write", AuthPolicy::Window, false),
    ("file.attrs", AuthPolicy::Window, false),
    ("secret.set", AuthPolicy::Fresh, false),
];

fn builtin_ops() -> HashMap<String, OpOverride> {
    BUILTIN_OPS
        .iter()
        .map(|(key, auth_policy, require_reason)| {
            (
                (*key).to_string(),
                OpOverride {
                    auth_policy: Some(*auth_policy),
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
    /// behaviour exactly, everything else defaulting to `none` /
    /// `require_reason: false`. Equivalent to `Self::load(None).unwrap()`.
    pub fn defaults() -> Self {
        PolicyConfig {
            default: OpPolicy {
                auth_policy: AuthPolicy::None,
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
            auth_policy: raw.default.auth_policy.unwrap_or(base.default.auth_policy),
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
    /// `auth_policy` and `require_reason` each resolve independently via the
    /// four-level precedence chain documented on the module. An unknown `op`
    /// key, or `project` with no matching entry, simply falls through — this
    /// never panics.
    pub fn for_op(&self, op: &str, project: Option<&str>) -> OpPolicy {
        let project_policy = project.and_then(|p| self.projects.get(p));

        let auth_policy = project_policy
            .and_then(|proj| proj.ops.get(op))
            .and_then(|o| o.auth_policy)
            .or_else(|| project_policy.and_then(|proj| proj.default.auth_policy))
            .or_else(|| self.ops.get(op).and_then(|o| o.auth_policy))
            .unwrap_or(self.default.auth_policy);

        let require_reason = project_policy
            .and_then(|proj| proj.ops.get(op))
            .and_then(|o| o.require_reason)
            .or_else(|| project_policy.and_then(|proj| proj.default.require_reason))
            .or_else(|| self.ops.get(op).and_then(|o| o.require_reason))
            .unwrap_or(self.default.require_reason);

        OpPolicy {
            auth_policy,
            require_reason,
        }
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
                auth_policy: AuthPolicy::Window,
                require_reason: true
            }
        );
        assert_eq!(
            cfg.for_op("compose.down", None),
            OpPolicy {
                auth_policy: AuthPolicy::Fresh,
                require_reason: true
            }
        );
        assert_eq!(
            cfg.for_op("compose.start", None),
            OpPolicy {
                auth_policy: AuthPolicy::Window,
                require_reason: false
            }
        );
        assert_eq!(
            cfg.for_op("compose.stop", None),
            OpPolicy {
                auth_policy: AuthPolicy::Window,
                require_reason: false
            }
        );
        assert_eq!(
            cfg.for_op("compose.restart", None),
            OpPolicy {
                auth_policy: AuthPolicy::Window,
                require_reason: false
            }
        );
    }

    /// Changing owner or mode is a mutation — it is gated like the other
    /// writes, not left to the read default.
    #[test]
    fn file_attrs_defaults_to_the_write_gate() {
        let cfg = PolicyConfig::defaults();
        assert_eq!(
            cfg.for_op("file.attrs", None),
            OpPolicy {
                auth_policy: AuthPolicy::Window,
                require_reason: false
            }
        );
    }

    /// changelog.add keeps its current always-Fresh gating.
    #[test]
    fn changelog_add_keeps_current_gating() {
        let cfg = PolicyConfig::defaults();
        let p = cfg.for_op("changelog.add", None);
        assert_eq!(p.auth_policy, AuthPolicy::Fresh);
        // OtpClass has no PartialEq/Debug (owned by otp.rs, not this module),
        // so match on the shape rather than assert_eq!.
        assert!(matches!(otp_class(&p), Some(OtpClass::Fresh)));
    }

    /// A read op defaults to no OTP required.
    #[test]
    fn read_defaults_to_no_otp() {
        let cfg = PolicyConfig::defaults();
        let p = cfg.for_op("file.read", None);
        assert_eq!(p.auth_policy, AuthPolicy::None);
        assert!(otp_class(&p).is_none());

        let p = cfg.for_op("file.list", None);
        assert!(otp_class(&p).is_none());

        let p = cfg.for_op("secret.list", None);
        assert!(otp_class(&p).is_none());
    }

    /// File edits/writes and secret.set match their stated defaults.
    #[test]
    fn file_and_secret_write_defaults() {
        let cfg = PolicyConfig::defaults();
        assert_eq!(
            cfg.for_op("file.edit", None).auth_policy,
            AuthPolicy::Window
        );
        assert_eq!(
            cfg.for_op("file.write", None).auth_policy,
            AuthPolicy::Window
        );
        assert_eq!(
            cfg.for_op("secret.set", None).auth_policy,
            AuthPolicy::Fresh
        );
    }

    /// A global per-op override in the config file applies — including to a
    /// read op ("everything is gateable").
    #[test]
    fn global_per_op_override_applies_even_to_a_read() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            ops:
              file.read:
                auth_policy: fresh
            "#,
        )
        .expect("valid config");
        let p = cfg.for_op("file.read", None);
        assert_eq!(p.auth_policy, AuthPolicy::Fresh);
        assert!(matches!(otp_class(&p), Some(OtpClass::Fresh)));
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
                    auth_policy: none
            "#,
        )
        .expect("valid config");

        // Global default for compose.up is Window; the project override wins.
        assert_eq!(
            cfg.for_op("compose.up", Some("sandbox")).auth_policy,
            AuthPolicy::None
        );
        // Unaffected for calls outside that project.
        assert_eq!(
            cfg.for_op("compose.up", None).auth_policy,
            AuthPolicy::Window
        );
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
                  auth_policy: fresh
                ops:
                  compose.up:
                    auth_policy: window
            "#,
        )
        .expect("valid config");

        // compose.start has a global per-op default (Window) but no
        // project-level per-op override: project default wins.
        assert_eq!(
            cfg.for_op("compose.start", Some("hlctrl-mcp")).auth_policy,
            AuthPolicy::Fresh
        );
        // compose.up has an explicit project-level per-op override: that
        // wins over the project default.
        assert_eq!(
            cfg.for_op("compose.up", Some("hlctrl-mcp")).auth_policy,
            AuthPolicy::Window
        );
    }

    /// design §7's hlctrl-mcp-own-project case: a project-wide `fresh`
    /// default makes every op in that project resolve to Fresh, reads
    /// included, with zero per-op entries.
    #[test]
    fn whole_project_default_covers_every_op() {
        let cfg = PolicyConfig::from_yaml(
            r#"
            projects:
              hlctrl-mcp:
                default:
                  auth_policy: fresh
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
            assert_eq!(
                cfg.for_op(op, Some("hlctrl-mcp")).auth_policy,
                AuthPolicy::Fresh,
                "op {op} should be Fresh under the whole-project override"
            );
        }
        // Other projects (and no project) are unaffected.
        assert_eq!(cfg.for_op("file.read", None).auth_policy, AuthPolicy::None);
        assert_eq!(
            cfg.for_op("file.read", Some("other-project")).auth_policy,
            AuthPolicy::None
        );
    }

    /// An unknown op key falls back to the global default rather than
    /// panicking.
    #[test]
    fn unknown_op_falls_back_to_global_default() {
        let cfg = PolicyConfig::defaults();
        let p = cfg.for_op("no.such.op", None);
        assert_eq!(p.auth_policy, AuthPolicy::None);
        assert!(!p.require_reason);

        // Also true with an unknown project.
        let p = cfg.for_op("no.such.op", Some("no-such-project"));
        assert_eq!(p.auth_policy, AuthPolicy::None);
    }

    /// `require_reason` resolves independently of `auth_policy`, walking the
    /// same precedence chain.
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

    /// Parsing an invalid `auth_policy` value is a clear typed error, not a
    /// silent fallback to a default.
    #[test]
    fn invalid_auth_policy_value_errors() {
        let err = PolicyConfig::from_yaml(
            r#"
            ops:
              compose.up:
                auth_policy: yolo
            "#,
        )
        .expect_err("invalid auth_policy string must error");
        assert!(matches!(err, PolicyError::Parse(_)));
    }

    /// YAML is a superset of JSON: an all-JSON config document (the format
    /// this module used before the switch to YAML) still parses correctly
    /// through `from_yaml`, with no separate JSON code path needed.
    #[test]
    fn json_shaped_document_still_parses_as_yaml() {
        let cfg =
            PolicyConfig::from_yaml(r#"{ "ops": { "file.read": { "auth_policy": "fresh" } } }"#)
                .expect("JSON is valid YAML");
        let p = cfg.for_op("file.read", None);
        assert_eq!(p.auth_policy, AuthPolicy::Fresh);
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
