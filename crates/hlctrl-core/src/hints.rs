//! Refusal hints: for a policy refusal, the one-sentence fix and the
//! `homelab_usage` section (`docs/service-usage.md` in `hlctrl-core`) that explains it.
//!
//! A hint is keyed on the refusal's structured rule id — a `denied` error's
//! `data.rule`, a `bind_denied` violation's `rule` — never on its message.
//! A rule this module does not know has no hint: an unknown rule is left to
//! its message rather than given a guess. [`hints_for`] collects them for an
//! error; [`crate::error::envelope`] adds them to the error body as `hints`
//! with [`POLICY_NOTE`] once beside them, and the CLI prints the same.

use serde::Serialize;
use serde_json::Value;

use crate::HlError;
use hlctrl_priv::proto::error::ErrorKind;

/// Said once per error that carries hints, never per hint.
pub const POLICY_NOTE: &str = "This is a policy refusal, not a tool fault: apply each hint, then \
     retry once; do not try another route to the same path.";

/// The kind of refusal a rule id belongs to. The two namespaces overlap
/// (`symlink`) with different fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A `bind_denied` violation: a compose host path the bind policy refused.
    BindDenied,
    /// A `denied` error: the path guard or a floor refused a target.
    Denied,
}

/// The fix for one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Hint {
    /// A section slug of the embedded service-usage document.
    pub usage_section: &'static str,
    /// One imperative sentence.
    pub text: &'static str,
}

/// A hint with the rule it was found for, as the error body carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleHint {
    pub rule: String,
    pub usage_section: &'static str,
    pub text: &'static str,
}

const fn h(usage_section: &'static str, text: &'static str) -> Option<Hint> {
    Some(Hint {
        usage_section,
        text,
    })
}

/// The hint for `rule` of a `refusal`, or `None` when the rule has none.
pub fn hint(refusal: Refusal, rule: &str) -> Option<Hint> {
    match refusal {
        Refusal::BindDenied => bind_hint(rule),
        Refusal::Denied => denied_hint(rule),
    }
}

fn bind_hint(rule: &str) -> Option<Hint> {
    // `read_only_required:<profile>`: the suffix names the profile and is never empty.
    if let Some(profile) = rule.strip_prefix("read_only_required:")
        && !profile.is_empty()
    {
        return h("bind-mounts", "Add `:ro` to this mount.");
    }
    match rule {
        "floor:project_dir" => h(
            "bind-mounts",
            "Mount a subdirectory of the project (`./data`), never the project directory or a \
             parent of it.",
        ),
        "floor:project_file" => h(
            "bind-mounts",
            "Do not mount the compose file or `.env`; mount a subdirectory that holds only the \
             service's data.",
        ),
        "floor:secret_dir" => h(
            "secrets",
            "Deliver secrets with compose `secrets:`, `configs:` or `env_file:`, never a bind \
             mount, and mount no path that contains a `secrets/` directory.",
        ),
        "floor:other_project" => h(
            "bind-mounts",
            "Mount only paths inside this project; copy what it needs from the other project.",
        ),
        "floor:scan_limit" => h(
            "bind-mounts",
            "Mount a narrower path; this one is too large to prove free of `secrets/` \
             directories.",
        ),
        "floor:snapshot_dir" => h(
            "bind-mounts",
            "Mount the live path, not a `.zfs` or `.snapshots` directory.",
        ),
        "floor:docker_system" => h(
            "bind-mounts",
            "Do not mount Docker's own state; only a profile in node policy admits it, so ask \
             the human admin.",
        ),
        "floor:run_secrets" => h(
            "secrets",
            "Do not mount the host's `/run/secrets`; deliver the service's secrets with compose \
             `secrets:`.",
        ),
        "symlink" => h(
            "bind-mounts",
            "Name the real path; a path with a symlink in it is never checked through.",
        ),
        "not_regular_file" => h(
            "secrets",
            "Point this entry at a regular file, not a directory or special file.",
        ),
        "interpolated" => h("bind-mounts", "Write this path literally, without `$`."),
        "secrets_interpolation" => h(
            "secrets",
            "Keep interpolation variables in the project's `.env`; a file in `secrets/` reaches \
             a container only through `env_file:`, `secrets:` or `configs:`.",
        ),
        "outside_project" => h(
            "bind-mounts",
            "Keep `include:` and `extends:` files inside the project directory.",
        ),
        "container_ref" => h(
            "bind-mounts",
            "Replace `volumes_from: container:<x>` with the service's own mounts.",
        ),
        "not_allowed" => h(
            "bind-mounts",
            "Mount a path inside the project instead; a shared host path is allowed only by \
             node policy, which the human admin changes.",
        ),
        "socket_proxy_write_not_allowed" => h(
            "bind-mounts",
            "Use the socket proxy's read tier; the write tier needs node policy, which the \
             human admin changes.",
        ),
        "invalid_path" => h(
            "bind-mounts",
            "Write the source as an absolute or `./` path; an empty path or `~user` cannot be \
             resolved.",
        ),
        _ => None,
    }
}

fn denied_hint(rule: &str) -> Option<Hint> {
    match rule {
        "secret_dir" => h(
            "secrets",
            "Set secret values with `homelab_secret_set` and list them with \
             `homelab_secret_list`; the file tools never read `secrets/`.",
        ),
        "secret_name" => h(
            "secrets",
            "Leave key and credential files to the service; the file tools cannot read, \
             overwrite or rename them.",
        ),
        "snapshot_dir" => h(
            "limits",
            "Use the live path; reach a snapshot with the snapshot and rollback tools.",
        ),
        "symlink" => h(
            "layout",
            "Name the symlink's target; the file tools never follow a symlink.",
        ),
        "validated_name" => h(
            "editing-files",
            "Write the content to that name with `homelab_file_write` instead of renaming onto \
             it.",
        ),
        "redacted" => h(
            "secrets",
            "Edit a redacted file only with `homelab_file_edit` replacements that keep it valid \
             and leave masked values, their keys and aliases unchanged.",
        ),
        "docker_system" => h(
            "principles",
            "Leave Docker's own state alone; use the compose and docker tools instead.",
        ),
        "run_secrets" => h(
            "secrets",
            "Leave the host's `/run/secrets` alone; a project's secrets are in its `secrets/` \
             and set with `homelab_secret_set`.",
        ),
        "block_paths" | "allow_paths" => h(
            "refusals",
            "Choose a path inside the project; the node policy that refused this one is changed \
             only by the human admin.",
        ),
        _ => None,
    }
}

/// The hints for `e`, in the order its rules appear, one per distinct rule:
/// a `denied` error's `rule`, or each `bind_denied` violation's. Empty for
/// any other error and for rules without a hint.
pub fn hints_for(e: &HlError) -> Vec<RuleHint> {
    match e {
        HlError::Denied { data, .. } => data
            .get("rule")
            .and_then(Value::as_str)
            .into_iter()
            .filter_map(|r| with_rule(Refusal::Denied, r))
            .collect(),
        HlError::Helper { error, .. } if error.kind == ErrorKind::BindDenied => {
            let mut out: Vec<RuleHint> = Vec::new();
            let rules = error
                .data
                .get("violations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| v.get("rule").and_then(Value::as_str));
            for rule in rules {
                if out.iter().all(|h| h.rule != rule)
                    && let Some(h) = with_rule(Refusal::BindDenied, rule)
                {
                    out.push(h);
                }
            }
            out
        }
        HlError::Destroy(d) => d.helper_cause().map(hints_for).unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn with_rule(refusal: Refusal, rule: &str) -> Option<RuleHint> {
    hint(refusal, rule).map(|h| RuleHint {
        rule: rule.to_string(),
        usage_section: h.usage_section,
        text: h.text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_priv::floor::FloorRule;

    /// Every `floor:<id>` the bind check can emit: each [`FloorRule`]. The
    /// match is exhaustive, so a new floor rule fails the build here until
    /// it is listed (and given a hint).
    fn floor_rules() -> Vec<FloorRule> {
        use FloorRule::*;
        let all = [SecretDir, SecretName, SnapshotDir, DockerSystem, RunSecrets];
        for r in all {
            match r {
                SecretDir | SecretName | SnapshotDir | DockerSystem | RunSecrets => {}
            }
        }
        all.to_vec()
    }

    /// The bind rule ids that refuse, besides `floor:<FloorRule>`. Source of
    /// truth: the `Err(..)` literals of `judge` and its callees in
    /// `hlctrl-priv/src/compose/bind.rs`, which are string literals the
    /// helper does not export; keep this list in step with them.
    const BIND_RULES: &[&str] = &[
        "floor:project_dir",
        "floor:project_file",
        "floor:secret_dir",
        "floor:other_project",
        "floor:scan_limit",
        "symlink",
        "not_regular_file",
        "interpolated",
        "secrets_interpolation",
        "outside_project",
        "container_ref",
        "not_allowed",
        "socket_proxy_write_not_allowed",
        "read_only_required:gpu",
        "invalid_path",
    ];

    /// Bind rule ids that are not a policy refusal and so have no hint:
    /// `io` is the helper failing to inspect the path.
    const BIND_RULES_WITHOUT_HINT: &[&str] = &["io"];

    /// `denied` rules with a hint: the floor ids, the guard's, and the
    /// controller's own (`validated_name`, `redacted`).
    const DENIED_RULES: &[&str] = &[
        "secret_dir",
        "secret_name",
        "snapshot_dir",
        "symlink",
        "validated_name",
        "redacted",
        "docker_system",
        "run_secrets",
        "block_paths",
        "allow_paths",
    ];

    fn every_bind_rule() -> Vec<String> {
        let floors = floor_rules()
            .into_iter()
            // `secret_name` is write-only, not refuse-everything: the bind
            // check never emits it as a floor (`floor::refusing_rules`).
            .filter(|r| *r != FloorRule::SecretName)
            .map(|r| format!("floor:{}", r.id()));
        BIND_RULES
            .iter()
            .map(|r| r.to_string())
            .chain(floors)
            .collect()
    }

    #[test]
    fn every_bind_rule_the_helper_emits_has_a_hint() {
        for rule in every_bind_rule() {
            assert!(hint(Refusal::BindDenied, &rule).is_some(), "{rule}");
        }
        for rule in BIND_RULES_WITHOUT_HINT {
            assert_eq!(hint(Refusal::BindDenied, rule), None, "{rule}");
        }
        for rule in ["read_only_required:host-metrics", "read_only_required:x"] {
            assert_eq!(
                hint(Refusal::BindDenied, rule),
                hint(Refusal::BindDenied, "read_only_required:gpu")
            );
        }
    }

    #[test]
    fn every_denied_floor_rule_has_a_hint() {
        for r in floor_rules() {
            assert!(hint(Refusal::Denied, r.id()).is_some(), "{r}");
        }
        for rule in DENIED_RULES {
            assert!(hint(Refusal::Denied, rule).is_some(), "{rule}");
        }
    }

    #[test]
    fn every_usage_section_named_exists_and_texts_are_one_short_sentence() {
        let all = every_bind_rule()
            .into_iter()
            .map(|r| hint(Refusal::BindDenied, &r))
            .chain(DENIED_RULES.iter().map(|r| hint(Refusal::Denied, r)));
        for h in all.map(Option::unwrap) {
            let doc = crate::usage::usage(Some(h.usage_section)).expect(h.usage_section);
            assert_eq!(doc.section.as_deref(), Some(h.usage_section));
            assert!(h.text.len() <= 160, "{}", h.text);
            assert!(h.text.ends_with('.'), "{}", h.text);
            assert_eq!(h.text.matches(". ").count(), 0, "{}", h.text);
            assert!(!h.text.contains("tool fault"), "{}", h.text);
        }
    }

    #[test]
    fn unknown_rules_have_no_hint() {
        for rule in [
            "",
            "nope",
            "floor:",
            "floor:nope",
            "read_only_required",
            "read_only_required:",
            "io",
        ] {
            assert_eq!(hint(Refusal::BindDenied, rule), None, "{rule:?}");
        }
        for rule in ["", "nope", "hard_block", "floor:secret_dir", "not_allowed"] {
            assert_eq!(hint(Refusal::Denied, rule), None, "{rule:?}");
        }
    }

    #[test]
    fn other_errors_have_no_hints() {
        assert!(hints_for(&HlError::denied("no rule")).is_empty());
        assert!(hints_for(&HlError::not_found("x")).is_empty());
        let helper = HlError::Helper {
            node: "n".into(),
            error: Box::new(hlctrl_priv::proto::HelperError::new(
                ErrorKind::Conflict,
                "x",
            )),
        };
        assert!(hints_for(&helper).is_empty());
    }
}
