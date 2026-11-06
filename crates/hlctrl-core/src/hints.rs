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
use hlctrl_priv::floor::FloorRule;
use hlctrl_priv::proto::docker_ops::{BindRule, FixedBindRule};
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
    use BindRule as B;
    use FixedBindRule as F;
    // Exhaustive, no wildcard: a new `BindRule` (or `FloorRule`) fails the
    // build here until it is given a hint or an explicit `None`.
    match BindRule::parse(rule)? {
        B::ReadOnlyRequired(_) => h("bind-mounts", "Add `:ro` to this mount."),
        B::Fixed(F::ProjectDir) => h(
            "bind-mounts",
            "Mount a subdirectory of the project (`./data`), never the project directory or a \
             parent of it.",
        ),
        B::Fixed(F::ProjectFile) => h(
            "bind-mounts",
            "Do not mount the compose file or `.env`; mount a subdirectory that holds only the \
             service's data.",
        ),
        B::Fixed(F::SecretDir) => h(
            "secrets",
            "Deliver secrets with compose `secrets:`, `configs:` or `env_file:`, never a bind \
             mount, and mount no path that contains a `secrets/` directory.",
        ),
        B::Fixed(F::OtherProject) => h(
            "bind-mounts",
            "Mount only paths inside this project; copy what it needs from the other project.",
        ),
        B::Fixed(F::ForeignSecret) => h(
            "secrets",
            "Deliver only files from this project's own `secrets/` directory; copy the secret \
             there instead of naming another project's.",
        ),
        B::Fixed(F::ScanLimit) => h(
            "bind-mounts",
            "Mount a narrower path; this one is too large to prove free of `secrets/` \
             directories.",
        ),
        B::Floor(FloorRule::SnapshotDir) => h(
            "bind-mounts",
            "Mount the live path, not a `.zfs` or `.snapshots` directory.",
        ),
        B::Floor(FloorRule::DockerSystem) => h(
            "bind-mounts",
            "Do not mount Docker's own state; only a profile in node policy admits it, so ask \
             the human admin.",
        ),
        B::Floor(FloorRule::RunSecrets) => h(
            "secrets",
            "Do not mount the host's `/run/secrets`; deliver the service's secrets with compose \
             `secrets:`.",
        ),
        B::Fixed(F::Symlink) => h(
            "bind-mounts",
            "Name the real path; a path with a symlink in it is never checked through.",
        ),
        B::Fixed(F::NotRegularFile) => h(
            "secrets",
            "Point this entry at a regular file, not a directory or special file.",
        ),
        B::Fixed(F::Interpolated) => h("bind-mounts", "Write this path literally, without `$`."),
        B::Fixed(F::SecretsInterpolation) => h(
            "secrets",
            "Keep interpolation variables in the project's `.env`; a file in `secrets/` reaches \
             a container only through `env_file:`, `secrets:` or `configs:`.",
        ),
        B::Fixed(F::OutsideProject) => h(
            "bind-mounts",
            "Keep `include:` and `extends:` files inside the project directory.",
        ),
        B::Fixed(F::WritableContainsMount) => h(
            "bind-mounts",
            "Mount sibling directories, not one writable directory holding another mount's \
             source, or make the outer mount `:ro`.",
        ),
        B::Fixed(F::WritableContainsComposeFile) => h(
            "bind-mounts",
            "Keep `include:`, `extends:`, `env_file:` and `label_file:` files out of every \
             writable mount, or make that mount `:ro`.",
        ),
        B::Fixed(F::RemoteInclude) => h(
            "bind-mounts",
            "Copy the remote compose file into the project and `include:` or `extends:` the \
             local copy.",
        ),
        B::Fixed(F::ContainerRef) => h(
            "bind-mounts",
            "Replace `volumes_from: container:<x>` with the service's own mounts.",
        ),
        B::Fixed(F::NotAllowed) => h(
            "bind-mounts",
            "Mount a path inside the project instead; a shared host path is allowed only by \
             node policy, which the human admin changes.",
        ),
        B::Fixed(F::SocketProxyWriteNotAllowed) => h(
            "bind-mounts",
            "Use the socket proxy's read tier; the write tier needs node policy, which the \
             human admin changes.",
        ),
        B::Fixed(F::InvalidPath) => h(
            "bind-mounts",
            "Write the source as an absolute or `./` path; an empty path or `~user` cannot be \
             resolved.",
        ),
        B::Fixed(F::CapPrivileged) => h(
            "capabilities",
            "Remove `privileged: true`; only a node-policy grant for this service admits it, so \
             ask the human admin.",
        ),
        B::Fixed(F::CapAdd) => h(
            "capabilities",
            "Remove this `cap_add` entry; only a node-policy grant naming it for this service \
             admits it.",
        ),
        B::Fixed(F::CapHostNetwork) => h(
            "capabilities",
            "Remove `network_mode: host` and publish ports instead; only node policy grants \
             host networking.",
        ),
        B::Fixed(F::CapHostNamespace) => h(
            "capabilities",
            "Remove the `host` namespace setting; only a node-policy grant for this service \
             admits it.",
        ),
        B::Fixed(F::CapUnconfined) => h(
            "capabilities",
            "Remove the unconfined `security_opt`; only a node-policy grant for this service \
             admits it.",
        ),
        B::Fixed(F::CapDeviceCgroupRules) => h(
            "capabilities",
            "Remove `device_cgroup_rules`; only a node-policy grant for this service admits \
             them.",
        ),
        B::Fixed(F::CapGpu) => h(
            "capabilities",
            "Remove the GPU or device request; only a node-policy grant for this service \
             admits one, so ask the human admin.",
        ),
        B::Fixed(F::CapDevices) => h(
            "capabilities",
            "Remove this device, or name only devices the node-policy grant for this service \
             lists in its `devices`; ask the human admin to add one.",
        ),
        B::Fixed(F::CapGroupAdd) => h(
            "capabilities",
            "Remove this `group_add` entry; only a node-policy grant naming it for this service \
             admits it.",
        ),
        B::Fixed(F::CapAnnotations) => h(
            "capabilities",
            "Remove `annotations`; only a node-policy grant for this service admits them, so \
             ask the human admin.",
        ),
        B::Fixed(F::CapLogging) => h(
            "capabilities",
            "Use logging driver json-file, local, journald or none with size, file, tag and \
             label options only; anything else needs a grant.",
        ),
        B::Fixed(F::CapOom) => h(
            "capabilities",
            "Remove the negative `oom_score_adj` or `oom_kill_disable`; only a node-policy \
             grant for this service admits them.",
        ),
        B::Fixed(F::CapImageMismatch) => h(
            "capabilities",
            "Set `image` to exactly the one this service's node-policy grant pins, with no \
             `build`.",
        ),
        B::Fixed(F::CapImageNotPulled) => h(
            "capabilities",
            "Run compose `pull` first, then retry: a granted image is judged as the node has \
             it, never as `up` would pull it.",
        ),
        B::Fixed(F::CapImageUnverified) => h(
            "capabilities",
            "Run compose `pull` and do not build or tag that image name here: a grant admits \
             only an image pulled from its registry.",
        ),
        B::Fixed(F::SocketProxyNotPulled) => h(
            "bind-mounts",
            "Run compose `pull` first, then retry: a socket proxy is vetted only as the image \
             the node has.",
        ),
        B::Fixed(F::SocketProxyUnverified) => h(
            "bind-mounts",
            "Run compose `pull` and do not build or tag the proxy's image name here: only an \
             image pulled from its registry is vetted.",
        ),
        B::Fixed(F::UnjudgedKey) => h(
            "capabilities",
            "Remove this compose key or value; the check does not judge it, so no node policy \
             admits it.",
        ),
        B::Fixed(F::VolumeDriver) => h(
            "bind-mounts",
            "Use a plain named volume or a bind mount; a volume with another driver or non-bind \
             `driver_opts` is never admitted.",
        ),
        B::Fixed(F::OtherProjectVolume) => h(
            "bind-mounts",
            "Use a volume of this project; another project's volume is admitted only by this \
             service's node-policy grant, so ask the human admin.",
        ),
        B::Fixed(F::UnownedVolume) => h(
            "bind-mounts",
            "Let compose create the volume (drop `external` and `name`), or ask the human admin \
             to grant it in this service's `volumes`.",
        ),
        B::Fixed(F::StaleContainer) => h(
            "compose-operations",
            "Run compose `up` for this service: its container was created from another config, \
             which `start` and `restart` would run unjudged.",
        ),
        B::Fixed(F::NetworkDriver) => h(
            "capabilities",
            "Attach to a plain bridge network of this project; another driver or a named host \
             bridge needs this service's node-policy grant.",
        ),
        B::Fixed(F::OtherProjectNetwork) => h(
            "capabilities",
            "Use a network of this project; another project's network is admitted only by \
             this service's node-policy grant, so ask the human admin.",
        ),
        B::Fixed(F::UnownedNetwork) => h(
            "capabilities",
            "Let compose create the network (drop `external` and `name`), or ask the human \
             admin to grant it in this service's `networks`.",
        ),
        // Not a policy refusal: the helper failed to inspect the path.
        B::Fixed(F::Io) => None,
        // Write-only floors: unreachable by construction, as `BindRule::parse`
        // yields only refuse-everything floors (a `secrets/` refusal is
        // `F::SecretDir`). Listed so the match stays wildcard-free.
        B::Floor(FloorRule::SecretDir | FloorRule::SecretName) => None,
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
        "unvalidated_compose" => h(
            "editing-files",
            "Write a compose file inside a compose project's directory; a path in no project \
             has nothing to validate it against.",
        ),
        "root_itself" => h(
            "editing-files",
            "Name a path inside the root; a policy root itself is only read or listed.",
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
        HlError::UnsupportedOperation { op, .. } if op == COMPOSE_BUILD_OP => vec![RuleHint {
            rule: COMPOSE_BUILD_OP.to_string(),
            usage_section: "compose-operations",
            text: OLD_HELPER_BUILD_TEXT,
        }],
        // A helper that predates self-update cannot be told to update itself.
        HlError::UnsupportedOperation { op, .. } if op == HELPER_UPDATE_OP => vec![RuleHint {
            rule: HELPER_UPDATE_OP.to_string(),
            usage_section: "refusals",
            text: PRE_UPDATE_HELPER_TEXT,
        }],
        // Any other op the node's helper does not serve: the helper is
        // older than this server, and updating it is the fix.
        HlError::UnsupportedOperation { op, .. } => vec![RuleHint {
            rule: op.clone(),
            usage_section: "refusals",
            text: OLD_HELPER_TEXT,
        }],
        _ => Vec::new(),
    }
}

/// The op a helper that predates build options does not serve.
const COMPOSE_BUILD_OP: &str = "compose.build";

const OLD_HELPER_BUILD_TEXT: &str = "Update the node's helper with `homelab_helper_update` \
     (`hlctrl privileges --update`), then run the rebuild again.";

const OLD_HELPER_TEXT: &str = "Update the node's helper with `homelab_helper_update` \
     (`hlctrl privileges --update`), then retry.";

/// The op a helper that predates self-update does not serve.
const HELPER_UPDATE_OP: &str = "helper.update";

const PRE_UPDATE_HELPER_TEXT: &str = "This helper predates self-update: install the new helper by \
     hand (`packaging/ansible/update-binary.sh`), then retry.";

/// Said once beside the hints of an `unsupported_operation`: the node's
/// helper is older than this server, which is not a policy refusal.
pub const OLD_HELPER_NOTE: &str = "The node's helper is older than this server and does not \
     serve this operation; update it, then retry.";

/// The note that goes with the hints of `e`: [`OLD_HELPER_NOTE`] for an
/// `unsupported_operation`, [`POLICY_NOTE`] for a policy refusal.
pub fn note_for(e: &HlError) -> &'static str {
    match e {
        HlError::UnsupportedOperation { .. } => OLD_HELPER_NOTE,
        _ => POLICY_NOTE,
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

    /// `denied` rules with a hint: the floor ids, the guard's, and the
    /// controller's own (`validated_name`, `redacted`).
    const DENIED_RULES: &[&str] = &[
        "secret_dir",
        "secret_name",
        "snapshot_dir",
        "symlink",
        "validated_name",
        "unvalidated_compose",
        "root_itself",
        "redacted",
        "docker_system",
        "run_secrets",
        "block_paths",
        "allow_paths",
    ];

    /// Every bind rule id the helper emits that has a hint: each
    /// [`BindRule`] but `io`, which is the helper failing to inspect the path.
    fn every_bind_rule() -> Vec<String> {
        let floors = FloorRule::ALL
            .iter()
            .filter(|r| r.effect() == hlctrl_priv::floor::FloorEffect::Refuse)
            .map(|r| BindRule::Floor(*r));
        FixedBindRule::ALL
            .iter()
            .filter(|r| **r != FixedBindRule::Io)
            .map(|r| BindRule::Fixed(*r))
            .chain(floors)
            .chain([BindRule::ReadOnlyRequired("gpu".into())])
            .map(|r| r.id())
            .collect()
    }

    #[test]
    fn every_bind_rule_the_helper_emits_has_a_hint() {
        for rule in every_bind_rule() {
            assert!(hint(Refusal::BindDenied, &rule).is_some(), "{rule}");
        }
        assert_eq!(hint(Refusal::BindDenied, FixedBindRule::Io.id()), None);
        for rule in ["read_only_required:host-metrics", "read_only_required:x"] {
            assert_eq!(
                hint(Refusal::BindDenied, rule),
                hint(Refusal::BindDenied, "read_only_required:gpu")
            );
        }
    }

    #[test]
    fn every_denied_floor_rule_has_a_hint() {
        for r in FloorRule::ALL {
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
    fn a_helper_without_compose_build_is_told_to_update() {
        let e = HlError::UnsupportedOperation {
            node: "charlie".into(),
            op: "compose.build".into(),
        };
        let hints = hints_for(&e);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].rule, "compose.build");
        assert!(hints[0].text.contains("homelab_helper_update"));
        assert!(hints[0].text.contains("hlctrl privileges --update"));
        assert!(hints[0].text.len() <= 160 && hints[0].text.ends_with('.'));
        assert!(crate::usage::usage(Some(hints[0].usage_section)).is_ok());
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "unsupported_operation");
        assert_eq!(body["hints"][0]["rule"], "compose.build");
        assert_eq!(body["hints_note"], OLD_HELPER_NOTE);
        // Every other op the helper does not serve is told to update too.
        for op in [
            "compose.oneshot",
            "secret.generate",
            "secret.copy",
            "zfs.pools",
        ] {
            let other = HlError::UnsupportedOperation {
                node: "charlie".into(),
                op: op.into(),
            };
            let hints = hints_for(&other);
            assert_eq!(hints.len(), 1, "{op}");
            assert_eq!(hints[0].rule, op);
            assert!(hints[0].text.contains("homelab_helper_update"), "{op}");
            assert!(hints[0].text.contains("hlctrl privileges --update"), "{op}");
            assert!(hints[0].text.len() <= 160 && hints[0].text.ends_with('.'));
            assert!(crate::usage::usage(Some(hints[0].usage_section)).is_ok());
            let body = crate::error::envelope(&other);
            assert_eq!(body["hints"][0]["rule"], op);
            assert_eq!(body["hints_note"], OLD_HELPER_NOTE);
        }
    }

    #[test]
    fn a_helper_without_self_update_is_not_told_to_update_itself() {
        let e = HlError::UnsupportedOperation {
            node: "charlie".into(),
            op: "helper.update".into(),
        };
        let hints = hints_for(&e);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].rule, "helper.update");
        assert!(!hints[0].text.contains("homelab_helper_update"));
        assert!(!hints[0].text.contains("privileges --update"));
        assert!(hints[0].text.contains("update-binary.sh"));
        assert!(hints[0].text.len() <= 160 && hints[0].text.ends_with('.'));
        assert!(crate::usage::usage(Some(hints[0].usage_section)).is_ok());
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
