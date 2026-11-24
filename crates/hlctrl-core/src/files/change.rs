//! The file tools as one implementation for both ingress paths: the argument
//! rules and the validate, precondition, write, diff and digest sequence of
//! `file-edit` / `homelab_file_edit`, `file-write` / `homelab_file_write` and
//! `file-attrs` / `homelab_file_attrs`.
//!
//! Each edge parses its own argument syntax, resolves and authorizes its
//! target, calls a function here and renders the result with
//! [`FileChange::to_value`] / [`FileChange::to_edit_value`] /
//! [`AttrsChange::to_value`], so the two answer the same input with the same
//! refusal and the same fields. The changelog entry is the edge's to write
//! ([`crate::changelog::log_change`]) once the change is made; its outcome is
//! passed to the renderers.

use crate::approval_gate::WriteGate;
use hlctrl_priv::proto::ops::Holder;
use serde_json::{Value, json};

use crate::error::{HlError, Result, envelope};
use crate::file_rules::RuleNotice;
use crate::files::apply::{
    FileEdit, MissingParents, Precondition, WriteOutcome, prepare_edit, read_fresh, set_attrs,
    write_file_gated,
};
use crate::files::attrs::{AttrRequest, AttrWarning, Attrs};
use crate::files::edit::{Edit, unified_diff};
use crate::files::read::served_digest;
use crate::files::redact;
use crate::files::remove::ChangeWarning;
use crate::files::snapshot::no_snapshot_warning;
use crate::files::target::{FileSelector, ResolvedFile};
use crate::files::validate::{kind_for, validate_local};
use crate::inventory::NodeEntry;
use crate::ssh::SshRunner;

/// A well-known file a caller names instead of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTarget {
    /// The project's compose file.
    Compose,
    /// The project's `.env`.
    Env,
}

/// Turn a caller's `path` / `target` pair into a selector.
///
/// Exactly one must be given: a path and a keyword together is ambiguous about
/// which file was meant, and neither leaves nothing to act on.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for both or neither.
pub fn file_selector(path: Option<String>, target: Option<FileTarget>) -> Result<FileSelector> {
    match (path, target) {
        (Some(_), Some(_)) => Err(HlError::InvalidInput {
            message: "supply either path or target, not both".to_string(),
        }),
        (None, None) => Err(HlError::InvalidInput {
            message: "supply a path, or target 'compose' or 'env'".to_string(),
        }),
        (Some(p), None) => Ok(FileSelector::Relative(p)),
        (None, Some(FileTarget::Compose)) => Ok(FileSelector::Compose),
        (None, Some(FileTarget::Env)) => Ok(FileSelector::Env),
    }
}

/// The [`FileEdit`] an edit call asks for: its `edits` or its `content`,
/// exactly one.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for both or neither.
pub fn file_edit(edits: Option<Vec<Edit>>, content: Option<String>) -> Result<FileEdit> {
    match (edits, content) {
        (Some(_), Some(_)) => Err(HlError::InvalidInput {
            message: "supply either edits or content, not both".to_string(),
        }),
        (None, None) => Err(HlError::InvalidInput {
            message: "supply edits (search/replace pairs) or content (the whole file)".to_string(),
        }),
        (Some(edits), None) => Ok(FileEdit::Replace(edits)),
        (None, Some(content)) => Ok(FileEdit::Overwrite(content)),
    }
}

/// An attribute change must change something.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a request with no owner, group or mode.
pub fn require_attrs(attrs: &AttrRequest) -> Result<()> {
    if attrs.is_empty() {
        return Err(HlError::InvalidInput {
            message: "supply at least one of owner, group or mode".to_string(),
        });
    }
    Ok(())
}

/// A content change that was written.
#[derive(Debug)]
pub struct FileChange {
    pub node: String,
    pub path: String,
    /// The unified diff, masked for a redacted file; `None` when a redacted
    /// file could not be masked (never a raw diff).
    pub diff: Option<String>,
    /// The hash a read of the new content would serve (for a redacted file,
    /// its freshness token).
    pub sha256: String,
    /// The size a read would serve (`None` for a redacted file that cannot be
    /// masked).
    pub size: Option<u64>,
    pub created: bool,
    pub attrs: crate::files::apply::AttrsReport,
    pub warnings: Vec<AttrWarning>,
    /// Where an admin's explicit owner, group or mode overrode the file rule
    /// covering the path ([`crate::file_rules`]).
    pub rule_notices: Vec<RuleNotice>,
    /// The pre-write snapshot ids, `None` when there was nothing to snapshot.
    pub snapshot: Option<Vec<String>>,
    /// What the change left that the caller must know about, as a remove's
    /// (`no_snapshot_backend` on a node that takes no snapshot).
    pub change_warnings: Vec<ChangeWarning>,
    /// Replacements an edit made; `None` for a whole-file write.
    pub replacements: Option<usize>,
    /// The compose standards verdict on a compose file's write (an admin's
    /// warnings; a tenant's write with an error finding was refused).
    pub standards: Option<crate::standards::StandardsReport>,
    /// The missing parent directories the write created before the file, as
    /// absolute paths, outermost first; empty when its parent existed.
    pub created_dirs: Vec<String>,
}

impl FileChange {
    /// The response body of a whole-file write, `changelog` being the
    /// changelog outcome. `warnings` is present only when there is one.
    pub fn to_value(&self, changelog: Value) -> Value {
        let mut body = json!({
            "node": self.node,
            "path": self.path,
            "diff": self.diff,
            "sha256": self.sha256,
            "size": self.size,
            "created": self.created,
            "attrs": self.attrs,
            "attr_warnings": attr_warnings_value(&self.warnings),
            "snapshot": self.snapshot,
            "changelog": changelog,
        });
        if !self.change_warnings.is_empty() {
            body["warnings"] = json!(self.change_warnings);
        }
        if !self.rule_notices.is_empty() {
            body["file_rule_notices"] = json!(self.rule_notices);
        }
        if !self.created_dirs.is_empty() {
            body["created_dirs"] = json!(self.created_dirs);
        }
        if let Some(s) = &self.standards {
            body["standards"] = s.to_value();
        }
        body
    }

    /// [`to_value`](Self::to_value) with the edit's `replacements` (`null`
    /// for an edit that supplied the whole content).
    pub fn to_edit_value(&self, changelog: Value) -> Value {
        let mut body = self.to_value(changelog);
        body["replacements"] = json!(self.replacements);
        body
    }
}

/// The `attr_warnings` of a write response: each attribute step that failed
/// after the content was written — the attributes it concerned, and its error
/// in the [`envelope`] form.
pub fn attr_warnings_value(warnings: &[AttrWarning]) -> Value {
    Value::Array(
        warnings
            .iter()
            .map(|w| json!({ "attrs": w.attrs, "error": envelope(&w.error) }))
            .collect(),
    )
}

/// The diff of a write of `resolved` from `before` to `after` as it may be
/// shown: a redacted file's is between the two masked renderings, and when
/// either cannot be masked there is no diff at all, never a raw one. What
/// the write's response and its approval show.
pub fn shown_diff(resolved: &ResolvedFile, before: &str, after: &str) -> Option<String> {
    match resolved.redaction.as_ref() {
        None => Some(unified_diff(&resolved.path, before, after)),
        Some(spec) => match (
            redact::masked(&resolved.path, before, spec),
            redact::masked(&resolved.path, after, spec),
        ) {
            (Ok(b), Ok(a)) => Some(unified_diff(&resolved.path, &b, &a)),
            _ => None,
        },
    }
}

/// Validate `after`, lock, snapshot, write, and describe the change.
///
/// The order is §11.11 item 1 of `docs/decisions/node-privileged-helper.md`
/// ([`write_file`]), and each step exists because the one before it can fail
/// cheaply: content is validated before anything on the node is touched, the
/// project lock is held across snapshot and write so a deploy cannot
/// interleave with them, the snapshot is taken before the write so there is a
/// rollback point, and the write is compare-and-swap on `before` (or on the
/// file's absence), in place, keeping the file's owner, group and mode except
/// where `attrs` changes them. The caller writes the changelog after.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn write_validated(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    before: &str,
    after: &str,
    attrs: &AttrRequest,
    holder: Holder,
    replacements: Option<usize>,
    gate: WriteGate<'_>,
    parents: MissingParents,
) -> Result<FileChange> {
    // A parser's or `docker compose config`'s message can quote the content
    // it choked on, so for a redacted file only the fact of the failure is
    // reported.
    let applied = match gate.file_rules {
        Some(rules) => rules.apply(&resolved.node, &resolved.path, attrs, &resolved.caller)?,
        None => crate::file_rules::Applied {
            request: attrs.clone(),
            notices: Vec::new(),
        },
    };
    let attrs = &applied.request;
    let redacted = resolved.redaction.as_ref();
    let withhold = |e: HlError| match (redacted, e) {
        (Some(_), HlError::ValidationFailed { .. }) => HlError::ValidationFailed {
            message: format!(
                "{} failed validation; details withheld because the file is redacted",
                resolved.path
            ),
        },
        (_, e) => e,
    };
    validate_local(kind_for(&resolved.path), after).map_err(withhold)?;

    // For a redacted file, the token and masked size a read would give: the
    // real hash and size would test a guessed secret. Computed before the
    // write, so content that cannot be described is not written.
    let (sha256, size) = served_digest(resolved, after)?;

    let expect = if resolved.exists {
        Precondition::Content(before)
    } else {
        Precondition::Absent
    };
    let WriteOutcome {
        snapshot,
        commit,
        standards,
        created_dirs,
    } = write_file_gated(
        runner, entry, resolved, expect, after, attrs, holder, gate, parents,
    )
    .await
    .map_err(withhold)?;

    let diff = shown_diff(resolved, before, after);

    Ok(FileChange {
        node: resolved.node.clone(),
        path: resolved.path.clone(),
        diff,
        sha256,
        size,
        created: commit.created,
        attrs: commit.attrs,
        warnings: commit.warnings,
        rule_notices: applied.notices,
        snapshot,
        change_warnings: no_snapshot_warning(entry).into_iter().collect(),
        replacements,
        standards,
        created_dirs,
    })
}

/// Edit `resolved` as `edit` says, against the content `read_sha256` names.
///
/// A redacted file is edited as it was read — masked — and secrets cannot be
/// touched by an edit ([`crate::files::apply::apply_to`]).
///
/// # Errors
///
/// As [`prepare_edit`] and [`write_file`].
#[allow(clippy::too_many_arguments)]
pub async fn edit_file(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    read_sha256: &str,
    edit: &FileEdit,
    attrs: &AttrRequest,
    holder: Holder,
    gate: WriteGate<'_>,
) -> Result<FileChange> {
    let prepared = prepare_edit(runner, resolved, read_sha256, edit).await?;
    write_validated(
        runner,
        entry,
        resolved,
        &prepared.before,
        &prepared.after,
        attrs,
        holder,
        prepared.replacements,
        gate,
        // An edit reads the file first: it never creates one, nor its parents.
        MissingParents::Refuse,
    )
    .await
}

/// Write `content` to `resolved` in full, creating it if it does not exist.
///
/// A hash is required for an existing file and rejected for a new one: the
/// two cases are different intentions, and silently accepting the wrong one
/// is how an overwrite gets mistaken for a create.
///
/// # Errors
///
/// [`HlError::Denied`] for a redacted file (a whole-file write would have to
/// carry every secret the caller was never shown);
/// [`HlError::InvalidInput`] for a missing or superfluous `read_sha256`; as
/// [`read_fresh`] and [`write_file`].
#[allow(clippy::too_many_arguments)]
pub async fn write_whole(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    read_sha256: Option<&str>,
    content: &str,
    attrs: &AttrRequest,
    holder: Holder,
    gate: WriteGate<'_>,
    parents: MissingParents,
) -> Result<FileChange> {
    if resolved.redaction.is_some() {
        return Err(HlError::denied_by(
            crate::files::redact::REDACTED_RULE,
            format!(
                "{} is a redacted file and cannot be written whole; change its \
                 configuration with homelab_file_edit and its secrets with \
                 homelab_secret_set",
                resolved.path
            ),
        ));
    }
    let before = if resolved.exists {
        let Some(expected) = read_sha256 else {
            return Err(HlError::InvalidInput {
                message: format!(
                    "{} exists — supply read_sha256 from your last read to overwrite it",
                    resolved.path
                ),
            });
        };
        read_fresh(runner, resolved, expected).await?
    } else {
        if read_sha256.is_some() {
            return Err(HlError::InvalidInput {
                message: format!(
                    "{} does not exist — omit read_sha256 when creating a file",
                    resolved.path
                ),
            });
        }
        String::new()
    };
    write_validated(
        runner, entry, resolved, &before, content, attrs, holder, None, gate, parents,
    )
    .await
}

/// An attribute change that was made.
#[derive(Debug)]
pub struct AttrsChange {
    pub node: String,
    pub path: String,
    /// The attributes the file has now.
    pub attrs: Attrs,
}

impl AttrsChange {
    /// The response body, `changelog` being the changelog outcome.
    pub fn to_value(&self, changelog: Value) -> Value {
        json!({
            "node": self.node,
            "path": self.path,
            "owner": self.attrs.owner,
            "group": self.attrs.group,
            "mode": self.attrs.mode,
            "changelog": changelog,
        })
    }
}

/// Change the owner, group or mode of the existing file `resolved`.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an empty request ([`require_attrs`]);
/// [`HlError::NotFound`] for a file that does not exist; as [`set_attrs`].
pub async fn change_attrs(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    attrs: &AttrRequest,
) -> Result<AttrsChange> {
    require_attrs(attrs)?;
    if !resolved.exists {
        return Err(HlError::NotFound {
            data: Default::default(),
            message: format!("{} does not exist", resolved.path),
        });
    }
    let meta = set_attrs(runner, resolved, attrs).await?;
    Ok(AttrsChange {
        node: resolved.node.clone(),
        path: resolved.path.clone(),
        attrs: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::apply::{HolderTool, write_holder};
    use crate::files::model::content_hash;
    use crate::files::testing::{self, APPS, fixture};
    use crate::fs::guard::Operation;
    use crate::priv_client::testing::{FakeHelper, RuntimeFixture};

    const CONTENT: &str = "a: 1\nb: 2\n";

    fn fx() -> Option<RuntimeFixture> {
        fixture(|t| {
            std::fs::write(t.join(APPS).join("myapp/conf/a.yml"), CONTENT).unwrap();
        })
    }

    async fn at(h: &FakeHelper, fx: &RuntimeFixture, rel: &str) -> ResolvedFile {
        testing::resolve(
            h,
            fx,
            &FileSelector::Relative(rel.into()),
            Operation::Mutate,
        )
        .await
        .unwrap()
    }

    fn entry() -> NodeEntry {
        testing::inventory("/unused", None)
            .get("box4")
            .unwrap()
            .clone()
    }

    fn holder(op: &str) -> Holder {
        write_holder(HolderTool::Cli, op, Some("test"))
    }

    fn no_attrs() -> AttrRequest {
        AttrRequest::default()
    }

    #[tokio::test]
    async fn an_edit_is_written_and_described_with_its_diff_digest_and_count() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        let edit = FileEdit::Replace(vec![Edit {
            old: "b: 2".into(),
            new: "b: 3".into(),
            replace_all: false,
        }]);
        let c = edit_file(
            &h,
            &entry(),
            &r,
            &content_hash(CONTENT),
            &edit,
            &no_attrs(),
            holder("file.edit"),
            crate::approval_gate::ADMIN,
        )
        .await
        .unwrap();
        assert_eq!(c.replacements, Some(1));
        assert!(!c.created);
        assert_eq!(c.sha256, content_hash("a: 1\nb: 3\n"));
        assert_eq!(c.size, Some(10));
        assert!(c.diff.as_deref().unwrap().contains("+b: 3"));
        let body = c.to_edit_value(json!({"logged": false}));
        assert_eq!(body["replacements"], 1);
        assert_eq!(body["node"], "box4");
        assert_eq!(body["snapshot"], Value::Null);
        assert_eq!(body["attr_warnings"], json!([]));
        assert_eq!(
            std::fs::read_to_string(fx.path().join(APPS).join("myapp/conf/a.yml")).unwrap(),
            "a: 1\nb: 3\n"
        );
        assert_eq!(h.sessions()[0].params.holder.op, "file.edit");
    }

    #[tokio::test]
    async fn content_that_fails_validation_is_never_written() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        let e = edit_file(
            &h,
            &entry(),
            &r,
            &content_hash(CONTENT),
            &FileEdit::Overwrite("a: [unclosed\n".into()),
            &no_attrs(),
            holder("file.edit"),
            crate::approval_gate::ADMIN,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::ValidationFailed { .. }), "{e:?}");
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn write_whole_creates_without_a_hash_and_refuses_the_wrong_hash_rule() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let new = at(&h, &fx, "conf/new.txt").await;
        let e = write_whole(
            &h,
            &entry(),
            &new,
            Some("ab"),
            "x\n",
            &no_attrs(),
            holder("file.write"),
            crate::approval_gate::ADMIN,
            MissingParents::Create,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        let c = write_whole(
            &h,
            &entry(),
            &new,
            None,
            "x\n",
            &no_attrs(),
            holder("file.write"),
            crate::approval_gate::ADMIN,
            MissingParents::Create,
        )
        .await
        .unwrap();
        assert!(c.created);
        assert_eq!(c.replacements, None);
        assert!(c.to_value(json!(null)).get("replacements").is_none());

        let existing = at(&h, &fx, "conf/a.yml").await;
        let e = write_whole(
            &h,
            &entry(),
            &existing,
            None,
            "x\n",
            &no_attrs(),
            holder("file.write"),
            crate::approval_gate::ADMIN,
            MissingParents::Create,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        assert_eq!(
            std::fs::read_to_string(fx.path().join(APPS).join("myapp/conf/a.yml")).unwrap(),
            CONTENT
        );
    }

    #[tokio::test]
    async fn attrs_of_a_missing_file_are_not_found_and_an_empty_request_is_refused() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let missing = at(&h, &fx, "conf/none.txt").await;
        let mode = AttrRequest::parse(None, None, Some("0600")).unwrap();
        let e = change_attrs(&h, &missing, &mode).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        let existing = at(&h, &fx, "conf/a.yml").await;
        let e = change_attrs(&h, &existing, &no_attrs()).await.unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        let c = change_attrs(&h, &existing, &mode).await.unwrap();
        assert_eq!(c.attrs.mode, "0600");
        assert_eq!(c.to_value(json!(null))["mode"], "0600");
    }

    #[test]
    fn file_selector_path_only_is_relative() {
        let sel = file_selector(Some("dynamic/routers.yaml".into()), None).unwrap();
        assert!(matches!(sel, FileSelector::Relative(p) if p == "dynamic/routers.yaml"));
    }

    #[test]
    fn file_selector_target_keywords_map_to_compose_and_env() {
        assert!(matches!(
            file_selector(None, Some(FileTarget::Compose)).unwrap(),
            FileSelector::Compose
        ));
        assert!(matches!(
            file_selector(None, Some(FileTarget::Env)).unwrap(),
            FileSelector::Env
        ));
    }

    #[test]
    fn file_selector_needs_exactly_one() {
        for r in [
            file_selector(Some("x".into()), Some(FileTarget::Env)),
            file_selector(None, None),
        ] {
            assert!(matches!(r, Err(HlError::InvalidInput { .. })), "{r:?}");
        }
    }

    #[test]
    fn file_edit_needs_exactly_one_of_edits_and_content() {
        assert!(matches!(
            file_edit(Some(vec![]), Some("x".into())),
            Err(HlError::InvalidInput { .. })
        ));
        assert!(matches!(
            file_edit(None, None),
            Err(HlError::InvalidInput { .. })
        ));
        assert!(matches!(
            file_edit(None, Some("x".into())),
            Ok(FileEdit::Overwrite(c)) if c == "x"
        ));
        let e = Edit {
            old: "a".into(),
            new: "b".into(),
            replace_all: false,
        };
        assert!(matches!(
            file_edit(Some(vec![e]), None),
            Ok(FileEdit::Replace(v)) if v.len() == 1
        ));
    }

    #[test]
    fn an_empty_attribute_request_is_invalid_input() {
        let empty = AttrRequest::parse(None, None, None).unwrap();
        assert!(matches!(
            require_attrs(&empty),
            Err(HlError::InvalidInput { message }) if message.contains("at least one")
        ));
        let some = AttrRequest::parse(None, None, Some("0644")).unwrap();
        assert!(require_attrs(&some).is_ok());
    }

    fn rules(enforce: bool) -> crate::file_rules::FileRules {
        crate::file_rules::FileRules::from_server_yaml(&format!(
            "file_rules:\n  - {{match: \"/**/new.txt\", mode: \"0640\", enforce: {enforce}}}\n  \
             - {{match: \"/**/a.yml\", mode: \"0600\", enforce: {enforce}}}\n"
        ))
        .unwrap()
        .unwrap()
    }

    /// A create under an enforcing rule takes the rule's mode in place of the
    /// parent-derived default.
    #[tokio::test]
    async fn a_create_under_an_enforcing_rule_takes_the_rules_mode() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let new = at(&h, &fx, "conf/new.txt").await;
        let rules = rules(true);
        let c = write_whole(
            &h,
            &entry(),
            &new,
            None,
            "x\n",
            &no_attrs(),
            holder("file.write"),
            crate::approval_gate::ADMIN.with_file_rules(Some(&rules)),
            MissingParents::Create,
        )
        .await
        .unwrap();
        assert!(c.created);
        assert_eq!(c.attrs.after.as_ref().unwrap().mode, "0640");
        assert!(c.rule_notices.is_empty());
        assert!(c.to_value(json!(null)).get("file_rule_notices").is_none());
    }

    /// An edit of an existing file is corrected to the rule's mode after the
    /// write.
    #[tokio::test]
    async fn an_edit_under_an_enforcing_rule_corrects_the_mode() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        let rules = rules(true);
        let c = edit_file(
            &h,
            &entry(),
            &r,
            &content_hash(CONTENT),
            &FileEdit::Overwrite("a: 1\nb: 9\n".into()),
            &no_attrs(),
            holder("file.edit"),
            crate::approval_gate::ADMIN.with_file_rules(Some(&rules)),
        )
        .await
        .unwrap();
        assert_eq!(c.attrs.after.as_ref().unwrap().mode, "0600");
        assert_eq!(c.attrs.applied, [crate::files::attrs::AttrName::Mode]);
    }

    /// An admin's explicit value wins over the rule and the response says so.
    #[tokio::test]
    async fn an_admins_explicit_value_beats_the_rule_with_a_notice() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let new = at(&h, &fx, "conf/new.txt").await;
        let rules = rules(true);
        let want = AttrRequest::parse(None, None, Some("0644")).unwrap();
        let c = write_whole(
            &h,
            &entry(),
            &new,
            None,
            "x\n",
            &want,
            holder("file.write"),
            crate::approval_gate::ADMIN.with_file_rules(Some(&rules)),
            MissingParents::Create,
        )
        .await
        .unwrap();
        assert_eq!(c.attrs.after.as_ref().unwrap().mode, "0644");
        assert_eq!(c.rule_notices.len(), 1);
        let body = c.to_value(json!(null));
        assert_eq!(body["file_rule_notices"][0]["rule"], "/**/new.txt");
        assert_eq!(body["file_rule_notices"][0]["attrs"], json!(["mode"]));
    }

    /// A tenant's conflicting value is refused before anything is written.
    #[tokio::test]
    async fn a_tenants_conflicting_value_is_refused_before_a_write() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let mut new = at(&h, &fx, "conf/new.txt").await;
        new.caller = crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none());
        let rules = rules(true);
        let want = AttrRequest::parse(None, None, Some("0666")).unwrap();
        let e = write_whole(
            &h,
            &entry(),
            &new,
            None,
            "x\n",
            &want,
            holder("file.write"),
            crate::approval_gate::TENANT.with_file_rules(Some(&rules)),
            MissingParents::Create,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
        assert!(h.sessions().is_empty());
    }

    /// A report-only rule leaves the write alone.
    #[tokio::test]
    async fn a_report_only_rule_leaves_a_write_alone() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let new = at(&h, &fx, "conf/new.txt").await;
        let rules = rules(false);
        let c = write_whole(
            &h,
            &entry(),
            &new,
            None,
            "x\n",
            &no_attrs(),
            holder("file.write"),
            crate::approval_gate::ADMIN.with_file_rules(Some(&rules)),
            MissingParents::Create,
        )
        .await
        .unwrap();
        assert_ne!(c.attrs.after.as_ref().unwrap().mode, "0640");
        assert!(c.rule_notices.is_empty());
    }

    #[test]
    fn the_edit_body_carries_replacements_and_the_write_body_does_not() {
        let change = FileChange {
            node: "n".into(),
            path: "p".into(),
            diff: None,
            sha256: "h".into(),
            size: Some(3),
            created: false,
            attrs: crate::files::apply::AttrsReport {
                before: None,
                after: None,
                applied: vec![],
            },
            warnings: vec![],
            rule_notices: vec![],
            snapshot: None,
            change_warnings: vec![],
            replacements: Some(2),
            standards: None,
            created_dirs: vec![],
        };
        let log = json!({"logged": false});
        assert!(change.to_value(log.clone()).get("replacements").is_none());
        assert!(change.to_value(log.clone()).get("warnings").is_none());
        assert_eq!(change.to_edit_value(log)["replacements"], 2);
    }

    /// A write to a directory node keeps `snapshot: null` and says why.
    #[test]
    fn a_write_without_a_snapshot_backend_carries_the_warning() {
        let change = FileChange {
            node: "host-a".into(),
            path: "/srv/docker/web/compose.yaml".into(),
            diff: None,
            sha256: "h".into(),
            size: Some(3),
            created: false,
            attrs: crate::files::apply::AttrsReport {
                before: None,
                after: None,
                applied: vec![],
            },
            warnings: vec![],
            rule_notices: vec![],
            snapshot: None,
            change_warnings: vec![ChangeWarning::NoSnapshotBackend {
                filesystem: crate::fs::capability::Filesystem::Directory,
            }],
            replacements: None,
            standards: None,
            created_dirs: vec![],
        };
        let body = change.to_value(json!({"logged": false}));
        assert_eq!(body["snapshot"], Value::Null);
        assert_eq!(
            body["warnings"],
            json!([{"warning": "no_snapshot_backend", "filesystem": "directory"}])
        );
    }
}
