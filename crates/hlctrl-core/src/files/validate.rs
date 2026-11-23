//! Format checks run against candidate content before it is written.
//!
//! Validation happens on the candidate, not on the file: a failure leaves the
//! file untouched. The syntax checks themselves are `hlctrl-validate`'s; this
//! module maps their verdict onto [`HlError`] and adds the one check that needs
//! a node: compose files additionally face `docker compose config` (the
//! helper's `compose.config`), which catches what a YAML parse cannot.

use hlctrl_priv::proto::docker_ops::{
    BaselineSource, BindViolation, Candidate, ComposeConfig, ComposeLocate, ConfigParams,
    ConfigReport, ItemStatus, ProjectParams, RenderItem, StandardsSources,
};
use hlctrl_priv::proto::role::{AllowanceFields, Role};
use hlctrl_priv::proto::stream::StreamIn;
use hlctrl_priv::proto::types::ProjectName;
pub use hlctrl_validate::{ContentKind, kind_for};

use crate::error::{HlError, Result};
use crate::files::target::ResolvedFile;
use crate::priv_client::{HelperCall, StreamBuffers};
use crate::ssh::SshRunner;

/// Parse `content` as `kind` and report a parse failure as
/// [`HlError::ValidationFailed`], with the parser's own message preserved.
///
/// [`ContentKind::Unknown`] always succeeds. [`ContentKind::Compose`] is checked
/// as YAML here; the compose-specific check a YAML parse cannot do is
/// [`validate_compose`], run separately because it needs a node.
///
/// # Errors
///
/// [`HlError::ValidationFailed`] when `content` does not parse as `kind`.
pub fn validate_local(kind: ContentKind, content: &str) -> Result<()> {
    hlctrl_validate::validate(kind, content)
        .map_err(|e| HlError::ValidationFailed { message: e.message })
}

/// The `compose.config` params that render `resolved`'s project with
/// `candidate` in place of the file, or `None` when the file is not one of
/// the project's compose files (it then faces [`validate_local`] alone).
///
/// The helper renders the whole project from its own directory, so a
/// sibling `.env`, relative `env_file` and `build.context` paths and the
/// other `-f` files are all resolved as a deploy would resolve them, and the
/// bind policy's pre-check runs on the result.
///
/// `report_shared` is the server's `shared` set for the node: items it would
/// admit are reported `in_shared` (it admits nothing).
pub fn compose_candidate(
    resolved: &ResolvedFile,
    candidate: &str,
    report_shared: Option<&AllowanceFields>,
) -> Option<ConfigParams> {
    let file = resolved.compose_file()?;
    Some(ConfigParams {
        role: resolved.role(),
        project: resolved.project.clone()?,
        candidate: Some(Candidate {
            file,
            content: StreamIn::for_bytes(candidate.as_bytes()),
        }),
        report_shared: report_shared.cloned(),
    })
}

/// What a rendered `compose.config` report says beyond "it renders": the
/// render's out-of-scope items with their status for the caller, what a run
/// by the caller would refuse, and where the baseline came from. The
/// approval gate reads it; this module only passes it on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderCheck {
    pub items: Vec<RenderItem>,
    pub refusals: Vec<BindViolation>,
    pub baseline: BaselineSource,
    /// Each rendered service's dependencies (`ConfigReport::depends_on`):
    /// what a run naming services deploys besides them.
    pub depends_on: std::collections::BTreeMap<String, Vec<String>>,
    /// What the compose standards checks read (`ConfigReport::standards`):
    /// `None` from a helper that predates it.
    pub standards: Option<StandardsSources>,
}

impl RenderCheck {
    /// The items nothing admits for the caller (`status: new`).
    pub fn new_items(&self) -> impl Iterator<Item = &RenderItem> {
        self.items.iter().filter(|i| i.status == ItemStatus::New)
    }
}

/// A `compose.config` report as a verdict: anything but `ok` is
/// [`HlError::ValidationFailed`] carrying compose's (bounded) stderr or the
/// bind pre-check's refusal. A rendered report's items and refusals are
/// returned for the caller to judge ([`RenderCheck`]); they refuse nothing
/// here.
///
/// # Errors
///
/// As above.
pub fn check_config_report(report: &ConfigReport) -> Result<RenderCheck> {
    if report.ok {
        return Ok(RenderCheck {
            items: report.items.clone(),
            refusals: report.refusals.clone(),
            baseline: report.baseline,
            depends_on: report.depends_on.clone(),
            standards: report.standards.clone(),
        });
    }
    Err(HlError::ValidationFailed {
        message: report
            .error
            .clone()
            .unwrap_or_else(|| "docker compose could not render the project".to_string()),
    })
}

/// The compose-specific check a plain YAML parse cannot do, outside any
/// session: the helper renders `resolved`'s project with `candidate` in place
/// of the file (`compose.config{candidate}`). A file that is not one of the
/// project's compose files is not checked here (`None`); otherwise the
/// render's [`RenderCheck`].
///
/// # Errors
///
/// [`HlError::ValidationFailed`] when compose cannot render the candidate;
/// the helper's error (or a transport failure) as it came.
pub async fn validate_compose(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    candidate: &str,
) -> Result<Option<RenderCheck>> {
    validate_compose_shared(runner, resolved, candidate, None).await
}

/// [`validate_compose`] with the server's `shared` set reported against
/// ([`compose_candidate`]).
///
/// # Errors
///
/// As [`validate_compose`].
pub async fn validate_compose_shared(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    candidate: &str,
    report_shared: Option<&AllowanceFields>,
) -> Result<Option<RenderCheck>> {
    let Some(params) = compose_candidate(resolved, candidate, report_shared) else {
        return Ok(None);
    };
    let mut input = candidate.as_bytes();
    let report = runner
        .priv_client(&resolved.host, &resolved.user)
        .call_streaming::<ComposeConfig>(&params, Some(&mut input), &mut StreamBuffers::default())
        .await?;
    check_config_report(&report).map(Some)
}

/// [`validate_compose`] inside `session`, under the project lock: the check
/// a write repeats just before it writes.
///
/// # Errors
///
/// As [`validate_compose`].
pub async fn validate_compose_in(
    session: &mut impl HelperCall,
    resolved: &ResolvedFile,
    candidate: &str,
    report_shared: Option<&AllowanceFields>,
) -> Result<Option<RenderCheck>> {
    let Some(params) = compose_candidate(resolved, candidate, report_shared) else {
        return Ok(None);
    };
    let mut input = candidate.as_bytes();
    let report = session
        .call_streaming::<ComposeConfig>(&params, Some(&mut input), &mut StreamBuffers::default())
        .await?;
    check_config_report(&report).map(Some)
}

/// The dry run of a compose op: `project` on the node at `host` rendered
/// as it stands (no candidate, every profile enabled), judged for `role`,
/// with `report_shared` marking what the server's `shared` set would admit.
/// Nothing is written and nothing runs; the server decides from the result
/// whether an admin's `up` asks, and what a tenant's would be refused.
///
/// # Errors
///
/// [`HlError::ValidationFailed`] when compose cannot render the project;
/// the helper's error (or a transport failure) as it came.
pub async fn dry_run(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    project: &ProjectName,
    role: Role,
    report_shared: Option<&AllowanceFields>,
) -> Result<RenderCheck> {
    let params = ConfigParams {
        project: project.clone(),
        candidate: None,
        role,
        report_shared: report_shared.cloned(),
    };
    let report = runner
        .priv_client(host, user)
        .call::<ComposeConfig>(&params)
        .await?;
    check_config_report(&report)
}

/// The directory of `project` on the node at `host`, as an absolute path
/// (`compose.locate`, through the node's policy roots): what a dry run's
/// bind sources are compared with. `None` when the root is not in the
/// policy the helper reported.
///
/// # Errors
///
/// The helper's error (`not_found` for a project it does not define), or
/// a transport failure.
pub async fn project_dir(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    project: &ProjectName,
) -> Result<Option<String>> {
    let client = runner.priv_client(host, user);
    let located = client
        .call::<ComposeLocate>(&ProjectParams {
            project: project.clone(),
        })
        .await?;
    Ok(client.policy().await?.abs_path(&located.dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::target::FileSelector;
    use crate::files::testing;
    use crate::fs::guard::Operation;
    use hlctrl_priv::proto::Method;

    #[test]
    fn a_failed_syntax_check_is_validation_failed_with_the_parser_message() {
        let err = validate_local(ContentKind::Yaml, "a: [1, 2\n").unwrap_err();
        match err {
            HlError::ValidationFailed { message } => assert!(!message.is_empty()),
            other => panic!("expected ValidationFailed; got: {other:?}"),
        }
        validate_local(ContentKind::Json, r#"{"a": 1}"#).expect("valid json passes");
    }

    // ---- validate_compose ----------------------------------------------------

    fn report(ok: bool, error: Option<&str>) -> ConfigReport {
        ConfigReport {
            ok,
            error: error.map(str::to_string),
            ..ConfigReport::default()
        }
    }

    /// The candidate goes to `compose.config` for the project, naming the
    /// file relative to the project directory, with the content on its
    /// stream.
    #[tokio::test]
    async fn validate_compose_sends_the_candidate_for_the_project() {
        let h = testing::canned_helper();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        h.on_ctx::<ComposeConfig, _>(move |ctx, p| {
            let c = p.candidate.as_ref().unwrap();
            s.lock().unwrap().push(ctx.read_input(&c.content)?);
            Ok(report(true, None))
        });
        let r = testing::resolve_canned(&h, &FileSelector::Compose, Operation::Mutate)
            .await
            .unwrap();
        validate_compose(&h, &r, "services: {}\n")
            .await
            .expect("valid compose must pass");
        let calls = h.calls_of(Method::ComposeConfig);
        assert_eq!(calls[0].params["project"], "myapp");
        assert_eq!(calls[0].params["candidate"]["file"], "compose.yaml");
        assert_eq!(seen.lock().unwrap()[0], b"services: {}\n");
    }

    #[tokio::test]
    async fn a_failed_render_is_validation_failed_carrying_the_reason() {
        let h = testing::canned_helper();
        h.on::<ComposeConfig, _>(|_| Ok(report(false, Some("services.web.image: field required"))));
        let r = testing::resolve_canned(&h, &FileSelector::Compose, Operation::Mutate)
            .await
            .unwrap();
        match validate_compose(&h, &r, "services:\n  web: {}\n").await {
            Err(HlError::ValidationFailed { message }) => {
                assert!(message.contains("field required"), "got: {message}");
            }
            other => panic!("expected ValidationFailed; got: {other:?}"),
        }
    }

    /// A rendered report's items, refusals and baseline source reach the
    /// caller; they refuse nothing here.
    #[tokio::test]
    async fn a_rendered_report_passes_its_items_and_refusals_on() {
        use hlctrl_priv::baseline::item::Item;
        use hlctrl_priv::proto::docker_ops::HostPathKind;
        let h = testing::canned_helper();
        let item = RenderItem {
            service: Some("web".into()),
            item: Item::Privileged,
            elevated: true,
            rule: "capability:privileged".into(),
            status: ItemStatus::New,
        };
        let known = RenderItem {
            item: Item::Cap {
                name: "NET_ADMIN".into(),
            },
            elevated: false,
            rule: "capability:cap_add".into(),
            status: ItemStatus::InBaseline,
            ..item.clone()
        };
        let refusal = BindViolation {
            service: Some("web".into()),
            kind: HostPathKind::Capability,
            path: "privileged".into(),
            rule: "capability:privileged".into(),
            item: Some(Item::Privileged),
            written: None,
            detail: None,
            lift: Some("allowance:privileged".into()),
        };
        h.with_config_report(ConfigReport {
            ok: true,
            items: vec![item.clone(), known],
            refusals: vec![refusal.clone()],
            baseline: BaselineSource::Recorded,
            ..ConfigReport::default()
        });
        let r = testing::resolve_canned(&h, &FileSelector::Compose, Operation::Mutate)
            .await
            .unwrap();
        let check = validate_compose(&h, &r, "services: {}\n")
            .await
            .unwrap()
            .expect("a compose file is rendered");
        assert_eq!(check.refusals, [refusal]);
        assert_eq!(check.baseline, BaselineSource::Recorded);
        assert_eq!(check.new_items().collect::<Vec<_>>(), [&item]);
        assert_eq!(
            h.calls_of(Method::ComposeConfig)[0]
                .params
                .get("report_shared"),
            None
        );
    }

    /// A compose-named file that is not one of the project's `-f` files is
    /// not sent: compose would never read it.
    #[tokio::test]
    async fn a_file_outside_the_project_is_not_rendered() {
        let h = testing::canned_helper();
        let r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("old/docker-compose.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        let check = validate_compose(&h, &r, "services: {}\n").await.unwrap();
        assert_eq!(check, None);
        assert!(h.calls_of(Method::ComposeConfig).is_empty());
    }
}
