//! Format checks run against candidate content before it is written.
//!
//! Validation happens on the candidate, not on the file: a failure leaves the
//! file untouched. The syntax checks themselves are `hlctrl-validate`'s; this
//! module maps their verdict onto [`HlError`] and adds the one check that needs
//! a node: compose files additionally face `docker compose config` (the
//! helper's `compose.config`), which catches what a YAML parse cannot.

use hlctrl_priv::proto::docker_ops::{Candidate, ComposeConfig, ConfigParams, ConfigReport};
use hlctrl_priv::proto::stream::StreamIn;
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
pub fn compose_candidate(resolved: &ResolvedFile, candidate: &str) -> Option<ConfigParams> {
    let file = resolved.compose_file()?;
    Some(ConfigParams {
        role: resolved.role(),
        project: resolved.project.clone()?,
        candidate: Some(Candidate {
            file,
            content: StreamIn::for_bytes(candidate.as_bytes()),
        }),
    })
}

/// A `compose.config` report as a verdict: anything but `ok` is
/// [`HlError::ValidationFailed`] carrying compose's (bounded) stderr or the
/// bind pre-check's refusal.
///
/// # Errors
///
/// As above.
pub fn check_config_report(report: &ConfigReport) -> Result<()> {
    if report.ok {
        return Ok(());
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
/// project's compose files is not checked here.
///
/// # Errors
///
/// [`HlError::ValidationFailed`] when compose cannot render the candidate;
/// the helper's error (or a transport failure) as it came.
pub async fn validate_compose(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    candidate: &str,
) -> Result<()> {
    let Some(params) = compose_candidate(resolved, candidate) else {
        return Ok(());
    };
    let mut input = candidate.as_bytes();
    let report = runner
        .priv_client(&resolved.host, &resolved.user)
        .call_streaming::<ComposeConfig>(&params, Some(&mut input), &mut StreamBuffers::default())
        .await?;
    check_config_report(&report)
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
) -> Result<()> {
    let Some(params) = compose_candidate(resolved, candidate) else {
        return Ok(());
    };
    let mut input = candidate.as_bytes();
    let report = session
        .call_streaming::<ComposeConfig>(&params, Some(&mut input), &mut StreamBuffers::default())
        .await?;
    check_config_report(&report)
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
            services: vec![],
            host_paths: vec![],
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
        validate_compose(&h, &r, "services: {}\n").await.unwrap();
        assert!(h.calls_of(Method::ComposeConfig).is_empty());
    }
}
