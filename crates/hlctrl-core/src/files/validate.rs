//! Format checks run against candidate content before it is written.
//!
//! Validation happens on the candidate, not on the file: a failure leaves the
//! file untouched. Compose files additionally face `docker compose config` on
//! the node (the helper's `compose.config`), which catches what a YAML parse
//! cannot.

use hlctrl_priv::proto::docker_ops::{Candidate, ComposeConfig, ConfigParams, ConfigReport};
use hlctrl_priv::proto::stream::StreamIn;

use crate::error::{HlError, Result};
use crate::files::target::ResolvedFile;
use crate::priv_client::{PrivSession, StreamBuffers};
use crate::ssh::SshRunner;

/// What kind of content a path holds, decided from its name alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    Yaml,
    Json,
    Toml,
    Env,
    /// A Docker Compose file specifically — a [`Yaml`][Self::Yaml] superset
    /// that additionally faces [`validate_compose`].
    Compose,
    /// Anything else. [`validate_local`] always accepts it: this layer has no
    /// opinion on a format it does not recognise.
    Unknown,
}

/// The compose file names Docker Compose itself looks for, checked
/// case-sensitively against the final path component.
const COMPOSE_FILE_NAMES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

/// Decide a path's [`ContentKind`] from its name.
///
/// Compose file names win over the general `.yaml`/`.yml` mapping — checked
/// first — since every compose file is also valid YAML but needs the extra
/// remote check. Matching is on the final path component: `.env`, `.env.local`,
/// `prod.env` and any other name containing `.env` as one of its dot-separated
/// parts count as [`ContentKind::Env`].
pub fn kind_for(path: &str) -> ContentKind {
    let name = path.rsplit('/').next().unwrap_or(path);

    if COMPOSE_FILE_NAMES.contains(&name) {
        return ContentKind::Compose;
    }
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        return ContentKind::Yaml;
    }
    if name.ends_with(".json") {
        return ContentKind::Json;
    }
    if name.ends_with(".toml") {
        return ContentKind::Toml;
    }
    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
        return ContentKind::Env;
    }
    ContentKind::Unknown
}

/// Parse `content` as `kind` and report a parse failure as
/// [`HlError::ValidationFailed`], with the parser's own message preserved.
///
/// [`ContentKind::Unknown`] always succeeds — this layer has no format
/// opinion once the name doesn't match anything it recognises.
/// [`ContentKind::Compose`] is checked as YAML here; the compose-specific
/// check that a YAML parse cannot do (`docker compose config`) is
/// [`validate_compose`], run separately because it needs a node.
pub fn validate_local(kind: ContentKind, content: &str) -> Result<()> {
    match kind {
        ContentKind::Yaml | ContentKind::Compose => {
            serde_yaml_ng::from_str::<serde_yaml_ng::Value>(content).map_err(|e| {
                HlError::ValidationFailed {
                    message: e.to_string(),
                }
            })?;
        }
        ContentKind::Json => {
            serde_json::from_str::<serde_json::Value>(content).map_err(|e| {
                HlError::ValidationFailed {
                    message: e.to_string(),
                }
            })?;
        }
        ContentKind::Toml => {
            toml::from_str::<toml::Value>(content).map_err(|e| HlError::ValidationFailed {
                message: e.to_string(),
            })?;
        }
        ContentKind::Env => validate_env(content)?,
        ContentKind::Unknown => {}
    }
    Ok(())
}

/// `.env` syntax rules enforced here (deliberately permissive beyond this):
///
/// - A blank line (after trimming trailing whitespace) is allowed anywhere.
/// - A line whose first non-whitespace character is `#` is a comment.
/// - Every other line must be `KEY=VALUE`: `KEY` is non-empty and contains no
///   `=`; `VALUE` is everything after the first `=`, taken verbatim —
///   whatever quoting or escaping it contains is the value, not this
///   function's concern. Leading `export ` on a line is stripped before the
///   `KEY=VALUE` check, matching the common shell-sourced `.env` convention.
/// - A line with no `=` at all (and that isn't blank or a comment) is
///   rejected: it cannot be a variable assignment.
///
/// What this does **not** enforce: quoting style, escape sequences, or a
/// charset restriction on `KEY` beyond "no `=`". A stricter check would reject
/// real-world `.env` files this layer has no business rewriting.
fn validate_env(content: &str) -> Result<()> {
    for (i, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim_end();
        let trimmed_start = line.trim_start();
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let stripped = trimmed_start
            .strip_prefix("export ")
            .unwrap_or(trimmed_start);
        match stripped.split_once('=') {
            Some((key, _)) if !key.is_empty() => {}
            _ => {
                return Err(HlError::ValidationFailed {
                    message: format!("line {}: not a KEY=VALUE assignment: {raw_line:?}", i + 1),
                });
            }
        }
    }
    Ok(())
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
    Some(ConfigParams {
        project: resolved.project.clone(),
        candidate: Some(Candidate {
            file: resolved.compose_file()?,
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
    session: &mut PrivSession,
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

    // ---- kind_for -------------------------------------------------------------

    #[test]
    fn kind_for_maps_compose_names() {
        for name in [
            "compose.yaml",
            "compose.yml",
            "docker-compose.yaml",
            "docker-compose.yml",
        ] {
            assert_eq!(
                kind_for(&format!("/srv/app/{name}")),
                ContentKind::Compose,
                "{name} must map to Compose"
            );
        }
    }

    #[test]
    fn kind_for_maps_yaml_and_json_and_toml() {
        assert_eq!(kind_for("/srv/app/routers.yaml"), ContentKind::Yaml);
        assert_eq!(kind_for("/srv/app/routers.yml"), ContentKind::Yaml);
        assert_eq!(kind_for("/srv/app/config.json"), ContentKind::Json);
        assert_eq!(kind_for("/srv/app/Cargo.toml"), ContentKind::Toml);
    }

    #[test]
    fn kind_for_maps_env_variants() {
        assert_eq!(kind_for("/srv/app/.env"), ContentKind::Env);
        assert_eq!(kind_for("/srv/app/.env.local"), ContentKind::Env);
        assert_eq!(kind_for("/srv/app/prod.env"), ContentKind::Env);
    }

    #[test]
    fn kind_for_defaults_to_unknown() {
        assert_eq!(kind_for("/srv/app/README.md"), ContentKind::Unknown);
        assert_eq!(kind_for("/srv/app/data.db"), ContentKind::Unknown);
    }

    // ---- validate_local: yaml ---------------------------------------------

    #[test]
    fn validate_local_accepts_valid_yaml() {
        validate_local(ContentKind::Yaml, "a: 1\nb:\n  - 2\n").expect("valid yaml");
    }

    #[test]
    fn validate_local_rejects_invalid_yaml_and_preserves_message() {
        let err = validate_local(ContentKind::Yaml, "a: [1, 2\n").unwrap_err();
        match err {
            HlError::ValidationFailed { message } => assert!(!message.is_empty()),
            other => panic!("expected ValidationFailed; got: {other:?}"),
        }
    }

    // ---- validate_local: json -----------------------------------------------

    #[test]
    fn validate_local_accepts_valid_json() {
        validate_local(ContentKind::Json, r#"{"a": 1}"#).expect("valid json");
    }

    #[test]
    fn validate_local_rejects_invalid_json_and_preserves_message() {
        let err = validate_local(ContentKind::Json, "{a: 1,}").unwrap_err();
        match err {
            HlError::ValidationFailed { message } => assert!(!message.is_empty()),
            other => panic!("expected ValidationFailed; got: {other:?}"),
        }
    }

    // ---- validate_local: toml -----------------------------------------------

    #[test]
    fn validate_local_accepts_valid_toml() {
        validate_local(ContentKind::Toml, "[a]\nb = 1\n").expect("valid toml");
    }

    #[test]
    fn validate_local_rejects_invalid_toml_and_preserves_message() {
        let err = validate_local(ContentKind::Toml, "a = [1, 2\n").unwrap_err();
        match err {
            HlError::ValidationFailed { message } => assert!(!message.is_empty()),
            other => panic!("expected ValidationFailed; got: {other:?}"),
        }
    }

    // ---- validate_local: env ------------------------------------------------

    #[test]
    fn validate_local_accepts_ordinary_env_file() {
        let content =
            "# a comment\n\nFOO=bar\nBAZ=\nQUOTED=\"hello world\"\nexport WITH_EXPORT=1\n";
        validate_local(ContentKind::Env, content).expect("valid env");
    }

    #[test]
    fn validate_local_rejects_env_line_without_equals() {
        let err = validate_local(ContentKind::Env, "FOO=bar\nnotanassignment\n").unwrap_err();
        match err {
            HlError::ValidationFailed { message } => {
                assert!(message.contains("line 2"), "got: {message}");
            }
            other => panic!("expected ValidationFailed; got: {other:?}"),
        }
    }

    #[test]
    fn validate_local_rejects_env_line_with_empty_key() {
        let err = validate_local(ContentKind::Env, "=novalue\n").unwrap_err();
        assert!(matches!(err, HlError::ValidationFailed { .. }));
    }

    // ---- validate_local: unknown ---------------------------------------------

    #[test]
    fn validate_local_unknown_always_passes() {
        validate_local(ContentKind::Unknown, "whatever garbage $$$ {{{ this is").unwrap();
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
