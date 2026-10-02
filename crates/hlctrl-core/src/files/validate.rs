//! Format checks run against candidate content before it is written.
//!
//! Validation happens on the candidate, not on the file: a failure leaves the
//! file untouched. Compose files additionally face `docker compose config` on
//! the node, which catches what a YAML parse cannot.

use crate::error::{HlError, Result, SshError};
use crate::frag;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

/// What kind of content a path holds, decided from its name alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    Yaml,
    Json,
    Toml,
    Env,
    /// A Docker Compose file specifically — a [`Yaml`][Self::Yaml] superset
    /// that additionally faces [`validate_compose_remote`].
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
/// [`validate_compose_remote`], run separately because it needs a node.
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

/// The compose-specific check a plain YAML parse cannot do: hand `candidate`
/// to `docker compose -f - config -q` on the node and treat a non-zero exit as
/// [`HlError::ValidationFailed`] carrying the remote stderr.
///
/// # Caveat: `-f -` reads from stdin
///
/// Feeding the candidate on stdin means Compose has no file path to resolve
/// relative paths or a sibling `.env` against — both are normally resolved
/// relative to the compose file's own directory. That is a real gap in both
/// directions:
///
/// - **False positive**: a compose file that legitimately depends on
///   variables from a sibling `.env` (`${FOO}` interpolation) can fail this
///   check even though it is valid once actually deployed from its directory.
/// - **False negative**: a compose file with a relative `build.context` or
///   `env_file` path that is wrong relative to its real directory can still
///   pass here, because Compose never tried to resolve it against that
///   directory.
///
/// This check is therefore a *syntax and schema* validator, not a full
/// deploy-equivalent validation — it catches malformed compose structure that
/// a bare YAML parse would miss, not every way a compose file can be broken.
pub async fn validate_compose_remote(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    candidate: &str,
) -> Result<()> {
    let cmd = RemoteCmd::new("docker")?.push_literal(frag!("compose -f - config -q"));
    match runner
        .run_remote_with_stdin(host, user, &cmd, candidate.as_bytes())
        .await
    {
        Ok(_) => Ok(()),
        Err(SshError::RemoteExit { stderr, .. }) => {
            Err(HlError::ValidationFailed { message: stderr })
        }
        Err(other) => Err(other.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{MockSshRunner, SshOutput};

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

    // ---- validate_compose_remote --------------------------------------------

    #[tokio::test]
    async fn validate_compose_remote_success() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        validate_compose_remote(&mock, "charlie.lan", "deploy", "services: {}\n")
            .await
            .expect("valid compose must pass");

        let calls = mock.recorded_stdin_calls();
        assert_eq!(calls[0].2, "docker compose -f - config -q");
        assert_eq!(calls[0].3, b"services: {}\n");
    }

    #[tokio::test]
    async fn validate_compose_remote_failure_carries_stderr() {
        let mock = MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "charlie.lan".into(),
            code: 1,
            stderr: "services.web.image: field required".into(),
        })]);
        let err = validate_compose_remote(&mock, "charlie.lan", "deploy", "services:\n  web: {}\n")
            .await
            .unwrap_err();
        match err {
            HlError::ValidationFailed { message } => {
                assert!(message.contains("field required"), "got: {message}");
            }
            other => panic!("expected ValidationFailed; got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn validate_compose_remote_transport_failure_stays_unreachable() {
        // A connection failure is not a validation failure — the node was
        // never reached, so the candidate was never actually checked.
        let mock = MockSshRunner::new(vec![Err(SshError::Connection {
            node: "charlie.lan".into(),
            message: "refused".into(),
        })]);
        let err = validate_compose_remote(&mock, "charlie.lan", "deploy", "services: {}\n")
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Unreachable { .. }), "got: {err:?}");
    }
}
