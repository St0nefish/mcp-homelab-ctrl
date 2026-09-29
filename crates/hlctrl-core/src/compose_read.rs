//! compose_read — read a service's compose file over SSH.
//!
//! Refuses to read `.env` files (secrets live there).  Supports whole-file,
//! line-range, and YAML-block extraction via [`ComposeTarget`].

use crate::config::Config;
use crate::discovery::{resolve_target, which};
use crate::error::{HlError, Result};
use crate::fs::path::NormPath;
use crate::inventory::Inventory;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;
use crate::types::ComposeReadResult;

// ---------------------------------------------------------------------------
// ComposeTarget
// ---------------------------------------------------------------------------

/// What portion of the compose file to return.
#[derive(Debug, Clone)]
pub enum ComposeTarget {
    /// Return the entire file unchanged.
    Whole,
    /// Return the sub-mapping at `services.<name>`.
    ServiceBlock(String),
    /// Return the sub-mapping at `networks.<name>`.
    Network(String),
    /// Return the sub-mapping at `volumes.<name>`.
    Volume(String),
    /// Return any top-level key block (`services`, `networks`, `volumes`,
    /// `x-*`, …).
    Block(String),
    /// Return lines `a..=b` (inclusive, 1-indexed).
    Lines(u32, u32),
}

// ---------------------------------------------------------------------------
// Public function
// ---------------------------------------------------------------------------

/// Read a service's compose file over SSH, optionally extracting one block.
///
/// Steps:
/// 1. Resolve node + compose path via `which` + `resolve_target`.
/// 2. Refuse `.env` paths.
/// 3. `cat` the file over SSH.
/// 4. Extract the requested [`ComposeTarget`].
/// 5. Return a [`ComposeReadResult`].
pub async fn compose_read(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    target: ComposeTarget,
) -> Result<ComposeReadResult> {
    // ── 1. Resolve ───────────────────────────────────────────────────────────
    let w = which(runner, inv, cfg, service, node).await?;
    let m = resolve_target(w.matches, node)?;
    let path = m.compose_path.clone();

    if path.is_empty() {
        return Err(HlError::NotFound {
            message: "no compose path for service".to_string(),
        });
    }

    // ── 2. Refuse .env (per-entry, split on commas) ──────────────────────────
    // Docker writes `com.docker.compose.project.config_files` as a
    // comma-separated list when multiple override files are in use.  Check
    // every individual path so a `.env` hidden at any position is caught, then
    // use only the first (primary) path for reading.
    let path = pick_compose_path(&path)?;

    // ── 2b. Validate path containment within docker_root ─────────────────────
    // The `config_files` label is attacker-settable by anyone who can run a
    // container on the node.  Even with shell-quoting preventing injection, an
    // unconstrained `cat <path>` is an arbitrary file-read.  Enforce:
    //   • absolute path
    //   • no `..` components
    //   • compose extension (.yaml / .yml) only
    //   • path is under the node's docker_root
    let docker_root = inv.get(&m.node).and_then(|e| e.docker_root.as_deref());
    validate_compose_path(&path, docker_root)?;

    // ── 3. Read file over SSH ────────────────────────────────────────────────
    let host = inv
        .get(&m.node)
        .map(|e| e.ssh_host.as_str())
        .unwrap_or(&m.node);
    let user = cfg.deploy_user.as_str();

    // The label is only a hint: resolve the real path (as every other file
    // read does) so a symlinked compose file cannot slip past the floor or a
    // redact rule keyed on its target, then read the resolved path.
    let (path, exists) = crate::files::target::real_path(runner, host, user, &path).await?;
    if !exists {
        return Err(HlError::NotFound {
            message: format!("compose file {path} does not exist"),
        });
    }
    validate_compose_path(&path, docker_root)?;

    // The secret-read floor and redaction apply here as to every file read:
    // a compose file under an `fs_rules.redact` rule is extracted from its
    // masked text, and a snapshot path is refused.
    if let Some(reason) = crate::files::secrets::read_denied(&path) {
        return Err(HlError::Denied {
            message: format!("{path} is a secret path ({reason})"),
        });
    }
    let redaction = match inv.get(&m.node) {
        Some(entry) => {
            let norm = NormPath::parse(&path).map_err(|e| HlError::InvalidInput {
                message: format!("invalid path {path}: {e}"),
            })?;
            entry.path_guard()?.redaction_for(&norm).cloned()
        }
        None => None,
    };

    let cmd = RemoteCmd::new("cat")?.operand(&path)?;
    let output = runner.run_remote(host, user, &cmd).await?;
    let full_content = match &redaction {
        Some(spec) => crate::files::redact::masked(&path, &output.stdout, spec)?,
        None => output.stdout,
    };

    // ── 4. Extract ───────────────────────────────────────────────────────────
    let (content, label) = extract(&full_content, &target)?;

    // ── 5. Return ────────────────────────────────────────────────────────────
    Ok(ComposeReadResult {
        service: m.service,
        node: m.node,
        path,
        target: label,
        content,
    })
}

// ---------------------------------------------------------------------------
// Path guards
// ---------------------------------------------------------------------------

/// Validate that `path` is safe to pass to `cat` on the remote host.
///
/// Checks (in order):
/// 1. Path must be absolute (starts with `/`).
/// 2. No `/`-split component may be `..`.
/// 3. Path must end with `.yaml` or `.yml` (compose file extension only).
/// 4. The node must have a `docker_root` that is neither empty nor `/`.
/// 5. Path must begin with `<docker_root>/` (containment check).
///
/// Returns [`HlError::Config`] on any violation.
fn validate_compose_path(path: &str, docker_root: Option<&str>) -> Result<()> {
    // 1. Absolute path check.
    if !path.starts_with('/') {
        return Err(HlError::Config(format!(
            "compose path must be absolute: {path}"
        )));
    }

    // 2. Reject path traversal via `..`.
    if path.split('/').any(|c| c == "..") {
        return Err(HlError::Config(format!(
            "compose path must not contain '..': {path}"
        )));
    }

    // 3. Extension allowlist — only compose file extensions.
    let file_name = path.rsplit('/').next().unwrap_or(path);
    if !file_name.ends_with(".yaml") && !file_name.ends_with(".yml") {
        return Err(HlError::Config(format!(
            "compose path must end in .yaml or .yml: {path}"
        )));
    }

    // 4. Require a usable docker_root.
    let root = docker_root.ok_or_else(|| {
        HlError::Config("node has no docker_root; cannot validate compose path".to_string())
    })?;
    let root_trimmed = root.trim_end_matches('/');
    // A root that is "" after trimming (i.e. the literal "/") would make the
    // prefix check trivially pass for every absolute path — reject it.
    if root_trimmed.is_empty() {
        return Err(HlError::Config(
            "node docker_root is '/' or empty; refusing arbitrary file read".to_string(),
        ));
    }

    // 5. Containment check: path must begin with "<docker_root>/".
    let prefix = format!("{root_trimmed}/");
    if !path.starts_with(&prefix) {
        return Err(HlError::Config(format!(
            "compose path {path:?} is not under docker_root {root_trimmed:?}"
        )));
    }

    Ok(())
}

/// Return `Err(HlError::Config)` if `path` looks like a `.env` file.
fn refuse_env_path(path: &str) -> Result<()> {
    // Split off the file-name component (handle both Unix and bare names).
    let file_name = path.rsplit('/').next().unwrap_or(path);

    if file_name == ".env" || file_name.ends_with(".env") {
        return Err(HlError::Config(format!(
            "refusing to read env file (secrets): {path}"
        )));
    }
    Ok(())
}

/// Split a (possibly comma-separated) `config_files` label, refuse any
/// `.env` entry regardless of position, and return the first path.
///
/// Docker writes `com.docker.compose.project.config_files` as a
/// comma-separated list when multiple override files are in use, e.g.:
/// `/path/compose.yaml,/path/compose.override.yaml`.
///
/// Order of checks is: refuse any entry that looks like a `.env` file
/// first, then return the first (primary) path.
fn pick_compose_path(raw: &str) -> Result<String> {
    let entries: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if entries.is_empty() {
        return Err(HlError::NotFound {
            message: "config_files label is empty".to_string(),
        });
    }

    // Check every entry — refuse the whole operation if any is a .env file.
    for entry in &entries {
        refuse_env_path(entry)?;
    }

    // Use the first (primary) path.
    Ok(entries[0].to_string())
}

// ---------------------------------------------------------------------------
// Extraction helpers
// ---------------------------------------------------------------------------

/// Extract the requested portion from `content`.
///
/// Returns `(extracted_string, label)`.
/// Extract a portion of an already-read compose file.
///
/// Public so a caller that has the content in hand — `files::read`, which
/// reads any file under `docker_root` through the path guard — can offer the
/// same extraction modes without re-reading the file or going through this
/// module's own narrower path validation.
pub fn extract(content: &str, target: &ComposeTarget) -> Result<(String, Option<String>)> {
    match target {
        ComposeTarget::Whole => Ok((content.to_string(), None)),

        ComposeTarget::Lines(a, b) => {
            let a = *a;
            let b = *b;

            let lines: Vec<&str> = content.lines().collect();
            let total = lines.len() as u32;

            if a == 0 || a > b || a > total {
                return Err(HlError::NotFound {
                    message: format!("line range {a}-{b} is out of range (file has {total} lines)"),
                });
            }

            // Clamp `b` to the last available line.
            let b_clamped = b.min(total);
            // Convert to 0-indexed.
            let start = (a - 1) as usize;
            let end = b_clamped as usize;

            let extracted = lines[start..end].join("\n");
            // Use b_clamped in the label so the reported range matches what was
            // actually returned (avoids a mismatched index when b > total).
            Ok((extracted, Some(format!("lines:{a}-{b_clamped}"))))
        }

        ComposeTarget::ServiceBlock(name) => {
            extract_yaml_nested(content, "services", name, &format!("service:{name}"))
        }

        ComposeTarget::Network(name) => {
            extract_yaml_nested(content, "networks", name, &format!("network:{name}"))
        }

        ComposeTarget::Volume(name) => {
            extract_yaml_nested(content, "volumes", name, &format!("volume:{name}"))
        }

        ComposeTarget::Block(key) => extract_yaml_top(content, key, &format!("block:{key}")),
    }
}

/// As [`extract`], but for a file that is not valid input for YAML
/// re-serialization — a redacted file, whose masked text may hold bare
/// `{{ secret … }}` templates. A top-level `Block` of a YAML file is sliced
/// out of the text verbatim (the key's line through the line before the next
/// top-level key, or the end of the file); every other target is [`extract`].
pub fn extract_text(
    content: &str,
    target: &ComposeTarget,
    path: &str,
) -> Result<(String, Option<String>)> {
    let ComposeTarget::Block(key) = target else {
        return extract(content, target);
    };
    if !matches!(
        crate::files::redact::scan::Format::from_path(path),
        Ok(crate::files::redact::scan::Format::Yaml)
    ) {
        return extract(content, target);
    }
    let keys = crate::files::redact::scan::top_level_keys(content)?;
    let i = keys
        .iter()
        .position(|(k, _)| k == key)
        .ok_or_else(|| HlError::NotFound {
            message: format!("top-level key '{key}' not found in file"),
        })?;
    let end = keys.get(i + 1).map_or(content.len(), |(_, at)| *at);
    Ok((
        content[keys[i].1..end].to_string(),
        Some(format!("block:{key}")),
    ))
}

/// Parse `content` as YAML, navigate `<top_key>.<sub_key>`, re-serialize.
fn extract_yaml_nested(
    content: &str,
    top_key: &str,
    sub_key: &str,
    label: &str,
) -> Result<(String, Option<String>)> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(content)
        .map_err(|e| HlError::Config(format!("compose parse: {e}")))?;

    let top = doc.get(top_key).ok_or_else(|| HlError::NotFound {
        message: format!("compose has no '{top_key}' section"),
    })?;

    let sub = top.get(sub_key).ok_or_else(|| HlError::NotFound {
        message: format!("'{top_key}.{sub_key}' not found in compose file"),
    })?;

    let serialized = serde_yaml_ng::to_string(sub)
        .map_err(|e| HlError::Config(format!("compose serialize: {e}")))?;

    Ok((serialized, Some(label.to_string())))
}

/// Parse `content` as YAML, return the top-level `<key>` block re-serialized.
fn extract_yaml_top(content: &str, key: &str, label: &str) -> Result<(String, Option<String>)> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(content)
        .map_err(|e| HlError::Config(format!("compose parse: {e}")))?;

    let block = doc.get(key).ok_or_else(|| HlError::NotFound {
        message: format!("top-level key '{key}' not found in compose file"),
    })?;

    let serialized = serde_yaml_ng::to_string(block)
        .map_err(|e| HlError::Config(format!("compose serialize: {e}")))?;

    Ok((serialized, Some(label.to_string())))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SshError;
    use crate::inventory::Inventory;
    use crate::ssh::SshOutput;

    // ── ScriptedRunner ────────────────────────────────────────────────────────

    /// A content-matching scripted SSH runner.
    ///
    /// Each rule is `(host_substring, command_substring, response)`.
    /// `None` matches anything.
    type Rule = (
        Option<&'static str>,
        Option<&'static str>,
        std::result::Result<&'static str, ()>,
    );

    struct ScriptedRunner {
        rules: Vec<Rule>,
    }

    impl ScriptedRunner {
        fn new(rules: Vec<Rule>) -> Self {
            Self { rules }
        }
    }

    #[async_trait::async_trait]
    impl SshRunner for ScriptedRunner {
        async fn run_remote(
            &self,
            host: &str,
            _user: &str,
            command: &RemoteCmd,
        ) -> std::result::Result<SshOutput, SshError> {
            let command = command.to_command_string();
            for (host_sub, cmd_sub, response) in &self.rules {
                let host_match = host_sub.is_none_or(|h| host.contains(h));
                let cmd_match = cmd_sub.is_none_or(|c| command.contains(c));
                if host_match && cmd_match {
                    return match response {
                        Ok(s) => Ok(SshOutput::ok(s)),
                        Err(()) => Err(SshError::Connection {
                            node: host.to_string(),
                            message: "simulated failure".to_string(),
                        }),
                    };
                }
            }
            Ok(SshOutput::ok(""))
        }
    }

    // ── Fixtures ──────────────────────────────────────────────────────────────

    const INV_YAML: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        zfs: false
        enabled: true
"#;

    fn test_inv() -> Inventory {
        Inventory::from_str(INV_YAML).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_data_root("/data/homelab-admin")
    }

    /// Unit separator char used in docker ps output rows (mirrors discovery.rs).
    const SEP: char = '\u{1f}';

    /// Build a docker ps output row for a single container.
    fn ps_row(config_files: &str) -> String {
        [
            "web",              // name
            "running",          // state
            "Up 1 day",         // status
            "nginx:latest",     // image
            config_files,       // config_files label
            "/data/docker/web", // working_dir
            "web",              // project
            "web",              // service
            "80/tcp",           // ports
        ]
        .join(&SEP.to_string())
    }

    /// A minimal compose YAML for tests.
    const COMPOSE_YAML: &str = r#"services:
  web:
    image: nginx
    ports:
      - "80:80"
  db:
    image: postgres:15
    environment:
      POSTGRES_DB: mydb
networks:
  default:
    driver: bridge
volumes:
  data:
    driver: local
"#;

    // ── Helper: build runner with compose at a path ───────────────────────────

    fn make_runner(compose_path: &'static str) -> ScriptedRunner {
        let row = ps_row(compose_path);
        let row: &'static str = Box::leak(row.into_boxed_str());
        let realpath_out: &'static str = Box::leak(format!("1 {compose_path}").into_boxed_str());
        ScriptedRunner::new(vec![
            // docker ps calls (which probe)
            (Some("nodea"), Some("docker ps"), Ok(row)),
            // realpath call
            (Some("nodea"), Some("realpath"), Ok(realpath_out)),
            // cat call
            (Some("nodea"), Some("cat"), Ok(COMPOSE_YAML)),
        ])
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn whole_returns_full_content_and_no_label() {
        let runner = make_runner("/data/docker/web/compose.yaml");
        let inv = test_inv();
        let cfg = test_cfg();

        let result = compose_read(&runner, &inv, &cfg, "web", None, ComposeTarget::Whole)
            .await
            .expect("compose_read must succeed");

        assert_eq!(result.target, None);
        assert_eq!(result.content, COMPOSE_YAML);
        assert_eq!(result.node, "nodeA");
        assert_eq!(result.path, "/data/docker/web/compose.yaml");
    }

    const SECRET_COMPOSE: &str = "services:\n  db:\n    image: postgres:15\n    environment:\n      POSTGRES_PASSWORD: CANARY-pg-Zq9\n";

    /// A compose file under an `fs_rules.redact` rule is served masked here
    /// too — this is the CLI's `compose-read`, and it has no raw path.
    #[tokio::test]
    async fn a_redacted_compose_file_is_served_masked() {
        let row: &'static str = Box::leak(ps_row("/data/docker/web/compose.yaml").into_boxed_str());
        let runner = ScriptedRunner::new(vec![
            (Some("nodea"), Some("docker ps"), Ok(row)),
            (
                Some("nodea"),
                Some("realpath"),
                Ok("1 /data/docker/web/compose.yaml"),
            ),
            (Some("nodea"), Some("cat"), Ok(SECRET_COMPOSE)),
        ]);
        let inv = Inventory::from_str(&format!(
            "{INV_YAML}        fs_rules:\n            redact:\n                - path: /data/docker/web/compose.yaml\n"
        ))
        .unwrap();
        for target in [
            ComposeTarget::Whole,
            ComposeTarget::ServiceBlock("db".to_string()),
        ] {
            let result = compose_read(&runner, &inv, &test_cfg(), "web", None, target)
                .await
                .expect("compose_read must succeed");
            assert!(!result.content.contains("CANARY"), "{}", result.content);
            assert!(result.content.contains("POSTGRES_PASSWORD: <redacted>"));
        }
    }

    /// A label path that realpaths to a redacted target is masked: the
    /// redact rule is checked against the resolved path, not the label.
    #[tokio::test]
    async fn a_label_symlinked_to_a_redacted_target_is_masked() {
        let row: &'static str = Box::leak(ps_row("/data/docker/web/compose.yaml").into_boxed_str());
        let runner = ScriptedRunner::new(vec![
            (Some("nodea"), Some("docker ps"), Ok(row)),
            (
                Some("nodea"),
                Some("realpath"),
                Ok("1 /data/docker/web/real.yaml"),
            ),
            (Some("nodea"), Some("cat"), Ok(SECRET_COMPOSE)),
        ]);
        let inv = Inventory::from_str(&format!(
            "{INV_YAML}        fs_rules:\n            redact:\n                - path: /data/docker/web/real.yaml\n"
        ))
        .unwrap();
        let result = compose_read(
            &runner,
            &inv,
            &test_cfg(),
            "web",
            None,
            ComposeTarget::Whole,
        )
        .await
        .expect("compose_read must succeed");
        assert!(!result.content.contains("CANARY"), "{}", result.content);
        assert!(result.content.contains("POSTGRES_PASSWORD: <redacted>"));
        assert_eq!(result.path, "/data/docker/web/real.yaml");
    }

    #[tokio::test]
    async fn a_compose_path_in_a_snapshot_is_refused() {
        let runner = make_runner("/data/docker/web/.zfs/snapshot/s/compose.yaml");
        let err = compose_read(
            &runner,
            &test_inv(),
            &test_cfg(),
            "web",
            None,
            ComposeTarget::Whole,
        )
        .await
        .expect_err("snapshot path must be refused");
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn service_block_web_returns_nginx_image() {
        let runner = make_runner("/data/docker/web/compose.yaml");
        let inv = test_inv();
        let cfg = test_cfg();

        let result = compose_read(
            &runner,
            &inv,
            &cfg,
            "web",
            None,
            ComposeTarget::ServiceBlock("web".to_string()),
        )
        .await
        .expect("compose_read must succeed");

        assert_eq!(result.target, Some("service:web".to_string()));
        assert!(
            result.content.contains("nginx"),
            "expected 'nginx' in service block; got: {}",
            result.content
        );
    }

    #[tokio::test]
    async fn service_block_missing_returns_not_found() {
        let runner = make_runner("/data/docker/web/compose.yaml");
        let inv = test_inv();
        let cfg = test_cfg();

        let err = compose_read(
            &runner,
            &inv,
            &cfg,
            "web",
            None,
            ComposeTarget::ServiceBlock("missing".to_string()),
        )
        .await
        .expect_err("should fail with not found");

        assert!(
            matches!(err, HlError::NotFound { .. }),
            "expected NotFound; got: {err:?}"
        );
    }

    #[tokio::test]
    async fn network_default_extracts_correctly() {
        let runner = make_runner("/data/docker/web/compose.yaml");
        let inv = test_inv();
        let cfg = test_cfg();

        let result = compose_read(
            &runner,
            &inv,
            &cfg,
            "web",
            None,
            ComposeTarget::Network("default".to_string()),
        )
        .await
        .expect("compose_read must succeed");

        assert_eq!(result.target, Some("network:default".to_string()));
        assert!(
            result.content.contains("bridge"),
            "expected 'bridge' in network block; got: {}",
            result.content
        );
    }

    #[tokio::test]
    async fn volume_data_extracts_correctly() {
        let runner = make_runner("/data/docker/web/compose.yaml");
        let inv = test_inv();
        let cfg = test_cfg();

        let result = compose_read(
            &runner,
            &inv,
            &cfg,
            "web",
            None,
            ComposeTarget::Volume("data".to_string()),
        )
        .await
        .expect("compose_read must succeed");

        assert_eq!(result.target, Some("volume:data".to_string()));
        assert!(
            result.content.contains("local"),
            "expected 'local' in volume block; got: {}",
            result.content
        );
    }

    #[tokio::test]
    async fn lines_1_2_returns_first_two_lines() {
        let runner = make_runner("/data/docker/web/compose.yaml");
        let inv = test_inv();
        let cfg = test_cfg();

        let result = compose_read(&runner, &inv, &cfg, "web", None, ComposeTarget::Lines(1, 2))
            .await
            .expect("compose_read must succeed");

        assert_eq!(result.target, Some("lines:1-2".to_string()));
        let expected: String = COMPOSE_YAML.lines().take(2).collect::<Vec<_>>().join("\n");
        assert_eq!(result.content, expected);
    }

    #[tokio::test]
    async fn env_file_path_is_refused() {
        // The ps row's config_files points to a .env file.
        let row = ps_row("/data/docker/web/.env");
        let row: &'static str = Box::leak(row.into_boxed_str());
        let runner = ScriptedRunner::new(vec![
            (Some("nodea"), Some("docker ps"), Ok(row)),
            // cat must NOT be called; if it is, return empty.
            (Some("nodea"), Some("cat"), Ok("")),
        ]);
        let inv = test_inv();
        let cfg = test_cfg();

        let err = compose_read(&runner, &inv, &cfg, "web", None, ComposeTarget::Whole)
            .await
            .expect_err("should refuse .env path");

        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error for .env refusal; got: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("refusing to read env file"),
            "error message should mention refusal; got: {msg}"
        );
    }

    // ── Unit tests for the path guard itself ──────────────────────────────────

    #[test]
    fn refuse_env_path_rejects_dotenv() {
        assert!(refuse_env_path("/data/docker/app/.env").is_err());
    }

    #[test]
    fn refuse_env_path_rejects_dotenv_bare() {
        assert!(refuse_env_path(".env").is_err());
    }

    #[test]
    fn refuse_env_path_rejects_suffixed_env() {
        // e.g. "production.env"
        assert!(refuse_env_path("/srv/app/production.env").is_err());
    }

    #[test]
    fn refuse_env_path_allows_compose_yaml() {
        assert!(refuse_env_path("/data/docker/app/compose.yaml").is_ok());
    }

    #[test]
    fn refuse_env_path_allows_docker_compose_yml() {
        assert!(refuse_env_path("/data/docker/app/docker-compose.yml").is_ok());
    }

    #[test]
    fn refuse_env_path_allows_environment_yaml() {
        // "environment.yaml" does NOT end in ".env"
        assert!(refuse_env_path("/data/app/environment.yaml").is_ok());
    }

    // ── Unit tests for pick_compose_path ──────────────────────────────────────

    #[test]
    fn pick_compose_path_single_entry_ok() {
        let p = pick_compose_path("/data/docker/web/compose.yaml").expect("should succeed");
        assert_eq!(p, "/data/docker/web/compose.yaml");
    }

    #[test]
    fn pick_compose_path_returns_first_of_multi() {
        // Multi-file stack: primary + override.
        let p = pick_compose_path(
            "/data/docker/web/compose.yaml,/data/docker/web/compose.override.yaml",
        )
        .expect("should succeed");
        assert_eq!(p, "/data/docker/web/compose.yaml");
    }

    #[test]
    fn pick_compose_path_rejects_env_in_second_position() {
        // A .env file hiding in the second slot must still be refused.
        let err = pick_compose_path("/data/docker/web/compose.yaml,/data/docker/web/.env")
            .expect_err("should refuse .env in second position");
        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
        assert!(err.to_string().contains("refusing to read env file"));
    }

    #[test]
    fn pick_compose_path_rejects_env_in_first_position() {
        let err = pick_compose_path("/data/docker/web/.env,/data/docker/web/compose.yaml")
            .expect_err("should refuse .env in first position");
        assert!(matches!(err, HlError::Config(_)));
    }

    #[test]
    fn pick_compose_path_trims_whitespace_around_entries() {
        // Docker may add spaces around commas in some versions.
        let p = pick_compose_path(
            " /data/docker/web/compose.yaml , /data/docker/web/compose.override.yaml ",
        )
        .expect("should succeed");
        assert_eq!(p, "/data/docker/web/compose.yaml");
    }

    /// Integration test: a comma-separated config_files value (with a .env
    /// hidden in the second slot) must be refused end-to-end.
    #[tokio::test]
    async fn comma_config_files_with_env_is_refused_end_to_end() {
        let config_files =
            "/data/docker/web/compose.yaml,/data/docker/web/.env,/data/docker/web/override.yaml";
        let row = ps_row(config_files);
        let row: &'static str = Box::leak(row.into_boxed_str());
        let runner = ScriptedRunner::new(vec![
            (Some("nodea"), Some("docker ps"), Ok(row)),
            (Some("nodea"), Some("cat"), Ok("")),
        ]);
        let inv = test_inv();
        let cfg = test_cfg();

        let err = compose_read(&runner, &inv, &cfg, "web", None, ComposeTarget::Whole)
            .await
            .expect_err("should refuse because .env is in the config_files list");

        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
        assert!(err.to_string().contains("refusing to read env file"));
    }

    /// Integration test: a comma-separated config_files value with no .env
    /// entries must succeed and use the first (primary) path.
    #[tokio::test]
    async fn comma_config_files_no_env_uses_first_path() {
        let config_files = "/data/docker/web/compose.yaml,/data/docker/web/compose.override.yaml";
        let row = ps_row(config_files);
        let row: &'static str = Box::leak(row.into_boxed_str());
        let runner = ScriptedRunner::new(vec![
            (Some("nodea"), Some("docker ps"), Ok(row)),
            (
                Some("nodea"),
                Some("realpath"),
                Ok("1 /data/docker/web/compose.yaml"),
            ),
            (Some("nodea"), Some("cat"), Ok(COMPOSE_YAML)),
        ]);
        let inv = test_inv();
        let cfg = test_cfg();

        let result = compose_read(&runner, &inv, &cfg, "web", None, ComposeTarget::Whole)
            .await
            .expect("should succeed; no .env in config_files");

        // The path stored in the result should be the primary (first) file only.
        assert_eq!(result.path, "/data/docker/web/compose.yaml");
        assert_eq!(result.content, COMPOSE_YAML);
    }

    // ── Unit tests for validate_compose_path ─────────────────────────────────

    // F1 finding: a poisoned label pointing outside docker_root must be refused.
    #[test]
    fn validate_path_rejects_etc_shadow() {
        let err = validate_compose_path("/etc/shadow", Some("/data/docker"))
            .expect_err("/etc/shadow must be refused");
        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
    }

    // A `..` component anywhere must be rejected regardless of apparent prefix.
    #[test]
    fn validate_path_rejects_dotdot_component() {
        let err =
            validate_compose_path("/data/docker/web/../../../etc/passwd", Some("/data/docker"))
                .expect_err("path with .. must be refused");
        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
        assert!(
            err.to_string().contains(".."),
            "error should mention '..'; got: {err}"
        );
    }

    // A well-formed compose path under the node's docker_root must be accepted.
    #[test]
    fn validate_path_accepts_legit_path_under_docker_root() {
        validate_compose_path(
            "/fast/docker/data/jellyfin/compose.yaml",
            Some("/fast/docker/data"),
        )
        .expect("legit path under docker_root must be accepted");
    }

    // When the inventory has no docker_root for the node, refuse the read.
    #[test]
    fn validate_path_rejects_node_without_docker_root() {
        let err = validate_compose_path("/data/docker/web/compose.yaml", None)
            .expect_err("missing docker_root must be refused");
        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
        assert!(
            err.to_string().contains("no docker_root"),
            "error should mention 'no docker_root'; got: {err}"
        );
    }

    // docker_root of "/" must not make every absolute path pass.
    #[test]
    fn validate_path_rejects_slash_docker_root() {
        let err = validate_compose_path("/etc/shadow", Some("/"))
            .expect_err("docker_root='/' must be rejected to prevent arbitrary reads");
        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
    }

    // Non-absolute paths must be rejected.
    #[test]
    fn validate_path_rejects_relative_path() {
        let err = validate_compose_path("data/docker/web/compose.yaml", Some("/data/docker"))
            .expect_err("relative path must be refused");
        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
        assert!(
            err.to_string().contains("absolute"),
            "error should mention 'absolute'; got: {err}"
        );
    }

    // Extension allowlist: files that are not .yaml / .yml must be refused.
    #[test]
    fn validate_path_rejects_non_compose_extension() {
        let err = validate_compose_path("/data/docker/web/secrets.txt", Some("/data/docker"))
            .expect_err("non-.yaml/.yml extension must be refused");
        assert!(
            matches!(err, HlError::Config(_)),
            "expected Config error; got: {err:?}"
        );
    }

    // .yml extension must be accepted (docker-compose.yml is the classic name).
    #[test]
    fn validate_path_accepts_yml_extension() {
        validate_compose_path("/data/docker/web/docker-compose.yml", Some("/data/docker"))
            .expect(".yml compose file must be accepted");
    }

    // ── Lines label clamping ──────────────────────────────────────────────────

    #[test]
    fn lines_label_uses_clamped_end_when_b_exceeds_file_length() {
        let content = "line1\nline2\nline3";
        // Request lines 1-999 on a 3-line file; label should say "lines:1-3",
        // not "lines:1-999".
        let (extracted, label) =
            extract(content, &ComposeTarget::Lines(1, 999)).expect("should succeed");

        assert_eq!(
            label,
            Some("lines:1-3".to_string()),
            "label must reflect the clamped end, not the requested end"
        );
        let expected = content.lines().collect::<Vec<_>>().join("\n");
        assert_eq!(extracted, expected);
    }

    #[test]
    fn lines_label_exact_end_unchanged_when_within_bounds() {
        let content = "a\nb\nc\nd\ne";
        let (extracted, label) =
            extract(content, &ComposeTarget::Lines(2, 4)).expect("should succeed");

        assert_eq!(label, Some("lines:2-4".to_string()));
        assert_eq!(extracted, "b\nc\nd");
    }
}
