//! compose_read — read a service's compose file through the node's helper.
//!
//! Refuses to read `.env` files (secrets live there).  Supports whole-file,
//! line-range, and YAML-block extraction via [`ComposeTarget`]. A project's
//! service dependency graph ([`ServiceGraph`]) is read from the same file.

use crate::caller::CallerRole;
use std::collections::{BTreeMap, BTreeSet};

use crate::config::Config;
use crate::discovery::{resolve_target, which};
use crate::error::{HlError, Result};
use crate::files::read::read_served;
use crate::files::target::{FileSelector, resolve_matched};
use crate::fs::guard::Operation;
use crate::inventory::Inventory;
use crate::ssh::SshRunner;
use crate::types::{ComposeReadResult, ServiceMatch};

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

/// Read a service's compose file, optionally extracting one block.
///
/// Steps:
/// 1. Resolve node + project via `which` + `resolve_target`.
/// 2. Resolve the project's first compose file through the helper
///    (`compose.locate`), and clear it as every file read is cleared
///    ([`crate::files::target`]): containment, the guard, the secret floor.
/// 3. Refuse `.env` paths.
/// 4. Read it (`file.read`), masked when a redact rule covers it.
/// 5. Extract the requested [`ComposeTarget`].
pub async fn compose_read(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
    target: ComposeTarget,
) -> Result<ComposeReadResult> {
    let w = which(runner, inv, cfg, service, node).await?;
    let m = resolve_target(w.matches, node)?;
    compose_read_matched(runner, inv, cfg, caller, m, target).await
}

/// [`compose_read`] from the discovered container on.
pub(crate) async fn compose_read_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    m: ServiceMatch,
    target: ComposeTarget,
) -> Result<ComposeReadResult> {
    let resolved = resolve_matched(
        runner,
        inv,
        cfg,
        caller,
        m,
        &FileSelector::Compose,
        Operation::Read,
        false,
    )
    .await?;
    refuse_env_path(&resolved.path)?;

    // A compose file under a redact rule is extracted from its masked text.
    let full = read_served(runner, &resolved).await?;
    let (content, label) = extract(&full.content, &target)?;

    Ok(ComposeReadResult {
        service: resolved.service,
        node: resolved.node,
        path: resolved.path,
        target: label,
        content,
    })
}

// ---------------------------------------------------------------------------
// Service dependencies
// ---------------------------------------------------------------------------

/// The services of a compose file and, for each, the services compose brings
/// up with it: `docker compose up <service>` (and `start`) also acts on the
/// service's dependencies, transitively.
///
/// A dependency is every service a service names in `depends_on` (list or
/// mapping form, whatever its `condition` or `required`), in `links`
/// (`svc` or `svc:alias`), in `volumes_from` (`svc` or `svc:ro|rw`; a
/// `container:` entry names no service), or as `service:<svc>` in
/// `network_mode`, `ipc` or `pid`. YAML merge keys (`<<`) are applied first.
///
/// What this reader cannot follow is refused rather than guessed at: a
/// top-level `include`, or a service that `extends` another. Every refusal
/// is [`HlError::Compose`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceGraph {
    deps: BTreeMap<String, BTreeSet<String>>,
}

impl ServiceGraph {
    /// Parse a compose file's text.
    pub fn parse(content: &str) -> Result<Self> {
        let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(content)
            .map_err(|e| HlError::Compose(format!("compose parse: {e}")))?;
        doc.apply_merge()
            .map_err(|e| HlError::Compose(format!("compose merge keys: {e}")))?;
        if doc.get("include").is_some() {
            return Err(HlError::Compose(
                "the compose file uses `include`; its services' dependencies are not read".into(),
            ));
        }
        let mut deps = BTreeMap::new();
        let services = match doc.get("services") {
            None | Some(serde_yaml_ng::Value::Null) => return Ok(Self { deps }),
            Some(serde_yaml_ng::Value::Mapping(m)) => m,
            Some(_) => return Err(HlError::Compose("`services` is not a mapping".into())),
        };
        for (name, def) in services {
            let name = name
                .as_str()
                .ok_or_else(|| HlError::Compose("a service name is not a string".into()))?;
            deps.insert(name.to_string(), service_deps(name, def)?);
        }
        Ok(Self { deps })
    }

    /// Whether the file defines `service`.
    pub fn has(&self, service: &str) -> bool {
        self.deps.contains_key(service)
    }

    /// `services` and every service they depend on, transitively. A
    /// dependency the file does not define is included by name; a service of
    /// `services` the file does not define is an error.
    pub fn closure<'a>(
        &self,
        services: impl IntoIterator<Item = &'a str>,
    ) -> Result<BTreeSet<String>> {
        let mut seen = BTreeSet::new();
        let mut todo = Vec::new();
        for s in services {
            if !self.has(s) {
                return Err(HlError::Compose(format!(
                    "service '{s}' is not defined in the compose file"
                )));
            }
            todo.push(s.to_string());
        }
        while let Some(s) = todo.pop() {
            if !seen.insert(s.clone()) {
                continue;
            }
            if let Some(next) = self.deps.get(&s) {
                todo.extend(next.iter().filter(|d| !seen.contains(*d)).cloned());
            }
        }
        Ok(seen)
    }
}

/// The services `def` (the definition of `name`) depends on.
fn service_deps(name: &str, def: &serde_yaml_ng::Value) -> Result<BTreeSet<String>> {
    use serde_yaml_ng::Value;
    let bad = |key: &str| HlError::Compose(format!("service '{name}': `{key}` is malformed"));
    let mut out = BTreeSet::new();
    let def = match def {
        Value::Null => return Ok(out),
        Value::Mapping(m) => m,
        _ => {
            return Err(HlError::Compose(format!(
                "service '{name}' is not a mapping"
            )));
        }
    };
    if def.get("extends").is_some() {
        return Err(HlError::Compose(format!(
            "service '{name}' uses `extends`; its dependencies are not read"
        )));
    }
    let strings = |key: &str| -> Result<Vec<String>> {
        match def.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Sequence(seq)) => seq
                .iter()
                .map(|v| v.as_str().map(str::to_string).ok_or_else(|| bad(key)))
                .collect(),
            Some(_) => Err(bad(key)),
        }
    };
    match def.get("depends_on") {
        None | Some(Value::Null) => {}
        Some(Value::Sequence(_)) => out.extend(strings("depends_on")?),
        Some(Value::Mapping(m)) => {
            for k in m.keys() {
                out.insert(k.as_str().ok_or_else(|| bad("depends_on"))?.to_string());
            }
        }
        Some(_) => return Err(bad("depends_on")),
    }
    for link in strings("links")? {
        out.insert(link.split(':').next().unwrap_or_default().to_string());
    }
    for from in strings("volumes_from")? {
        if !from.starts_with("container:") {
            out.insert(from.split(':').next().unwrap_or_default().to_string());
        }
    }
    for key in ["network_mode", "ipc", "pid"] {
        match def.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) => {
                if let Some(svc) = v.strip_prefix("service:") {
                    out.insert(svc.to_string());
                }
            }
            Some(_) => return Err(bad(key)),
        }
    }
    out.remove("");
    Ok(out)
}

/// The [`ServiceGraph`] of the compose project `m` belongs to, from its
/// compose file, located and read through the helper like every file read
/// (containment, the guard, the redaction). A project with more than one
/// compose file is refused ([`HlError::Compose`]): its services are spread
/// across files this reader does not merge.
pub async fn service_graph_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    m: ServiceMatch,
) -> Result<ServiceGraph> {
    let resolved = resolve_matched(
        runner,
        inv,
        cfg,
        caller,
        m,
        &FileSelector::Compose,
        Operation::Read,
        false,
    )
    .await?;
    if resolved.compose_files.len() != 1 {
        return Err(HlError::Compose(format!(
            "project {} has {} compose files; its services' dependencies are not read",
            resolved.project()?,
            resolved.compose_files.len()
        )));
    }
    let full = read_served(runner, &resolved).await?;
    ServiceGraph::parse(&full.content)
}

// ---------------------------------------------------------------------------
// Path guards
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Extraction helpers
// ---------------------------------------------------------------------------

/// Extract a portion of an already-read compose file.
///
/// Returns `(extracted_string, label)`.
///
/// Public so a caller that has the content in hand — `files::read`, which
/// reads any file under the project's policy root through the path guard — can offer the
/// same extraction modes without re-reading the file.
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
                    data: Default::default(),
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
            data: Default::default(),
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
        data: Default::default(),
        message: format!("compose has no '{top_key}' section"),
    })?;

    let sub = top.get(sub_key).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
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
        data: Default::default(),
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
    use crate::priv_client::testing::{FakeHelper, RuntimeFixture};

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

    const SECRET_COMPOSE: &str = "services:\n  db:\n    image: postgres:15\n    environment:\n      POSTGRES_PASSWORD: CANARY-pg-Zq9\n";

    /// A helper over `<tmp>/apps/myapp/compose.yaml` holding `content`, with
    /// `extra_fs` appended to the policy's `fs:` mapping.
    fn fixture(content: &'static str, extra_fs: &str) -> Option<RuntimeFixture> {
        RuntimeFixture::new(
            |t| {
                let app = t.join("apps/myapp");
                std::fs::create_dir_all(&app).unwrap();
                std::fs::write(app.join("compose.yaml"), content).unwrap();
            },
            &format!(
                "roots:\n  apps:\n    path: \"{{root}}/apps\"\n    projects: true\n\
                 fs:\n  allow_paths:\n    - \"{{root}}/apps/**\"\n{extra_fs}"
            ),
        )
    }

    async fn read(
        h: &FakeHelper,
        fx: &RuntimeFixture,
        target: ComposeTarget,
    ) -> Result<ComposeReadResult> {
        let root = format!("{}/apps", fx.path().display());
        let inv = crate::files::testing::inventory(&root, None);
        compose_read_matched(
            h,
            &inv,
            &crate::files::testing::cfg(),
            crate::caller::CallerRole::Admin,
            crate::files::testing::matched(),
            target,
        )
        .await
    }

    #[tokio::test]
    async fn whole_returns_full_content_and_no_label() {
        let Some(fx) = fixture(COMPOSE_YAML, "") else {
            return;
        };
        let result = read(&fx.helper(), &fx, ComposeTarget::Whole).await.unwrap();
        assert_eq!(result.target, None);
        assert_eq!(result.content, COMPOSE_YAML);
        assert_eq!(result.node, "box4");
        assert_eq!(
            result.path,
            format!("{}/apps/myapp/compose.yaml", fx.path().display())
        );
    }

    /// A compose file under an `fs.redact` rule is served masked here too —
    /// this is the CLI's `compose-read`, and it has no raw path.
    #[tokio::test]
    async fn a_redacted_compose_file_is_served_masked() {
        let Some(fx) = fixture(
            SECRET_COMPOSE,
            "  redact:\n    - path: \"{root}/apps/myapp/compose.yaml\"\n",
        ) else {
            return;
        };
        let h = fx.helper();
        for target in [
            ComposeTarget::Whole,
            ComposeTarget::ServiceBlock("db".to_string()),
        ] {
            let result = read(&h, &fx, target).await.unwrap();
            assert!(!result.content.contains("CANARY"), "{}", result.content);
            assert!(result.content.contains("POSTGRES_PASSWORD: <redacted>"));
        }
    }

    #[tokio::test]
    async fn blocks_and_lines_are_extracted() {
        let Some(fx) = fixture(COMPOSE_YAML, "") else {
            return;
        };
        let h = fx.helper();
        let r = read(&h, &fx, ComposeTarget::ServiceBlock("web".into()))
            .await
            .unwrap();
        assert_eq!(r.target.as_deref(), Some("service:web"));
        assert!(r.content.contains("nginx"), "{}", r.content);
        let r = read(&h, &fx, ComposeTarget::Network("default".into()))
            .await
            .unwrap();
        assert_eq!(r.target.as_deref(), Some("network:default"));
        assert!(r.content.contains("bridge"));
        let r = read(&h, &fx, ComposeTarget::Volume("data".into()))
            .await
            .unwrap();
        assert_eq!(r.target.as_deref(), Some("volume:data"));
        assert!(r.content.contains("local"));
        let r = read(&h, &fx, ComposeTarget::Lines(1, 2)).await.unwrap();
        assert_eq!(r.target.as_deref(), Some("lines:1-2"));
        let expected: String = COMPOSE_YAML.lines().take(2).collect::<Vec<_>>().join("\n");
        assert_eq!(r.content, expected);
        let err = read(&h, &fx, ComposeTarget::ServiceBlock("missing".into()))
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
    }

    // ── Service dependencies ──────────────────────────────────────────────────

    const DEPS_YAML: &str = r#"x-common: &common
  depends_on:
    - cache
services:
  web:
    image: nginx
    depends_on:
      db:
        condition: service_healthy
      auth:
        condition: service_started
        required: false
  auth:
    <<: *common
    image: auth
  cache:
    image: redis
  db:
    image: postgres
    links:
      - logger:log
    volumes_from:
      - backup:ro
      - container:outside
    network_mode: service:netns
  logger:
  backup:
    image: b
  netns:
    image: n
    ipc: host
  lone:
    image: l
"#;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn closure_follows_every_kind_of_dependency_transitively() {
        let g = ServiceGraph::parse(DEPS_YAML).unwrap();
        assert_eq!(
            g.closure(["web"]).unwrap(),
            set(&["web", "db", "auth", "cache", "logger", "backup", "netns"])
        );
        assert_eq!(g.closure(["auth"]).unwrap(), set(&["auth", "cache"]));
        assert_eq!(
            g.closure(["lone", "cache"]).unwrap(),
            set(&["lone", "cache"])
        );
        let err = g.closure(["nope"]).unwrap_err();
        assert!(matches!(err, HlError::Compose(_)), "{err:?}");
    }

    #[test]
    fn a_dependency_the_file_does_not_define_is_kept_by_name() {
        let g = ServiceGraph::parse("services:\n  a:\n    depends_on: [ghost]\n").unwrap();
        assert_eq!(g.closure(["a"]).unwrap(), set(&["a", "ghost"]));
    }

    #[test]
    fn what_the_reader_cannot_follow_is_refused() {
        for yaml in [
            "include:\n  - other.yaml\nservices:\n  a:\n    image: x\n",
            "services:\n  a:\n    extends:\n      service: b\n  b:\n    image: x\n",
            "services:\n  a:\n    depends_on: 3\n",
            "services:\n  a:\n    links: [1]\n",
            "services: [a]\n",
            "services:\n  a: [x]\n",
            "services:\n  a:\n    network_mode: [service:b]\n",
            ": : :",
        ] {
            let err = ServiceGraph::parse(yaml).unwrap_err();
            assert!(matches!(err, HlError::Compose(_)), "{yaml}: {err:?}");
        }
    }

    /// Read through the helper: the project's one compose file.
    #[tokio::test]
    async fn the_graph_is_read_from_the_projects_compose_file() {
        let Some(fx) = fixture(DEPS_YAML, "") else {
            return;
        };
        let root = format!("{}/apps", fx.path().display());
        let inv = crate::files::testing::inventory(&root, None);
        let g = service_graph_matched(
            &fx.helper(),
            &inv,
            &crate::files::testing::cfg(),
            crate::caller::CallerRole::Admin,
            crate::files::testing::matched(),
        )
        .await
        .unwrap();
        assert_eq!(g.closure(["auth"]).unwrap(), set(&["auth", "cache"]));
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
