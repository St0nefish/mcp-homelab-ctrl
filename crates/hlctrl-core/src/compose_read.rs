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
        // Merge keys applied, as compose reads them; a bad merge is a parse
        // refusal.
        let doc: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value_merged(content)
            .map_err(|e| HlError::Compose(format!("compose parse: {e}")))?;
        if doc.get("include").is_some() {
            return Err(HlError::Compose(
                "the compose file uses `include`; its services' dependencies are not read".into(),
            ));
        }
        let mut deps = BTreeMap::new();
        let services = match doc.get("services") {
            None | Some(hlctrl_priv::yaml::Value::Null) => return Ok(Self { deps }),
            Some(hlctrl_priv::yaml::Value::Mapping(m)) => m,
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
fn service_deps(name: &str, def: &hlctrl_priv::yaml::Value) -> Result<BTreeSet<String>> {
    use hlctrl_priv::yaml::Value;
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
    let doc: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(content)
        .map_err(|e| HlError::Config(format!("compose parse: {e}")))?;

    let top = doc.get(top_key).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("compose has no '{top_key}' section"),
    })?;

    let sub = top.get(sub_key).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("'{top_key}.{sub_key}' not found in compose file"),
    })?;

    let serialized = hlctrl_priv::yaml::to_string(sub)
        .map_err(|e| HlError::Config(format!("compose serialize: {e}")))?;

    Ok((serialized, Some(label.to_string())))
}

/// Parse `content` as YAML, return the top-level `<key>` block re-serialized.
fn extract_yaml_top(content: &str, key: &str, label: &str) -> Result<(String, Option<String>)> {
    let doc: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(content)
        .map_err(|e| HlError::Config(format!("compose parse: {e}")))?;

    let block = doc.get(key).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("top-level key '{key}' not found in compose file"),
    })?;

    let serialized = hlctrl_priv::yaml::to_string(block)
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
            // characterized (serde-saphyr): `: : :` parses as nested empty-key
            // mappings (no services); an unclosed flow sequence is the syntax
            // error here.
            "services: [\n",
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

    // ── YAML characterization: merge keys, anchors, re-serialization ─────────
    //
    // These pin the YAML reader/writer's current behaviour through the public
    // entry points so they survive a change of YAML library.

    #[test]
    fn merge_key_with_a_single_anchor_is_applied() {
        let g = ServiceGraph::parse(
            "x-common: &common\n  depends_on: [cache]\nservices:\n  web:\n    <<: *common\n    image: x\n  cache:\n    image: c\n",
        )
        .unwrap();
        assert_eq!(g.closure(["web"]).unwrap(), set(&["web", "cache"]));
    }

    #[test]
    fn merge_key_with_a_list_of_anchors_unions_distinct_keys() {
        let g = ServiceGraph::parse(
            "x-a: &a\n  depends_on: [cache]\nx-b: &b\n  links: ['db:alias']\nservices:\n  web:\n    <<: [*a, *b]\n    image: x\n  cache:\n    image: c\n  db:\n    image: d\n",
        )
        .unwrap();
        assert_eq!(g.closure(["web"]).unwrap(), set(&["web", "cache", "db"]));
    }

    #[test]
    fn a_local_key_overrides_the_merged_one() {
        let g = ServiceGraph::parse(
            "x-a: &a\n  depends_on: [cache]\nservices:\n  web:\n    <<: *a\n    depends_on: [other]\n    image: x\n  cache:\n    image: c\n  other:\n    image: o\n",
        )
        .unwrap();
        assert_eq!(g.closure(["web"]).unwrap(), set(&["web", "other"]));
    }

    #[test]
    fn the_earlier_anchor_in_a_merge_list_wins_a_shared_key() {
        let g = ServiceGraph::parse(
            "x-a: &a\n  depends_on: [first]\nx-b: &b\n  depends_on: [second]\nservices:\n  web:\n    <<: [*a, *b]\n    image: x\n",
        )
        .unwrap();
        assert_eq!(g.closure(["web"]).unwrap(), set(&["web", "first"]));
    }

    #[test]
    fn an_anchored_service_aliased_whole_is_a_copy() {
        let g = ServiceGraph::parse(
            "services:\n  a: &svc\n    image: x\n    depends_on: [c]\n  b: *svc\n  c:\n    image: c\n",
        )
        .unwrap();
        assert_eq!(g.closure(["b"]).unwrap(), set(&["b", "c"]));
    }

    #[test]
    fn the_services_mapping_itself_may_be_merged() {
        let g = ServiceGraph::parse(
            "x-svcs: &svcs\n  a:\n    image: x\n    depends_on: [b]\n  b:\n    image: y\nservices:\n  <<: *svcs\n  c:\n    image: z\n",
        )
        .unwrap();
        assert!(g.has("a"));
        assert!(g.has("b"));
        assert!(g.has("c"));
        assert_eq!(g.closure(["a"]).unwrap(), set(&["a", "b"]));
    }

    #[test]
    fn empty_and_services_less_files_have_no_services() {
        for yaml in [
            "",
            "---\n",
            "# only a comment\n",
            "services:\n",
            "services: ~\n",
            "name: p\n",
        ] {
            let g = ServiceGraph::parse(yaml).unwrap();
            assert!(!g.has("a"), "{yaml:?}");
        }
    }

    #[test]
    fn a_non_mapping_document_has_no_services() {
        // characterized: a scalar or a list at the document root is not refused;
        // it simply defines no service.
        for yaml in ["just a string\n", "- a\n- b\n", "42\n"] {
            let g = ServiceGraph::parse(yaml).unwrap();
            assert!(!g.has("a"), "{yaml:?}");
        }
    }

    #[test]
    fn an_integer_service_name_is_refused() {
        let err = ServiceGraph::parse("services:\n  1:\n    image: x\n").unwrap_err();
        assert!(matches!(err, HlError::Compose(_)), "{err:?}");
    }

    #[test]
    fn a_boolean_looking_service_name_is_a_string_key() {
        // characterized: `on`/`yes` are plain strings (YAML 1.2 core schema), so
        // they are legal service names.
        let g =
            ServiceGraph::parse("services:\n  on:\n    image: x\n  yes:\n    image: y\n").unwrap();
        assert!(g.has("on"));
        assert!(g.has("yes"));
    }

    #[test]
    fn a_duplicate_key_is_refused() {
        let err =
            ServiceGraph::parse("services:\n  a:\n    image: x\n  a:\n    image: y\n").unwrap_err();
        assert!(matches!(err, HlError::Compose(_)), "{err:?}");
    }

    #[test]
    fn a_tagged_node_in_a_dependency_position_is_read_as_its_value() {
        // characterized (serde-saphyr): a tag is dropped on read, so compose's
        // `!reset []` is the empty list it resets to (in one file, what compose
        // reads too) and `!override [b]` the list it holds.
        let g = ServiceGraph::parse("services:\n  a:\n    depends_on: !reset []\n").unwrap();
        assert_eq!(g.closure(["a"]).unwrap(), set(&["a"]));
        let g = ServiceGraph::parse(
            "services:\n  a:\n    depends_on: !override [b]\n  b:\n    image: y\n",
        )
        .unwrap();
        assert_eq!(g.closure(["a"]).unwrap(), set(&["a", "b"]));
    }

    #[test]
    fn a_tagged_node_outside_the_dependency_keys_is_ignored() {
        let g = ServiceGraph::parse(
            "services:\n  a:\n    image: x\n    ports: !override\n      - '80:80'\n    depends_on: [b]\n  b:\n    image: y\n",
        )
        .unwrap();
        assert_eq!(g.closure(["a"]).unwrap(), set(&["a", "b"]));
    }

    #[test]
    fn a_service_name_that_is_a_number_like_string_is_a_string() {
        let g = ServiceGraph::parse("services:\n  '1':\n    image: x\n").unwrap();
        assert!(g.has("1"));
    }

    #[test]
    fn an_integer_that_overflows_is_a_parse_error_not_a_panic() {
        // characterized: a YAML value cannot hold an integer past u64/i64,
        // so it is a parse error (Compose for the graph).
        let err =
            ServiceGraph::parse("services:\n  a:\n    image: x\n    big: 18446744073709551616\n")
                .unwrap_err();
        assert!(matches!(err, HlError::Compose(_)), "{err:?}");
    }

    #[test]
    fn a_merge_key_with_a_scalar_value_is_refused() {
        let e = ServiceGraph::parse("services:\n  a:\n    <<: 3\n    image: x\n").unwrap_err();
        assert!(matches!(e, HlError::Compose(_)), "{e:?}");
    }

    /// The service block of `content`, via the public `extract`.
    fn service_block(content: &str, name: &str) -> String {
        extract(content, &ComposeTarget::ServiceBlock(name.into()))
            .unwrap()
            .0
    }

    /// The top-level block `key` of `content`, via the public `extract`.
    fn top_block(content: &str, key: &str) -> String {
        extract(content, &ComposeTarget::Block(key.into()))
            .unwrap()
            .0
    }

    #[test]
    fn extract_nested_maps_and_lists_snapshot() {
        let doc = "services:\n  web:\n    image: nginx\n    ports:\n      - \"80:80\"\n      - \"443:443\"\n    environment:\n      A: b\n    deploy:\n      resources:\n        limits:\n          cpus: '0.5'\n    nested_list:\n      - - y\n        - z\n      - k: v\n        k2: v2\n";
        // characterized (serde-saphyr): a quoted string is double-quoted, and
        // `y` (a YAML 1.1 boolean) is quoted.
        assert_eq!(
            service_block(doc, "web"),
            "image: nginx\nports:\n- 80:80\n- 443:443\nenvironment:\n  A: b\ndeploy:\n  resources:\n    limits:\n      cpus: \"0.5\"\nnested_list:\n- - \"y\"\n  - z\n- k: v\n  k2: v2\n"
        );
    }

    #[test]
    fn extract_preserves_key_order() {
        let doc = "s:\n  zebra: 1\n  alpha: 2\n  mid: 3\n";
        assert_eq!(top_block(doc, "s"), "zebra: 1\nalpha: 2\nmid: 3\n");
    }

    #[test]
    fn extract_multiline_strings_snapshot() {
        let doc = "s:\n  a: \"line one\\nline two\\n\"\n  b: |\n    first\n    second\n  c: |-\n    first\n    second\n  d: \"no trailing\\nnewline\"\n  e: >\n    folded\n    text\n";
        assert_eq!(
            top_block(doc, "s"),
            "a: |\n  line one\n  line two\nb: |\n  first\n  second\nc: |-\n  first\n  second\nd: |-\n  no trailing\n  newline\ne: |\n  folded text\n"
        );
    }

    #[test]
    fn extract_a_long_string_is_not_folded() {
        let long = "a".repeat(150);
        let spaced = format!("{} bbb ccc ddd", "a".repeat(110));
        let doc = format!("s:\n  long: \"{long}\"\n  spaced: \"{spaced}\"\n");
        assert_eq!(
            top_block(&doc, "s"),
            format!("long: {long}\nspaced: {spaced}\n")
        );
    }

    #[test]
    fn extract_quotes_strings_that_would_read_back_as_another_type() {
        let doc = "s:\n  a: \"on\"\n  b: \"yes\"\n  c: \"0644\"\n  d: \"1.0\"\n  e: \"null\"\n  f: \"true\"\n  g: \"~\"\n  h: \"\"\n  i: \"a: b\"\n  j: \"a #b\"\n  k: \" lead\"\n  l: \"@x\"\n  m: \"*x\"\n  n: \"- x\"\n  o: \"!x\"\n  p: \"&x\"\n  q: \"%x\"\n  r: \"{x\"\n  s: \"42\"\n  t: \"false\"\n  u: \"-1\"\n  v: \"1e3\"\n  w: \".inf\"\n";
        // characterized (serde-saphyr): every string a YAML 1.1 or 1.2 reader
        // would take for another type is double-quoted, `on`/`yes` included,
        // and so is the key `n` (a YAML 1.1 boolean).
        assert_eq!(
            top_block(doc, "s"),
            "a: \"on\"\nb: \"yes\"\nc: \"0644\"\nd: \"1.0\"\ne: \"null\"\nf: \"true\"\ng: \"~\"\nh: \"\"\ni: \"a: b\"\nj: \"a #b\"\nk: \" lead\"\nl: \"@x\"\nm: \"*x\"\n\"n\": \"- x\"\no: \"!x\"\np: \"&x\"\nq: \"%x\"\nr: \"{x\"\ns: \"42\"\nt: \"false\"\nu: \"-1\"\nv: \"1e3\"\nw: \".inf\"\n"
        );
    }

    #[test]
    fn extract_non_ascii_and_control_characters() {
        let doc = "s:\n  u: \"héllo ✓\"\n  t: \"a\\tb\"\n  sq: 'it''s'\n  dq: \"say \\\"hi\\\"\"\n";
        assert_eq!(
            top_block(doc, "s"),
            "u: héllo ✓\nt: \"a\\tb\"\nsq: it's\ndq: say \"hi\"\n"
        );
    }

    #[test]
    fn extract_numbers_are_normalized() {
        let doc = "s:\n  i: 42\n  neg: -7\n  f: 1.5\n  exp: 1e3\n  hex: 0x1F\n  oct: 0o17\n  inf: .inf\n  nan: .nan\n  big: 18446744073709551615\n  lead_zero: 0777\n";
        // characterized: `1e3` becomes `1000.0`, hex/octal become decimal, and
        // `0777` is a string (quoted), not an integer.
        // characterized (serde-saphyr): double quotes, and the keys `inf` and
        // `nan` are quoted (a reader could take them for floats).
        assert_eq!(
            top_block(doc, "s"),
            "i: 42\nneg: -7\nf: 1.5\nexp: 1000.0\nhex: 31\noct: 15\n\"inf\": .inf\n\"nan\": .nan\nbig: 18446744073709551615\nlead_zero: \"0777\"\n"
        );
    }

    #[test]
    fn extract_booleans_and_nulls() {
        let doc = "s:\n  t: true\n  f: false\n  a: null\n  b: ~\n  c:\n";
        // characterized: every null spelling is written back as `null`.
        assert_eq!(
            top_block(doc, "s"),
            "t: true\nf: false\na: null\nb: null\nc: null\n"
        );
    }

    #[test]
    fn extract_empty_collections() {
        let doc = "s:\n  m: {}\n  l: []\n  nested:\n    m: {}\n";
        assert_eq!(top_block(doc, "s"), "m: {}\nl: []\nnested:\n  m: {}\n");
        assert_eq!(top_block("s: {}\n", "s"), "{}\n");
        assert_eq!(top_block("s: []\n", "s"), "[]\n");
        assert_eq!(top_block("s:\n", "s"), "null\n");
        assert_eq!(top_block("s: ~\n", "s"), "null\n");
    }

    #[test]
    fn extract_scalar_blocks() {
        assert_eq!(top_block("s: hello\n", "s"), "hello\n");
        assert_eq!(top_block("s: 3\n", "s"), "3\n");
        // characterized (serde-saphyr): `on` is quoted, double quotes.
        assert_eq!(top_block("s: 'on'\n", "s"), "\"on\"\n");
        assert_eq!(top_block("s: '1.0'\n", "s"), "\"1.0\"\n");
        assert_eq!(top_block("s: true\n", "s"), "true\n");
    }

    #[test]
    fn extract_integer_boolean_and_null_keys() {
        let doc = "s:\n  1: one\n  true: tkey\n  2.5: fkey\n  ~: nullkey\n  '2': strkey\n";
        // characterized: non-string keys are kept typed; the null key is `null`.
        // A quoted '2' stays a quoted string key and is distinct from an int key.
        // characterized (serde-saphyr): double quotes.
        assert_eq!(
            top_block(doc, "s"),
            "1: one\ntrue: tkey\n2.5: fkey\nnull: nullkey\n\"2\": strkey\n"
        );
    }

    #[test]
    fn extract_complex_keys() {
        let doc = "s:\n  ? [a, b]\n  : complexkey\n";
        assert_eq!(top_block(doc, "s"), "? - a\n  - b\n: complexkey\n");
    }

    #[test]
    fn extract_drops_tags_and_keeps_timestamps_as_strings() {
        let doc = "s:\n  tagged: !custom foo\n  date: 2024-01-02\n  ts: 2024-01-02T03:04:05Z\n  reset: !reset []\n";
        // characterized (serde-saphyr): the document model holds no tag, so a
        // custom tag (compose's `!reset` included) is dropped from the
        // extracted block; timestamps are strings, quoted on the way out.
        assert_eq!(
            top_block(doc, "s"),
            "tagged: foo\ndate: \"2024-01-02\"\nts: \"2024-01-02T03:04:05Z\"\nreset: []\n"
        );
    }

    #[test]
    fn extract_expands_aliases_and_does_not_apply_merge_keys() {
        let doc = "s:\n  a1: &anc\n    k: v\n  a2: *anc\n  m:\n    <<: *anc\n    k2: v2\n";
        // characterized: an alias is written out in full; a `<<` merge key is
        // NOT applied by extraction (unlike ServiceGraph::parse): it stays a key
        // holding the expanded anchor.
        // characterized (serde-saphyr): the key is written quoted, `"<<"`,
        // which a reader takes as the ordinary key it is here.
        assert_eq!(
            top_block(doc, "s"),
            "a1:\n  k: v\na2:\n  k: v\nm:\n  \"<<\":\n    k: v\n  k2: v2\n"
        );
    }

    #[test]
    fn extract_nested_sections_snapshot() {
        let doc = "networks:\n  front:\n    driver: bridge\n    ipam:\n      config:\n        - subnet: 10.0.0.0/24\nvolumes:\n  data:\n    driver: local\n    labels:\n      a: '1'\n  plain:\n";
        assert_eq!(
            extract(doc, &ComposeTarget::Network("front".into()))
                .unwrap()
                .0,
            "driver: bridge\nipam:\n  config:\n  - subnet: 10.0.0.0/24\n"
        );
        assert_eq!(
            extract(doc, &ComposeTarget::Volume("data".into()))
                .unwrap()
                .0,
            // characterized (serde-saphyr): double quotes.
            "driver: local\nlabels:\n  a: \"1\"\n"
        );
        assert_eq!(
            extract(doc, &ComposeTarget::Volume("plain".into()))
                .unwrap()
                .0,
            "null\n"
        );
    }

    #[test]
    fn extract_labels_and_errors() {
        let doc = "services:\n  web:\n    image: x\n";
        let (_, label) = extract(doc, &ComposeTarget::ServiceBlock("web".into())).unwrap();
        assert_eq!(label.as_deref(), Some("service:web"));
        let err = extract(doc, &ComposeTarget::ServiceBlock("nope".into())).unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
        let err = extract(doc, &ComposeTarget::Network("n".into())).unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
        let err = extract(doc, &ComposeTarget::Block("nope".into())).unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
        // Unparsable YAML is a Config error.
        // characterized (serde-saphyr): `: : :` parses (nested empty-key
        // mappings), so an unclosed flow sequence stands in for unparsable.
        let err = extract("a: [\n", &ComposeTarget::Block("a".into())).unwrap_err();
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
    }

    #[test]
    fn extract_from_a_non_mapping_document() {
        // characterized: indexing a scalar or list root by key finds nothing, so
        // the section is reported as not found rather than a parse error.
        for doc in ["just a string\n", "- a\n- b\n", ""] {
            let err = extract(doc, &ComposeTarget::Block("a".into())).unwrap_err();
            assert!(matches!(err, HlError::NotFound { .. }), "{doc:?}: {err:?}");
        }
    }

    #[test]
    fn extract_refuses_a_multi_document_stream() {
        // characterized: a second document is a parse error (Config), not
        // silently ignored.
        let err = extract("a: 1\n---\nb: 2\n", &ComposeTarget::Block("a".into())).unwrap_err();
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
    }

    #[test]
    fn extract_refuses_an_integer_that_overflows() {
        // characterized: past u64/i64 the value cannot be held at all.
        let err = extract(
            "s:\n  big: 18446744073709551616\n",
            &ComposeTarget::Block("s".into()),
        )
        .unwrap_err();
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
    }

    #[test]
    fn extract_refuses_a_duplicate_key() {
        let err = extract("s:\n  a: 1\n  a: 2\n", &ComposeTarget::Block("s".into())).unwrap_err();
        assert!(matches!(err, HlError::Config(_)), "{err:?}");
    }
}
