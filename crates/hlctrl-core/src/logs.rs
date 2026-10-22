//! logs — tail a service's container logs through the node's helper.
//!
//! Resolves the service to a single node+container via [`crate::discovery`]
//! ([`resolve_logs_container`]), then calls the helper op `docker.logs`
//! (§11.9 of `docs/decisions/node-privileged-helper.md`), which streams the
//! container's stdout and stderr back as streams 1 and 2 ([`logs_of`]). The
//! two steps are separate so a caller can authorize the resolved container
//! before its logs are read; [`logs`] runs both.

use hlctrl_priv::proto::docker_ops::{ContainerRef, DockerLogs, LogTail, LogsParams, Since};

use crate::config::Config;
use crate::discovery::{NameMatch, resolve_container, which_with};
use crate::error::{HlError, Result};
use crate::inventory::Inventory;
use crate::ssh::SshRunner;
use crate::stream_lines::LineSink;
use crate::types::{LogsResult, ServiceMatch};

// ---------------------------------------------------------------------------
// logs
// ---------------------------------------------------------------------------

/// Tail a service's container logs.
///
/// # Arguments
///
/// * `runner`  – the route to each node's helper.
/// * `inv`     – Node inventory.
/// * `cfg`     – Runtime configuration (connection user, tail cap, …).
/// * `service` – Service name to look up via `which`.
/// * `node`    – Optional node constraint; `None` searches all enabled nodes.
/// * `tail`    – Number of log lines to fetch (capped at `cfg.log_tail_max`).
/// * `since`   – Optional: a Go duration such as 10m, 1h30m or 1.5h (units ns, us, ms, s, m, h; no days), a unix timestamp, or YYYY-MM-DD[THH[:MM[:SS[.frac]]]][Z|±HH:MM] (`Since`).
///
/// Both of the container's streams are returned, as `docker logs … 2>&1`
/// did: each line whole, in the order the helper read it. A line split across
/// chunks, or interleaved with the other stream, is never spliced.
///
/// # Errors
///
/// Returns `Err` when:
/// - `which` fails or the target is not found / ambiguous.
/// - The resolved node is missing from the inventory (`NotFound`).
/// - `since` is outside that grammar (`InvalidInput`).
/// - The helper call fails (its error, or `Unreachable`).
pub async fn logs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    tail: u32,
    since: Option<&str>,
) -> Result<LogsResult> {
    // Validate the caller's values before any node is asked.
    let query = LogsQuery::parse(cfg, tail, since)?;
    let m = resolve_logs_container(runner, inv, cfg, service, node, NameMatch::Fuzzy).await?;
    logs_of(runner, inv, cfg, m, query).await
}

/// The caller's `tail` and `since`, validated: what [`logs_of`] asks for.
#[derive(Debug, Clone)]
pub struct LogsQuery {
    tail: LogTail,
    since: Option<Since>,
}

impl LogsQuery {
    /// `since` in the helper's grammar; `tail` capped at `cfg.log_tail_max`
    /// (and at the helper's own bound).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a `since` outside that grammar.
    pub fn parse(cfg: &Config, tail: u32, since: Option<&str>) -> Result<Self> {
        let since = since
            .map(Since::parse)
            .transpose()
            .map_err(|e| HlError::InvalidInput {
                message: e.to_string(),
            })?;
        let tail = LogTail::parse(tail.clamp(1, cfg.log_tail_max.max(1))).map_err(|e| {
            HlError::InvalidInput {
                message: e.to_string(),
            }
        })?;
        Ok(Self { tail, since })
    }
}

/// Resolve `service` to the one container whose logs [`logs_of`] reads (and
/// which `inspect::inspect_of` reads).
///
/// Logs are per container, not per project, so a multi-service project must
/// not collapse to an arbitrary member — [`resolve_container`] prefers the
/// service sharing the queried name and otherwise reports the choice as
/// ambiguous. Read-only: only `docker.ps` is asked.
pub async fn resolve_logs_container(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    mode: NameMatch,
) -> Result<ServiceMatch> {
    let w = which_with(runner, inv, cfg, service, node, mode).await?;
    resolve_container(w.matches, node, service)
}

/// Read the logs of the container `m` (from [`resolve_logs_container`]).
pub async fn logs_of(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    m: ServiceMatch,
    query: LogsQuery,
) -> Result<LogsResult> {
    let entry = inv.get(&m.node).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("node '{}' not found in inventory", m.node),
    })?;
    let container = ContainerRef::parse(&m.container).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;

    let params = LogsParams {
        container,
        tail: query.tail,
        since: query.since,
        follow: false,
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut sink = LineSink::new(tx);
    runner
        .priv_client(&entry.ssh_host, &cfg.deploy_user)
        .call_streaming::<DockerLogs>(&params, None, &mut sink)
        .await?;
    sink.finish();
    drop(sink);
    let mut lines = Vec::new();
    while let Ok(l) = rx.try_recv() {
        lines.push(l.line);
    }

    Ok(LogsResult {
        service: m.service,
        node: m.node,
        lines,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Inventory;
    use crate::priv_client::testing::FakeHelper;
    use crate::test_nodes::Nodes;
    use hlctrl_priv::proto::docker_ops::{ContainerRow, DockerPs, PsFilter};
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT};

    const INV_ONE_NODE: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        zfs: false
        enabled: true
"#;

    const INV_TWO_NODES: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        zfs: false
        enabled: true
    nodeB:
        ssh_host: nodeb.host
        ssh_user: bob
        docker_root: /srv/docker
        zfs: false
        enabled: true
"#;

    fn inv(yaml: &str) -> Inventory {
        Inventory::from_str(yaml).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_state_root("/data/homelab-state")
    }

    fn row(name: &str, project: &str, service: &str) -> ContainerRow {
        ContainerRow {
            id: "0".repeat(64),
            name: name.to_string(),
            state: "running".into(),
            status: "Up 1 day".into(),
            image: "img:latest".into(),
            project: Some(project.into()),
            service: Some(service.into()),
            working_dir: Some(format!("/data/docker/{project}")),
            config_files: None,
            ports: vec![],
        }
    }

    /// A helper listing `rows` for the project filter `project`, and
    /// answering `docker.logs` with `chunks` on streams 1/2.
    fn helper(
        project: &'static str,
        rows: Vec<ContainerRow>,
        chunks: Vec<(u8, &'static [u8])>,
    ) -> FakeHelper {
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(move |p| {
            Ok(match &p.filter {
                PsFilter::Project(n) if n.as_str() == project => rows.clone(),
                _ => vec![],
            })
        });
        h.on_ctx::<DockerLogs, _>(move |ctx, _p| {
            for (s, b) in &chunks {
                ctx.write_output(*s, b)?;
            }
            Ok(Default::default())
        });
        h
    }

    #[tokio::test]
    async fn returns_both_streams_as_whole_lines() {
        let h = helper(
            "jellyfin",
            vec![row("jellyfin", "jellyfin", "jellyfin")],
            vec![
                (
                    STREAM_OUT,
                    b"2026-06-06T00:00:01Z line one\n2026-06-06T00:00:02Z li",
                ),
                (STREAM_ERR, b"an error\n"),
                (STREAM_OUT, b"ne two\nline three"),
            ],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let result = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "jellyfin",
            None,
            100,
            None,
        )
        .await
        .expect("logs must succeed");

        assert_eq!(result.service, "jellyfin");
        assert_eq!(result.node, "nodeA");
        assert_eq!(
            result.lines,
            [
                "2026-06-06T00:00:01Z line one",
                "an error",
                "2026-06-06T00:00:02Z line two",
                "line three"
            ]
        );
        let call = &h.calls_of(Method::DockerLogs)[0];
        assert_eq!(call.params["container"], "jellyfin");
        assert_eq!(call.params["tail"], 100);
        assert_eq!(call.params["follow"], false);
        assert!(call.params.get("since").is_none());
    }

    #[tokio::test]
    async fn tail_capped_at_log_tail_max() {
        let h = helper("svc", vec![row("svc", "svc", "svc")], vec![]);
        let runner = Nodes::new().up("nodea.host", h.clone());
        let cfg = test_cfg();
        assert_eq!(cfg.log_tail_max, 500);
        logs(&runner, &inv(INV_ONE_NODE), &cfg, "svc", None, 10_000, None)
            .await
            .unwrap();
        assert_eq!(h.calls_of(Method::DockerLogs)[0].params["tail"], 500);
    }

    #[tokio::test]
    async fn since_is_passed_through() {
        let h = helper(
            "traefik",
            vec![row("traefik", "traefik", "traefik")],
            vec![],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "traefik",
            None,
            100,
            Some("10m"),
        )
        .await
        .unwrap();
        assert_eq!(h.calls_of(Method::DockerLogs)[0].params["since"], "10m");
    }

    /// `since` was passed to `docker logs` unvalidated; now a value that is
    /// neither an age nor a timestamp is refused before any node is asked.
    #[tokio::test]
    async fn an_invalid_since_is_refused_before_any_call() {
        let h = helper(
            "traefik",
            vec![row("traefik", "traefik", "traefik")],
            vec![],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let err = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "traefik",
            None,
            100,
            Some("10m;x"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(h.calls().is_empty());
    }

    /// The grammar is the helper's (`Since`): Go durations, unix timestamps
    /// and dates are sent; a day unit is refused before any node is asked.
    #[tokio::test]
    async fn since_follows_the_helpers_grammar() {
        for (since, ok) in [
            ("1h30m", true),
            ("1.5h", true),
            ("1700000000", true),
            ("2026-10-06", true),
            ("2026-10-06T12:00:00Z", true),
            ("7d", false),
            ("-10m", false),
        ] {
            let h = helper(
                "traefik",
                vec![row("traefik", "traefik", "traefik")],
                vec![],
            );
            let runner = Nodes::new().up("nodea.host", h.clone());
            let r = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                "traefik",
                None,
                100,
                Some(since),
            )
            .await;
            if ok {
                assert!(r.is_ok(), "{since}: {r:?}");
            } else {
                assert!(
                    matches!(r, Err(HlError::InvalidInput { .. })),
                    "{since}: {r:?}"
                );
                assert!(h.calls_of(Method::DockerLogs).is_empty(), "{since}");
            }
        }
    }

    #[tokio::test]
    async fn ambiguous_service_returns_err() {
        let mk = || helper("myapp", vec![row("myapp", "myapp", "myapp")], vec![]);
        let runner = Nodes::new().up("nodea.host", mk()).up("nodeb.host", mk());
        let result = logs(
            &runner,
            &inv(INV_TWO_NODES),
            &test_cfg(),
            "myapp",
            None,
            100,
            None,
        )
        .await;
        assert!(
            matches!(result, Err(HlError::Ambiguous { .. })),
            "{result:?}"
        );
    }

    /// A multi-service project picks the container whose service name
    /// matches the query, not an arbitrary one.
    #[tokio::test]
    async fn multi_service_project_picks_matching_service() {
        let h = helper(
            "myapp",
            vec![
                row("myapp", "myapp", "myapp"),
                row("myapp-worker", "myapp", "worker"),
            ],
            vec![(STREAM_OUT, b"a log line\n")],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let result = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "myapp",
            None,
            100,
            None,
        )
        .await
        .unwrap();
        assert_eq!(result.service, "myapp");
        assert_eq!(
            h.calls_of(Method::DockerLogs)[0].params["container"],
            "myapp"
        );
    }

    /// Resolution asks only `docker.ps`; the logs are read by the second step
    /// alone, so a caller can refuse the resolved container in between.
    #[tokio::test]
    async fn resolution_reads_no_logs() {
        let h = helper(
            "jellyfin",
            vec![row("jellyfin", "jellyfin", "jellyfin")],
            vec![(STREAM_OUT, b"x\n")],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let (inv, cfg) = (inv(INV_ONE_NODE), test_cfg());
        let query = LogsQuery::parse(&cfg, 10, None).unwrap();
        let m = resolve_logs_container(&runner, &inv, &cfg, "jellyfin", None, NameMatch::Exact)
            .await
            .unwrap();
        assert_eq!(
            (m.node.as_str(), m.container.as_str()),
            ("nodeA", "jellyfin")
        );
        assert!(h.calls_of(Method::DockerLogs).is_empty());
        let out = logs_of(&runner, &inv, &cfg, m, query).await.unwrap();
        assert_eq!(out.lines, ["x"]);
        assert_eq!(h.calls_of(Method::DockerLogs).len(), 1);
    }

    #[tokio::test]
    async fn an_unreachable_node_is_unreachable() {
        let runner = Nodes::new().down("nodea.host", "refused", "cause");
        let err = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "svc",
            None,
            10,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
    }
}
