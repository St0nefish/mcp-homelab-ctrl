//! `hlctrl privileges --check`: ask each node's helper who it is.
//!
//! Every privileged operation on a node is a call to its `hlctrl-priv`
//! helper, so "is this node set up for hlctrl" reduces to "does the helper
//! answer, and does it agree with this client". The check is one `meta.hello`
//! per node (through a relay session as the `hlctrl` user) and reports what
//! the helper says about itself: its version, the protocol range it speaks, how
//! many ops it serves and the digest of the policy it enforces.
//!
//! A version or protocol difference between this client and a helper is a
//! warning, never a failure: the client still talks to it. A node that cannot
//! be reached (`unreachable`) or that has no helper listening
//! (`helper_unavailable`) fails the check.

use hlctrl_core::HlError;
use hlctrl_core::error::envelope;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::priv_client::HelloInfo;
use hlctrl_core::ssh::SshRunner;
use serde_json::{Value, json};
use std::sync::Arc;

/// What one node answered.
#[derive(Debug)]
pub struct NodeReport {
    pub node: String,
    pub host: String,
    pub result: Result<Arc<HelloInfo>, HlError>,
}

impl NodeReport {
    /// The check passed for this node: its helper answered.
    pub fn answered(&self) -> bool {
        self.result.is_ok()
    }

    /// The version and protocol differences between this client and the
    /// node's helper, as display text.
    pub fn warnings(&self) -> Vec<String> {
        match &self.result {
            Ok(info) => info.skew.iter().map(ToString::to_string).collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// `meta.hello` on `node`, or on every enabled node when `node` is `None`.
///
/// # Errors
///
/// [`HlError::UnknownNode`] when `node` is not an enabled inventory entry.
/// A node that does not answer is not an error here: it is a report whose
/// `result` is `Err`.
pub async fn check_nodes(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: Option<&str>,
) -> Result<Vec<NodeReport>, HlError> {
    let targets: Vec<(String, String)> = match node {
        Some(name) => {
            let entry =
                inv.get(name)
                    .filter(|e| e.enabled)
                    .ok_or_else(|| HlError::UnknownNode {
                        node: name.to_string(),
                    })?;
            vec![(name.to_string(), entry.ssh_host.clone())]
        }
        None => inv
            .enabled_nodes()
            .map(|(name, e)| (name.to_string(), e.ssh_host.clone()))
            .collect(),
    };
    let probes = targets.into_iter().map(|(node, host)| async move {
        let result = runner.priv_client(&host, user).hello().await;
        NodeReport { node, host, result }
    });
    Ok(futures::future::join_all(probes).await)
}

/// The JSON shape of a [`check_nodes`] result.
///
/// A node that did not answer carries its error's own `error` code
/// (`unreachable`, `helper_unavailable`, ...) and message.
pub fn privileges_json(user: &str, reports: &[NodeReport]) -> Value {
    let nodes: Vec<Value> = reports
        .iter()
        .map(|r| match &r.result {
            Ok(info) => json!({
                "node": r.node,
                "host": r.host,
                "status": "ok",
                "helper_version": info.hello.helper_version,
                "protocol": { "min": info.hello.protocol.min, "max": info.hello.protocol.max },
                "ops": info.hello.ops.len(),
                "policy_digest": info.hello.policy_digest,
                "warnings": r.warnings(),
            }),
            Err(e) => {
                let body = envelope(e);
                json!({
                    "node": r.node,
                    "host": r.host,
                    "status": body["error"],
                    "message": body["message"],
                })
            }
        })
        .collect();
    json!({ "user": user, "nodes": nodes })
}

/// One line per node, then one `warning:` line per client/helper difference.
pub fn render_table(reports: &[NodeReport]) -> String {
    let mut out = String::new();
    for r in reports {
        match &r.result {
            Ok(info) => {
                out.push_str(&format!(
                    "{} ({}): helper {}, protocol {}-{}, {} ops, policy {}\n",
                    r.node,
                    r.host,
                    info.hello.helper_version,
                    info.hello.protocol.min,
                    info.hello.protocol.max,
                    info.hello.ops.len(),
                    info.hello.policy_digest,
                ));
                for w in r.warnings() {
                    out.push_str(&format!("  warning: {w}\n"));
                }
            }
            Err(e) => {
                let body = envelope(e);
                out.push_str(&format!(
                    "{} ({}): {}: {}\n",
                    r.node,
                    r.host,
                    body["error"].as_str().unwrap_or("error"),
                    body["message"].as_str().unwrap_or_default(),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::SshError;
    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_core::priv_client::{HelloCell, PolicyCell, PrivClient, PrivTransport};

    fn inventory() -> Inventory {
        Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    enabled: true\n  \
             off:\n    ssh_host: off-host\n    ssh_user: admin\n    enabled: false\n",
        )
        .expect("inventory parses")
    }

    #[tokio::test]
    async fn an_answering_helper_is_reported_with_its_hello() {
        let reports = check_nodes(&FakeHelper::new(), &inventory(), "admin", None)
            .await
            .expect("check runs");
        assert_eq!(reports.len(), 1, "the disabled node is not checked");
        assert!(reports[0].answered());

        let value = privileges_json("admin", &reports);
        assert_eq!(value["nodes"][0]["status"], "ok");
        assert_eq!(value["nodes"][0]["node"], "charlie");
        assert!(value["nodes"][0]["ops"].as_u64().unwrap() > 0);
        assert!(
            value["nodes"][0]["policy_digest"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );

        let table = render_table(&reports);
        assert!(table.starts_with("charlie (charlie-host): helper "), "{table}");
        assert!(table.contains(" ops, policy sha256:"), "{table}");
    }

    #[tokio::test]
    async fn an_unknown_or_disabled_node_is_an_error_before_any_call() {
        for name in ["nope", "off"] {
            let err = check_nodes(&FakeHelper::new(), &inventory(), "admin", Some(name))
                .await
                .expect_err("not an enabled node");
            assert!(matches!(err, HlError::UnknownNode { .. }), "{name}: {err}");
        }
    }

    struct DownTransport(String);

    #[async_trait::async_trait]
    impl PrivTransport for DownTransport {
        async fn connect(&self) -> Result<hlctrl_core::priv_client::HelperConn, HlError> {
            Err(SshError::connection(&self.0, "connection refused").into())
        }

        async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
            Ok(Arc::new(HelloCell::new()))
        }

        async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
            Ok(Arc::new(PolicyCell::new()))
        }
    }

    struct DownNodes;

    #[async_trait::async_trait]
    impl SshRunner for DownNodes {
        async fn run_remote(
            &self,
            host: &str,
            _user: &str,
            _command: &hlctrl_core::remote_cmd::RemoteCmd,
        ) -> Result<hlctrl_core::ssh::SshOutput, SshError> {
            panic!("ran a shell command on {host}");
        }

        fn priv_client(&self, host: &str, _user: &str) -> PrivClient {
            PrivClient::new(host, Arc::new(DownTransport(host.to_string())))
        }
    }

    #[tokio::test]
    async fn a_node_that_is_down_is_reported_unreachable_and_fails_the_check() {
        let reports = check_nodes(&DownNodes, &inventory(), "admin", Some("charlie"))
            .await
            .expect("check runs");
        assert!(!reports[0].answered());

        let value = privileges_json("admin", &reports);
        assert_eq!(value["nodes"][0]["status"], "unreachable");

        let table = render_table(&reports);
        assert!(
            table.starts_with("charlie (charlie-host): unreachable: "),
            "{table}"
        );
    }
}
