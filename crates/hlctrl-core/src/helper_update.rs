//! Updating a node's `hlctrl-priv` helper: the logic `hlctrl privileges
//! --update`, the `homelab_helper_update` tool and the server's startup
//! reconcile share.
//!
//! [`plan`] compares the version a helper reports with a target.
//! [`update_node`] runs `helper.update` and, where the node only *starts* the
//! update (NixOS: a rebuild that runs for minutes and restarts the helper),
//! polls until the helper reports the target version, the update fails, or a
//! deadline passes. A lost transport while polling is the expected shape of a
//! switch, not a failure: it is retried until the deadline.
//!
//! Nothing here holds a lock across a poll.

use std::time::Duration;

use hlctrl_priv::proto::ErrorKind;
use hlctrl_priv::proto::HelperError;
use hlctrl_priv::proto::ops::{HelperVersion, Platform, UpdateAction, UpdateState};
use hlctrl_priv::proto::version::BUILD_VERSION;
use tokio::time::Instant;

use crate::error::HlError;
use crate::priv_client::PrivClient;

/// How a helper's reported version compares with a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Plan {
    /// The helper is older than the target.
    Behind,
    /// The helper is at the target.
    Current,
    /// The helper is newer than the target.
    Ahead,
    /// The helper's version is not a strict `X.Y.Z` (a development build,
    /// say): it cannot be ordered, so nothing is planned for it.
    Unparseable,
}

/// The release an update targets: `version` when given, else this build's
/// own. The one parser of the CLI's `--version` and the tool's `version`.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when it is not a strict `X.Y.Z`.
pub fn parse_target(version: Option<&str>) -> Result<HelperVersion, HlError> {
    HelperVersion::parse(version.unwrap_or(BUILD_VERSION)).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })
}

/// Compare `helper_version`, as `meta.hello` reports it, with `target`.
pub fn plan(helper_version: &str, target: &HelperVersion) -> Plan {
    match HelperVersion::parse(helper_version) {
        Err(_) => Plan::Unparseable,
        Ok(v) => match v.cmp(target) {
            std::cmp::Ordering::Less => Plan::Behind,
            std::cmp::Ordering::Equal => Plan::Current,
            std::cmp::Ordering::Greater => Plan::Ahead,
        },
    }
}

/// Default time [`update_node`] waits for a started update to finish.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// Default time between two polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How [`update_node`] waits.
#[derive(Debug, Clone, Copy)]
pub struct UpdateOpts {
    /// Time between two polls of a started update.
    pub poll_interval: Duration,
    /// Time after which a started update that has not finished is
    /// [`NodeUpdate::Timeout`].
    pub timeout: Duration,
}

impl Default for UpdateOpts {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_POLL_INTERVAL,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// What [`update_node`] did to one node.
#[derive(Debug)]
pub enum NodeUpdate {
    /// The helper already was the requested version.
    Unchanged { version: String },
    /// The helper now is the requested version.
    Updated {
        platform: Platform,
        /// `installed` (swapped synchronously) or `started` (polled to the
        /// target).
        action: UpdateAction,
        from: String,
        to: String,
    },
    /// The update was refused or failed; the error is the helper's own
    /// (or the transport's, when the first call could not be made).
    Failed { error: HlError },
    /// A started update had not finished at the deadline.
    Timeout {
        /// The last state `helper.update_status` reported, if any answered.
        state: Option<UpdateState>,
        /// The version the helper last reported, if any answered.
        helper_version: Option<String>,
        detail: Option<String>,
    },
}

impl NodeUpdate {
    /// The update was not completed: it failed or ran out of time.
    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Failed { .. } | Self::Timeout { .. })
    }

    /// The outcome as the JSON both edges carry: `status` is `updated`,
    /// `unchanged`, `failed` (with the error's own `envelope` under `error`)
    /// or `timeout`.
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Self::Unchanged { version } => json!({ "status": "unchanged", "version": version }),
            Self::Updated {
                platform,
                action,
                from,
                to,
            } => json!({
                "status": "updated",
                "platform": platform,
                "action": action,
                "from": from,
                "to": to,
            }),
            Self::Failed { error } => {
                json!({ "status": "failed", "error": crate::error::envelope(error) })
            }
            Self::Timeout {
                state,
                helper_version,
                detail,
            } => json!({
                "status": "timeout",
                "state": state,
                "helper_version": helper_version,
                "detail": detail,
            }),
        }
    }
}

/// An error worth retrying while polling: the node or its helper is briefly
/// not there, as it is while the helper restarts.
fn transient(e: &HlError) -> bool {
    match e {
        HlError::Unreachable { .. } | HlError::Busy { .. } => true,
        HlError::Helper { error, .. } => error.kind == ErrorKind::HelperUnavailable,
        _ => false,
    }
}

/// Update `client`'s helper to `target`.
///
/// Calls `helper.update`. A result of `installed` or `unchanged` is final.
/// `started` is polled every `opts.poll_interval`: `meta.hello` (fetched
/// fresh each time) reporting `target` is [`NodeUpdate::Updated`];
/// `helper.update_status` reporting `failed` is [`NodeUpdate::Failed`] with a
/// `command_failed` (`reason: unit_state`) error carrying the status detail;
/// `idle` with the helper still not at `target` on two consecutive polls is
/// [`NodeUpdate::Failed`] with `reason: not_upgraded` (the unit finished
/// without moving the helper, as when the node's config pins another release);
/// a lost transport or a helper not listening is retried; any other error
/// fails; `opts.timeout` ends the wait as [`NodeUpdate::Timeout`].
pub async fn update_node(
    client: &PrivClient,
    target: &HelperVersion,
    opts: &UpdateOpts,
) -> NodeUpdate {
    let started = match client.update(target).await {
        Ok(r) => r,
        Err(error) => return NodeUpdate::Failed { error },
    };
    match started.action {
        UpdateAction::Unchanged => {
            return NodeUpdate::Unchanged {
                version: started.to,
            };
        }
        UpdateAction::Installed => {
            // The swap is already done; the next connection runs the new binary.
            // Replace the cached hello now so later calls are checked against it,
            // and confirm the new binary answers as the target.
            let info = match client.fresh_hello().await {
                Ok(info) => info,
                Err(error) => return NodeUpdate::Failed { error },
            };
            if info.hello.helper_version != target.as_str() {
                return NodeUpdate::Failed {
                    error: HlError::Helper {
                        node: client.node().to_string(),
                        error: Box::new(
                            HelperError::new(
                                ErrorKind::CommandFailed,
                                format!(
                                    "the helper was installed as {target} but reports {}; \
                                     roll back by hand by moving `<binary>.prev` over the \
                                     helper binary",
                                    info.hello.helper_version
                                ),
                            )
                            .with("reason", "post_install_version")
                            .with("helper_version", info.hello.helper_version.clone()),
                        ),
                    },
                };
            }
            return NodeUpdate::Updated {
                platform: started.platform,
                action: started.action,
                from: started.from,
                to: started.to,
            };
        }
        UpdateAction::Started => {}
    }

    let deadline = Instant::now() + opts.timeout;
    let mut state = None;
    let mut seen_version = None;
    let mut detail = None;
    // Consecutive polls at which the unit was idle and the helper still not at target.
    let mut idle_mismatches = 0u8;
    loop {
        if Instant::now() >= deadline {
            return NodeUpdate::Timeout {
                state,
                helper_version: seen_version,
                detail,
            };
        }
        tokio::time::sleep(opts.poll_interval.min(deadline - Instant::now())).await;

        match client.fresh_hello().await {
            Ok(info) => {
                if info.hello.helper_version == target.as_str() {
                    return NodeUpdate::Updated {
                        platform: started.platform,
                        action: started.action,
                        from: started.from,
                        to: started.to,
                    };
                }
                seen_version = Some(info.hello.helper_version.clone());
            }
            Err(e) if transient(&e) => continue,
            Err(error) => return NodeUpdate::Failed { error },
        }
        match client.update_status().await {
            Ok(s) => {
                state = Some(s.state);
                detail = s.detail.clone();
                // Reaching here means this poll's hello was not at the target.
                if s.state == UpdateState::Idle {
                    idle_mismatches += 1;
                } else {
                    idle_mismatches = 0;
                }
                if idle_mismatches >= 2 {
                    let error = HelperError::new(
                        ErrorKind::CommandFailed,
                        format!(
                            "the upgrade unit finished but the helper is still at {}; the \
                             node's config must pin {target}{}",
                            seen_version.as_deref().unwrap_or("an unknown version"),
                            s.detail
                                .as_deref()
                                .map(|d| format!(" ({d})"))
                                .unwrap_or_default()
                        ),
                    )
                    .with("reason", "not_upgraded")
                    .with(
                        "detail",
                        s.detail.map_or(serde_json::Value::Null, Into::into),
                    );
                    return NodeUpdate::Failed {
                        error: HlError::Helper {
                            node: client.node().to_string(),
                            error: Box::new(error),
                        },
                    };
                }
                if s.state == UpdateState::Failed {
                    let error = HelperError::new(
                        ErrorKind::CommandFailed,
                        format!(
                            "the node's update to {target} failed{}",
                            s.detail
                                .as_deref()
                                .map(|d| format!(": {d}"))
                                .unwrap_or_default()
                        ),
                    )
                    .with("reason", "unit_state")
                    .with(
                        "detail",
                        s.detail.map_or(serde_json::Value::Null, Into::into),
                    );
                    return NodeUpdate::Failed {
                        error: HlError::Helper {
                            node: client.node().to_string(),
                            error: Box::new(error),
                        },
                    };
                }
            }
            Err(e) if transient(&e) => {}
            Err(error) => return NodeUpdate::Failed { error },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::priv_client::testing::FakeHelper;
    use hlctrl_priv::proto::Method;
    use hlctrl_priv::proto::ops::{
        HelperUpdate, HelperUpdateResult, HelperUpdateStatus, HelperUpdateStatusResult,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn v(s: &str) -> HelperVersion {
        HelperVersion::parse(s).unwrap()
    }

    #[test]
    fn plan_orders_numerically() {
        assert_eq!(plan("0.9.0", &v("0.10.0")), Plan::Behind);
        assert_eq!(plan("0.10.0", &v("0.10.0")), Plan::Current);
        assert_eq!(plan("1.0.0", &v("0.10.9")), Plan::Ahead);
    }

    #[test]
    fn a_version_that_is_not_x_y_z_is_reported_not_ordered() {
        for s in ["", "1.2", "1.2.3-dev", "1.2.3+sha", "01.2.3", "x.y.z"] {
            assert_eq!(plan(s, &v("1.2.3")), Plan::Unparseable, "{s:?}");
        }
    }

    fn quick() -> UpdateOpts {
        UpdateOpts {
            poll_interval: Duration::from_millis(10),
            timeout: Duration::from_secs(5),
        }
    }

    fn result(platform: Platform, action: UpdateAction) -> HelperUpdateResult {
        HelperUpdateResult {
            platform,
            action,
            from: "0.1.0".into(),
            to: "0.2.0".into(),
        }
    }

    fn status(state: UpdateState, detail: Option<&str>) -> HelperUpdateStatusResult {
        HelperUpdateStatusResult {
            platform: Platform::Nixos,
            state,
            installed_version: "0.1.0".into(),
            detail: detail.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn a_debian_install_is_final_without_polling() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.2.0");
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Debian, UpdateAction::Installed)));
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(
            matches!(
                out,
                NodeUpdate::Updated {
                    action: UpdateAction::Installed,
                    ..
                }
            ),
            "{out:?}"
        );
        assert!(fake.calls_of(Method::HelperUpdateStatus).is_empty());
    }

    #[tokio::test]
    async fn an_unchanged_helper_is_unchanged() {
        let fake = FakeHelper::new();
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Debian, UpdateAction::Unchanged)));
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(matches!(out, NodeUpdate::Unchanged { .. }), "{out:?}");
    }

    #[tokio::test]
    async fn a_refusal_is_failed_with_the_helper_error() {
        let fake = FakeHelper::new();
        fake.on::<HelperUpdate, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Unavailable, "no update section")
                    .with("feature", "update"),
            )
        });
        match update_node(&fake.client("n"), &v("0.2.0"), &quick()).await {
            NodeUpdate::Failed {
                error: HlError::Helper { error, .. },
            } => assert_eq!(error.kind, ErrorKind::Unavailable),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_started_update_is_polled_until_the_version_matches() {
        let fake = FakeHelper::new();
        fake.with_platform(Platform::Nixos);
        fake.with_helper_version("0.1.0");
        let flip = fake.clone();
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Nixos, UpdateAction::Started)));
        let polls = Arc::new(AtomicUsize::new(0));
        let n = polls.clone();
        fake.on::<HelperUpdateStatus, _>(move |_| {
            if n.fetch_add(1, Ordering::SeqCst) >= 2 {
                flip.with_helper_version("0.2.0");
            }
            Ok(status(UpdateState::Running, None))
        });
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(
            matches!(
                out,
                NodeUpdate::Updated {
                    action: UpdateAction::Started,
                    ..
                }
            ),
            "{out:?}"
        );
        assert!(polls.load(Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    async fn a_failed_unit_is_failed_with_its_detail() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Nixos, UpdateAction::Started)));
        fake.on::<HelperUpdateStatus, _>(|_| {
            Ok(status(UpdateState::Failed, Some("failed/failed/exit-code")))
        });
        match update_node(&fake.client("n"), &v("0.2.0"), &quick()).await {
            NodeUpdate::Failed {
                error: HlError::Helper { error, .. },
            } => {
                assert_eq!(error.kind, ErrorKind::CommandFailed);
                assert_eq!(error.data_str("reason"), Some("unit_state"));
                assert_eq!(error.data_str("detail"), Some("failed/failed/exit-code"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_update_that_never_finishes_times_out() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Nixos, UpdateAction::Started)));
        fake.on::<HelperUpdateStatus, _>(|_| Ok(status(UpdateState::Running, None)));
        let opts = UpdateOpts {
            poll_interval: Duration::from_millis(10),
            timeout: Duration::from_millis(150),
        };
        match update_node(&fake.client("n"), &v("0.2.0"), &opts).await {
            NodeUpdate::Timeout {
                state,
                helper_version,
                ..
            } => {
                assert_eq!(state, Some(UpdateState::Running));
                assert_eq!(helper_version.as_deref(), Some("0.1.0"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_idle_unit_that_left_the_helper_behind_is_not_upgraded() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Nixos, UpdateAction::Started)));
        let polls = Arc::new(AtomicUsize::new(0));
        let n = polls.clone();
        fake.on::<HelperUpdateStatus, _>(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
            Ok(status(UpdateState::Idle, Some("inactive/dead")))
        });
        match update_node(&fake.client("n"), &v("0.2.0"), &quick()).await {
            NodeUpdate::Failed {
                error: HlError::Helper { error, .. },
            } => {
                assert_eq!(error.kind, ErrorKind::CommandFailed);
                assert_eq!(error.data_str("reason"), Some("not_upgraded"));
                assert_eq!(error.data_str("detail"), Some("inactive/dead"));
                assert!(error.message.contains("0.1.0"), "{}", error.message);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(polls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn one_idle_poll_is_not_terminal() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        let flip = fake.clone();
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Nixos, UpdateAction::Started)));
        let polls = Arc::new(AtomicUsize::new(0));
        let n = polls.clone();
        fake.on::<HelperUpdateStatus, _>(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
            flip.with_helper_version("0.2.0");
            Ok(status(UpdateState::Idle, None))
        });
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(matches!(out, NodeUpdate::Updated { .. }), "{out:?}");
    }

    #[tokio::test]
    async fn an_install_that_reports_another_version_is_failed() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        fake.on::<HelperUpdate, _>(|_| Ok(result(Platform::Debian, UpdateAction::Installed)));
        match update_node(&fake.client("n"), &v("0.2.0"), &quick()).await {
            NodeUpdate::Failed {
                error: HlError::Helper { error, .. },
            } => {
                assert_eq!(error.data_str("reason"), Some("post_install_version"));
                assert!(error.message.contains(".prev"), "{}", error.message);
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_install_whose_hello_fails_is_failed() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.2.0");
        // The first (cached) hello is fetched before the install.
        let gone = fake.clone();
        fake.on::<HelperUpdate, _>(move |_| {
            gone.fail_connections(true);
            Ok(result(Platform::Debian, UpdateAction::Installed))
        });
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(matches!(out, NodeUpdate::Failed { .. }), "{out:?}");
    }
}
