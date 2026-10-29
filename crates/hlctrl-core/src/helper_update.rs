//! Updating a node's `hlctrl-priv` helper: the logic `hlctrl privileges
//! --update`, the `homelab_helper_update` tool and the server's startup
//! reconcile share.
//!
//! [`plan`] compares the version a helper reports with a target.
//! [`update_node`] plans first (only a helper behind the target is sent
//! `helper.update`), then runs `helper.update` and, where the node only
//! *starts* the update (NixOS: a rebuild that runs for minutes and restarts
//! the helper), polls until the helper reports the target version and the
//! upgrade unit has finished, the update fails, or a deadline passes. A lost
//! transport while polling is the expected shape of a switch, not a failure:
//! it is retried until the deadline.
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
    /// The helper is newer than the requested version: nothing was sent (a
    /// downgrade is installed by hand).
    Ahead { version: String },
    /// The helper's version is not a strict `X.Y.Z` (a development build):
    /// it cannot be ordered against the target, so nothing was sent.
    Unparseable { version: String },
    /// The helper now is the requested version.
    Updated {
        platform: Platform,
        /// `installed` (swapped synchronously) or `started` (polled to the
        /// target).
        action: UpdateAction,
        from: String,
        to: String,
    },
    /// The node changed but the update did not end clean: the binary was
    /// swapped and the new helper did not answer as the target (`installed`),
    /// or the helper reached the target and the upgrade unit then ended
    /// `failed` or could not be read (`started`). `error` says which.
    Unverified {
        platform: Platform,
        action: UpdateAction,
        from: String,
        to: String,
        error: HlError,
    },
    /// The update was refused or failed and the helper was not replaced; the
    /// error is the helper's own (or the transport's, when the node could
    /// not be asked).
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

/// How to undo a [`NodeUpdate::Unverified`] change made by `action`.
fn rollback_hint(action: UpdateAction) -> &'static str {
    match action {
        UpdateAction::Started => {
            "activate the node's previous NixOS generation (nixos-rebuild switch --rollback)"
        }
        UpdateAction::Installed | UpdateAction::Unchanged => {
            "move `<binary>.prev` (the previous helper, kept beside it) over the helper binary"
        }
    }
}

impl NodeUpdate {
    /// The update was not completed: it failed, ran out of time, left the
    /// node changed but unverified, or could not be planned.
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Failed { .. }
                | Self::Timeout { .. }
                | Self::Unverified { .. }
                | Self::Unparseable { .. }
        )
    }

    /// The changelog subject of an outcome that changed the node, or may
    /// have: `updated`, `unverified`, and `timeout` (a started upgrade may
    /// still land). `None` for one that left the node as it was. Both edges
    /// log under area `helper`, op `update`.
    pub fn changelog_subject(&self, target: &HelperVersion) -> Option<String> {
        match self {
            Self::Updated { from, to, .. } => Some(format!("hlctrl-priv {from} -> {to}")),
            Self::Unverified { from, to, .. } => {
                Some(format!("hlctrl-priv {from} -> {to} (unverified)"))
            }
            Self::Timeout { .. } => Some(format!("hlctrl-priv -> {target} started (timeout)")),
            Self::Unchanged { .. }
            | Self::Ahead { .. }
            | Self::Unparseable { .. }
            | Self::Failed { .. } => None,
        }
    }

    /// The outcome as the JSON both edges carry: `status` is `updated`,
    /// `unchanged`, `ahead` or `unparseable_version` (the last three with the
    /// helper's `version`), `unverified` (with the error's own `envelope`
    /// under `error` and a `rollback` hint), `failed` (with the error's
    /// `envelope` under `error`) or `timeout`.
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Self::Unchanged { version } => json!({ "status": "unchanged", "version": version }),
            Self::Ahead { version } => json!({ "status": "ahead", "version": version }),
            Self::Unparseable { version } => {
                json!({ "status": "unparseable_version", "version": version })
            }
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
            Self::Unverified {
                platform,
                action,
                from,
                to,
                error,
            } => json!({
                "status": "unverified",
                "platform": platform,
                "action": action,
                "from": from,
                "to": to,
                "error": crate::error::envelope(error),
                "rollback": rollback_hint(*action),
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

/// A `command_failed` error about `client`'s node raised by this client:
/// `reason`, and the upgrade unit's `detail`.
fn unit_error(
    client: &PrivClient,
    message: String,
    reason: &str,
    detail: Option<String>,
) -> HlError {
    HlError::Helper {
        node: client.node().to_string(),
        error: Box::new(
            HelperError::new(ErrorKind::CommandFailed, message)
                .with("reason", reason)
                .with("detail", detail.map_or(serde_json::Value::Null, Into::into)),
        ),
    }
}

/// `{sep}{detail}`, or nothing.
fn suffix(sep: &str, detail: Option<&str>) -> String {
    detail.map(|d| format!("{sep}{d}")).unwrap_or_default()
}

/// Update `client`'s helper to `target`.
///
/// First fetches `meta.hello` fresh and plans ([`plan`]): a helper at the
/// target is [`NodeUpdate::Unchanged`], a newer one [`NodeUpdate::Ahead`],
/// one whose version is not `X.Y.Z` [`NodeUpdate::Unparseable`]; none of
/// them is sent `helper.update`. A helper behind the target is.
///
/// A result of `unchanged` is final. `installed` is confirmed with a fresh
/// `meta.hello`: the target is [`NodeUpdate::Updated`]; a hello that fails,
/// or that reports another version (`command_failed`, reason
/// `post_install_version`), is [`NodeUpdate::Unverified`], since the binary
/// is already swapped. `started` is polled every `opts.poll_interval`:
///
/// - while the helper (`meta.hello`, fetched fresh) is not at `target`,
///   `helper.update_status` reporting `failed` is [`NodeUpdate::Failed`]
///   with a `command_failed` (`reason: unit_state`) error carrying the status
///   detail, and `idle` on two consecutive polls is [`NodeUpdate::Failed`]
///   with `reason: not_upgraded` (the unit finished without moving the
///   helper, as when the node's config pins another release);
/// - once the helper reports `target`, only `helper.update_status` is
///   polled, until the unit is no longer `running`: `idle` is
///   [`NodeUpdate::Updated`]; `failed` is [`NodeUpdate::Unverified`]
///   (`reason: unit_state`), as is any other error of that call.
///
/// A lost transport or a helper not listening is retried; any other error
/// fails; `opts.timeout` ends the wait as [`NodeUpdate::Timeout`].
pub async fn update_node(
    client: &PrivClient,
    target: &HelperVersion,
    opts: &UpdateOpts,
) -> NodeUpdate {
    let version = match client.fresh_hello().await {
        Ok(info) => info.hello.helper_version.clone(),
        Err(error) => return NodeUpdate::Failed { error },
    };
    match plan(&version, target) {
        Plan::Current => return NodeUpdate::Unchanged { version },
        Plan::Ahead => return NodeUpdate::Ahead { version },
        Plan::Unparseable => return NodeUpdate::Unparseable { version },
        Plan::Behind => {}
    }
    let started = match client.update(target).await {
        Ok(r) => r,
        Err(error) => return NodeUpdate::Failed { error },
    };
    let updated = || NodeUpdate::Updated {
        platform: started.platform,
        action: started.action,
        from: started.from.clone(),
        to: started.to.clone(),
    };
    let unverified = |error: HlError| NodeUpdate::Unverified {
        platform: started.platform,
        action: started.action,
        from: started.from.clone(),
        to: started.to.clone(),
        error,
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
            return match client.fresh_hello().await {
                Err(error) => unverified(error),
                Ok(info) if info.hello.helper_version != target.as_str() => {
                    let found = info.hello.helper_version.clone();
                    unverified(HlError::Helper {
                        node: client.node().to_string(),
                        error: Box::new(
                            HelperError::new(
                                ErrorKind::CommandFailed,
                                format!("the helper was installed as {target} but reports {found}"),
                            )
                            .with("reason", "post_install_version")
                            .with("helper_version", found),
                        ),
                    })
                }
                Ok(_) => updated(),
            };
        }
        UpdateAction::Started => {}
    }

    let deadline = Instant::now() + opts.timeout;
    let mut state = None;
    let mut seen_version = None;
    let mut detail = None;
    // The helper has reported the target: what is left is the unit's end.
    let mut at_target = false;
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

        if !at_target {
            match client.fresh_hello().await {
                Ok(info) => {
                    at_target = info.hello.helper_version == target.as_str();
                    seen_version = Some(info.hello.helper_version.clone());
                }
                Err(e) if transient(&e) => continue,
                Err(error) => return NodeUpdate::Failed { error },
            }
        }
        let s = match client.update_status().await {
            Ok(s) => s,
            Err(e) if transient(&e) => continue,
            Err(error) if at_target => return unverified(error),
            Err(error) => return NodeUpdate::Failed { error },
        };
        state = Some(s.state);
        detail = s.detail.clone();
        if at_target {
            match s.state {
                UpdateState::Running => continue,
                UpdateState::Idle => return updated(),
                UpdateState::Failed => {
                    return unverified(unit_error(
                        client,
                        format!(
                            "the helper reports {target} but the node's upgrade unit failed{}",
                            suffix(": ", s.detail.as_deref())
                        ),
                        "unit_state",
                        s.detail,
                    ));
                }
            }
        }
        if s.state == UpdateState::Idle {
            idle_mismatches += 1;
        } else {
            idle_mismatches = 0;
        }
        if idle_mismatches >= 2 {
            return NodeUpdate::Failed {
                error: unit_error(
                    client,
                    format!(
                        "the upgrade unit finished but the helper is still at {}; the \
                         node's config must pin {target}{}",
                        seen_version.as_deref().unwrap_or("an unknown version"),
                        s.detail
                            .as_deref()
                            .map(|d| format!(" ({d})"))
                            .unwrap_or_default()
                    ),
                    "not_upgraded",
                    s.detail,
                ),
            };
        }
        if s.state == UpdateState::Failed {
            return NodeUpdate::Failed {
                error: unit_error(
                    client,
                    format!(
                        "the node's update to {target} failed{}",
                        suffix(": ", s.detail.as_deref())
                    ),
                    "unit_state",
                    s.detail,
                ),
            };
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

    /// A helper at 0.1.0 whose `helper.update` answers `action` on
    /// `platform` and, for `installed`, then reports `after`.
    fn behind(platform: Platform, action: UpdateAction, after: &'static str) -> FakeHelper {
        let fake = FakeHelper::new();
        fake.with_platform(platform);
        fake.with_helper_version("0.1.0");
        let flip = fake.clone();
        fake.on::<HelperUpdate, _>(move |_| {
            if action == UpdateAction::Installed {
                flip.with_helper_version(after);
            }
            Ok(result(platform, action))
        });
        fake
    }

    #[tokio::test]
    async fn a_debian_install_is_final_without_polling() {
        let fake = behind(Platform::Debian, UpdateAction::Installed, "0.2.0");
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
        assert!(!out.is_failure());
        assert_eq!(
            out.changelog_subject(&v("0.2.0")).as_deref(),
            Some("hlctrl-priv 0.1.0 -> 0.2.0")
        );
        assert!(fake.calls_of(Method::HelperUpdateStatus).is_empty());
    }

    #[tokio::test]
    async fn an_unchanged_helper_is_unchanged() {
        let fake = behind(Platform::Debian, UpdateAction::Unchanged, "0.1.0");
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(matches!(out, NodeUpdate::Unchanged { .. }), "{out:?}");
        assert!(out.changelog_subject(&v("0.2.0")).is_none());
    }

    #[tokio::test]
    async fn a_helper_at_past_or_off_the_target_is_not_sent_the_update() {
        for (version, status) in [
            ("0.2.0", "unchanged"),
            ("0.3.0", "ahead"),
            ("0.2.0-dev.1", "unparseable_version"),
        ] {
            let fake = FakeHelper::new();
            fake.with_helper_version(version);
            fake.on::<HelperUpdate, _>(|_| panic!("a helper not behind must not be sent it"));
            let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
            let body = out.to_json();
            assert_eq!(body["status"], status, "{version}: {body}");
            assert_eq!(body["version"], version);
            assert_eq!(
                out.is_failure(),
                status == "unparseable_version",
                "{version}"
            );
            assert!(out.changelog_subject(&v("0.2.0")).is_none());
            assert!(fake.calls_of(Method::HelperUpdate).is_empty());
        }
    }

    #[tokio::test]
    async fn a_node_that_cannot_be_asked_is_failed_with_the_transport_error() {
        let fake = FakeHelper::new();
        fake.fail_connections(true);
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(
            matches!(
                out,
                NodeUpdate::Failed {
                    error: HlError::Io(_)
                }
            ),
            "{out:?}"
        );
    }

    #[tokio::test]
    async fn a_refusal_is_failed_with_the_helper_error() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        fake.on::<HelperUpdate, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Unavailable, "no update section")
                    .with("feature", "update"),
            )
        });
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(out.changelog_subject(&v("0.2.0")).is_none());
        match out {
            NodeUpdate::Failed {
                error: HlError::Helper { error, .. },
            } => assert_eq!(error.kind, ErrorKind::Unavailable),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_started_update_is_polled_until_the_version_matches_and_the_unit_ends() {
        let fake = behind(Platform::Nixos, UpdateAction::Started, "0.1.0");
        let flip = fake.clone();
        let polls = Arc::new(AtomicUsize::new(0));
        let n = polls.clone();
        fake.on::<HelperUpdateStatus, _>(move |_| {
            let i = n.fetch_add(1, Ordering::SeqCst);
            if i >= 2 {
                flip.with_helper_version("0.2.0");
            }
            // The unit keeps running for two polls after the helper switched.
            Ok(status(
                if i >= 4 {
                    UpdateState::Idle
                } else {
                    UpdateState::Running
                },
                None,
            ))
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
        assert_eq!(polls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn a_unit_that_fails_after_the_helper_switched_is_unverified() {
        let fake = behind(Platform::Nixos, UpdateAction::Started, "0.1.0");
        let flip = fake.clone();
        let polls = Arc::new(AtomicUsize::new(0));
        let n = polls.clone();
        fake.on::<HelperUpdateStatus, _>(move |_| {
            if n.fetch_add(1, Ordering::SeqCst) == 0 {
                flip.with_helper_version("0.2.0");
                return Ok(status(UpdateState::Running, None));
            }
            Ok(status(UpdateState::Failed, Some("failed/failed/exit-code")))
        });
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(out.is_failure());
        assert_eq!(
            out.changelog_subject(&v("0.2.0")).as_deref(),
            Some("hlctrl-priv 0.1.0 -> 0.2.0 (unverified)")
        );
        let body = out.to_json();
        assert_eq!(body["status"], "unverified", "{body}");
        assert_eq!(body["action"], "started");
        assert!(
            body["rollback"].as_str().unwrap().contains("--rollback"),
            "{body}"
        );
        match out {
            NodeUpdate::Unverified {
                error: HlError::Helper { error, .. },
                ..
            } => {
                assert_eq!(error.kind, ErrorKind::CommandFailed);
                assert_eq!(error.data_str("reason"), Some("unit_state"));
                assert_eq!(error.data_str("detail"), Some("failed/failed/exit-code"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_unit_still_running_at_the_deadline_after_the_switch_is_a_timeout() {
        let fake = behind(Platform::Nixos, UpdateAction::Started, "0.1.0");
        let flip = fake.clone();
        fake.on::<HelperUpdateStatus, _>(move |_| {
            flip.with_helper_version("0.2.0");
            Ok(status(UpdateState::Running, None))
        });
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
                assert_eq!(helper_version.as_deref(), Some("0.2.0"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_failed_unit_is_failed_with_its_detail() {
        let fake = behind(Platform::Nixos, UpdateAction::Started, "0.1.0");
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
        let fake = behind(Platform::Nixos, UpdateAction::Started, "0.1.0");
        fake.on::<HelperUpdateStatus, _>(|_| Ok(status(UpdateState::Running, None)));
        let opts = UpdateOpts {
            poll_interval: Duration::from_millis(10),
            timeout: Duration::from_millis(150),
        };
        let out = update_node(&fake.client("n"), &v("0.2.0"), &opts).await;
        assert_eq!(
            out.changelog_subject(&v("0.2.0")).as_deref(),
            Some("hlctrl-priv -> 0.2.0 started (timeout)")
        );
        match out {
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
        let fake = behind(Platform::Nixos, UpdateAction::Started, "0.1.0");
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
        let fake = behind(Platform::Nixos, UpdateAction::Started, "0.1.0");
        let flip = fake.clone();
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
    async fn an_install_that_reports_another_version_is_unverified() {
        let fake = behind(Platform::Debian, UpdateAction::Installed, "0.1.5");
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(out.is_failure());
        assert!(out.changelog_subject(&v("0.2.0")).is_some());
        let body = out.to_json();
        assert_eq!(body["status"], "unverified", "{body}");
        assert!(
            body["rollback"].as_str().unwrap().contains(".prev"),
            "{body}"
        );
        match out {
            NodeUpdate::Unverified {
                error: HlError::Helper { error, .. },
                action: UpdateAction::Installed,
                ..
            } => {
                assert_eq!(error.data_str("reason"), Some("post_install_version"));
                assert_eq!(error.data_str("helper_version"), Some("0.1.5"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_install_whose_hello_fails_is_unverified_with_the_transport_error() {
        let fake = FakeHelper::new();
        fake.with_helper_version("0.1.0");
        let gone = fake.clone();
        fake.on::<HelperUpdate, _>(move |_| {
            gone.fail_connections(true);
            Ok(result(Platform::Debian, UpdateAction::Installed))
        });
        let out = update_node(&fake.client("n"), &v("0.2.0"), &quick()).await;
        assert!(
            matches!(
                out,
                NodeUpdate::Unverified {
                    error: HlError::Io(_),
                    ..
                }
            ),
            "{out:?}"
        );
    }
}
