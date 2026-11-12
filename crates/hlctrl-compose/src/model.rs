//! Compose command vocabulary and the target an operation runs against.

use hlctrl_core::caller::CallerRole;
use hlctrl_core::error::HlError;
use hlctrl_core::fs::resolve::reject_wildcard;
use hlctrl_priv::proto::docker_ops::{ComposeVerb, RUN_SERVICES_MAX, Signal};
use hlctrl_priv::proto::ops::HolderTool;
use hlctrl_priv::proto::types::ServiceName;

/// A `docker compose` subcommand the engine knows how to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeCmd {
    Pull,
    Up,
    /// `up -d --build`, preceded by a `build` when [`BuildOpts`] ask for one.
    Rebuild(BuildOpts),
    Start,
    Stop,
    Down,
    Restart,
    Rm,
    Rmi,
    /// Send `Signal` to named services; nothing is removed.
    Kill(Signal),
}

/// The image-build options of a `rebuild`: `docker compose build --no-cache`
/// and `--pull`. They travel as the typed fields of the helper's `compose.build`,
/// which turns each set flag into a static argv word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuildOpts {
    pub no_cache: bool,
    pub pull: bool,
}

impl BuildOpts {
    /// Whether a separate `build` runs before the `up`.
    pub fn any(self) -> bool {
        self.no_cache || self.pull
    }
}

/// The build options of the compose operation `op` (the tools' spelling),
/// the one rule both edges apply: `rebuild` takes them; every other operation
/// refuses them.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for `no_cache` or `pull` given to an operation
/// other than `rebuild`.
pub fn build_opts_for(op: &str, no_cache: bool, pull: bool) -> Result<BuildOpts, HlError> {
    if op != "rebuild" {
        for (name, set) in [("no_cache", no_cache), ("pull", pull)] {
            if set {
                return Err(HlError::InvalidInput {
                    message: format!("`{name}` is valid for operation rebuild only, not {op}"),
                });
            }
        }
    }
    Ok(BuildOpts { no_cache, pull })
}

/// `force_recreate` for the compose operation `op` (the tools' spelling), the
/// one rule both edges apply: `up` and `rebuild` take it; every other
/// operation refuses it.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for `force_recreate` given to an operation other
/// than `up` or `rebuild`.
pub fn force_recreate_for(op: &str, force_recreate: bool) -> Result<bool, HlError> {
    if force_recreate && !matches!(op, "up" | "rebuild") {
        return Err(HlError::InvalidInput {
            message: format!("`force_recreate` is valid for up and rebuild only, not {op}"),
        });
    }
    Ok(force_recreate)
}

/// The signal a `kill` sends when the caller names none.
pub const DEFAULT_KILL_SIGNAL: Signal = Signal::Kill;

/// The signal argument of the compose operation `op` (the tools' spelling,
/// `kill`, `stop`, ...), the one rule both edges apply: `kill` sends the
/// given signal, [`DEFAULT_KILL_SIGNAL`] when none is given; every other
/// operation refuses one.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a signal given to an operation other than
/// `kill`.
pub fn signal_for(op: &str, signal: Option<Signal>) -> Result<Option<Signal>, HlError> {
    match (op, signal) {
        ("kill", s) => Ok(Some(s.unwrap_or(DEFAULT_KILL_SIGNAL))),
        (_, None) => Ok(None),
        (op, Some(_)) => Err(HlError::InvalidInput {
            message: format!("`signal` is valid for operation kill only, not {op}"),
        }),
    }
}

/// The refusal of a `kill` that names no services: it signals named services
/// only, never a whole project.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when `cmd` is a kill and `services` is empty.
pub fn require_services(cmd: ComposeCmd, services: &[String]) -> Result<(), HlError> {
    if cmd.verb().requires_services() && services.is_empty() {
        return Err(HlError::InvalidInput {
            message: "kill signals named services only: name at least one service".to_string(),
        });
    }
    Ok(())
}

/// The checks every caller applies to the service names of a compose
/// operation, before any node is asked: no wildcards, each name a valid
/// [`ServiceName`], and at most [`RUN_SERVICES_MAX`] of them. An empty slice
/// is accepted (the whole project); whether a verb needs names is
/// [`require_services`]'s question. The helper repeats these checks.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a wildcard, a name outside the
/// [`ServiceName`] grammar, or more than [`RUN_SERVICES_MAX`] names.
pub fn check_services(services: &[String]) -> Result<(), HlError> {
    if services.len() > RUN_SERVICES_MAX {
        return Err(HlError::InvalidInput {
            message: format!(
                "services must have at most {RUN_SERVICES_MAX} names, got {}",
                services.len()
            ),
        });
    }
    for s in services {
        reject_wildcard("service", s)?;
        ServiceName::parse(s).map_err(|e| HlError::InvalidInput {
            message: format!("service '{s}': {e}"),
        })?;
    }
    Ok(())
}

impl ComposeCmd {
    /// The helper's `compose.run` verb for this command. The helper owns the
    /// words each verb runs ([`ComposeVerb::words`]); the controller only
    /// picks the variant.
    pub fn verb(&self) -> ComposeVerb {
        match self {
            ComposeCmd::Pull => ComposeVerb::Pull,
            ComposeCmd::Up => ComposeVerb::Up,
            ComposeCmd::Rebuild(_) => ComposeVerb::Rebuild,
            ComposeCmd::Start => ComposeVerb::Start,
            ComposeCmd::Stop => ComposeVerb::Stop,
            ComposeCmd::Down => ComposeVerb::Down,
            ComposeCmd::Restart => ComposeVerb::Restart,
            ComposeCmd::Rm => ComposeVerb::Rm,
            ComposeCmd::Rmi => ComposeVerb::Rmi,
            ComposeCmd::Kill(s) => ComposeVerb::Kill(*s),
        }
    }
    /// The build options this command carries (none unless a `Rebuild`).
    pub fn build_opts(&self) -> BuildOpts {
        match self {
            ComposeCmd::Rebuild(b) => *b,
            _ => BuildOpts::default(),
        }
    }
    /// Ops that act on the existing containers of the services they name
    /// (and create none): naming services none of which has a container is
    /// `HlError::NoMatchingContainers`.
    pub fn acts_on_named_containers(&self) -> bool {
        matches!(
            self,
            ComposeCmd::Start
                | ComposeCmd::Stop
                | ComposeCmd::Restart
                | ComposeCmd::Rm
                | ComposeCmd::Kill(_)
        )
    }
    /// Ops that must run AFTER their dependencies (start order).
    pub fn needs_forward_deps(&self) -> bool {
        matches!(
            self,
            ComposeCmd::Up | ComposeCmd::Rebuild(_) | ComposeCmd::Start | ComposeCmd::Restart
        )
    }
    /// Ops that must run in REVERSE dependency order (stop order).
    ///
    /// `Rm` is intentionally excluded: `docker compose rm -f` only removes
    /// **already-stopped** containers.  When services are stopped, there is no
    /// live dependency relationship to honour — no consumer is holding a
    /// connection to the owner, and no network/volume teardown is in progress.
    /// Enforcing reverse-dep order for Rm would add latency with no safety gain.
    ///
    /// If `Rm` is invoked against running containers the underlying `docker
    /// compose rm -f` will skip or error on them anyway (behaviour is Docker
    /// version dependent), making dep ordering moot.  Users who need to bring
    /// a running stack down before removing it should use `Down` or `Stop`
    /// first, both of which DO enforce reverse-dep order.
    pub fn needs_reverse_deps(&self) -> bool {
        matches!(self, ComposeCmd::Stop | ComposeCmd::Down | ComposeCmd::Rmi)
    }
}

/// A single resolved target for a compose op: a project on a node, reachable
/// over SSH, with its remote compose-file path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeTarget {
    /// "<node>/<project>".
    pub key: String,
    pub node: String,
    pub project: String,
    pub ssh_host: String,
    pub ssh_user: String,
    /// Absolute path to the compose file ON THE REMOTE NODE.
    pub compose_path: String,
    /// The services of the project the op is limited to; empty is every
    /// service. The helper resolves each against the project's own compose
    /// config and refuses a name it does not have.
    pub services: Vec<String>,
    /// `up`/`rebuild` only: `--force-recreate` (`force_recreate_for`
    /// validated it). [`run_params`](crate::dispatch::run_params) refuses it
    /// for any other command.
    pub force_recreate: bool,
    /// The surface the op runs for: recorded as the holder (`lock.status`) of
    /// the project lock a two-step run holds across its steps. The CLI unless
    /// set otherwise.
    pub holder_tool: HolderTool,
    /// Who the op runs for: every helper request about the project carries
    /// that caller's role.
    pub caller: CallerRole,
}

impl ComposeTarget {
    pub fn new(
        node: impl Into<String>,
        project: impl Into<String>,
        ssh_host: impl Into<String>,
        ssh_user: impl Into<String>,
        compose_path: impl Into<String>,
        caller: CallerRole,
    ) -> Self {
        let node = node.into();
        let project = project.into();
        let key = format!("{node}/{project}");
        Self {
            key,
            node,
            project,
            ssh_host: ssh_host.into(),
            ssh_user: ssh_user.into(),
            compose_path: compose_path.into(),
            services: Vec::new(),
            force_recreate: false,
            holder_tool: HolderTool::Cli,
            caller,
        }
    }

    /// Name the surface the op runs for (the lock holder of a two-step run).
    #[must_use]
    pub fn with_holder_tool(mut self, tool: HolderTool) -> Self {
        self.holder_tool = tool;
        self
    }

    /// Run `up`/`rebuild` with `--force-recreate`.
    #[must_use]
    pub fn with_force_recreate(mut self, force_recreate: bool) -> Self {
        self.force_recreate = force_recreate;
        self
    }

    /// Limit the op to `services` of the project (empty is every service).
    #[must_use]
    pub fn with_services(mut self, services: Vec<String>) -> Self {
        self.services = services;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- ComposeCmd::verb() ---

    #[test]
    fn verb_words() {
        for (cmd, words) in [
            (ComposeCmd::Pull, "pull"),
            (ComposeCmd::Up, "up -d"),
            (ComposeCmd::Rebuild(BuildOpts::default()), "up -d --build"),
            (ComposeCmd::Start, "start"),
            (ComposeCmd::Stop, "stop"),
            (ComposeCmd::Down, "down"),
            (ComposeCmd::Restart, "restart"),
            (ComposeCmd::Rm, "rm -f"),
            (ComposeCmd::Rmi, "down --rmi all"),
            (ComposeCmd::Kill(Signal::Kill), "kill -s SIGKILL"),
            (ComposeCmd::Kill(Signal::Hup), "kill -s SIGHUP"),
        ] {
            assert_eq!(cmd.verb().words().join(" "), words, "{cmd:?}");
        }
    }

    #[test]
    fn a_signal_is_for_kill_only_and_kill_defaults_to_sigkill() {
        assert_eq!(signal_for("kill", None).unwrap(), Some(Signal::Kill));
        assert_eq!(
            signal_for("kill", Some(Signal::Term)).unwrap(),
            Some(Signal::Term)
        );
        assert_eq!(signal_for("stop", None).unwrap(), None);
        for op in ["stop", "restart", "up", "down", "rm"] {
            let e = signal_for(op, Some(Signal::Kill)).unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{op}: {e:?}");
        }
    }

    #[test]
    fn build_options_are_for_rebuild_only() {
        assert_eq!(
            build_opts_for("rebuild", true, false).unwrap(),
            BuildOpts {
                no_cache: true,
                pull: false
            }
        );
        assert!(!build_opts_for("rebuild", false, false).unwrap().any());
        assert!(build_opts_for("rebuild", false, true).unwrap().any());
        // The refusal names the option that was set, not the other one.
        for (n, p, named, other) in [
            (true, false, "`no_cache`", "`pull`"),
            (false, true, "`pull`", "`no_cache`"),
        ] {
            let msg = build_opts_for("up", n, p).unwrap_err().to_string();
            assert!(msg.contains(named) && !msg.contains(other), "{msg}");
        }
        for op in ["up", "pull", "stop", "kill", "down", "rm"] {
            for (n, p) in [(true, false), (false, true), (true, true)] {
                let e = build_opts_for(op, n, p).unwrap_err();
                assert!(matches!(e, HlError::InvalidInput { .. }), "{op}: {e:?}");
            }
            assert!(build_opts_for(op, false, false).is_ok());
        }
    }

    #[test]
    fn kill_needs_named_services_and_no_other_op_does() {
        let kill = ComposeCmd::Kill(Signal::Kill);
        assert!(matches!(
            require_services(kill, &[]),
            Err(HlError::InvalidInput { .. })
        ));
        assert!(require_services(kill, &["web".to_string()]).is_ok());
        assert!(require_services(ComposeCmd::Stop, &[]).is_ok());
        // A kill has no dependency order: only the named services.
        assert!(!kill.needs_forward_deps() && !kill.needs_reverse_deps());
    }

    #[test]
    fn check_services_bounds_the_count_and_checks_each_name() {
        let names = |n: usize| (0..n).map(|i| format!("svc{i}")).collect::<Vec<_>>();
        assert!(check_services(&[]).is_ok());
        assert!(check_services(&names(RUN_SERVICES_MAX)).is_ok());
        assert_eq!(RUN_SERVICES_MAX, 64);
        let e = check_services(&names(RUN_SERVICES_MAX + 1)).unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        for bad in ["w*", "w?", "w[1]", "", "-x", "a b", "web;rm"] {
            let e = check_services(&["web".to_string(), bad.to_string()]).unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{bad:?}: {e:?}");
        }
    }

    // --- needs_forward_deps ---

    #[test]
    fn needs_forward_deps_up() {
        assert!(ComposeCmd::Up.needs_forward_deps());
    }

    #[test]
    fn needs_forward_deps_rebuild() {
        assert!(ComposeCmd::Rebuild(BuildOpts::default()).needs_forward_deps());
    }

    #[test]
    fn needs_forward_deps_restart() {
        assert!(ComposeCmd::Restart.needs_forward_deps());
    }

    #[test]
    fn needs_forward_deps_start() {
        assert!(ComposeCmd::Start.needs_forward_deps());
    }

    #[test]
    fn needs_forward_deps_pull_false() {
        assert!(!ComposeCmd::Pull.needs_forward_deps());
    }

    #[test]
    fn needs_forward_deps_down_false() {
        assert!(!ComposeCmd::Down.needs_forward_deps());
    }

    // --- needs_reverse_deps ---

    #[test]
    fn needs_reverse_deps_stop() {
        assert!(ComposeCmd::Stop.needs_reverse_deps());
    }

    #[test]
    fn needs_reverse_deps_down() {
        assert!(ComposeCmd::Down.needs_reverse_deps());
    }

    #[test]
    fn needs_reverse_deps_rmi() {
        // Rmi maps to `down --rmi all` — a strict superset of Down, so it must
        // also run in reverse dependency order to avoid ENOTEMPTY races.
        assert!(ComposeCmd::Rmi.needs_reverse_deps());
    }

    #[test]
    fn needs_reverse_deps_up_false() {
        assert!(!ComposeCmd::Up.needs_reverse_deps());
    }

    #[test]
    fn needs_reverse_deps_restart_false() {
        assert!(!ComposeCmd::Restart.needs_reverse_deps());
    }

    #[test]
    fn needs_reverse_deps_start_false() {
        assert!(!ComposeCmd::Start.needs_reverse_deps());
    }

    // --- mutually exclusive: no cmd is both forward and reverse ---

    #[test]
    fn no_cmd_is_both_forward_and_reverse() {
        let cmds = [
            ComposeCmd::Pull,
            ComposeCmd::Up,
            ComposeCmd::Rebuild(BuildOpts::default()),
            ComposeCmd::Start,
            ComposeCmd::Stop,
            ComposeCmd::Down,
            ComposeCmd::Restart,
            ComposeCmd::Rm,
            ComposeCmd::Rmi,
            ComposeCmd::Kill(Signal::Kill),
        ];
        for cmd in cmds {
            assert!(
                !(cmd.needs_forward_deps() && cmd.needs_reverse_deps()),
                "{cmd:?} is both forward and reverse — impossible"
            );
        }
    }

    // --- ComposeTarget::new builds the key ---

    #[test]
    fn compose_target_new_builds_key() {
        let t = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        assert_eq!(t.key, "box4/myapp");
        assert_eq!(t.node, "box4");
        assert_eq!(t.project, "myapp");
        assert_eq!(t.ssh_host, "box4.lan");
        assert_eq!(t.ssh_user, "deploy");
        assert_eq!(t.compose_path, "/opt/myapp/docker-compose.yml");
    }

    #[test]
    fn compose_target_key_is_node_slash_project() {
        let t = ComposeTarget::new(
            "node1",
            "proj2",
            "h",
            "u",
            "/p",
            hlctrl_core::caller::CallerRole::Admin,
        );
        assert_eq!(t.key, format!("{}/{}", t.node, t.project));
    }
}
