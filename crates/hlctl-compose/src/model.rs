//! Compose command vocabulary and the target an operation runs against.

/// A `docker compose` subcommand the engine knows how to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeCmd {
    Pull,
    Up,
    Rebuild,
    Start,
    Stop,
    Down,
    Restart,
    Rm,
    Rmi,
}

impl ComposeCmd {
    /// argv appended after `docker compose [--progress json] -f <file>`.
    pub fn args(&self) -> Vec<&'static str> {
        match self {
            ComposeCmd::Pull => vec!["pull"],
            ComposeCmd::Up => vec!["up", "-d"],
            ComposeCmd::Rebuild => vec!["up", "-d", "--build"],
            ComposeCmd::Start => vec!["start"],
            ComposeCmd::Stop => vec!["stop"],
            ComposeCmd::Down => vec!["down"],
            ComposeCmd::Restart => vec!["restart"],
            ComposeCmd::Rm => vec!["rm", "-f"],
            ComposeCmd::Rmi => vec!["down", "--rmi", "all"],
        }
    }
    /// Ops that must run AFTER their dependencies (start order).
    pub fn needs_forward_deps(&self) -> bool {
        matches!(
            self,
            ComposeCmd::Up | ComposeCmd::Rebuild | ComposeCmd::Start | ComposeCmd::Restart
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
}

impl ComposeTarget {
    pub fn new(
        node: impl Into<String>,
        project: impl Into<String>,
        ssh_host: impl Into<String>,
        ssh_user: impl Into<String>,
        compose_path: impl Into<String>,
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- ComposeCmd::args() ---

    #[test]
    fn cmd_pull_args() {
        assert_eq!(ComposeCmd::Pull.args(), vec!["pull"]);
    }

    #[test]
    fn cmd_up_args() {
        assert_eq!(ComposeCmd::Up.args(), vec!["up", "-d"]);
    }

    #[test]
    fn cmd_rebuild_args() {
        assert_eq!(ComposeCmd::Rebuild.args(), vec!["up", "-d", "--build"]);
    }

    #[test]
    fn cmd_start_args() {
        assert_eq!(ComposeCmd::Start.args(), vec!["start"]);
    }

    #[test]
    fn cmd_stop_args() {
        assert_eq!(ComposeCmd::Stop.args(), vec!["stop"]);
    }

    #[test]
    fn cmd_down_args() {
        assert_eq!(ComposeCmd::Down.args(), vec!["down"]);
    }

    #[test]
    fn cmd_restart_args() {
        assert_eq!(ComposeCmd::Restart.args(), vec!["restart"]);
    }

    #[test]
    fn cmd_rm_args() {
        assert_eq!(ComposeCmd::Rm.args(), vec!["rm", "-f"]);
    }

    #[test]
    fn cmd_rmi_args() {
        assert_eq!(ComposeCmd::Rmi.args(), vec!["down", "--rmi", "all"]);
    }

    // --- needs_forward_deps ---

    #[test]
    fn needs_forward_deps_up() {
        assert!(ComposeCmd::Up.needs_forward_deps());
    }

    #[test]
    fn needs_forward_deps_rebuild() {
        assert!(ComposeCmd::Rebuild.needs_forward_deps());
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
            ComposeCmd::Rebuild,
            ComposeCmd::Start,
            ComposeCmd::Stop,
            ComposeCmd::Down,
            ComposeCmd::Restart,
            ComposeCmd::Rm,
            ComposeCmd::Rmi,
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
            "charlie",
            "myapp",
            "charlie.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
        );
        assert_eq!(t.key, "charlie/myapp");
        assert_eq!(t.node, "charlie");
        assert_eq!(t.project, "myapp");
        assert_eq!(t.ssh_host, "charlie.lan");
        assert_eq!(t.ssh_user, "deploy");
        assert_eq!(t.compose_path, "/opt/myapp/docker-compose.yml");
    }

    #[test]
    fn compose_target_key_is_node_slash_project() {
        let t = ComposeTarget::new("node1", "proj2", "h", "u", "/p");
        assert_eq!(t.key, format!("{}/{}", t.node, t.project));
    }
}
