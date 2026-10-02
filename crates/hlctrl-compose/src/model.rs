//! Compose command vocabulary and the target an operation runs against.

use hlctrl_core::frag;
use hlctrl_core::remote_cmd::Frag;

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
    /// The words appended after `docker compose [--progress json] -f <file>`,
    /// as one compile-time-checked shell fragment for
    /// [`RemoteCmd::push_literal`](hlctrl_core::remote_cmd::RemoteCmd::push_literal).
    pub fn op_literal(&self) -> Frag {
        match self {
            ComposeCmd::Pull => frag!("pull"),
            ComposeCmd::Up => frag!("up -d"),
            ComposeCmd::Rebuild => frag!("up -d --build"),
            ComposeCmd::Start => frag!("start"),
            ComposeCmd::Stop => frag!("stop"),
            ComposeCmd::Down => frag!("down"),
            ComposeCmd::Restart => frag!("restart"),
            ComposeCmd::Rm => frag!("rm -f"),
            ComposeCmd::Rmi => frag!("down --rmi all"),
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

    // --- ComposeCmd::op_literal() ---

    #[test]
    fn op_literal_words() {
        for (cmd, words) in [
            (ComposeCmd::Pull, "pull"),
            (ComposeCmd::Up, "up -d"),
            (ComposeCmd::Rebuild, "up -d --build"),
            (ComposeCmd::Start, "start"),
            (ComposeCmd::Stop, "stop"),
            (ComposeCmd::Down, "down"),
            (ComposeCmd::Restart, "restart"),
            (ComposeCmd::Rm, "rm -f"),
            (ComposeCmd::Rmi, "down --rmi all"),
        ] {
            assert_eq!(cmd.op_literal().as_str(), words, "{cmd:?}");
        }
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
