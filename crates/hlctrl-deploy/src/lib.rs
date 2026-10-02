//! hlctrl-deploy — CI/CD deployment engine (async). See docs/p3-deploy-migration-design.md.

pub mod cli;
pub mod config;
pub mod deployment;
pub mod docker_ops;
pub mod env_merger;
pub mod error;
pub mod git_ops;
pub mod gitea_deploy;
pub mod healthcheck;
pub mod lock;
pub mod node_deployment;
pub mod output;
pub mod progress;
pub mod report;
pub mod run_config;
pub mod ssh_push;
pub mod storage;
pub mod util;
pub mod validation;

/// Every `sudo` pattern is declared in `hlctrl-core`, so every binary that
/// links core — `hlctrl`, `hlctrl-mcp`, `hlctrl-deploy` — sees the whole
/// registry. A pattern declared here would be missing from `hlctrl` and
/// `hlctrl-mcp`, which do not link this crate, and from the grants they render
/// and verify.
#[cfg(test)]
mod privilege_registry_tests {
    use std::collections::BTreeSet;

    use hlctrl_core::privileges::ELEVATED_PATTERNS;

    #[test]
    fn only_core_declares_patterns() {
        let crates: BTreeSet<&str> = ELEVATED_PATTERNS.iter().map(|p| p.crate_name()).collect();
        assert_eq!(
            crates,
            BTreeSet::from(["hlctrl_core"]),
            "declare elevated patterns in hlctrl-core (hlctrl_core::privileges or a core \
             module), never in a crate some binaries do not link"
        );
    }
}
