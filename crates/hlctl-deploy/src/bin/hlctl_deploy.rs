//! hlctl-deploy binary entry point.
//!
//! Thin async main: parses args via `hlctl_deploy::cli::run()` and maps
//! `DeployError` to a non-zero process exit code.
//!
//! Ctrl-C / graceful-lock-release: the deployer's lock guard uses a remote
//! TTL watchdog as a backstop (spawned at acquire time in hlctl_core::lock),
//! so SIGKILL'd processes are covered automatically.  A Ctrl-C handler that
//! awaits graceful release would require integrating the LockGuard into the
//! CLI layer; that is deferred to Wave 10 — the TTL backstop is sufficient
//! for interactive use.

#[tokio::main]
async fn main() {
    match hlctl_deploy::cli::run().await {
        Ok(()) => {}
        Err(e) => {
            eprintln!("hlctl-deploy: error: {e}");
            std::process::exit(1);
        }
    }
}
