//! hlctl-deploy binary entry point.
//!
//! Thin async main: parses args via `hlctl_deploy::cli::run()` and maps
//! `DeployError` to a non-zero process exit code.
//!
//! Ctrl-C / graceful-lock-release: a Ctrl-C handler for graceful lock release
//! is a known follow-up item.  The remote TTL watchdog spawned at lock acquire
//! (hlctl_core::lock) backstops a killed deploy by cleaning the lock after
//! ttl_secs, so SIGKILL'd processes are covered automatically.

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
