//! hlctrl-deploy binary entry point.
//!
//! Thin async main: parses args via `hlctrl_deploy::cli::run()` and maps
//! `DeployError` to a non-zero process exit code.
//!
//! Ctrl-C / graceful-lock-release: a Ctrl-C handler for graceful lock release
//! is a known follow-up item.  The remote TTL watchdog spawned at lock acquire
//! (hlctrl_core::lock) backstops a killed deploy by cleaning the lock after
//! ttl_secs, so SIGKILL'd processes are covered automatically.

#[tokio::main]
async fn main() {
    match hlctrl_deploy::cli::run().await {
        Ok(()) => {}
        Err(e) => {
            // The process edge: `Display` alone omits the ssh cause behind a
            // transport failure, so render the whole `source()` chain.
            eprintln!(
                "hlctrl-deploy: error: {}",
                hlctrl_core::error::error_chain(&e)
            );
            std::process::exit(1);
        }
    }
}
