//! Helpers to locate and invoke the `hlctrl-deploy` binary from cross-crate tests.
//!
//! `CARGO_BIN_EXE_*` is only set for tests in the same crate as the binary.
//! To invoke `hlctrl-deploy` from the `hlctrl-mcp` test harness, we:
//!
//! 1. Check `HLCTRL_DEPLOY_BIN` env var (caller-supplied override, e.g. in CI).
//! 2. Compute the path from `CARGO_MANIFEST_DIR` + known relative segment
//!    `../../../target/{profile}/hlctrl-deploy`.
//! 3. Fall back to `which hlctrl-deploy` on `$PATH` as a last resort.
//!
//! The profile is determined from `CARGO_PROFILE_NAME` if available, falling
//! back to `"debug"`.

use std::path::PathBuf;

/// Return the path to the compiled `hlctrl-deploy` binary.
///
/// Resolution order:
/// 1. `HLCTRL_DEPLOY_BIN` environment variable (absolute path override).
/// 2. `<workspace_root>/target/<profile>/hlctrl-deploy` computed from
///    `CARGO_MANIFEST_DIR` (the `hlctrl-mcp` crate root, three levels up from
///    the workspace root).
/// 3. Panic with a clear message.
///
/// # Panics
/// Panics if no valid path can be found.
pub fn hlctrl_deploy_bin() -> PathBuf {
    // 1. Explicit override.
    if let Ok(p) = std::env::var("HLCTRL_DEPLOY_BIN") {
        let path = PathBuf::from(p);
        assert!(
            path.exists(),
            "HLCTRL_DEPLOY_BIN points to a non-existent file: {}",
            path.display()
        );
        return path;
    }

    // 2. Derive from CARGO_MANIFEST_DIR (set at compile time for the test crate).
    //    hlctrl-mcp crate is at: <workspace>/crates/hlctrl-mcp
    //    workspace root is at:  <workspace>
    //    target dir is at:      <workspace>/target
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // manifest_dir = .../crates/hlctrl-mcp → workspace = manifest_dir/../..
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("CARGO_MANIFEST_DIR is not nested under a workspace");

    // Prefer debug build; allow override via CARGO_PROFILE_NAME.
    let profile = std::env::var("CARGO_PROFILE_NAME").unwrap_or_else(|_| "debug".to_string());

    let candidate = workspace_root
        .join("target")
        .join(&profile)
        .join("hlctrl-deploy");

    if candidate.exists() {
        return candidate;
    }

    // Also try without profile nesting (some env layouts).
    let candidate_debug = workspace_root
        .join("target")
        .join("debug")
        .join("hlctrl-deploy");
    if candidate_debug.exists() {
        return candidate_debug;
    }

    panic!(
        "Cannot find hlctrl-deploy binary.\n\
         Tried:\n  {candidate}\n  {candidate_debug}\n\
         Set HLCTRL_DEPLOY_BIN=<path> to override, or run \
         `cargo build -p hlctrl-deploy` first.",
        candidate = candidate.display(),
        candidate_debug = candidate_debug.display(),
    );
}
