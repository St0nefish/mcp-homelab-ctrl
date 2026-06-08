use std::process::Command;

fn main() {
    // Rerun if the env var is changed (CI injects this)
    println!("cargo:rerun-if-env-changed=HOMELAB_DEPLOY_GIT_SHA");
    // Rerun if HEAD changes (local dev)
    println!("cargo:rerun-if-changed=.git/HEAD");

    let sha = std::env::var("HOMELAB_DEPLOY_GIT_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=HOMELAB_DEPLOY_GIT_SHA={sha}");
}
