//! Image reference names. The helper never resolves, records or compares
//! an image digest (AGENTS.md, "Image Tags: The Owner's Policy"): a service
//! runs the image its tag names now. What the judge needs of an image is its
//! repository, as a name: the definition digest of a baseline service
//! ([`crate::baseline::record::definition_digest`]) ignores the tag and any
//! digest, and a service that runs an image its own project builds
//! ([`super::extract::built_repositories`]) is told apart from one that runs
//! a registry image.
//!
//! Pure.

/// The registry Docker Hub's names default to, and its other spellings.
const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_ALIASES: &[&str] = &["index.docker.io", "registry-1.docker.io"];

/// `reference` without its digest and tag, as written.
fn name_part(reference: &str) -> &str {
    let name = reference.split('@').next().unwrap_or_default();
    // A tag is a `:` after the last `/`; a `:` before it is a registry port.
    let last = name.rfind('/').map_or(0, |i| i + 1);
    match name[last..].find(':') {
        Some(i) => &name[..last + i],
        None => name,
    }
}

/// The fully qualified repository an image reference names, lower case:
/// `<registry>/<path>`, with Docker Hub's default registry and `library/`
/// filled in (`nginx:1` and `docker.io/library/nginx@sha256:...` are both
/// `docker.io/library/nginx`). `None` for an empty name.
pub fn repository(reference: &str) -> Option<String> {
    let name = name_part(reference).to_ascii_lowercase();
    if name.is_empty() || name.ends_with('/') {
        return None;
    }
    let (host, path) = match name.split_once('/') {
        Some((host, rest)) if host.contains(['.', ':']) || host == "localhost" => {
            (host.to_string(), rest.to_string())
        }
        _ => (DOCKER_HUB.to_string(), name),
    };
    let host = if DOCKER_HUB_ALIASES.contains(&host.as_str()) {
        DOCKER_HUB.to_string()
    } else {
        host
    };
    let path = if host == DOCKER_HUB && !path.contains('/') {
        format!("library/{path}")
    } else {
        path
    };
    (!path.is_empty()).then(|| format!("{host}/{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repositories_are_fully_qualified() {
        for (r, want) in [
            ("nginx", Some("docker.io/library/nginx")),
            ("nginx:1.27", Some("docker.io/library/nginx")),
            ("library/nginx@sha256:ab", Some("docker.io/library/nginx")),
            (
                "tecnativa/docker-socket-proxy:0.3",
                Some("docker.io/tecnativa/docker-socket-proxy"),
            ),
            (
                "index.docker.io/Tecnativa/docker-socket-proxy:0.3@sha256:ab",
                Some("docker.io/tecnativa/docker-socket-proxy"),
            ),
            (
                "ghcr.io/wollomatic/socket-proxy:1",
                Some("ghcr.io/wollomatic/socket-proxy"),
            ),
            ("localhost:5000/a/b:t", Some("localhost:5000/a/b")),
            ("registry:5000/x", Some("registry:5000/x")),
            ("", None),
        ] {
            assert_eq!(repository(r).as_deref(), want, "{r}");
        }
    }
}
