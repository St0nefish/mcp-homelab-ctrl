//! Where the image a service runs comes from (§10.3 "Vetted socket proxy",
//! §10.10 "Image pins").
//!
//! A tag is a name: any `docker build` or `docker tag` on the node can give
//! it to an image the registry never served. So an image qualifies as a
//! vetted socket proxy, or as the image a grant pins, only when
//!
//! 1. no service of the project builds an image of that repository (its
//!    `image`, or a `build.tags` entry: [`super::extract::built_repositories`]),
//!    and
//! 2. the local image the name resolves to on the node came from that
//!    repository's registry: `docker image inspect` lists a `RepoDigests`
//!    entry of the same repository ([`origin`]). A locally built image has
//!    none; one tagged from a local build, or from another repository's
//!    image, has none of this repository.
//!
//! An image the node does not have would be pulled by `up` from wherever
//! compose pulls it, after the check, so it does not qualify
//! ([`Origin::Absent`]): the caller runs compose `pull` first, then `up`.
//! `compose.oneshot` runs with `--pull never`, so the image it runs is the
//! one judged.
//!
//! Pure; [`super::full_check`] runs the inspect.

/// What `docker image inspect` says of an image name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Origin {
    /// Not inspected (the image needed no provenance, or its name is not a
    /// reference the helper passes to docker): never qualifies.
    #[default]
    Unchecked,
    /// The node has no image of that name.
    Absent,
    /// The local image has no `RepoDigests` entry of the name's repository:
    /// built or tagged on the node.
    Local,
    /// The local image was pulled from the name's repository.
    Registry,
}

/// Why an image does not qualify ([`provenance`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doubt {
    /// The node has no image of that name: pull it first.
    NotPulled,
    /// Built in the project, built or tagged on the node, or not inspected.
    Unverified,
}

/// Whether an image whose local origin is `origin`, and of which the project
/// builds an image of the same repository when `built`, qualifies.
pub fn provenance(origin: Origin, built: bool) -> Result<(), Doubt> {
    match (built, origin) {
        (false, Origin::Registry) => Ok(()),
        (false, Origin::Absent) => Err(Doubt::NotPulled),
        _ => Err(Doubt::Unverified),
    }
}

/// The registry Docker Hub's names default to, and its other spellings.
const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_ALIASES: &[&str] = &["index.docker.io", "registry-1.docker.io"];

/// The fully qualified repository an image reference names, lower case:
/// `<registry>/<path>`, with Docker Hub's default registry and `library/`
/// filled in (`nginx:1` and `docker.io/library/nginx@sha256:...` are both
/// `docker.io/library/nginx`). `None` for an empty name.
pub fn repository(reference: &str) -> Option<String> {
    let name = reference.split('@').next().unwrap_or_default();
    // A tag is a `:` after the last `/`; a `:` before it is a registry port.
    let name = match name.rsplit_once('/') {
        Some((head, last)) => match last.split_once(':') {
            Some((repo, _tag)) => format!("{head}/{repo}"),
            None => name.to_string(),
        },
        None => name.split(':').next().unwrap_or_default().to_string(),
    };
    let name = name.to_ascii_lowercase();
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

/// The origin of `image` from its inspect's `RepoDigests` (`None`: the
/// node has no such image).
pub fn origin(image: &str, repo_digests: Option<&[String]>) -> Origin {
    let Some(digests) = repo_digests else {
        return Origin::Absent;
    };
    let Some(want) = repository(image) else {
        return Origin::Local;
    };
    let pulled = digests
        .iter()
        .filter(|d| d.contains('@'))
        .any(|d| repository(d).as_deref() == Some(want.as_str()));
    if pulled {
        Origin::Registry
    } else {
        Origin::Local
    }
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

    /// Only an image pulled from the name's own repository qualifies.
    #[test]
    fn the_origin_is_the_names_own_registry() {
        let tag = "tecnativa/docker-socket-proxy:0.3";
        let digests = |d: &[&str]| d.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for (repo_digests, want) in [
            (None, Origin::Absent),
            (Some(digests(&[])), Origin::Local),
            (Some(digests(&["alpine@sha256:ab"])), Origin::Local),
            (
                Some(digests(&[
                    "evil.example/tecnativa/docker-socket-proxy@sha256:ab",
                ])),
                Origin::Local,
            ),
            (
                Some(digests(&["tecnativa/docker-socket-proxy"])),
                Origin::Local,
            ),
            (
                Some(digests(&[
                    "alpine@sha256:ab",
                    "tecnativa/docker-socket-proxy@sha256:cd",
                ])),
                Origin::Registry,
            ),
            (
                Some(digests(&[
                    "docker.io/tecnativa/docker-socket-proxy@sha256:cd",
                ])),
                Origin::Registry,
            ),
        ] {
            let got = origin(tag, repo_digests.as_deref());
            assert_eq!(got, want, "{repo_digests:?}");
        }
    }

    #[test]
    fn only_a_pulled_image_not_built_here_qualifies() {
        assert_eq!(provenance(Origin::Registry, false), Ok(()));
        assert_eq!(provenance(Origin::Registry, true), Err(Doubt::Unverified));
        assert_eq!(provenance(Origin::Absent, false), Err(Doubt::NotPulled));
        assert_eq!(provenance(Origin::Absent, true), Err(Doubt::Unverified));
        assert_eq!(provenance(Origin::Local, false), Err(Doubt::Unverified));
        assert_eq!(provenance(Origin::Unchecked, false), Err(Doubt::Unverified));
    }
}
