//! The images the helper pins for a run (§10.3 "Vetted socket proxy",
//! §10.10 "Image pins").
//!
//! A tag is a name: any `docker build` or `docker tag` on the node can give
//! it to an image the registry never served, and nothing the node records
//! about a local image proves where it came from (on the containerd image
//! store, `RepoDigests` is derived from the local image record itself). So
//! when a service's image qualifies it for something — a recognized socket
//! proxy, or the image a grant pins — the helper does not judge the local
//! image of that name. It resolves the name itself, at the operation:
//!
//! 1. no service of the project builds an image of that repository (its
//!    `image`, or a `build.tags` entry: [`super::extract::built_repositories`]);
//! 2. the helper runs `docker pull -- <name>` ([`super::pull_pins`]). A pull
//!    has one source, the registry, and the `Digest: sha256:<hex>` line it
//!    prints is the manifest digest the daemon resolved from the registry in
//!    that pull, on the classic and the containerd store alike
//!    ([`pull_digest`]). The local image's `RepoDigests` are not read: they
//!    are forgeable on the containerd store and can change between the pull
//!    and any later inspect;
//! 3. the run then uses a helper-owned override file, passed as the last
//!    `-f`, that sets `image: <repository>@sha256:<digest>` for exactly those
//!    services ([`pinned_reference`], [`override_file`]). The check judges the
//!    config rendered with that file, and the verb runs with the same files,
//!    so what was judged and what runs name the same content: a digest names
//!    content, and no local build or tag can take it.
//!
//! The pull fails closed: a pull that fails, or that prints no digest, or a
//! different one than the name already pins, refuses the operation.
//!
//! A check that runs nothing (`compose.config`, and `compose.build`, which
//! starts no container) does not pull: it judges each such service as the
//! run will, pinned from its name ([`Pin::predicted`]).
//!
//! Pure; [`super::pull_pins`] runs the pull.

use std::collections::BTreeMap;

use super::extract::ServiceFacts;

/// The image the helper pinned one service to, for one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// The image the project names (its tag).
    pub from: String,
    /// What the rendered config must show for the pin to hold:
    /// `<repository>@sha256:<digest>`, or [`Self::from`] itself for a
    /// predicted pin.
    pub image: String,
}

impl Pin {
    /// The pin a check that runs nothing assumes: the run pulls `from` and
    /// pins it.
    pub fn predicted(from: &str) -> Self {
        Self {
            from: from.to_string(),
            image: from.to_string(),
        }
    }
}

/// The pins of a run, by service.
pub type Pins = BTreeMap<String, Pin>;

/// Mark each service whose rendered image is its pin's
/// ([`ServiceFacts::image_pinned`]). A service whose render does not show
/// its pin (compose rendered something else) stays unpinned and never
/// qualifies.
pub fn apply(facts: &mut BTreeMap<String, ServiceFacts>, pins: &Pins) {
    for (svc, f) in facts.iter_mut() {
        f.image_pinned = pins
            .get(svc)
            .filter(|p| f.image.as_deref() == Some(p.image.as_str()))
            .map(|p| p.from.clone());
    }
}

/// Whether a service's image qualifies (as a vetted proxy, or as a grant's
/// pinned image): the helper pinned it for this run, and no service of the
/// project builds an image of its repository.
pub fn qualifies(f: &ServiceFacts) -> bool {
    f.image_pinned.is_some() && !f.image_built
}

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

/// The digest `reference` names, if it names one (`…@sha256:<hex>`).
pub fn named_digest(reference: &str) -> Option<&str> {
    reference.split_once('@').map(|(_, d)| d)
}

/// `<repository>@<digest>`: `from` with its tag and digest replaced by
/// `digest`, the repository spelled as `from` spells it.
pub fn pinned_reference(from: &str, digest: &str) -> String {
    format!("{}@{digest}", name_part(from))
}

/// Why a pull's output yields no digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestError {
    /// No `Digest: sha256:<64 hex>` line.
    Missing,
    /// More than one distinct digest.
    Ambiguous,
}

/// The manifest digest `docker pull <one reference>` printed: its one
/// `Digest: sha256:<64 lowercase hex>` line (repeated lines must agree).
/// Each line is taken as `str::lines` splits it, and must be exactly that.
///
/// # Errors
///
/// As [`DigestError`].
pub fn pull_digest(stdout: &str) -> Result<String, DigestError> {
    let mut found: Option<&str> = None;
    for line in stdout.lines() {
        let Some(d) = line.strip_prefix("Digest: ") else {
            continue;
        };
        let Some(hex) = d.strip_prefix("sha256:") else {
            continue;
        };
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            continue;
        }
        match found {
            Some(f) if f != d => return Err(DigestError::Ambiguous),
            _ => found = Some(d),
        }
    }
    found.map(str::to_string).ok_or(DigestError::Missing)
}

/// The override file a run's pins are applied by: a compose file (JSON,
/// which compose reads as YAML) that sets each pinned service's `image` and
/// nothing else.
pub fn override_file(pins: &Pins) -> Vec<u8> {
    let services: serde_json::Map<String, serde_json::Value> = pins
        .iter()
        .map(|(svc, p)| (svc.clone(), serde_json::json!({ "image": p.image })))
        .collect();
    let doc = serde_json::json!({ "services": services });
    let mut bytes = doc.to_string().into_bytes();
    bytes.push(b'\n');
    bytes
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

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// The pinned reference keeps the repository as written and replaces
    /// any tag and digest.
    #[test]
    fn a_pin_replaces_the_tag_and_digest() {
        for (from, want) in [
            (
                "tecnativa/docker-socket-proxy:0.3",
                "tecnativa/docker-socket-proxy",
            ),
            ("nginx", "nginx"),
            ("registry:5000/x", "registry:5000/x"),
            ("localhost:5000/a/b:t", "localhost:5000/a/b"),
            (
                "ghcr.io/example/whisper:1.2@sha256:abcd",
                "ghcr.io/example/whisper",
            ),
        ] {
            assert_eq!(pinned_reference(from, D), format!("{want}@{D}"), "{from}");
        }
        assert_eq!(named_digest("a/b:1@sha256:ab"), Some("sha256:ab"));
        assert_eq!(named_digest("a/b:1"), None);
    }

    /// Only an exact `Digest:` line of a full sha256 counts; two distinct
    /// ones, or none, refuse.
    #[test]
    fn the_pull_digest_is_its_one_digest_line() {
        let ok = format!(
            "0.3: Pulling from tecnativa/docker-socket-proxy\nabc: Pull complete\nDigest: {D}\nStatus: Downloaded newer image for tecnativa/docker-socket-proxy:0.3\ndocker.io/tecnativa/docker-socket-proxy:0.3\n"
        );
        assert_eq!(pull_digest(&ok).as_deref(), Ok(D));
        // One `\r\n` is a line ending; a second `\r` is the line's own data.
        assert_eq!(pull_digest(&format!("Digest: {D}\r\n")).as_deref(), Ok(D));
        for bad in [
            format!("Digest: {D}\r\r\n"),
            String::new(),
            "Status: Image is up to date\n".to_string(),
            "Digest: sha256:abcd\n".to_string(),
            format!("Digest: {}\n", D.to_ascii_uppercase()),
            format!(" Digest: {D}\n"),
            format!("Digest:  {D}\n"),
            format!("Digest: {D} \n"),
        ] {
            assert_eq!(pull_digest(&bad), Err(DigestError::Missing), "{bad:?}");
        }
        let other = D.replace('0', "1");
        assert_eq!(
            pull_digest(&format!("Digest: {D}\nDigest: {other}\n")),
            Err(DigestError::Ambiguous)
        );
        assert_eq!(
            pull_digest(&format!("Digest: {D}\nDigest: {D}\n")).as_deref(),
            Ok(D)
        );
    }

    #[test]
    fn a_service_qualifies_only_when_its_render_shows_the_pin() {
        let pinned = pinned_reference("tecnativa/docker-socket-proxy:0.3", D);
        let mut facts: BTreeMap<String, ServiceFacts> = [
            ("proxy", pinned.as_str()),
            ("other", "tecnativa/docker-socket-proxy:0.3"),
            ("plain", "alpine:3"),
        ]
        .into_iter()
        .map(|(s, i)| {
            (
                s.to_string(),
                ServiceFacts {
                    image: Some(i.to_string()),
                    ..ServiceFacts::default()
                },
            )
        })
        .collect();
        let pin = Pin {
            from: "tecnativa/docker-socket-proxy:0.3".into(),
            image: pinned.clone(),
        };
        let pins: Pins = [
            ("proxy".to_string(), pin.clone()),
            ("other".to_string(), pin),
        ]
        .into_iter()
        .collect();
        apply(&mut facts, &pins);
        assert_eq!(
            facts["proxy"].image_pinned.as_deref(),
            Some("tecnativa/docker-socket-proxy:0.3")
        );
        assert!(qualifies(&facts["proxy"]));
        // Its render does not show the pin: compose did not apply it.
        assert!(!qualifies(&facts["other"]));
        assert!(!qualifies(&facts["plain"]));
        let mut built = facts["proxy"].clone();
        built.image_built = true;
        assert!(!qualifies(&built));
        let o: serde_json::Value = serde_json::from_slice(&override_file(&pins)).unwrap();
        assert_eq!(o["services"]["proxy"]["image"], pinned);
        assert_eq!(o["services"].as_object().unwrap().len(), 2);
    }
}
