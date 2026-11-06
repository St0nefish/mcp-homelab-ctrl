//! Vetted docker-socket proxies (§10.3): the service-level half of the
//! recognition. Pure; [`super::bind`] adds the host-path half (the docker
//! socket is the service's only host mount) and the verdict.
//!
//! A service is a candidate when its image is one of [`PROXY_IMAGES`] from
//! Docker Hub or `ghcr.io`, the local image of that name was pulled from that
//! repository and the project builds no image of it ([`super::image`]: a tag
//! is a name any local build or tag on the node can take), it is not built
//! here, and nothing about it widens what the container can reach:
//! not `privileged`, no `cap_add`, no `devices`, no host namespace, no
//! unconfined `security_opt`, no `group_add`, no device request, no
//! `annotations`, no `volumes_from`, no lifecycle hook. Its tier says whether the proxy
//! forwards writes; a tier that cannot be read from the rendered service is
//! [`Tier::Write`].

use super::extract::ServiceFacts;
use super::image::provenance;

/// The proxy images recognized, by repository (lowercase, no registry, tag
/// or digest).
pub const PROXY_IMAGES: &[(&str, ProxyImage)] = &[
    ("tecnativa/docker-socket-proxy", ProxyImage::Tecnativa),
    ("wollomatic/socket-proxy", ProxyImage::Wollomatic),
];

/// The registries a recognized image may come from: none written (Docker
/// Hub), Docker Hub by name, or GitHub's.
const REGISTRIES: &[&str] = &[
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "ghcr.io",
];

/// Which proxy an image is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyImage {
    /// `tecnativa/docker-socket-proxy`: HAProxy, configured by environment
    /// (`POST=1` forwards every write the other variables open).
    Tecnativa,
    /// `wollomatic/socket-proxy`: configured by `-allow<METHOD>=<regex>`
    /// flags or `SP_ALLOW_<METHOD>` variables.
    Wollomatic,
}

/// What a proxy forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Only reads (`GET`/`HEAD`).
    Read,
    /// Writes as well, or it cannot be told.
    Write,
}

impl Tier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Tier::Read => "read",
            Tier::Write => "write",
        }
    }
}

/// The proxy `image` is, if it is a recognized one.
pub fn image_kind(image: &str) -> Option<ProxyImage> {
    // Digest, then tag (a `:` after the last `/`), then registry host (a
    // first component with `.` or `:`, or `localhost`).
    let name = image.split('@').next().unwrap_or_default();
    let name = match name.rsplit_once('/') {
        Some((head, last)) => match last.split_once(':') {
            Some((repo, _tag)) => format!("{head}/{repo}"),
            None => name.to_string(),
        },
        None => name.split(':').next().unwrap_or_default().to_string(),
    };
    let name = name.to_ascii_lowercase();
    let repo = match name.split_once('/') {
        Some((host, rest)) if host.contains(['.', ':']) || host == "localhost" => {
            if !REGISTRIES.contains(&host) {
                return None;
            }
            rest.to_string()
        }
        _ => name,
    };
    PROXY_IMAGES
        .iter()
        .find(|(r, _)| *r == repo)
        .map(|(_, kind)| *kind)
}

/// Whether the service, apart from its host paths, qualifies as a vetted
/// proxy; its image kind when it does.
pub fn candidate(f: &ServiceFacts) -> Option<ProxyImage> {
    let image = f.image.as_deref()?;
    let kind = image_kind(image)?;
    let widened = provenance(f.image_origin, f.image_built).is_err()
        || f.build
        || f.hooks
        || f.privileged
        || !f.cap_add.is_empty()
        || f.devices
        || f.host_namespace
        || f.unconfined
        || !f.group_add.is_empty()
        || !f.device_requests.is_empty()
        || !f.annotations.is_empty()
        || f.volumes_from;
    (!widened).then_some(kind)
}

/// A boolean environment value: `Some(true)` for `1`/`true`/`yes`,
/// `Some(false)` for `0`/`false`/`no`/`off`/empty, `None` otherwise.
fn truthy(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" | "" => Some(false),
        _ => None,
    }
}

/// The write methods wollomatic can be opened for.
const WOLLOMATIC_WRITES: &[&str] = &["POST", "PUT", "DELETE", "PATCH"];

/// The proxy's tier, from its environment and `command`.
pub fn tier(kind: ProxyImage, f: &ServiceFacts) -> Tier {
    // A replaced entrypoint runs something other than the proxy.
    if f.entrypoint || f.environment_unreadable {
        return Tier::Write;
    }
    match kind {
        ProxyImage::Tecnativa => {
            // The image's entrypoint runs its command: anything but the
            // default is not the proxy.
            if f.command.is_some() {
                return Tier::Write;
            }
            match f.environment.get("POST") {
                None => Tier::Read,
                Some(Some(v)) if truthy(v) == Some(false) => Tier::Read,
                Some(_) => Tier::Write,
            }
        }
        ProxyImage::Wollomatic => {
            for m in WOLLOMATIC_WRITES {
                match f.environment.get(&format!("SP_ALLOW_{m}")) {
                    None => {}
                    Some(Some(v)) if v.is_empty() => {}
                    Some(_) => return Tier::Write,
                }
            }
            let args = f.command.as_deref().unwrap_or_default();
            for (i, arg) in args.iter().enumerate() {
                let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
                    continue;
                };
                let (name, value) = match flag.split_once('=') {
                    Some((n, v)) => (n, Some(v)),
                    None => (flag, None),
                };
                let opens_write = WOLLOMATIC_WRITES
                    .iter()
                    .any(|m| name.eq_ignore_ascii_case(&format!("allow{m}")));
                if !opens_write {
                    continue;
                }
                // `-allowPOST <regex>` takes the next argument.
                let value = value.or_else(|| args.get(i + 1).map(String::as_str));
                match value {
                    Some("") => {}
                    _ => return Tier::Write,
                }
            }
            Tier::Read
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(image: &str) -> ServiceFacts {
        ServiceFacts {
            image: Some(image.to_string()),
            ..ServiceFacts::default()
        }
    }

    fn env(f: &mut ServiceFacts, k: &str, v: Option<&str>) {
        f.environment.insert(k.to_string(), v.map(str::to_string));
    }

    #[test]
    fn images_are_recognized_by_repository() {
        use ProxyImage::*;
        for (image, want) in [
            ("tecnativa/docker-socket-proxy", Some(Tecnativa)),
            ("tecnativa/docker-socket-proxy:0.3.0", Some(Tecnativa)),
            ("Tecnativa/Docker-Socket-Proxy:latest", Some(Tecnativa)),
            (
                "docker.io/tecnativa/docker-socket-proxy:v0.4",
                Some(Tecnativa),
            ),
            (
                "ghcr.io/tecnativa/docker-socket-proxy@sha256:abcd",
                Some(Tecnativa),
            ),
            ("wollomatic/socket-proxy:1", Some(Wollomatic)),
            ("ghcr.io/wollomatic/socket-proxy:1.10.0", Some(Wollomatic)),
            (
                "index.docker.io/wollomatic/socket-proxy:1@sha256:00",
                Some(Wollomatic),
            ),
            ("evil.example/tecnativa/docker-socket-proxy", None),
            ("localhost:5000/tecnativa/docker-socket-proxy", None),
            ("tecnativa/docker-socket-proxy-fork", None),
            ("someone/docker-socket-proxy", None),
            ("docker-socket-proxy", None),
            ("traefik:v3", None),
            ("", None),
        ] {
            assert_eq!(image_kind(image), want, "{image}");
        }
    }

    #[test]
    fn each_disqualifier_removes_the_candidate() {
        use crate::compose::image::Origin;
        let mut ok = facts("tecnativa/docker-socket-proxy:0.3");
        ok.image_origin = Origin::Registry;
        assert_eq!(candidate(&ok), Some(ProxyImage::Tecnativa));
        let mut bad = Vec::new();
        for set in [
            |f: &mut ServiceFacts| f.build = true,
            |f: &mut ServiceFacts| f.hooks = true,
            // Not pulled from its registry, absent, not inspected, or an
            // image of its repository is built in the project.
            |f: &mut ServiceFacts| f.image_origin = Origin::Local,
            |f: &mut ServiceFacts| f.image_origin = Origin::Absent,
            |f: &mut ServiceFacts| f.image_origin = Origin::Unchecked,
            |f: &mut ServiceFacts| f.image_built = true,
            |f: &mut ServiceFacts| f.privileged = true,
            |f: &mut ServiceFacts| f.cap_add = vec!["NET_ADMIN".into()],
            |f: &mut ServiceFacts| f.devices = true,
            |f: &mut ServiceFacts| f.host_namespace = true,
            |f: &mut ServiceFacts| f.unconfined = true,
            |f: &mut ServiceFacts| f.group_add = vec!["video".into()],
            |f: &mut ServiceFacts| {
                f.device_requests = vec![crate::compose::extract::DeviceRequest::Runtime(
                    "nvidia".into(),
                )]
            },
            |f: &mut ServiceFacts| f.volumes_from = true,
            |f: &mut ServiceFacts| f.annotations = vec!["cdi.k8s.io/x".into()],
            |f: &mut ServiceFacts| f.image = None,
            |f: &mut ServiceFacts| f.image = Some("alpine".into()),
        ] {
            let mut f = ok.clone();
            set(&mut f);
            bad.push(candidate(&f));
        }
        assert!(bad.iter().all(Option::is_none), "{bad:?}");
    }

    #[test]
    fn tecnativa_tiers() {
        let k = ProxyImage::Tecnativa;
        let mut f = facts("tecnativa/docker-socket-proxy");
        assert_eq!(tier(k, &f), Tier::Read);
        env(&mut f, "CONTAINERS", Some("1"));
        env(&mut f, "POST", Some("0"));
        assert_eq!(tier(k, &f), Tier::Read);
        for w in ["1", "true", "YES", "2", "maybe"] {
            env(&mut f, "POST", Some(w));
            assert_eq!(tier(k, &f), Tier::Write, "POST={w}");
        }
        env(&mut f, "POST", None);
        assert_eq!(tier(k, &f), Tier::Write, "unset is undetermined");
        let mut f = facts("tecnativa/docker-socket-proxy");
        f.command = Some(vec!["sh".into()]);
        assert_eq!(tier(k, &f), Tier::Write);
        let mut f = facts("tecnativa/docker-socket-proxy");
        f.entrypoint = true;
        assert_eq!(tier(k, &f), Tier::Write);
        let mut f = facts("tecnativa/docker-socket-proxy");
        f.environment_unreadable = true;
        assert_eq!(tier(k, &f), Tier::Write);
    }

    #[test]
    fn wollomatic_tiers() {
        let k = ProxyImage::Wollomatic;
        let with = |args: &[&str]| {
            let mut f = facts("wollomatic/socket-proxy:1");
            f.command = Some(args.iter().map(|s| s.to_string()).collect());
            tier(k, &f)
        };
        assert_eq!(with(&[]), Tier::Read);
        assert_eq!(
            with(&[
                "-loglevel=info",
                "-allowGET=/v1\\..{1,2}/(version|containers/.*)"
            ]),
            Tier::Read
        );
        assert_eq!(with(&["-allowPOST="]), Tier::Read);
        assert_eq!(
            with(&["-allowPOST=/v1.*/containers/.*/restart"]),
            Tier::Write
        );
        assert_eq!(with(&["--allowDELETE=.*"]), Tier::Write);
        assert_eq!(with(&["-allowput", ".*"]), Tier::Write);
        assert_eq!(
            with(&["-allowPATCH"]),
            Tier::Write,
            "no value: undetermined"
        );
        let mut f = facts("wollomatic/socket-proxy:1");
        env(&mut f, "SP_ALLOW_GET", Some(".*"));
        assert_eq!(tier(k, &f), Tier::Read);
        env(&mut f, "SP_ALLOW_POST", Some(""));
        assert_eq!(tier(k, &f), Tier::Read);
        env(&mut f, "SP_ALLOW_POST", Some(".*"));
        assert_eq!(tier(k, &f), Tier::Write);
        let mut f = facts("wollomatic/socket-proxy:1");
        f.entrypoint = true;
        assert_eq!(tier(k, &f), Tier::Write);
    }
}
