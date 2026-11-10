//! Docker-socket proxies (§10.3): the service-level half of the
//! recognition. Pure; [`super::bind`] adds the host-path half (the docker
//! socket is the service's only host mount) and the verdict.
//!
//! A service is a proxy by its definition alone, whatever image it runs:
//! nothing about it widens what the container can reach (not `privileged`,
//! no `cap_add`, no `devices`, no host namespace, no unconfined
//! `security_opt`, no `group_add`, no device request, no `annotations`, no
//! `volumes_from`, no lifecycle hook). The helper never judges the image
//! (CLAUDE.md, "Image Tags: The Owner's Policy"): which image a proxy runs
//! is the project's, and the socket it mounts is contained as an item
//! instead (an elevated [`crate::baseline::item::Item::SocketProxy`] for a
//! tenant, admitted only by a baseline that holds it under the service's
//! recorded definition: no allowance field admits the docker socket).
//!
//! Its tier says whether the definition configures it to forward writes,
//! read from its environment and `command` under the conventions socket
//! proxies use ([`tier`]); a tier that cannot be read is [`Tier::Write`].
//! The tier is what the definition asks for, not a property of the image:
//! the helper does not vouch that an image honours it. It is reported (the
//! item, the approval summary) and tells a `read` item from a `write` one in
//! the baseline; it never admits anything.

use super::extract::ServiceFacts;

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

/// Whether the service, apart from its host paths, is a socket proxy:
/// nothing in its definition widens what the container can reach.
pub fn candidate(f: &ServiceFacts) -> bool {
    !(f.hooks
        || f.privileged
        || !f.cap_add.is_empty()
        || f.devices
        || f.host_namespace
        || f.unconfined
        || !f.group_add.is_empty()
        || !f.device_requests.is_empty()
        || !f.annotations.is_empty()
        || f.volumes_from)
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

/// The write methods a proxy can be opened for.
const WRITES: &[&str] = &["POST", "PUT", "DELETE", "PATCH"];

/// The proxy's tier, from its environment and `command`, whatever its
/// image. `read` only when nothing opens a write under either convention
/// socket proxies are configured by:
///
/// - `POST` unset or false (`tecnativa/docker-socket-proxy`'s switch);
/// - no `SP_ALLOW_<METHOD>` of a write method set non-empty, and no
///   `-allow<METHOD>=<regex>` (or `-allow<METHOD> <regex>`) flag of one in
///   `command` with a non-empty value (`wollomatic/socket-proxy`'s);
/// - no replaced `entrypoint`, a readable environment, and a `command` of
///   flags only (each argument a `-flag`, or the value that follows a flag
///   given without `=`): a positional argument runs something else.
pub fn tier(f: &ServiceFacts) -> Tier {
    if f.entrypoint || f.environment_unreadable {
        return Tier::Write;
    }
    match f.environment.get("POST") {
        None => {}
        Some(Some(v)) if truthy(v) == Some(false) => {}
        Some(_) => return Tier::Write,
    }
    for m in WRITES {
        match f.environment.get(&format!("SP_ALLOW_{m}")) {
            None => {}
            Some(Some(v)) if v.is_empty() => {}
            Some(_) => return Tier::Write,
        }
    }
    let args = f.command.as_deref().unwrap_or_default();
    let mut value_of: Option<&str> = None;
    for (i, arg) in args.iter().enumerate() {
        if value_of.take().is_some() {
            continue;
        }
        let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            // A positional argument: the command is not the proxy's flags.
            return Tier::Write;
        };
        let (name, value) = match flag.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (flag, None),
        };
        if value.is_none() && args.get(i + 1).is_some_and(|a| !a.starts_with('-')) {
            value_of = Some(name);
        }
        let opens_write = WRITES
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

    /// The image is never part of the recognition: any image, a local
    /// build, a digest or none is judged by its definition alone.
    #[test]
    fn any_image_is_a_candidate_by_its_definition() {
        for image in [
            "tecnativa/docker-socket-proxy:0.3",
            "wollomatic/socket-proxy:1",
            "evil.example/tecnativa/docker-socket-proxy",
            "someone/docker-socket-proxy",
            "alpine",
            "",
        ] {
            assert!(candidate(&facts(image)), "{image}");
        }
        let mut built = facts("localproxy");
        built.build = true;
        built.image_built = true;
        assert!(candidate(&built));
        assert!(candidate(&ServiceFacts::default()));
    }

    #[test]
    fn each_disqualifier_removes_the_candidate() {
        let ok = facts("wollomatic/socket-proxy:1");
        assert!(candidate(&ok));
        for set in [
            |f: &mut ServiceFacts| f.hooks = true,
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
        ] {
            let mut f = ok.clone();
            set(&mut f);
            assert!(!candidate(&f), "{f:?}");
        }
    }

    #[test]
    fn the_post_switch() {
        let mut f = facts("anything");
        assert_eq!(tier(&f), Tier::Read);
        env(&mut f, "CONTAINERS", Some("1"));
        env(&mut f, "POST", Some("0"));
        assert_eq!(tier(&f), Tier::Read);
        for w in ["1", "true", "YES", "2", "maybe"] {
            env(&mut f, "POST", Some(w));
            assert_eq!(tier(&f), Tier::Write, "POST={w}");
        }
        env(&mut f, "POST", None);
        assert_eq!(tier(&f), Tier::Write, "unset is undetermined");
        let mut f = facts("anything");
        f.command = Some(vec!["sh".into()]);
        assert_eq!(tier(&f), Tier::Write, "a positional argument");
        let mut f = facts("anything");
        f.entrypoint = true;
        assert_eq!(tier(&f), Tier::Write);
        let mut f = facts("anything");
        f.environment_unreadable = true;
        assert_eq!(tier(&f), Tier::Write);
    }

    #[test]
    fn the_allow_flags_and_variables() {
        let with = |args: &[&str]| {
            let mut f = facts("anything");
            f.command = Some(args.iter().map(|s| s.to_string()).collect());
            tier(&f)
        };
        assert_eq!(with(&[]), Tier::Read);
        assert_eq!(
            with(&[
                "-loglevel=info",
                "-allowGET=/v1\\..{1,2}/(version|containers/.*)"
            ]),
            Tier::Read
        );
        assert_eq!(with(&["-allowGET", ".*", "-allowfrom=proxy"]), Tier::Read);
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
        assert_eq!(
            with(&["-c", "x", "sh"]),
            Tier::Write,
            "a positional argument"
        );
        let mut f = facts("anything");
        env(&mut f, "SP_ALLOW_GET", Some(".*"));
        assert_eq!(tier(&f), Tier::Read);
        env(&mut f, "SP_ALLOW_POST", Some(""));
        assert_eq!(tier(&f), Tier::Read);
        env(&mut f, "SP_ALLOW_POST", Some(".*"));
        assert_eq!(tier(&f), Tier::Write);
    }
}
