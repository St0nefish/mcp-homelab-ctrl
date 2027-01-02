//! The docker ops' argv values (§6.5 "Argv"): each is one validated type
//! that becomes exactly one argv element through the sealed
//! [`ArgValue`](crate::exec::ArgValue). A composite element
//! (`label=com.docker.compose.project=<p>`, `until=<N>h`) is built by its
//! type's `to_arg`, never by a `format!` at a call site.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fmt;

use crate::exec::ArgValue;
use crate::exec::cmd::sealed::Sealed;
use crate::proto::docker_ops::{
    ContainerPath, ExecArg, ExecUser, ExecWorkdir, ImageRef, LogTail, PruneHours, Since,
};
use crate::proto::types::{ProjectName, RelPath, ServiceName};

macro_rules! str_value {
    ($($t:ty),* $(,)?) => {$(
        impl Sealed for $t {}
        impl ArgValue for $t {
            fn to_arg(&self) -> Cow<'_, OsStr> {
                Cow::Borrowed(OsStr::new(self.as_str()))
            }
        }
    )*};
}

str_value!(ImageRef, Since, ExecUser, ExecWorkdir, ExecArg);

impl Sealed for LogTail {}
impl ArgValue for LogTail {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(self.get().to_string()))
    }
}

/// A full container id: exactly 64 lowercase hex characters. Only ever
/// built from `docker ps` / `docker inspect` output, never from a request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContainerId(String);

impl ContainerId {
    /// Parse an id docker printed.
    pub fn parse(s: &str) -> Option<Self> {
        (s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContainerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

str_value!(ContainerId);

/// A docker volume name as `docker volume ls` listed it:
/// `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 255 bytes. Only built from docker's
/// own enumeration (§10.1 rule 3); the compose file's spelling is a lookup
/// key into it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VolumeName(String);

impl VolumeName {
    pub fn parse(s: &str) -> Option<Self> {
        crate::proto::types::is_docker_object_name(s).then(|| Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

str_value!(VolumeName);

/// A docker network name as `docker network ls` listed it:
/// `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 255 bytes. Only built from docker's
/// own enumeration (§10.1 rule 3); the compose file's spelling is a lookup
/// key into it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkName(String);

impl NetworkName {
    pub fn parse(s: &str) -> Option<Self> {
        VolumeName::parse(s).map(|v| Self(v.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

str_value!(NetworkName);

/// A full network id: exactly 64 lowercase hex characters. Only ever built
/// from `docker network inspect` output, never from a request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkId(String);

impl NetworkId {
    /// Parse an id docker printed.
    pub fn parse(s: &str) -> Option<Self> {
        ContainerId::parse(s).map(|c| Self(c.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

str_value!(NetworkId);

/// The name `compose.oneshot` gives its one-off container:
/// `<project>-<service>-oneshot-<16 hex>`, the suffix drawn from
/// `getrandom`. Only the helper builds one, so a killed run's container is
/// removed by exactly that name and no other; a request never names a
/// container for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneshotName(String);

impl OneshotName {
    /// A fresh name for a run of `service` in `project`.
    ///
    /// # Errors
    ///
    /// `internal` when `getrandom` fails.
    pub fn generate(
        project: &ProjectName,
        service: &ServiceName,
    ) -> Result<Self, crate::proto::error::HelperError> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd)
            .map_err(|e| crate::proto::error::HelperError::internal(format!("getrandom: {e}")))?;
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self(format!(
            "{}-{}-oneshot-{hex}",
            project.as_str(),
            service.as_str()
        )))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

str_value!(OneshotName);

/// The name `compose.job_start` gives its detached one-off container:
/// `<project>-<service>-job-<16 hex>`, the suffix drawn from `getrandom`.
/// Only the helper builds one: the op's `job_id` is those 16 hex, and a
/// request never names a container for a run. The name is also what
/// `docker.container_remove` (kind `job`) recognises a job container by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobName {
    name: String,
    id: String,
}

impl JobName {
    /// A fresh name for a job of `service` in `project`.
    ///
    /// # Errors
    ///
    /// `internal` when `getrandom` fails.
    pub fn generate(
        project: &ProjectName,
        service: &ServiceName,
    ) -> Result<Self, crate::proto::error::HelperError> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd)
            .map_err(|e| crate::proto::error::HelperError::internal(format!("getrandom: {e}")))?;
        let id: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self {
            name: format!("{}-{}-job-{id}", project.as_str(), service.as_str()),
            id,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// The 16 hex characters the name ends with: the op's `job_id`.
    pub fn id(&self) -> &str {
        &self.id
    }
}

str_value!(JobName);

/// `docker ps --filter` value for a container name: one element, `name=<n>`.
/// Docker matches it as a substring of the name, so a caller that wants one
/// exact name picks it out of the rows. The name here is always the helper's
/// own (`compose.job_start`'s [`JobName`]), never a request's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFilter<'a>(pub &'a str);

impl Sealed for NameFilter<'_> {}
impl ArgValue for NameFilter<'_> {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(format!("name={}", self.0)))
    }
}

/// `docker ps --filter` value for a compose label: one element,
/// `label=com.docker.compose.project=<p>` or `…service=<s>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelFilter {
    Project(ProjectName),
    Service(ServiceName),
}

impl Sealed for LabelFilter {}
impl ArgValue for LabelFilter {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        let (label, value) = match self {
            LabelFilter::Project(p) => ("com.docker.compose.project", p.as_str()),
            LabelFilter::Service(s) => ("com.docker.compose.service", s.as_str()),
        };
        Cow::Owned(OsString::from(format!("label={label}={value}")))
    }
}

/// `docker image prune --filter` value: `until=<N>h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UntilHours(pub PruneHours);

impl Sealed for UntilHours {}
impl ArgValue for UntilHours {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(format!("until={}h", self.0.get())))
    }
}

/// A compose file's name relative to the project directory, for `-f`. The
/// builder refuses one that starts with `-` (it is not an operand).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeFileArg(pub RelPath);

impl Sealed for ComposeFileArg {}
impl ArgValue for ComposeFileArg {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(self.0.as_str()))
    }
}

/// A compose profile name as compose itself reported it
/// (`config --profiles`, or a service's `profiles` in the rendered config):
/// `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 255 bytes, so never `*` and never
/// a flag. Only built from compose's own output (§10.1 rule 3), never from a
/// request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileName(String);

impl ProfileName {
    pub fn parse(s: &str) -> Option<Self> {
        let mut chars = s.chars();
        let ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
            && s.len() <= 255
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        ok.then(|| Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

str_value!(ProfileName);

/// `docker cp`'s `<id>:<path>` operand (`docker.copy_in`, §11.9): the full id
/// the helper resolved, and a path derived from a decoded [`ContainerPath`].
/// Neither half is a caller's raw string — the id comes from `docker ps -a`,
/// the path is the validated one split at its last `/`, so it is absolute and
/// carries no empty, `.` or `..` component and no control character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpEndpoint<'a> {
    id: &'a ContainerId,
    path: &'a str,
}

impl<'a> CpEndpoint<'a> {
    /// `<id>:<path>`: the file itself, for a read.
    pub fn of(id: &'a ContainerId, path: &'a ContainerPath) -> Self {
        Self {
            id,
            path: path.as_str(),
        }
    }

    /// `<id>:<dir>`: the directory that holds `path`, for a write. `docker cp`
    /// unpacks its tar into a directory, so the destination is the parent and
    /// the member name is the file's own name.
    pub fn parent(id: &'a ContainerId, path: &'a ContainerPath) -> Self {
        Self {
            id,
            path: parent_of(path),
        }
    }
}

impl std::fmt::Display for CpEndpoint<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.id.as_str(), self.path)
    }
}

impl Sealed for CpEndpoint<'_> {}
impl ArgValue for CpEndpoint<'_> {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(self.to_string()))
    }
}

/// The two halves of a [`ContainerPath`], as `tar -C <dir> -- <name>` takes
/// them. A directory is absolute; a name can begin with `-`, so it belongs
/// behind the `--`.
pub struct TarDir<'a>(&'a str);
pub struct TarName<'a>(&'a str);

impl TarDir<'_> {
    pub fn as_str(&self) -> &str {
        self.0
    }
}

impl TarName<'_> {
    pub fn as_str(&self) -> &str {
        self.0
    }
}

/// `path` as `tar`'s directory and member.
pub fn tar_parts(path: &ContainerPath) -> (TarDir<'_>, TarName<'_>) {
    (TarDir(parent_of(path)), TarName(basename_of(path)))
}

impl Sealed for TarDir<'_> {}
impl ArgValue for TarDir<'_> {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(self.0))
    }
}

impl Sealed for TarName<'_> {}
impl ArgValue for TarName<'_> {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(self.0))
    }
}

/// The directory that holds `path`: its text up to the last `/`, and `/` for
/// a file at the root. A `ContainerPath` is absolute and never ends in `/`,
/// so the last `/` is never the last byte.
fn parent_of(path: &ContainerPath) -> &str {
    let text = path.as_str();
    match text.rfind('/') {
        Some(i) if i > 0 => &text[..i],
        _ => "/",
    }
}

/// The basename of `path`: the tar member name that lands in
/// [`parent_of`]'s directory. Never empty, for the same reason.
pub fn basename_of(path: &ContainerPath) -> &str {
    let text = path.as_str();
    &text[text.rfind('/').unwrap_or(0) + 1..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names() {
        for good in ["debug", "a", "tools.v2", "x_y-z"] {
            assert!(ProfileName::parse(good).is_some(), "{good:?}");
        }
        for bad in ["", "*", "-x", "--profile", "a b", "_x", "a/b"] {
            assert!(ProfileName::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn composite_elements() {
        let p = LabelFilter::Project(ProjectName::parse("web").unwrap());
        assert_eq!(
            p.to_arg(),
            OsStr::new("label=com.docker.compose.project=web")
        );
        let s = LabelFilter::Service(ServiceName::parse("db").unwrap());
        assert_eq!(
            s.to_arg(),
            OsStr::new("label=com.docker.compose.service=db")
        );
        let u = UntilHours(PruneHours::parse(24).unwrap());
        assert_eq!(u.to_arg(), OsStr::new("until=24h"));
        let n = NameFilter("web-web-job-0123456789abcdef");
        assert_eq!(n.to_arg(), OsStr::new("name=web-web-job-0123456789abcdef"));
    }

    /// A job name is `<project>-<service>-job-<16 lowercase hex>`, and its
    /// `id` is exactly the suffix the name ends with. Two are never equal.
    #[test]
    fn job_names() {
        let p = ProjectName::parse("web").unwrap();
        let s = ServiceName::parse("worker").unwrap();
        let a = JobName::generate(&p, &s).unwrap();
        let b = JobName::generate(&p, &s).unwrap();
        let head = "web-worker-job-";
        for n in [&a, &b] {
            let text = n.as_str();
            let suffix = text.strip_prefix(head).expect(text);
            assert_eq!(suffix.len(), 16, "{n:?}");
            assert_eq!(n.id(), suffix);
            assert!(
                suffix
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
                "{n:?}"
            );
        }
        assert_ne!(a, b);
    }

    #[test]
    fn ids_and_volumes() {
        let id = "a".repeat(64);
        assert!(ContainerId::parse(&id).is_some());
        assert!(ContainerId::parse(&"A".repeat(64)).is_none());
        assert!(ContainerId::parse(&"a".repeat(63)).is_none());
        assert!(VolumeName::parse("web_data").is_some());
        assert!(NetworkName::parse("web_default").is_some());
        assert!(NetworkName::parse("-x").is_none());
        for bad in ["", "-x", "a/b", "a b", "_x"] {
            assert!(VolumeName::parse(bad).is_none(), "{bad:?}");
        }
    }
}
