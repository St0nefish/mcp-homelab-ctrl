//! Registry manifest lookup for the update check, from the controller.
//!
//! The node helper never talks to a registry: whether a newer image exists is
//! asked here, over the OCI distribution API, and compared with the image id
//! and `RepoDigests` the node's `docker.image_inspect` reports. Digests are
//! only compared; nothing is pinned or run by digest.
//!
//! A lookup is `GET /v2/<repository>/manifests/<tag>` with the manifest and
//! index media types in `Accept`. A `401` answered with a `Bearer` challenge
//! (`WWW-Authenticate: Bearer realm=…,service=…,scope=…`) fetches a token
//! from the realm — anonymously, or with the registry's credentials when the
//! auth file has them — and retries; a `Basic` challenge retries with the
//! credentials. The digest served for the tag is the response's
//! `Docker-Content-Digest`, or the sha256 of the body when the header is
//! missing or malformed. An index (multi-platform list) is resolved to the
//! entry for the node image's own os/architecture/variant.
//!
//! # Comparison
//!
//! What the image id is depends on the node's image store: the classic store's
//! is the image's config digest, the containerd store's is the digest of the
//! index or manifest that was pulled. With `D` the digest served for the tag,
//! `P` the platform's manifest digest (`D` for a single manifest), `C` its
//! config digest, and `R` the digests of the `RepoDigests` entries naming the
//! same repository, the first rule that applies decides:
//!
//! 1. `D` is in `R` or is the local id: no update.
//! 2. `C` is the local id, or `P` is the local id or in `R`: no update.
//! 3. The local id is no `RepoDigests` digest (the classic store, or none
//!    recorded): update.
//! 4. Otherwise (the containerd store): a tag serving a single manifest is an
//!    update. For a tag serving an index, the previous one is fetched by the
//!    local id; an index whose entry for this platform is `P` is no update (it
//!    changed only for another platform or an attestation), anything else is.
//!    A local id the registry does not serve (the index was replaced since, or
//!    the image was built locally) cannot be compared
//!    ([`RegistryError::PreviousIndexGone`]).
//!
//! A platform manifest is fetched by digest only when rules 1 and `P` did not
//! decide, so a current image costs one manifest request.
//!
//! Configuration, from the environment of the controller process:
//!
//! - [`AUTH_FILE_ENV`] names a docker `config.json`-shaped file of
//!   credentials; unset, every lookup is anonymous.
//! - [`INSECURE_ENV`] lists, comma-separated, the registries (`host` or
//!   `host:port`, as written in image references) that are asked over plain
//!   HTTP. Every other registry is asked over HTTPS only.
//!
//! A registry on a loopback host (`localhost`, `127.0.0.0/8`, `::1`) names the
//! node's own registry; asked from the controller it would reach the
//! controller instead, so it is refused ([`RegistryError::NodeLocal`]) without
//! a request.
//!
//! A response body is read through [`read_json_capped`]: a manifest or index
//! over [`MANIFEST_MAX_BYTES`], or a token response over [`TOKEN_MAX_BYTES`],
//! is refused ([`RegistryError::TooLarge`]) without being buffered whole.
//!
//! Each request has [`CONNECT_TIMEOUT`] to connect and [`REQUEST_TIMEOUT`] in
//! all; one lookup, every request of it included, has [`LOOKUP_DEADLINE`].

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, CONTENT_TYPE, WWW_AUTHENTICATE};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

/// The environment variable naming the registry auth file: docker's
/// `config.json` shape, `{"auths": {"<registry>": {"auth": "<base64 user:password>"}}}`
/// (or `username` and `password` in place of `auth`).
pub const AUTH_FILE_ENV: &str = "HL_REGISTRY_AUTH_FILE";

/// The environment variable listing the registries asked over plain HTTP:
/// comma-separated `host` or `host:port`, matched against the registry part
/// of an image reference exactly.
pub const INSECURE_ENV: &str = "HL_REGISTRY_INSECURE";

/// The registry docker names `docker.io`, and the host serving its API.
const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_API: &str = "registry-1.docker.io";

/// The response header naming the served manifest's digest.
const CONTENT_DIGEST: &str = "docker-content-digest";

/// Media types a manifest lookup accepts: an index or a single manifest,
/// OCI or docker schema 2.
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

const INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];

/// The largest manifest or index body a lookup reads.
pub const MANIFEST_MAX_BYTES: usize = 4 * 1024 * 1024;
/// The largest token response a lookup reads.
pub const TOKEN_MAX_BYTES: usize = 64 * 1024;

/// How long one registry request may take to connect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one registry request may take in all.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one lookup — every request of it — may take.
pub const LOOKUP_DEADLINE: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The auth file named by [`AUTH_FILE_ENV`] could not be used.
#[derive(Debug, thiserror::Error)]
pub enum AuthFileError {
    #[error("{AUTH_FILE_ENV} names {}, which cannot be read", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{AUTH_FILE_ENV} names {}, which is not a docker auth file", path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: AuthParseError,
    },
}

/// Text that is not a usable docker `config.json`.
#[derive(Debug, thiserror::Error)]
pub enum AuthParseError {
    #[error("not JSON")]
    Json(#[source] serde_json::Error),
    #[error("`auths` is not an object")]
    AuthsNotObject,
    #[error("auths.{key}.auth is not base64")]
    AuthBase64 {
        key: String,
        #[source]
        source: base64::DecodeError,
    },
    #[error("auths.{key}.auth is not UTF-8")]
    AuthUtf8 {
        key: String,
        #[source]
        source: std::string::FromUtf8Error,
    },
    #[error("auths.{key}.auth is not user:password")]
    AuthNotUserPassword { key: String },
}

/// The registry configuration of the environment could not be used.
#[derive(Debug, thiserror::Error)]
pub enum RegistryConfigError {
    #[error(transparent)]
    AuthFile(#[from] AuthFileError),
    #[error("{INSECURE_ENV}: '{entry}' is not a registry host or host:port")]
    InsecureEntry { entry: String },
    #[error("the registry HTTP client cannot be built")]
    Client(#[source] reqwest::Error),
}

/// One manifest lookup failed.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("'{0}' is not an image reference a registry can be asked about")]
    Reference(String),
    #[error(
        "'{image}' names the registry {registry}, which is the node's own loopback; \
         the controller cannot ask it"
    )]
    NodeLocal { image: String, registry: String },
    #[error("request to {url} failed")]
    Http {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("reading the response of {url} failed")]
    Body {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("{url}: the response is larger than the {limit}-byte limit")]
    TooLarge { url: String, limit: usize },
    #[error("{url}: HTTP {status}")]
    Status { url: String, status: u16 },
    #[error("{url}: unsupported authentication challenge '{challenge}'")]
    Challenge { url: String, challenge: String },
    #[error(
        "{url}: the token realm {realm} is plain HTTP and {registry} is not listed in {INSECURE_ENV}"
    )]
    InsecureRealm {
        url: String,
        realm: String,
        registry: String,
    },
    #[error("{url}: the registry asks for credentials and the auth file has none for {registry}")]
    NoCredentials { url: String, registry: String },
    #[error("{url}: the token response carried no token")]
    NoToken { url: String },
    #[error("{url}: unrecognised manifest: {message}")]
    Manifest { url: String, message: String },
    #[error("{image}: the index has no manifest for {platform}")]
    NoPlatform { image: String, platform: String },
    #[error(
        "{url}: the registry does not serve the local image's digest (replaced since, or built \
         locally), so it cannot be compared"
    )]
    PreviousIndexGone { url: String },
    #[error("{image}: the lookup took longer than {}s", deadline.as_secs())]
    Deadline { image: String, deadline: Duration },
}

/// What kind of failure a lookup was: the answer to "why couldn't the
/// registry tell?", stable for machine consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryErrorKind {
    /// Credentials missing or refused (`401`/`403`, a challenge with no
    /// credentials for it).
    Auth,
    /// The registry could not be reached (connect, TLS, reset).
    Unreachable,
    /// A request or the whole lookup ran out of time.
    Timeout,
    /// The registry has no such repository or tag (`404`), or does not serve
    /// the local image's digest, which the comparison needs.
    NotFound,
    /// The registry is throttling (`429`).
    RateLimited,
    /// Any other HTTP status.
    RegistryError,
    /// An answer this client does not understand.
    Protocol,
    /// The index has no manifest for the node image's platform.
    NoPlatform,
    /// Not an image reference a registry can be asked about.
    InvalidReference,
    /// A loopback registry: the node's own, not reachable from here.
    NodeLocalRegistry,
}

impl RegistryError {
    pub fn kind(&self) -> RegistryErrorKind {
        use RegistryErrorKind as K;
        match self {
            Self::Reference(_) => K::InvalidReference,
            Self::NodeLocal { .. } => K::NodeLocalRegistry,
            Self::Http { source, .. } if source.is_timeout() => K::Timeout,
            Self::Http { .. } => K::Unreachable,
            Self::Body { source, .. } if source.is_timeout() => K::Timeout,
            Self::Body { .. } => K::Protocol,
            Self::Status { status, .. } => match *status {
                401 | 403 => K::Auth,
                404 => K::NotFound,
                429 => K::RateLimited,
                _ => K::RegistryError,
            },
            Self::Challenge { .. }
            | Self::InsecureRealm { .. }
            | Self::NoToken { .. }
            | Self::TooLarge { .. }
            | Self::Manifest { .. } => K::Protocol,
            Self::NoCredentials { .. } => K::Auth,
            Self::PreviousIndexGone { .. } => K::NotFound,
            Self::NoPlatform { .. } => K::NoPlatform,
            Self::Deadline { .. } => K::Timeout,
        }
    }
}

// ---------------------------------------------------------------------------
// Image reference
// ---------------------------------------------------------------------------

/// An image reference resolved the way docker resolves it: a registry
/// (`docker.io` when the first component is not a host), a repository
/// (`library/` prefixed for an official docker.io image), and a tag
/// (`latest` when absent) or digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

impl Reference {
    pub fn parse(image: &str) -> Option<Self> {
        let (name, digest) = match image.split_once('@') {
            Some((n, d)) => (n, Some(d)),
            None => (image, None),
        };
        // A tag follows the last `:` that comes after the last `/`; an
        // earlier `:` is a registry port.
        let (name, tag) = match name.rfind(':') {
            Some(i) if !name[i..].contains('/') => (&name[..i], Some(&name[i + 1..])),
            _ => (name, None),
        };
        if name.is_empty() || tag == Some("") || digest == Some("") {
            return None;
        }
        let (registry, repository) = match name.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_string(), rest.to_string())
            }
            _ => (DOCKER_HUB.to_string(), name.to_string()),
        };
        if repository.is_empty() {
            return None;
        }
        let repository = if registry == DOCKER_HUB && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        let reference = digest.or(tag).unwrap_or("latest").to_string();
        Some(Self {
            registry,
            repository,
            reference,
        })
    }
}

/// The host of a registry (`host`, `host:port`, `[v6]:port`), port removed.
fn registry_host(registry: &str) -> &str {
    if let Some(rest) = registry.strip_prefix('[') {
        return rest.split_once(']').map_or(rest, |(h, _)| h);
    }
    registry.rsplit_once(':').map_or(registry, |(h, _)| h)
}

/// `true` when `registry` is a loopback (or unspecified) host: asked from the
/// controller, it reaches the controller rather than the node that named it.
fn is_node_local(registry: &str) -> bool {
    let host = registry_host(registry);
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// The platform of the node's image, from `docker.image_inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub os: String,
    pub arch: String,
    pub variant: Option<String>,
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.os, self.arch)?;
        if let Some(v) = &self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}

/// The node's local image for a reference, from `docker.image_inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalImage {
    /// The image id.
    pub id: String,
    /// `RepoDigests`: `repository@digest` entries.
    pub repo_digests: Vec<String>,
    pub platform: Platform,
}

impl LocalImage {
    /// The digests of the `RepoDigests` entries naming `r`'s repository.
    fn digests_of(&self, r: &Reference) -> HashSet<String> {
        self.repo_digests
            .iter()
            .filter(|e| e.contains('@'))
            .filter_map(|e| Reference::parse(e))
            .filter(|e| e.registry == r.registry && e.repository == r.repository)
            .map(|e| e.reference)
            .collect()
    }

    /// Whether the id is the digest of any `RepoDigests` entry: the image is
    /// identified by what was pulled (the containerd store).
    fn id_is_a_repo_digest(&self) -> bool {
        self.repo_digests
            .iter()
            .any(|e| e.split_once('@').is_some_and(|(_, d)| d == self.id))
    }
}

/// The registry's answer about a local image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// The digest served for the tag.
    pub digest: String,
    /// Whether the tag holds a different image for the local image's platform.
    pub update_available: bool,
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Registry credentials, by registry (`docker.io` for Docker Hub).
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    by_registry: HashMap<String, (String, String)>,
}

impl Credentials {
    /// The credentials of the file named by [`AUTH_FILE_ENV`]; none when the
    /// variable is unset.
    pub fn from_env() -> Result<Self, AuthFileError> {
        match std::env::var_os(AUTH_FILE_ENV) {
            None => Ok(Self::default()),
            Some(p) => Self::load(Path::new(&p)),
        }
    }

    pub fn load(path: &Path) -> Result<Self, AuthFileError> {
        let text = std::fs::read_to_string(path).map_err(|source| AuthFileError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text).map_err(|source| AuthFileError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Parse docker's `config.json` shape. An entry with neither `auth` nor
    /// `username`/`password` (a credential helper's) is skipped.
    pub fn parse(text: &str) -> Result<Self, AuthParseError> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(AuthParseError::Json)?;
        let mut by_registry = HashMap::new();
        let Some(auths) = v.get("auths") else {
            return Ok(Self { by_registry });
        };
        let auths = auths.as_object().ok_or(AuthParseError::AuthsNotObject)?;
        for (key, entry) in auths {
            let creds = if let Some(auth) = entry.get("auth").and_then(|a| a.as_str()) {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(auth)
                    .map_err(|source| AuthParseError::AuthBase64 {
                        key: key.clone(),
                        source,
                    })?;
                let raw = String::from_utf8(raw).map_err(|source| AuthParseError::AuthUtf8 {
                    key: key.clone(),
                    source,
                })?;
                let (user, pass) = raw
                    .split_once(':')
                    .ok_or_else(|| AuthParseError::AuthNotUserPassword { key: key.clone() })?;
                (user.to_string(), pass.to_string())
            } else if let (Some(u), Some(p)) = (
                entry.get("username").and_then(|u| u.as_str()),
                entry.get("password").and_then(|p| p.as_str()),
            ) {
                (u.to_string(), p.to_string())
            } else {
                continue;
            };
            by_registry.insert(registry_of_key(key), creds);
        }
        Ok(Self { by_registry })
    }

    fn get(&self, registry: &str) -> Option<&(String, String)> {
        self.by_registry.get(registry)
    }
}

/// The registry an `auths` key names: the host of a URL key, with docker's
/// own aliases for Docker Hub folded to `docker.io`.
fn registry_of_key(key: &str) -> String {
    let host = key
        .strip_prefix("https://")
        .or_else(|| key.strip_prefix("http://"))
        .unwrap_or(key);
    let host = host.split('/').next().unwrap_or(host);
    match host {
        "index.docker.io" | DOCKER_HUB_API => DOCKER_HUB.to_string(),
        h => h.to_string(),
    }
}

/// Parse [`INSECURE_ENV`]'s value: comma-separated `host` or `host:port`.
/// Whitespace around an entry is the operator's formatting and is dropped; an
/// empty entry, a scheme, a path or any other character is refused.
pub fn parse_insecure(value: &str) -> Result<HashSet<String>, RegistryConfigError> {
    let mut out = HashSet::new();
    if value.trim().is_empty() {
        return Ok(out);
    }
    for entry in value.split(',') {
        let e = entry.trim();
        let ok = !e.is_empty()
            && e.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
        if !ok {
            return Err(RegistryConfigError::InsecureEntry {
                entry: entry.to_string(),
            });
        }
        out.insert(e.to_string());
    }
    Ok(out)
}

/// What a [`RegistryClient`] is built from.
#[derive(Debug, Clone, Default)]
pub struct RegistryConfig {
    pub credentials: Credentials,
    /// Registries asked over plain HTTP; every other one over HTTPS only.
    pub insecure: HashSet<String>,
}

impl RegistryConfig {
    /// The configuration of [`AUTH_FILE_ENV`] and [`INSECURE_ENV`].
    pub fn from_env() -> Result<Self, RegistryConfigError> {
        let credentials = Credentials::from_env()?;
        let insecure = match std::env::var(INSECURE_ENV) {
            Ok(v) => parse_insecure(&v)?,
            Err(std::env::VarError::NotPresent) => HashSet::new(),
            Err(std::env::VarError::NotUnicode(v)) => {
                return Err(RegistryConfigError::InsecureEntry {
                    entry: v.to_string_lossy().into_owned(),
                });
            }
        };
        Ok(Self {
            credentials,
            insecure,
        })
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

enum Auth {
    Bearer(String),
    Basic(String, String),
}

/// Build the HTTP client from `builder`; a failure is an error, never a
/// fallback to a client without the timeouts.
fn build_http(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, RegistryConfigError> {
    builder
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(RegistryConfigError::Client)
}

/// Asks registries whether a tag holds a newer image than the local one.
pub struct RegistryClient {
    http: reqwest::Client,
    creds: Credentials,
    insecure: HashSet<String>,
    deadline: Duration,
    /// The host serving a registry, in place of the registry's own (tests).
    endpoints: HashMap<String, String>,
}

impl RegistryClient {
    pub fn new(config: RegistryConfig) -> Result<Self, RegistryConfigError> {
        Ok(Self {
            http: build_http(reqwest::Client::builder())?,
            creds: config.credentials,
            insecure: config.insecure,
            deadline: LOOKUP_DEADLINE,
            endpoints: HashMap::new(),
        })
    }

    /// A client with the configuration of the environment.
    pub fn from_env() -> Result<Self, RegistryConfigError> {
        Self::new(RegistryConfig::from_env()?)
    }

    /// Serve `registry` from `host` (`127.0.0.1:5000`); the scheme is still
    /// the registry's own, by [`INSECURE_ENV`].
    #[cfg(test)]
    pub(crate) fn with_endpoint(mut self, registry: &str, host: &str) -> Self {
        self.endpoints
            .insert(registry.to_string(), host.to_string());
        self
    }

    #[cfg(test)]
    pub(crate) fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    fn is_insecure(&self, registry: &str) -> bool {
        self.insecure.contains(registry)
    }

    fn base(&self, r: &Reference) -> String {
        let host = match self.endpoints.get(&r.registry) {
            Some(h) => h.as_str(),
            None if r.registry == DOCKER_HUB => DOCKER_HUB_API,
            None => r.registry.as_str(),
        };
        let scheme = if self.is_insecure(&r.registry) {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{host}")
    }

    /// Compare what the registry serves for `image` with `local` (the module
    /// docs' rules), within the lookup deadline.
    pub async fn compare(
        &self,
        image: &str,
        local: &LocalImage,
    ) -> Result<Comparison, RegistryError> {
        let r =
            Reference::parse(image).ok_or_else(|| RegistryError::Reference(image.to_string()))?;
        if is_node_local(&r.registry) {
            return Err(RegistryError::NodeLocal {
                image: image.to_string(),
                registry: r.registry,
            });
        }
        tokio::time::timeout(self.deadline, self.lookup(image, &r, local))
            .await
            .unwrap_or_else(|_| {
                Err(RegistryError::Deadline {
                    image: image.to_string(),
                    deadline: self.deadline,
                })
            })
    }

    async fn lookup(
        &self,
        image: &str,
        r: &Reference,
        local: &LocalImage,
    ) -> Result<Comparison, RegistryError> {
        let base = self.base(r);
        let manifest_url =
            |reference: &str| format!("{base}/v2/{}/manifests/{reference}", r.repository);
        let mut auth = None;
        let url = manifest_url(&r.reference);
        let served = self.fetch(r, &url, &mut auth).await?;
        let answer = |update_available| {
            Ok(Comparison {
                digest: served.digest.clone(),
                update_available,
            })
        };

        let pulled = local.digests_of(r);
        let is_local = |d: &str| d == local.id || pulled.contains(d);
        if is_local(&served.digest) {
            return answer(false);
        }
        let index = is_index(&served);
        let platform_digest = if index {
            let digest = pick_platform(&served, &local.platform).ok_or_else(|| {
                RegistryError::NoPlatform {
                    image: image.to_string(),
                    platform: local.platform.to_string(),
                }
            })?;
            if is_local(&digest) {
                return answer(false);
            }
            let url = manifest_url(&digest);
            let manifest = self.fetch(r, &url, &mut auth).await?;
            if config_digest_of(&url, &manifest)? == local.id {
                return answer(false);
            }
            digest
        } else {
            if config_digest_of(&url, &served)? == local.id {
                return answer(false);
            }
            served.digest.clone()
        };
        if !index || !local.id_is_a_repo_digest() {
            return answer(true);
        }
        let url = manifest_url(&local.id);
        let previous = match self.fetch(r, &url, &mut auth).await {
            Err(RegistryError::Status { status: 404, url }) => {
                return Err(RegistryError::PreviousIndexGone { url });
            }
            other => other?,
        };
        answer(
            !is_index(&previous)
                || pick_platform(&previous, &local.platform) != Some(platform_digest),
        )
    }

    /// GET a manifest, authorizing on a `401` once; `auth` carries the
    /// authorization to the next request of the same lookup.
    async fn fetch(
        &self,
        r: &Reference,
        url: &str,
        auth: &mut Option<Auth>,
    ) -> Result<Manifest, RegistryError> {
        let mut resp = self.get(url, auth.as_ref()).await?;
        if resp.status() == StatusCode::UNAUTHORIZED && auth.is_none() {
            let challenge = resp
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            // A 401 without a challenge is a plain refusal.
            if let Some(challenge) = challenge {
                *auth = Some(self.authorize(r, url, &challenge).await?);
                resp = self.get(url, auth.as_ref()).await?;
            }
        }
        if !resp.status().is_success() {
            return Err(RegistryError::Status {
                url: url.to_string(),
                status: resp.status().as_u16(),
            });
        }
        let media_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or(v).to_string());
        let declared = resp
            .headers()
            .get(CONTENT_DIGEST)
            .and_then(|v| v.to_str().ok())
            .filter(|v| is_digest(v))
            .map(str::to_string);
        let raw = read_capped(resp, url, MANIFEST_MAX_BYTES).await?;
        let digest = declared.unwrap_or_else(|| body_digest(&raw));
        let body = parse_json(&raw, url)?;
        Ok(Manifest {
            media_type,
            digest,
            body,
        })
    }

    async fn get(
        &self,
        url: &str,
        auth: Option<&Auth>,
    ) -> Result<reqwest::Response, RegistryError> {
        let mut req = self.http.get(url).header(ACCEPT, MANIFEST_ACCEPT);
        match auth {
            Some(Auth::Bearer(t)) => req = req.bearer_auth(t),
            Some(Auth::Basic(u, p)) => req = req.basic_auth(u, Some(p)),
            None => {}
        }
        req.send().await.map_err(|e| RegistryError::Http {
            url: url.to_string(),
            source: e,
        })
    }

    /// Answer a `WWW-Authenticate` challenge.
    async fn authorize(
        &self,
        r: &Reference,
        url: &str,
        challenge: &str,
    ) -> Result<Auth, RegistryError> {
        let creds = self.creds.get(&r.registry);
        let (scheme, params) = challenge.split_once(' ').unwrap_or((challenge, ""));
        if scheme.eq_ignore_ascii_case("basic") {
            let (u, p) = creds.ok_or_else(|| RegistryError::NoCredentials {
                url: url.to_string(),
                registry: r.registry.clone(),
            })?;
            return Ok(Auth::Basic(u.clone(), p.clone()));
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(RegistryError::Challenge {
                url: url.to_string(),
                challenge: challenge.to_string(),
            });
        }
        let params = challenge_params(params);
        let realm = params
            .get("realm")
            .ok_or_else(|| RegistryError::Challenge {
                url: url.to_string(),
                challenge: challenge.to_string(),
            })?;
        // Credentials go to the realm; plain HTTP only where the operator
        // accepted it for this registry.
        let realm_is_https = realm
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
        if !realm_is_https && !self.is_insecure(&r.registry) {
            return Err(RegistryError::InsecureRealm {
                url: url.to_string(),
                realm: realm.clone(),
                registry: r.registry.clone(),
            });
        }
        let scope = params
            .get("scope")
            .cloned()
            .unwrap_or_else(|| format!("repository:{}:pull", r.repository));
        let mut query = vec![("scope", scope)];
        if let Some(service) = params.get("service") {
            query.push(("service", service.clone()));
        }
        let mut req = self.http.get(realm).query(&query);
        if let Some((u, p)) = creds {
            req = req.basic_auth(u, Some(p));
        }
        let resp = req.send().await.map_err(|e| RegistryError::Http {
            url: realm.clone(),
            source: e,
        })?;
        if !resp.status().is_success() {
            return Err(RegistryError::Status {
                url: realm.clone(),
                status: resp.status().as_u16(),
            });
        }
        let body = read_json_capped(resp, realm, TOKEN_MAX_BYTES).await?;
        body.get("token")
            .or_else(|| body.get("access_token"))
            .and_then(|t| t.as_str())
            .filter(|t| !t.is_empty())
            .map(|t| Auth::Bearer(t.to_string()))
            .ok_or_else(|| RegistryError::NoToken { url: realm.clone() })
    }
}

/// Whether `value` is a well-formed `sha256:` or `sha512:` digest.
fn is_digest(value: &str) -> bool {
    value.split_once(':').is_some_and(|(algorithm, hex)| {
        let length = match algorithm {
            "sha256" => 64,
            "sha512" => 128,
            _ => return false,
        };
        hex.len() == length && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The `sha256:` digest of a manifest's bytes, as a registry computes it.
pub(crate) fn body_digest(body: &[u8]) -> String {
    let hex: String = Sha256::digest(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// [`read_capped`], parsed as JSON.
async fn read_json_capped(
    resp: reqwest::Response,
    url: &str,
    limit: usize,
) -> Result<serde_json::Value, RegistryError> {
    parse_json(&read_capped(resp, url, limit).await?, url)
}

fn parse_json(body: &[u8], url: &str) -> Result<serde_json::Value, RegistryError> {
    serde_json::from_slice(body).map_err(|e| RegistryError::Manifest {
        url: url.to_string(),
        message: format!("the response is not JSON: {e}"),
    })
}

/// Read a response body, holding at most `limit` bytes of it.
///
/// A declared `Content-Length` over the limit is refused before the body is
/// read; otherwise the body is read chunk by chunk and refused as soon as the
/// running total passes the limit, so an endless or oversized body is never
/// buffered whole.
async fn read_capped(
    mut resp: reqwest::Response,
    url: &str,
    limit: usize,
) -> Result<Vec<u8>, RegistryError> {
    let too_large = || RegistryError::TooLarge {
        url: url.to_string(),
        limit,
    };
    if resp
        .content_length()
        .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > limit))
    {
        return Err(too_large());
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|source| RegistryError::Body {
        url: url.to_string(),
        source,
    })? {
        if body.len() + chunk.len() > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The `key="value"` parameters of a challenge. A quoted value may hold a
/// comma (`scope="repository:a:pull,push"`).
fn challenge_params(s: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = s;
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        let Some((key, after)) = rest.split_once('=') else {
            break;
        };
        let (value, next) = if let Some(q) = after.strip_prefix('"') {
            match q.split_once('"') {
                Some((v, n)) => (v, n),
                None => (q, ""),
            }
        } else {
            match after.split_once(',') {
                Some((v, n)) => (v, n),
                None => (after, ""),
            }
        };
        out.insert(key.trim().to_ascii_lowercase(), value.to_string());
        rest = next;
    }
    out
}

struct Manifest {
    media_type: Option<String>,
    /// The digest the registry serves this manifest under.
    digest: String,
    body: serde_json::Value,
}

fn is_index(m: &Manifest) -> bool {
    let media = m
        .media_type
        .as_deref()
        .or_else(|| m.body.get("mediaType").and_then(|t| t.as_str()));
    match media {
        Some(t) if INDEX_TYPES.contains(&t) => true,
        Some(_) => false,
        None => m.body.get("manifests").is_some(),
    }
}

fn config_digest_of(url: &str, m: &Manifest) -> Result<String, RegistryError> {
    m.body
        .pointer("/config/digest")
        .and_then(|d| d.as_str())
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .ok_or_else(|| RegistryError::Manifest {
            url: url.to_string(),
            message: "no config.digest".to_string(),
        })
}

/// The digest of the index entry for `platform`. When the node image has a
/// variant, the entry must carry the same one, so `linux/arm/v6` is never
/// taken for `linux/arm/v7`.
fn pick_platform(index: &Manifest, platform: &Platform) -> Option<String> {
    index
        .body
        .get("manifests")?
        .as_array()?
        .iter()
        .find(|e| {
            let p = &e["platform"];
            p["os"].as_str() == Some(platform.os.as_str())
                && p["architecture"].as_str() == Some(platform.arch.as_str())
                && platform
                    .variant
                    .as_deref()
                    .is_none_or(|v| p["variant"].as_str() == Some(v))
        })
        .and_then(|e| e["digest"].as_str())
        .map(str::to_string)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::{Request, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode as AxStatus};
    use axum::response::{IntoResponse, Response};

    // ── Reference ──────────────────────────────────────────────────────────

    fn r(registry: &str, repository: &str, reference: &str) -> Reference {
        Reference {
            registry: registry.into(),
            repository: repository.into(),
            reference: reference.into(),
        }
    }

    #[test]
    fn references_resolve_as_docker_does() {
        for (image, want) in [
            ("nginx", r("docker.io", "library/nginx", "latest")),
            ("nginx:1.27", r("docker.io", "library/nginx", "1.27")),
            ("traefik/whoami:v1", r("docker.io", "traefik/whoami", "v1")),
            ("ghcr.io/a/b:tag", r("ghcr.io", "a/b", "tag")),
            ("localhost/x", r("localhost", "x", "latest")),
            ("registry:5000/x/y", r("registry:5000", "x/y", "latest")),
            ("registry:5000/x:1", r("registry:5000", "x", "1")),
            (
                "ghcr.io/a/b:t@sha256:abc",
                r("ghcr.io", "a/b", "sha256:abc"),
            ),
        ] {
            assert_eq!(Reference::parse(image), Some(want), "{image}");
        }
        for bad in ["", "x:", "x@", "ghcr.io/"] {
            assert_eq!(Reference::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn loopback_registries_are_node_local() {
        for reg in [
            "localhost",
            "localhost:5000",
            "LOCALHOST:5000",
            "registry.localhost",
            "127.0.0.1",
            "127.0.0.1:5000",
            "127.1.2.3:80",
            "[::1]:5000",
            "0.0.0.0:5000",
        ] {
            assert!(is_node_local(reg), "{reg}");
        }
        for reg in [
            "docker.io",
            "ghcr.io",
            "registry:5000",
            "10.0.0.5:5000",
            "local.lan",
        ] {
            assert!(!is_node_local(reg), "{reg}");
        }
    }

    // ── Credentials ────────────────────────────────────────────────────────

    #[test]
    fn credentials_parse_auth_and_username_password() {
        let auth = base64::engine::general_purpose::STANDARD.encode("bob:s3:cret");
        let text = format!(
            r#"{{"auths": {{
                "https://index.docker.io/v1/": {{"auth": "{auth}"}},
                "ghcr.io": {{"username": "u", "password": "p"}},
                "quay.io": {{}}
            }}, "credsStore": "desktop"}}"#
        );
        let c = Credentials::parse(&text).unwrap();
        assert_eq!(c.get("docker.io"), Some(&("bob".into(), "s3:cret".into())));
        assert_eq!(c.get("ghcr.io"), Some(&("u".into(), "p".into())));
        assert_eq!(c.get("quay.io"), None);
    }

    #[test]
    fn credentials_without_auths_are_empty_and_bad_files_are_refused() {
        assert!(Credentials::parse("{}").unwrap().by_registry.is_empty());
        assert!(matches!(
            Credentials::parse("not json"),
            Err(AuthParseError::Json(_))
        ));
        let e = Credentials::parse(r#"{"auths": {"x": {"auth": "!!"}}}"#).unwrap_err();
        assert!(
            matches!(&e, AuthParseError::AuthBase64 { key, .. } if key == "x")
                && e.source().is_some(),
            "{e:?}"
        );
        let not_utf8 = base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe]);
        assert!(matches!(
            Credentials::parse(&format!(
                r#"{{"auths": {{"x": {{"auth": "{not_utf8}"}}}}}}"#
            )),
            Err(AuthParseError::AuthUtf8 { .. })
        ));
        let no_colon = base64::engine::general_purpose::STANDARD.encode("bob");
        assert!(matches!(
            Credentials::parse(&format!(
                r#"{{"auths": {{"x": {{"auth": "{no_colon}"}}}}}}"#
            )),
            Err(AuthParseError::AuthNotUserPassword { .. })
        ));
        assert!(matches!(
            Credentials::parse(r#"{"auths": []}"#),
            Err(AuthParseError::AuthsNotObject)
        ));
    }

    #[test]
    fn an_unreadable_auth_file_is_a_read_error_with_its_cause() {
        let e = Credentials::load(Path::new("/nonexistent/hl-auth.json")).unwrap_err();
        let s = e.to_string();
        assert!(
            s.contains(AUTH_FILE_ENV) && s.contains("/nonexistent/hl-auth.json"),
            "{s}"
        );
        match &e {
            AuthFileError::Read { source, .. } => {
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound)
            }
            other => panic!("expected Read; got {other:?}"),
        }
    }

    #[test]
    fn an_unparsable_auth_file_keeps_the_parse_error_as_source() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("auth.json");
        std::fs::write(&p, "nope").unwrap();
        let e = Credentials::load(&p).unwrap_err();
        assert!(
            matches!(
                &e,
                AuthFileError::Parse {
                    source: AuthParseError::Json(_),
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(e.source().is_some());
    }

    #[test]
    fn challenge_params_keep_commas_inside_quotes() {
        let p = challenge_params(
            r#"realm="https://auth.example/token",service="registry.example",scope="repository:a/b:pull,push""#,
        );
        assert_eq!(p["realm"], "https://auth.example/token");
        assert_eq!(p["service"], "registry.example");
        assert_eq!(p["scope"], "repository:a/b:pull,push");
    }

    // ── Configuration ──────────────────────────────────────────────────────

    #[test]
    fn insecure_list_parses_hosts_and_refuses_anything_else() {
        assert!(parse_insecure("").unwrap().is_empty());
        let set = parse_insecure("reg.lan:5000, other.lan").unwrap();
        assert_eq!(
            set,
            HashSet::from(["reg.lan:5000".to_string(), "other.lan".to_string()])
        );
        for bad in [
            "http://reg.lan",
            "reg.lan/x",
            "a,,b",
            "a,",
            "reg lan",
            "a;b",
        ] {
            assert!(
                matches!(
                    parse_insecure(bad),
                    Err(RegistryConfigError::InsecureEntry { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_client_builder_failure_is_an_error() {
        // An invalid header value fails only at build().
        let e = build_http(reqwest::Client::builder().user_agent("bad\nagent")).unwrap_err();
        assert!(matches!(e, RegistryConfigError::Client(_)), "{e:?}");
        assert!(e.source().is_some());
    }

    #[test]
    fn error_kinds_classify_statuses() {
        let st = |status| RegistryError::Status {
            url: "u".into(),
            status,
        };
        assert_eq!(st(401).kind(), RegistryErrorKind::Auth);
        assert_eq!(st(403).kind(), RegistryErrorKind::Auth);
        assert_eq!(st(404).kind(), RegistryErrorKind::NotFound);
        assert_eq!(st(429).kind(), RegistryErrorKind::RateLimited);
        assert_eq!(st(500).kind(), RegistryErrorKind::RegistryError);
        assert_eq!(
            serde_json::to_value(RegistryErrorKind::NodeLocalRegistry).unwrap(),
            "node_local_registry"
        );
    }

    // ── A local registry stub ──────────────────────────────────────────────

    /// `(path, Authorization header)` of each request, in order.
    type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

    #[derive(Clone)]
    struct Stub {
        base: String,
        seen: Seen,
    }

    /// The registry name the stub serves, other than `docker.io`.
    const STUB: &str = "stub.test";

    const INDEX: &str = "application/vnd.oci.image.index.v1+json";
    const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

    fn json(media: &str, body: serde_json::Value) -> Response {
        let mut r = body.to_string().into_response();
        r.headers_mut()
            .insert("content-type", HeaderValue::from_str(media).unwrap());
        r
    }

    fn json_text(media: &str, body: String) -> Response {
        let mut r = body.into_response();
        r.headers_mut()
            .insert("content-type", HeaderValue::from_str(media).unwrap());
        r
    }

    fn unauthorized(challenge: String) -> Response {
        let mut r = AxStatus::UNAUTHORIZED.into_response();
        r.headers_mut().insert(
            "www-authenticate",
            HeaderValue::from_str(&challenge).unwrap(),
        );
        r
    }

    fn header(h: &HeaderMap, name: &str) -> Option<String> {
        h.get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    async fn handle(State(s): State<Stub>, req: Request) -> Response {
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or_default().to_string();
        let auth = header(req.headers(), "authorization");
        s.seen.lock().unwrap().push((path.clone(), auth.clone()));
        let accept = header(req.headers(), "accept").unwrap_or_default();
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("bob:pw")
        );
        match path.as_str() {
            // Token endpoint: anonymous gets "anon", bob gets "bobtok".
            "/token" => {
                if !query.contains("service=stub")
                    || !query.contains("scope=repository%3Alibrary%2Fnginx%3Apull")
                {
                    return AxStatus::BAD_REQUEST.into_response();
                }
                let token = if auth.as_deref() == Some(basic.as_str()) {
                    "bobtok"
                } else {
                    "anon"
                };
                json("application/json", serde_json::json!({ "token": token }))
            }
            // Docker Hub style: bearer-protected index → per-platform manifest.
            p if p.starts_with("/v2/library/nginx/manifests/") => {
                if !matches!(auth.as_deref(), Some("Bearer anon") | Some("Bearer bobtok")) {
                    return unauthorized(format!(
                        r#"Bearer realm="{}/token",service="stub",scope="repository:library/nginx:pull""#,
                        s.base
                    ));
                }
                match p.rsplit('/').next().unwrap() {
                    "latest" if accept.contains(INDEX) => json(
                        INDEX,
                        serde_json::json!({
                            "schemaVersion": 2,
                            "mediaType": INDEX,
                            "manifests": [
                                {"digest": "sha256:m-arm6", "platform": {"os": "linux", "architecture": "arm", "variant": "v6"}},
                                {"digest": "sha256:m-arm7", "platform": {"os": "linux", "architecture": "arm", "variant": "v7"}},
                                {"digest": "sha256:m-amd64", "platform": {"os": "linux", "architecture": "amd64"}}
                            ]
                        }),
                    ),
                    d @ ("sha256:m-amd64" | "sha256:m-arm7" | "sha256:m-arm6") => json(
                        MANIFEST,
                        serde_json::json!({
                            "schemaVersion": 2,
                            "config": {"digest": format!("sha256:cfg-{}", &d[9..])}
                        }),
                    ),
                    _ => AxStatus::NOT_FOUND.into_response(),
                }
            }
            // An open registry with a single docker schema-2 manifest.
            "/v2/app/manifests/1.0" => json(
                "application/vnd.docker.distribution.manifest.v2+json",
                serde_json::json!({"schemaVersion": 2, "config": {"digest": "sha256:cfg-app"}}),
            ),
            // A Basic-protected registry.
            "/v2/private/x/manifests/latest" => {
                if auth.as_deref() != Some(basic.as_str()) {
                    return unauthorized(r#"Basic realm="stub""#.to_string());
                }
                json(
                    MANIFEST,
                    serde_json::json!({"config": {"digest": "sha256:cfg-private"}}),
                )
            }
            // A 401 with no challenge at all.
            "/v2/refused/manifests/latest" => AxStatus::UNAUTHORIZED.into_response(),
            // A manifest over the size limit, declared by Content-Length.
            "/v2/huge/manifests/latest" => json_text(MANIFEST, "x".repeat(MANIFEST_MAX_BYTES + 1)),
            // The same, streamed with no Content-Length.
            "/v2/endless/manifests/latest" => {
                let chunk = axum::body::Bytes::from(vec![b' '; 64 * 1024]);
                let chunks = MANIFEST_MAX_BYTES / chunk.len() + 2;
                let stream = futures::stream::iter(
                    (0..chunks).map(move |_| Ok::<_, std::io::Error>(chunk.clone())),
                );
                let mut r = Response::new(axum::body::Body::from_stream(stream));
                r.headers_mut()
                    .insert("content-type", HeaderValue::from_static(MANIFEST));
                r
            }
            // A token realm answering with an oversize body.
            "/v2/bigtoken/manifests/latest" => unauthorized(format!(
                r#"Bearer realm="{}/bigtoken",service="stub""#,
                s.base
            )),
            "/bigtoken" => json_text("application/json", "t".repeat(TOKEN_MAX_BYTES + 1)),
            // The digest header: well-formed, malformed, absent.
            p @ ("/v2/digest/manifests/declared"
            | "/v2/digest/manifests/malformed"
            | "/v2/digest/manifests/absent") => {
                let mut r = json_text(MANIFEST, DIGEST_BODY.to_string());
                let value = match p.rsplit('/').next().unwrap() {
                    "declared" => Some(format!("sha256:{}", "a".repeat(64))),
                    "malformed" => Some("sha256:../../x".to_string()),
                    _ => None,
                };
                if let Some(v) = value {
                    r.headers_mut()
                        .insert(CONTENT_DIGEST, HeaderValue::from_str(&v).unwrap());
                }
                r
            }
            // A registry that never answers in time.
            "/v2/slow/manifests/latest" => {
                tokio::time::sleep(Duration::from_secs(10)).await;
                AxStatus::NOT_FOUND.into_response()
            }
            _ => AxStatus::NOT_FOUND.into_response(),
        }
    }

    async fn stub() -> Stub {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let s = Stub {
            base,
            seen: Arc::default(),
        };
        let app = Router::new().fallback(handle).with_state(s.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        s
    }

    fn amd64() -> Platform {
        Platform {
            os: "linux".into(),
            arch: "amd64".into(),
            variant: None,
        }
    }

    /// A local image on `platform` with the id `id` and no `RepoDigests`.
    fn local(id: &str, platform: Platform) -> LocalImage {
        LocalImage {
            id: id.into(),
            repo_digests: vec![],
            platform,
        }
    }

    /// A local image matching nothing the stub serves.
    fn other() -> LocalImage {
        local("sha256:other", amd64())
    }

    fn host_of(s: &Stub) -> String {
        s.base.trim_start_matches("http://").to_string()
    }

    /// A client serving `docker.io` and [`STUB`] from the stub, both listed
    /// as plain HTTP.
    fn client(s: &Stub, creds: Credentials) -> RegistryClient {
        RegistryClient::new(RegistryConfig {
            credentials: creds,
            insecure: HashSet::from(["docker.io".to_string(), STUB.to_string()]),
        })
        .unwrap()
        .with_endpoint("docker.io", &host_of(s))
        .with_endpoint(STUB, &host_of(s))
    }

    #[tokio::test]
    async fn anonymous_bearer_flow_resolves_an_index_by_platform() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        let got = c
            .compare("nginx", &local("sha256:cfg-amd64", amd64()))
            .await
            .unwrap();
        assert!(!got.update_available);
        assert!(is_digest(&got.digest), "{got:?}");
        let seen = s.seen.lock().unwrap().clone();
        let paths: Vec<_> = seen
            .iter()
            .map(|(p, a)| (p.as_str(), a.as_deref()))
            .collect();
        assert_eq!(
            paths,
            [
                ("/v2/library/nginx/manifests/latest", None),
                ("/token", None),
                ("/v2/library/nginx/manifests/latest", Some("Bearer anon")),
                (
                    "/v2/library/nginx/manifests/sha256:m-amd64",
                    Some("Bearer anon")
                ),
            ]
        );
    }

    #[tokio::test]
    async fn the_variant_picks_the_entry() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        let arm7 = Platform {
            os: "linux".into(),
            arch: "arm".into(),
            variant: Some("v7".into()),
        };
        let newer = c
            .compare("nginx:latest", &local("sha256:cfg-arm6", arm7.clone()))
            .await
            .unwrap();
        assert!(newer.update_available);
        let same = c
            .compare("nginx:latest", &local("sha256:cfg-arm7", arm7))
            .await
            .unwrap();
        assert!(!same.update_available);
        let s390 = Platform {
            os: "linux".into(),
            arch: "s390x".into(),
            variant: None,
        };
        let e = c
            .compare("nginx", &local("sha256:other", s390))
            .await
            .unwrap_err();
        assert!(matches!(e, RegistryError::NoPlatform { .. }), "{e:?}");
        assert_eq!(e.kind(), RegistryErrorKind::NoPlatform);
    }

    #[tokio::test]
    async fn credentials_go_to_the_token_realm() {
        let s = stub().await;
        let mut creds = Credentials::default();
        creds
            .by_registry
            .insert("docker.io".into(), ("bob".into(), "pw".into()));
        let c = client(&s, creds);
        c.compare("nginx", &other()).await.unwrap();
        let seen = s.seen.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|(p, a)| p.ends_with("/latest") && a.as_deref() == Some("Bearer bobtok")),
            "{seen:?}"
        );
    }

    /// A plain-HTTP token realm is refused for a registry asked over HTTPS:
    /// credentials never go to it.
    #[tokio::test]
    async fn a_plain_http_realm_is_refused_for_a_secure_registry() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        let e = c
            .authorize(
                &r("ghcr.io", "a/b", "1"),
                "https://ghcr.io/v2/a/b/manifests/1",
                &format!(r#"Bearer realm="{}/token",service="stub""#, s.base),
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(e, RegistryError::InsecureRealm { .. }), "{e:?}");
        assert!(s.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_open_registry_answers_a_single_manifest() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        let got = c
            .compare(
                &format!("{STUB}/app:1.0"),
                &local("sha256:cfg-app", amd64()),
            )
            .await
            .unwrap();
        assert!(!got.update_available);
    }

    /// Without the registry in the insecure list the lookup is HTTPS, which
    /// the plain-HTTP stub cannot answer: never a silent downgrade.
    #[tokio::test]
    async fn plain_http_needs_the_insecure_list() {
        let s = stub().await;
        let c = RegistryClient::new(RegistryConfig::default())
            .unwrap()
            .with_endpoint(STUB, &host_of(&s));
        let e = c
            .compare(&format!("{STUB}/app:1.0"), &other())
            .await
            .unwrap_err();
        match &e {
            RegistryError::Http { url, .. } => assert!(url.starts_with("https://"), "{url}"),
            other => panic!("expected an HTTPS transport failure; got {other:?}"),
        }
        assert_eq!(e.kind(), RegistryErrorKind::Unreachable);
        assert!(s.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_loopback_registry_is_refused_without_a_request() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        for image in [
            format!("{}/app:1.0", host_of(&s)),
            "localhost:5000/app:1.0".to_string(),
            "[::1]:5000/app".to_string(),
        ] {
            let e = c.compare(&image, &other()).await.unwrap_err();
            assert!(
                matches!(e, RegistryError::NodeLocal { .. }),
                "{image}: {e:?}"
            );
            assert_eq!(e.kind(), RegistryErrorKind::NodeLocalRegistry);
        }
        assert!(s.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_basic_challenge_needs_credentials() {
        let s = stub().await;
        let image = format!("{STUB}/private/x");

        let e = client(&s, Credentials::default())
            .compare(&image, &other())
            .await
            .unwrap_err();
        assert!(matches!(e, RegistryError::NoCredentials { .. }), "{e:?}");
        assert_eq!(e.kind(), RegistryErrorKind::Auth);

        let mut creds = Credentials::default();
        creds
            .by_registry
            .insert(STUB.into(), ("bob".into(), "pw".into()));
        let got = client(&s, creds)
            .compare(&image, &local("sha256:cfg-private", amd64()))
            .await
            .unwrap();
        assert!(!got.update_available);
    }

    #[tokio::test]
    async fn a_401_without_a_challenge_is_an_auth_failure() {
        let s = stub().await;
        let e = client(&s, Credentials::default())
            .compare(&format!("{STUB}/refused"), &other())
            .await
            .unwrap_err();
        assert!(
            matches!(e, RegistryError::Status { status: 401, .. }),
            "{e:?}"
        );
        assert_eq!(e.kind(), RegistryErrorKind::Auth);
    }

    #[tokio::test]
    async fn a_missing_image_is_its_http_status() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        let e = c
            .compare(&format!("{STUB}/nope:1"), &other())
            .await
            .unwrap_err();
        assert!(
            matches!(e, RegistryError::Status { status: 404, .. }),
            "{e:?}"
        );
        assert_eq!(e.kind(), RegistryErrorKind::NotFound);
    }

    #[tokio::test]
    async fn a_lookup_past_its_deadline_is_a_timeout() {
        let s = stub().await;
        let c = client(&s, Credentials::default()).with_deadline(Duration::from_millis(200));
        let e = c
            .compare(&format!("{STUB}/slow"), &other())
            .await
            .unwrap_err();
        assert!(matches!(e, RegistryError::Deadline { .. }), "{e:?}");
        assert_eq!(e.kind(), RegistryErrorKind::Timeout);
    }

    #[tokio::test]
    async fn an_oversize_manifest_is_refused_whether_declared_or_streamed() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        for repo in ["huge", "endless"] {
            let e = c
                .compare(&format!("{STUB}/{repo}"), &other())
                .await
                .unwrap_err();
            assert!(
                matches!(e, RegistryError::TooLarge { limit, .. } if limit == MANIFEST_MAX_BYTES),
                "{repo}: {e:?}"
            );
            assert_eq!(e.kind(), RegistryErrorKind::Protocol);
        }
    }

    #[tokio::test]
    async fn an_oversize_token_response_is_refused() {
        let s = stub().await;
        let e = client(&s, Credentials::default())
            .compare(&format!("{STUB}/bigtoken"), &other())
            .await
            .unwrap_err();
        assert!(
            matches!(e, RegistryError::TooLarge { limit, .. } if limit == TOKEN_MAX_BYTES),
            "{e:?}"
        );
    }

    const DIGEST_BODY: &str = r#"{"config": {"digest": "sha256:cfg-digest"}}"#;

    /// The served digest is the header's when well-formed, else the hash of
    /// the body as received.
    #[tokio::test]
    async fn the_served_digest_comes_from_the_header_or_the_body() {
        let s = stub().await;
        let c = client(&s, Credentials::default());
        let hashed = body_digest(DIGEST_BODY.as_bytes());
        for (tag, want) in [
            ("declared", format!("sha256:{}", "a".repeat(64))),
            ("malformed", hashed.clone()),
            ("absent", hashed),
        ] {
            let got = c
                .compare(&format!("{STUB}/digest:{tag}"), &other())
                .await
                .unwrap();
            assert_eq!(got.digest, want, "{tag}");
        }
    }

    #[test]
    fn a_body_digest_is_the_sha256_of_its_bytes() {
        assert_eq!(
            body_digest(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// Only the same repository's `RepoDigests` count, however each side
    /// spells docker.io.
    #[test]
    fn repo_digests_are_matched_by_repository() {
        let image = LocalImage {
            id: "sha256:a".into(),
            repo_digests: vec![
                "nginx@sha256:a".into(),
                "docker.io/library/nginx@sha256:b".into(),
                "ghcr.io/library/nginx@sha256:c".into(),
                "other@sha256:d".into(),
            ],
            platform: amd64(),
        };
        let r = Reference::parse("docker.io/library/nginx:1").unwrap();
        assert_eq!(
            image.digests_of(&r),
            HashSet::from(["sha256:a".to_string(), "sha256:b".to_string()])
        );
        assert!(image.id_is_a_repo_digest());
    }
}
