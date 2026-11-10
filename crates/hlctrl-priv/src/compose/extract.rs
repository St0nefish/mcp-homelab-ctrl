//! Host paths in a compose project (§10.2): from the rendered
//! `docker compose config --format json`, and — for what the rendered config
//! no longer shows (`include`, `extends.file`) and what compose reads before
//! it renders anything (`env_file`) — from the raw YAML of each compose file.
//!
//! Pure: the caller supplies the bytes. Nothing here ever leaves the helper
//! except the paths themselves (the rendered config can hold interpolated
//! secrets, §11.10).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;
use serde_yaml_ng::Value as Yaml;

use crate::baseline::item::Item;
use crate::proto::docker_ops::{FixedBindRule, HostPathKind};

use super::judge::{Class, Judged, Origin};

/// One host path a container gets or compose reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPath {
    /// The service it belongs to; `None` for a project-level entry
    /// (top-level `secrets`, `configs`, `include`).
    pub service: Option<String>,
    pub kind: HostPathKind,
    /// As written or rendered. A relative path is relative to `base`.
    pub path: String,
    /// The directory a relative `path` resolves against; `None` means the
    /// project directory.
    pub base: Option<String>,
    /// The mount is read-only (volume kinds).
    pub read_only: bool,
    /// Taken from the raw YAML before interpolation.
    pub raw: bool,
    /// An `env_file` with `required: false`: compose skips it when it is
    /// missing, so a missing file is not refused.
    pub optional: bool,
    /// For a raw path written with variables: whether the pre-check resolved
    /// them ([`super::interp::resolve`]). `None` for a path written without.
    pub interp: Option<Interp>,
}

/// A raw path's variables, resolved or not ([`super::interp`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Interp {
    /// Resolved from the project's env files: the path as written.
    /// [`HostPath::path`] is the resolved path, judged as if written so.
    Resolved { written: String },
    /// Not resolved: why, naming the variable or form. [`HostPath::path`]
    /// stays as written, and the check refuses it (`interpolated`).
    Unresolved { why: String },
}

impl HostPath {
    pub fn new(service: Option<&str>, kind: HostPathKind, path: &str, read_only: bool) -> Self {
        Self {
            service: service.map(str::to_string),
            kind,
            path: path.to_string(),
            base: None,
            read_only,
            raw: false,
            optional: false,
            interp: None,
        }
    }

    /// A raw path compose would interpolate that the helper did not resolve:
    /// it cannot be judged before compose runs (`interpolated`).
    pub fn uninterpolated(&self) -> bool {
        match &self.interp {
            Some(Interp::Resolved { .. }) => false,
            Some(Interp::Unresolved { .. }) => true,
            None => self.raw && self.path.contains('$'),
        }
    }

    /// The path as written, when it held variables the helper resolved.
    pub fn written(&self) -> Option<&str> {
        match &self.interp {
            Some(Interp::Resolved { written }) => Some(written),
            _ => None,
        }
    }

    /// Why the path's variables were not resolved.
    pub fn unresolved(&self) -> Option<&str> {
        match &self.interp {
            Some(Interp::Unresolved { why }) => Some(why),
            _ => None,
        }
    }
}

/// Whether an `env_file` entry (`{path, required}`) is optional.
fn json_optional(e: &Json) -> bool {
    e.get("required").and_then(Json::as_bool) == Some(false)
}

/// A named volume a service mounts, for the `volume_existing` lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedVolumeUse {
    pub service: String,
    /// The volume's docker name (top-level `volumes.<k>.name`, or `<k>`).
    pub name: String,
    pub read_only: bool,
    /// The top-level volume is `external`: compose never creates it.
    pub external: bool,
}

/// A network a service attaches to, for the existing-network lookup
/// ([`super::existing_networks`]). The docker names `host` (judged as host
/// networking by the content check) and `none` are not listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedNetworkUse {
    pub service: String,
    /// The network's docker name ([`network_name`]).
    pub name: String,
    /// The top-level network is `external`: compose never creates it.
    pub external: bool,
    /// The network's rendered driver and `driver_opts`, when its definition
    /// is a network definition item ([`network_def_item`]): an existing
    /// network of this project that has exactly these is the one the item
    /// judges.
    pub def: Option<(Option<String>, BTreeMap<String, String>)>,
}

/// The item a top-level network definition is when its driver or options
/// are not a plain bridge's: a string `driver` other than
/// [`super::keys::NET_DRIVERS`], or a string `driver_opts` entry outside
/// [`super::keys::NET_DRIVER_OPTS`]. `None` for a plain bridge. The item
/// carries the driver and every string option; what is not a string is an
/// unjudged key ([`super::keys::unjudged`]). With it, what the refusal path
/// names (`driver=<d>` or `driver_opts`).
pub fn network_def_item(name: &str, def: &Json) -> Option<(String, Item)> {
    let driver = def
        .get("driver")
        .and_then(Json::as_str)
        .filter(|d| !d.is_empty());
    let opts: BTreeMap<String, String> = def
        .get("driver_opts")
        .and_then(Json::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
        .collect();
    let odd_driver = driver.filter(|d| !super::keys::NET_DRIVERS.contains(d));
    let odd_opts = opts
        .keys()
        .any(|k| !super::keys::NET_DRIVER_OPTS.contains(&k.as_str()));
    let what = match odd_driver {
        Some(d) => format!("driver={d}"),
        None if odd_opts => "driver_opts".to_string(),
        None => return None,
    };
    Some((
        what,
        Item::NetworkDef {
            name: name.to_string(),
            driver: driver.map(str::to_string),
            opts,
        },
    ))
}

/// An entry of the rendered config that no node-policy entry admits: an
/// [`super::keys::Unjudged`] key (`unjudged_key`, kind
/// [`HostPathKind::Capability`]) or a volume whose driver or options are not
/// judged (`volume_driver`, kind [`HostPathKind::VolumeDriverOpts`]). Its
/// judged form ([`Refused::judged`]) is `OutOfScope`, naming `item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub service: Option<String>,
    pub kind: HostPathKind,
    /// What is refused: the key's path, or `<volume name>:<what>`.
    pub path: String,
    pub rule: FixedBindRule,
    /// What it reaches: an [`Item::UnknownKey`] (a service key) or
    /// [`Item::TopLevel`] (a top-level one), or an [`Item::VolumeDef`].
    pub item: Item,
}

impl Refused {
    /// The entry judged ([`super::judge`]).
    pub fn judged(self) -> Judged {
        Judged::one(
            self.service,
            self.kind,
            self.path,
            false,
            Class::of(self.rule, self.item),
            Origin::Fixed,
        )
    }
}

/// The item an [`super::keys::Unjudged`] key is.
fn unjudged_item(u: &super::keys::Unjudged) -> Item {
    let value = crate::proto::digest::canonical_json(&u.value);
    match u.service {
        Some(_) => Item::UnknownKey {
            path: u.key.clone(),
            value,
        },
        None => Item::TopLevel {
            path: u.key.clone(),
            value,
        },
    }
}

/// The item a volume of docker name `name` is whose driver or options are
/// not judged: its `driver` and its `driver_opts.type`, as strings.
pub fn volume_def_item(name: &str, driver: Option<&Json>, opts: Option<&Json>) -> Item {
    let text = |v: &Json| v.as_str().map_or_else(|| v.to_string(), str::to_string);
    Item::VolumeDef {
        name: name.to_string(),
        driver: driver.filter(|d| !d.is_null()).map(text),
        fs_type: opts.and_then(|o| o.get("type")).map(text),
    }
}

/// What the rendered config yields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rendered {
    pub services: Vec<String>,
    pub host_paths: Vec<HostPath>,
    pub named_volumes: Vec<NamedVolumeUse>,
    pub named_networks: Vec<NamedNetworkUse>,
    /// Per service, what the bind check needs to recognize a vetted
    /// docker-socket proxy (§10.3) and what the content check judges
    /// (§10.10).
    pub facts: BTreeMap<String, ServiceFacts>,
    /// What no node-policy entry admits ([`Refused`]).
    pub refused: Vec<Refused>,
}

/// The service-level facts of one rendered service the bind and content
/// checks read.
/// Never leaves the helper: `environment` can hold interpolated secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceFacts {
    /// `image`, as rendered.
    pub image: Option<String>,
    /// A `build` section is present: the image is built here.
    pub build: bool,
    /// Some service of the project (this one included) builds or tags an
    /// image of this service's `image` repository
    /// ([`built_repositories`]).
    pub image_built: bool,
    /// The image the project names for this service (its tag), when the
    /// helper pinned this run to the digest the registry served for it and
    /// the render shows that pin ([`super::image::apply`]); `None`
    /// otherwise. Set by [`super::full_check`].
    pub image_pinned: Option<String>,
    /// `environment` (with every `env_file` merged in by compose). A value
    /// of `None` is a variable compose left unset.
    pub environment: BTreeMap<String, Option<String>>,
    /// `environment` was present in a shape this module does not read.
    pub environment_unreadable: bool,
    /// `command`, as rendered (a list; a string is split on whitespace).
    pub command: Option<Vec<String>>,
    /// `entrypoint` is set.
    pub entrypoint: bool,
    pub privileged: bool,
    /// `cap_add`, each entry as rendered (a non-string as its JSON text).
    pub cap_add: Vec<String>,
    /// `devices` or `device_cgroup_rules` is non-empty.
    pub devices: bool,
    /// `device_cgroup_rules`, each entry as rendered.
    pub device_cgroup_rules: Vec<String>,
    /// A namespace or mode is shared: one of [`HOST_MODE_KEYS`] is
    /// [`shares_namespace`].
    pub host_namespace: bool,
    /// Each of [`HOST_MODE_KEYS`] that is [`shares_namespace`], in that
    /// order, with its value as rendered.
    pub host_modes: Vec<(&'static str, String)>,
    /// A `security_opt` disables confinement (`unconfined`, `label=disable`,
    /// `label:disable`).
    pub unconfined: bool,
    /// The `security_opt` entries that disable confinement, as rendered.
    pub unconfined_opts: Vec<String>,
    /// `group_add`, each entry as rendered.
    pub group_add: Vec<String>,
    /// The device requests that are set, in this order: each `gpus` entry,
    /// each `deploy.resources.reservations.devices` entry, each `devices`
    /// entry that names a CDI device rather than a host path, and a
    /// `runtime` other than `runc`.
    pub device_requests: Vec<DeviceRequest>,
    /// `volumes_from` is non-empty.
    pub volumes_from: bool,
    /// The lifecycle hooks (`post_start[<i>]`, `pre_stop[<i>]`) that set
    /// `privileged: true`: each runs a process with every capability in the
    /// container.
    pub privileged_hooks: Vec<String>,
    /// `post_start` or `pre_stop` is set.
    pub hooks: bool,
    /// The named volumes the service mounts whose driver or `driver_opts`
    /// are not judged ([`VolumeOpts::Unjudged`]), by docker name.
    pub unjudged_volumes: Vec<String>,
    /// Each `annotations` key, as rendered (`annotations` alone for a value
    /// not read as a map or a `key=value` list): OCI annotations, which a
    /// runtime other than runc can act on (CDI device injection, crun's
    /// `run.oci.*`).
    pub annotations: Vec<String>,
    /// What `logging` sets beyond a local log ([`logging_items`]):
    /// `logging.driver:<d>` for a driver not in [`LOCAL_LOG_DRIVERS`],
    /// `logging.options.<key>` for an option not in its driver's harmless
    /// list, `logging` for a value not read.
    pub logging: Vec<String>,
    /// What exempts the container from the OOM killer: `oom_score_adj:<n>`
    /// for a negative (or unreadable) value, `oom_kill_disable` when set.
    pub oom: Vec<String>,
}

/// The logging drivers that keep the log on the node: docker's own files,
/// the journal, or nothing. Not `syslog`, `gelf`, `fluentd`, `awslogs`,
/// `splunk`, `etwlogs`, `gcplogs` or a plugin: each makes dockerd, as root,
/// connect to an address or socket the policy never sees.
pub const LOCAL_LOG_DRIVERS: &[&str] = &["json-file", "local", "journald", "none"];

/// The logging options every driver accepts and that only shape delivery.
const LOG_OPTS_COMMON: &[&str] = &["mode", "max-buffer-size"];

/// The harmless options of a [`LOCAL_LOG_DRIVERS`] driver; `None` (the
/// daemon's default driver) is judged as `json-file`, docker's default.
fn log_opts(driver: Option<&str>) -> &'static [&'static str] {
    match driver {
        None | Some("json-file") => &[
            "max-size",
            "max-file",
            "compress",
            "labels",
            "labels-regex",
            "env",
            "env-regex",
            "tag",
        ],
        Some("local") => &["max-size", "max-file", "compress"],
        Some("journald") => &["tag", "labels", "labels-regex", "env", "env-regex"],
        _ => &[],
    }
}

/// What a service's `logging` sets beyond a local log
/// ([`ServiceFacts::logging`]).
fn logging_items(v: Option<&Json>) -> Vec<String> {
    let m = match v {
        None | Some(Json::Null) => return Vec::new(),
        Some(Json::Object(m)) => m,
        Some(other) if !non_empty_value(other) => return Vec::new(),
        Some(_) => return vec!["logging".into()],
    };
    let mut out = Vec::new();
    let driver = match m.get("driver") {
        None | Some(Json::Null) => None,
        Some(Json::String(d)) if d.is_empty() => None,
        Some(Json::String(d)) => Some(d.as_str()),
        Some(other) => {
            out.push(format!("logging.driver:{other}"));
            return out;
        }
    };
    if let Some(d) = driver
        && !LOCAL_LOG_DRIVERS.contains(&d)
    {
        out.push(format!("logging.driver:{d}"));
        return out;
    }
    match m.get("options") {
        None | Some(Json::Null) => {}
        Some(Json::Object(opts)) => {
            let known = log_opts(driver);
            for k in opts.keys() {
                if !(known.contains(&k.as_str()) || LOG_OPTS_COMMON.contains(&k.as_str())) {
                    out.push(format!("logging.options.{k}"));
                }
            }
        }
        Some(other) if non_empty_value(other) => out.push("logging.options".into()),
        Some(_) => {}
    }
    out
}

/// What a service sets that exempts it from the OOM killer
/// ([`ServiceFacts::oom`]).
fn oom_items(def: &Json) -> Vec<String> {
    let mut out = Vec::new();
    match def.get("oom_score_adj") {
        None | Some(Json::Null) => {}
        Some(Json::Number(n)) if n.as_i64().is_some_and(|v| v >= 0) => {}
        Some(other) => out.push(format!("oom_score_adj:{other}")),
    }
    // Any value but absent, null or `false` is judged as `true`.
    if def
        .get("oom_kill_disable")
        .is_some_and(|v| !matches!(v, Json::Null | Json::Bool(false)))
    {
        out.push("oom_kill_disable".into());
    }
    out
}

/// The keys of a service's `annotations` ([`ServiceFacts::annotations`]).
fn annotation_keys(v: Option<&Json>) -> Vec<String> {
    match v {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Object(m)) => m.keys().cloned().collect(),
        Some(Json::Array(a)) => a
            .iter()
            .map(|e| match e.as_str() {
                Some(s) => s.split_once('=').map_or(s, |(k, _)| k).to_string(),
                None => "annotations".to_string(),
            })
            .collect(),
        Some(other) if non_empty_value(other) => vec!["annotations".into()],
        Some(_) => Vec::new(),
    }
}

/// A value other than null, `false`, `""`, `[]` or `{}`.
fn non_empty_value(v: &Json) -> bool {
    match v {
        Json::Null | Json::Bool(false) => false,
        Json::String(s) => !s.is_empty(),
        Json::Array(a) => !a.is_empty(),
        Json::Object(m) => !m.is_empty(),
        _ => true,
    }
}

/// One device request of a service, as the content check (§10.10) judges
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceRequest {
    /// An entry of `gpus` (`field` `gpus`) or of
    /// `deploy.resources.reservations.devices` (`field` that path).
    Reserved {
        field: &'static str,
        entry: Reservation,
    },
    /// A `devices` entry whose source is not an absolute path: a CDI device
    /// name (`vendor.com/class=name`), as written. It is no host path.
    Cdi(String),
    /// `runtime`, a value other than `runc`; a value that is not a string as
    /// its JSON text.
    Runtime(String),
}

/// How many devices a [`Reservation`] asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceCount {
    /// `all`, or `-1`.
    All,
    /// A number of devices (`0` included).
    N(u64),
    /// A value this module does not read, as its JSON text.
    Other(String),
}

/// One device request entry: `{driver, count, device_ids, capabilities,
/// options}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reservation {
    pub driver: Option<String>,
    /// `None` when absent: compose then reserves every device the
    /// capabilities match, unless `device_ids` names them.
    pub count: Option<DeviceCount>,
    pub device_ids: Vec<String>,
    pub capabilities: Vec<String>,
    /// `options` is non-empty: driver options this module does not judge.
    pub options: bool,
    /// The entry, or one of its fields, has a shape this module does not
    /// read.
    pub unreadable: bool,
}

impl Reservation {
    /// Read one entry. Anything not in the expected shape sets
    /// `unreadable`, never drops the entry.
    fn parse(v: &Json) -> Self {
        let Some(m) = v.as_object() else {
            return Self {
                unreadable: true,
                ..Self::default()
            };
        };
        let mut r = Self::default();
        let strings = |key: &str, r: &mut Self| -> Vec<String> {
            match m.get(key) {
                None | Some(Json::Null) => Vec::new(),
                Some(Json::Array(a)) => a
                    .iter()
                    .filter_map(|e| {
                        let s = e.as_str();
                        if s.is_none() {
                            r.unreadable = true;
                        }
                        s.map(str::to_string)
                    })
                    .collect(),
                Some(_) => {
                    r.unreadable = true;
                    Vec::new()
                }
            }
        };
        r.device_ids = strings("device_ids", &mut r);
        r.capabilities = strings("capabilities", &mut r);
        r.driver = match m.get("driver") {
            None | Some(Json::Null) => None,
            Some(Json::String(s)) if s.is_empty() => None,
            Some(Json::String(s)) => Some(s.clone()),
            Some(other) => {
                r.unreadable = true;
                Some(other.to_string())
            }
        };
        r.count = match m.get("count") {
            None | Some(Json::Null) => None,
            Some(Json::Number(n)) => Some(match (n.as_i64(), n.as_u64()) {
                (_, Some(u)) => DeviceCount::N(u),
                (Some(-1), _) => DeviceCount::All,
                _ => DeviceCount::Other(n.to_string()),
            }),
            Some(Json::String(s)) if s.eq_ignore_ascii_case("all") || s == "-1" => {
                Some(DeviceCount::All)
            }
            Some(Json::String(s)) => Some(
                s.parse::<u64>()
                    .map_or_else(|_| DeviceCount::Other(s.clone()), DeviceCount::N),
            ),
            Some(other) => Some(DeviceCount::Other(other.to_string())),
        };
        r.options = non_empty(v, "options");
        r
    }
}

/// The entries of a device-request list (`gpus`, or
/// `deploy.resources.reservations.devices`). `gpus: all` is one entry for
/// every device; any other value that is not a list is one unreadable entry.
fn reservations(v: Option<&Json>) -> Vec<Reservation> {
    match v {
        None | Some(Json::Null) | Some(Json::Bool(false)) => Vec::new(),
        Some(Json::Array(a)) => a.iter().map(Reservation::parse).collect(),
        Some(Json::String(s)) if s.is_empty() => Vec::new(),
        Some(Json::String(s)) if s.eq_ignore_ascii_case("all") => vec![Reservation {
            count: Some(DeviceCount::All),
            ..Reservation::default()
        }],
        Some(_) => vec![Reservation {
            unreadable: true,
            ..Reservation::default()
        }],
    }
}

/// The `field` of a `deploy.resources.reservations.devices` request.
pub const RESERVATIONS_FIELD: &str = "deploy.resources.reservations.devices";

/// A `devices` entry's source, from the short (`src[:dst[:perm]]`) or long
/// (`{source, ...}`) form: `Ok` a host path, `Err` a CDI device name (an
/// entry whose source is not absolute; the whole short entry, since a CDI
/// name is not split on `:`). `None` when there is no source.
fn device_source(d: &Json) -> Option<Result<String, String>> {
    let src = match d {
        Json::String(short) if short.starts_with('/') => short.split(':').next()?.to_string(),
        Json::String(short) => return (!short.is_empty()).then(|| Err(short.clone())),
        o => o.get("source").and_then(as_str)?.to_string(),
    };
    if src.is_empty() {
        None
    } else if src.starts_with('/') {
        Some(Ok(src))
    } else {
        Some(Err(src))
    }
}

/// The service keys whose value can share a namespace the service does not
/// own (see [`shares_namespace`]).
pub const HOST_MODE_KEYS: &[&str] = &["pid", "network_mode", "ipc", "userns_mode", "uts", "cgroup"];

/// Whether a [`HOST_MODE_KEYS`] value shares a namespace the service does
/// not own: `host`, `container:<name>` (another container's) or
/// `service:<name>` (another service's, which compose resolves to its
/// container). The content check (§10.10) judges `host`, `container:` and
/// any `service:` like the host's, except a `network_mode: service:` whose
/// chain ends at a service with a network of its own; the proxy profile
/// (§10.3) is disqualified by any of the three.
pub fn shares_namespace(value: &str) -> bool {
    value == "host" || value.starts_with("container:") || value.starts_with("service:")
}

/// `def[key]` as a list of strings: a string entry as is, any other as its
/// JSON text. Absent or null is empty; any other value that is not a list
/// is one entry, so a shape this module does not expect is still judged.
fn string_list(def: &Json, key: &str) -> Vec<String> {
    match def.get(key) {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(a)) => a
            .iter()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
            .collect(),
        Some(Json::String(s)) => vec![s.clone()],
        Some(other) => vec![other.to_string()],
    }
}

/// `def[key]` holds anything other than null, false, an empty list or an
/// empty map.
fn non_empty(def: &Json, key: &str) -> bool {
    match def.get(key) {
        None | Some(Json::Null) | Some(Json::Bool(false)) => false,
        Some(Json::Array(a)) => !a.is_empty(),
        Some(Json::Object(m)) => !m.is_empty(),
        Some(Json::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// The `security_opt` entries that keep the default confinement: setting
/// `no-new-privileges`, or naming the default seccomp or AppArmor profile.
/// Every other entry (`label=...` of any kind, a seccomp profile file, a
/// named AppArmor profile, `systempaths=unconfined`, ...) is judged as
/// unconfining (§10.10). Matched exactly.
pub const CONFINING_SECURITY_OPTS: &[&str] = &[
    "no-new-privileges",
    "no-new-privileges:true",
    "no-new-privileges=true",
    "no-new-privileges:false",
    "no-new-privileges=false",
    "seccomp=builtin",
    "seccomp:builtin",
    "apparmor=docker-default",
    "apparmor:docker-default",
];

/// The top-level network keys a service attaches to (`networks`, a map or a
/// list).
fn attached_networks(def: &Json) -> Vec<&str> {
    match def.get("networks") {
        Some(Json::Object(m)) => m.keys().map(String::as_str).collect(),
        Some(Json::Array(a)) => a.iter().filter_map(as_str).collect(),
        _ => Vec::new(),
    }
}

/// Whether the top-level network `key` is `external`.
fn network_external(top: Option<&serde_json::Map<String, Json>>, key: &str) -> bool {
    top.and_then(|t| t.get(key))
        .and_then(|d| d.get("external"))
        .is_some_and(|e| e.as_bool().unwrap_or(true))
}

/// The docker name of the top-level network `key` a service attaches to,
/// as compose resolves it: its `name`, else `key` itself when external,
/// else `<project>_<key>`.
fn network_name(top: Option<&serde_json::Map<String, Json>>, key: &str, project: &str) -> String {
    let def = top.and_then(|t| t.get(key));
    if let Some(n) = def.and_then(|d| d.get("name")).and_then(as_str) {
        return n.to_string();
    }
    let external = def
        .and_then(|d| d.get("external"))
        .is_some_and(|e| e.as_bool().unwrap_or(true));
    if external {
        key.to_string()
    } else {
        format!("{project}_{key}")
    }
}

/// The docker name of the top-level volume `key` and whether it is
/// external: its `name`, else `key` itself when external, else
/// `<project>_<key>`.
fn volume_name(
    top: Option<&serde_json::Map<String, Json>>,
    key: &str,
    project: &str,
) -> (String, bool) {
    let def = top.and_then(|t| t.get(key));
    let external = def
        .and_then(|t| t.get("external"))
        .is_some_and(|e| e.as_bool().unwrap_or(true));
    let name = def
        .and_then(|t| t.get("name"))
        .and_then(as_str)
        .map_or_else(
            || {
                if external {
                    key.to_string()
                } else {
                    format!("{project}_{key}")
                }
            },
            str::to_string,
        );
    (name, external)
}

fn service_facts(
    def: &Json,
    top_networks: Option<&serde_json::Map<String, Json>>,
    project: &str,
) -> ServiceFacts {
    let mut f = ServiceFacts {
        image: def.get("image").and_then(as_str).map(str::to_string),
        build: def.get("build").is_some_and(|b| !b.is_null()),
        entrypoint: non_empty(def, "entrypoint"),
        privileged: def.get("privileged").and_then(Json::as_bool) == Some(true),
        cap_add: string_list(def, "cap_add"),
        devices: non_empty(def, "devices") || non_empty(def, "device_cgroup_rules"),
        device_cgroup_rules: string_list(def, "device_cgroup_rules"),
        group_add: string_list(def, "group_add"),
        volumes_from: non_empty(def, "volumes_from"),
        annotations: annotation_keys(def.get("annotations")),
        logging: logging_items(def.get("logging")),
        oom: oom_items(def),
        ..ServiceFacts::default()
    };
    f.host_modes = HOST_MODE_KEYS
        .iter()
        .copied()
        .filter_map(|k| {
            let v = def.get(k).and_then(as_str)?;
            shares_namespace(v).then(|| (k, v.to_string()))
        })
        .collect();
    // An attachment to the predefined `host` network (a top-level network
    // whose docker name is `host`) is host networking, as `network_mode:
    // host` is; it takes that key's place in the order.
    let on_host = attached_networks(def)
        .iter()
        .any(|k| network_name(top_networks, k, project) == "host");
    if on_host && !f.host_modes.iter().any(|(k, _)| *k == "network_mode") {
        let rank = |k: &str| HOST_MODE_KEYS.iter().position(|h| *h == k);
        let pos = f
            .host_modes
            .iter()
            .position(|(k, _)| rank(k) > rank("network_mode"))
            .unwrap_or(f.host_modes.len());
        f.host_modes
            .insert(pos, ("network_mode", "host".to_string()));
    }
    f.host_namespace = !f.host_modes.is_empty();
    f.unconfined_opts = string_list(def, "security_opt")
        .into_iter()
        .filter(|o| !CONFINING_SECURITY_OPTS.contains(&o.as_str()))
        .collect();
    f.unconfined = !f.unconfined_opts.is_empty();
    for hook in ["post_start", "pre_stop"] {
        f.hooks |= non_empty(def, hook);
        for (i, e) in def
            .get(hook)
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            // Any value but absent, null or `false` is judged as `true`.
            let privileged = e
                .get("privileged")
                .is_some_and(|p| !matches!(p, Json::Null | Json::Bool(false)));
            if privileged {
                f.privileged_hooks.push(format!("{hook}[{i}]"));
            }
        }
    }
    let reserved = def
        .get("deploy")
        .and_then(|d| d.get("resources"))
        .and_then(|r| r.get("reservations"))
        .and_then(|r| r.get("devices"));
    for (field, list) in [("gpus", def.get("gpus")), (RESERVATIONS_FIELD, reserved)] {
        for entry in reservations(list) {
            f.device_requests
                .push(DeviceRequest::Reserved { field, entry });
        }
    }
    for d in def
        .get("devices")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(Err(name)) = device_source(d) {
            f.device_requests.push(DeviceRequest::Cdi(name));
        }
    }
    // A runtime other than the default (`nvidia`, ...) is judged as a device
    // request; a value that is not a string is judged by its JSON text.
    match def.get("runtime") {
        None | Some(Json::Null) => {}
        Some(Json::String(r)) if r.is_empty() || r == "runc" => {}
        Some(Json::String(r)) => f.device_requests.push(DeviceRequest::Runtime(r.clone())),
        Some(other) => f
            .device_requests
            .push(DeviceRequest::Runtime(other.to_string())),
    }
    match def.get("environment") {
        None | Some(Json::Null) => {}
        Some(Json::Object(m)) => {
            for (k, v) in m {
                let value = match v {
                    Json::Null => None,
                    Json::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                };
                f.environment.insert(k.clone(), value);
            }
        }
        Some(Json::Array(a)) => {
            for e in a {
                match e.as_str() {
                    Some(s) => match s.split_once('=') {
                        Some((k, v)) => {
                            f.environment.insert(k.to_string(), Some(v.to_string()));
                        }
                        None => {
                            f.environment.insert(s.to_string(), None);
                        }
                    },
                    None => f.environment_unreadable = true,
                }
            }
        }
        Some(_) => f.environment_unreadable = true,
    }
    f.command = match def.get("command") {
        None | Some(Json::Null) => None,
        Some(Json::Array(a)) => Some(
            a.iter()
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                .collect(),
        ),
        Some(Json::String(s)) => Some(s.split_whitespace().map(str::to_string).collect()),
        Some(other) => Some(vec![other.to_string()]),
    };
    f
}

/// Why the rendered config could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unparsable compose config: {0}")]
pub struct ExtractError(pub String);

fn as_str(v: &Json) -> Option<&str> {
    v.as_str()
}

/// Whether a build context names something other than a local path.
pub fn is_remote_context(s: &str) -> bool {
    s.contains("://")
        || s.starts_with("git@")
        || s.starts_with("github.com/")
        || s.starts_with("service:")
        || s.starts_with("target:")
}

/// Whether an `include` or `extends` value is a plain local path, which
/// compose reads from the filesystem: no `://` (a URL of any scheme), not
/// `github.com/...`, and no `:` or `@` in its first component (an scp-like
/// git ref `user@host:path` or `host:path`, whatever the user). Anything
/// else may be fetched by one of compose's remote loaders, so it is judged
/// remote: fail closed.
pub fn is_local_file_ref(s: &str) -> bool {
    let first = s.split('/').next().unwrap_or_default();
    !(s.contains("://") || s.starts_with("github.com/") || first.contains([':', '@']))
}

/// What a named volume's driver and options give a container (§10.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeOpts {
    /// The `local` driver with no options: a directory docker owns.
    Plain,
    /// The `local` driver binding a host path, which the bind check judges
    /// (`volume_driver_opts`, `volume_existing`).
    Bind { device: String, read_only: bool },
    /// The `local` driver mounting a fresh `tmpfs`: no host path.
    Tmpfs,
    /// Anything else, refused (`volume_driver`): a driver other than
    /// `local`, which mounts whatever its plugin does, or options that mount
    /// a filesystem (a block device, `overlay`, `nfs`, ...) or that are not
    /// read. Says what: `driver=<d>` or `driver_opts`.
    Unjudged(String),
}

/// The `o` tokens of a bind.
const BIND_O: &[&str] = &["bind", "rbind", "ro", "rw"];

/// An `o` token of a `tmpfs` mount: a flag, or a size or ownership.
fn tmpfs_o(t: &str) -> bool {
    matches!(t, "ro" | "rw" | "noexec" | "nosuid" | "nodev")
        || ["size=", "mode=", "uid=", "gid=", "nr_inodes=", "nr_blocks="]
            .iter()
            .any(|p| t.starts_with(p))
}

/// Judge a named volume's `driver` and `driver_opts`. `opts` is `Err` when
/// the options are not a map of strings, `Ok(None)` when absent.
///
/// The `local` driver hands `type`, `o` and `device` to mount(2) on the
/// host, so only two shapes are admitted beside no options at all: a bind
/// (`type` absent, `none` or `bind`; `o` of `bind`, `rbind`, `ro`, `rw`
/// only, binding; a `device`), and a `tmpfs` (`type: tmpfs`, `device`
/// absent or `tmpfs`, `o` of flags and sizes).
pub fn volume_opts(
    driver: Option<&str>,
    opts: Result<Option<&BTreeMap<String, String>>, ()>,
) -> VolumeOpts {
    match driver {
        None | Some("" | "local") => {}
        Some(d) => return VolumeOpts::Unjudged(format!("driver={d}")),
    }
    let unjudged = || VolumeOpts::Unjudged("driver_opts".into());
    let Ok(opts) = opts else {
        return unjudged();
    };
    let Some(opts) = opts.filter(|m| !m.is_empty()) else {
        return VolumeOpts::Plain;
    };
    if opts
        .keys()
        .any(|k| !matches!(k.as_str(), "type" | "o" | "device"))
    {
        return unjudged();
    }
    let t = opts.get("type").map_or("", String::as_str);
    let o: Vec<&str> = opts
        .get("o")
        .map_or("", String::as_str)
        .split(',')
        .filter(|t| !t.is_empty())
        .collect();
    let device = opts.get("device").map_or("", String::as_str);
    match t {
        "" | "none" | "bind" => {
            let binds = t == "bind" || o.iter().any(|t| *t == "bind" || *t == "rbind");
            if binds && !device.is_empty() && o.iter().all(|t| BIND_O.contains(t)) {
                VolumeOpts::Bind {
                    device: device.to_string(),
                    read_only: o.contains(&"ro"),
                }
            } else {
                unjudged()
            }
        }
        "tmpfs" if matches!(device, "" | "tmpfs") && o.iter().all(|t| tmpfs_o(t)) => {
            VolumeOpts::Tmpfs
        }
        _ => unjudged(),
    }
}

/// A map of strings: `Err` when it is not a map or a value is not a
/// string, `Ok(None)` when absent or null.
fn string_map(v: Option<&Json>) -> Result<Option<BTreeMap<String, String>>, ()> {
    match v {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Object(m)) => m
            .iter()
            .map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())).ok_or(()))
            .collect::<Result<_, _>>()
            .map(Some),
        Some(_) => Err(()),
    }
}

/// The repositories ([`super::image::repository`]) the project's builds
/// give an image of: each building service's `image`, else compose's
/// default name `<project>-<service>`, and each `build.tags` entry. A
/// service running an image of one of them runs what the project built,
/// whatever its tag ([`ServiceFacts::image_built`]).
pub fn built_repositories(
    services: &serde_json::Map<String, Json>,
    project: &str,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (svc, def) in services {
        let Some(build) = def.get("build").filter(|b| !b.is_null()) else {
            continue;
        };
        let name = def
            .get("image")
            .and_then(as_str)
            .map_or_else(|| format!("{project}-{svc}"), str::to_string);
        out.extend(super::image::repository(&name));
        out.extend(
            build
                .get("tags")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .filter_map(as_str)
                .filter_map(super::image::repository),
        );
    }
    out
}

/// A short-syntax volume `src:dst[:opts]`: the source and read-only flag
/// when the source is a host path (`/`, `.` or `~` first), or the named
/// volume.
enum ShortVolume {
    Bind(String, bool),
    Named(String, bool),
    Anonymous,
}

fn short_volume(s: &str) -> ShortVolume {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 {
        return ShortVolume::Anonymous;
    }
    let ro = parts
        .get(2)
        .is_some_and(|o| o.split(',').any(|t| t == "ro"));
    let src = parts[0];
    if src.starts_with(['/', '.', '~']) {
        ShortVolume::Bind(src.to_string(), ro)
    } else {
        ShortVolume::Named(src.to_string(), ro)
    }
}

/// Extract every host path from `docker compose config --format json`
/// output.
///
/// # Errors
///
/// [`ExtractError`] when the output is not a JSON object with a `services`
/// map.
pub fn rendered(bytes: &[u8], project: &str) -> Result<Rendered, ExtractError> {
    let doc: Json = serde_json::from_slice(bytes).map_err(|e| ExtractError(e.to_string()))?;
    let services = doc
        .get("services")
        .and_then(Json::as_object)
        .ok_or_else(|| ExtractError("no services map".into()))?;
    let top_volumes = doc.get("volumes").and_then(Json::as_object);
    let top_networks = doc.get("networks").and_then(Json::as_object);
    let mut out = Rendered::default();
    for u in super::keys::unjudged(&doc) {
        let item = unjudged_item(&u);
        out.refused.push(Refused {
            service: u.service,
            kind: HostPathKind::Capability,
            path: u.key,
            rule: FixedBindRule::UnjudgedKey,
            item,
        });
    }
    let volume_def = |key: &str, name: &str| {
        let top = top_volumes.and_then(|t| t.get(key));
        volume_def_item(
            name,
            top.and_then(|t| t.get("driver")),
            top.and_then(|t| t.get("driver_opts")),
        )
    };
    // Each top-level volume's driver and options, judged once.
    let volume_verdict = |key: &str| -> VolumeOpts {
        let top = top_volumes.and_then(|t| t.get(key));
        let driver = top.and_then(|t| t.get("driver"));
        let opts = string_map(top.and_then(|t| t.get("driver_opts")));
        let opts = opts.as_ref().map(Option::as_ref).map_err(|_| ());
        match driver {
            None | Some(Json::Null) => volume_opts(None, opts),
            Some(Json::String(d)) => volume_opts(Some(d), opts),
            Some(other) => VolumeOpts::Unjudged(format!("driver={other}")),
        }
    };
    // A declared volume no service mounts is still created by compose: an
    // unjudged one is refused at project level.
    let mounted: BTreeSet<&str> = services
        .values()
        .flat_map(|def| {
            def.get("volumes")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|v| match v {
            Json::String(short) => match short_volume(short) {
                ShortVolume::Named(src, _) => top_volumes
                    .and_then(|t| t.get_key_value(src.as_str()))
                    .map(|(k, _)| k.as_str()),
                _ => None,
            },
            o if o.get("type").and_then(as_str).unwrap_or("volume") == "volume" => {
                o.get("source").and_then(as_str)
            }
            _ => None,
        })
        .collect();
    for (key, _) in top_volumes.into_iter().flatten() {
        if let VolumeOpts::Unjudged(what) = volume_verdict(key)
            && !mounted.contains(key.as_str())
        {
            let name = volume_name(top_volumes, key, project).0;
            out.refused.push(Refused {
                service: None,
                kind: HostPathKind::VolumeDriverOpts,
                path: format!("{name}:{what}"),
                rule: FixedBindRule::VolumeDriver,
                item: volume_def(key, &name),
            });
        }
    }

    // A network definition whose driver or options are not a plain bridge's
    // is a project item, judged once.
    for (key, def) in top_networks.into_iter().flatten() {
        let name = network_name(top_networks, key, project);
        if let Some((what, item)) = network_def_item(&name, def) {
            out.refused.push(Refused {
                service: None,
                kind: HostPathKind::Capability,
                path: format!("network:{name}:{what}"),
                rule: FixedBindRule::NetworkDriver,
                item,
            });
        }
    }

    // Top-level secrets and configs: checked once project-level, then once
    // per service that references them (§10.2 "Service scope").
    let mut refs: BTreeMap<(&str, String), Vec<String>> = BTreeMap::new();
    for (svc, def) in services {
        for (section, list) in [
            ("secrets", def.get("secrets")),
            ("configs", def.get("configs")),
            // A build secret is the same top-level secret, mounted into the
            // build of this service.
            ("secrets", def.get("build").and_then(|b| b.get("secrets"))),
        ] {
            for r in list.and_then(Json::as_array).into_iter().flatten() {
                let source = match r {
                    Json::String(s) => Some(s.clone()),
                    other => other.get("source").and_then(as_str).map(str::to_string),
                };
                if let Some(source) = source {
                    refs.entry((section, source)).or_default().push(svc.clone());
                }
            }
        }
    }
    for (section, kind) in [
        ("secrets", HostPathKind::SecretFile),
        ("configs", HostPathKind::ConfigFile),
    ] {
        for (name, def) in doc
            .get(section)
            .and_then(Json::as_object)
            .into_iter()
            .flatten()
        {
            let Some(file) = def.get("file").and_then(as_str) else {
                continue;
            };
            out.host_paths.push(HostPath::new(None, kind, file, true));
            let mut users: Vec<&String> = refs
                .get(&(section, name.clone()))
                .into_iter()
                .flatten()
                .collect();
            users.sort();
            users.dedup();
            for svc in users {
                out.host_paths
                    .push(HostPath::new(Some(svc), kind, file, true));
            }
        }
    }

    let built = built_repositories(services, project);
    for (svc, def) in services {
        out.services.push(svc.clone());
        let mut facts = service_facts(def, top_networks, project);
        facts.image_built = facts
            .image
            .as_deref()
            .and_then(super::image::repository)
            .is_some_and(|r| built.contains(&r));
        out.facts.insert(svc.clone(), facts);
        for key in attached_networks(def) {
            let name = network_name(top_networks, key, project);
            if name != "host" && name != "none" {
                let def = top_networks
                    .and_then(|t| t.get(key))
                    .and_then(|d| network_def_item(&name, d))
                    .and_then(|(_, item)| match item {
                        Item::NetworkDef { driver, opts, .. } => Some((driver, opts)),
                        _ => None,
                    });
                out.named_networks.push(NamedNetworkUse {
                    service: svc.clone(),
                    name,
                    external: network_external(top_networks, key),
                    def,
                });
            }
        }
        let s = Some(svc.as_str());

        // env_file: strings, or {path, required}.
        let env_files: Vec<&Json> = match def.get("env_file") {
            Some(Json::Array(a)) => a.iter().collect(),
            Some(v @ Json::String(_)) => vec![v],
            _ => Vec::new(),
        };
        for e in env_files {
            let p = match e {
                Json::String(p) => Some(p.as_str()),
                o => o.get("path").and_then(as_str),
            };
            if let Some(p) = p {
                let mut hp = HostPath::new(s, HostPathKind::EnvFile, p, true);
                hp.optional = json_optional(e);
                out.host_paths.push(hp);
            }
        }

        // label_file: a string or a list.
        let label_files: Vec<&str> = match def.get("label_file") {
            Some(Json::Array(a)) => a.iter().filter_map(Json::as_str).collect(),
            Some(Json::String(p)) => vec![p.as_str()],
            _ => Vec::new(),
        };
        for p in label_files {
            out.host_paths
                .push(HostPath::new(s, HostPathKind::LabelFile, p, true));
        }

        // volumes_from: `service:<s>` (or a bare service name) is judged
        // through that service's own mounts; `container:<name>` is not in
        // the project and is reported for refusal.
        for v in def
            .get("volumes_from")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
        {
            if v.starts_with("container:") {
                out.host_paths.push(HostPath::new(
                    s,
                    HostPathKind::VolumesFrom,
                    v,
                    v.ends_with(":ro"),
                ));
            }
        }

        // volumes: long form (what compose renders) or short strings.
        for v in def
            .get("volumes")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            let (kind, source, ro) = match v {
                Json::String(short) => match short_volume(short) {
                    ShortVolume::Bind(src, ro) => ("bind", src, ro),
                    ShortVolume::Named(src, ro) => ("volume", src, ro),
                    ShortVolume::Anonymous => continue,
                },
                o => {
                    let ro = o.get("read_only").and_then(Json::as_bool).unwrap_or(false);
                    let t = o.get("type").and_then(as_str).unwrap_or("volume");
                    let Some(src) = o.get("source").and_then(as_str) else {
                        continue;
                    };
                    (t, src.to_string(), ro)
                }
            };
            match kind {
                "bind" => {
                    out.host_paths
                        .push(HostPath::new(s, HostPathKind::VolumeBind, &source, ro))
                }
                "volume" if !source.is_empty() => {
                    let (name, external) = volume_name(top_volumes, &source, project);
                    match volume_verdict(&source) {
                        VolumeOpts::Plain | VolumeOpts::Tmpfs => {}
                        VolumeOpts::Bind {
                            device,
                            read_only: opt_ro,
                        } => out.host_paths.push(HostPath::new(
                            s,
                            HostPathKind::VolumeDriverOpts,
                            &device,
                            ro || opt_ro,
                        )),
                        VolumeOpts::Unjudged(what) => {
                            out.refused.push(Refused {
                                service: Some(svc.clone()),
                                kind: HostPathKind::VolumeDriverOpts,
                                path: format!("{name}:{what}"),
                                rule: FixedBindRule::VolumeDriver,
                                item: volume_def(&source, &name),
                            });
                            if let Some(f) = out.facts.get_mut(svc) {
                                f.unjudged_volumes.push(name.clone());
                            }
                        }
                    }
                    out.named_volumes.push(NamedVolumeUse {
                        service: svc.clone(),
                        name,
                        read_only: ro,
                        external,
                    });
                }
                _ => {}
            }
        }

        // devices: "src[:dst[:perm]]" or {source, target, permissions}. A
        // source that is not absolute is a CDI name, a device request of the
        // service's facts, and no host path.
        for d in def
            .get("devices")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(Ok(src)) = device_source(d) {
                out.host_paths
                    .push(HostPath::new(s, HostPathKind::Device, &src, false));
            }
        }

        // build: a context string, or the long form.
        if let Some(build) = def.get("build") {
            let (context, obj) = match build {
                Json::String(c) => (Some(c.as_str()), None),
                o => (o.get("context").and_then(as_str).or(Some(".")), Some(o)),
            };
            let local_context = context.filter(|c| !is_remote_context(c));
            if let Some(c) = local_context {
                out.host_paths
                    .push(HostPath::new(s, HostPathKind::BuildContext, c, true));
            }
            if let Some(o) = obj {
                if let (Some(c), Some(df)) = (local_context, o.get("dockerfile").and_then(as_str)) {
                    let mut hp = HostPath::new(s, HostPathKind::Dockerfile, df, true);
                    if !df.starts_with('/') {
                        hp.base = Some(c.to_string());
                    }
                    out.host_paths.push(hp);
                }
                let extra: Vec<String> = match o.get("additional_contexts") {
                    Some(Json::Object(m)) => m
                        .values()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                    Some(Json::Array(a)) => a
                        .iter()
                        .filter_map(|v| v.as_str()?.split_once('=').map(|(_, p)| p.to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                for p in extra.iter().filter(|p| !is_remote_context(p)) {
                    out.host_paths
                        .push(HostPath::new(s, HostPathKind::AdditionalContext, p, true));
                }
                let ssh: Vec<String> = match o.get("ssh") {
                    Some(Json::Array(a)) => a
                        .iter()
                        .filter_map(|v| v.as_str()?.split_once('=').map(|(_, p)| p.to_string()))
                        .collect(),
                    Some(Json::Object(m)) => m
                        .iter()
                        .filter(|(k, _)| k.as_str() != "default")
                        .filter_map(|(_, v)| v.as_str().map(str::to_string))
                        .collect(),
                    _ => Vec::new(),
                };
                for p in ssh.iter().filter(|p| !p.is_empty()) {
                    out.host_paths
                        .push(HostPath::new(s, HostPathKind::BuildSsh, p, true));
                }
            }
        }
    }
    Ok(out)
}

/// A compose-read reference found in a raw compose file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRef {
    pub path: HostPath,
    /// The file is another compose file to read in turn (an `include` or
    /// `extends` target).
    pub follow: bool,
    /// For a followed `include` with a `project_directory`: that directory
    /// (relative to this file's base), which the included file's own
    /// relative paths resolve against. `None`: the followed file's own
    /// directory.
    pub follow_base: Option<String>,
    /// For a followed `include`: the files the included file's variables
    /// come from beneath the including file's ([`super::interp`]), each as
    /// written with whether it is optional, and the include's project
    /// directory as written (`project_directory`, or the directory of its
    /// first `path`). `None` for anything else.
    pub include_env: Option<IncludeEnv>,
}

/// The env files of one `include` entry, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludeEnv {
    /// Its `env_file` list; empty: compose reads `<project_dir>/.env`.
    pub env_files: Vec<(String, bool)>,
    /// Its `project_directory`, or the directory of its first `path`.
    pub project_dir: String,
}

/// Unwrap compose's YAML tags (`!override`, `!reset`) so the value beneath
/// is judged; any other tag is refused, never skipped.
fn untag(v: Yaml) -> Result<Yaml, ExtractError> {
    Ok(match v {
        Yaml::Tagged(t) => {
            let t = *t;
            if t.tag == "override" || t.tag == "reset" {
                untag(t.value)?
            } else {
                return Err(ExtractError(format!("unsupported YAML tag {}", t.tag)));
            }
        }
        Yaml::Sequence(s) => Yaml::Sequence(s.into_iter().map(untag).collect::<Result<_, _>>()?),
        Yaml::Mapping(m) => {
            let mut out = serde_yaml_ng::Mapping::new();
            for (k, v) in m {
                out.insert(untag(k)?, untag(v)?);
            }
            Yaml::Mapping(out)
        }
        other => other,
    })
}

/// A string, or a list of strings and `{path, required}` maps: each path,
/// and whether it is optional (`required: false`).
fn yaml_paths(v: Option<&Yaml>) -> Vec<(String, bool)> {
    let one = |e: &Yaml| match e {
        Yaml::String(s) => Some((s.clone(), false)),
        Yaml::Mapping(m) => m.get("path").and_then(Yaml::as_str).map(|p| {
            let optional = m.get("required").and_then(Yaml::as_bool) == Some(false);
            (p.to_string(), optional)
        }),
        _ => None,
    };
    match v {
        Some(Yaml::Sequence(seq)) => seq.iter().filter_map(one).collect(),
        Some(e) => one(e).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Parse one raw compose file's YAML for the paths compose reads before it
/// renders: top-level `include` (string, or `{path, project_directory,
/// env_file}`; the `env_file` is `include_env_file`),
/// `services.*.extends.file`, `services.*.env_file` and
/// `services.*.label_file`. Each relative path resolves against `base`:
/// the project directory for a `-f` file (compose runs with
/// `--project-directory .`), the included file's directory or its
/// `project_directory` for an included one.
///
/// Every value is returned as written with `raw` set; one holding `$` is
/// interpolated by compose, and the caller resolves it
/// ([`super::interp::resolve`]) or the check refuses it. YAML tags are
/// unwrapped ([`untag`]).
///
/// # Errors
///
/// [`ExtractError`] when the bytes are not YAML, or hold an unknown tag.
pub fn raw_refs(text: &str, base: &str) -> Result<Vec<RawRef>, ExtractError> {
    let doc: Yaml = serde_yaml_ng::from_str(text).map_err(|e| ExtractError(e.to_string()))?;
    let mut doc = untag(doc)?;
    doc.apply_merge().map_err(|e| ExtractError(e.to_string()))?;
    let mut out = Vec::new();
    let push = |out: &mut Vec<RawRef>,
                service: Option<&str>,
                kind,
                (p, optional): (&str, bool),
                follow,
                follow_base: Option<&str>| {
        let mut hp = HostPath::new(service, kind, p, true);
        hp.base = Some(base.to_string());
        hp.raw = true;
        hp.optional = optional;
        out.push(RawRef {
            path: hp,
            follow,
            follow_base: follow_base.map(str::to_string),
            include_env: None,
        });
    };
    // The directory of an include's first path, as written: compose's
    // default project directory for it.
    let dir_of = |p: &str| match p.trim_end_matches('/').rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => p[..i].to_string(),
        None => ".".to_string(),
    };

    for inc in doc
        .get("include")
        .and_then(Yaml::as_sequence)
        .into_iter()
        .flatten()
    {
        match inc {
            Yaml::String(p) => {
                push(
                    &mut out,
                    None,
                    HostPathKind::Include,
                    (p, false),
                    true,
                    None,
                );
                if let Some(r) = out.last_mut() {
                    r.include_env = Some(IncludeEnv {
                        env_files: Vec::new(),
                        project_dir: dir_of(p),
                    });
                }
            }
            Yaml::Mapping(m) => {
                let pd = m.get("project_directory").and_then(Yaml::as_str);
                let paths = yaml_paths(m.get("path"));
                let env = IncludeEnv {
                    env_files: yaml_paths(m.get("env_file")),
                    project_dir: pd.map_or_else(
                        || paths.first().map_or_else(String::new, |(p, _)| dir_of(p)),
                        str::to_string,
                    ),
                };
                for (p, _) in &paths {
                    push(&mut out, None, HostPathKind::Include, (p, false), true, pd);
                    if let Some(r) = out.last_mut() {
                        r.include_env = Some(env.clone());
                    }
                }
                // Not delivered: compose interpolates the included file
                // from it.
                for (p, optional) in yaml_paths(m.get("env_file")) {
                    push(
                        &mut out,
                        None,
                        HostPathKind::IncludeEnvFile,
                        (&p, optional),
                        false,
                        None,
                    );
                }
                if let Some(pd) = pd {
                    push(
                        &mut out,
                        None,
                        HostPathKind::Include,
                        (pd, false),
                        false,
                        None,
                    );
                    let dotenv = format!("{}/.env", pd.trim_end_matches('/'));
                    push(
                        &mut out,
                        None,
                        HostPathKind::Dotenv,
                        (&dotenv, false),
                        false,
                        None,
                    );
                }
            }
            _ => {}
        }
    }
    let mut seen = BTreeSet::new();
    for (name, def) in doc
        .get("services")
        .and_then(Yaml::as_mapping)
        .into_iter()
        .flatten()
    {
        let Some(svc) = name.as_str() else { continue };
        if let Some(file) = def
            .get("extends")
            .and_then(|e| e.get("file"))
            .and_then(Yaml::as_str)
            && seen.insert((svc.to_string(), file.to_string()))
        {
            push(
                &mut out,
                Some(svc),
                HostPathKind::Extends,
                (file, false),
                true,
                None,
            );
        }
        for (p, optional) in yaml_paths(def.get("env_file")) {
            push(
                &mut out,
                Some(svc),
                HostPathKind::EnvFile,
                (&p, optional),
                false,
                None,
            );
        }
        for (p, _) in yaml_paths(def.get("label_file")) {
            push(
                &mut out,
                Some(svc),
                HostPathKind::LabelFile,
                (&p, false),
                false,
                None,
            );
        }
    }
    Ok(out)
}

/// The top-level networks of a rendered project (`docker compose config
/// --format json`), each with its docker name ([`network_name`]), whether it
/// is external, and what the render sets of its definition. A field the
/// render leaves out stays `None` (or empty); `labels` and `driver_opts`
/// values that are not strings are skipped. Nothing live is read.
///
/// # Errors
///
/// [`ExtractError`] when the bytes are not a JSON document.
pub fn project_networks(
    bytes: &[u8],
    project: &str,
) -> Result<Vec<crate::proto::docker_ops::ProjectNetwork>, ExtractError> {
    use crate::proto::docker_ops::{IpamPool, NetworkSpec, ProjectNetwork};
    let doc: Json = serde_json::from_slice(bytes).map_err(|e| ExtractError(e.to_string()))?;
    let top = doc.get("networks").and_then(Json::as_object);
    let text = |v: Option<&Json>| v.and_then(as_str).map(str::to_string);
    let strings = |v: Option<&Json>| -> BTreeMap<String, String> {
        v.and_then(Json::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| as_str(v).map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for (key, def) in top.into_iter().flatten() {
        let ipam = def.get("ipam");
        let mut labels = strings(def.get("labels"));
        labels.retain(|k, _| !k.starts_with("com.docker.compose."));
        out.push(ProjectNetwork {
            key: key.clone(),
            name: network_name(top, key, project),
            external: network_external(top, key),
            rendered: NetworkSpec {
                driver: text(def.get("driver")),
                internal: def.get("internal").and_then(Json::as_bool),
                attachable: def.get("attachable").and_then(Json::as_bool),
                enable_ipv6: def.get("enable_ipv6").and_then(Json::as_bool),
                options: strings(def.get("driver_opts")),
                ipam_driver: text(ipam.and_then(|i| i.get("driver"))),
                ipam: ipam
                    .and_then(|i| i.get("config"))
                    .and_then(Json::as_array)
                    .map(|pools| {
                        pools
                            .iter()
                            .map(|p| IpamPool {
                                subnet: text(p.get("subnet")),
                                gateway: text(p.get("gateway")),
                                ip_range: text(p.get("ip_range")),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                labels,
            },
            live: None,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn project_networks_name_and_define_each_top_level_network() {
        let doc = json!({
            "services": {"app": {"image": "x"}},
            "networks": {
                "net-internet": {
                    "name": "net-internet",
                    "driver": "bridge",
                    "driver_opts": {"com.docker.network.bridge.enable_icc": "false"},
                    "ipam": {"config": [{"subnet": "198.19.129.0/24"}]},
                    "labels": {"owner": "traefik", "com.docker.compose.network": "x"}
                },
                "default": {},
                "lan": {"external": true}
            }
        });
        let nets = project_networks(doc.to_string().as_bytes(), "traefik").unwrap();
        let by = |k: &str| nets.iter().find(|n| n.key == k).unwrap();
        let inet = by("net-internet");
        assert_eq!(inet.name, "net-internet");
        assert!(!inet.external);
        assert_eq!(inet.rendered.driver.as_deref(), Some("bridge"));
        assert_eq!(
            inet.rendered.ipam[0].subnet.as_deref(),
            Some("198.19.129.0/24")
        );
        assert_eq!(inet.rendered.labels.len(), 1);
        assert_eq!(inet.rendered.internal, None);
        assert_eq!(by("default").name, "traefik_default");
        assert!(by("lan").external);
        assert_eq!(by("lan").name, "lan");
    }

    fn kinds(r: &Rendered) -> Vec<(Option<&str>, HostPathKind, &str, bool)> {
        r.host_paths
            .iter()
            .map(|h| (h.service.as_deref(), h.kind, h.path.as_str(), h.read_only))
            .collect()
    }

    /// A rendered config holding every host-path kind, long and short
    /// syntax, relative and absolute.
    #[test]
    fn rendered_covers_every_kind() {
        let cfg = json!({
            "name": "web",
            "services": {
                "app": {
                    "image": "x",
                    "env_file": [{"path": "/p/web/secrets/db.env", "required": true}, "/p/web/app.env"],
                    "volumes": [
                        {"type": "bind", "source": "/p/web/data", "target": "/data", "read_only": true},
                        {"type": "bind", "source": "./rel", "target": "/rel"},
                        {"type": "volume", "source": "cache", "target": "/cache"},
                        {"type": "volume", "source": "ext", "target": "/ext", "read_only": true},
                        {"type": "tmpfs", "target": "/tmp"},
                        "/abs/short:/s:ro",
                        "./short:/s2",
                        "named:/n",
                        "/anon"
                    ],
                    "devices": [{"source": "/dev/dri", "target": "/dev/dri", "permissions": "rwm"}, "/dev/kfd:/dev/kfd"],
                    "secrets": [{"source": "db"}],
                    "configs": ["cfg"],
                    "build": {
                        "context": "/p/web/src",
                        "dockerfile": "Dockerfile",
                        "additional_contexts": {"base": "/p/web/base", "img": "docker-image://alpine"},
                        "ssh": ["default", "id=/root/.ssh/id_ed25519"]
                    }
                },
                "remote": {"build": {"context": "https://github.com/x/y.git"}},
                "short": {"build": "/p/web/short"}
            },
            "volumes": {
                "cache": {"name": "web_cache", "driver_opts": {"type": "none", "o": "bind,ro", "device": "/srv/cache"}},
                "ext": {"name": "shared", "external": true},
                "named": {}
            },
            "secrets": {"db": {"name": "web_db", "file": "/p/web/secrets/db"}, "env": {"environment": "X"}},
            "configs": {"cfg": {"file": "/p/web/cfg.toml"}}
        });
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        assert_eq!(r.services, ["app", "remote", "short"]);
        let k = kinds(&r);
        use HostPathKind as K;
        for want in [
            (None, K::SecretFile, "/p/web/secrets/db", true),
            (Some("app"), K::SecretFile, "/p/web/secrets/db", true),
            (None, K::ConfigFile, "/p/web/cfg.toml", true),
            (Some("app"), K::ConfigFile, "/p/web/cfg.toml", true),
            (Some("app"), K::EnvFile, "/p/web/secrets/db.env", true),
            (Some("app"), K::EnvFile, "/p/web/app.env", true),
            (Some("app"), K::VolumeBind, "/p/web/data", true),
            (Some("app"), K::VolumeBind, "./rel", false),
            (Some("app"), K::VolumeDriverOpts, "/srv/cache", true),
            (Some("app"), K::VolumeBind, "/abs/short", true),
            (Some("app"), K::VolumeBind, "./short", false),
            (Some("app"), K::Device, "/dev/dri", false),
            (Some("app"), K::Device, "/dev/kfd", false),
            (Some("app"), K::BuildContext, "/p/web/src", true),
            (Some("app"), K::Dockerfile, "Dockerfile", true),
            (Some("app"), K::AdditionalContext, "/p/web/base", true),
            (Some("app"), K::BuildSsh, "/root/.ssh/id_ed25519", true),
            (Some("short"), K::BuildContext, "/p/web/short", true),
        ] {
            assert!(k.contains(&want), "missing {want:?} in {k:#?}");
        }
        assert!(!k.iter().any(|(s, _, _, _)| *s == Some("remote")));
        let df = r
            .host_paths
            .iter()
            .find(|h| h.kind == K::Dockerfile)
            .unwrap();
        assert_eq!(df.base.as_deref(), Some("/p/web/src"));
        let names: Vec<&str> = r.named_volumes.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, ["web_cache", "shared", "web_named"]);
    }

    /// The service-level facts the socket-proxy recognition reads.
    #[test]
    fn rendered_service_facts() {
        let cfg = json!({
            "services": {
                "proxy": {
                    "image": "tecnativa/docker-socket-proxy:0.3",
                    "environment": {"POST": "1", "CONTAINERS": "1", "UNSET": null},
                    "volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock", "read_only": true}]
                },
                "wollo": {
                    "image": "wollomatic/socket-proxy:1",
                    "command": ["-allowGET=.*", "-loglevel=info"],
                    "environment": ["SP_ALLOW_HEAD=.*", "BARE"]
                },
                "wide": {
                    "image": "x",
                    "build": {"context": "/p/web/src"},
                    "entrypoint": ["sh"],
                    "privileged": true,
                    "cap_add": ["SYS_ADMIN"],
                    "device_cgroup_rules": ["c 1:3 mr"],
                    "network_mode": "host",
                    "security_opt": ["no-new-privileges:true", "seccomp=unconfined", "label=disable"],
                    "volumes_from": ["db"],
                    "pid": "host",
                    "ipc": "container:db",
                    "cgroup": "host",
                    "uts": "service:db",
                    "runtime": "nvidia",
                    "group_add": ["video", 44],
                    "gpus": [{"driver": "nvidia", "count": -1}],
                    "deploy": {"resources": {"reservations": {"devices": [
                        {"driver": "nvidia", "capabilities": ["gpu"]}
                    ]}}}
                },
                "quiet": {
                    "image": "x",
                    "cap_add": [],
                    "pid": "private",
                    "runtime": "runc",
                    "network_mode": "bridge",
                    "security_opt": ["no-new-privileges:true"],
                    "deploy": {"resources": {"reservations": {"devices": []}, "limits": {"cpus": "1"}}},
                    "command": "serve --port 80"
                },
                "odd": {"image": "x", "cap_add": "NET_ADMIN", "group_add": {"x": 1}}
            }
        });
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let p = &r.facts["proxy"];
        assert_eq!(
            p.image.as_deref(),
            Some("tecnativa/docker-socket-proxy:0.3")
        );
        assert_eq!(p.environment["POST"].as_deref(), Some("1"));
        assert_eq!(p.environment["UNSET"], None);
        assert!(!p.build && !p.privileged && p.command.is_none());
        let w = &r.facts["wollo"];
        assert_eq!(
            w.command.as_deref().unwrap(),
            ["-allowGET=.*", "-loglevel=info"]
        );
        assert_eq!(w.environment["SP_ALLOW_HEAD"].as_deref(), Some(".*"));
        assert_eq!(w.environment["BARE"], None);
        let wide = &r.facts["wide"];
        assert!(
            wide.build
                && wide.entrypoint
                && wide.privileged
                && wide.devices
                && wide.host_namespace
                && wide.unconfined
                && wide.volumes_from
        );
        assert_eq!(wide.cap_add, ["SYS_ADMIN"]);
        assert_eq!(wide.device_cgroup_rules, ["c 1:3 mr"]);
        assert_eq!(
            wide.host_modes,
            [
                ("pid", "host".to_string()),
                ("network_mode", "host".to_string()),
                ("ipc", "container:db".to_string()),
                ("uts", "service:db".to_string()),
                ("cgroup", "host".to_string()),
            ]
        );
        assert_eq!(
            wide.unconfined_opts,
            ["seccomp=unconfined", "label=disable"]
        );
        assert_eq!(wide.group_add, ["video", "44"]);
        assert_eq!(
            wide.device_requests,
            [
                DeviceRequest::Reserved {
                    field: "gpus",
                    entry: Reservation {
                        driver: Some("nvidia".into()),
                        count: Some(DeviceCount::All),
                        ..Reservation::default()
                    }
                },
                DeviceRequest::Reserved {
                    field: RESERVATIONS_FIELD,
                    entry: Reservation {
                        driver: Some("nvidia".into()),
                        capabilities: vec!["gpu".into()],
                        ..Reservation::default()
                    }
                },
                DeviceRequest::Runtime("nvidia".into()),
            ]
        );
        let q = &r.facts["quiet"];
        assert!(q.cap_add.is_empty() && !q.host_namespace && !q.unconfined);
        assert!(q.host_modes.is_empty() && q.unconfined_opts.is_empty());
        assert!(q.group_add.is_empty() && q.device_requests.is_empty());
        assert!(q.device_cgroup_rules.is_empty());
        assert_eq!(q.command.as_deref().unwrap(), ["serve", "--port", "80"]);
        // A shape the module does not expect is still an entry.
        let o = &r.facts["odd"];
        assert_eq!(o.cap_add, ["NET_ADMIN"]);
        assert_eq!(o.group_add, [r#"{"x":1}"#]);
    }

    /// Every device request shape: each entry of `gpus` and of the
    /// reservations, read field by field, and CDI names in `devices`.
    #[test]
    fn device_request_shapes() {
        let cfg = json!({"services": {"app": {
            "image": "x",
            "gpus": "all",
            "deploy": {"resources": {"reservations": {"devices": [
                {"driver": "nvidia", "count": 1, "capabilities": ["gpu", "utility"]},
                {"driver": "nvidia", "count": "all"},
                {"count": "2"},
                {"count": -1},
                {"count": -2},
                {"count": "lots"},
                {"device_ids": ["0", "GPU-abc"], "capabilities": ["gpu"]},
                {"driver": "cdi", "device_ids": ["vendor.com/class=0"]},
                {"device_ids": ["0"], "options": {"x": "y"}},
                {"device_ids": [0]},
                {"driver": 7},
                {"capabilities": "gpu"},
                "gpu"
            ]}}},
            "devices": [
                "/dev/dri:/dev/dri",
                "nvidia.com/gpu=0",
                "vendor.com/class=a:1",
                {"source": "amd.com/gpu=all", "target": "amd.com/gpu=all"},
                {"source": "/dev/kfd"}
            ]
        }}});
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let reserved = |entry: Reservation| DeviceRequest::Reserved {
            field: RESERVATIONS_FIELD,
            entry,
        };
        let unreadable = Reservation {
            unreadable: true,
            ..Reservation::default()
        };
        assert_eq!(
            r.facts["app"].device_requests,
            [
                DeviceRequest::Reserved {
                    field: "gpus",
                    entry: Reservation {
                        count: Some(DeviceCount::All),
                        ..Reservation::default()
                    }
                },
                reserved(Reservation {
                    driver: Some("nvidia".into()),
                    count: Some(DeviceCount::N(1)),
                    capabilities: vec!["gpu".into(), "utility".into()],
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    driver: Some("nvidia".into()),
                    count: Some(DeviceCount::All),
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    count: Some(DeviceCount::N(2)),
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    count: Some(DeviceCount::All),
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    count: Some(DeviceCount::Other("-2".into())),
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    count: Some(DeviceCount::Other("lots".into())),
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    device_ids: vec!["0".into(), "GPU-abc".into()],
                    capabilities: vec!["gpu".into()],
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    driver: Some("cdi".into()),
                    device_ids: vec!["vendor.com/class=0".into()],
                    ..Reservation::default()
                }),
                reserved(Reservation {
                    device_ids: vec!["0".into()],
                    options: true,
                    ..Reservation::default()
                }),
                reserved(unreadable.clone()),
                reserved(Reservation {
                    driver: Some("7".into()),
                    unreadable: true,
                    ..Reservation::default()
                }),
                reserved(unreadable.clone()),
                reserved(unreadable),
                DeviceRequest::Cdi("nvidia.com/gpu=0".into()),
                DeviceRequest::Cdi("vendor.com/class=a:1".into()),
                DeviceRequest::Cdi("amd.com/gpu=all".into()),
            ]
        );
        // Only the absolute sources are host paths.
        let devices: Vec<&str> = r
            .host_paths
            .iter()
            .filter(|h| h.kind == HostPathKind::Device)
            .map(|h| h.path.as_str())
            .collect();
        assert_eq!(devices, ["/dev/dri", "/dev/kfd"]);
        // Empty lists request nothing; any other non-list is one entry.
        for (gpus, n) in [
            (json!([]), 0),
            (json!(null), 0),
            (json!(""), 0),
            (json!({"count": 1}), 1),
            (json!(true), 1),
        ] {
            let cfg = json!({"services": {"app": {"image": "x", "gpus": gpus}}});
            let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
            assert_eq!(r.facts["app"].device_requests.len(), n, "{gpus}");
        }
    }

    #[test]
    fn volume_opts_admit_only_binds_and_tmpfs() {
        let m = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let judge = |pairs: &[(&str, &str)]| volume_opts(Some("local"), Ok(Some(&m(pairs))));
        let bind = |d: &str, ro| VolumeOpts::Bind {
            device: d.into(),
            read_only: ro,
        };
        let unjudged = VolumeOpts::Unjudged("driver_opts".into());
        assert_eq!(
            judge(&[("type", "none"), ("o", "bind"), ("device", "/x")]),
            bind("/x", false)
        );
        assert_eq!(
            judge(&[("o", "rbind,ro"), ("device", "/x")]),
            bind("/x", true)
        );
        assert_eq!(
            judge(&[("type", "bind"), ("device", "/x")]),
            bind("/x", false)
        );
        assert_eq!(
            judge(&[("type", "tmpfs"), ("device", "tmpfs")]),
            VolumeOpts::Tmpfs
        );
        assert_eq!(
            judge(&[("type", "tmpfs"), ("o", "size=100m,uid=1000,noexec")]),
            VolumeOpts::Tmpfs
        );
        assert_eq!(judge(&[]), VolumeOpts::Plain);
        assert_eq!(volume_opts(None, Ok(None)), VolumeOpts::Plain);
        // A filesystem mounted from a device, overlay, a network share, a
        // bind with options beyond ro/rw, a key not read, no bind at all.
        for pairs in [
            &[("type", "ext4"), ("device", "/dev/sda1")][..],
            &[
                ("type", "overlay"),
                ("o", "lowerdir=/etc,upperdir=/u,workdir=/w"),
                ("device", "overlay"),
            ],
            &[
                ("type", "nfs"),
                ("o", "addr=1.2.3.4"),
                ("device", ":/export"),
            ],
            &[("type", "cifs"), ("o", "username=x"), ("device", "//h/s")],
            &[("type", "none"), ("o", "bind,suid"), ("device", "/x")],
            &[("type", "none"), ("device", "/x")],
            &[("type", "none"), ("o", "bind")],
            &[("type", "tmpfs"), ("device", "/dev/sda1")],
            &[("type", "tmpfs"), ("o", "exec,suid")],
            &[("type", "bind"), ("device", "/x"), ("extra", "1")],
        ] {
            assert_eq!(judge(pairs), unjudged, "{pairs:?}");
        }
        assert_eq!(volume_opts(Some("local"), Err(())), unjudged);
        assert_eq!(
            volume_opts(Some("rexray/ebs"), Ok(None)),
            VolumeOpts::Unjudged("driver=rexray/ebs".into())
        );
    }

    /// A repository any service of the project builds or tags (its `image`,
    /// a `build.tags` entry, or compose's default `<project>-<service>`)
    /// marks every service running an image of it, whatever its tag.
    #[test]
    fn an_image_built_anywhere_in_the_project_is_marked() {
        let cfg = json!({"services": {
            "proxy": {"image": "tecnativa/docker-socket-proxy:0.3"},
            "builder": {"image": "app:1", "build": {"context": ".",
                        "tags": ["docker.io/tecnativa/docker-socket-proxy:edge"]}},
            "plain": {"image": "alpine:3.21"},
            "named": {"image": "web-anon"},
            "anon": {"build": "."}
        }});
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let built: Vec<(&str, bool)> = r
            .facts
            .iter()
            .map(|(s, f)| (s.as_str(), f.image_built))
            .collect();
        assert_eq!(
            built,
            [
                ("anon", false),
                ("builder", true),
                ("named", true),
                ("plain", false),
                ("proxy", true),
            ]
        );
    }

    /// Volumes whose driver or options are not judged are refused, per
    /// service that mounts them and at project level when none does; a
    /// bind is still a host path.
    #[test]
    fn rendered_refuses_unjudged_volumes() {
        let cfg = json!({
            "services": {"app": {"image": "x", "volumes": [
                {"type": "volume", "source": "disk", "target": "/d"},
                {"type": "volume", "source": "plug", "target": "/p"},
                {"type": "volume", "source": "data", "target": "/data"},
                "fast:/f"
            ]}},
            "volumes": {
                "disk": {"driver_opts": {"type": "ext4", "device": "/dev/sdb1"}},
                "plug": {"name": "shared", "driver": "rexray/ebs"},
                "data": {"driver_opts": {"type": "none", "o": "bind", "device": "/srv/data"}},
                "fast": {"driver_opts": {"type": "tmpfs", "device": "tmpfs"}},
                "idle": {"driver_opts": {"type": "nfs", "o": "addr=h", "device": ":/e"}},
                "odd": {"driver_opts": {"type": "none", "o": 1, "device": "/x"}}
            }
        });
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let refused: Vec<(Option<&str>, HostPathKind, &str, FixedBindRule)> = r
            .refused
            .iter()
            .map(|x| (x.service.as_deref(), x.kind, x.path.as_str(), x.rule))
            .collect();
        let k = HostPathKind::VolumeDriverOpts;
        let rule = FixedBindRule::VolumeDriver;
        assert_eq!(
            refused,
            [
                (None, k, "web_idle:driver_opts", rule),
                (None, k, "web_odd:driver_opts", rule),
                (Some("app"), k, "web_disk:driver_opts", rule),
                (Some("app"), k, "shared:driver=rexray/ebs", rule),
            ]
        );
        assert_eq!(r.facts["app"].unjudged_volumes, ["web_disk", "shared"]);
        assert!(kinds(&r).contains(&(Some("app"), k, "/srv/data", false)));
    }

    /// A network definition whose driver or options are not a plain
    /// bridge's is one project item, `NetworkDef` with its docker name,
    /// driver and string options; a plain bridge is none. The attachment
    /// carries the definition for the existing-network check.
    #[test]
    fn a_non_bridge_network_definition_is_a_project_item() {
        let cfg = json!({
            "services": {"app": {"image": "x", "networks": ["lan", "plain"]}},
            "networks": {
                "lan": {"driver": "macvlan", "driver_opts": {"parent": "eth0"}},
                "named": {"name": "br-lan", "driver_opts": {"com.docker.network.bridge.name": "br0"}},
                "plain": {"driver": "bridge", "driver_opts": {"com.docker.network.driver.mtu": "1400"}}
            }
        });
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let defs: Vec<(Option<&str>, &str, &Item)> = r
            .refused
            .iter()
            .filter(|x| x.rule == FixedBindRule::NetworkDriver)
            .map(|x| (x.service.as_deref(), x.path.as_str(), &x.item))
            .collect();
        let lan = Item::NetworkDef {
            name: "web_lan".into(),
            driver: Some("macvlan".into()),
            opts: BTreeMap::from([("parent".to_string(), "eth0".to_string())]),
        };
        let named = Item::NetworkDef {
            name: "br-lan".into(),
            driver: None,
            opts: BTreeMap::from([(
                "com.docker.network.bridge.name".to_string(),
                "br0".to_string(),
            )]),
        };
        assert_eq!(
            defs,
            [
                (None, "network:web_lan:driver=macvlan", &lan),
                (None, "network:br-lan:driver_opts", &named),
            ]
        );
        assert!(
            r.refused
                .iter()
                .all(|x| x.rule != FixedBindRule::UnjudgedKey)
        );
        let uses: Vec<(&str, bool)> = r
            .named_networks
            .iter()
            .map(|u| (u.name.as_str(), u.def.is_some()))
            .collect();
        assert_eq!(uses, [("web_lan", true), ("web_plain", false)]);
    }

    /// An attachment to a network whose docker name is `host` is host
    /// networking; one to any other network is not.
    #[test]
    fn a_host_network_attachment_is_host_networking() {
        let cfg = json!({
            "services": {
                "list": {"image": "x", "networks": ["hostnet"], "pid": "host", "ipc": "host"},
                "map": {"image": "x", "networks": {"hostnet": null, "front": {"aliases": ["a"]}}},
                "plain": {"image": "x", "networks": {"front": null, "default": null}},
                "bare": {"image": "x", "networks": ["host"]}
            },
            "networks": {
                "hostnet": {"name": "host", "external": true},
                "front": {"name": "proxy", "external": true},
                "default": {"name": "web_default"},
                "host": {"external": true}
            }
        });
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let host = ("network_mode", "host".to_string());
        assert_eq!(
            r.facts["list"].host_modes,
            [
                ("pid", "host".to_string()),
                host.clone(),
                ("ipc", "host".to_string())
            ]
        );
        assert_eq!(r.facts["map"].host_modes, std::slice::from_ref(&host));
        assert!(r.facts["map"].host_namespace);
        assert_eq!(r.facts["bare"].host_modes, [host]);
        assert!(r.facts["plain"].host_modes.is_empty());
    }

    /// Lifecycle hooks: each privileged one is named, any hook is noted.
    #[test]
    fn privileged_hooks_are_facts() {
        let cfg = json!({"services": {
            "app": {"image": "x",
                    "post_start": [{"command": ["a"]}, {"command": ["b"], "privileged": true}],
                    "pre_stop": [{"command": ["c"], "privileged": "yes"}]},
            "calm": {"image": "x", "post_start": [{"command": ["a"], "privileged": false}]},
            "none": {"image": "x"}
        }});
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        assert_eq!(
            r.facts["app"].privileged_hooks,
            ["post_start[1]", "pre_stop[0]"]
        );
        assert!(r.facts["app"].hooks && !r.facts["app"].privileged);
        assert!(r.facts["calm"].hooks && r.facts["calm"].privileged_hooks.is_empty());
        assert!(!r.facts["none"].hooks);
    }

    /// Every `security_opt` but the confining ones is unconfining.
    #[test]
    fn security_opts_are_judged_by_allowlist() {
        let opts = [
            "no-new-privileges:true",
            "no-new-privileges",
            "seccomp=builtin",
            "apparmor=docker-default",
            "label=type:spc_t",
            "label=level:s0:c100,c200",
            "label=user:unconfined_u",
            "label:disable",
            "seccomp=/srv/allow-all.json",
            "apparmor=permissive",
            "systempaths=unconfined",
            "writable-cgroups=true",
            "Apparmor=Docker-Default",
        ];
        let cfg = json!({"services": {"app": {"image": "x", "security_opt": opts}}});
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        assert_eq!(r.facts["app"].unconfined_opts, opts[4..]);
        assert!(r.facts["app"].unconfined);
    }

    /// Unjudged keys are refused outright, as `capability` entries.
    #[test]
    fn rendered_refuses_unjudged_keys() {
        let cfg = json!({"services": {"app": {"image": "x", "use_api_socket": true}}});
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        assert_eq!(
            r.refused,
            [Refused {
                service: Some("app".into()),
                kind: HostPathKind::Capability,
                path: "use_api_socket".into(),
                rule: FixedBindRule::UnjudgedKey,
                item: Item::UnknownKey {
                    path: "use_api_socket".into(),
                    value: "true".into(),
                },
            }]
        );
    }

    #[test]
    fn rendered_refuses_garbage() {
        assert!(rendered(b"not json", "p").is_err());
        assert!(rendered(b"{}", "p").is_err());
    }

    #[test]
    fn raw_refs_find_includes_extends_and_env_files() {
        let yaml = r#"
include:
  - other/compose.yml
  - path: [a.yml, b.yml]
    project_directory: sub
    env_file: sub/x.env
x-base: &base
  env_file: anchored.env
services:
  web:
    <<: *base
    extends:
      file: common.yml
      service: base
  db:
    env_file:
      - path: db.env
        required: false
      - ${CONF}/y.env
"#;
        let refs = raw_refs(yaml, "/p/web").unwrap();
        let got: Vec<(Option<&str>, HostPathKind, &str, bool)> = refs
            .iter()
            .map(|r| {
                (
                    r.path.service.as_deref(),
                    r.path.kind,
                    r.path.path.as_str(),
                    r.follow,
                )
            })
            .collect();
        use HostPathKind as K;
        for want in [
            (None, K::Include, "other/compose.yml", true),
            (None, K::Include, "a.yml", true),
            (None, K::Include, "b.yml", true),
            (None, K::Include, "sub", false),
            (None, K::Dotenv, "sub/.env", false),
            (None, K::IncludeEnvFile, "sub/x.env", false),
            (Some("web"), K::Extends, "common.yml", true),
            (Some("web"), K::EnvFile, "anchored.env", false),
            (Some("db"), K::EnvFile, "db.env", false),
            (Some("db"), K::EnvFile, "${CONF}/y.env", false),
        ] {
            assert!(got.contains(&want), "missing {want:?} in {got:#?}");
        }
        assert!(
            refs.iter()
                .all(|r| r.path.raw && r.path.base.as_deref() == Some("/p/web"))
        );
        assert!(raw_refs(": : :\n\t-", "/p").is_err());
        // The included files' own paths resolve against the project_directory.
        let a = refs.iter().find(|r| r.path.path == "a.yml").unwrap();
        assert_eq!(a.follow_base.as_deref(), Some("sub"));
        let o = refs
            .iter()
            .find(|r| r.path.path == "other/compose.yml")
            .unwrap();
        assert_eq!(o.follow_base, None);
        let db = refs.iter().find(|r| r.path.path == "db.env").unwrap();
        assert!(db.path.optional, "required: false");
    }

    /// `!override` and `!reset` are unwrapped and the value beneath judged;
    /// an unknown tag is refused, never skipped.
    #[test]
    fn raw_refs_unwrap_tags_and_refuse_unknown_ones() {
        let yaml = "services:\n  web:\n    env_file: !override /etc/shadow\n    label_file: !reset [./l.labels]\n";
        let refs = raw_refs(yaml, "/p/web").unwrap();
        let got: Vec<(HostPathKind, &str)> = refs
            .iter()
            .map(|r| (r.path.kind, r.path.path.as_str()))
            .collect();
        assert!(
            got.contains(&(HostPathKind::EnvFile, "/etc/shadow")),
            "{got:?}"
        );
        assert!(
            got.contains(&(HostPathKind::LabelFile, "./l.labels")),
            "{got:?}"
        );
        let e = raw_refs(
            "services:\n  web:\n    env_file: !custom /etc/shadow\n",
            "/p",
        )
        .unwrap_err();
        assert!(e.0.contains("custom"), "{e}");
        let e = raw_refs("include: !weird [x.yml]\n", "/p").unwrap_err();
        assert!(e.0.contains("weird"), "{e}");
    }

    /// `label_file`, `volumes_from: container:`, per-service build secrets,
    /// and an optional `env_file`.
    #[test]
    fn rendered_label_files_volumes_from_and_build_secrets() {
        let cfg = json!({
            "services": {
                "app": {
                    "label_file": ["/p/web/app.labels"],
                    "volumes_from": ["container:other", "service:db", "db:ro"],
                    "env_file": [{"path": "/p/web/opt.env", "required": false}],
                    "build": {"context": "/p/web/src", "secrets": ["npmrc"]}
                },
                "db": {"label_file": "/p/web/db.labels"},
                "bystander": {"image": "x"}
            },
            "secrets": {"npmrc": {"file": "/p/web/secrets/npmrc"}}
        });
        let r = rendered(cfg.to_string().as_bytes(), "web").unwrap();
        let k = kinds(&r);
        use HostPathKind as K;
        for want in [
            (Some("app"), K::LabelFile, "/p/web/app.labels", true),
            (Some("db"), K::LabelFile, "/p/web/db.labels", true),
            (Some("app"), K::VolumesFrom, "container:other", false),
            (Some("app"), K::SecretFile, "/p/web/secrets/npmrc", true),
            (None, K::SecretFile, "/p/web/secrets/npmrc", true),
        ] {
            assert!(k.contains(&want), "missing {want:?} in {k:#?}");
        }
        assert_eq!(
            k.iter()
                .filter(|(_, kind, _, _)| *kind == K::VolumesFrom)
                .count(),
            1,
            "service refs are judged through the service: {k:#?}"
        );
        assert!(
            !k.iter().any(|(s, _, _, _)| *s == Some("bystander")),
            "a build secret is scoped to the service that uses it"
        );
        let opt = r
            .host_paths
            .iter()
            .find(|h| h.path == "/p/web/opt.env")
            .unwrap();
        assert!(opt.optional);
    }
}
