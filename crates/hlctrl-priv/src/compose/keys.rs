//! The rendered compose keys the checks judge or know to be harmless
//! (§10.10 "Unjudged keys"). The bind check (§10.3) and the content check
//! read a fixed set of keys; this module makes that set explicit and fails
//! closed on the rest: a key outside these lists, or a judged key holding a
//! value outside what is judged, is an [`Unjudged`] entry, refused as
//! `unjudged_key` whatever the node policy says.
//!
//! A key whose value is empty (null, `false`, `""`, `[]`, `{}`) is never
//! unjudged: it sets nothing. A key starting with `x-` (a compose extension)
//! is never unjudged in any map this module walks: compose allows extensions
//! at the top level and in every definition below it (a service, its
//! `build`, `deploy` and its `resources`, a hook, a network attachment, a
//! long-form mount and its `bind`/`volume`/`tmpfs`/`image`, a top-level volume,
//! network, `ipam`, secret or config), and they set nothing.
//!
//! Pure: the caller supplies the rendered config.

use serde_json::Value as Json;

/// One key (or value) the checks do not judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unjudged {
    /// The service it belongs to; `None` for a top-level entry.
    pub service: Option<String>,
    /// The key's path in the rendered config, below the service for a
    /// service key (`build.entitlements`, `provider`), from the top
    /// otherwise (`networks.lan.driver:macvlan`). A value that is refused
    /// follows a `:`.
    pub key: String,
    /// The key's value as rendered.
    pub value: Json,
}

/// Top-level keys.
const TOP: &[&str] = &[
    "name", "services", "volumes", "networks", "secrets", "configs",
];

/// Service keys: each is judged by the bind or content check, or sets
/// nothing that reaches the host beyond what those checks see.
const SERVICE: &[&str] = &[
    "annotations",
    "attach",
    "blkio_config",
    "build",
    "cap_add",
    "cap_drop",
    "cgroup",
    "command",
    "configs",
    "container_name",
    "cpu_count",
    "cpu_percent",
    "cpu_period",
    "cpu_quota",
    "cpu_rt_period",
    "cpu_rt_runtime",
    "cpu_shares",
    "cpus",
    "cpuset",
    "depends_on",
    "deploy",
    "develop",
    "device_cgroup_rules",
    "devices",
    "dns",
    "dns_opt",
    "dns_search",
    "domainname",
    "entrypoint",
    "env_file",
    "environment",
    "expose",
    "external_links",
    "extra_hosts",
    "gpus",
    "group_add",
    "healthcheck",
    "hostname",
    "image",
    "init",
    "ipc",
    "label_file",
    "labels",
    "links",
    "logging",
    "mac_address",
    "mem_limit",
    "mem_reservation",
    "mem_swappiness",
    "memswap_limit",
    "network_mode",
    "networks",
    "oom_kill_disable",
    "oom_score_adj",
    "pid",
    "pids_limit",
    "platform",
    "ports",
    "post_start",
    "pre_stop",
    "privileged",
    "profiles",
    "pull_policy",
    "read_only",
    "restart",
    "runtime",
    "scale",
    "secrets",
    "security_opt",
    "shm_size",
    "stdin_open",
    "stop_grace_period",
    "stop_signal",
    "storage_opt",
    "sysctls",
    "tmpfs",
    "tty",
    "ulimits",
    "user",
    "userns_mode",
    "uts",
    "volumes",
    "volumes_from",
    "working_dir",
];

/// `build` keys. Not here: `privileged` and `entitlements` (a build with
/// host privileges), `isolation`. `network` is judged by value;
/// `cache_from` and `cache_to` entry by entry ([`registry_cache`]).
const BUILD: &[&str] = &[
    "context",
    "dockerfile",
    "dockerfile_inline",
    "args",
    "ssh",
    "cache_from",
    "cache_to",
    "additional_contexts",
    "extra_hosts",
    "labels",
    "no_cache",
    "pull",
    "secrets",
    "shm_size",
    "target",
    "ulimits",
    "platforms",
    "tags",
    "network",
];

const DEPLOY: &[&str] = &[
    "mode",
    "replicas",
    "labels",
    "resources",
    "restart_policy",
    "update_config",
    "rollback_config",
    "placement",
    "endpoint_mode",
];

const RESOURCES: &[&str] = &["limits", "reservations"];
const LIMITS: &[&str] = &["cpus", "memory", "pids"];
/// `devices` is judged by the content check; `generic_resources` is not.
const RESERVATIONS: &[&str] = &["cpus", "memory", "devices"];

/// A `post_start` / `pre_stop` entry. `privileged` is judged by the content
/// check.
const HOOK: &[&str] = &[
    "command",
    "user",
    "privileged",
    "working_dir",
    "environment",
];

/// A service's attachment to a network (`networks.<name>`). Not here:
/// `driver_opts`.
const NET_ATTACH: &[&str] = &[
    "aliases",
    "ipv4_address",
    "ipv6_address",
    "link_local_ips",
    "mac_address",
    "priority",
    "gw_priority",
    "interface_name",
];

/// A long-form service volume.
const MOUNT: &[&str] = &[
    "type",
    "source",
    "target",
    "read_only",
    "consistency",
    "bind",
    "volume",
    "tmpfs",
    "image",
];
/// `image`: another image's filesystem, mounted read-only (Docker Engine 28
/// and newer); no host path, so no bind or path rule applies.
const MOUNT_TYPES: &[&str] = &["bind", "volume", "tmpfs", "image"];
/// An image mount's options: the directory of the image it mounts.
const MOUNT_IMAGE: &[&str] = &["subpath"];
const MOUNT_BIND: &[&str] = &["propagation", "create_host_path", "selinux", "recursive"];
/// Propagation that never carries a mount made in the container back to
/// the host.
const PROPAGATION: &[&str] = &["private", "rprivate", "slave", "rslave"];
/// `recursive` values that keep a read-only bind read-only throughout:
/// not `writable`, which leaves submounts writable.
const RECURSIVE: &[&str] = &["enabled", "disabled", "readonly"];
const MOUNT_VOLUME: &[&str] = &["nocopy", "subpath"];
const MOUNT_TMPFS: &[&str] = &["size", "mode"];

/// A top-level volume. `driver` and `driver_opts` are judged by
/// [`super::extract::volume_opts`].
const VOLUME: &[&str] = &["name", "external", "driver", "driver_opts", "labels"];

/// A top-level network. A string `driver` and string `driver_opts` are
/// judged as its definition (`extract::network_def_item`), against
/// [`NET_DRIVERS`] and [`NET_DRIVER_OPTS`].
const NETWORK: &[&str] = &[
    "name",
    "external",
    "driver",
    "driver_opts",
    "labels",
    "ipam",
    "internal",
    "attachable",
    "enable_ipv4",
    "enable_ipv6",
];
/// The network drivers admitted: a bridge on the host. Not `macvlan`,
/// `ipvlan` (a host interface as parent), `host` or a plugin.
pub const NET_DRIVERS: &[&str] = &["bridge"];
/// The bridge `driver_opts` admitted: they tune the network docker creates
/// and nothing else. Not `com.docker.network.bridge.name` (an existing host
/// bridge, a LAN one included, is reused under that name),
/// `...gateway_mode_ipv4`/`_ipv6`, `...trusted_host_interfaces`,
/// `...host_binding_ipv4` or any other: each changes what the host exposes
/// or routes. Compared exactly; no extension is admitted here, since the
/// driver receives every key.
pub const NET_DRIVER_OPTS: &[&str] = &[
    "com.docker.network.driver.mtu",
    "com.docker.network.bridge.enable_icc",
    "com.docker.network.bridge.enable_ip_masquerade",
    "com.docker.network.enable_ipv4",
    "com.docker.network.enable_ipv6",
];
const IPAM: &[&str] = &["driver", "config", "options"];

/// A top-level secret or config. Not here: `external`, `driver`,
/// `driver_opts`, `template_driver` (swarm's).
const SECRET: &[&str] = &["file", "environment", "content", "name", "labels"];

/// The attributes a `type=registry` build cache entry may set besides
/// `type`: where in the registry it lives and how it is encoded. A
/// `type=inline` entry may set none.
const REGISTRY_CACHE_ATTRS: &[&str] = &[
    "ref",
    "mode",
    "compression",
    "compression-level",
    "force-compression",
    "oci-mediatypes",
    "image-manifest",
    "ignore-error",
];

/// Whether a `build.cache_from` / `build.cache_to` entry keeps the cache in
/// a registry: an image reference (no `=`, `,` or `"`), or `type=registry`
/// or `type=inline` written as comma-separated `key=value` pairs with no
/// quoting. Every other cache type is refused: `local` reads (`src`) or
/// writes (`dest`) a host directory the bind check never sees, and `gha`,
/// `s3` and `azblob` reach services with credentials from the build's
/// environment. An entry with no `type` is refused too.
///
/// The entry is read as buildx reads it (`util/buildflags` `ParseCacheEntry`):
/// each field split at its first `=`, the key lowercased and nothing
/// trimmed, a later `type` replacing an earlier one. On top of that it fails
/// closed: a key that is not ASCII, a key given twice in any case, and any
/// key other than `type` and [`REGISTRY_CACHE_ATTRS`] (none for `inline`)
/// refuse the entry, so no spelling can make buildx see another type.
fn registry_cache(entry: &Json) -> bool {
    let Some(e) = entry.as_str() else {
        return false;
    };
    if e.is_empty() || e.contains('"') {
        return false;
    }
    if !e.contains('=') {
        return !e.contains(',');
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut kind = None;
    let mut attrs = Vec::new();
    for pair in e.split(',') {
        let Some((k, v)) = pair.split_once('=') else {
            return false;
        };
        if !k.is_ascii() {
            return false;
        }
        let k = k.to_ascii_lowercase();
        if !seen.insert(k.clone()) {
            return false;
        }
        if k == "type" {
            kind = Some(v);
        } else {
            attrs.push(k);
        }
    }
    match kind {
        Some("registry") => attrs
            .iter()
            .all(|a| REGISTRY_CACHE_ATTRS.contains(&a.as_str())),
        Some("inline") => attrs.is_empty(),
        _ => false,
    }
}

/// Holds anything other than null, `false`, `""`, `[]` or `{}`.
fn set(v: &Json) -> bool {
    match v {
        Json::Null | Json::Bool(false) => false,
        Json::String(s) => !s.is_empty(),
        Json::Array(a) => !a.is_empty(),
        Json::Object(m) => !m.is_empty(),
        _ => true,
    }
}

struct Walk<'a> {
    service: Option<&'a str>,
    out: &'a mut Vec<Unjudged>,
}

impl Walk<'_> {
    fn push(&mut self, key: String, value: &Json) {
        self.out.push(Unjudged {
            service: self.service.map(str::to_string),
            key,
            value: value.clone(),
        });
    }

    /// Every set key of `v` (a map) not in `known` and not an `x-`
    /// extension is unjudged; a value that is set but not a map is unjudged
    /// as a whole.
    fn keys(&mut self, prefix: &str, v: &Json, known: &[&str]) {
        match v {
            Json::Object(m) => {
                for (k, val) in m {
                    let known = known.contains(&k.as_str()) || k.starts_with("x-");
                    if !known && set(val) {
                        self.push(format!("{prefix}{k}"), val);
                    }
                }
            }
            other if set(other) => self.push(prefix.trim_end_matches('.').to_string(), other),
            _ => {}
        }
    }

    /// A string value of `v[key]` that is set and not in `allowed`.
    fn value(&mut self, prefix: &str, v: &Json, key: &str, allowed: &[&str]) {
        match v.get(key) {
            None => {}
            Some(Json::String(s)) if s.is_empty() || allowed.contains(&s.as_str()) => {}
            Some(j @ Json::String(s)) => self.push(format!("{prefix}{key}:{s}"), j),
            Some(other) if set(other) => self.push(format!("{prefix}{key}:{other}"), other),
            Some(_) => {}
        }
    }

    /// Each entry of a map of maps (`networks`, `volumes`, ...).
    fn each(v: Option<&Json>) -> impl Iterator<Item = (&String, &Json)> {
        v.and_then(Json::as_object).into_iter().flatten()
    }

    fn service(&mut self, def: &Json) {
        self.keys("", def, SERVICE);
        if let Some(b) = def.get("build").filter(|b| b.is_object()) {
            self.keys("build.", b, BUILD);
            self.value("build.", b, "network", &["default", "none", "bridge"]);
            for key in ["cache_from", "cache_to"] {
                match b.get(key) {
                    Some(Json::Array(a)) => {
                        for e in a.iter().filter(|e| set(e) && !registry_cache(e)) {
                            let shown = e.as_str().map_or_else(|| e.to_string(), str::to_string);
                            self.push(format!("build.{key}:{shown}"), e);
                        }
                    }
                    Some(other) if set(other) => self.push(format!("build.{key}"), other),
                    _ => {}
                }
            }
        }
        if let Some(d) = def.get("deploy").filter(|d| d.is_object()) {
            self.keys("deploy.", d, DEPLOY);
            if let Some(r) = d.get("resources").filter(|r| r.is_object()) {
                self.keys("deploy.resources.", r, RESOURCES);
                if let Some(l) = r.get("limits") {
                    self.keys("deploy.resources.limits.", l, LIMITS);
                }
                if let Some(l) = r.get("reservations") {
                    self.keys("deploy.resources.reservations.", l, RESERVATIONS);
                }
            }
        }
        for hook in ["post_start", "pre_stop"] {
            match def.get(hook) {
                Some(Json::Array(a)) => {
                    for (i, e) in a.iter().enumerate() {
                        self.keys(&format!("{hook}[{i}]."), e, HOOK);
                    }
                }
                Some(other) if set(other) => self.push(hook.to_string(), other),
                _ => {}
            }
        }
        if let Some(Json::Object(nets)) = def.get("networks") {
            for (name, attach) in nets {
                self.keys(&format!("networks.{name}."), attach, NET_ATTACH);
            }
        }
        for (i, m) in def
            .get("volumes")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            if !m.is_object() {
                continue;
            }
            let p = format!("volumes[{i}].");
            self.keys(&p, m, MOUNT);
            self.value(&p, m, "type", MOUNT_TYPES);
            if let Some(b) = m.get("bind") {
                let pb = format!("{p}bind.");
                self.keys(&pb, b, MOUNT_BIND);
                self.value(&pb, b, "propagation", PROPAGATION);
                self.value(&pb, b, "recursive", RECURSIVE);
            }
            if let Some(v) = m.get("volume") {
                self.keys(&format!("{p}volume."), v, MOUNT_VOLUME);
            }
            if let Some(t) = m.get("tmpfs") {
                self.keys(&format!("{p}tmpfs."), t, MOUNT_TMPFS);
            }
            if let Some(i) = m.get("image") {
                self.keys(&format!("{p}image."), i, MOUNT_IMAGE);
            }
        }
    }
}

/// Every key and value of the rendered config `doc` the checks do not
/// judge, in document order: top-level entries first, then each service's.
pub fn unjudged(doc: &Json) -> Vec<Unjudged> {
    let mut out = Vec::new();
    let mut w = Walk {
        service: None,
        out: &mut out,
    };
    w.keys("", doc, TOP);
    for (name, v) in Walk::each(doc.get("volumes")) {
        w.keys(&format!("volumes.{name}."), v, VOLUME);
    }
    for (name, n) in Walk::each(doc.get("networks")) {
        let p = format!("networks.{name}.");
        w.keys(&p, n, NETWORK);
        // A string driver and string `driver_opts` are judged as the
        // network's definition (`extract::network_def_item`): an
        // `Item::NetworkDef` when either is not a plain bridge's.
        match n.get("driver") {
            None | Some(Json::String(_)) => {}
            Some(other) if set(other) => w.push(format!("{p}driver:{other}"), other),
            Some(_) => {}
        }
        match n.get("driver_opts") {
            Some(Json::Object(m)) => {
                for (k, v) in m {
                    if !v.is_string() && set(v) {
                        w.push(format!("{p}driver_opts.{k}"), v);
                    }
                }
            }
            Some(other) if set(other) => w.push(format!("{p}driver_opts"), other),
            _ => {}
        }
        if let Some(ipam) = n.get("ipam") {
            let pi = format!("{p}ipam.");
            w.keys(&pi, ipam, IPAM);
            w.value(&pi, ipam, "driver", &["default"]);
        }
    }
    for section in ["secrets", "configs"] {
        for (name, v) in Walk::each(doc.get(section)) {
            w.keys(&format!("{section}.{name}."), v, SECRET);
        }
    }
    for (svc, def) in Walk::each(doc.get("services")) {
        let mut w = Walk {
            service: Some(svc),
            out: &mut out,
        };
        w.service(def);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn keys(doc: Json) -> Vec<(Option<String>, String)> {
        unjudged(&doc)
            .into_iter()
            .map(|u| (u.service, u.key))
            .collect()
    }

    fn svc(k: &str) -> (Option<String>, String) {
        (Some("app".into()), k.into())
    }

    fn top(k: &str) -> (Option<String>, String) {
        (None, k.into())
    }

    /// What `docker compose config --format json` renders for an ordinary
    /// project, every common key set, is judged in full.
    #[test]
    fn an_ordinary_rendered_project_has_no_unjudged_key() {
        let doc = json!({
            "name": "web",
            "x-common": {"anything": true},
            "services": {
                "app": {
                    "image": "nginx:1.25",
                    "build": {"context": "/p/web/src", "dockerfile": "Dockerfile", "args": {"A": "1"},
                              "tags": ["web:dev"], "network": "default", "privileged": false},
                    "container_name": "web-app",
                    "restart": "unless-stopped",
                    "environment": {"A": "1"},
                    "env_file": [{"path": "/p/web/app.env", "required": true}],
                    "ports": [{"mode": "ingress", "target": 80, "published": "8080", "protocol": "tcp"}],
                    "expose": ["9000"],
                    "labels": {"a": "b"},
                    "depends_on": {"db": {"condition": "service_healthy", "required": true, "restart": false}},
                    "healthcheck": {"test": ["CMD", "true"], "interval": "5s"},
                    "logging": {"driver": "json-file", "options": {"max-size": "10m"}},
                    "command": ["serve"],
                    "entrypoint": null,
                    "working_dir": "/app",
                    "user": "1000:1000",
                    "volumes": [
                        {"type": "bind", "source": "/p/web/data", "target": "/data",
                         "bind": {"create_host_path": true, "propagation": "rprivate"}},
                        {"type": "volume", "source": "cache", "target": "/cache", "volume": {"nocopy": true}},
                        {"type": "tmpfs", "target": "/tmp", "tmpfs": {"size": 1000}}
                    ],
                    "networks": {"default": null, "front": {"aliases": ["web"], "ipv4_address": "10.0.0.2"}},
                    "deploy": {"resources": {"limits": {"cpus": "1", "memory": "512M"},
                                             "reservations": {"memory": "128M"}},
                               "restart_policy": {"condition": "on-failure"}},
                    "ulimits": {"nofile": {"soft": 1024, "hard": 2048}},
                    "stop_grace_period": "30s",
                    "security_opt": ["no-new-privileges:true"],
                    "post_start": [{"command": ["true"], "user": "root"}],
                    "x-meta": 1,
                    "use_api_socket": false
                },
                "db": {"image": "postgres:16", "networks": ["default"]}
            },
            "volumes": {"cache": {"name": "web_cache", "external": false}},
            "networks": {
                "default": {"name": "web_default", "ipam": {}},
                "front": {"name": "proxy", "external": true},
                "back": {"driver": "bridge", "driver_opts": {"com.docker.network.driver.mtu": "1400",
                                                             "com.docker.network.bridge.enable_icc": "false"},
                         "ipam": {"driver": "default", "config": [{"subnet": "10.1.0.0/24"}]},
                         "internal": true}
            },
            "secrets": {"db": {"name": "web_db", "file": "/p/web/secrets/db"}},
            "configs": {"c": {"content": "x"}}
        });
        assert_eq!(keys(doc), Vec::<(Option<String>, String)>::new());
    }

    /// A build cache is admitted only in a registry: a `local` cache reads
    /// or writes a host directory, and the other types reach services.
    #[test]
    fn a_build_cache_must_live_in_a_registry() {
        let doc = |cache_from: Json, cache_to: Json| {
            json!({"services": {"app": {"image": "x", "build": {"context": ".",
                "cache_from": cache_from, "cache_to": cache_to}}}})
        };
        assert_eq!(
            keys(doc(
                json!(["user/app:cache", "type=registry,ref=user/app:cache"]),
                json!(["type=inline", "type=registry,ref=user/app:cache,mode=max"])
            )),
            Vec::<(Option<String>, String)>::new()
        );
        let got = keys(doc(
            json!(["type=local,src=/etc", "ref=user/app", "type=gha", "a,b"]),
            json!([
                "type=local,dest=/var/lib",
                "type=registry,type=local,dest=/x",
                "\"type=local\",dest=/x",
                {"type": "local"}
            ]),
        ));
        assert_eq!(
            got,
            [
                svc("build.cache_from:type=local,src=/etc"),
                svc("build.cache_from:ref=user/app"),
                svc("build.cache_from:type=gha"),
                svc("build.cache_from:a,b"),
                svc("build.cache_to:type=local,dest=/var/lib"),
                svc("build.cache_to:type=registry,type=local,dest=/x"),
                svc("build.cache_to:\"type=local\",dest=/x"),
                svc(r#"build.cache_to:{"type":"local"}"#),
            ]
        );
        assert_eq!(
            keys(doc(json!("type=local,src=/etc"), json!(null))),
            [svc("build.cache_from")]
        );
    }

    /// buildx lowercases cache keys and lets a later `type` win: a second
    /// type key in any case, any other duplicate key, a key the check does
    /// not know, a key with surrounding whitespace or a non-ASCII key is
    /// refused, never read past.
    #[test]
    fn a_build_cache_is_read_as_buildx_reads_it_and_fails_closed() {
        for ok in [
            "TYPE=registry,REF=user/app:cache",
            "Type=registry,ref=user/app:cache,Mode=max,compression=zstd",
            "type=inline",
        ] {
            assert!(registry_cache(&json!(ok)), "{ok}");
        }
        for bad in [
            "type=registry,TYPE=local,dest=/x",
            "type=registry,Type=local,dest=/x",
            "TYPE=local,dest=/x",
            "type=registry,ref=a,REF=b",
            "type=registry,ref=a,dest=/x",
            "type=registry,ref=a,src=/etc",
            "type=inline,ref=a",
            " type=local,type=registry",
            "type=registry, type=local,dest=/x",
            "type=registry,ref=a,",
            "type=Registry,ref=a",
            "type= registry,ref=a",
            "\u{212a}ey=x,type=registry",
        ] {
            assert!(!registry_cache(&json!(bad)), "{bad}");
        }
    }

    /// A network's string driver and string `driver_opts` are not keys:
    /// they are judged as its definition (`extract::network_def_item`).
    /// Anything else there is unjudged.
    #[test]
    fn network_drivers_and_opts_are_left_to_the_definition() {
        let doc = json!({"services": {"app": {"image": "x"}}, "networks": {
            "lan": {"driver": "macvlan", "driver_opts": {
                "com.docker.network.driver.mtu": "1500",
                "com.docker.network.bridge.name": "br0",
                "x-note": "y",
                "n": 3
            }},
            "odd": {"driver_opts": "x"},
            "num": {"driver": 7}
        }});
        // Map order depends on serde_json's `preserve_order` feature.
        let mut got = keys(doc);
        got.sort();
        assert_eq!(
            got,
            [
                top("networks.lan.driver_opts.n"),
                top("networks.num.driver:7"),
                top("networks.odd.driver_opts"),
            ]
        );
    }

    /// An `x-` extension sets nothing, wherever compose allows one.
    #[test]
    fn extensions_are_admitted_at_every_level() {
        let x = || json!({"note": "anything"});
        let doc = json!({
            "x-top": x(),
            "services": {"app": {
                "image": "x",
                "x-svc": x(),
                "build": {"context": ".", "x-b": x()},
                "deploy": {"x-d": x(), "resources": {"x-r": x(), "limits": {"x-l": x()},
                           "reservations": {"x-v": x()}}},
                "post_start": [{"command": ["x"], "x-h": x()}],
                "networks": {"front": {"x-n": x()}},
                "volumes": [{"type": "bind", "source": "/x", "target": "/x", "x-m": x(),
                             "bind": {"x-b": x()}},
                            {"type": "volume", "source": "v", "target": "/v", "volume": {"x-v": x()}},
                            {"type": "tmpfs", "target": "/t", "tmpfs": {"x-t": x()}}]
            }},
            "volumes": {"v": {"x-v": x()}},
            "networks": {"front": {"x-n": x(), "ipam": {"x-i": x()}}},
            "secrets": {"s": {"file": "/x", "x-s": x()}},
            "configs": {"c": {"content": "x", "x-c": x()}}
        });
        assert_eq!(keys(doc), Vec::<(Option<String>, String)>::new());
    }

    #[test]
    fn every_unknown_key_and_unjudged_value_is_reported() {
        let doc = json!({
            "name": "web",
            "models": {"llm": {"model": "x"}},
            "services": {"app": {
                "image": "x",
                "provider": {"type": "plugin"},
                "use_api_socket": true,
                "cgroup_parent": "/system.slice",
                "build": {"context": ".", "privileged": true, "entitlements": ["network.host"],
                          "network": "host"},
                "deploy": {"resources": {"reservations": {"generic_resources": [{"x": 1}]}}},
                "post_start": [{"command": ["x"], "privileged": true, "cap_add": ["ALL"]}],
                "pre_stop": "x",
                "networks": {"lan": {"driver_opts": {"x": "y"}}},
                "volumes": [
                    {"type": "image", "source": "alpine", "target": "/i",
                     "image": {"subpath": "bin", "other": 1}},
                    {"type": "bind", "source": "/x", "target": "/x",
                     "bind": {"propagation": "rshared", "recursive": "writable"}},
                    {"type": "volume", "source": "v", "target": "/v", "extra": 1}
                ]
            }},
            "volumes": {"v": {"driver": "local", "something": 1}},
            "networks": {
                "lan": {"driver": "macvlan", "driver_opts": {"parent": "eth0"}},
                "plug": {"ipam": {"driver": "custom"}}
            },
            "secrets": {"s": {"external": true}},
            "configs": {"c": {"template_driver": "golang", "file": "/x"}}
        });
        let got = keys(doc);
        for want in [
            top("models"),
            top("volumes.v.something"),
            top("networks.plug.ipam.driver:custom"),
            top("secrets.s.external"),
            top("configs.c.template_driver"),
            svc("provider"),
            svc("use_api_socket"),
            svc("cgroup_parent"),
            svc("build.privileged"),
            svc("build.entitlements"),
            svc("build.network:host"),
            svc("deploy.resources.reservations.generic_resources"),
            svc("post_start[0].cap_add"),
            svc("pre_stop"),
            svc("networks.lan.driver_opts"),
            svc("volumes[0].image.other"),
            svc("volumes[1].bind.propagation:rshared"),
            svc("volumes[1].bind.recursive:writable"),
            svc("volumes[2].extra"),
        ] {
            assert!(got.contains(&want), "missing {want:?} in {got:#?}");
        }
        assert_eq!(got.len(), 19, "{got:#?}");
    }
}
