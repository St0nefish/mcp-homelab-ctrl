//! The `standards` section of `server.yaml`: what the compose standards
//! checks need to know about the homelab that no compose file says.
//!
//! ```yaml
//! standards:
//!   enabled: true
//!   traefik_project: traefik
//!   gw_priority_label: com.example.gw-priority
//!   nodes:
//!     charlie:
//!       pinned_range: 198.51.128.0/17
//!       egress:
//!         net-internet: traefik
//!         net-vpn: media-tools
//!   exceptions:
//!     - node: charlie
//!       project: tdarr-test
//!       rules: [standards:net_traefik]
//!       reason: test stacks still on the legacy network
//! ```
//!
//! The section is validated whole when the file is loaded, with one form for
//! each value: an unknown key, a rule id that is not a standards rule, a
//! range that is not an IPv4 CIDR, an egress network not named `net-*`, or an
//! exception without its project, rules or reason refuses the file. No
//! section is the checks off.
//!
//! The section never refuses an admin: it decides only what each finding
//! is and which ones an exception covers. Who is refused is the caller's
//! role ([`super::judge`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::Deserialize;

use super::Rule;

/// The key of the section in `server.yaml`.
pub const SECTION_KEY: &str = "standards";

/// An IPv4 network: an address and a prefix length, the address holding
/// no host bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    /// `s` (`a.b.c.d/n`) as a network.
    ///
    /// # Errors
    ///
    /// Why it is not one.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (a, p) = s
            .split_once('/')
            .ok_or_else(|| format!("{s:?} is not an IPv4 CIDR (a.b.c.d/n)"))?;
        let addr: Ipv4Addr = a
            .parse()
            .map_err(|_| format!("{s:?} is not an IPv4 CIDR (a.b.c.d/n)"))?;
        let prefix: u8 = p
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| format!("{s:?}: the prefix length must be 0 to 32"))?;
        let c = Self { addr, prefix };
        if c.network() != u32::from(addr) {
            return Err(format!("{s:?} has host bits set"));
        }
        Ok(c)
    }

    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    fn network(self) -> u32 {
        u32::from(self.addr) & self.mask()
    }

    /// Whether `ip` is in this network.
    pub fn contains_addr(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.network()
    }

    /// Whether every address of `other` is in this network.
    pub fn contains(self, other: Cidr) -> bool {
        other.prefix >= self.prefix && self.contains_addr(other.addr)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// One node's facts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeStandards {
    /// Where pinned subnets and addresses go (the upper /17 of the node's
    /// docker /16). `None`: addressing is not checked on the node.
    pub pinned_range: Option<Cidr>,
    /// Each egress network's name and the project that owns it.
    pub egress: BTreeMap<String, String>,
    /// The node's traefik project, over the section's `traefik_project`.
    pub traefik_project: Option<String>,
    /// The traefik service in that project (`traefik` when unset).
    pub traefik_service: Option<String>,
    /// How a new project's dataset is made on the node (the project
    /// lifecycle tools read it; no check does).
    pub datasets: Option<NodeDatasets>,
    /// Where a project's syncoid replica lives (read by the project
    /// lifecycle tools; no check does).
    pub replica: Option<Replica>,
}

/// The default traefik service name.
pub const TRAEFIK_SERVICE: &str = "traefik";

/// A node's settings for a new project dataset.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeDatasets {
    /// Properties a new project dataset is created with (`name` -> value).
    pub props: BTreeMap<String, String>,
    /// The `use_template` of a new project's sanoid section.
    pub sanoid_template: Option<String>,
}

/// Where a node's project replicas are received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replica {
    /// The inventory node holding them.
    pub node: String,
    /// The dataset prefix they are received under (`bulk/backup/syncoid`).
    pub prefix: String,
}

/// A finding the owner accepts, reported `excepted` with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    /// `None`: every node.
    pub node: Option<String>,
    pub project: String,
    /// `None`: the project's every service and its project-wide findings.
    pub service: Option<String>,
    pub rules: BTreeSet<Rule>,
    pub reason: String,
}

/// The validated section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardsConfig {
    pub enabled: bool,
    /// The project that owns the reverse-proxy networks (`net-rp-*`),
    /// `net-socket-proxy` and the legacy `net-traefik`.
    pub traefik_project: String,
    /// The docker label on a network that says the `gw_priority` every
    /// attachment to it carries (`com.example.gw-priority: "-1"`): a
    /// deployment's own key. `None`: no network is read for one, and only
    /// the derived value applies ([`super::gw`]).
    pub gw_priority_label: Option<String>,
    pub nodes: BTreeMap<String, NodeStandards>,
    pub exceptions: Vec<Exception>,
}

impl StandardsConfig {
    /// The facts of `node` (none configured: an empty set).
    pub fn node(&self, node: &str) -> NodeStandards {
        self.nodes.get(node).cloned().unwrap_or_default()
    }

    /// The traefik project on `node`: the node's `traefik_project`, else the
    /// section's.
    pub fn traefik_project_for(&self, node: &str) -> &str {
        self.nodes
            .get(node)
            .and_then(|n| n.traefik_project.as_deref())
            .unwrap_or(&self.traefik_project)
    }

    /// The traefik service on `node` ([`TRAEFIK_SERVICE`] when unset).
    pub fn traefik_service_for(&self, node: &str) -> &str {
        self.nodes
            .get(node)
            .and_then(|n| n.traefik_service.as_deref())
            .unwrap_or(TRAEFIK_SERVICE)
    }

    /// The reason of the first exception covering `rule` for `service` of
    /// `project` on `node`.
    pub fn exception(
        &self,
        node: &str,
        project: &str,
        service: Option<&str>,
        rule: Rule,
    ) -> Option<&str> {
        self.exceptions
            .iter()
            .find(|e| {
                e.project == project
                    && e.node.as_deref().is_none_or(|n| n == node)
                    && e.service.as_deref().is_none_or(|s| Some(s) == service)
                    && e.rules.contains(&rule)
            })
            .map(|e| e.reason.as_str())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSection {
    enabled: bool,
    traefik_project: String,
    #[serde(default)]
    gw_priority_label: Option<String>,
    /// Removed: no rule names the images that may mount the docker socket
    /// (AGENTS.md, "Image Tags: The Owner's Policy"). Read only to refuse it
    /// by name.
    #[serde(default)]
    socket_proxy_images: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    nodes: BTreeMap<String, RawNode>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    exceptions: Vec<RawException>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNode {
    #[serde(default)]
    pinned_range: Option<String>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    egress: BTreeMap<String, String>,
    #[serde(default)]
    traefik_project: Option<String>,
    #[serde(default)]
    traefik_service: Option<String>,
    #[serde(default)]
    datasets: Option<RawDatasets>,
    #[serde(default)]
    replica: Option<RawReplica>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDatasets {
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    props: BTreeMap<String, String>,
    #[serde(default)]
    sanoid_template: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReplica {
    node: String,
    prefix: String,
}

/// A ZFS property name (`[a-z0-9_.:]`, starting with a letter) and a value
/// with no whitespace or control character.
fn zfs_prop(at: &str, k: &str, v: &str) -> Result<(), String> {
    let name_ok = k.starts_with(|c: char| c.is_ascii_lowercase())
        && k.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':'));
    if !name_ok {
        return Err(format!("{at}: {k:?} is not a ZFS property name"));
    }
    if v.is_empty() || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{at}: the value of {k} must be one word"));
    }
    Ok(())
}

/// A dataset name: `/`-separated components of `[A-Za-z0-9_.:-]`, no
/// leading or trailing `/`.
fn dataset_prefix(at: &str, p: &str) -> Result<String, String> {
    let ok = !p.is_empty()
        && p.split('/').all(|c| {
            !c.is_empty()
                && c.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '-'))
        });
    if ok {
        Ok(p.to_string())
    } else {
        Err(format!("{at}: {p:?} is not a dataset name"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawException {
    #[serde(default)]
    node: Option<String>,
    project: String,
    #[serde(default)]
    service: Option<String>,
    rules: Vec<String>,
    reason: String,
}

/// `k` as a docker label key: lower-case letters, digits, `.` and `-`,
/// starting and ending with a letter or digit, no two separators in a row
/// (docker's recommended form, which every deployment key follows).
fn label_key(k: &str) -> Result<String, String> {
    let ok = k.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && k.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && k.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
        && !k.contains("..")
        && !k.contains("--")
        && !k.contains(".-")
        && !k.contains("-.");
    if ok {
        Ok(k.to_string())
    } else {
        Err(format!(
            "{SECTION_KEY}: gw_priority_label {k:?} is not a docker label key (lower-case \
             letters, digits, `.` and `-`, e.g. com.example.gw-priority)"
        ))
    }
}

/// A project name as the section names one: non-empty, no whitespace.
fn name(what: &str, s: &str) -> Result<String, String> {
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return Err(format!("{SECTION_KEY}: {what} {s:?} is not a name"));
    }
    Ok(s.to_string())
}

impl TryFrom<RawSection> for StandardsConfig {
    type Error = String;

    fn try_from(raw: RawSection) -> Result<Self, String> {
        let traefik_project = name("traefik_project", &raw.traefik_project)?;
        let gw_priority_label = raw
            .gw_priority_label
            .as_deref()
            .map(label_key)
            .transpose()?;
        if raw.socket_proxy_images.is_some() {
            return Err(format!(
                "{SECTION_KEY}: socket_proxy_images was removed: every service that mounts \
                 the docker socket is held to the socket-proxy hardening \
                 (standards:socket_proxy), whatever its image; drop the key"
            ));
        }
        let mut nodes = BTreeMap::new();
        for (node, n) in raw.nodes {
            let pinned_range = n
                .pinned_range
                .as_deref()
                .map(Cidr::parse)
                .transpose()
                .map_err(|e| format!("{SECTION_KEY}: nodes.{node}.pinned_range: {e}"))?;
            let mut egress = BTreeMap::new();
            for (net, owner) in n.egress {
                if !net.starts_with(super::NET_PREFIX) {
                    return Err(format!(
                        "{SECTION_KEY}: nodes.{node}.egress: {net:?} is not named net-*"
                    ));
                }
                egress.insert(net, name("egress owner", &owner)?);
            }
            nodes.insert(
                name("node", &node)?,
                NodeStandards {
                    pinned_range,
                    egress,
                    traefik_project: n
                        .traefik_project
                        .as_deref()
                        .map(|t| name("traefik_project", t))
                        .transpose()?,
                    traefik_service: n
                        .traefik_service
                        .as_deref()
                        .map(|t| name("traefik_service", t))
                        .transpose()?,
                    datasets: match n.datasets {
                        Some(d) => {
                            let at = format!("{SECTION_KEY}: nodes.{node}.datasets.props");
                            for (k, v) in &d.props {
                                zfs_prop(&at, k, v)?;
                            }
                            Some(NodeDatasets {
                                props: d.props,
                                sanoid_template: d
                                    .sanoid_template
                                    .as_deref()
                                    .map(|t| name("sanoid_template", t))
                                    .transpose()?,
                            })
                        }
                        None => None,
                    },
                    replica: match n.replica {
                        Some(r) => Some(Replica {
                            node: name("replica node", &r.node)?,
                            prefix: dataset_prefix(
                                &format!("{SECTION_KEY}: nodes.{node}.replica.prefix"),
                                &r.prefix,
                            )?,
                        }),
                        None => None,
                    },
                },
            );
        }
        let mut exceptions = Vec::new();
        for (i, e) in raw.exceptions.into_iter().enumerate() {
            let at = format!("{SECTION_KEY}: exceptions[{i}]");
            if e.rules.is_empty() {
                return Err(format!("{at}: rules must name at least one rule"));
            }
            if e.reason.trim().is_empty() {
                return Err(format!("{at}: reason must say why"));
            }
            let mut rules = BTreeSet::new();
            for r in &e.rules {
                rules.insert(Rule::parse(r).ok_or_else(|| {
                    format!(
                        "{at}: {r:?} is not a standards rule (one of: {})",
                        Rule::ALL
                            .iter()
                            .map(|r| r.id())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })?);
            }
            exceptions.push(Exception {
                node: e.node.as_deref().map(|n| name("node", n)).transpose()?,
                project: name("project", &e.project)?,
                service: e
                    .service
                    .as_deref()
                    .map(|s| name("service", s))
                    .transpose()?,
                rules,
                reason: e.reason,
            });
        }
        Ok(Self {
            enabled: raw.enabled,
            traefik_project,
            gw_priority_label,
            nodes,
            exceptions,
        })
    }
}

impl<'de> Deserialize<'de> for StandardsConfig {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let raw = RawSection::deserialize(d)?;
        Self::try_from(raw).map_err(D::Error::custom)
    }
}

/// Why the `standards` section of a `server.yaml` could not be read.
#[derive(Debug, thiserror::Error)]
pub enum SectionError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Anchor(hlctrl_priv::yaml_guard::AnchorAt),
    #[error("duplicate map key `{0}`")]
    DuplicateKey(String),
    #[error(transparent)]
    Yaml(#[from] hlctrl_priv::yaml::Error),
}

#[derive(Deserialize, Default)]
struct StandardsOnly {
    #[serde(default)]
    standards: Option<StandardsConfig>,
}

impl StandardsConfig {
    /// The `standards` section of the `server.yaml` text `text`, ignoring
    /// every other key; `None` when there is none. Anchors, aliases and
    /// repeated keys are refused, as the server refuses them, so the CLI and
    /// the server read the same section from the same text.
    ///
    /// # Errors
    ///
    /// [`SectionError`] for text that is not YAML, an anchor, alias or
    /// repeated key, or an invalid section.
    pub fn from_server_yaml(text: &str) -> Result<Option<Self>, SectionError> {
        if let Some(at) = hlctrl_priv::yaml_guard::find_anchor_or_alias(text) {
            return Err(SectionError::Anchor(at));
        }
        hlctrl_priv::yaml_guard::check_duplicate_keys(text).map_err(|e| match e {
            hlctrl_priv::yaml_guard::KeyCheckError::Parse(e) => SectionError::Yaml(e),
            hlctrl_priv::yaml_guard::KeyCheckError::Duplicate { key } => {
                SectionError::DuplicateKey(key)
            }
        })?;
        let only: Option<StandardsOnly> =
            hlctrl_priv::yaml::from_str_opt(text, hlctrl_priv::yaml::Profile::Config)?;
        Ok(only.unwrap_or_default().standards)
    }

    /// The section of the `server.yaml` at `path` (the CLI's config clone):
    /// `None` when the file is absent or has no section.
    ///
    /// # Errors
    ///
    /// [`SectionError::Io`] for a file that exists but cannot be read; as
    /// [`Self::from_server_yaml`] otherwise.
    pub fn load(path: &std::path::Path) -> Result<Option<Self>, SectionError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_server_yaml(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(SectionError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = "\
loki:
  url: http://loki:3100
standards:
  enabled: true
  traefik_project: traefik
  nodes:
    charlie:
      pinned_range: 198.51.128.0/17
      egress:
        net-internet: traefik
        net-vpn: media-tools
  exceptions:
    - node: charlie
      project: tdarr-test
      rules: [standards:net_traefik, standards:network_internal]
      reason: test stacks
";

    #[test]
    fn the_section_parses_and_ignores_the_rest_of_the_file() {
        let c = StandardsConfig::from_server_yaml(FULL).unwrap().unwrap();
        assert!(c.enabled);
        assert_eq!(c.traefik_project, "traefik");
        let charlie = c.node("charlie");
        assert_eq!(charlie.pinned_range.unwrap().to_string(), "198.51.128.0/17");
        assert_eq!(charlie.egress["net-vpn"], "media-tools");
        assert_eq!(c.node("alpha"), NodeStandards::default());
        assert_eq!(
            c.exception("charlie", "tdarr-test", Some("x"), Rule::NetTraefik),
            Some("test stacks")
        );
        assert_eq!(
            c.exception("alpha", "tdarr-test", None, Rule::NetTraefik),
            None
        );
        assert_eq!(
            c.exception("charlie", "tdarr-test", None, Rule::ImageDigest),
            None
        );
        assert_eq!(
            StandardsConfig::from_server_yaml("loki: {url: x}\n").unwrap(),
            None
        );
        assert_eq!(StandardsConfig::from_server_yaml("").unwrap(), None);
    }

    #[test]
    fn a_bare_key_of_the_section_loads_as_the_default() {
        let c = StandardsConfig::from_server_yaml(
            "standards:\n  enabled: true\n  traefik_project: t\n  nodes:\n  exceptions:\n",
        )
        .unwrap()
        .unwrap();
        assert!(c.nodes.is_empty() && c.exceptions.is_empty());
        let c = StandardsConfig::from_server_yaml(
            "standards:\n  enabled: true\n  traefik_project: t\n  nodes:\n    a:\n      egress:\n      datasets:\n        props:\n",
        )
        .unwrap()
        .unwrap();
        assert!(c.node("a").egress.is_empty());
    }

    #[test]
    fn an_invalid_section_is_refused_naming_why() {
        for (text, want) in [
            ("standards: {enabled: true}\n", "traefik_project"),
            (
                "standards: {enabled: true, traefik_project: t, x: 1}\n",
                "unknown field",
            ),
            (
                "standards: {enabled: true, traefik_project: t, nodes: {a: {pinned_range: 198.51.128.1/17}}}\n",
                "host bits",
            ),
            (
                "standards: {enabled: true, traefik_project: t, nodes: {a: {pinned_range: fd00::/8}}}\n",
                "not an IPv4 CIDR",
            ),
            (
                "standards: {enabled: true, traefik_project: t, nodes: {a: {egress: {internet: t}}}}\n",
                "not named net-*",
            ),
            (
                "standards: {enabled: true, traefik_project: t, exceptions: [{project: p, rules: [paths], reason: r}]}\n",
                "not a standards rule",
            ),
            (
                "standards: {enabled: true, traefik_project: t, exceptions: [{project: p, rules: [], reason: r}]}\n",
                "at least one rule",
            ),
            (
                "standards: {enabled: true, traefik_project: t, exceptions: [{project: p, rules: [standards:image_digest], reason: ' '}]}\n",
                "reason",
            ),
            (
                "standards: {enabled: true, traefik_project: t, socket_proxy_images: [wollomatic/socket-proxy]}\n",
                "socket_proxy_images was removed",
            ),
        ] {
            let e = StandardsConfig::from_server_yaml(text)
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{text}: {e}");
        }
    }

    #[test]
    fn the_per_node_lifecycle_keys_parse_and_validate() {
        let c = StandardsConfig::from_server_yaml(
            "standards:
  enabled: true
  traefik_project: traefik
  nodes:
    delta:
      traefik_project: edge
      traefik_service: proxy
      datasets:
        props: {compression: lz4, atime: \"off\", xattr: sa, dnodesize: auto}
        sanoid_template: docker
      replica: {node: charlie, prefix: bulk/backup/syncoid}
",
        )
        .unwrap()
        .unwrap();
        assert_eq!(c.traefik_project_for("delta"), "edge");
        assert_eq!(c.traefik_project_for("charlie"), "traefik");
        assert_eq!(c.traefik_service_for("delta"), "proxy");
        assert_eq!(c.traefik_service_for("charlie"), "traefik");
        let delta = c.node("delta");
        let d = delta.datasets.unwrap();
        assert_eq!(d.props["atime"], "off");
        assert_eq!(d.sanoid_template.as_deref(), Some("docker"));
        assert_eq!(
            delta.replica,
            Some(Replica {
                node: "charlie".into(),
                prefix: "bulk/backup/syncoid".into()
            })
        );
        for (text, want) in [
            (
                "datasets: {props: {Compression: lz4}}",
                "not a ZFS property name",
            ),
            ("datasets: {props: {compression: 'a b'}}", "one word"),
            ("datasets: {x: 1}", "unknown field"),
            (
                "replica: {node: charlie, prefix: /bulk}",
                "not a dataset name",
            ),
            ("replica: {node: charlie}", "prefix"),
        ] {
            let y = format!(
                "standards: {{enabled: true, traefik_project: t, nodes: {{a: {{{text}}}}}}}\n"
            );
            let e = StandardsConfig::from_server_yaml(&y)
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{text}: {e}");
        }
    }

    #[test]
    fn the_gw_priority_label_is_a_docker_label_key() {
        let c = StandardsConfig::from_server_yaml(
            "standards: {enabled: true, traefik_project: t, gw_priority_label: com.example.gw-priority}\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            c.gw_priority_label.as_deref(),
            Some("com.example.gw-priority")
        );
        for bad in ["Tech.x", "a..b", ".a", "a-", "a b", "a_b", "\"\""] {
            let y = format!(
                "standards: {{enabled: true, traefik_project: t, gw_priority_label: {bad}}}\n"
            );
            let e = StandardsConfig::from_server_yaml(&y)
                .unwrap_err()
                .to_string();
            assert!(e.contains("not a docker label key"), "{bad}: {e}");
        }
    }

    // ── YAML characterization of the section reader ──────────────────────────

    const HEAD: &str = "standards: {enabled: true, traefik_project: t";

    #[test]
    fn a_section_that_is_not_a_mapping_is_refused() {
        for text in [
            "standards: 3\n",
            "standards: true\n",
            "standards: text\n",
            "standards: [a]\n",
        ] {
            let e = StandardsConfig::from_server_yaml(text).expect_err(text);
            assert!(matches!(e, SectionError::Yaml(_)), "{text}: {e:?}");
        }
    }

    #[test]
    fn an_empty_or_null_section_is_none_or_refused_consistently() {
        for text in ["", "---\n", "# c\n", "{}\n", "other: 1\n"] {
            assert!(
                StandardsConfig::from_server_yaml(text).unwrap().is_none(),
                "{text:?}"
            );
        }
        // characterized: a null `standards` is the absent section; an empty
        // mapping is a section missing its required keys.
        for text in ["standards:\n", "standards: ~\n", "standards: null\n"] {
            assert_eq!(
                StandardsConfig::from_server_yaml(text).unwrap(),
                None,
                "{text:?}"
            );
        }
        let e = StandardsConfig::from_server_yaml("standards: {}\n").unwrap_err();
        assert!(e.to_string().contains("missing field"), "{e}");
    }

    #[test]
    fn a_document_that_is_not_a_mapping_is_refused() {
        // A syntax error is the duplicate-key pre-pass's refusal, a `Yaml` error too.
        for text in ["- a\n- b\n", "just text\n", "42\n", "standards: [\n"] {
            let e = StandardsConfig::from_server_yaml(text).expect_err(text);
            assert!(matches!(e, SectionError::Yaml(_)), "{text:?}: {e:?}");
        }
    }

    #[test]
    fn unknown_and_missing_fields_are_named() {
        for (text, want) in [
            (
                "standards: {enabled: true, traefik_project: t, bogus: 1}\n",
                "unknown field",
            ),
            (
                "standards: {enabled: true, traefik_project: t, nodes: {a: {bogus: 1}}}\n",
                "unknown field",
            ),
            (
                "standards: {enabled: true, traefik_project: t, exceptions: [{project: p, rules: [], reason: r, bogus: 1}]}\n",
                "unknown field",
            ),
            ("standards: {enabled: true}\n", "traefik_project"),
            ("standards: {traefik_project: t}\n", "enabled"),
            (
                "standards: {enabled: true, traefik_project: t, exceptions: [{rules: [standards:image_digest], reason: r}]}\n",
                "missing field",
            ),
        ] {
            let e = StandardsConfig::from_server_yaml(text)
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{text}: {e}");
        }
    }

    #[test]
    fn scalar_type_mismatches_are_refused() {
        for text in [
            "standards: {enabled: 'yes', traefik_project: t}\n",
            "standards: {enabled: 1, traefik_project: t}\n",
            "standards: {enabled: true, traefik_project: [t]}\n",
            "standards: {enabled: true, traefik_project: {a: b}}\n",
            "standards: {enabled: true, traefik_project: t, exceptions: x}\n",
            "standards: {enabled: true, traefik_project: t, nodes: [a]}\n",
        ] {
            assert!(StandardsConfig::from_server_yaml(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_scalar_where_a_string_is_wanted_reads_as_its_text() {
        // characterized: a bare number or boolean is accepted where a string is
        // wanted, and keeps its text; `on` and `no` are plain strings.
        let y = format!(
            "{HEAD}, nodes: {{a: {{datasets: {{props: {{recordsize: 128K, atime: off, compression: on, copies: 2, readonly: true, quota: 1e3, mode: 0644}}}}}}}}}}\n"
        );
        let c = StandardsConfig::from_server_yaml(&y).unwrap().unwrap();
        let props = c.node("a").datasets.unwrap().props;
        assert_eq!(props["recordsize"], "128K");
        assert_eq!(props["atime"], "off");
        assert_eq!(props["compression"], "on");
        assert_eq!(props["copies"], "2");
        assert_eq!(props["readonly"], "true");
        assert_eq!(props["quota"], "1e3");
        assert_eq!(props["mode"], "0644");
    }

    #[test]
    fn a_null_where_a_string_is_wanted_is_refused() {
        // characterized: a null into a `String` field is refused (a property
        // `atime: ~` is not the value `~`).
        for y in [
            format!("{HEAD}, nodes: {{a: {{datasets: {{props: {{atime: ~}}}}}}}}}}\n"),
            format!("{HEAD}, nodes: {{a: {{replica: {{node: null, prefix: p}}}}}}}}\n"),
            "standards: {enabled: true, traefik_project: ~}\n".to_string(),
        ] {
            let e = StandardsConfig::from_server_yaml(&y).unwrap_err();
            assert!(matches!(e, SectionError::Yaml(_)), "{y}: {e:?}");
        }
    }

    #[test]
    fn a_numeric_key_is_read_as_its_text() {
        // characterized: integer and boolean keys of a string-keyed map read as
        // their text.
        let y = format!("{HEAD}, nodes: {{1: {{pinned_range: 10.0.0.0/8}}, true: {{}}}}}}\n");
        let c = StandardsConfig::from_server_yaml(&y).unwrap().unwrap();
        assert!(c.node("1").pinned_range.is_some());
    }

    #[test]
    fn the_section_is_read_from_block_flow_and_json_alike() {
        let block = "standards:\n  enabled: true\n  traefik_project: t\n";
        let flow = "standards: {enabled: true, traefik_project: t}\n";
        let json = "{\"standards\": {\"enabled\": true, \"traefik_project\": \"t\"}}";
        let a = StandardsConfig::from_server_yaml(block).unwrap().unwrap();
        let b = StandardsConfig::from_server_yaml(flow).unwrap().unwrap();
        let c = StandardsConfig::from_server_yaml(json).unwrap().unwrap();
        assert_eq!(a.traefik_project, "t");
        assert_eq!(a.traefik_project, b.traefik_project);
        assert_eq!(a.traefik_project, c.traefik_project);
    }

    #[test]
    fn anchors_aliases_and_duplicate_keys_are_refused_before_reading() {
        let e = StandardsConfig::from_server_yaml(
            "x: &a {enabled: true, traefik_project: t}\nstandards: *a\n",
        )
        .unwrap_err();
        assert!(matches!(e, SectionError::Anchor(_)), "{e:?}");
        let e = StandardsConfig::from_server_yaml(
            "standards: {enabled: true, traefik_project: t}\nstandards: {enabled: true, traefik_project: u}\n",
        )
        .unwrap_err();
        assert!(
            matches!(e, SectionError::DuplicateKey(_) | SectionError::Yaml(_)),
            "{e:?}"
        );
    }

    #[test]
    fn other_keys_of_any_shape_are_ignored() {
        let c = StandardsConfig::from_server_yaml(
            "x: !custom 1\nbig: 18446744073709551615\nloki: 5\nstandards:\n  enabled: true\n  traefik_project: t\n",
        )
        .unwrap()
        .unwrap();
        assert!(c.enabled);
    }

    #[test]
    fn cidr_containment() {
        let r = Cidr::parse("198.51.128.0/17").unwrap();
        assert!(r.contains(Cidr::parse("198.51.130.0/24").unwrap()));
        assert!(!r.contains(Cidr::parse("198.51.0.0/24").unwrap()));
        assert!(!r.contains(Cidr::parse("198.51.0.0/16").unwrap()));
        assert!(!r.contains(Cidr::parse("172.20.0.0/24").unwrap()));
        assert!(r.contains_addr("198.51.129.10".parse().unwrap()));
        assert!(!r.contains_addr("198.51.1.10".parse().unwrap()));
    }
}
