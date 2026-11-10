//! The standards checks, one function per group of rules.
//!
//! Each fact is read where it is decided:
//!
//! - **from the raw files** ([`super::yaml`]): what compose's render no
//!   longer shows — a path as written (relative, literal or
//!   `${PROJECT_BASE_PATH}`), whether a network was declared with `name:`,
//!   comments — and the line every finding is placed on;
//! - **from the render**: what compose decided — merged `extends`,
//!   interpolated values, the implicit `default` network, each network's
//!   effective name, driver, `internal` and `ipam`, each attachment's
//!   `gw_priority` and `ipv4_address`, labels, mounts, the image;
//! - **from the render items**: whether the baseline holds a service's
//!   attachment to `net-traefik` (rule `net_traefik`: nothing new joins it).
//!
//! A fact the render shows but no raw file places (it came through an
//! anchor, or an `extends` of a file outside the project) is reported with
//! the nearest key the raw files do show, or with no line.

use std::net::Ipv4Addr;

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{
    ItemStatus, NamedNetwork, NetworkSpec, RenderItem, StandardsFile, StandardsSources,
};
use serde_json::{Map, Value};

use super::GwDetail;
use super::gw::{self, GwPolicy, GwSource};
use super::yaml::{self, Node};
use super::{
    BASE_PATH_VAR, Cidr, Finding, NET_PREFIX, NET_SOCKET_PROXY, NET_TRAEFIK, NodeStandards,
    RP_PREFIX, RP_SLUG_MAX, Rule, StandardsConfig, Target, image_repo,
};

/// Where the docker socket is mounted from.
const SOCKET_PATHS: &[&str] = &["/var/run/docker.sock", "/run/docker.sock"];

/// One step of a path into a raw file.
#[derive(Debug, Clone, Copy)]
enum Seg<'a> {
    Key(&'a str),
    Idx(usize),
}
use Seg::{Idx, Key};

/// A place in a raw file.
#[derive(Debug, Clone, Copy)]
struct Loc {
    file: usize,
    line: usize,
}

struct Raw<'a> {
    file: &'a StandardsFile,
    root: Option<Node>,
}

struct Ctx<'a> {
    cfg: &'a StandardsConfig,
    target: Target<'a>,
    node: NodeStandards,
    project_dir: String,
    raws: Vec<Raw<'a>>,
    render: &'a Value,
    /// Each network's definition the sources carry (live, or declared by
    /// its owner project), by docker name.
    networks: &'a [NamedNetwork],
    /// Each image's probing tools, as the helper read them.
    image_tools: &'a std::collections::BTreeMap<String, hlctrl_priv::proto::docker_ops::ImageTools>,
    /// Each image's own HEALTHCHECK, as the helper read it.
    image_healthchecks:
        &'a std::collections::BTreeMap<String, hlctrl_priv::proto::docker_ops::ImageHealthcheck>,
    items: &'a [RenderItem],
    out: Vec<Finding>,
}

/// Every finding of `sources` (no exception applied).
pub fn all(
    cfg: &StandardsConfig,
    target: Target<'_>,
    sources: &StandardsSources,
    items: &[RenderItem],
) -> Vec<Finding> {
    let mut ctx = Ctx {
        cfg,
        target,
        node: cfg.node(target.node),
        project_dir: sources.project_dir.trim_end_matches('/').to_string(),
        raws: sources
            .files
            .iter()
            .map(|file| Raw {
                file,
                root: yaml::parse(&file.text),
            })
            .collect(),
        render: &sources.render,
        networks: &sources.networks,
        image_healthchecks: &sources.image_healthchecks,
        image_tools: &sources.image_tools,
        items,
        out: Vec::new(),
    };
    base_path_env(&mut ctx);
    paths(&mut ctx);
    networks(&mut ctx);
    services(&mut ctx);
    ctx.out
}

impl Ctx<'_> {
    /// The deepest place `path` reaches in any raw file (the first file on
    /// a tie); `None` when no file has even its first step.
    fn locate(&self, path: &[Seg<'_>]) -> Option<Loc> {
        self.locate_depth(path).map(|(_, l)| l)
    }

    /// The place `path` reaches in full in a raw file.
    fn locate_full(&self, path: &[Seg<'_>]) -> Option<Loc> {
        self.locate_depth(path)
            .filter(|(d, _)| *d == path.len())
            .map(|(_, l)| l)
    }

    /// [`Self::locate`] with how many steps of `path` it reached.
    fn locate_depth(&self, path: &[Seg<'_>]) -> Option<(usize, Loc)> {
        let mut best: Option<(usize, Loc)> = None;
        for (i, raw) in self.raws.iter().enumerate() {
            let Some(root) = &raw.root else { continue };
            let mut node = root;
            let mut depth = 0;
            let mut line = None;
            for seg in path {
                let next = match (seg, node) {
                    (Key(k), Node::Map { .. }) => node.entry(k).map(|e| (e.line, &e.value)),
                    (Key(k), Node::Seq { items, .. }) => items
                        .iter()
                        .find(|n| {
                            n.as_str().is_some_and(|s| {
                                s == *k
                                    || s.strip_prefix(*k)
                                        .is_some_and(|r| r.starts_with('=') || r.starts_with(':'))
                            })
                        })
                        .map(|n| (n.line(), n)),
                    (Idx(n), Node::Seq { items, .. }) => items.get(*n).map(|n| (n.line(), n)),
                    _ => None,
                };
                let Some((l, n)) = next else { break };
                depth += 1;
                line = Some(l);
                node = n;
            }
            if let Some(line) = line
                && best.is_none_or(|(d, _)| depth > d)
            {
                best = Some((depth, Loc { file: i, line }));
            }
        }
        best
    }

    fn push(
        &mut self,
        rule: Rule,
        service: Option<&str>,
        loc: Option<Loc>,
        message: String,
        fix: String,
    ) {
        let (file, line, quote) = match loc {
            Some(l) => {
                let f = self.raws[l.file].file;
                (
                    Some(f.path.clone()),
                    Some(l.line),
                    yaml::source_line(&f.text, l.line).map(|q| q.trim_start().to_string()),
                )
            }
            None => (None, None, None),
        };
        self.out.push(Finding {
            rule,
            severity: rule.severity(),
            service: service.map(str::to_string),
            file,
            line,
            quote,
            message,
            fix,
            excepted: None,
            kind: super::FindingKind::File,
            gw: None,
            suggestion: None,
        });
    }

    /// Whether the raw line at `loc` carries a comment.
    fn commented(&self, loc: Option<Loc>) -> bool {
        loc.is_some_and(|l| yaml::has_comment(&self.raws[l.file].file.text, l.line))
    }

    fn render_networks(&self) -> Option<&Map<String, Value>> {
        self.render.get("networks").and_then(Value::as_object)
    }

    /// The effective name of the render's network `key`.
    fn net_name(&self, key: &str) -> String {
        self.render_networks()
            .and_then(|n| n.get(key))
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(key)
            .to_string()
    }

    fn is_traefik_project(&self) -> bool {
        self.target.project == self.cfg.traefik_project_for(self.target.node)
    }
}

// ---- rule 1: paths ----------------------------------------------------------

/// The `.env` sets `PROJECT_BASE_PATH` to the project directory.
fn base_path_env(ctx: &mut Ctx<'_>) {
    let Some(main) = ctx.raws.iter().find(|r| !r.file.included) else {
        return;
    };
    let dir = ctx.project_dir.clone();
    let fix = format!("set `{BASE_PATH_VAR}={dir}` in {dir}/.env");
    let message = match (&main.file.base_path, &main.file.base_path_unresolved) {
        (_, Some(why)) => format!("{BASE_PATH_VAR} cannot be read from .env: {why}"),
        (None, None) => format!("the project .env does not set {BASE_PATH_VAR}"),
        (Some(v), None) if v.trim_end_matches('/') != dir => {
            format!("the project .env sets {BASE_PATH_VAR}={v}, not the project directory")
        }
        (Some(_), None) => return,
    };
    ctx.out.push(Finding {
        rule: Rule::BasePathEnv,
        severity: Rule::BasePathEnv.severity(),
        service: None,
        file: Some(format!("{dir}/.env")),
        line: None,
        quote: None,
        message,
        fix,
        excepted: None,
        kind: super::FindingKind::File,
        gw: None,
        suggestion: None,
    });
}

/// What a path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    Bind,
    Secret,
    Config,
    Context,
    EnvFile,
    Include,
    Extends,
}

impl PathKind {
    fn what(self) -> &'static str {
        match self {
            PathKind::Bind => "bind source",
            PathKind::Secret => "secret file",
            PathKind::Config => "config file",
            PathKind::Context => "build context",
            PathKind::EnvFile => "env_file",
            PathKind::Include => "include",
            PathKind::Extends => "extends file",
        }
    }

    /// Written `${PROJECT_BASE_PATH}/...` when inside the project.
    fn wants_base_var(self) -> bool {
        matches!(
            self,
            PathKind::Bind | PathKind::Secret | PathKind::Config | PathKind::Context
        )
    }
}

/// One path as written in a raw file.
struct RawPath {
    kind: PathKind,
    service: Option<String>,
    value: String,
    line: usize,
}

/// How a path is written.
#[derive(Debug, PartialEq, Eq)]
enum Form {
    /// `${PROJECT_BASE_PATH}/...` (or `$PROJECT_BASE_PATH`).
    BaseVar,
    /// A literal absolute path.
    Literal,
    /// Another variable: what it resolves to is not known here.
    Other,
    Relative,
}

fn form(v: &str) -> Form {
    for var in [format!("${{{BASE_PATH_VAR}}}"), format!("${BASE_PATH_VAR}")] {
        if let Some(rest) = v.strip_prefix(&var)
            && (rest.is_empty() || rest.starts_with('/'))
        {
            return Form::BaseVar;
        }
    }
    if v.starts_with('/') {
        Form::Literal
    } else if v.starts_with('$') {
        Form::Other
    } else {
        Form::Relative
    }
}

/// `p` joined onto `base` and normalized lexically (`.` and `..`).
fn lexical(base: &str, p: &str) -> String {
    let joined = if p.starts_with('/') {
        p.to_string()
    } else {
        format!("{base}/{p}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in joined.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// `abs` written with `${PROJECT_BASE_PATH}` when it is inside `dir`.
fn under(dir: &str, abs: &str) -> Option<String> {
    if abs == dir {
        return Some(format!("${{{BASE_PATH_VAR}}}"));
    }
    abs.strip_prefix(dir)
        .and_then(|r| r.strip_prefix('/'))
        .map(|r| format!("${{{BASE_PATH_VAR}}}/{r}"))
}

/// The source of a short-form volume (`src:dst[:opts]`), a `:` inside
/// `${...}` not splitting it.
fn short_source(v: &str) -> &str {
    let mut depth = 0usize;
    let b = v.as_bytes();
    for (i, c) in v.char_indices() {
        match c {
            '{' if i > 0 && b[i - 1] == b'$' => depth += 1,
            '}' if depth > 0 => depth -= 1,
            ':' if depth == 0 => return &v[..i],
            _ => {}
        }
    }
    v
}

/// Whether a volume source names a host path (compose: `.`, `/`, `~` or a
/// variable that renders to one), not a named volume.
fn is_host_path(src: &str) -> bool {
    src.starts_with(['.', '/', '~', '$'])
}

/// A build context that is not a local directory.
fn is_remote_context(v: &str) -> bool {
    v.contains("://") || v.starts_with("git@") || v.starts_with("github.com/")
}

/// Every path a raw file names.
fn raw_paths(root: &Node) -> Vec<RawPath> {
    let mut out = Vec::new();
    let mut push = |kind, service: Option<&str>, n: &Node| {
        if let Some(v) = n.as_str() {
            out.push(RawPath {
                kind,
                service: service.map(str::to_string),
                value: v.to_string(),
                line: n.line(),
            });
        }
    };
    for e in root.get("services").map(Node::entries).unwrap_or_default() {
        let svc = Some(e.key.as_str());
        let s = &e.value;
        for v in s.get("volumes").map(Node::items).unwrap_or_default() {
            match v {
                Node::Scalar { value, line } => {
                    let src = short_source(value);
                    if is_host_path(src) {
                        push(
                            PathKind::Bind,
                            svc,
                            &Node::Scalar {
                                value: src.to_string(),
                                line: *line,
                            },
                        );
                    }
                }
                Node::Map { .. } => {
                    let bind = match v.get("type").and_then(Node::as_str) {
                        Some(t) => t == "bind",
                        None => v
                            .get("source")
                            .and_then(Node::as_str)
                            .is_some_and(is_host_path),
                    };
                    if bind && let Some(src) = v.get("source") {
                        push(PathKind::Bind, svc, src);
                    }
                }
                _ => {}
            }
        }
        match s.get("build") {
            Some(b @ Node::Scalar { .. }) => push(PathKind::Context, svc, b),
            Some(b @ Node::Map { .. }) => {
                if let Some(c) = b.get("context") {
                    push(PathKind::Context, svc, c);
                }
            }
            _ => {}
        }
        match s.get("env_file") {
            Some(f @ Node::Scalar { .. }) => push(PathKind::EnvFile, svc, f),
            Some(Node::Seq { items, .. }) => {
                for f in items {
                    match f {
                        Node::Map { .. } => {
                            if let Some(p) = f.get("path") {
                                push(PathKind::EnvFile, svc, p);
                            }
                        }
                        f => push(PathKind::EnvFile, svc, f),
                    }
                }
            }
            _ => {}
        }
        if let Some(f) = s.get("extends").and_then(|x| x.get("file")) {
            push(PathKind::Extends, svc, f);
        }
    }
    for (key, kind) in [("secrets", PathKind::Secret), ("configs", PathKind::Config)] {
        for e in root.get(key).map(Node::entries).unwrap_or_default() {
            if let Some(f) = e.value.get("file") {
                push(kind, None, f);
            }
        }
    }
    for inc in root.get("include").map(Node::items).unwrap_or_default() {
        match inc {
            Node::Map { .. } => {
                for key in ["path", "project_directory", "env_file"] {
                    match inc.get(key) {
                        Some(Node::Seq { items, .. }) => {
                            for p in items {
                                push(PathKind::Include, None, p);
                            }
                        }
                        Some(p) => push(PathKind::Include, None, p),
                        None => {}
                    }
                }
            }
            p => push(PathKind::Include, None, p),
        }
    }
    out
}

/// Rule 1: no relative paths; bind, secret and context sources inside the
/// project written `${PROJECT_BASE_PATH}/...`.
fn paths(ctx: &mut Ctx<'_>) {
    let dir = ctx.project_dir.clone();
    let mut found = Vec::new();
    for (i, raw) in ctx.raws.iter().enumerate() {
        let Some(root) = &raw.root else { continue };
        // A -f file's relative paths resolve against the project directory
        // (`--project-directory .`), an included file's against its own.
        let base = if raw.file.included {
            raw.file
                .path
                .rsplit_once('/')
                .map_or(dir.clone(), |(d, _)| d.to_string())
        } else {
            dir.clone()
        };
        for p in raw_paths(root) {
            found.push((i, base.clone(), p));
        }
    }
    for (file, base, p) in found {
        let loc = Some(Loc { file, line: p.line });
        let what = p.kind.what();
        match form(&p.value) {
            Form::Relative => {
                if p.kind == PathKind::Context && is_remote_context(&p.value) {
                    continue;
                }
                let abs = lexical(&base, p.value.trim_start_matches('~'));
                let written = match under(&dir, &abs) {
                    Some(v) if p.kind.wants_base_var() => v,
                    _ if p.value.starts_with('~') => "an absolute path".to_string(),
                    _ => abs,
                };
                ctx.push(
                    Rule::PathsRelative,
                    p.service.as_deref(),
                    loc,
                    format!("{what} {:?} is a relative path", p.value),
                    format!("write it as {written}"),
                );
            }
            Form::Literal if p.kind.wants_base_var() => {
                let abs = lexical("/", &p.value);
                if let Some(v) = under(&dir, &abs) {
                    ctx.push(
                        Rule::PathsBaseVar,
                        p.service.as_deref(),
                        loc,
                        format!("{what} {:?} inside the project is a literal path", p.value),
                        format!("write it as {v}"),
                    );
                }
            }
            Form::Literal | Form::BaseVar | Form::Other => {}
        }
    }
}

// ---- rules 2, 3, 5, 6 and 7: network declarations ---------------------------

fn bool_at(v: &Value, key: &str) -> bool {
    match v.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// A driver whose addresses are LAN addresses, not the docker pool.
fn lan_driver(driver: &str) -> bool {
    matches!(driver, "macvlan" | "ipvlan")
}

fn reserved_for_traefik(name: &str) -> bool {
    name.starts_with(RP_PREFIX) || name == NET_SOCKET_PROXY || name == NET_TRAEFIK
}

fn networks(ctx: &mut Ctx<'_>) {
    let Some(nets) = ctx.render_networks().cloned() else {
        return;
    };
    let project = ctx.target.project.to_string();
    for (key, def) in &nets {
        let decl = ctx.locate(&[Key("networks"), Key(key)]);
        let declared_raw = ctx.raws.iter().any(|r| {
            r.root
                .as_ref()
                .and_then(|n| n.get("networks"))
                .and_then(|n| n.entry(key))
                .is_some()
        });
        if key == "default" && !declared_raw {
            // The implicit default network: [`Rule::NetworkDefault`] says it.
            continue;
        }
        let name = ctx.net_name(key);
        let external = bool_at(def, "external");
        let driver = def
            .get("driver")
            .and_then(Value::as_str)
            .unwrap_or("bridge")
            .to_string();
        if !name.starts_with(NET_PREFIX) {
            ctx.push(
                Rule::NetworkName,
                None,
                decl,
                format!("network {name:?} is not named net-*"),
                format!("name it net-{project} (or net-<purpose>) with `name:`"),
            );
        }
        if let Some(slug) = name.strip_prefix(RP_PREFIX)
            && (slug.is_empty() || slug.chars().count() > RP_SLUG_MAX)
        {
            ctx.push(
                Rule::RpSlug,
                None,
                decl,
                format!(
                    "reverse-proxy network {name:?} has a slug of {} characters",
                    slug.chars().count()
                ),
                format!("use a slug of 1 to {RP_SLUG_MAX} characters (net-rp-<slug>)"),
            );
        }
        if external {
            continue;
        }
        let raw_named = ctx.raws.iter().any(|r| {
            r.root
                .as_ref()
                .and_then(|n| n.get("networks"))
                .and_then(|n| n.get(key))
                .and_then(|d| d.get("name"))
                .is_some()
        });
        if declared_raw && !raw_named {
            ctx.push(
                Rule::NetworkUnnamed,
                None,
                decl,
                format!(
                    "network {key:?} is declared without `name:`, so compose names it {name:?}"
                ),
                format!("add `name: net-{project}` (or the net-* name it should have)"),
            );
        }
        let egress_owner = ctx.node.egress.get(&name).cloned();
        match &egress_owner {
            Some(owner) if *owner != project => ctx.push(
                Rule::EgressOwner,
                None,
                decl,
                format!("egress network {name:?} is declared here; its owner is project {owner}"),
                "declare it `external: true` and leave it to its owner".into(),
            ),
            _ => {}
        }
        if reserved_for_traefik(&name) && !ctx.is_traefik_project() {
            let owner = ctx.cfg.traefik_project_for(ctx.target.node).to_string();
            ctx.push(
                Rule::ReservedNetwork,
                None,
                decl,
                format!(
                    "network {name:?} belongs to the traefik project ({owner}) and is declared here"
                ),
                "declare it `external: true`; the traefik project owns it".into(),
            );
        }
        if driver == "bridge" && egress_owner.is_none() && !bool_at(def, "internal") {
            ctx.push(
                Rule::NetworkInternal,
                None,
                decl,
                format!("network {name:?} is not internal"),
                "add `internal: true`; egress comes only from the egress networks".into(),
            );
        }
        if lan_driver(&driver) {
            continue;
        }
        let configs = def
            .get("ipam")
            .and_then(|i| i.get("config"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for (i, c) in configs.iter().enumerate() {
            for field in ["subnet", "ip_range"] {
                let Some(v) = c.get(field).and_then(Value::as_str) else {
                    continue;
                };
                let loc = ctx.locate(&[
                    Key("networks"),
                    Key(key),
                    Key("ipam"),
                    Key("config"),
                    Idx(i),
                    Key(field),
                ]);
                pin_checks(
                    ctx,
                    None,
                    loc,
                    &format!("{field} {v} of network {name:?}"),
                    |r| Cidr::parse(v).ok().map(|c| r.contains(c)),
                );
            }
        }
    }
}

/// The addressing rules for one pin: inside the node's pinned range (when
/// one is configured and `inside` can tell), and commented.
fn pin_checks(
    ctx: &mut Ctx<'_>,
    service: Option<&str>,
    loc: Option<Loc>,
    what: &str,
    inside: impl Fn(Cidr) -> Option<bool>,
) {
    if let Some(range) = ctx.node.pinned_range
        && inside(range) == Some(false)
    {
        ctx.push(
            Rule::AddressRange,
            service,
            loc,
            format!("{what} is outside the node's pinned range {range}"),
            format!("pin inside {range}, or drop the pin and take a pool address"),
        );
    }
    if loc.is_some() && !ctx.commented(loc) {
        ctx.push(
            Rule::AddressComment,
            service,
            loc,
            format!("{what} is pinned with no comment"),
            "add a line comment naming what outside docker depends on the pin".into(),
        );
    }
}

// ---- rules 2, 4, 5, 7, 8 and 9: services --------------------------------------

fn labels(def: &Value) -> Map<String, Value> {
    match def.get("labels") {
        Some(Value::Object(m)) => m.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(|l| match l.split_once('=') {
                Some((k, v)) => (k.to_string(), Value::String(v.to_string())),
                None => (l.to_string(), Value::String(String::new())),
            })
            .collect(),
        _ => Map::new(),
    }
}

fn args(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// Whether `user` (`uid[:gid]` or `name[:group]`) is root.
fn root_user(user: &str) -> bool {
    let u = user.split(':').next().unwrap_or(user);
    u.is_empty() || u == "0" || u == "root"
}

fn services(ctx: &mut Ctx<'_>) {
    let Some(services) = ctx
        .render
        .get("services")
        .and_then(Value::as_object)
        .cloned()
    else {
        return;
    };
    let nets = ctx.render_networks().cloned().unwrap_or_default();
    for (svc, def) in &services {
        let s = Some(svc.as_str());
        let at = |ctx: &Ctx<'_>, rest: &[Seg<'_>]| {
            let mut p = vec![Key("services"), Key(svc)];
            p.extend_from_slice(rest);
            ctx.locate(&p)
        };
        let joined: Map<String, Value> = def
            .get("networks")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let names: Vec<(String, String)> = joined
            .keys()
            .map(|k| (k.clone(), ctx.net_name(k)))
            .collect();
        if def.get("network_mode").is_none() {
            // A `default` network the project declares with a `name:` is not
            // the implicit one: its own rules judge it.
            let default_named = ctx.raws.iter().any(|r| {
                r.root
                    .as_ref()
                    .and_then(|n| n.get("networks"))
                    .and_then(|n| n.get("default"))
                    .and_then(|d| d.get("name"))
                    .is_some()
            });
            if joined.contains_key("default") && !default_named {
                let loc = at(ctx, &[Key("networks"), Key("default")]);
                ctx.push(
                    Rule::NetworkDefault,
                    s,
                    loc,
                    format!("service {svc} is on the project's default network"),
                    "list the service's networks (net-<project> and any it calls over)".into(),
                );
            }
            for (key, name) in &names {
                let att = &joined[key];
                let loc = at(ctx, &[Key("networks"), Key(key)]);
                // The implicit default network is the finding above.
                if !(key == "default" && !default_named) {
                    gw_attachment(ctx, svc, key, name, att, &joined);
                }
                if let Some(ip) = att.get("ipv4_address").and_then(Value::as_str) {
                    let driver = nets
                        .get(key)
                        .and_then(|d| d.get("driver"))
                        .and_then(Value::as_str)
                        .unwrap_or("bridge");
                    if !lan_driver(driver) {
                        let loc = at(ctx, &[Key("networks"), Key(key), Key("ipv4_address")]);
                        let parsed: Option<Ipv4Addr> = ip.parse().ok();
                        pin_checks(ctx, s, loc, &format!("ipv4_address {ip} on {name}"), |r| {
                            parsed.map(|a| r.contains_addr(a))
                        });
                    }
                }
                if name == NET_TRAEFIK && net_traefik_is_new(ctx.items, svc) {
                    ctx.push(
                        Rule::NetTraefik,
                        s,
                        loc,
                        format!("service {svc} newly joins the legacy {NET_TRAEFIK}"),
                        "route it through its own net-rp-<slug> network instead".into(),
                    );
                }
            }
        }
        reverse_proxy(ctx, svc, def, &names, &nets);
        socket(ctx, svc, def);
        image(ctx, svc, def);
        ports(ctx, svc, def);
        no_new_privileges(ctx, svc, def);
        capabilities(ctx, svc, def);
        healthcheck(ctx, svc, def);
    }
}

// ---- gw_priority -------------------------------------------------------------

/// The definition of the render's network `key` (docker name `name`): the
/// live network when the sources carry it (the helper's read, or the owner
/// project's declaration the server added), else this project's own
/// declaration when it is not external. `None`: nothing says.
fn network_spec(ctx: &Ctx<'_>, key: &str, name: &str) -> Option<NetworkSpec> {
    if let Some(n) = ctx.networks.iter().find(|n| n.name == name) {
        return Some(n.spec.clone());
    }
    let def = ctx.render_networks()?.get(key)?;
    (!bool_at(def, "external")).then(|| gw::spec_from_render(def))
}

/// What attachments to the render's network `key` must carry.
fn gw_policy(ctx: &Ctx<'_>, key: &str, name: &str) -> Option<GwPolicy> {
    network_spec(ctx, key, name)
        .map(|spec| gw::expected_gw_priority(ctx.cfg.gw_priority_label.as_deref(), &spec))
}

/// The leading whitespace of line `line` of raw file `file`.
fn indent_of(ctx: &Ctx<'_>, file: usize, line: usize) -> String {
    yaml::source_line(&ctx.raws[file].file.text, line)
        .map(|l| l.chars().take_while(|c| *c == ' ').collect())
        .unwrap_or_default()
}

/// The raw `services.<svc>` mapping and its file, the first file that has it.
fn raw_service<'a>(ctx: &'a Ctx<'_>, svc: &str) -> Option<(usize, &'a Node)> {
    ctx.raws.iter().enumerate().find_map(|(i, r)| {
        r.root
            .as_ref()
            .and_then(|n| n.get("services"))
            .and_then(|n| n.get(svc))
            .map(|n| (i, n))
    })
}

/// `networks:` of a service rewritten in the map form, at indentation
/// `base`: every network it lists, each one that expects a `gw_priority`
/// with it.
fn map_form(ctx: &Ctx<'_>, base: &str, joined: &Map<String, Value>) -> String {
    let mut out = format!("{base}networks:\n");
    for key in joined.keys() {
        out.push_str(&format!("{base}  {key}:\n"));
        let name = ctx.net_name(key);
        if let Some(GwPolicy::Expect { value, .. }) = gw_policy(ctx, key, &name) {
            out.push_str(&format!("{base}    gw_priority: {value}\n"));
        }
    }
    out
}

/// Rule `gw_priority` for `svc`'s attachment to the render's network `key`
/// (docker name `name`, rendered attachment `att`; `joined` every network
/// the service joins), and rule `gw_priority_label` once per network.
fn gw_attachment(
    ctx: &mut Ctx<'_>,
    svc: &str,
    key: &str,
    name: &str,
    att: &Value,
    joined: &Map<String, Value>,
) {
    let (value, source) = match gw_policy(ctx, key, name) {
        Some(GwPolicy::Expect { value, source }) => (value, source),
        Some(GwPolicy::BadLabel { key: label, value }) => {
            let already = ctx.out.iter().any(|f| {
                f.rule == Rule::GwPriorityLabel && f.gw.as_ref().is_some_and(|g| g.network == name)
            });
            if !already {
                let loc = ctx.locate(&[Key("networks"), Key(key)]);
                ctx.push(
                    Rule::GwPriorityLabel,
                    None,
                    loc,
                    format!(
                        "network {name}'s label {label}={value:?} is not an integer, so the \
                         gw_priority its attachments need is unknown"
                    ),
                    format!(
                        "set {label} to an integer (e.g. \"-1\") where {name} is declared \
                         (its owner project), and recreate the network"
                    ),
                );
                if let Some(f) = ctx.out.last_mut() {
                    f.gw = Some(GwDetail {
                        network: name.to_string(),
                        expected: None,
                        source: Some(GwSource::Label),
                        actual: None,
                        container: None,
                        yaml: None,
                    });
                }
            }
            return;
        }
        Some(GwPolicy::Unchecked) | None => return,
    };
    let actual = att.get("gw_priority").and_then(Value::as_i64);
    if actual == Some(value) {
        return;
    }
    let why = match source {
        GwSource::Label => format!(
            "from {name}'s label {}",
            ctx.cfg.gw_priority_label.as_deref().unwrap_or_default()
        ),
        GwSource::Derived => format!(
            "derived: {name} is a non-internal bridge network with no {} label; labelling it \
             makes the value explicit",
            ctx.cfg
                .gw_priority_label
                .as_deref()
                .unwrap_or("gw_priority")
        ),
    };
    let message = match actual {
        None => format!("service {svc} joins {name} without gw_priority (expected {value}, {why})"),
        Some(a) => {
            format!("service {svc} joins {name} with gw_priority {a} (expected {value}, {why})")
        }
    };
    // Where the line goes: the raw attachment, in the form it is written.
    let raw = raw_service(ctx, svc).and_then(|(file, s)| {
        let entry = s.entry("networks")?;
        Some((file, entry.line, entry.value.clone()))
    });
    let (loc, fix, yaml) = match raw {
        Some((file, nets_line, Node::Map { entries, line }))
            if line != nets_line && entries.iter().any(|e| e.key == key) =>
        {
            let e = entries.iter().find(|e| e.key == key).unwrap_or(&entries[0]);
            let child = e
                .value
                .entries()
                .first()
                .map(|c| indent_of(ctx, file, c.line))
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| format!("{}  ", indent_of(ctx, file, e.line)));
            let text = format!("{child}gw_priority: {value}");
            match e.value.entry("gw_priority") {
                Some(g) => (
                    Some(Loc { file, line: g.line }),
                    format!("set it under `{key}:`: `{}`", text.trim_start()),
                    text,
                ),
                None => (
                    Some(Loc { file, line: e.line }),
                    format!(
                        "add `{}` under `{key}:` (line {}), indented as `{text}`",
                        text.trim_start(),
                        e.line
                    ),
                    text,
                ),
            }
        }
        Some((file, nets_line, _)) => {
            // The list form (`networks: [a, b]` or `- a`) and the flow
            // mapping cannot carry it: the map form can.
            let base = indent_of(ctx, file, nets_line);
            (
                Some(Loc {
                    file,
                    line: nets_line,
                }),
                format!(
                    "convert the service's networks to the map form and give `{key}:` \
                     `gw_priority: {value}` (see yaml)"
                ),
                map_form(ctx, &base, joined),
            )
        }
        None => (
            ctx.locate(&[Key("services"), Key(svc)]),
            format!("attach to {key} in the map form with `gw_priority: {value}`"),
            format!("{key}:\n  gw_priority: {value}"),
        ),
    };
    ctx.push(Rule::GwPriority, Some(svc), loc, message, fix);
    if let Some(f) = ctx.out.last_mut() {
        f.gw = Some(GwDetail {
            network: name.to_string(),
            expected: Some(value),
            source: Some(source),
            actual,
            container: None,
            yaml: Some(yaml),
        });
    }
}

/// Whether `svc`'s attachment to `net-traefik` is outside its baseline.
fn net_traefik_is_new(items: &[RenderItem], svc: &str) -> bool {
    items.iter().any(|i| {
        i.service.as_deref() == Some(svc)
            && matches!(&i.item, Item::Network { name } if name == NET_TRAEFIK)
            && i.status != ItemStatus::InBaseline
    })
}

/// Rule 5.
fn reverse_proxy(
    ctx: &mut Ctx<'_>,
    svc: &str,
    def: &Value,
    names: &[(String, String)],
    nets: &Map<String, Value>,
) {
    let s = Some(svc);
    let labels = labels(def);
    let routed = labels
        .get("traefik.enable")
        .and_then(Value::as_str)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let label_loc = |ctx: &Ctx<'_>, label: &str| {
        ctx.locate_full(&[Key("services"), Key(svc), Key("labels"), Key(label)])
    };
    if !routed {
        if ctx.is_traefik_project() {
            return;
        }
        for (key, name) in names {
            if name.starts_with(RP_PREFIX) {
                let loc = ctx.locate(&[Key("services"), Key(svc), Key("networks"), Key(key)]);
                ctx.push(
                    Rule::RpUnrouted,
                    s,
                    loc,
                    format!("service {svc} joins {name} without traefik.enable=true"),
                    format!("remove {name} from the service: only routed services join it"),
                );
            }
        }
        return;
    }
    let label = labels.get("traefik.docker.network").and_then(Value::as_str);
    let Some(rp) = label.filter(|v| v.starts_with(RP_PREFIX)) else {
        let loc = label_loc(ctx, "traefik.docker.network")
            .or_else(|| label_loc(ctx, "traefik.enable"))
            .or_else(|| ctx.locate(&[Key("services"), Key(svc), Key("labels")]));
        ctx.push(
            Rule::RpLabel,
            s,
            loc,
            match label {
                Some(v) => format!("service {svc} routes over {v:?}, not a net-rp-* network"),
                None => format!(
                    "service {svc} has traefik.enable=true and no traefik.docker.network label"
                ),
            },
            format!(
                "add the label traefik.docker.network=net-rp-{}",
                ctx.target.project
            ),
        );
        return;
    };
    let Some((key, _)) = names.iter().find(|(_, n)| n == rp) else {
        let loc = ctx.locate(&[Key("services"), Key(svc), Key("networks")]);
        ctx.push(
            Rule::RpJoin,
            s,
            loc,
            format!("service {svc} is routed over {rp} but does not join it"),
            format!("add {rp} to the service's networks and declare it `external: true`"),
        );
        return;
    };
    if !ctx.is_traefik_project() && !nets.get(key).is_some_and(|d| bool_at(d, "external")) {
        let loc = ctx.locate(&[Key("networks"), Key(key)]);
        ctx.push(
            Rule::RpJoin,
            s,
            loc,
            format!("{rp} is not declared `external: true` in this project"),
            format!("declare {rp} with `external: true`; the traefik project owns it"),
        );
    }
}

/// Rule 8.
fn socket(ctx: &mut Ctx<'_>, svc: &str, def: &Value) {
    let s = Some(svc);
    let Some(vol) = def
        .get("volumes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|v| {
            v.get("type").and_then(Value::as_str) == Some("bind")
                && v.get("source")
                    .and_then(Value::as_str)
                    .is_some_and(|p| SOCKET_PATHS.contains(&p))
        })
    else {
        return;
    };
    let loc = ctx.locate(&[Key("services"), Key(svc), Key("volumes")]);
    let image = def.get("image").and_then(Value::as_str).unwrap_or("");
    let repo = image_repo(image);
    if !ctx.cfg.socket_proxy_images.contains(&repo) {
        let vetted = ctx.cfg.socket_proxy_images.join(", ");
        ctx.push(
            Rule::SocketMount,
            s,
            loc,
            format!("service {svc} ({image}) mounts the docker socket"),
            format!(
                "reach the docker API through a socket proxy ({}) instead of the socket",
                if vetted.is_empty() {
                    "none configured"
                } else {
                    &vetted
                }
            ),
        );
        return;
    }
    let mut missing: Vec<(&str, Vec<Seg<'_>>)> = Vec::new();
    if !bool_at(vol, "read_only") {
        missing.push(("the socket mounted `:ro`", vec![Key("volumes")]));
    }
    if !bool_at(def, "read_only") {
        missing.push(("`read_only: true`", vec![Key("read_only")]));
    }
    if !args(def.get("cap_drop"))
        .iter()
        .any(|c| c.eq_ignore_ascii_case("ALL"))
    {
        missing.push(("`cap_drop: [ALL]`", vec![Key("cap_drop")]));
    }
    if def
        .get("user")
        .and_then(Value::as_str)
        .is_none_or(root_user)
    {
        missing.push(("a non-root `user`", vec![Key("user")]));
    }
    let argv: Vec<String> = args(def.get("entrypoint"))
        .into_iter()
        .chain(args(def.get("command")))
        .collect();
    if !argv.iter().any(|a| a.starts_with("-allowfrom")) {
        missing.push(("an `-allowfrom` argument", vec![Key("command")]));
    }
    for (what, rest) in missing {
        let mut p = vec![Key("services"), Key(svc)];
        p.extend(rest);
        let loc = ctx.locate(&p);
        ctx.push(
            Rule::SocketProxy,
            s,
            loc,
            format!("socket proxy {svc} lacks {what}"),
            format!("give the socket proxy {what}"),
        );
    }
}

/// Rule 9.
fn image(ctx: &mut Ctx<'_>, svc: &str, def: &Value) {
    if let Some(image) = def.get("image").and_then(Value::as_str) {
        let loc = ctx.locate(&[Key("services"), Key(svc), Key("image")]);
        image_pin(ctx, svc, image, loc, "image");
    }
    // An image mount's source is an image like the service's own.
    let mounts = def
        .get("volumes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for (i, v) in mounts.iter().enumerate() {
        if v.get("type").and_then(Value::as_str) != Some("image") {
            continue;
        }
        let Some(source) = v.get("source").and_then(Value::as_str) else {
            continue;
        };
        let loc = ctx.locate(&[
            Key("services"),
            Key(svc),
            Key("volumes"),
            Idx(i),
            Key("source"),
        ]);
        image_pin(ctx, svc, source, loc, "image mount source");
    }
}

/// Rules `image_digest` and `image_pin` for `image`, written at `loc` (the
/// line a pin's comment goes on); `what` names where it is used.
fn image_pin(ctx: &mut Ctx<'_>, svc: &str, image: &str, loc: Option<Loc>, what: &str) {
    let repo = image_repo(image);
    if image.contains('@') {
        ctx.push(
            Rule::ImageDigest,
            Some(svc),
            loc,
            format!("{what} {image} is pinned by digest"),
            format!("use {repo}:latest, or a major tag where a major update can break it"),
        );
        return;
    }
    let slash = image.rfind('/').map_or(0, |i| i + 1);
    let Some((_, tag)) = image[slash..].split_once(':') else {
        return;
    };
    if tag == "latest" || ctx.commented(loc) {
        return;
    }
    ctx.push(
        Rule::ImagePin,
        Some(svc),
        loc,
        format!("{what} {image} is pinned to {tag:?} with no comment saying why"),
        format!(
            "use {repo}:latest, or keep the pin and say why on its line: \
             `{image}  # <why this tag>`"
        ),
    );
}

// ---- ports, privileges, capabilities, healthcheck -------------------------------

/// Whether `ip` (as written or rendered) listens on every interface.
fn every_interface(ip: &str) -> bool {
    matches!(ip, "" | "0.0.0.0" | "::" | "[::]")
}

/// The host address of a short-form port (`[ip:]host:container[/proto]`,
/// `${VAR}` and `[v6]` kept whole), `None` when it names none.
fn short_port_ip(v: &str) -> Option<String> {
    let v = v.split('/').next().unwrap_or(v);
    if let Some(rest) = v.strip_prefix('[') {
        return rest.split_once(']').map(|(ip, _)| ip.to_string());
    }
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    let b = v.as_bytes();
    for (i, c) in v.char_indices() {
        match c {
            '{' if i > 0 && b[i - 1] == b'$' => depth += 1,
            '}' if depth > 0 => depth -= 1,
            ':' if depth == 0 => {
                parts.push(&v[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&v[start..]);
    (parts.len() >= 3).then(|| parts[..parts.len() - 2].join(":"))
}

/// The container port of a short-form port, as written.
fn short_port_target(v: &str) -> String {
    let v = v.split('/').next().unwrap_or(v);
    v.rsplit(':').next().unwrap_or(v).to_string()
}

/// Rule 2: each published port names the interface it listens on.
fn ports(ctx: &mut Ctx<'_>, svc: &str, def: &Value) {
    // Host networking publishes nothing, and a shared namespace's ports are
    // the other container's.
    if def
        .get("network_mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m == "host" || m == "none" || m.contains(':'))
    {
        return;
    }
    let rendered: Vec<Value> = def
        .get("ports")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let raw: Vec<(usize, Node)> = raw_service(ctx, svc)
        .and_then(|(file, s)| s.get("ports").map(|p| (file, p.items().to_vec())))
        .map(|(file, items)| items.into_iter().map(|n| (file, n)).collect())
        .unwrap_or_default();
    // (where, as written, the rendered host address, its target)
    let mut entries: Vec<(Option<Loc>, String, Option<String>, String)> = Vec::new();
    if raw.is_empty() {
        for r in &rendered {
            let target = r.get("target").map(ToString::to_string).unwrap_or_default();
            let ip = r
                .get("host_ip")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            entries.push((
                ctx.locate(&[Key("services"), Key(svc), Key("ports")]),
                format!(
                    "{}:{target}",
                    r.get("published")
                        .map(ToString::to_string)
                        .unwrap_or_default()
                ),
                Some(ip),
                target,
            ));
        }
    }
    for (i, (file, n)) in raw.iter().enumerate() {
        let loc = Some(Loc {
            file: *file,
            line: n.line(),
        });
        let (written, ip, target) = match n {
            Node::Map { .. } => (
                format!(
                    "target {}",
                    n.get("target").and_then(Node::as_str).unwrap_or("?")
                ),
                n.get("host_ip").and_then(Node::as_str).map(str::to_string),
                n.get("target")
                    .and_then(Node::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
            n => {
                let v = n.as_str().unwrap_or("").to_string();
                (v.clone(), short_port_ip(&v), short_port_target(&v))
            }
        };
        // A variable is what compose rendered it to: the same entry when
        // the counts agree, else the rendered entry with that target.
        let resolved = match &ip {
            Some(ip) if ip.contains('$') => {
                let same = if rendered.len() == raw.len() {
                    rendered.get(i)
                } else {
                    rendered.iter().find(|r| {
                        r.get("target")
                            .map(|t| t.to_string().trim_matches('"').to_string())
                            == Some(target.clone())
                    })
                };
                same.map(|r| {
                    r.get("host_ip")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                })
            }
            Some(ip) => Some(ip.clone()),
            None => Some(String::new()),
        };
        entries.push((loc, written, resolved, target));
    }
    let lan = ctx.target.lan_ip;
    let lan_text = lan.map_or_else(|| "<the node's LAN address>".to_string(), |a| a.to_string());
    for (loc, written, ip, target) in entries {
        let Some(ip) = ip else { continue };
        if ctx.commented(loc) {
            continue;
        }
        if every_interface(&ip) {
            let host = written
                .rsplit_once(':')
                .map_or(written.as_str(), |(h, _)| h)
                .rsplit(':')
                .next()
                .unwrap_or("")
                .to_string();
            ctx.push(
                Rule::PortBind,
                Some(svc),
                loc,
                format!("service {svc} publishes {written:?} on every interface"),
                format!(
                    "bind it to the node's LAN address (`- \"{lan_text}:{host}:{target}\"`, or \
                     `${{LAN_IP}}` from .env), or say on the line why it listens everywhere"
                ),
            );
            continue;
        }
        let Ok(addr) = ip.trim_matches(['[', ']']).parse::<std::net::IpAddr>() else {
            continue;
        };
        if addr.is_loopback() || Some(addr) == lan {
            continue;
        }
        if lan.is_some() {
            ctx.push(
                Rule::PortBindAddress,
                Some(svc),
                loc,
                format!(
                    "service {svc} publishes {written:?} on {addr}, not the node's LAN \
                     address {lan_text}"
                ),
                format!("bind it to {lan_text}, or say on the line why it listens on {addr}"),
            );
        }
    }
}

/// The value of a `no-new-privileges` entry of `security_opt` (`:true`,
/// `=true`, bare: true), `None` for another option.
fn no_new_privileges_value(opt: &str) -> Option<bool> {
    let rest = opt.strip_prefix("no-new-privileges")?;
    match rest {
        "" => Some(true),
        _ => {
            let v = rest.strip_prefix([':', '='])?;
            Some(!v.eq_ignore_ascii_case("false"))
        }
    }
}

/// Rule 3: `no-new-privileges` is explicit.
fn no_new_privileges(ctx: &mut Ctx<'_>, svc: &str, def: &Value) {
    let opts = args(def.get("security_opt"));
    let found = opts.iter().find_map(|o| no_new_privileges_value(o));
    match found {
        Some(true) => {}
        Some(false) => {
            let loc = ctx.locate(&[
                Key("services"),
                Key(svc),
                Key("security_opt"),
                Key("no-new-privileges"),
            ]);
            if !ctx.commented(loc) {
                ctx.push(
                    Rule::NoNewPrivileges,
                    Some(svc),
                    loc,
                    format!("service {svc} sets no-new-privileges:false with no comment"),
                    "say on the line why it may gain privileges, or set \
                     `no-new-privileges:true`"
                        .into(),
                );
            }
        }
        None => {
            let loc = ctx
                .locate_full(&[Key("services"), Key(svc), Key("security_opt")])
                .or_else(|| ctx.locate(&[Key("services"), Key(svc)]));
            ctx.push(
                Rule::NoNewPrivileges,
                Some(svc),
                loc,
                format!("service {svc} does not set no-new-privileges"),
                "add `security_opt: [no-new-privileges:true]` (or `:false` with a comment \
                 saying why)"
                    .into(),
            );
        }
    }
}

/// The capabilities a `cap_add` reason does not excuse.
const DANGEROUS_CAPS: &[&str] = &["SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"];

/// Rule 4: every `cap_add` entry says why; the dangerous ones are named
/// anyway; `privileged` is named (a tenant is refused it by the compose
/// check, not here).
fn capabilities(ctx: &mut Ctx<'_>, svc: &str, def: &Value) {
    for cap in args(def.get("cap_add")) {
        let name = cap
            .strip_prefix("CAP_")
            .unwrap_or(&cap)
            .to_ascii_uppercase();
        let path = [Key("services"), Key(svc), Key("cap_add")];
        let loc = ctx
            .locate_full(&[path[0], path[1], path[2], Key(&cap)])
            .or_else(|| ctx.locate_full(&[path[0], path[1], path[2], Key(&name)]))
            .or_else(|| {
                let alt = format!("CAP_{name}");
                ctx.locate_full(&[path[0], path[1], path[2], Key(&alt)])
            })
            .or_else(|| ctx.locate(&path));
        if !ctx.commented(loc) {
            ctx.push(
                Rule::CapAddReason,
                Some(svc),
                loc,
                format!("service {svc} adds capability {cap} with no comment saying why"),
                format!("say on the line why it needs it: `- {cap}  # <why>`, or drop it"),
            );
        }
        if DANGEROUS_CAPS.contains(&name.as_str()) {
            ctx.push(
                Rule::CapAddDangerous,
                Some(svc),
                loc,
                format!("service {svc} adds {name}, which comes close to root on the host"),
                format!("drop {name} if a narrower capability (or a device) will do"),
            );
        }
    }
    if bool_at(def, "privileged") {
        let loc = ctx.locate(&[Key("services"), Key(svc), Key("privileged")]);
        ctx.push(
            Rule::Privileged,
            Some(svc),
            loc,
            format!(
                "service {svc} is privileged: root on the host (a tenant is refused it by the \
                 compose check unless its baseline or grant holds it)"
            ),
            "drop `privileged: true` for the capabilities and devices it needs".into(),
        );
    }
}

/// A duration in nanoseconds as compose writes one (`30s`, `1m30s`).
fn duration(ns: i64) -> String {
    let secs = ns / 1_000_000_000;
    let ms = (ns / 1_000_000) % 1000;
    let (m, s) = (secs / 60, secs % 60);
    let mut out = String::new();
    if m > 0 {
        out.push_str(&format!("{m}m"));
    }
    if s > 0 || (m == 0 && ms == 0) {
        out.push_str(&format!("{s}s"));
    }
    if ms > 0 {
        out.push_str(&format!("{ms}ms"));
    }
    out
}

/// `h` as the service's `healthcheck:` block, at `indent`.
fn healthcheck_yaml(indent: &str, h: &hlctrl_priv::proto::docker_ops::ImageHealthcheck) -> String {
    let test = serde_json::to_string(&h.test).unwrap_or_default();
    let mut out = format!("{indent}healthcheck:\n{indent}  test: {test}\n");
    for (k, v) in [
        ("interval", h.interval),
        ("timeout", h.timeout),
        ("start_period", h.start_period),
    ] {
        if v > 0 {
            out.push_str(&format!("{indent}  {k}: {}\n", duration(v)));
        }
    }
    if h.retries > 0 {
        out.push_str(&format!("{indent}  retries: {}\n", h.retries));
    }
    out
}

/// Rule 5: a healthcheck of the service's own, or one disabled with a
/// comment. An image's HEALTHCHECK does not count; it is the suggestion.
fn healthcheck(ctx: &mut Ctx<'_>, svc: &str, def: &Value) {
    let hc = def.get("healthcheck");
    let disabled = hc.is_some_and(|h| {
        bool_at(h, "disable")
            || h.get("test")
                .and_then(Value::as_array)
                .and_then(|t| t.first())
                .and_then(Value::as_str)
                == Some("NONE")
    });
    let has_test = !disabled && hc.and_then(|h| h.get("test")).is_some();
    if has_test {
        return;
    }
    let svc_loc = ctx.locate(&[Key("services"), Key(svc)]);
    let indent = svc_loc
        .map(|l| format!("{}  ", indent_of(ctx, l.file, l.line)))
        .unwrap_or_else(|| "    ".into());
    let image = def.get("image").and_then(Value::as_str);
    // What to add instead: the image's own HEALTHCHECK, else a check the
    // image's files can run, else (a scratch-like image) the probe mount.
    let suggestion = image.and_then(|i| {
        ctx.image_healthchecks
            .get(i)
            .map(|h| healthcheck_yaml(&indent, h))
            .or_else(|| ctx.image_tools.get(i).map(|t| probe_yaml(&indent, *t)))
    });
    if disabled {
        let loc = ctx
            .locate_full(&[
                Key("services"),
                Key(svc),
                Key("healthcheck"),
                Key("disable"),
            ])
            .or_else(|| ctx.locate(&[Key("services"), Key(svc), Key("healthcheck")]));
        if ctx.commented(loc) {
            ctx.push(
                Rule::HealthcheckDisabled,
                Some(svc),
                loc,
                format!(
                    "service {svc} opts out of a healthcheck; only a throwaway test endpoint \
                     may (\"the image has no shell\" is no reason)"
                ),
                "give it a real check: its health endpoint or subcommand, else a listen check, \
                 else process liveness (see `suggestion` where the image's files allow one)"
                    .into(),
            );
        } else {
            ctx.push(
                Rule::Healthcheck,
                Some(svc),
                loc,
                format!("service {svc} disables its healthcheck with no comment saying why"),
                "give it a `test` (see `suggestion` where the image's files allow one); only a \
                 throwaway test endpoint opts out, `disable: true  # <why>`"
                    .into(),
            );
        }
    } else {
        let fix = if suggestion.is_some() {
            "add the service's own healthcheck: `suggestion` holds one the image supports"
                .to_string()
        } else {
            "add a `healthcheck:` with a `test`: the app's health endpoint or subcommand, else \
             a listen check, else process liveness"
                .to_string()
        };
        ctx.push(
            Rule::Healthcheck,
            Some(svc),
            svc_loc,
            format!("service {svc} has no healthcheck of its own"),
            fix,
        );
    }
    if let Some(f) = ctx.out.last_mut() {
        f.suggestion = suggestion;
    }
}

/// A `healthcheck:` block an image with `tools` can run, at `indent`: an
/// HTTP probe with curl or wget (`<port>` and `<path>` to fill in), a
/// listen check through a shell, or, for a scratch-like image, the static
/// probe mounted from `busybox:musl`.
fn probe_yaml(indent: &str, t: hlctrl_priv::proto::docker_ops::ImageTools) -> String {
    let url = "http://127.0.0.1:<port>/<path>";
    let test = if t.curl {
        format!(r#"["CMD", "curl", "-fsS", "{url}"]"#)
    } else if t.wget {
        format!(r#"["CMD", "wget", "-q", "-O", "/dev/null", "{url}"]"#)
    } else if t.busybox {
        format!(r#"["CMD", "busybox", "wget", "-q", "-O", "/dev/null", "{url}"]"#)
    } else if t.shell {
        // A listening socket, port in hex (`:1F90` for 8080), state 0A.
        r#"["CMD-SHELL", "grep -qE ':<PORT_HEX> [0-9A-F:]+ 0A' /proc/net/tcp /proc/net/tcp6"]"#
            .to_string()
    } else {
        return format!(
            "{indent}volumes:\n\
             {indent}  - type: image\n\
             {indent}    source: busybox:musl   # single static binary; runs in a scratch image\n\
             {indent}    target: /probe\n\
             {indent}    read_only: true\n\
             {indent}    image:\n\
             {indent}      subpath: bin\n\
             {indent}healthcheck:\n\
             {indent}  test: [\"CMD\", \"/probe/busybox\", \"wget\", \"-q\", \"-O\", \"/dev/null\", \"{url}\"]\n"
        );
    };
    format!("{indent}healthcheck:\n{indent}  test: {test}\n")
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn forms_and_sources() {
        assert_eq!(form("${PROJECT_BASE_PATH}/data"), Form::BaseVar);
        assert_eq!(form("$PROJECT_BASE_PATH/data"), Form::BaseVar);
        assert_eq!(form("${PROJECT_BASE_PATH_X}/data"), Form::Other);
        assert_eq!(form("/srv/x"), Form::Literal);
        assert_eq!(form("./x"), Form::Relative);
        assert_eq!(form("x"), Form::Relative);
        assert_eq!(short_source("${A:-/x}:/d:ro"), "${A:-/x}");
        assert_eq!(short_source("./a:/b"), "./a");
        assert_eq!(lexical("/p/web", "./a/../b"), "/p/web/b");
        assert_eq!(
            under("/p/web", "/p/web/b"),
            Some("${PROJECT_BASE_PATH}/b".into())
        );
        assert_eq!(under("/p/web", "/p/webx"), None);
    }

    #[test]
    fn versions_and_users() {
        assert!(root_user("0:0"));
        assert!(root_user("root"));
        assert!(!root_user("65534:999"));
        assert_eq!(image_repo("docker.io/library/nginx:1.2@sha256:ab"), "nginx");
        assert_eq!(image_repo("ghcr.io:443/a/b:1"), "ghcr.io:443/a/b");
    }
}
