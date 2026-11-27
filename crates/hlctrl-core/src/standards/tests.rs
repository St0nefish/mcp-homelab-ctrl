//! Golden tests: per rule, a compose project that passes and one that fails
//! with the exact finding; an included file judged with the parent's root;
//! an exception; and the verdict per role.

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{
    ItemStatus, NamedNetwork, NetworkSpec, RenderItem, StandardsFile, StandardsSources,
};
use hlctrl_priv::proto::role::CallerKind;
use serde_json::{Value, json};

use super::*;
use crate::files::validate::RenderCheck;

const DIR: &str = "/p/web";
const COMPOSE: &str = "/p/web/compose.yml";

fn cfg() -> StandardsConfig {
    StandardsConfig::from_server_yaml(
        "standards:
  enabled: true
  traefik_project: traefik
  gw_priority_label: com.example.gw-priority
  nodes:
    charlie:
      pinned_range: 198.51.128.0/17
      egress:
        net-internet: traefik
        net-vpn: media-tools
",
    )
    .unwrap()
    .unwrap()
}

fn file(path: &str, text: &str) -> StandardsFile {
    StandardsFile {
        path: path.into(),
        text: text.into(),
        included: false,
        base_path: Some(DIR.into()),
        base_path_unresolved: None,
    }
}

/// A live network as `compose.config` reports it: a bridge, internal or
/// not, with the `gw_priority` label when one is given.
fn live(name: &str, internal: bool, label: Option<&str>) -> NamedNetwork {
    NamedNetwork {
        name: name.into(),
        spec: NetworkSpec {
            driver: Some("bridge".into()),
            internal: Some(internal),
            labels: label
                .map(|v| [(LABEL.to_string(), v.to_string())].into())
                .unwrap_or_default(),
            ..NetworkSpec::default()
        },
        live: true,
    }
}

const LABEL: &str = "com.example.gw-priority";

/// The sources of `files` and `render`, with the node's live `net-internet`
/// (labelled `-1`) and `net-rp-web` (internal).
fn sources(files: Vec<StandardsFile>, render: Value) -> StandardsSources {
    StandardsSources {
        project_dir: DIR.into(),
        files,
        render,
        omitted: Vec::new(),
        networks: vec![
            live("net-internet", false, Some("-1")),
            live("net-rp-web", true, None),
        ],
        image_healthchecks: Default::default(),
        image_tools: Default::default(),
    }
}

const TARGET: Target<'static> = Target {
    node: "charlie",
    project: "web",
    lan_ip: None,
};

/// The second-round rules (ports, privileges, capabilities, healthcheck,
/// pins). The first-round tests write minimal compose files that would
/// break them all; each sees only the rules it is about ([`first`]), and
/// the second-round tests use [`run_all`].
const SECOND: &[Rule] = &[
    Rule::ImagePin,
    Rule::PortBind,
    Rule::PortBindAddress,
    Rule::NoNewPrivileges,
    Rule::CapAddReason,
    Rule::CapAddDangerous,
    Rule::Privileged,
    Rule::Healthcheck,
    Rule::HealthcheckDisabled,
];

/// `f` without the [`SECOND`] rules.
fn first(f: Vec<Finding>) -> Vec<Finding> {
    f.into_iter()
        .filter(|f| !SECOND.contains(&f.rule))
        .collect()
}

fn run_with(
    cfg: &StandardsConfig,
    target: Target<'_>,
    files: Vec<StandardsFile>,
    render: Value,
    items: &[RenderItem],
) -> Vec<Finding> {
    first(check(cfg, target, &sources(files, render), items))
}

fn run(text: &str, render: Value) -> Vec<Finding> {
    run_with(&cfg(), TARGET, vec![file(COMPOSE, text)], render, &[])
}

/// Every finding, the second round's included.
fn run_all(text: &str, render: Value) -> Vec<Finding> {
    check(
        &cfg(),
        TARGET,
        &sources(vec![file(COMPOSE, text)], render),
        &[],
    )
}

/// `(rule, line, quote)` of each finding.
fn placed(f: &[Finding]) -> Vec<(&'static str, Option<usize>, Option<&str>)> {
    f.iter()
        .map(|f| (f.rule.id(), f.line, f.quote.as_deref()))
        .collect()
}

// ---- a compliant project ------------------------------------------------------

const GOOD: &str = "\
services:
  app:
    image: ghcr.io/x/app:latest
    volumes:
      - ${PROJECT_BASE_PATH}/data:/data
      - /scratch/media:/media:ro
    networks:
      net-web:
      net-internet:
        gw_priority: -1
      net-rp-web:
    labels:
      - traefik.enable=true
      - traefik.docker.network=net-rp-web
  db:
    image: postgres:16 # major pin: a major update changes the data format
    networks: [net-web]
networks:
  net-web:
    name: net-web
    internal: true
  net-internet:
    external: true
  net-rp-web:
    external: true
";

fn good_render() -> Value {
    json!({
        "name": "web",
        "services": {
            "app": {
                "image": "ghcr.io/x/app:latest",
                "volumes": [
                    {"type": "bind", "source": "/p/web/data", "target": "/data"},
                    {"type": "bind", "source": "/scratch/media", "target": "/media", "read_only": true},
                ],
                "networks": {"net-web": null, "net-internet": {"gw_priority": -1}, "net-rp-web": null},
                "labels": {"traefik.enable": "true", "traefik.docker.network": "net-rp-web"},
                "security_opt": ["no-new-privileges:true"],
                "healthcheck": {"test": ["CMD", "/app", "health"]},
            },
            "db": {"image": "postgres:16", "networks": {"net-web": null},
                   "security_opt": ["no-new-privileges:true"],
                   "healthcheck": {"test": ["CMD-SHELL", "pg_isready"]}},
        },
        "networks": {
            "net-web": {"name": "net-web", "internal": true},
            "net-internet": {"name": "net-internet", "external": true},
            "net-rp-web": {"name": "net-rp-web", "external": true},
        },
    })
}

#[test]
fn a_compliant_project_has_no_findings() {
    assert_eq!(run_all(GOOD, good_render()), []);
}

// ---- rule 1: paths ------------------------------------------------------------

#[test]
fn a_relative_path_is_refused_with_its_line_and_fix() {
    let text = GOOD.replace("${PROJECT_BASE_PATH}/data:/data", "./data:/data");
    let f = run(&text, good_render());
    assert_eq!(
        placed(&f),
        [("standards:paths_relative", Some(5), Some("- ./data:/data"))]
    );
    assert_eq!(f[0].fix, "write it as ${PROJECT_BASE_PATH}/data");
    assert_eq!(f[0].severity, Severity::Error);
    assert_eq!(f[0].service.as_deref(), Some("app"));
    assert_eq!(f[0].file.as_deref(), Some(COMPOSE));
}

#[test]
fn every_path_position_is_checked() {
    let text = "\
include:
  - inc/compose.yml
services:
  app:
    image: x:latest
    build: ./app
    env_file: secrets/app.env
    extends:
      file: base.yml
      service: b
    networks: [net-web]
secrets:
  token:
    file: ./secrets/token
networks:
  net-web: {name: net-web, internal: true}
";
    let render = json!({
        "services": {"app": {"image": "x:latest", "networks": {"net-web": null}}},
        "networks": {"net-web": {"name": "net-web", "internal": true}},
    });
    let f = run(text, render);
    let got: Vec<_> = f.iter().map(|f| (f.line, f.fix.as_str())).collect();
    assert_eq!(
        got,
        [
            (Some(6), "write it as ${PROJECT_BASE_PATH}/app"),
            (Some(7), "write it as /p/web/secrets/app.env"),
            (Some(9), "write it as /p/web/base.yml"),
            (Some(14), "write it as ${PROJECT_BASE_PATH}/secrets/token"),
            (Some(2), "write it as /p/web/inc/compose.yml"),
        ]
    );
    assert!(f.iter().all(|f| f.rule == Rule::PathsRelative));
}

#[test]
fn a_literal_project_path_should_use_the_variable() {
    let text = GOOD.replace("${PROJECT_BASE_PATH}/data:/data", "/p/web/data:/data");
    let f = run(&text, good_render());
    assert_eq!(
        placed(&f),
        [(
            "standards:paths_base_var",
            Some(5),
            Some("- /p/web/data:/data")
        )]
    );
    assert_eq!(f[0].fix, "write it as ${PROJECT_BASE_PATH}/data");
    // A literal env_file is fine; a literal path outside the project too.
    let ok = GOOD.replace(
        "    image: postgres:16 # major pin: a major update changes the data format\n",
        "    image: postgres:16 # major pin: a major update changes the data format\n    env_file: /p/web/secrets/db.env\n",
    );
    assert_eq!(run(&ok, good_render()), []);
}

#[test]
fn the_env_must_set_the_base_path_to_the_project() {
    for (base, unresolved, want) in [
        (
            None,
            None,
            "the project .env does not set PROJECT_BASE_PATH",
        ),
        (
            Some("/p/other"),
            None,
            "the project .env sets PROJECT_BASE_PATH=/p/other, not the project directory",
        ),
        (
            None,
            Some("PROJECT_BASE_PATH unknown: x"),
            "PROJECT_BASE_PATH cannot be read from .env: PROJECT_BASE_PATH unknown: x",
        ),
    ] {
        let mut f = file(COMPOSE, GOOD);
        f.base_path = base.map(str::to_string);
        f.base_path_unresolved = unresolved.map(str::to_string);
        let got = run_with(&cfg(), TARGET, vec![f], good_render(), &[]);
        assert_eq!(got.len(), 1, "{got:#?}");
        assert_eq!(got[0].rule, Rule::BasePathEnv);
        assert_eq!(got[0].message, want);
        assert_eq!(got[0].file.as_deref(), Some("/p/web/.env"));
        assert_eq!(got[0].fix, "set `PROJECT_BASE_PATH=/p/web` in /p/web/.env");
    }
    // A trailing slash is the same directory.
    let mut f = file(COMPOSE, GOOD);
    f.base_path = Some("/p/web/".into());
    assert_eq!(run_with(&cfg(), TARGET, vec![f], good_render(), &[]), []);
}

/// An included file sees the parent's root: `${PROJECT_BASE_PATH}/child/...`
/// passes; its own relative paths resolve against its own directory, and
/// the fix names the parent root.
#[test]
fn an_included_file_is_judged_with_the_parent_root() {
    let parent = "include:\n  - /p/web/child/compose.yml\n";
    let child_ok = "services:\n  c:\n    image: c:latest\n    volumes:\n      - ${PROJECT_BASE_PATH}/child/data:/d\n    networks: [net-web]\n";
    let child_bad = child_ok.replace("${PROJECT_BASE_PATH}/child/data", "./data");
    let render = json!({
        "services": {"c": {"image": "c:latest", "networks": {"net-web": null},
            "volumes": [{"type": "bind", "source": "/p/web/child/data", "target": "/d"}]}},
        "networks": {"net-web": {"name": "net-web", "internal": true}},
    });
    let files = |child: &str| {
        let mut c = file("/p/web/child/compose.yml", child);
        c.included = true;
        vec![file(COMPOSE, parent), c]
    };
    assert_eq!(
        run_with(&cfg(), TARGET, files(child_ok), render.clone(), &[]),
        []
    );
    let f = run_with(&cfg(), TARGET, files(&child_bad), render, &[]);
    assert_eq!(
        placed(&f),
        [("standards:paths_relative", Some(5), Some("- ./data:/d"))]
    );
    assert_eq!(f[0].file.as_deref(), Some("/p/web/child/compose.yml"));
    assert_eq!(f[0].fix, "write it as ${PROJECT_BASE_PATH}/child/data");
}

// ---- rule 2: names ------------------------------------------------------------

#[test]
fn networks_are_named_net_star_and_declared_with_a_name() {
    let text = GOOD.replace(
        "  net-web:\n    name: net-web\n    internal: true\n",
        "  net-web:\n    internal: true\n",
    );
    let mut render = good_render();
    render["networks"]["net-web"]["name"] = json!("web_net-web");
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [
            ("standards:network_name", Some(19), Some("net-web:")),
            ("standards:network_unnamed", Some(19), Some("net-web:")),
        ]
    );
    assert_eq!(
        f[1].fix,
        "add `name: net-web` (or the net-* name it should have)"
    );
}

#[test]
fn no_service_is_left_on_the_default_network() {
    let text = GOOD.replace("    networks: [net-web]\n", "");
    let mut render = good_render();
    render["services"]["db"]["networks"] = json!({"default": null});
    render["networks"]["default"] = json!({"name": "web_default"});
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [("standards:network_default", Some(15), Some("db:"))]
    );
    // A `default` the project declares with a name is not the implicit one.
    let named = text.replace(
        "networks:\n  net-web:\n",
        "networks:\n  default:\n    name: net-web\n    internal: true\n  net-web:\n",
    );
    let mut render = good_render();
    render["services"]["db"]["networks"] = json!({"default": null});
    render["networks"]["default"] = json!({"name": "net-web", "internal": true});
    assert_eq!(run(&named, render), []);
    // network_mode takes the service off every network.
    let mut render = good_render();
    render["services"]["db"] = json!({"image": "postgres:16", "network_mode": "host"});
    assert_eq!(run(GOOD, render), []);
}

// ---- rule 3: internal ---------------------------------------------------------

#[test]
fn an_own_bridge_network_is_internal_unless_it_is_an_owned_egress() {
    let text = GOOD.replace(
        "    name: net-web\n    internal: true\n",
        "    name: net-web\n",
    );
    let mut render = good_render();
    render["networks"]["net-web"] = json!({"name": "net-web"});
    let f = run(&text, render);
    // Not internal, so its attachments now need a gw_priority too (derived).
    assert_eq!(
        placed(&f),
        [
            ("standards:network_internal", Some(19), Some("net-web:")),
            ("standards:gw_priority", Some(8), Some("net-web:")),
            (
                "standards:gw_priority",
                Some(17),
                Some("networks: [net-web]")
            ),
        ]
    );
    // A macvlan is not a bridge.
    let mut render = good_render();
    render["networks"]["net-web"] = json!({"name": "net-web", "driver": "macvlan"});
    assert_eq!(run(&text, render), []);
    // net-vpn, declared by its owner, is not internal.
    let owner = Target {
        node: "charlie",
        project: "media-tools",
        lan_ip: None,
    };
    let text = "services: {}\nnetworks:\n  net-vpn:\n    name: net-vpn # policy routing\n";
    let render = json!({"networks": {"net-vpn": {"name": "net-vpn"}}});
    assert_eq!(
        run_with(
            &cfg(),
            owner,
            vec![file(COMPOSE, text)],
            render.clone(),
            &[]
        ),
        []
    );
    // Anyone else declaring it does not own it.
    let f = run_with(&cfg(), TARGET, vec![file(COMPOSE, text)], render, &[]);
    assert_eq!(
        placed(&f),
        [("standards:egress_owner", Some(3), Some("net-vpn:"))]
    );
}

// ---- rule 4: gw_priority ---------------------------------------------------------

/// The `gw_priority` facts of `f`: (network, expected, source, actual).
fn gw_of(f: &Finding) -> (String, Option<i64>, Option<GwSource>, Option<i64>) {
    let g = f.gw.as_ref().expect("gw detail");
    (g.network.clone(), g.expected, g.source, g.actual)
}

#[test]
fn a_missing_gw_priority_names_the_line_to_add() {
    let text = GOOD.replace(
        "      net-internet:\n        gw_priority: -1\n",
        "      net-internet:\n",
    );
    let mut render = good_render();
    render["services"]["app"]["networks"]["net-internet"] = Value::Null;
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [("standards:gw_priority", Some(9), Some("net-internet:"))]
    );
    assert_eq!(
        gw_of(&f[0]),
        ("net-internet".into(), Some(-1), Some(GwSource::Label), None)
    );
    assert_eq!(f[0].service.as_deref(), Some("app"));
    assert_eq!(
        f[0].message,
        "service app joins net-internet without gw_priority (expected -1, from \
         net-internet's label com.example.gw-priority)"
    );
    assert_eq!(
        f[0].fix,
        "add `gw_priority: -1` under `net-internet:` (line 9), indented as \
         `        gw_priority: -1`"
    );
    assert_eq!(
        f[0].gw.as_ref().unwrap().yaml.as_deref(),
        Some("        gw_priority: -1")
    );
    let v = serde_json::to_value(&f[0]).unwrap();
    assert_eq!(
        (v["kind"].as_str(), v["source"].as_str()),
        (Some("file"), Some("label"))
    );
}

#[test]
fn a_wrong_gw_priority_is_set_on_its_own_line() {
    let text = GOOD.replace("gw_priority: -1", "gw_priority: 0");
    let mut render = good_render();
    render["services"]["app"]["networks"]["net-internet"] = json!({"gw_priority": 0});
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [("standards:gw_priority", Some(10), Some("gw_priority: 0"))]
    );
    assert_eq!(
        gw_of(&f[0]),
        (
            "net-internet".into(),
            Some(-1),
            Some(GwSource::Label),
            Some(0)
        )
    );
    assert_eq!(f[0].fix, "set it under `net-internet:`: `gw_priority: -1`");
    // A label carries the value, whatever it is.
    let mut s = sources(vec![file(COMPOSE, &text)], {
        let mut r = good_render();
        r["services"]["app"]["networks"]["net-internet"] = json!({"gw_priority": 0});
        r
    });
    s.networks[0] = live("net-internet", false, Some("0"));
    assert_eq!(first(check(&cfg(), TARGET, &s, &[])), []);
}

/// The list form cannot carry it: the fix is the map form, every listed
/// network kept and each egress one given its value.
#[test]
fn the_short_list_form_is_converted_to_the_map_form() {
    let list = "services:\n  a:\n    image: a:latest\n    networks: [net-web, net-internet]\nnetworks:\n  net-web: {name: net-web, internal: true}\n  net-internet: {external: true}\n";
    let render = json!({"services": {"a": {"image": "a:latest",
            "networks": {"net-internet": null, "net-web": null}}},
        "networks": {"net-internet": {"name": "net-internet", "external": true},
                     "net-web": {"name": "net-web", "internal": true}}});
    let f = run(list, render);
    assert_eq!(
        placed(&f),
        [(
            "standards:gw_priority",
            Some(4),
            Some("networks: [net-web, net-internet]")
        )]
    );
    assert!(
        f[0].fix
            .starts_with("convert the service's networks to the map form"),
        "{}",
        f[0].fix
    );
    assert_eq!(
        f[0].gw.as_ref().unwrap().yaml.as_deref(),
        Some("    networks:\n      net-internet:\n        gw_priority: -1\n      net-web:\n")
    );
}

/// Internal networks and other drivers are not checked; an unlabelled
/// non-internal bridge expects -1, derived; a bad label is a warning on
/// the network, never a skip.
#[test]
fn which_networks_expect_a_gw_priority() {
    // net-web is internal: nothing to add there (GOOD passes).
    assert_eq!(run(GOOD, good_render()), []);
    let mk = |net: NamedNetwork| {
        let mut s = sources(vec![file(COMPOSE, GOOD)], good_render());
        s.networks[0] = net;
        let mut r = good_render();
        r["services"]["app"]["networks"]["net-internet"] = Value::Null;
        s.render = r;
        first(check(&cfg(), TARGET, &s, &[]))
    };
    let derived = mk(live("net-internet", false, None));
    assert_eq!(derived.len(), 1, "{derived:#?}");
    assert_eq!(
        gw_of(&derived[0]),
        (
            "net-internet".into(),
            Some(-1),
            Some(GwSource::Derived),
            None
        )
    );
    assert!(
        derived[0]
            .message
            .contains("labelling it makes the value explicit"),
        "{}",
        derived[0].message
    );
    assert_eq!(mk(live("net-internet", true, None)), []);
    let mut macvlan = live("net-internet", false, None);
    macvlan.spec.driver = Some("macvlan".into());
    assert_eq!(mk(macvlan), []);
    let bad = mk(live("net-internet", false, Some("low")));
    assert_eq!(bad.len(), 1, "{bad:#?}");
    assert_eq!(bad[0].rule, Rule::GwPriorityLabel);
    assert_eq!(bad[0].severity, Severity::Warning);
    assert_eq!(bad[0].gw.as_ref().unwrap().network, "net-internet");
}

/// A network that does not exist yet is read from its declaration: this
/// project's own `networks:` block, or the owner's (added to the sources
/// by the server, `live: false`).
#[test]
fn a_network_not_live_is_read_from_its_declaration() {
    let text = "services:\n  a:\n    image: a:latest\n    networks:\n      net-out:\nnetworks:\n  net-out:\n    name: net-out\n    labels:\n      com.example.gw-priority: \"5\"\n";
    let render = json!({"services": {"a": {"image": "a:latest", "networks": {"net-out": null}}},
        "networks": {"net-out": {"name": "net-out",
            "labels": {"com.example.gw-priority": "5"}}}});
    let f: Vec<_> = run(text, render)
        .into_iter()
        .filter(|f| f.rule == Rule::GwPriority)
        .collect();
    assert_eq!(
        gw_of(&f[0]),
        ("net-out".into(), Some(5), Some(GwSource::Label), None)
    );
    assert_eq!(
        f[0].gw.as_ref().unwrap().yaml.as_deref(),
        Some("        gw_priority: 5")
    );

    let ext = "services:\n  a:\n    image: a:latest\n    networks:\n      net-vpn:\nnetworks:\n  net-vpn: {external: true}\n";
    let render = json!({"services": {"a": {"image": "a:latest", "networks": {"net-vpn": null}}},
        "networks": {"net-vpn": {"name": "net-vpn", "external": true}}});
    // No facts at all: not judged.
    assert_eq!(run(ext, render.clone()), []);
    let mut s = sources(vec![file(COMPOSE, ext)], render);
    let mut declared = live("net-vpn", false, None);
    declared.live = false;
    s.networks.push(declared);
    let f = first(check(&cfg(), TARGET, &s, &[]));
    assert_eq!(
        gw_of(&f[0]),
        ("net-vpn".into(), Some(-1), Some(GwSource::Derived), None)
    );
}

// ---- rule 5: reverse proxy -----------------------------------------------------

#[test]
fn a_routed_service_names_joins_and_imports_its_rp_network() {
    // No label.
    let text = GOOD.replace("      - traefik.docker.network=net-rp-web\n", "");
    let mut render = good_render();
    render["services"]["app"]["labels"] = json!({"traefik.enable": "true"});
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [(
            "standards:rp_label",
            Some(13),
            Some("- traefik.enable=true")
        )]
    );
    assert_eq!(f[0].fix, "add the label traefik.docker.network=net-rp-web");
    // Labelled but not joined.
    let mut render = good_render();
    render["services"]["app"]["networks"]
        .as_object_mut()
        .unwrap()
        .remove("net-rp-web");
    let f = run(GOOD, render);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, Rule::RpJoin);
    assert_eq!(
        f[0].message,
        "service app is routed over net-rp-web but does not join it"
    );
    // Joined but declared as the project's own.
    let mut render = good_render();
    render["networks"]["net-rp-web"] = json!({"name": "net-rp-web", "internal": true});
    let text = GOOD.replace(
        "  net-rp-web:\n    external: true\n",
        "  net-rp-web:\n    name: net-rp-web\n    internal: true\n",
    );
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [
            ("standards:reserved_network", Some(24), Some("net-rp-web:")),
            ("standards:rp_join", Some(24), Some("net-rp-web:")),
        ]
    );
}

#[test]
fn an_unrouted_service_joins_no_rp_network_and_slugs_are_short() {
    let mut render = good_render();
    render["services"]["db"]["networks"]["net-rp-web"] = Value::Null;
    let text = GOOD.replace(
        "    networks: [net-web]\n",
        "    networks: [net-web, net-rp-web]\n",
    );
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [(
            "standards:rp_unrouted",
            Some(17),
            Some("networks: [net-web, net-rp-web]")
        )]
    );
    // The traefik project's own services join them all.
    let traefik = Target {
        node: "charlie",
        project: "traefik",
        lan_ip: None,
    };
    let t = "services:\n  traefik:\n    image: traefik:3\n    networks: [net-rp-a]\nnetworks:\n  net-rp-a: {name: net-rp-a, internal: true}\n";
    let r = json!({"services": {"traefik": {"image": "traefik:3", "networks": {"net-rp-a": null}}},
                   "networks": {"net-rp-a": {"name": "net-rp-a", "internal": true}}});
    assert_eq!(
        run_with(&cfg(), traefik, vec![file(COMPOSE, t)], r, &[]),
        []
    );
    // A slug of 17 characters.
    let long = "net-rp-abcdefghijklmnopq";
    let t = t.replace("net-rp-a", long);
    let r = json!({"services": {"traefik": {"image": "traefik:3", "networks": {long: null}}},
                   "networks": {long: {"name": long, "internal": true}}});
    let f = run_with(&cfg(), traefik, vec![file(COMPOSE, &t)], r, &[]);
    assert_eq!(
        placed(&f),
        [(
            "standards:rp_slug",
            Some(6),
            Some(&*format!("{long}: {{name: {long}, internal: true}}"))
        )]
    );
}

#[test]
fn nothing_new_joins_net_traefik() {
    let text = "services:\n  a:\n    image: a:latest\n    networks: [net-traefik]\nnetworks:\n  net-traefik: {external: true}\n";
    let render = json!({"services": {"a": {"image": "a:latest", "networks": {"net-traefik": null}}},
                        "networks": {"net-traefik": {"name": "net-traefik", "external": true}}});
    let item = |status| RenderItem {
        service: Some("a".into()),
        item: Item::Network {
            name: "net-traefik".into(),
        },
        elevated: false,
        rule: "network:external".into(),
        status,
    };
    let held = run_with(
        &cfg(),
        TARGET,
        vec![file(COMPOSE, text)],
        render.clone(),
        &[item(ItemStatus::InBaseline)],
    );
    assert_eq!(held, []);
    let new = run_with(
        &cfg(),
        TARGET,
        vec![file(COMPOSE, text)],
        render,
        &[item(ItemStatus::New)],
    );
    assert_eq!(
        placed(&new),
        [(
            "standards:net_traefik",
            Some(4),
            Some("networks: [net-traefik]")
        )]
    );
}

// ---- rule 6: ownership ----------------------------------------------------------

#[test]
fn reserved_networks_are_declared_only_by_their_owner() {
    let text = "services: {}\nnetworks:\n  net-socket-proxy:\n    name: net-socket-proxy\n    internal: true\n  net-internet:\n    name: net-internet\n";
    let render = json!({"networks": {
        "net-socket-proxy": {"name": "net-socket-proxy", "internal": true},
        "net-internet": {"name": "net-internet"},
    }});
    let f = run(text, render.clone());
    let mut got: Vec<_> = placed(&f);
    got.sort();
    assert_eq!(
        got,
        [
            ("standards:egress_owner", Some(6), Some("net-internet:")),
            (
                "standards:reserved_network",
                Some(3),
                Some("net-socket-proxy:")
            ),
        ]
    );
    let traefik = Target {
        node: "charlie",
        project: "traefik",
        lan_ip: None,
    };
    assert_eq!(
        run_with(&cfg(), traefik, vec![file(COMPOSE, text)], render, &[])
            .iter()
            .filter(|f| f.rule != Rule::AddressComment)
            .count(),
        0
    );
}

// ---- rule 7: addressing ---------------------------------------------------------

#[test]
fn pins_are_in_the_pinned_range_and_commented() {
    let text = "\
services:
  a:
    image: a:latest
    networks:
      net-web:
        ipv4_address: 198.51.200.10 # ssh from= on the host
networks:
  net-web:
    name: net-web
    internal: true
    ipam:
      config:
        # host policy routing keys off this
        - subnet: 198.51.200.0/24
";
    let render = json!({
        "services": {"a": {"image": "a:latest", "networks": {"net-web": {"ipv4_address": "198.51.200.10"}}}},
        "networks": {"net-web": {"name": "net-web", "internal": true,
            "ipam": {"config": [{"subnet": "198.51.200.0/24"}]}}},
    });
    assert_eq!(run(text, render), []);
    let bad = text
        .replace(" # ssh from= on the host", "")
        .replace("198.51.200", "172.20.5");
    let render = json!({
        "services": {"a": {"image": "a:latest", "networks": {"net-web": {"ipv4_address": "172.20.5.10"}}}},
        "networks": {"net-web": {"name": "net-web", "internal": true,
            "ipam": {"config": [{"subnet": "172.20.5.0/24"}]}}},
    });
    let f = run(&bad, render);
    assert_eq!(
        placed(&f),
        [
            (
                "standards:address_range",
                Some(14),
                Some("- subnet: 172.20.5.0/24")
            ),
            (
                "standards:address_range",
                Some(6),
                Some("ipv4_address: 172.20.5.10")
            ),
            (
                "standards:address_comment",
                Some(6),
                Some("ipv4_address: 172.20.5.10")
            ),
        ]
    );
    assert_eq!(f[2].severity, Severity::Warning);
    // A macvlan is on the LAN, not the docker pool.
    let render = json!({
        "networks": {"net-iot": {"name": "net-iot", "driver": "macvlan",
            "ipam": {"config": [{"subnet": "198.18.30.0/24"}]}}},
    });
    let t = "networks:\n  net-iot:\n    name: net-iot\n    driver: macvlan\n    ipam:\n      config:\n        - subnet: 198.18.30.0/24\n";
    assert_eq!(run(t, render), []);
}

// ---- rule 8: docker socket ------------------------------------------------------

fn proxy_render(image: &str, hardened: bool) -> Value {
    let mut svc = json!({
        "image": image,
        "networks": {"net-web": null},
        "volumes": [{"type": "bind", "source": "/var/run/docker.sock",
                     "target": "/var/run/docker.sock", "read_only": hardened}],
    });
    if hardened {
        svc["read_only"] = json!(true);
        svc["cap_drop"] = json!(["ALL"]);
        svc["user"] = json!("65534:999");
        svc["command"] = json!(["-allowfrom=traefik", "-allowGET=/version"]);
    }
    json!({"services": {"proxy": svc},
           "networks": {"net-web": {"name": "net-web", "internal": true}}})
}

const PROXY: &str = "\
services:
  proxy:
    image: wollomatic/socket-proxy:1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    networks: [net-web]
networks:
  net-web: {name: net-web, internal: true}
";

/// Every service that mounts the socket is held to the proxy hardening,
/// whatever its image: no image list decides who may mount it.
#[test]
fn every_socket_mount_is_a_hardened_proxy() {
    for image in [
        "wollomatic/socket-proxy:1",
        "portainer/agent:latest",
        "someone/socket-proxy",
    ] {
        assert_eq!(run(PROXY, proxy_render(image, true)), [], "{image}");
    }
    let f = run(PROXY, proxy_render("portainer/agent:latest", false));
    assert!(f.iter().all(|f| f.rule == Rule::SocketProxy), "{f:?}");
    assert_eq!(f.len(), 5);
    let f = run(PROXY, proxy_render("wollomatic/socket-proxy:1", false));
    let what: Vec<&str> = f.iter().map(|f| f.message.as_str()).collect();
    assert_eq!(
        what,
        [
            "socket proxy proxy lacks the socket mounted `:ro`",
            "socket proxy proxy lacks `read_only: true`",
            "socket proxy proxy lacks `cap_drop: [ALL]`",
            "socket proxy proxy lacks a non-root `user`",
            "socket proxy proxy lacks an `-allowfrom` argument",
        ]
    );
    assert!(f.iter().all(|f| f.rule == Rule::SocketProxy));
}

// ---- rule 9: images -------------------------------------------------------------

#[test]
fn digests_are_errors_and_pins_need_a_reason() {
    // A digest is refused, commented or not.
    let mut render = good_render();
    render["services"]["db"]["image"] = json!("postgres@sha256:abc");
    let text = GOOD.replace("postgres:16", "postgres@sha256:abc");
    let f = run_all(&text, render);
    assert_eq!(
        placed(&f),
        [(
            "standards:image_digest",
            Some(16),
            Some("image: postgres@sha256:abc # major pin: a major update changes the data format")
        )]
    );
    // Any tag but latest needs its reason on the image line: a major, a
    // version, a build.
    for tag in ["16", "16.4", "16.4-bookworm-20260101"] {
        let mut render = good_render();
        render["services"]["db"]["image"] = json!(format!("postgres:{tag}"));
        let text = GOOD.replace(
            "    image: postgres:16 # major pin: a major update changes the data format\n",
            &format!("    image: postgres:{tag}\n"),
        );
        let f = run_all(&text, render);
        assert_eq!(
            placed(&f),
            [(
                "standards:image_pin",
                Some(16),
                Some(&*format!("image: postgres:{tag}"))
            )],
            "{tag}"
        );
        assert_eq!(f[0].severity, Severity::Error);
    }
    // latest, and no tag, need none.
    for image in ["postgres:latest", "postgres"] {
        let mut render = good_render();
        render["services"]["db"]["image"] = json!(image);
        let text = GOOD.replace(
            "    image: postgres:16 # major pin: a major update changes the data format\n",
            &format!("    image: {image}\n"),
        );
        assert_eq!(run_all(&text, render), [], "{image}");
    }
}

// ---- second round: ports, privileges, capabilities, healthcheck --------------------

/// A one-service project: `extra` raw lines under the service (indented
/// four spaces), and `svc` the rendered service, merged over a compliant
/// one.
fn one(extra: &str, svc: Value) -> (String, Value) {
    let text = format!(
        "services:\n  app:\n    image: app:latest\n    networks: [net-web]\n{extra}networks:\n  net-web: {{name: net-web, internal: true}}\n"
    );
    let mut s = json!({"image": "app:latest", "networks": {"net-web": null},
        "security_opt": ["no-new-privileges:true"],
        "healthcheck": {"test": ["CMD", "true"]}});
    for (k, v) in svc.as_object().unwrap() {
        if v.is_null() {
            s.as_object_mut().unwrap().remove(k);
        } else {
            s[k] = v.clone();
        }
    }
    let render = json!({"services": {"app": s},
        "networks": {"net-web": {"name": "net-web", "internal": true}}});
    (text, render)
}

fn lan() -> Target<'static> {
    Target {
        lan_ip: Some("198.18.1.20".parse().unwrap()),
        ..TARGET
    }
}

fn on_lan(text: &str, render: Value) -> Vec<Finding> {
    check(
        &cfg(),
        lan(),
        &sources(vec![file(COMPOSE, text)], render),
        &[],
    )
}

#[test]
fn published_ports_name_an_interface() {
    let ports =
        |raw: &str, rendered: Value| one(&format!("    ports:\n{raw}"), json!({"ports": rendered}));
    // On the LAN address, literal or from .env, or loopback: fine.
    for (raw, host_ip) in [
        ("      - 198.18.1.20:8080:80\n", "198.18.1.20"),
        ("      - ${LAN_IP}:8080:80\n", "198.18.1.20"),
        ("      - 127.0.0.1:8080:80\n", "127.0.0.1"),
        (
            "      - target: 80\n        published: 8080\n        host_ip: 198.18.1.20\n",
            "198.18.1.20",
        ),
    ] {
        let (t, r) = ports(
            raw,
            json!([{"target": 80, "published": "8080", "host_ip": host_ip}]),
        );
        assert_eq!(on_lan(&t, r), [], "{raw}");
    }
    // Every interface, short and long syntax.
    let (t, r) = ports(
        "      - 8080:80\n",
        json!([{"target": 80, "published": "8080"}]),
    );
    let f = on_lan(&t, r);
    assert_eq!(
        placed(&f),
        [("standards:port_bind", Some(6), Some("- 8080:80"))]
    );
    assert_eq!(
        f[0].fix,
        "bind it to the node's LAN address (`- \"198.18.1.20:8080:80\"`, or `${LAN_IP}` from \
         .env), or say on the line why it listens everywhere"
    );
    let (t, r) = ports(
        "      - target: 80\n        published: 8080\n",
        json!([{"target": 80, "published": "8080"}]),
    );
    assert_eq!(placed(&on_lan(&t, r))[0].0, "standards:port_bind");
    let (t, r) = ports(
        "      - 0.0.0.0:8080:80\n",
        json!([{"target": 80, "published": "8080", "host_ip": "0.0.0.0"}]),
    );
    assert_eq!(placed(&on_lan(&t, r))[0].0, "standards:port_bind");
    // Commented: the owner says why.
    let (t, r) = ports(
        "      - 443:443 # the public edge: every interface\n",
        json!([{"target": 443, "published": "443"}]),
    );
    assert_eq!(on_lan(&t, r), []);
    // Another address without a comment is a warning.
    let (t, r) = ports(
        "      - 10.0.0.5:8080:80\n",
        json!([{"target": 80, "published": "8080", "host_ip": "10.0.0.5"}]),
    );
    let f = on_lan(&t, r);
    assert_eq!(
        placed(&f),
        [(
            "standards:port_bind_address",
            Some(6),
            Some("- 10.0.0.5:8080:80")
        )]
    );
    assert_eq!(f[0].severity, Severity::Warning);
    // Without a lan_ip in the inventory the address is not compared.
    let (t, r) = ports(
        "      - 10.0.0.5:8080:80\n",
        json!([{"target": 80, "published": "8080", "host_ip": "10.0.0.5"}]),
    );
    assert_eq!(run_all(&t, r), []);
}

#[test]
fn no_new_privileges_is_explicit() {
    let (t, r) = one("", json!({"security_opt": null}));
    let f = run_all(&t, r);
    assert_eq!(
        placed(&f),
        [("standards:no_new_privileges", Some(2), Some("app:"))]
    );
    assert_eq!(
        f[0].fix,
        "add `security_opt: [no-new-privileges:true]` (or `:false` with a comment saying why)"
    );
    let (t, r) = one(
        "    security_opt:\n      - no-new-privileges:false\n",
        json!({"security_opt": ["no-new-privileges:false"]}),
    );
    assert_eq!(
        placed(&run_all(&t, r)),
        [(
            "standards:no_new_privileges",
            Some(6),
            Some("- no-new-privileges:false")
        )]
    );
    let (t, r) = one(
        "    security_opt:\n      - no-new-privileges:false # an interactive box: sudo\n",
        json!({"security_opt": ["no-new-privileges:false"]}),
    );
    assert_eq!(run_all(&t, r), []);
    let (t, r) = one("", json!({"security_opt": ["no-new-privileges"]}));
    assert_eq!(run_all(&t, r), []);
}

#[test]
fn cap_add_needs_a_reason_and_names_the_dangerous_ones() {
    let (t, r) = one(
        "    cap_add:\n      - NET_RAW\n      - NET_ADMIN # wireguard\n",
        json!({"cap_add": ["NET_RAW", "NET_ADMIN"]}),
    );
    let f = run_all(&t, r);
    assert_eq!(
        placed(&f),
        [
            ("standards:cap_add_reason", Some(6), Some("- NET_RAW")),
            (
                "standards:cap_add_dangerous",
                Some(7),
                Some("- NET_ADMIN # wireguard")
            ),
        ]
    );
    assert_eq!(f[1].severity, Severity::Warning);
    let (t, r) = one("    privileged: true\n", json!({"privileged": true}));
    let f = run_all(&t, r);
    assert_eq!(
        placed(&f),
        [("standards:privileged", Some(5), Some("privileged: true"))]
    );
    assert!(
        !f[0].refuses_tenant(),
        "the compose check refuses it, not this"
    );
}

#[test]
fn a_healthcheck_is_present_or_disabled_with_a_reason() {
    let (t, r) = one("", json!({"healthcheck": null}));
    let f = run_all(&t, r);
    assert_eq!(
        placed(&f),
        [("standards:healthcheck", Some(2), Some("app:"))]
    );
    assert_eq!(f[0].severity, Severity::Error);
    assert_eq!(f[0].suggestion, None);
    // The image's own HEALTHCHECK is the suggestion, never a pass.
    let (t, r) = one("", json!({"healthcheck": null}));
    let mut s = sources(vec![file(COMPOSE, &t)], r);
    s.image_healthchecks.insert(
        "app:latest".into(),
        hlctrl_priv::proto::docker_ops::ImageHealthcheck {
            test: vec!["CMD-SHELL".into(), "curl -f http://localhost/".into()],
            interval: 30_000_000_000,
            retries: 3,
            ..Default::default()
        },
    );
    let f = check(&cfg(), TARGET, &s, &[]);
    assert_eq!(
        f[0].suggestion.as_deref(),
        Some(
            "    healthcheck:\n      test: [\"CMD-SHELL\",\"curl -f http://localhost/\"]\n      interval: 30s\n      retries: 3\n"
        )
    );
    // Disabled: without a comment, refused; with one, warned (below).
    let (t, r) = one(
        "    healthcheck:\n      disable: true\n",
        json!({"healthcheck": {"disable": true}}),
    );
    assert_eq!(
        placed(&run_all(&t, r)),
        [("standards:healthcheck", Some(6), Some("disable: true"))]
    );
    let (t, r) = one(
        "    healthcheck:\n      disable: true # throwaway test endpoint\n",
        json!({"healthcheck": {"disable": true}}),
    );
    let f = run_all(&t, r);
    assert_eq!(
        placed(&f),
        [(
            "standards:healthcheck_disabled",
            Some(6),
            Some("disable: true # throwaway test endpoint")
        )]
    );
    assert_eq!(f[0].severity, Severity::Warning);
    assert!(!f[0].refuses_tenant());
}

/// `ImageTools` of an image with the given tools.
fn tools(
    shell: bool,
    curl: bool,
    wget: bool,
    busybox: bool,
) -> hlctrl_priv::proto::docker_ops::ImageTools {
    hlctrl_priv::proto::docker_ops::ImageTools {
        shell,
        curl,
        wget,
        busybox,
    }
}

/// An opt-out (and a missing check) suggests a real check from what the
/// image's files hold: curl, wget, a shell's listen check; nothing for a
/// scratch-like image (no probe mount: it breaks on the zfs graph driver)
/// or when the files are not known.
#[test]
fn a_real_check_is_suggested_from_the_images_files() {
    let commented = |t: Option<hlctrl_priv::proto::docker_ops::ImageTools>| {
        let (text, r) = one(
            "    healthcheck:\n      disable: true # the image has no shell\n",
            json!({"healthcheck": {"disable": true}}),
        );
        let mut s = sources(vec![file(COMPOSE, &text)], r);
        if let Some(t) = t {
            s.image_tools.insert("app:latest".into(), t);
        }
        let f = check(&cfg(), TARGET, &s, &[]);
        assert_eq!(f[0].rule, Rule::HealthcheckDisabled);
        f[0].suggestion.clone()
    };
    assert_eq!(
        commented(Some(tools(true, true, false, false))).as_deref(),
        Some(
            "    healthcheck:\n      test: [\"CMD\", \"curl\", \"-fsS\", \"http://127.0.0.1:<port>/<path>\"]\n"
        )
    );
    assert!(
        commented(Some(tools(true, false, true, false)))
            .unwrap()
            .contains(r#"["CMD", "wget", "-q", "-O", "/dev/null""#)
    );
    assert!(
        commented(Some(tools(true, false, false, true)))
            .unwrap()
            .contains(r#"["CMD", "busybox", "wget""#)
    );
    assert!(
        commented(Some(tools(true, false, false, false)))
            .unwrap()
            .contains("/proc/net/tcp")
    );
    // A scratch-like image gets no suggestion: a `type: image` probe mount
    // breaks after a dockerd restart on the zfs graph driver.
    assert_eq!(
        commented(Some(tools(false, false, false, false))),
        None,
        "scratch image: no probe mount suggested"
    );
    assert_eq!(commented(None), None, "unknown files: no guess");
    // A missing check gets the same suggestions when the image has no
    // HEALTHCHECK of its own; a scratch-like one gets none, and its fix
    // points at the app's own health subcommand.
    let (text, r) = one("", json!({"healthcheck": null}));
    let mut s = sources(vec![file(COMPOSE, &text)], r);
    s.image_tools
        .insert("app:latest".into(), tools(false, false, false, false));
    let f = check(&cfg(), TARGET, &s, &[]);
    assert_eq!(f[0].rule, Rule::Healthcheck);
    assert_eq!(f[0].suggestion, None);
    assert!(f[0].fix.contains("health subcommand"), "{}", f[0].fix);
    assert!(f[0].fix.contains("zfs graph driver"), "{}", f[0].fix);
}

/// The image-mount probe passes every standard; its source is pinned
/// like an image, so the pin needs its comment.
#[test]
fn the_image_mount_probe_passes_and_its_source_is_a_pinned_image() {
    let probe = concat!(
        "    volumes:\n",
        "      - type: image\n",
        "        source: busybox:musl   # single static binary; runs in a scratch image\n",
        "        target: /probe\n",
        "        read_only: true\n",
        "        image:\n",
        "          subpath: bin\n",
        "    healthcheck:\n",
        "      test: [CMD, /probe/busybox, wget, -q, -O, /dev/null, \"http://127.0.0.1:6167/_matrix/client/versions\"]\n",
    );
    let svc = |source: &str| {
        json!({
            "volumes": [{"type": "image", "source": source, "target": "/probe",
                         "read_only": true, "image": {"subpath": "bin"}}],
            "healthcheck": {"test": ["CMD", "/probe/busybox", "wget", "-q", "-O", "/dev/null",
                                     "http://127.0.0.1:6167/_matrix/client/versions"]},
        })
    };
    let (t, r) = one(probe, svc("busybox:musl"));
    assert_eq!(run_all(&t, r), []);
    let bare = probe.replace("   # single static binary; runs in a scratch image", "");
    let (t, r) = one(&bare, svc("busybox:musl"));
    assert_eq!(
        placed(&run_all(&t, r)),
        [("standards:image_pin", Some(7), Some("source: busybox:musl"))]
    );
    let (t, r) = one(
        &probe.replace("busybox:musl", "busybox@sha256:ab"),
        svc("busybox@sha256:ab"),
    );
    assert_eq!(placed(&run_all(&t, r))[0].0, "standards:image_digest");
}

/// What an anchor or a merge key brings in is placed, and its comment read,
/// where the anchor is written.
#[test]
fn anchors_and_merges_carry_their_comments() {
    let text = "\
x-hardened: &hardened
  security_opt:
    - no-new-privileges:false # an interactive box
  cap_add:
    - NET_RAW # ping
x-hc: &hc
  test: [CMD, \"true\"]
services:
  app:
    <<: *hardened
    image: app:latest
    healthcheck: *hc
    networks: [net-web]
networks:
  net-web: {name: net-web, internal: true}
";
    let render = json!({"services": {"app": {"image": "app:latest", "networks": {"net-web": null},
        "security_opt": ["no-new-privileges:false"], "cap_add": ["NET_RAW"],
        "healthcheck": {"test": ["CMD", "true"]}}},
        "networks": {"net-web": {"name": "net-web", "internal": true}}});
    assert_eq!(run_all(text, render.clone()), []);
    let bare = text
        .replace(" # an interactive box", "")
        .replace(" # ping", "");
    let f = run_all(&bare, render);
    assert_eq!(
        placed(&f),
        [
            (
                "standards:no_new_privileges",
                Some(3),
                Some("- no-new-privileges:false")
            ),
            ("standards:cap_add_reason", Some(5), Some("- NET_RAW")),
        ]
    );
}

/// The second round's errors refuse a tenant and warn the admin; its
/// warnings refuse no one.
#[test]
fn second_round_verdicts_per_role() {
    let c = cfg();
    let verdict = |svc: Value, kind| {
        let (t, r) = one("", svc);
        let check_ = RenderCheck {
            standards: Some(sources(vec![file(COMPOSE, &t)], r)),
            ..RenderCheck::default()
        };
        judge(Some(&c), kind, TARGET, &check_)
    };
    for (svc, rule) in [
        (json!({"healthcheck": null}), "standards:healthcheck"),
        (json!({"security_opt": null}), "standards:no_new_privileges"),
        (
            json!({"ports": [{"target": 80, "published": "80"}]}),
            "standards:port_bind",
        ),
    ] {
        let err = verdict(svc.clone(), CallerKind::Tenant).unwrap_err();
        let HlError::Denied { data, .. } = &err else {
            panic!("{err:?}")
        };
        assert_eq!(data["findings"][0]["rule"], rule);
        assert_eq!(crate::hints::hints_for(&err)[0].rule, rule);
        let admin = verdict(svc, CallerKind::Admin).unwrap().unwrap();
        assert_eq!(admin.findings[0].rule.id(), rule);
    }
    let r = verdict(json!({"cap_add": ["SYS_PTRACE"]}), CallerKind::Admin)
        .unwrap()
        .unwrap();
    // Uncommented (its reason) and dangerous (a warning): only the reason refuses.
    assert_eq!(r.findings.iter().filter(|f| f.refuses_tenant()).count(), 1);
}

/// A bare relative `include:` path is the same violation as `./`.
#[test]
fn a_bare_relative_include_is_relative() {
    let text = "include:\n  - llama-cpp/docker-compose.yml\nservices: {}\n";
    let f = run_all(text, json!({"services": {}}));
    assert_eq!(
        placed(&f),
        [(
            "standards:paths_relative",
            Some(2),
            Some("- llama-cpp/docker-compose.yml")
        )]
    );
    assert_eq!(f[0].fix, "write it as /p/web/llama-cpp/docker-compose.yml");
}

// ---- exceptions and the verdict per role -----------------------------------------

#[test]
fn an_exception_reports_the_finding_as_excepted() {
    let mut c = cfg();
    c.exceptions.push(Exception {
        node: Some("charlie".into()),
        project: "web".into(),
        service: Some("db".into()),
        rules: [Rule::ImageDigest].into(),
        reason: "pinned until the upgrade".into(),
    });
    let mut render = good_render();
    render["services"]["db"]["image"] = json!("postgres@sha256:abc");
    let f = run_with(&c, TARGET, vec![file(COMPOSE, GOOD)], render.clone(), &[]);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].excepted.as_deref(), Some("pinned until the upgrade"));
    assert!(!f[0].refuses_tenant());
    // Another node is not covered.
    let other = Target {
        node: "alpha",
        project: "web",
        lan_ip: None,
    };
    let f = run_with(&c, other, vec![file(COMPOSE, GOOD)], render, &[]);
    assert_eq!(f[0].excepted, None);
}

fn render_check(render: Value) -> RenderCheck {
    RenderCheck {
        standards: Some(sources(vec![file(COMPOSE, GOOD)], render)),
        ..RenderCheck::default()
    }
}

#[test]
fn a_tenant_is_refused_and_the_admin_warned() {
    let mut render = good_render();
    render["services"]["db"]["image"] = json!("postgres@sha256:abc");
    let check_ = render_check(render);
    let c = cfg();
    let admin = judge(Some(&c), CallerKind::Admin, TARGET, &check_)
        .unwrap()
        .unwrap();
    assert!(admin.checked);
    assert_eq!(admin.findings.len(), 1);
    assert_eq!(
        admin.summary,
        "compose standards: 1 finding(s): 1 error(s) a tenant would be refused for, 0 warning(s), 0 excepted"
    );
    let err = judge(Some(&c), CallerKind::Tenant, TARGET, &check_).unwrap_err();
    let HlError::Denied { data, message } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(data["rule"], "standards");
    assert_eq!(data["findings"][0]["rule"], "standards:image_digest");
    assert_eq!(data["findings"][0]["line"], 16);
    assert!(message.contains("standards:image_digest"), "{message}");
    assert_eq!(refusal_rules(data), [Rule::ImageDigest]);
    // The hints name the rule's fix.
    let hints = crate::hints::hints_for(&err);
    assert_eq!(hints[0].rule, "standards:image_digest");
    assert_eq!(hints[0].usage_section, "standards");
    // A warning alone does not refuse a tenant.
    let mut render = good_render();
    render["services"]["db"]["privileged"] = json!(true);
    let tenant = judge(Some(&c), CallerKind::Tenant, TARGET, &render_check(render))
        .unwrap()
        .unwrap();
    assert_eq!(tenant.findings[0].rule, Rule::Privileged);
    assert_eq!(tenant.findings[0].severity, Severity::Warning);
}

/// A missing gw_priority refuses a tenant and warns the admin.
#[test]
fn a_missing_gw_priority_refuses_a_tenant_and_warns_the_admin() {
    let text = GOOD.replace(
        "      net-internet:\n        gw_priority: -1\n",
        "      net-internet:\n",
    );
    let mut render = good_render();
    render["services"]["app"]["networks"]["net-internet"] = Value::Null;
    let check_ = RenderCheck {
        standards: Some(sources(vec![file(COMPOSE, &text)], render)),
        ..RenderCheck::default()
    };
    let c = cfg();
    let err = judge(Some(&c), CallerKind::Tenant, TARGET, &check_).unwrap_err();
    let HlError::Denied { data, .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(data["findings"][0]["rule"], "standards:gw_priority");
    assert_eq!(data["findings"][0]["expected"], -1);
    assert_eq!(data["findings"][0]["yaml"], "        gw_priority: -1");
    assert_eq!(
        crate::hints::hints_for(&err)[0].rule,
        "standards:gw_priority"
    );
    let admin = judge(Some(&c), CallerKind::Admin, TARGET, &check_)
        .unwrap()
        .unwrap();
    assert_eq!(admin.findings[0].rule, Rule::GwPriority);
}

#[test]
fn checks_off_or_a_helper_without_sources() {
    let mut c = cfg();
    let check_ = render_check(good_render());
    assert_eq!(
        judge(None, CallerKind::Tenant, TARGET, &check_).unwrap(),
        None
    );
    c.enabled = false;
    assert_eq!(
        judge(Some(&c), CallerKind::Tenant, TARGET, &check_).unwrap(),
        None
    );
    c.enabled = true;
    let old = RenderCheck::default();
    let r = judge(Some(&c), CallerKind::Tenant, TARGET, &old)
        .unwrap()
        .unwrap();
    assert!(!r.checked);
    assert!(r.summary.contains("not checked"));
}

#[test]
fn every_rule_has_a_hint() {
    for r in Rule::ALL {
        let h = crate::hints::standards_hint(*r);
        assert_eq!(h.usage_section, "standards");
        assert!(!h.text.is_empty());
        assert_eq!(Rule::parse(r.id()), Some(*r));
    }
}
