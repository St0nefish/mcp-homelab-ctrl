//! Golden tests: per rule, a compose project that passes and one that fails
//! with the exact finding; an included file judged with the parent's root;
//! an exception; and the verdict per role.

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{ItemStatus, RenderItem, StandardsFile, StandardsSources};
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
  socket_proxy_images: [wollomatic/socket-proxy]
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

fn sources(files: Vec<StandardsFile>, render: Value) -> StandardsSources {
    StandardsSources {
        project_dir: DIR.into(),
        files,
        render,
        omitted: Vec::new(),
    }
}

const TARGET: Target<'static> = Target {
    node: "charlie",
    project: "web",
};

fn run_with(
    cfg: &StandardsConfig,
    target: Target<'_>,
    files: Vec<StandardsFile>,
    render: Value,
    items: &[RenderItem],
) -> Vec<Finding> {
    check(cfg, target, &sources(files, render), items)
}

fn run(text: &str, render: Value) -> Vec<Finding> {
    run_with(&cfg(), TARGET, vec![file(COMPOSE, text)], render, &[])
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
    image: postgres:16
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
            },
            "db": {"image": "postgres:16", "networks": {"net-web": null}},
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
    assert_eq!(run(GOOD, good_render()), []);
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
        "    image: postgres:16\n",
        "    image: postgres:16\n    env_file: /p/web/secrets/db.env\n",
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
    assert_eq!(
        placed(&f),
        [("standards:network_internal", Some(19), Some("net-web:"))]
    );
    // A macvlan is not a bridge.
    let mut render = good_render();
    render["networks"]["net-web"] = json!({"name": "net-web", "driver": "macvlan"});
    assert_eq!(run(&text, render), []);
    // net-vpn, declared by its owner, is not internal.
    let owner = Target {
        node: "charlie",
        project: "media-tools",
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

// ---- rule 4: egress -----------------------------------------------------------

#[test]
fn an_egress_attachment_has_gw_priority_minus_one() {
    let text = GOOD.replace(
        "      net-internet:\n        gw_priority: -1\n",
        "      net-internet:\n",
    );
    let mut render = good_render();
    render["services"]["app"]["networks"]["net-internet"] = Value::Null;
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [("standards:egress_attach", Some(9), Some("net-internet:"))]
    );
    assert_eq!(
        f[0].fix,
        "attach in mapping form: `net-internet: {gw_priority: -1}`"
    );
    // The list form cannot carry it.
    let list = "services:\n  a:\n    image: a:latest\n    networks: [net-internet]\nnetworks:\n  net-internet: {external: true}\n";
    let render = json!({"services": {"a": {"image": "a:latest", "networks": {"net-internet": null}}},
                        "networks": {"net-internet": {"name": "net-internet", "external": true}}});
    let f = run(list, render);
    assert_eq!(
        placed(&f),
        [(
            "standards:egress_attach",
            Some(4),
            Some("networks: [net-internet]")
        )]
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

#[test]
fn only_a_hardened_vetted_proxy_mounts_the_socket() {
    assert_eq!(
        run(PROXY, proxy_render("wollomatic/socket-proxy:1", true)),
        []
    );
    let f = run(PROXY, proxy_render("portainer/agent:latest", true));
    assert_eq!(
        placed(&f),
        [("standards:socket_mount", Some(4), Some("volumes:"))]
    );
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
fn digests_are_errors_and_full_versions_warnings() {
    let mut render = good_render();
    render["services"]["db"]["image"] = json!("postgres:16.4");
    let text = GOOD.replace("postgres:16", "postgres:16.4");
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [(
            "standards:image_version_pin",
            Some(16),
            Some("image: postgres:16.4")
        )]
    );
    assert_eq!(f[0].severity, Severity::Warning);
    assert_eq!(
        f[0].fix,
        "use postgres:latest, or the major pin postgres:16 where a major update can break it"
    );
    let mut render = good_render();
    render["services"]["db"]["image"] = json!("postgres@sha256:abc");
    let text = GOOD.replace("postgres:16", "postgres@sha256:abc");
    let f = run(&text, render);
    assert_eq!(
        placed(&f),
        [(
            "standards:image_digest",
            Some(16),
            Some("image: postgres@sha256:abc")
        )]
    );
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
    render["services"]["db"]["image"] = json!("postgres:16.4");
    let tenant = judge(Some(&c), CallerKind::Tenant, TARGET, &render_check(render))
        .unwrap()
        .unwrap();
    assert_eq!(tenant.findings[0].severity, Severity::Warning);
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
