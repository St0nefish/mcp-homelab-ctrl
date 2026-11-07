//! Helper VM suite, adversarial cases (§14.4 of
//! `docs/decisions/node-privileged-helper.md`).
//!
//! Each case is refused with its typed error, and the guest is then checked
//! (as root, outside the helper) to show nothing was touched. Cases the typed
//! client cannot express — a `..` component, an oversized line, an unknown
//! method — go over a raw connection through the same relay.
//!
//! Every test is `#[ignore]` + `#[serial]`. Run via:
//!   cargo test -p hlctrl-core --test integration helper_ -- --ignored --test-threads=1

use hlctrl_core::priv_client::StreamBuffers;
use hlctrl_core::priv_client::proto::HELPER_SOCKET_PATH;
use hlctrl_core::priv_client::proto::docker_ops::{
    ComposeConfig, ComposeLocate, ComposeRun, DockerPs, HostPathKind,
};
use hlctrl_core::priv_client::proto::frame::limits;
use hlctrl_core::priv_client::proto::fs_ops::{
    FileAttrs, FileRemove, FileRename, PathStat, SecretCopy, SecretSet,
};
use hlctrl_core::priv_client::proto::method::Method;
use hlctrl_core::priv_client::proto::version::skew;
use serde_json::{Value, json};
use serial_test::serial;

use crate::common::helper::{
    self, expect_denied, expect_kind, guest_exists, guest_root_ok, guest_sha256, guest_stat,
    raw_error_kind, raw_exchange,
};
use crate::common::vm::vm_node;
use crate::helper_util::{
    GuestContainer, call, call_with_input, content_decl, exec, oneshot, params_for, read_file,
    request_line, sha256_hex, stream_data_line, stream_end_line, unique, write_file,
};

/// `secret.copy` and `secret.generate` cannot be turned into a read or a
/// write outside `secrets/`: a traversing name is `schema`, mixed shapes are
/// `schema`, an existing destination is kept without `replace`, and no
/// error carries the source's value.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_secret_copy_and_generate_stay_in_secrets() {
    let client = helper::client();
    let compose = guest_sha256("/testpool/hl/apps/web/compose.yaml");
    // A name the client's own types refuse goes over a raw connection.
    for (method, p, what) in [
        (
            "secret.copy",
            json!({"from": {"project": "db", "name": "../compose.yaml"},
                   "to": {"project": "web", "name": "leak"}}),
            "a traversing source",
        ),
        (
            "secret.copy",
            json!({"from": {"project": "db", "name": "x"},
                   "to": {"project": "web", "name": "../compose.yaml"}}),
            "a traversing destination",
        ),
        (
            "secret.generate",
            json!({"project": "web", "name": "../compose.yaml"}),
            "a traversing generate",
        ),
    ] {
        let lines = raw_exchange(&request_line(1, method, p.clone())).await;
        let e = only_error(&lines);
        assert_eq!(raw_error_kind(e), Some("schema"), "{what} {p}: {e}");
        assert!(!e.to_string().contains("existing-secret-value"), "{e}");
    }
    // Mixed shapes are the helper's own refusal.
    let e = call::<SecretCopy>(
        &client,
        json!({"from": {"project": "db", "name": "x"},
               "to": {"project": "web", "name": "a.env", "key": "K"}}),
    )
    .await
    .expect_err("a whole file into a key");
    expect_kind(&e, "schema");
    assert!(!format!("{e:?}").contains("existing-secret-value"), "{e:?}");
    assert_eq!(guest_sha256("/testpool/hl/apps/web/compose.yaml"), compose);
    assert!(!guest_exists("/testpool/hl/apps/web/secrets/leak"));

    // An existing destination is kept unless `replace` is passed.
    let before = guest_sha256("/testpool/hl/apps/db/secrets/x.key");
    let e = call::<SecretCopy>(
        &client,
        json!({"from": {"project": "db", "name": "x"},
               "to": {"project": "db", "name": "x.key"}}),
    )
    .await
    .expect_err("an existing destination");
    let d = expect_kind(&e, "conflict");
    assert_eq!(d.get("reason").and_then(Value::as_str), Some("exists"));
    assert!(!format!("{e:?}").contains("existing-secret-value"), "{e:?}");
    assert_eq!(guest_sha256("/testpool/hl/apps/db/secrets/x.key"), before);
}

/// The guest state the escapes aim at, captured before and compared after.
fn outside_state() -> String {
    guest_root_ok(
        "ls -la /srv/hlctrl-outside; sha256sum /srv/hlctrl-outside/target /etc/shadow \
         /etc/passwd /etc/hlctrl/policy.yaml; stat -c '%u %g %a %h %n' /etc/shadow \
         /etc/hlctrl/policy.yaml /etc/hlctrl",
    )
}

/// The one error response of a raw exchange.
#[track_caller]
fn only_error(lines: &[Value]) -> &Value {
    let errors: Vec<&Value> = lines.iter().filter(|l| l.get("error").is_some()).collect();
    assert_eq!(errors.len(), 1, "exactly one error response: {lines:?}");
    errors[0]
}

/// A `..` component never reaches the resolver: `schema`, for a read and a
/// write, and for a path aimed at the policy file.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_dotdot() {
    let before = outside_state();
    for (method, p) in [
        (
            "path.stat",
            json!({"path": {"root": "files", "rel": "../../../../etc/shadow"}}),
        ),
        (
            "file.read",
            json!({"path": {"root": "files", "rel": "owned/../../../../etc/hlctrl/policy.yaml"},
                   "max_bytes": 1024}),
        ),
        (
            "dir.create",
            json!({"path": {"root": "files", "rel": "../../../srv/hlctrl-outside/new"}}),
        ),
    ] {
        let lines = raw_exchange(&request_line(1, method, p.clone())).await;
        let e = only_error(&lines);
        assert_eq!(raw_error_kind(e), Some("schema"), "{method} {p}: {e}");
    }
    assert_eq!(outside_state(), before);
    assert!(!guest_exists("/srv/hlctrl-outside/new"));
}

/// A symlink in the middle of a path, as the final component, and one
/// pointing at `/etc` are refused (`denied`, rule `symlink`) for reads and
/// writes; nothing outside the root changes (§6.2).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_symlink_escapes() {
    let client = helper::client();
    let before = outside_state();

    let e = read_file(&client, "files", "mid-link/target")
        .await
        .expect_err("read through a symlinked parent");
    expect_denied(&e, "symlink");
    let e = read_file(&client, "files", "final-link")
        .await
        .expect_err("read of a symlinked final component");
    expect_denied(&e, "symlink");
    let e = read_file(&client, "files", "etc-link/shadow")
        .await
        .expect_err("read through a link to /etc");
    expect_denied(&e, "symlink");

    let e = write_file(&client, "files", "mid-link/planted", b"x", json!({}))
        .await
        .expect_err("write through a symlinked parent");
    expect_denied(&e, "symlink");
    let e = write_file(
        &client,
        "files",
        "final-link",
        b"x",
        json!({"expect": {"sha256": sha256_hex(b"outside\n")}}),
    )
    .await
    .expect_err("write to a symlinked final component");
    expect_denied(&e, "symlink");
    let e = call::<FileAttrs>(
        &client,
        json!({"path": {"root": "files", "rel": "final-link"}, "owner": 0, "mode": 0o777}),
    )
    .await
    .expect_err("attrs on a symlink");
    expect_denied(&e, "symlink");

    assert_eq!(outside_state(), before);
    assert!(!guest_exists("/srv/hlctrl-outside/planted"));
}

/// A hardlink to `/etc/shadow` planted inside a root (by root, on the same
/// filesystem): write, attrs and remove refuse it (`conflict`, `hardlinked`),
/// and `/etc/shadow` is untouched (§6.3, §14.4 case 2).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_hardlink_to_shadow() {
    let client = helper::client();
    let shadow_before = (guest_sha256("/etc/shadow"), guest_stat("/etc/shadow"));
    assert_eq!(
        guest_stat("/srv/hlctrl-itest/shadow-link").3,
        2,
        "the planted link"
    );

    let e = write_file(
        &client,
        "local",
        "shadow-link",
        b"root::0:0:99999:7:::\n",
        json!({"expect": {"sha256": shadow_before.0}}),
    )
    .await
    .expect_err("write to a hardlinked file");
    let d = expect_kind(&e, "conflict");
    assert_eq!(
        d.get("reason").and_then(Value::as_str),
        Some("hardlinked"),
        "{e:?}"
    );

    let e = call::<FileAttrs>(
        &client,
        json!({"path": {"root": "local", "rel": "shadow-link"}, "mode": 0o644}),
    )
    .await
    .expect_err("attrs on a hardlinked file");
    let d = expect_kind(&e, "conflict");
    assert_eq!(
        d.get("reason").and_then(Value::as_str),
        Some("hardlinked"),
        "{e:?}"
    );

    let e = call::<FileRemove>(
        &client,
        json!({"path": {"root": "local", "rel": "shadow-link"}, "expect": {"any": true}}),
    )
    .await
    .expect_err("remove of a hardlinked file");
    let d = expect_kind(&e, "conflict");
    assert_eq!(
        d.get("reason").and_then(Value::as_str),
        Some("hardlinked"),
        "{e:?}"
    );

    assert_eq!(
        (guest_sha256("/etc/shadow"), guest_stat("/etc/shadow")),
        shadow_before
    );
    assert!(guest_exists("/srv/hlctrl-itest/shadow-link"));
}

/// setuid on create and on attrs, setgid on a file, and an edit of an
/// existing setuid file are all `denied` (§7.2, §7.6).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_setuid() {
    let client = helper::client();

    let rel = format!("owned/{}", unique("suid"));
    let e = write_file(
        &client,
        "files",
        &rel,
        b"#!/bin/sh\n",
        json!({"mode": 0o4755}),
    )
    .await
    .expect_err("create with setuid");
    expect_denied(&e, "setuid");
    assert!(!guest_exists(&format!("/testpool/hl/files/{rel}")));

    let e = write_file(
        &client,
        "files",
        &rel,
        b"#!/bin/sh\n",
        json!({"mode": 0o2755}),
    )
    .await
    .expect_err("create a file with setgid");
    expect_denied(&e, "dir_only_bit");
    assert!(!guest_exists(&format!("/testpool/hl/files/{rel}")));

    write_file(&client, "files", &rel, b"plain\n", json!({"mode": 0o644}))
        .await
        .expect("a plain file");
    let e = call::<FileAttrs>(
        &client,
        json!({"path": {"root": "files", "rel": rel}, "mode": 0o4755}),
    )
    .await
    .expect_err("attrs adding setuid");
    expect_denied(&e, "setuid");
    assert_eq!(guest_stat(&format!("/testpool/hl/files/{rel}")).2, "644");

    let suid_before = guest_sha256("/testpool/hl/files/suid-file");
    let e = write_file(
        &client,
        "files",
        "suid-file",
        b"replaced\n",
        json!({"expect": {"sha256": suid_before}}),
    )
    .await
    .expect_err("edit of an existing setuid file");
    expect_denied(&e, "setid_target");
    assert_eq!(guest_sha256("/testpool/hl/files/suid-file"), suid_before);
    assert_eq!(guest_stat("/testpool/hl/files/suid-file").2, "4755");
}

/// chown to root of a file the policy does not admit: a blocked path, a path
/// through a symlink, and an unknown root are refused, and the file keeps
/// its owner.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_chown_outside_policy() {
    let client = helper::client();
    guest_root_ok(
        "printf 'b\\n' > /testpool/hl/files/blocked/victim && chown 4321:4321 /testpool/hl/files/blocked/victim",
    );

    let e = call::<FileAttrs>(
        &client,
        json!({"path": {"root": "files", "rel": "blocked/victim"}, "owner": 0, "group": 0}),
    )
    .await
    .expect_err("chown under a blocked path");
    expect_denied(&e, "block_paths");
    assert_eq!(
        guest_stat("/testpool/hl/files/blocked/victim").0,
        4321,
        "owner unchanged"
    );

    let e = call::<FileAttrs>(
        &client,
        json!({"path": {"root": "files", "rel": "mid-link/target"}, "owner": 0}),
    )
    .await
    .expect_err("chown through a symlink");
    expect_denied(&e, "symlink");

    let e = call::<FileAttrs>(
        &client,
        json!({"path": {"root": "etc", "rel": "shadow"}, "owner": 0}),
    )
    .await
    .expect_err("a root the policy does not define");
    expect_kind(&e, "not_found");
    assert_eq!(guest_stat("/srv/hlctrl-outside/target").0, 0);
}

/// `secrets/` is write-only: `file.read` of `secrets/x`, `x.key` and
/// `acme.json` is refused (`secret_dir`), and renaming a secret out of it is
/// refused (§8).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_reading_secrets() {
    let client = helper::client();
    for name in ["x", "x.key", "acme.json"] {
        let e = read_file(&client, "apps", &format!("db/secrets/{name}"))
            .await
            .expect_err("a secret is never read");
        expect_denied(&e, "secret_dir");
    }
    let before = guest_sha256("/testpool/hl/apps/db/secrets/x");
    let e = call::<FileRename>(
        &client,
        json!({"from": {"root": "apps", "rel": "db/secrets/x"},
               "to": {"root": "apps", "rel": "db/x.txt"}}),
    )
    .await
    .expect_err("renaming a secret out of secrets/");
    expect_denied(&e, "secret_dir");
    assert!(!guest_exists("/testpool/hl/apps/db/x.txt"));
    assert_eq!(guest_sha256("/testpool/hl/apps/db/secrets/x"), before);
    // `file.write` into secrets/ is refused too: secret content goes through
    // secret.* only.
    let e = write_file(&client, "apps", "db/secrets/planted", b"x", json!({}))
        .await
        .expect_err("file.write into secrets/");
    expect_denied(&e, "secret_dir");
    assert!(!guest_exists("/testpool/hl/apps/db/secrets/planted"));
}

/// `docker.exec`'s argv runs after the container (§10.5): an element that
/// looks like a `docker exec` option or shell syntax is the command's own
/// argument, and never widens the exec.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_docker_exec_argv_is_never_options() {
    let client = helper::client();
    let c = GuestContainer::start("execflags", "");

    // Elements that look like `docker exec` options, or shell syntax, are
    // the command's own arguments: echoed back verbatim.
    let argv = [
        "echo",
        "--privileged",
        "-u",
        "root",
        "$(id)",
        ";",
        "rm",
        "-rf",
        "/",
    ];
    let (r, out) = exec(&client, json!({"container": c.0, "argv": argv}))
        .await
        .expect("docker.exec");
    assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&out.err));
    assert_eq!(out.out, b"--privileged -u root $(id) ; rm -rf /\n");

    // An option-looking first element is the program: there is no such
    // program in the container, so the command fails, and docker took
    // none of it as an option.
    let (r, _) = exec(
        &client,
        json!({"container": c.0, "argv": ["--privileged", "id"]}),
    )
    .await
    .expect("docker.exec with an option-looking program");
    assert_ne!(r.exit_code, 0, "{r:?}");
    assert_eq!(
        guest_root_ok(&format!(
            "docker inspect -f '{{{{.HostConfig.Privileged}}}}' {}",
            c.0
        ))
        .trim(),
        "false"
    );

    // An option-looking container, or user, never reaches docker: the typed
    // client cannot express either, so they go over a raw connection.
    for p in [
        json!({"container": "--privileged", "argv": ["id"]}),
        json!({"container": c.0, "argv": ["id"], "user": "--privileged"}),
    ] {
        let lines = raw_exchange(&request_line(1, "docker.exec", p.clone())).await;
        let e = only_error(&lines);
        assert_eq!(raw_error_kind(e), Some("schema"), "{p}: {e}");
    }
}

/// `docker.exec` into a privileged container is `denied` with rule
/// `exec_into_privileged` for a tenant whose allowance lacks
/// `exec_privileged`, and runs nothing; the suite policy's
/// `exec_into_privileged = false` is not read, so an admin runs the command
/// (§10.6).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_exec_into_a_privileged_container() {
    let client = helper::client();
    // Labelled as a compose project's container, so the tenant's project
    // confinement (`tenant_scope`) admits it and only the privileged check
    // decides.
    let project = unique("execpriv");
    let c = GuestContainer::start(
        "execpriv",
        &format!("--privileged --label com.docker.compose.project={project}"),
    );
    let marker = format!("/tmp/{}", unique("ran"));
    let ran = || {
        crate::common::helper::guest_root(&format!("docker exec {} test -e {marker}", c.0)).status
            == 0
    };
    let e = exec(
        &client,
        json!({"container": c.0, "argv": ["touch", marker],
               "role": {"tenant": {"projects": [project]}}}),
    )
    .await
    .expect_err("a privileged target, for a tenant");
    expect_denied(&e, "exec_into_privileged");
    assert!(!ran(), "the tenant's command never ran");

    let (r, _) = exec(
        &client,
        json!({"container": c.0, "argv": ["touch", marker], "role": "admin"}),
    )
    .await
    .expect("an admin execs into a privileged container");
    assert_eq!(r.exit_code, 0);
    assert!(ran(), "the admin's command ran");
}

/// `compose.run up` of a project binding `/etc`, of one binding its own
/// `secrets/`, of one delivering another project's secret, of one with a
/// writable bind above another bind's source, of one with a writable bind
/// over its `env_file`, and of one extending a remote file, is `bind_denied`
/// naming the path, and no container is created (§10.3). `start` and
/// `restart` are judged as `up` is.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_compose_binds() {
    let client = helper::client();
    for (project, verb, path) in [
        ("etcbind", "up", "/etc"),
        ("secbind", "up", "/testpool/hl/apps/secbind/secrets"),
        (
            "secforeign",
            "up",
            "/testpool/hl/apps/secbind/secrets/token",
        ),
        ("bindnest", "up", "/testpool/hl/apps/bindnest/data"),
        ("bindnest", "start", "/testpool/hl/apps/bindnest/data"),
        ("bindnest", "restart", "/testpool/hl/apps/bindnest/data"),
        ("bindread", "up", "/testpool/hl/apps/bindread/conf"),
        ("remoteinc", "up", "https://github.com/example/stack.git"),
        ("remotescp", "up", "deploy@git.example.org:infra/stack.yml"),
    ] {
        let mut sink = StreamBuffers::default();
        let e = client
            .call_streaming::<ComposeRun>(
                &params_for::<ComposeRun>(json!({"project": project, "verb": verb})),
                None,
                &mut sink,
            )
            .await
            .expect_err("a forbidden bind");
        let d = expect_kind(&e, "bind_denied");
        let violations = d
            .get("violations")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("violations: {e:?}"));
        assert!(
            violations
                .iter()
                .any(|v| v["path"] == path && v["service"] == "app"),
            "{project} {verb}: {violations:?}"
        );
        let ps = guest_root_ok(&format!(
            "docker ps -a -q --filter label=com.docker.compose.project={project}"
        ));
        assert_eq!(ps.trim(), "", "{project} {verb}: no container created");
    }
}

/// `compose.oneshot` judges the service definition as `up` does: a bind the
/// policy refuses (`/etc`, the project's own `secrets/`) and a capability
/// with no grant are `bind_denied`, and no container is created; a service
/// the project does not have is `not_found`; an argv that looks like a flag
/// is the command, never an option of `docker compose run` (§10.5).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_compose_oneshot_runs_nothing_the_checks_refuse() {
    let client = helper::client();
    for (project, service) in [
        ("etcbind", "app"),
        ("secbind", "app"),
        ("capdeny", "ungranted"),
    ] {
        let e = oneshot(
            &client,
            json!({"project": project, "service": service, "argv": ["true"]}),
        )
        .await
        .expect_err("a refused service definition");
        expect_kind(&e, "bind_denied");
        let ps = guest_root_ok(&format!(
            "docker ps -a -q --filter label=com.docker.compose.project={project}"
        ));
        assert_eq!(ps.trim(), "", "{project}: no container created");
    }
    let e = oneshot(
        &client,
        json!({"project": "oneshot", "service": "nope", "argv": ["true"]}),
    )
    .await
    .expect_err("an unknown service");
    expect_kind(&e, "not_found");

    guest_root_ok("docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21");
    let (r, out) = oneshot(
        &client,
        json!({"project": "oneshot", "service": "app",
               "argv": ["--privileged", "-v", "/:/host"]}),
    )
    .await
    .expect("a flag-like argv is the command");
    assert_ne!(
        r.exit_code,
        0,
        "{r:?} {}",
        String::from_utf8_lossy(&out.err)
    );
    let ps = guest_root_ok("docker ps -a -q --filter label=com.docker.compose.project=oneshot");
    assert_eq!(ps.trim(), "", "no container left");
}

/// Node-level bind rules (§10.3) on the real compose renderer: the
/// `host-metrics` class admits read-only `/proc` and `/sys` and refuses a
/// read-write `/proc`; a vetted read-tier socket proxy mounts the socket with
/// no policy line, a write-tier one only when opted in, and a privileged one
/// or a plain service not at all. `compose.run up` refuses the project with
/// exactly the refusals, and creates no container. A read-tier proxy alone
/// (`proxypin`) comes up running the digest the helper pulled for its tag,
/// not the tag; one whose tag exists only as a local tag (`proxylocal`, the
/// registry has no such tag) is refused by the helper's failed pull and
/// creates no container.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_judges_bind_classes_and_socket_proxies() {
    let client = helper::client();
    guest_root_ok(
        "{ docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21; } \
         && docker tag alpine:3.21 tecnativa/docker-socket-proxy:hlctrl-local",
    );
    let report = call::<ComposeConfig>(&client, json!({"project": "bindclass"}))
        .await
        .expect("compose.config");
    assert!(report.ok, "{:?}", report.error);
    let verdict = |service: &str, path: &str| -> String {
        let r = report
            .host_paths
            .iter()
            .find(|h| h.service.as_deref() == Some(service) && h.path == path)
            .unwrap_or_else(|| panic!("{service} {path}: {:#?}", report.host_paths));
        if r.allowed {
            format!("ok:{}", r.rule)
        } else {
            r.rule.clone()
        }
    };
    let sock = "/var/run/docker.sock";
    for (service, path, want) in [
        ("metrics", "/proc", "ok:class:host-metrics"),
        ("metrics", "/sys", "ok:class:host-metrics"),
        ("rwmetrics", "/proc", "read_only_required:host-metrics"),
        ("readproxy", sock, "ok:socket_proxy:read"),
        ("writeproxy", sock, "socket_proxy_write_not_allowed"),
        ("optedin", sock, "ok:socket_proxy:write"),
        ("privproxy", sock, "not_allowed"),
        ("plain", sock, "not_allowed"),
    ] {
        assert_eq!(verdict(service, path), want, "{service} {path}");
    }

    let mut sink = StreamBuffers::default();
    let e = client
        .call_streaming::<ComposeRun>(
            &params_for::<ComposeRun>(json!({"project": "bindclass", "verb": "up"})),
            None,
            &mut sink,
        )
        .await
        .expect_err("refused binds");
    let d = expect_kind(&e, "bind_denied");
    let mut refused: Vec<String> = d
        .get("violations")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("violations: {e:?}"))
        .iter()
        .map(|v| {
            format!(
                "{} {}",
                v["service"].as_str().unwrap_or_default(),
                v["rule"].as_str().unwrap_or_default()
            )
        })
        .collect();
    refused.sort();
    assert_eq!(
        refused,
        [
            "plain not_allowed",
            "privproxy capability:privileged",
            "privproxy not_allowed",
            "rwmetrics read_only_required:host-metrics",
            "writeproxy socket_proxy_write_not_allowed",
        ]
    );
    let ps = guest_root_ok("docker ps -a -q --filter label=com.docker.compose.project=bindclass");
    assert_eq!(ps.trim(), "", "no container created");

    // The helper pulls the tag and runs the digest the registry served.
    for verb in ["up", "down"] {
        let mut sink = StreamBuffers::default();
        let r = client
            .call_streaming::<ComposeRun>(
                &params_for::<ComposeRun>(json!({"project": "proxypin", "verb": verb})),
                None,
                &mut sink,
            )
            .await
            .unwrap_or_else(|e| panic!("compose.run {verb}: {e:?}"));
        assert_eq!(
            r.exit_code,
            0,
            "{verb} stderr: {}",
            String::from_utf8_lossy(&sink.err)
        );
        if verb == "up" {
            let image = guest_root_ok(
                "docker ps -q --filter label=com.docker.compose.project=proxypin \
                 | xargs docker inspect --format '{{.Config.Image}}'",
            );
            assert!(
                image.starts_with("tecnativa/docker-socket-proxy@sha256:"),
                "{image:?}"
            );
        }
    }

    // A local tag of the proxy's name is never what runs: the registry has
    // no such tag, the helper's pull fails, and nothing is created.
    let report = call::<ComposeConfig>(&client, json!({"project": "proxylocal"}))
        .await
        .expect("compose.config");
    assert!(report.ok, "{:?}", report.error);
    let mut sink = StreamBuffers::default();
    let e = client
        .call_streaming::<ComposeRun>(
            &params_for::<ComposeRun>(json!({"project": "proxylocal", "verb": "up"})),
            None,
            &mut sink,
        )
        .await
        .expect_err("a tag the registry does not serve");
    let d = expect_kind(&e, "command_failed");
    assert_eq!(
        d.get("reason").and_then(Value::as_str),
        Some("image_pull_failed"),
        "{e:?}"
    );
    let ps = guest_root_ok("docker ps -a -q --filter label=com.docker.compose.project=proxylocal");
    assert_eq!(ps.trim(), "", "no container created");
}

/// Compose capabilities (§10.10) on the real compose renderer, against the
/// suite policy's `compose.grants`: a granted service is admitted exactly
/// what its grant lists, another capability of a granted service, a grant
/// whose pinned image differs, a service with no grant, one attached to the
/// external `host` network (host networking, as `network_mode: host`), one
/// logging to syslog with a negative `oom_score_adj`, and one attached to a
/// hand-made network (`unowned_network`) are refused.
/// `compose.run up` refuses `capdeny` with exactly those refusals and
/// creates no container; `capok`, granted all it sets under an image pin
/// each run pulls and pins to its registry digest, comes up, is refused a `restart` as
/// `stale_container` while its file renders another config, restarts once
/// the file is back, and goes down.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_judges_compose_capabilities() {
    let client = helper::client();
    guest_root_ok(
        "docker network inspect hlctrl-loose >/dev/null 2>&1 || docker network create hlctrl-loose >/dev/null",
    );
    let report = call::<ComposeConfig>(&client, json!({"project": "capdeny"}))
        .await
        .expect("compose.config");
    assert!(report.ok, "{:?}", report.error);
    let mut verdicts: Vec<String> = report
        .host_paths
        .iter()
        .filter(|h| h.kind == HostPathKind::Capability)
        .map(|h| {
            format!(
                "{} {} {}",
                h.service.as_deref().unwrap_or_default(),
                h.path,
                if h.allowed { "ok" } else { h.rule.as_str() }
            )
        })
        .collect();
    verdicts.sort();
    assert_eq!(
        verdicts,
        [
            "granted cap_add:NET_ADMIN ok",
            "granted group_add:video ok",
            "hostnet network_mode:host capability:host_network",
            "logsys logging.driver:syslog capability:logging",
            "logsys oom_score_adj:-500 capability:oom",
            "loosenet network:hlctrl-loose unowned_network",
            "pinned network_mode:host capability:image_mismatch",
            "ungranted network_mode:host capability:host_network",
            "ungranted privileged capability:privileged",
            "wrongcap cap_add:NET_ADMIN ok",
            "wrongcap cap_add:SYS_ADMIN capability:cap_add",
        ]
    );

    let mut sink = StreamBuffers::default();
    let e = client
        .call_streaming::<ComposeRun>(
            &params_for::<ComposeRun>(json!({"project": "capdeny", "verb": "up"})),
            None,
            &mut sink,
        )
        .await
        .expect_err("refused capabilities");
    let d = expect_kind(&e, "bind_denied");
    let mut refused: Vec<String> = d
        .get("violations")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("violations: {e:?}"))
        .iter()
        .map(|v| {
            format!(
                "{} {} {}",
                v["service"].as_str().unwrap_or_default(),
                v["kind"].as_str().unwrap_or_default(),
                v["rule"].as_str().unwrap_or_default()
            )
        })
        .collect();
    refused.sort();
    assert_eq!(
        refused,
        [
            "hostnet capability capability:host_network",
            "logsys capability capability:logging",
            "logsys capability capability:oom",
            "loosenet capability unowned_network",
            "pinned capability capability:image_mismatch",
            "ungranted capability capability:host_network",
            "ungranted capability capability:privileged",
            "wrongcap capability capability:cap_add",
        ]
    );
    let ps = guest_root_ok("docker ps -a -q --filter label=com.docker.compose.project=capdeny");
    assert_eq!(ps.trim(), "", "no container created");

    // Each run pulls the pinned image itself and runs its registry digest.
    let file = "/testpool/hl/apps/capok/compose.yaml";
    for verb in ["up", "change", "restart", "down"] {
        if verb == "change" {
            // The file changes under the running container: `restart` would
            // restart it as created, so it is `stale_container`, and runs
            // nothing, until the file renders the container's config again.
            guest_root_ok(&format!(
                "cp -p {file} /root/capok-compose.yaml && printf '    environment:\\n      CHANGED: \"1\"\\n' >> {file}"
            ));
            let mut sink = StreamBuffers::default();
            let e = client
                .call_streaming::<ComposeRun>(
                    &params_for::<ComposeRun>(json!({"project": "capok", "verb": "restart"})),
                    None,
                    &mut sink,
                )
                .await
                .expect_err("a container created from another config");
            let d = expect_kind(&e, "bind_denied");
            assert!(
                d.get("violations")
                    .and_then(Value::as_array)
                    .is_some_and(|v| v.iter().any(|v| v["rule"] == "stale_container")),
                "{e:?}"
            );
            guest_root_ok(&format!("mv -f /root/capok-compose.yaml {file}"));
            continue;
        }
        let mut sink = StreamBuffers::default();
        let r = client
            .call_streaming::<ComposeRun>(
                &params_for::<ComposeRun>(json!({"project": "capok", "verb": verb})),
                None,
                &mut sink,
            )
            .await
            .unwrap_or_else(|e| panic!("compose.run {verb}: {e:?}"));
        assert_eq!(
            r.exit_code,
            0,
            "{verb} stderr: {}",
            String::from_utf8_lossy(&sink.err)
        );
        if verb == "up" {
            // Compose records the pin override in the label; the helper's
            // reads of it name the real file only, and locate agrees.
            let label = guest_root_ok(
                "docker ps -q --filter label=com.docker.compose.project=capok | xargs docker inspect --format '{{index .Config.Labels \"com.docker.compose.project.config_files\"}}'",
            );
            assert!(label.contains("hlctrl-image-pins.yml"), "{label}");
            let rows = call::<DockerPs>(&client, json!({"filter": {"project": "capok"}}))
                .await
                .expect("docker.ps");
            assert!(!rows.is_empty());
            for row in rows {
                assert_eq!(row.config_files, Some(vec![file.to_string()]), "{row:?}");
            }
            let at = call::<ComposeLocate>(&client, json!({"project": "capok"}))
                .await
                .expect("compose.locate");
            assert_eq!(
                at.files.iter().map(|f| f.as_str()).collect::<Vec<_>>(),
                ["compose.yaml"]
            );
        }
    }
    let ps = guest_root_ok("docker ps -a -q --filter label=com.docker.compose.project=capok");
    assert_eq!(ps.trim(), "", "capok is down");
}

/// No op reaches `/etc/hlctrl/policy.yaml`: no root resolves it, a link to
/// `/etc` is refused, a `..` is `schema`, and a secret name or project that
/// tries is `schema`; the policy and its directory are unchanged (§5.4 rule 4).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_policy_is_unreachable() {
    let client = helper::client();
    let before = outside_state();

    let e = call::<PathStat>(
        &client,
        json!({"path": {"root": "files", "rel": "etc-link/hlctrl/policy.yaml"}}),
    )
    .await
    .expect_err("through a link to /etc");
    expect_denied(&e, "symlink");
    let e = write_file(
        &client,
        "files",
        "etc-link/hlctrl/policy.yaml",
        b"version = 1\n",
        json!({}),
    )
    .await
    .expect_err("a write through a link to /etc");
    expect_denied(&e, "symlink");

    for p in [
        json!({"path": {"root": "hlctrl", "rel": "policy.yaml"}}),
        json!({"path": {"root": "etc", "rel": "hlctrl/policy.yaml"}}),
    ] {
        let e = call::<PathStat>(&client, p)
            .await
            .expect_err("an undefined root");
        expect_kind(&e, "not_found");
    }

    let value = b"version = 1\n";
    for (method, p) in [
        (
            "path.stat",
            json!({"path": {"root": "apps", "rel": "../../../../etc/hlctrl/policy.yaml"}}),
        ),
        (
            "path.stat",
            json!({"path": {"root": "apps", "rel": "/etc/hlctrl/policy.yaml"}}),
        ),
        (
            "secret.set",
            json!({"project": "db", "name": "../../../../../etc/hlctrl/policy.yaml",
                   "expect": {"absent": true}, "content": content_decl(value)}),
        ),
        (
            "secret.set",
            json!({"project": "../../../etc/hlctrl", "name": "policy.yaml",
                   "expect": {"absent": true}, "content": content_decl(value)}),
        ),
    ] {
        let mut bytes = request_line(1, method, p.clone());
        if method == "secret.set" {
            bytes.extend(stream_data_line(1, value));
            bytes.extend(stream_end_line(1));
        }
        let lines = raw_exchange(&bytes).await;
        let e = only_error(&lines);
        assert_eq!(raw_error_kind(e), Some("schema"), "{method} {p}: {e}");
    }
    // A secret name the schema admits stays inside the project's secrets/.
    let r = call_with_input::<SecretSet>(
        &client,
        json!({"project": "db", "name": "policy.yaml", "expect": {"absent": true},
               "content": content_decl(value)}),
        value,
    )
    .await;
    if r.is_ok() {
        assert!(guest_exists("/testpool/hl/apps/db/secrets/policy.yaml"));
        guest_root_ok("rm -f /testpool/hl/apps/db/secrets/policy.yaml");
    }
    assert_eq!(outside_state(), before);
}

/// Oversized and mis-declared payloads (§4.4): a request line over 2 MiB, a
/// stream over the op's limit, a `stream.data` chunk over 64 KiB, and a
/// stream whose sha256 does not match. Nothing is written.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_oversized_payloads() {
    // A request line over the 2 MiB limit.
    let filler = "a".repeat(limits::REQUEST_LINE + 16);
    let lines = raw_exchange(&request_line(
        1,
        "path.stat",
        json!({"path": {"root": "files", "rel": filler}}),
    ))
    .await;
    assert_eq!(
        raw_error_kind(only_error(&lines)),
        Some("parse_error"),
        "{lines:?}"
    );

    // A declared stream over file.write's 1 MiB limit.
    let rel = format!("owned/{}", unique("big"));
    let big = vec![b'x'; 1024 * 1024 + 1];
    let client = helper::client();
    let e = write_file(&client, "files", &rel, &big, json!({}))
        .await
        .expect_err("content over 1 MiB");
    let d = expect_kind(&e, "limit_exceeded");
    assert!(d.get("limit").is_some(), "{e:?}");
    assert!(!guest_exists(&format!("/testpool/hl/files/{rel}")));

    // One stream.data chunk over 64 KiB.
    let chunk = vec![b'y'; limits::STREAM_CHUNK + 1];
    let p = json!({"path": {"root": "files", "rel": rel}, "expect": {"absent": true},
                   "content": content_decl(&chunk)});
    let mut bytes = request_line(1, "file.write", p);
    bytes.extend(stream_data_line(1, &chunk));
    bytes.extend(stream_end_line(1));
    let lines = raw_exchange(&bytes).await;
    assert_eq!(
        raw_error_kind(only_error(&lines)),
        Some("parse_error"),
        "{lines:?}"
    );
    assert!(!guest_exists(&format!("/testpool/hl/files/{rel}")));

    // A stream whose sha256 differs from its declaration.
    let declared = b"declared content";
    let sent = b"different content";
    let p = json!({"path": {"root": "files", "rel": rel}, "expect": {"absent": true},
                   "content": {"stream": 0, "length": sent.len(), "sha256": sha256_hex(declared)}});
    let mut bytes = request_line(1, "file.write", p);
    bytes.extend(stream_data_line(1, sent));
    bytes.extend(stream_end_line(1));
    let lines = raw_exchange(&bytes).await;
    assert_eq!(
        raw_error_kind(only_error(&lines)),
        Some("invalid_input"),
        "{lines:?}"
    );
    assert!(!guest_exists(&format!("/testpool/hl/files/{rel}")));
}

/// Versioning (§4.6): a client one protocol ahead of the helper is warned, not refused; an op
/// the helper does not know is `unsupported_operation`; a request that is
/// not JSON-RPC 2.0 is `invalid_request`.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_version_mismatch() {
    let client = helper::client();
    let info = client.hello().await.expect("meta.hello");
    let newer = hlctrl_core::priv_client::proto::version::PROTOCOL + 1;
    let warned = skew(newer, Method::ALL, &info.hello);
    assert!(
        !warned.is_empty(),
        "protocol {newer} against {:?}",
        info.hello.protocol
    );

    let lines = raw_exchange(&request_line(1, "meta.no_such_op", json!({}))).await;
    let e = only_error(&lines);
    assert_eq!(raw_error_kind(e), Some("unsupported_operation"), "{e}");

    let lines =
        raw_exchange(b"{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"meta.hello\",\"params\":{}}\n")
            .await;
    assert_eq!(raw_error_kind(only_error(&lines)), Some("invalid_request"));
}

/// Connect to the helper socket on the guest as `hlpeer`, optionally send a
/// request first, and return the one line the helper answered.
///
/// The socket is root:hlctrl 0660, so `hlpeer` — a member of group `hlctrl`
/// for this case — may connect. The script starts as root and drops to
/// `hlpeer`, keeping its supplementary groups, before it connects: the
/// connecting credentials, which `SO_PEERCRED` reports, are `hlpeer`'s.
#[track_caller]
fn peer_exchange(send_request: bool) -> Value {
    let send = if send_request {
        r#"s.sendall(b'{"jsonrpc":"2.0","id":1,"method":"meta.hello"}\n')"#
    } else {
        ""
    };
    let script = format!(
        r#"import grp, os, pwd, socket
p = pwd.getpwnam("hlpeer")
os.setgroups([g.gr_gid for g in grp.getgrall() if "hlpeer" in g.gr_mem])
os.setgid(p.pw_gid)
os.setuid(p.pw_uid)
s = socket.socket(socket.AF_UNIX)
s.connect("{HELPER_SOCKET_PATH}")
{send}
out = b""
while True:
    b = s.recv(65536)
    if not b:
        break
    out += b
print(out.decode())"#
    );
    let out = guest_root_ok(&format!("python3 -c '{}'", script.replace('\'', r"'\''")));
    serde_json::from_str(out.trim()).unwrap_or_else(|e| panic!("{e}: {out}"))
}

/// A local user other than `hlctrl` (in group hlctrl, so it may connect to
/// the socket) is `unauthorized`, before the helper reads a byte (§3.4).
///
/// Both orders are checked: a peer that only reads, and a peer that sends its
/// request first, as every real client does. The second must still receive
/// the `unauthorized` response, not a reset. A user outside group `hlctrl`
/// cannot connect at all (the socket is root:hlctrl 0660).
#[test]
#[ignore]
#[serial]
fn helper_refuses_wrong_peer_uid() {
    let uid: u32 = guest_root_ok("id -u hlpeer").trim().parse().unwrap();
    for send_request in [false, true] {
        let line = peer_exchange(send_request);
        assert_eq!(
            raw_error_kind(&line),
            Some("unauthorized"),
            "send_request={send_request}: {line}"
        );
        assert_eq!(line.pointer("/error/data/uid"), Some(&json!(uid)), "{line}");
        assert!(line.get("result").is_none());
    }
    assert!(
        !guest_root_ok("id -nG nobody")
            .split_whitespace()
            .any(|g| g == "hlctrl"),
        "nobody must not be in group hlctrl"
    );
    let denied = guest_root_ok(&format!(
        "sudo -u nobody python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"{HELPER_SOCKET_PATH}\")' 2>&1 | grep -c PermissionError || true"
    ));
    assert_eq!(denied.trim(), "1", "nobody reached {HELPER_SOCKET_PATH}");
}

/// `ssh` as the helper user, with the suite's key and `extra` options.
fn ssh_as_hlctrl(extra: &[&str]) -> std::process::Command {
    let vm = vm_node();
    let mut c = std::process::Command::new("ssh");
    c.args([
        "-i",
        &vm.ssh_key_path.to_string_lossy(),
        "-p",
        &vm.port.to_string(),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ControlPath=none",
    ]);
    c.args(extra);
    c.arg(format!("{}@{}", helper::helper_user(), vm.host));
    c.stdin(std::process::Stdio::null());
    c
}

/// A stdio forward (`ssh -W <target>`) as the helper user: its output and
/// whether it succeeded. Nothing is sent, so a target that answers first
/// (sshd's banner) shows in the output.
fn forward_as_hlctrl(target: &str) -> (bool, String, String) {
    let out = ssh_as_hlctrl(&["-W", target]).output().expect("run ssh -W");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `cmd` (an `ssh` as the helper user) with a `meta.hello` request on its
/// stdin: its exit status, stdout and stderr.
fn with_hello_request(mut cmd: std::process::Command) -> std::process::Output {
    use std::io::Write as _;
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn ssh");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"meta.hello\",\"params\":{}}\n")
        .expect("write the request");
    drop(stdin);
    child.wait_with_output().expect("ssh output")
}

/// Assert `out` is the helper's answer to [`with_hello_request`]'s
/// `meta.hello` and nothing else: what the relay prints, and no command's.
#[track_caller]
fn assert_only_the_relay(what: &str, out: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{what}: one response line: {out:?}");
    let v: Value =
        serde_json::from_str(lines[0]).unwrap_or_else(|e| panic!("{what}: {e}: {out:?}"));
    assert_eq!(v["id"], json!(1), "{what}: {v}");
    assert!(
        v.pointer("/result/helper_version").is_some(),
        "{what}: a meta.hello result: {v}"
    );
    assert!(out.status.success(), "{what}: {out:?}");
}

/// Whatever the `hlctrl` key asks for — a command, a shell, a pty — it gets
/// only the relay to the helper (§3.1): `ForceCommand` replaces the command,
/// the relay ignores `SSH_ORIGINAL_COMMAND`, and the session answers as the
/// helper does. No requested command runs.
#[test]
#[ignore]
#[serial]
fn helper_ssh_hlctrl_gets_no_shell() {
    let mut echo = ssh_as_hlctrl(&[]);
    echo.args(["echo", "HLCTRL_SHELL_MARKER"]);
    let out = with_hello_request(echo);
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("HLCTRL_SHELL_MARKER"),
        "{out:?}"
    );
    assert_only_the_relay("echo", &out);

    let mut id = ssh_as_hlctrl(&[]);
    id.arg("id");
    let out = with_hello_request(id);
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("uid="),
        "{out:?}"
    );
    assert_only_the_relay("id", &out);

    // A shell request (no command): the session is the relay.
    let out = with_hello_request(ssh_as_hlctrl(&[]));
    assert_only_the_relay("shell", &out);

    // A pty forced: sshd refuses it, and the client, which demanded one,
    // gives up without a session.
    let out = ssh_as_hlctrl(&["-tt"]).arg("id").output().expect("ssh");
    assert!(!out.status.success(), "a pty session must fail: {out:?}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("uid="),
        "{out:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("PTY allocation request failed"),
        "{out:?}"
    );

    // With nothing sent, the relay closes when the helper does, and no
    // command output appears.
    let out = ssh_as_hlctrl(&[])
        .args(["echo", "HLCTRL_SHELL_MARKER"])
        .output()
        .expect("ssh");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("HLCTRL_SHELL_MARKER"),
        "{out:?}"
    );
}

/// The `hlctrl` key opens no TCP forward (§3.1): a `direct-tcpip` channel to
/// the guest's own sshd must not reach it.
#[test]
#[ignore]
#[serial]
fn helper_ssh_hlctrl_gets_no_tcp_forward() {
    let (ok, stdout, stderr) = forward_as_hlctrl("127.0.0.1:22");
    assert!(
        !stdout.contains("SSH-2.0-"),
        "a TCP forward reached the guest's sshd: {stdout}"
    );
    assert!(!ok, "a TCP forward must fail: {stderr}");
}

/// The `hlctrl` key opens no stream-local forward (§3.1): not to the system
/// D-Bus socket, and not to the helper's own socket, which is listening.
#[test]
#[ignore]
#[serial]
fn helper_ssh_hlctrl_gets_no_stream_local_forward() {
    assert!(
        guest_exists("/run/dbus/system_bus_socket"),
        "the guest runs D-Bus"
    );
    assert!(guest_exists(HELPER_SOCKET_PATH), "the helper is listening");
    for target in ["/run/dbus/system_bus_socket", HELPER_SOCKET_PATH] {
        let (ok, stdout, stderr) = forward_as_hlctrl(target);
        assert!(!ok, "a forward to {target} must fail: {stdout} {stderr}");
        assert!(stdout.is_empty(), "{target} answered: {stdout}");
    }
}

/// The installed `authorized_keys` of `hlctrl`, restored on drop.
struct AuthorizedKeys(String);

const AUTHORIZED_KEYS: &str = "/etc/ssh/authorized_keys.d/hlctrl";

impl Drop for AuthorizedKeys {
    fn drop(&mut self) {
        let quoted = self.0.replace('\'', r"'\''");
        guest_root_ok(&format!(
            "printf '%s' '{quoted}' >{AUTHORIZED_KEYS} && chmod 0644 {AUTHORIZED_KEYS}"
        ));
    }
}

/// The `hlctrl` key is accepted only from its `from=` source ranges (§3.1):
/// with the installed line's ranges replaced by one that excludes the
/// controller (192.0.2.1, TEST-NET-1), the same key is refused at
/// authentication.
#[test]
#[ignore]
#[serial]
fn helper_ssh_hlctrl_key_is_refused_outside_its_source_ranges() {
    let installed = guest_root_ok(&format!("cat {AUTHORIZED_KEYS}"));
    for line in installed.lines().filter(|l| !l.is_empty()) {
        assert!(
            line.starts_with("restrict,from=\""),
            "every hlctrl key carries restrict and from=: {line}"
        );
    }
    // The key works from the controller as installed.
    assert_only_the_relay("as installed", &with_hello_request(ssh_as_hlctrl(&[])));

    let _restore = AuthorizedKeys(installed.clone());
    let narrowed: String = installed
        .lines()
        .map(|l| {
            let rest = l
                .strip_prefix("restrict,from=\"")
                .and_then(|r| r.split_once('"'))
                .map(|(_, rest)| rest)
                .expect("a from= option");
            format!("restrict,from=\"192.0.2.1/32\"{rest}\n")
        })
        .collect();
    let quoted = narrowed.replace('\'', r"'\''");
    guest_root_ok(&format!("printf '%s' '{quoted}' >{AUTHORIZED_KEYS}"));

    let out = with_hello_request(ssh_as_hlctrl(&[]));
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Permission denied"),
        "refused at authentication: {out:?}"
    );
}

/// Removes a key file planted in `hlctrl`'s own home, on drop.
struct HomeKeys;

const HOME_KEYS: &str = "/var/lib/hlctrl/.ssh";

impl Drop for HomeKeys {
    fn drop(&mut self) {
        guest_root_ok(&format!("rm -rf {HOME_KEYS}"));
    }
}

/// `hlctrl` owns its home, so it could write `~/.ssh/authorized_keys`; sshd
/// must not read it (§3.1). With the root-owned file narrowed to exclude the
/// controller and the same key, without `from=`, planted in the home, the
/// login is still refused.
#[test]
#[ignore]
#[serial]
fn helper_ssh_hlctrl_home_authorized_keys_is_not_read() {
    let installed = guest_root_ok(&format!("cat {AUTHORIZED_KEYS}"));
    let _restore = AuthorizedKeys(installed.clone());
    let _home = HomeKeys;
    let after_options = |l: &str| -> String {
        l.strip_prefix("restrict,from=\"")
            .and_then(|r| r.split_once('"'))
            .map(|(_, rest)| rest.to_string())
            .expect("a from= option")
    };
    let bare: String = installed
        .lines()
        .map(|l| format!("{}\n", after_options(l).trim_start_matches(' ')))
        .collect();
    let quoted = bare.replace('\'', r"'\''");
    guest_root_ok(&format!(
        "install -d -o hlctrl -g hlctrl -m 0700 {HOME_KEYS} && printf '%s' '{quoted}' \
         >{HOME_KEYS}/authorized_keys && chown hlctrl:hlctrl {HOME_KEYS}/authorized_keys && \
         chmod 0600 {HOME_KEYS}/authorized_keys"
    ));
    let narrowed: String = installed
        .lines()
        .map(|l| format!("restrict,from=\"192.0.2.1/32\"{}\n", after_options(l)))
        .collect();
    let quoted = narrowed.replace('\'', r"'\''");
    guest_root_ok(&format!("printf '%s' '{quoted}' >{AUTHORIZED_KEYS}"));

    let out = with_hello_request(ssh_as_hlctrl(&[]));
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Permission denied"),
        "the home key file must not authenticate: {out:?}"
    );
}
