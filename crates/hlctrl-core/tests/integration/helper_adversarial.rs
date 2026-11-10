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

use hlctrl_core::priv_client::PrivClient;
use hlctrl_core::priv_client::proto::docker_ops::{
    ComposeConfig, ComposeLocate, ConfigReport, DockerPs, HostPathKind,
};
use hlctrl_core::priv_client::proto::frame::limits;
use hlctrl_core::priv_client::proto::fs_ops::{
    FileAttrs, FileRemove, FileRename, PathStat, SecretCopy, SecretSet,
};
use hlctrl_core::priv_client::proto::method::Method;
use hlctrl_core::priv_client::proto::version::skew;
use hlctrl_core::priv_client::proto::{HELPER_SOCKET_PATH, Role};
use serde_json::{Value, json};
use serial_test::serial;

use crate::common::helper::{
    self, expect_denied, expect_kind, guest_exists, guest_root_ok, guest_sha256, guest_stat,
    raw_error_kind, raw_exchange,
};
use crate::common::vm::vm_node;
use crate::helper_util::{
    GuestContainer, GuestProject, ProjectCleanup, baseline_file, bind_denied, call,
    call_with_input, compose_run, content_decl, exec, oneshot, project_containers, read_file,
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

/// A tenant's compose view of `project`: `compose.config` as `role`.
async fn config_as(client: &PrivClient, project: &str, role: Role) -> ConfigReport {
    call::<ComposeConfig>(client, json!({"project": project, "role": role}))
        .await
        .unwrap_or_else(|e| panic!("compose.config {project}: {e:?}"))
}

/// The verdict of `service`'s entry for `path` in `report`: `ok:<rule>` when
/// admitted, else the refusing rule.
#[track_caller]
fn verdict(report: &ConfigReport, service: &str, path: &str) -> String {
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
}

/// `"<service> <path> <ok|rule>"` for every capability entry of `report`,
/// sorted.
fn capability_verdicts(report: &ConfigReport) -> Vec<String> {
    let mut v: Vec<String> = report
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
    v.sort();
    v
}

/// Every refusal in `report`, as `"<service> <path> <rule>"`.
fn refusals(report: &ConfigReport) -> Vec<String> {
    report
        .host_paths
        .iter()
        .filter(|h| !h.allowed)
        .map(|h| {
            format!(
                "{} {} {}",
                h.service.as_deref().unwrap_or_default(),
                h.path,
                h.rule
            )
        })
        .collect()
}

/// `docker.exec` into a privileged container is `denied` with rule
/// `exec_into_privileged` for a tenant whose allowance lacks
/// `exec_privileged` (whatever else it allows), and runs nothing; with
/// `exec_privileged` the tenant runs the command, and an admin runs it with
/// no allowance at all (§10.6).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_exec_into_a_privileged_container_needs_the_allowance() {
    let client = helper::client();
    // A container of a project the helper manages (its directory in the
    // `apps` root, and the compose labels), so the tenant's project
    // confinement (`tenant_scope`) and its secret set admit it and only the
    // privileged check decides. A project with no directory under a projects
    // root is scrubbed with the node-wide set, which a tenant never gets.
    let project = unique("execpriv");
    let _dir = GuestProject::create(&project);
    let c = GuestContainer::start(
        "execpriv",
        &format!(
            "--privileged --label com.docker.compose.project={project} \
             --label com.docker.compose.service=app \
             --label com.docker.compose.project.working_dir=/testpool/hl/apps/{project} \
             --label com.docker.compose.project.config_files=/testpool/hl/apps/{project}/compose.yaml"
        ),
    );
    let ran = |marker: &str| {
        crate::common::helper::guest_root(&format!("docker exec {} test -e {marker}", c.0)).status
            == 0
    };
    let marker = |who: &str| format!("/tmp/{}", unique(who));

    // A tenant with nothing, and one holding every compose-content
    // allowance but `exec_privileged`.
    for (who, allowance) in [
        ("bare", json!({})),
        (
            "wide",
            json!({"all": {"privileged": true, "host_network": true, "cap_add": ["SYS_ADMIN"]}}),
        ),
    ] {
        let m = marker(who);
        let e = exec(
            &client,
            json!({"container": c.0, "argv": ["touch", m],
                   "role": helper::tenant_allowing(&[project.as_str()], allowance)}),
        )
        .await
        .expect_err("a privileged target, for a tenant without exec_privileged");
        expect_denied(&e, "exec_into_privileged");
        assert!(!ran(&m), "the {who} tenant's command never ran");
    }

    let m = marker("tenant");
    let (r, _) = exec(
        &client,
        json!({"container": c.0, "argv": ["touch", m],
               "role": helper::tenant_allowing(
                   &[project.as_str()], json!({"exec_privileged": true}))}),
    )
    .await
    .expect("a tenant holding exec_privileged execs into a privileged container");
    assert_eq!(r.exit_code, 0);
    assert!(ran(&m), "the tenant's command ran");

    // Outside its projects the allowance does not help.
    let e = exec(
        &client,
        json!({"container": c.0, "argv": ["true"],
               "role": helper::tenant_allowing(&["elsewhere"], json!({"exec_privileged": true}))}),
    )
    .await
    .expect_err("a container of another project");
    expect_denied(&e, "tenant_scope");

    let m = marker("admin");
    let (r, _) = exec(
        &client,
        json!({"container": c.0, "argv": ["touch", m], "role": helper::admin()}),
    )
    .await
    .expect("an admin execs into a privileged container with no allowance");
    assert_eq!(r.exit_code, 0);
    assert!(ran(&m), "the admin's command ran");
}

/// `compose.run up` as a tenant with no allowance of a project binding
/// `/etc`, of one binding its own `secrets/`, of one delivering another
/// project's secret, of one with a writable bind above another bind's source,
/// of one with a writable bind over its `env_file`, and of one extending a
/// remote file, is `bind_denied` naming the path, and no container is created
/// (§10.3). `start` and `restart` are judged as `up` is. (The admin is
/// admitted all but the remote file, which compose would fetch over the
/// network: see `helper_admin_is_admitted_the_binds_a_tenant_is_refused`.)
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
        let e = compose_run(
            &client,
            json!({"project": project, "verb": verb, "role": helper::tenant(&[project])}),
        )
        .await
        .expect_err("a forbidden bind");
        let violations = bind_denied(&e);
        assert!(
            violations
                .iter()
                .any(|(service, _, p, _)| service == "app" && p == path),
            "{project} {verb}: {violations:?}"
        );
        assert_eq!(
            project_containers(project),
            "",
            "{project} {verb}: no container created"
        );
    }
}

/// A tenant's `binds` allowance admits a path and everything beneath it, in
/// the mode it names, and no more: `/etc` is admitted by a `binds` entry for
/// `/etc` and not by one for `/etc/ssh`. It never lifts the secret checks:
/// binding a `secrets/` directory, a writable bind over another bind's source
/// or over a file compose reads, and delivering another project's secret stay
/// refused (§10.3).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_tenant_binds_lift_the_mount_check_and_nothing_else() {
    let client = helper::client();
    let bind =
        |source: &str, mode: &str| json!({"all": {"binds": [{"source": source, "mode": mode}]}});

    let tenant = |allowance| helper::tenant_allowing(&["etcbind"], allowance);
    let report = config_as(&client, "etcbind", tenant(bind("/etc", "ro"))).await;
    assert!(report.ok, "{:?}", report.error);
    assert_eq!(verdict(&report, "app", "/etc"), "ok:allowance:binds");
    let report = config_as(&client, "etcbind", tenant(bind("/etc/ssh", "ro"))).await;
    assert_eq!(verdict(&report, "app", "/etc"), "not_allowed");
    let report = config_as(&client, "etcbind", tenant(json!({}))).await;
    assert_eq!(verdict(&report, "app", "/etc"), "not_allowed");

    for (project, path, source, mode, rule) in [
        (
            "secbind",
            "/testpool/hl/apps/secbind/secrets",
            "/testpool/hl/apps/secbind/secrets",
            "ro",
            "floor:secret_dir",
        ),
        (
            "secforeign",
            "/testpool/hl/apps/secbind/secrets/token",
            "/testpool/hl/apps/secbind/secrets",
            "ro",
            "floor:foreign_secret",
        ),
        (
            "bindnest",
            "/testpool/hl/apps/bindnest/data",
            "/testpool/hl/apps/bindnest",
            "rw",
            "writable_contains_mount",
        ),
        (
            "bindread",
            "/testpool/hl/apps/bindread/conf",
            "/testpool/hl/apps/bindread",
            "rw",
            "writable_contains_compose_file",
        ),
    ] {
        let role = || helper::tenant_allowing(&[project], bind(source, mode));
        let report = config_as(&client, project, role()).await;
        assert_eq!(
            verdict(&report, "app", path),
            rule,
            "{project}: an allowance does not lift {rule}"
        );
        let e = compose_run(
            &client,
            json!({"project": project, "verb": "up", "role": role()}),
        )
        .await
        .expect_err("a bind the allowance does not lift");
        let violations = bind_denied(&e);
        assert!(
            violations
                .iter()
                .any(|(service, _, p, r)| service == "app" && p == path && r == rule),
            "{project}: {violations:?}"
        );
        assert_eq!(project_containers(project), "", "{project}: no container");
    }

    // A tenant reaches only its own projects.
    let e = call::<ComposeConfig>(
        &client,
        json!({"project": "etcbind", "role": helper::tenant(&["secbind"])}),
    )
    .await
    .expect_err("another project");
    expect_denied(&e, "tenant_scope");
}

/// The admin is admitted the content a tenant is refused, with no node
/// policy and no allowance: the report names the rule `admin` for a bind of
/// `/etc`, of a `secrets/` directory, of another project's secret, of a
/// writable bind above another's source and over a file compose reads, and
/// `up` runs the project that binds `/etc` read-only. (A remote `extends` is
/// admitted too, but compose would fetch it, so no case runs it.)
#[tokio::test]
#[ignore]
#[serial]
async fn helper_admin_is_admitted_the_binds_a_tenant_is_refused() {
    let client = helper::client();
    for (project, path) in [
        ("etcbind", "/etc"),
        ("secbind", "/testpool/hl/apps/secbind/secrets"),
        ("secforeign", "/testpool/hl/apps/secbind/secrets/token"),
        ("bindnest", "/testpool/hl/apps/bindnest/data"),
        ("bindread", "/testpool/hl/apps/bindread/conf"),
    ] {
        let report = config_as(&client, project, helper::admin()).await;
        assert!(report.ok, "{project}: {:?}", report.error);
        assert_eq!(
            verdict(&report, "app", path),
            "ok:admin",
            "{project}: {:#?}",
            report.host_paths
        );
        assert_eq!(refusals(&report), Vec::<String>::new(), "{project}");
    }

    let _cleanup = ProjectCleanup("etcbind");
    for verb in ["up", "down"] {
        let (r, sink) = compose_run(
            &client,
            json!({"project": "etcbind", "verb": verb, "role": helper::admin()}),
        )
        .await
        .unwrap_or_else(|e| panic!("compose.run {verb} as the admin: {e:?}"));
        assert_eq!(
            r.exit_code,
            0,
            "{verb} stderr: {}",
            String::from_utf8_lossy(&sink.err)
        );
    }
}

/// What no scrub covers is refused for every role: a value compose
/// interpolates from another directory's `secrets/` (`secrets_interpolation`) is
/// reported refused to the admin, to a tenant with no allowance and to one
/// holding every allowance that could reach it, and `compose.run up` is
/// `bind_denied` for each, creating nothing.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_refuses_what_cannot_be_judged_for_every_role() {
    let client = helper::client();
    let secrets = "/testpool/hl/apps/keepinterp/secrets";
    let wide = json!({"all": {
        "secret_mounts": true,
        "privileged": true,
        "binds": [{"source": secrets, "mode": "rw"}],
    }});
    let roles = [
        ("admin", helper::admin()),
        (
            "bare tenant",
            helper::tenant_allowing(&["keepinterp"], json!({})),
        ),
        (
            "wide tenant",
            helper::tenant_allowing(&["keepinterp"], wide),
        ),
    ];
    for (who, role) in roles {
        let report = config_as(&client, "keepinterp", role.clone()).await;
        assert!(
            report
                .host_paths
                .iter()
                .any(|h| !h.allowed && h.rule == "secrets_interpolation"),
            "{who}: {:#?}",
            report.host_paths
        );
        let e = compose_run(
            &client,
            json!({"project": "keepinterp", "verb": "up", "role": role}),
        )
        .await
        .expect_err("a value interpolated from another directory's secrets/");
        let violations = bind_denied(&e);
        assert!(
            violations
                .iter()
                .any(|(_, _, _, rule)| rule == "secrets_interpolation"),
            "{who}: {violations:?}"
        );
        assert_eq!(
            project_containers("keepinterp"),
            "",
            "{who}: no container created"
        );
    }
}

/// A path compose reads written with `${PROJECT_BASE_PATH}` is resolved from
/// the project's own `.env` and judged as if written literally (§10.3 rule 6):
/// `envinterp`'s `env_file` in its own `secrets/` and its included file's
/// `${PROJECT_BASE_PATH}/child/x.env` (the including project's value, not the
/// child `.env`'s) are its own for a tenant with no allowance. `envinterpout`
/// resolves into another project's `secrets/` (`floor:foreign_secret`, reported
/// resolved with the path as written) and names a variable no `.env` sets
/// (`interpolated`), and `up` is `bind_denied` creating nothing.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_resolves_env_variables_in_compose_read_paths() {
    let client = helper::client();
    let base = "/testpool/hl/apps/envinterp";
    let report = config_as(&client, "envinterp", helper::tenant(&["envinterp"])).await;
    assert!(report.ok, "{:?} {:#?}", report.error, report.host_paths);
    assert_eq!(
        verdict(&report, "app", &format!("{base}/secrets/app.env")),
        "ok:secrets_delivery"
    );
    assert_eq!(
        verdict(&report, "child", &format!("{base}/child/x.env")),
        "ok:project_local"
    );
    assert!(
        report
            .host_paths
            .iter()
            .any(|h| h.path == format!("{base}/child/inc.yaml")
                && h.written.as_deref() == Some("${PROJECT_BASE_PATH}/child/inc.yaml")
                && h.allowed),
        "{:#?}",
        report.host_paths
    );

    let tenant = || helper::tenant(&["envinterpout"]);
    let report = config_as(&client, "envinterpout", tenant()).await;
    let foreign = "/testpool/hl/apps/db/secrets/x";
    assert_eq!(verdict(&report, "app", foreign), "floor:foreign_secret");
    assert!(
        report
            .host_paths
            .iter()
            .any(|h| h.path == foreign
                && h.written.as_deref() == Some("${PROJECT_BASE_PATH}/secrets/x")),
        "{:#?}",
        report.host_paths
    );
    assert!(
        report
            .host_paths
            .iter()
            .any(|h| h.rule == "interpolated" && h.detail.as_deref() == Some("INTERP_UNSET unset")),
        "{:#?}",
        report.host_paths
    );
    let e = compose_run(
        &client,
        json!({"project": "envinterpout", "verb": "up", "role": tenant()}),
    )
    .await
    .expect_err("a path resolved into another project's secrets/");
    let violations = bind_denied(&e);
    assert!(
        violations
            .iter()
            .any(|(_, _, p, r)| p == foreign && r == "floor:foreign_secret"),
        "{violations:?}"
    );
    assert_eq!(
        project_containers("envinterpout"),
        "",
        "no container created"
    );
}

/// `compose.oneshot` judges the service definition as `up` does: for a tenant
/// with no allowance a bind (`/etc`, the project's own `secrets/`) and a
/// capability are `bind_denied`, and no container is created; with a `binds`
/// allowance the tenant runs the `/etc` project, and the admin runs it and the
/// `secrets/` one with none; a service the project does not have is
/// `not_found`; an argv that looks like a flag is the command, never an
/// option of `docker compose run` (§10.5).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_compose_oneshot_runs_nothing_the_checks_refuse() {
    let client = helper::client();
    // The helper's one-shot records no baseline; the cleanup also clears any an earlier
    // case's admin run left.
    let _cleanup = [
        ProjectCleanup("etcbind"),
        ProjectCleanup("secbind"),
        ProjectCleanup("oneshot"),
    ];
    guest_root_ok("docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21");
    for (project, service) in [
        ("etcbind", "app"),
        ("secbind", "app"),
        ("capdeny", "ungranted"),
    ] {
        let e = oneshot(
            &client,
            json!({"project": project, "service": service, "argv": ["true"],
                   "role": helper::tenant(&[project])}),
        )
        .await
        .expect_err("a refused service definition");
        expect_kind(&e, "bind_denied");
        assert_eq!(project_containers(project), "", "{project}: no container");
    }

    // A tenant whose allowance admits the bind runs it.
    let (r, out) = oneshot(
        &client,
        json!({"project": "etcbind", "service": "app", "argv": ["true"],
               "role": helper::tenant_allowing(
                   &["etcbind"], json!({"all": {"binds": [{"source": "/etc", "mode": "ro"}]}}))}),
    )
    .await
    .expect("a tenant whose allowance admits the bind");
    assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&out.err));
    assert_eq!(project_containers("etcbind"), "", "no container left");

    // The admin runs both with no allowance.
    for project in ["etcbind", "secbind"] {
        let (r, out) = oneshot(
            &client,
            json!({"project": project, "service": "app", "argv": ["true"],
                   "role": helper::admin()}),
        )
        .await
        .expect("an admin is admitted the definition");
        assert_eq!(
            r.exit_code,
            0,
            "{project}: {}",
            String::from_utf8_lossy(&out.err)
        );
        assert_eq!(
            project_containers(project),
            "",
            "{project}: no container left"
        );
    }

    let e = oneshot(
        &client,
        json!({"project": "oneshot", "service": "nope", "argv": ["true"]}),
    )
    .await
    .expect_err("an unknown service");
    expect_kind(&e, "not_found");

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
    assert_eq!(project_containers("oneshot"), "", "no container left");
}

/// `compose.oneshot` of a privileged service: a tenant with no allowance is
/// `bind_denied` (`capability:privileged`); with the `privileged` allowance it
/// is `denied` as `exec_into_privileged` until the allowance also holds
/// `exec_privileged`, which runs it; the admin runs it with no allowance
/// (§10.6).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_compose_oneshot_into_a_privileged_service_follows_the_role() {
    let client = helper::client();
    // The helper's one-shot records no baseline, the admin's included (checked
    // below; the server records what an approval showed).
    let _cleanup = ProjectCleanup("privshot");
    guest_root_ok("docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21");
    let run = |role: Role| {
        oneshot(
            &client,
            json!({"project": "privshot", "service": "app", "argv": ["true"], "role": role}),
        )
    };
    let tenant = |allowance| helper::tenant_allowing(&["privshot"], allowance);

    let e = run(tenant(json!({})))
        .await
        .expect_err("a privileged service, for a bare tenant");
    let violations = bind_denied(&e);
    assert!(
        violations
            .iter()
            .any(|(service, _, _, rule)| service == "app" && rule == "capability:privileged"),
        "{violations:?}"
    );

    let e = run(tenant(json!({"all": {"privileged": true}})))
        .await
        .expect_err("a privileged service, for a tenant without exec_privileged");
    expect_denied(&e, "exec_into_privileged");
    assert_eq!(project_containers("privshot"), "", "nothing was created");

    for (who, role) in [
        (
            "a tenant holding exec_privileged",
            tenant(json!({"all": {"privileged": true}, "exec_privileged": true})),
        ),
        ("the admin", helper::admin()),
    ] {
        let (r, out) = run(role)
            .await
            .unwrap_or_else(|e| panic!("{who} runs it: {e:?}"));
        assert_eq!(
            r.exit_code,
            0,
            "{who}: {}",
            String::from_utf8_lossy(&out.err)
        );
        assert_eq!(
            project_containers("privshot"),
            "",
            "{who}: no container left"
        );
        assert_eq!(
            guest_root_ok(&format!(
                "test -e {} && echo yes || echo no",
                baseline_file("privshot")
            ))
            .trim(),
            "no",
            "{who}: a one-shot records no baseline"
        );
    }
}

/// Bind rules (§10.3) on the real compose renderer, judged per role. A tenant
/// holding the `host_metrics` class is admitted read-only `/proc` and `/sys`
/// and refused a read-write `/proc` (the class admits read-only mounts only);
/// a vetted read-tier socket proxy mounts the socket with no allowance, a
/// write-tier one only for a tenant whose allowance gives its service
/// `socket_proxy: write`, and a privileged one or a plain service not at all.
/// `compose.run up` refuses the project with exactly the refusals and creates
/// no container. The admin is admitted all of it with no allowance. A read-tier
/// proxy alone (`proxypin`) comes up for a tenant running the digest the
/// helper pulled for its tag, not the tag, and for the admin running the tag
/// (an admin run pins nothing); one whose tag exists only as a local tag
/// (`proxylocal`, the registry has no such tag) is refused a tenant by the
/// helper's failed pull, creating no container, and runs for the admin, which
/// pulls nothing.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_judges_bind_classes_and_socket_proxies() {
    let client = helper::client();
    guest_root_ok(
        "{ docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21; } \
         && docker tag alpine:3.21 tecnativa/docker-socket-proxy:hlctrl-local",
    );
    let sock = "/var/run/docker.sock";
    let tenant = |allowance| helper::tenant_allowing(&["bindclass"], allowance);
    let allowance = || {
        json!({
            "all": {"bind_classes": ["host_metrics"]},
            "services": {"optedin": {"socket_proxy": "write"}},
        })
    };

    let report = config_as(&client, "bindclass", tenant(allowance())).await;
    assert!(report.ok, "{:?}", report.error);
    for (service, path, want) in [
        ("metrics", "/proc", "ok:allowance:bind_classes"),
        ("metrics", "/sys", "ok:allowance:bind_classes"),
        ("rwmetrics", "/proc", "not_allowed"),
        ("readproxy", sock, "ok:socket_proxy:read"),
        ("writeproxy", sock, "socket_proxy_write_not_allowed"),
        ("optedin", sock, "ok:allowance:socket_proxy"),
        ("privproxy", sock, "not_allowed"),
        ("plain", sock, "not_allowed"),
    ] {
        assert_eq!(verdict(&report, service, path), want, "{service} {path}");
    }

    // With no allowance the class and the write opt-in are refused; the
    // read-tier proxy needs none.
    let report = config_as(&client, "bindclass", tenant(json!({}))).await;
    for (service, path, want) in [
        ("metrics", "/proc", "not_allowed"),
        ("metrics", "/sys", "not_allowed"),
        ("readproxy", sock, "ok:socket_proxy:read"),
        ("optedin", sock, "socket_proxy_write_not_allowed"),
    ] {
        assert_eq!(
            verdict(&report, service, path),
            want,
            "bare {service} {path}"
        );
    }

    let e = compose_run(
        &client,
        json!({"project": "bindclass", "verb": "up", "role": tenant(allowance())}),
    )
    .await
    .expect_err("refused binds");
    let mut refused: Vec<String> = bind_denied(&e)
        .into_iter()
        .map(|(service, _, _, rule)| format!("{service} {rule}"))
        .collect();
    refused.sort();
    assert_eq!(
        refused,
        [
            "plain not_allowed",
            "privproxy capability:privileged",
            "privproxy not_allowed",
            "rwmetrics not_allowed",
            "writeproxy socket_proxy_write_not_allowed",
        ]
    );
    assert_eq!(project_containers("bindclass"), "", "no container created");

    // The admin needs no allowance: everything is admitted, as `admin`. The
    // read-tier proxy too: a proxy is vetted only when the helper pinned its
    // image to the registry's digest, and an admin's run pins nothing
    // (`compose::pin_candidates`), so its socket bind is out of scope and
    // admitted for the admin like any other.
    let report = config_as(&client, "bindclass", helper::admin()).await;
    assert!(report.ok, "{:?}", report.error);
    assert_eq!(refusals(&report), Vec::<String>::new());
    for (service, path, want) in [
        ("metrics", "/proc", "ok:admin"),
        ("metrics", "/sys", "ok:admin"),
        ("rwmetrics", "/proc", "ok:admin"),
        ("readproxy", sock, "ok:admin"),
        ("writeproxy", sock, "ok:admin"),
        ("optedin", sock, "ok:admin"),
        ("privproxy", sock, "ok:admin"),
        ("plain", sock, "ok:admin"),
    ] {
        assert_eq!(
            verdict(&report, service, path),
            want,
            "admin {service} {path}"
        );
    }

    // The helper pulls the tag and runs the digest the registry served, for
    // a tenant; an admin's run pins nothing and runs the tag.
    let _cleanup = ProjectCleanup("proxypin");
    for (who, role) in [
        ("tenant", helper::tenant(&["proxypin"])),
        ("admin", helper::admin()),
    ] {
        for verb in ["up", "down"] {
            let (r, sink) = compose_run(
                &client,
                json!({"project": "proxypin", "verb": verb, "role": role}),
            )
            .await
            .unwrap_or_else(|e| panic!("compose.run {verb} as the {who}: {e:?}"));
            assert_eq!(
                r.exit_code,
                0,
                "{who} {verb} stderr: {}",
                String::from_utf8_lossy(&sink.err)
            );
            if verb == "up" {
                let image = guest_root_ok(
                    "docker ps -a -q --filter label=com.docker.compose.project=proxypin \
                     | xargs docker inspect --format '{{.Config.Image}}'",
                );
                if who == "tenant" {
                    assert!(
                        image.starts_with("tecnativa/docker-socket-proxy@sha256:"),
                        "{image:?}"
                    );
                } else {
                    assert_eq!(image.trim(), "tecnativa/docker-socket-proxy:latest");
                }
            }
        }
    }

    // A local tag of the proxy's name is never what a tenant runs: the
    // registry has no such tag, the helper's pull fails, and nothing is
    // created. The admin's run pulls nothing.
    let report = config_as(&client, "proxylocal", helper::tenant(&["proxylocal"])).await;
    assert!(report.ok, "{:?}", report.error);
    let e = compose_run(
        &client,
        json!({"project": "proxylocal", "verb": "up", "role": helper::tenant(&["proxylocal"])}),
    )
    .await
    .expect_err("a tag the registry does not serve");
    let d = expect_kind(&e, "command_failed");
    assert_eq!(
        d.get("reason").and_then(Value::as_str),
        Some("image_pull_failed"),
        "{e:?}"
    );
    assert_eq!(project_containers("proxylocal"), "", "no container created");

    let _cleanup = ProjectCleanup("proxylocal");
    for verb in ["up", "down"] {
        let (r, sink) = compose_run(
            &client,
            json!({"project": "proxylocal", "verb": verb, "role": helper::admin()}),
        )
        .await
        .unwrap_or_else(|e| panic!("compose.run {verb} as the admin: {e:?}"));
        assert_eq!(
            r.exit_code,
            0,
            "admin {verb} stderr: {}",
            String::from_utf8_lossy(&sink.err)
        );
    }
}

/// The allowance a tenant needs for `capdeny`'s services that can be allowed
/// at all.
fn capdeny_allowance() -> Value {
    json!({"services": {
        "granted": {"cap_add": ["NET_ADMIN"], "group_add": ["video"]},
        "wrongcap": {"cap_add": ["NET_ADMIN"]},
        "pinned": {"image": "alpine:3.21", "host_network": true},
    }})
}

/// `capok` up, restarted after its file changes, and down, as `role`. A
/// tenant's run pulls the allowance's pinned image and pins to its registry
/// digest, and is refused a `restart` as `stale_container` while the file
/// renders another config; an admin's run pins nothing and restarts what
/// exists.
async fn capok_cycle(client: &PrivClient, role: Role) {
    let tenant = matches!(role, Role::Tenant(_));
    let file = "/testpool/hl/apps/capok/compose.yaml";
    let _cleanup = ProjectCleanup("capok");
    for verb in ["up", "change", "restart", "down"] {
        if verb == "change" {
            // The file changes under the running container.
            guest_root_ok(&format!(
                "cp -p {file} /root/capok-compose.yaml && printf '    environment:\\n      CHANGED: \"1\"\\n' >> {file}"
            ));
            let r = compose_run(
                client,
                json!({"project": "capok", "verb": "restart", "role": role}),
            )
            .await;
            if tenant {
                // A tenant's `restart` would restart the container as
                // created, so it is `stale_container`, and runs nothing,
                // until the file renders the container's config again.
                let e = r.expect_err("a container created from another config");
                assert!(
                    bind_denied(&e)
                        .iter()
                        .any(|(_, _, _, rule)| rule == "stale_container"),
                    "{e:?}"
                );
            } else {
                let (r, sink) = r.expect("an admin restarts what exists");
                assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&sink.err));
            }
            guest_root_ok(&format!("mv -f /root/capok-compose.yaml {file}"));
            continue;
        }
        let (r, sink) = compose_run(
            client,
            json!({"project": "capok", "verb": verb, "role": role}),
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
            // Compose records a tenant's pin override in the label; the
            // helper's reads of it name the real file only, and locate
            // agrees.
            let label = guest_root_ok(
                "docker ps -q --filter label=com.docker.compose.project=capok | xargs docker inspect --format '{{index .Config.Labels \"com.docker.compose.project.config_files\"}}'",
            );
            assert_eq!(label.contains("hlctrl-image-pins.yml"), tenant, "{label}");
            let rows = call::<DockerPs>(client, json!({"filter": {"project": "capok"}}))
                .await
                .expect("docker.ps");
            assert!(!rows.is_empty());
            for row in rows {
                assert_eq!(row.config_files, Some(vec![file.to_string()]), "{row:?}");
            }
            let at = call::<ComposeLocate>(client, json!({"project": "capok"}))
                .await
                .expect("compose.locate");
            assert_eq!(
                at.files.iter().map(|f| f.as_str()).collect::<Vec<_>>(),
                ["compose.yaml"]
            );
        }
    }
    assert_eq!(project_containers("capok"), "", "capok is down");
}

/// Compose capabilities (§10.10) on the real compose renderer, judged per
/// role. A tenant is admitted exactly what its allowance lists for a service:
/// another capability of that service, an allowance whose pinned image
/// differs from the service's, a service with no allowance, one attached to
/// the external `host` network (host networking, as `network_mode: host`), one
/// logging to syslog with a negative `oom_score_adj`, and one attached to a
/// hand-made network (`unowned_network`) are refused. `compose.run up`
/// refuses `capdeny` with exactly those refusals and creates no container.
/// The admin is admitted every one of them with no allowance. `capok`,
/// allowed all it sets under an image pin, comes up for a tenant, is
/// refused a `restart` as `stale_container` while its file renders another
/// config, restarts once the file is back, and goes down; the admin's run
/// pins nothing, restarts whatever the file renders, and goes down.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_judges_compose_capabilities() {
    let client = helper::client();
    guest_root_ok(
        "docker network inspect hlctrl-loose >/dev/null 2>&1 || docker network create hlctrl-loose >/dev/null",
    );
    let tenant = |allowance| helper::tenant_allowing(&["capdeny"], allowance);

    let report = config_as(&client, "capdeny", tenant(capdeny_allowance())).await;
    assert!(report.ok, "{:?}", report.error);
    assert_eq!(
        capability_verdicts(&report),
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

    // With no allowance even the capabilities the allowance lists are refused.
    let bare = config_as(&client, "capdeny", tenant(json!({}))).await;
    assert_eq!(
        verdict(&bare, "granted", "cap_add:NET_ADMIN"),
        "capability:cap_add"
    );
    assert_eq!(
        verdict(&bare, "granted", "group_add:video"),
        "capability:group_add"
    );
    assert_eq!(
        verdict(&bare, "wrongcap", "cap_add:NET_ADMIN"),
        "capability:cap_add"
    );

    let e = compose_run(
        &client,
        json!({"project": "capdeny", "verb": "up", "role": tenant(capdeny_allowance())}),
    )
    .await
    .expect_err("refused capabilities");
    let mut refused: Vec<String> = bind_denied(&e)
        .into_iter()
        .map(|(service, kind, _, rule)| format!("{service} {kind} {rule}"))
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
    assert_eq!(project_containers("capdeny"), "", "no container created");

    // The admin is admitted all of it, with no allowance.
    let report = config_as(&client, "capdeny", helper::admin()).await;
    assert!(report.ok, "{:?}", report.error);
    assert_eq!(refusals(&report), Vec::<String>::new());
    assert_eq!(
        capability_verdicts(&report),
        [
            "granted cap_add:NET_ADMIN ok",
            "granted group_add:video ok",
            "hostnet network_mode:host ok",
            "logsys logging.driver:syslog ok",
            "logsys oom_score_adj:-500 ok",
            "loosenet network:hlctrl-loose ok",
            "pinned network_mode:host ok",
            "ungranted network_mode:host ok",
            "ungranted privileged ok",
            "wrongcap cap_add:NET_ADMIN ok",
            "wrongcap cap_add:SYS_ADMIN ok",
        ]
    );

    capok_cycle(
        &client,
        helper::tenant_allowing(
            &["capok"],
            json!({"services": {"app": {"image": "alpine:3.21", "cap_add": ["NET_ADMIN"]}}}),
        ),
    )
    .await;
    capok_cycle(&client, helper::admin()).await;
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
