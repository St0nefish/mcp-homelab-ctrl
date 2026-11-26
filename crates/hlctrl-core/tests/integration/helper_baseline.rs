//! Helper VM suite, the baseline ceiling (`two-caller-roles.md`, "Tenant
//! allowances and the ceiling"): an admin run records a project's
//! out-of-scope items, a tenant may drop them and put them back, a changed
//! definition loses an elevated item until it is restored, and a project
//! with no record is seeded from its containers' items that are not
//! elevated.
//!
//! Every test is `#[ignore]` + `#[serial]`. Run via:
//!   cargo test -p hlctrl-core --test integration helper_baseline -- --ignored --test-threads=1

use hlctrl_core::HlError;
use hlctrl_core::priv_client::PrivClient;
use hlctrl_core::priv_client::proto::docker_ops::{
    BaselineOrigin, BaselineView, ComposeBaseline, ComposeBaselineForget, ComposeConfig,
};
use hlctrl_core::priv_client::proto::{ErrorKind, Role};
use serde_json::{Value, json};
use serial_test::serial;

use crate::common::helper::{self, guest_root_ok};
use crate::helper_util::{
    ProjectCleanup, baseline_file, bind_denied, call, clear_baseline, compose_run,
};

const PROJECT: &str = "ratchet";
const FILE: &str = "/testpool/hl/apps/ratchet/compose.yaml";

/// The fixture's compose file (`integration/helper/guest-setup.sh`).
const PRIVILEGED_WITH_ETC: &str = r#"services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    privileged: true
    volumes:
      - /etc:/host-etc:ro
"#;

/// Write the project's compose file on the guest, as root (setup only).
fn write_compose(body: &str) {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(body);
    guest_root_ok(&format!(
        "printf '%s' {b64} | base64 -d > {FILE} && chmod 0644 {FILE}"
    ));
}

/// Restores the fixture's compose file when dropped.
struct RestoreCompose;

impl Drop for RestoreCompose {
    fn drop(&mut self) {
        write_compose(PRIVILEGED_WITH_ETC);
    }
}

fn tenant() -> Role {
    helper::tenant(&[PROJECT])
}

async fn up(client: &PrivClient, role: Role) -> Result<(), HlError> {
    let (r, sink) = compose_run(
        client,
        json!({"project": PROJECT, "verb": "up", "role": role}),
    )
    .await?;
    assert_eq!(r.exit_code, 0, "up: {}", String::from_utf8_lossy(&sink.err));
    Ok(())
}

/// [`up`] of the project as `compose` defines it.
async fn up_with(client: &PrivClient, role: Role, compose: &str) -> Result<(), HlError> {
    write_compose(compose);
    up(client, role).await
}

async fn view(client: &PrivClient, role: Role) -> BaselineView {
    call::<ComposeBaseline>(client, json!({"project": PROJECT, "role": role}))
        .await
        .expect("compose.baseline")
}

/// The items of service `app` in `v`, as JSON.
fn app_items(v: &BaselineView) -> Vec<Value> {
    v.services
        .get("app")
        .map(|s| {
            s.items
                .iter()
                .map(|i| serde_json::to_value(&i.item).expect("an item serializes"))
                .collect()
        })
        .unwrap_or_default()
}

fn etc_bind() -> Value {
    json!({"kind": "bind", "source": "/etc", "rw": false})
}

fn privileged() -> Value {
    json!({"kind": "privileged"})
}

/// A service binding `/etc` read-only, not privileged.
const ETC_ONLY: &str = r#"services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - /etc:/host-etc:ro
"#;

/// The same service with no bind.
const PLAIN: &str = r#"services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
"#;

/// The fixture with a capability that is not elevated, for the seed.
const SEEDED: &str = r#"services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    privileged: true
    cap_add: [SYS_NICE]
    volumes:
      - /etc:/host-etc:ro
"#;

/// Whether `item` is the `SYS_NICE` capability, as docker or the render
/// spells it.
fn is_sys_nice(item: &Value) -> bool {
    item["kind"] == "cap"
        && item["name"].as_str().is_some_and(|n| {
            n.trim_start_matches("CAP_")
                .eq_ignore_ascii_case("SYS_NICE")
        })
}

/// A privileged service; `command` varies.
fn privileged_with(command: &str) -> String {
    format!(
        "services:\n  app:\n    image: alpine:3.21\n    command: [\"sleep\", \"{command}\"]\n    privileged: true\n"
    )
}

/// The whole ceiling on the real compose renderer:
///
/// - with no record and no container a tenant is refused a service binding
///   `/etc`; an admin `up` records the bind, and the tenant's `up` then
///   passes;
/// - a tenant that drops the bind leaves the record as it was, and may put
///   the bind back later;
/// - a tenant keeps the admin's privileged service while its definition is
///   unchanged, is refused `capability:privileged` once it changes
///   `command` (the definition pin, R2), may drop `privileged` and restore
///   it only with the approved `command`;
/// - with no record, the baseline is seeded from a container started over
///   ssh: `compose.baseline` previews only its items that are not elevated,
///   `compose.config` judges with it and writes nothing, and the tenant's
///   `up` is refused the elevated ones; an admin `up` records them, and the
///   tenant's `up` then passes.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_baseline_ceiling() {
    let client = helper::client();
    guest_root_ok("docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21");
    let _restore = RestoreCompose;
    let _cleanup = ProjectCleanup(PROJECT);
    clear_baseline(PROJECT);

    // No record, no container: nothing to keep.
    write_compose(ETC_ONLY);
    let e = up(&client, tenant())
        .await
        .expect_err("an /etc bind, for a bare tenant");
    let refused = bind_denied(&e);
    assert!(
        refused.iter().any(|(s, _, p, _)| s == "app" && p == "/etc"),
        "{refused:?}"
    );

    // An admin run records the baseline; the tenant then keeps it.
    up(&client, helper::admin()).await.expect("the admin's up");
    let v = view(&client, helper::admin()).await;
    assert!(v.exists);
    assert_eq!(v.origin, BaselineOrigin::AdminRun);
    assert_eq!(app_items(&v), [etc_bind()]);
    up(&client, tenant())
        .await
        .expect("the tenant keeps the baseline");

    // Dropping the bind leaves the ceiling as it was; the tenant may put it
    // back.
    write_compose(PLAIN);
    up(&client, tenant())
        .await
        .expect("a tenant may drop an item");
    let v = view(&client, tenant()).await;
    assert_eq!(v.origin, BaselineOrigin::AdminRun);
    assert_eq!(app_items(&v), [etc_bind()]);
    write_compose(ETC_ONLY);
    up(&client, tenant())
        .await
        .expect("the tenant restores the bind up to the ceiling");

    // The definition pin: the admin's privileged service, then another
    // command on it.
    write_compose(&privileged_with("600"));
    up(&client, helper::admin())
        .await
        .expect("the admin's privileged service");
    let v = view(&client, tenant()).await;
    assert_eq!(app_items(&v), [privileged()]);
    assert!(v.services["app"].definition_digest.is_some());
    up(&client, tenant())
        .await
        .expect("the tenant keeps the unchanged privileged service");
    write_compose(&privileged_with("700"));
    let e = up(&client, tenant())
        .await
        .expect_err("a changed command on the admin's privileged service");
    assert!(
        bind_denied(&e)
            .iter()
            .any(|(s, _, _, r)| s == "app" && r == "capability:privileged"),
        "{e:?}"
    );
    // Dropped (with the command changed in the same run), then restored: only
    // the approved definition admits `privileged` again.
    write_compose(&PLAIN.replace("\"600\"", "\"700\""));
    up(&client, tenant())
        .await
        .expect("a tenant may drop the elevated item");
    let e = up_with(&client, tenant(), &privileged_with("700"))
        .await
        .expect_err("privileged restored with another command");
    assert!(
        bind_denied(&e)
            .iter()
            .any(|(s, _, _, r)| s == "app" && r == "capability:privileged"),
        "{e:?}"
    );
    up_with(&client, tenant(), &privileged_with("600"))
        .await
        .expect("privileged restored in the approved definition");
    let v = view(&client, tenant()).await;
    assert_eq!(v.origin, BaselineOrigin::AdminRun);
    assert_eq!(app_items(&v), [privileged()]);

    // Seeding: no record, a container the owner started by hand. The seed
    // keeps only what is not elevated (`SYS_NICE`); the privileged flag and
    // the `/etc` bind are elevated, so a seed never holds them (D12).
    write_compose(SEEDED);
    compose_run(
        &client,
        json!({"project": PROJECT, "verb": "down", "role": helper::admin()}),
    )
    .await
    .expect("the admin's down");
    clear_baseline(PROJECT);
    // Started by hand the way the owner would over ssh: `docker compose up`
    // itself, so the container carries every label compose writes. A plain
    // `docker run` named like compose's container lacks the config hash,
    // which compose ignores a container without: the admin's `up` below
    // would then try to create a second `ratchet-app-1` and fail on the
    // name.
    guest_root_ok(&format!("docker compose -p {PROJECT} -f {FILE} up -d"));
    let v = view(&client, tenant()).await;
    assert!(!v.exists, "a preview");
    assert_eq!(v.origin, BaselineOrigin::Seed);
    let items = app_items(&v);
    assert!(items.iter().any(is_sys_nice), "{items:?}");
    assert!(!items.contains(&etc_bind()), "{items:?}");
    assert!(!items.contains(&privileged()), "{items:?}");

    // The tenant's report judges with the seed and writes nothing: the
    // capability is kept, the elevated items are refused.
    let report = call::<ComposeConfig>(&client, json!({"project": PROJECT, "role": tenant()}))
        .await
        .expect("compose.config");
    let refused: Vec<_> = report
        .host_paths
        .iter()
        .filter(|p| !p.allowed)
        .map(|p| (p.path.clone(), p.rule.clone()))
        .collect();
    assert!(
        refused.iter().any(|(_, r)| r == "capability:privileged"),
        "{refused:?}"
    );
    assert!(refused.iter().any(|(p, _)| p == "/etc"), "{refused:?}");
    assert!(
        !refused.iter().any(|(p, _)| p.contains("SYS_NICE")),
        "{refused:?}"
    );
    assert_eq!(
        guest_root_ok(&format!(
            "test -e {} && echo yes || echo no",
            baseline_file(PROJECT)
        ))
        .trim(),
        "no",
        "a report writes no record"
    );

    // The tenant's up is refused the elevated items the seed did not keep.
    let e = up(&client, tenant())
        .await
        .expect_err("a seeded privileged service, for a tenant");
    let refused = bind_denied(&e);
    assert!(
        refused
            .iter()
            .any(|(s, _, _, r)| s == "app" && r == "capability:privileged"),
        "{refused:?}"
    );

    // An admin up records them, pinned to the definition; the tenant then
    // keeps the unchanged service.
    up(&client, helper::admin())
        .await
        .expect("the admin's up of the seeded service");
    let v = view(&client, tenant()).await;
    assert!(v.exists);
    assert_eq!(v.origin, BaselineOrigin::AdminRun);
    let items = app_items(&v);
    assert!(items.contains(&etc_bind()), "{items:?}");
    assert!(items.contains(&privileged()), "{items:?}");
    assert!(items.iter().any(is_sys_nice), "{items:?}");
    assert!(v.services["app"].definition_digest.is_some());
    up(&client, tenant())
        .await
        .expect("the tenant keeps what the admin recorded");
}

/// `compose.baseline_forget`, the admin's deletion of a project's whole
/// baseline record, on the real helper:
///
/// - a tenant is `denied` (rule `admin_only`) and the record stays;
/// - with no `dir` the project must be gone: the helper refuses a project
///   that still exists (`conflict`, reason `project_exists`);
/// - with the directory's lock unit it deletes the record without looking
///   the project up, and a repeat is `removed: false`;
/// - an orphan record (no project of that name on the node, no `dir`) is
///   deleted, the file included, whatever it holds.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_baseline_forget() {
    let client = helper::client();
    guest_root_ok("docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21");
    let _restore = RestoreCompose;
    let _cleanup = ProjectCleanup(PROJECT);
    clear_baseline(PROJECT);
    let exists = |project: &str| {
        let out = guest_root_ok(&format!(
            "test -e {} && echo yes || echo no",
            baseline_file(project)
        ));
        hlctrl_core::line::strip_line_ending(&out).to_string()
    };

    write_compose(ETC_ONLY);
    up(&client, helper::admin()).await.expect("the admin's up");
    assert_eq!(exists(PROJECT), "yes");

    let e = call::<ComposeBaselineForget>(
        &client,
        json!({"project": PROJECT, "role": tenant(), "dir": PROJECT}),
    )
    .await
    .expect_err("a tenant forgets nothing");
    assert!(
        matches!(&e, HlError::Denied { data, .. } if data["rule"] == "admin_only"),
        "{e:?}"
    );
    assert_eq!(exists(PROJECT), "yes");

    let e = call::<ComposeBaselineForget>(
        &client,
        json!({"project": PROJECT, "role": helper::admin()}),
    )
    .await
    .expect_err("the project still exists");
    match &e {
        HlError::Helper { error, .. } => {
            assert_eq!(error.kind, ErrorKind::Conflict, "{error:?}");
            assert_eq!(
                error.data_str("reason"),
                Some("project_exists"),
                "{error:?}"
            );
        }
        other => panic!("expected the helper's conflict, got {other:?}"),
    }
    assert_eq!(exists(PROJECT), "yes");

    let forgot = |dir: Option<&str>| {
        let mut p = json!({"project": PROJECT, "role": helper::admin()});
        if let Some(d) = dir {
            p["dir"] = json!(d);
        }
        call::<ComposeBaselineForget>(&client, p)
    };
    assert!(forgot(Some(PROJECT)).await.expect("forget").removed);
    assert_eq!(exists(PROJECT), "no");
    assert!(!forgot(Some(PROJECT)).await.expect("a repeat").removed);

    // An orphan: a record file for a project no directory defines.
    let ghost = baseline_file("ghostly");
    guest_root_ok(&format!(
        "install -d -m 0700 /var/lib/hlctrl-priv/baseline && install -m 0600 /dev/null {ghost}"
    ));
    let r = call::<ComposeBaselineForget>(
        &client,
        json!({"project": "ghostly", "role": helper::admin()}),
    )
    .await
    .expect("an orphan record is forgotten");
    assert!(r.removed);
    assert_eq!(exists("ghostly"), "no");
}
