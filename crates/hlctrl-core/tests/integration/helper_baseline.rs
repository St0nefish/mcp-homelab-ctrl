//! Helper VM suite, the baseline ratchet (`two-caller-roles.md`, "Tenant
//! allowances and the ratchet"): an admin run records a project's
//! out-of-scope items, a tenant keeps them and can only drop them, a
//! changed definition loses an elevated item, and a project with no record
//! is seeded from its containers.
//!
//! Every test is `#[ignore]` + `#[serial]`. Run via:
//!   cargo test -p hlctrl-core --test integration helper_baseline -- --ignored --test-threads=1

use hlctrl_core::HlError;
use hlctrl_core::priv_client::PrivClient;
use hlctrl_core::priv_client::proto::Role;
use hlctrl_core::priv_client::proto::docker_ops::{
    BaselineOrigin, BaselineView, ComposeBaseline, ComposeConfig,
};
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

/// A privileged service; `command` varies.
fn privileged_with(command: &str) -> String {
    format!(
        "services:\n  app:\n    image: alpine:3.21\n    command: [\"sleep\", \"{command}\"]\n    privileged: true\n"
    )
}

/// The whole ratchet on the real compose renderer:
///
/// - with no record and no container a tenant is refused a service binding
///   `/etc`; an admin `up` records the bind, and the tenant's `up` then
///   passes;
/// - a tenant that drops the bind shrinks the baseline, and re-adding it is
///   refused;
/// - a tenant keeps the admin's privileged service while its definition is
///   unchanged, and is refused `capability:privileged` once it changes
///   `command` (the definition pin, R2);
/// - with no record, the baseline is seeded from a container started over
///   ssh: `compose.baseline` previews it, `compose.config` judges with it and
///   writes nothing, and the tenant's `up` passes and records it.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_baseline_ratchet() {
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

    // Dropping the bind shrinks the baseline; it does not come back.
    write_compose(PLAIN);
    up(&client, tenant())
        .await
        .expect("a tenant may drop an item");
    let v = view(&client, tenant()).await;
    assert_eq!(v.origin, BaselineOrigin::TenantNarrow);
    assert_eq!(app_items(&v), Vec::<Value>::new());
    write_compose(ETC_ONLY);
    let e = up(&client, tenant())
        .await
        .expect_err("a dropped bind, re-added by a tenant");
    assert!(
        bind_denied(&e)
            .iter()
            .any(|(s, _, p, _)| s == "app" && p == "/etc"),
        "{e:?}"
    );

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

    // Seeding: no record, a container the owner started by hand.
    write_compose(PRIVILEGED_WITH_ETC);
    compose_run(
        &client,
        json!({"project": PROJECT, "verb": "down", "role": helper::admin()}),
    )
    .await
    .expect("the admin's down");
    clear_baseline(PROJECT);
    guest_root_ok(&format!(
        "docker run -d --name {PROJECT}-app-1 --privileged -v /etc:/host-etc:ro \
         --label com.docker.compose.project={PROJECT} \
         --label com.docker.compose.service=app \
         --label com.docker.compose.container-number=1 \
         --label com.docker.compose.oneoff=False \
         alpine:3.21 sleep 600"
    ));
    let v = view(&client, tenant()).await;
    assert!(!v.exists, "a preview");
    assert_eq!(v.origin, BaselineOrigin::Seed);
    let items = app_items(&v);
    assert!(items.contains(&etc_bind()), "{items:?}");
    assert!(items.contains(&privileged()), "{items:?}");

    let report = call::<ComposeConfig>(&client, json!({"project": PROJECT, "role": tenant()}))
        .await
        .expect("compose.config");
    assert!(report.ok, "{:?}", report.error);
    let refused: Vec<_> = report.host_paths.iter().filter(|p| !p.allowed).collect();
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(
        guest_root_ok(&format!(
            "test -e {} && echo yes || echo no",
            baseline_file(PROJECT)
        ))
        .trim(),
        "no",
        "a report writes no record"
    );

    up(&client, tenant())
        .await
        .expect("the tenant keeps the seeded baseline");
    let v = view(&client, tenant()).await;
    assert!(v.exists);
    assert_eq!(v.origin, BaselineOrigin::Seed);
    let items = app_items(&v);
    assert!(items.contains(&etc_bind()), "{items:?}");
    assert!(items.contains(&privileged()), "{items:?}");
}
