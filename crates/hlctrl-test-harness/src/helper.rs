//! Reaching the node helper (`hlctrl-priv`) in the test VM.
//!
//! `integration/scripts/provision-helper.sh` installs the helper, its units and
//! policy, and the `hlctrl` account (whose key is the VM's test key). Suites
//! reach it the way the controller does: a pooled SSH session as `hlctrl`, one
//! session channel per connection running the forced relay (§3.2 of
//! `docs/decisions/node-privileged-helper.md`). Setup and after-the-fact checks
//! on the guest go through [`guest_root`], as the login user with sudo, never
//! through the helper under test.

use std::sync::Arc;
use std::time::Duration;

use hlctrl_core::HlError;
use hlctrl_core::priv_client::{HelperConn, PrivClient, PrivTransport, RelayTransport};
use hlctrl_core::ssh::{OpenSshRunner, SshOpts};
use hlctrl_core::ssh_pool::SessionPool;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ssh::{self, SshOutput};
use crate::vm::{VmNode, vm_node};

/// The policy's `peer_uid` (`integration/helper/policy.yaml`).
pub const HLCTRL_UID: u32 = 970;

/// The `admin` role, as the CLI and an operator session send it.
pub fn admin() -> hlctrl_core::priv_client::proto::Role {
    hlctrl_core::priv_client::proto::Role::Admin
}

/// A tenant confined to `projects`, with an empty allowance, as a grant
/// session sends it.
///
/// # Panics
///
/// On a name that is not a project name, or a repeated one: a test bug.
pub fn tenant(projects: &[&str]) -> hlctrl_core::priv_client::proto::Role {
    use hlctrl_core::priv_client::proto::{ProjectSet, Role, types::ProjectName};
    let names: Vec<ProjectName> = projects
        .iter()
        .map(|p| ProjectName::parse(p).expect("a project name"))
        .collect();
    Role::tenant(ProjectSet::try_from(names).expect("a project set"))
}

/// A tenant confined to `projects` and holding `allowance`, as a grant session
/// with that allowance sends it.
///
/// # Panics
///
/// As [`tenant`].
pub fn tenant_with(
    projects: &[&str],
    allowance: hlctrl_core::priv_client::proto::Allowance,
) -> hlctrl_core::priv_client::proto::Role {
    use hlctrl_core::priv_client::proto::{ProjectSet, Role, TenantRole, types::ProjectName};
    let names: Vec<ProjectName> = projects
        .iter()
        .map(|p| ProjectName::parse(p).expect("a project name"))
        .collect();
    Role::Tenant(Box::new(TenantRole::new(
        ProjectSet::try_from(names).expect("a project set"),
        allowance,
    )))
}

/// [`tenant_with`] for an allowance written as its wire JSON
/// (`{"all": {..}, "services": {"web": {..}}, "exec_privileged": true}`), so a
/// test reads like the request it sends.
///
/// # Panics
///
/// On JSON that is not an allowance (an unknown field, an invalid value): a
/// test bug.
pub fn tenant_allowing(
    projects: &[&str],
    allowance: Value,
) -> hlctrl_core::priv_client::proto::Role {
    let allowance = serde_json::from_value(allowance.clone())
        .unwrap_or_else(|e| panic!("not an allowance ({e}): {allowance}"));
    tenant_with(projects, allowance)
}

/// The account the helper suites connect as: `VM_HELPER_USER`, default
/// `hlctrl`.
pub fn helper_user() -> String {
    std::env::var("VM_HELPER_USER").unwrap_or_else(|_| "hlctrl".to_string())
}

/// A fresh session pool for the VM. One per test: an `openssh` session is
/// bound to the tokio runtime that opened it, and each `#[tokio::test]` has
/// its own.
pub fn pool(vm: &VmNode) -> Arc<SessionPool> {
    SessionPool::new(SshOpts {
        port: Some(vm.port),
        identity_file: Some(vm.ssh_key_path.clone()),
        strict_host_checking: false,
        connect_timeout: 15,
        command_timeout: Some(Duration::from_secs(300)),
        ..Default::default()
    })
    .expect("SSH control directory")
}

/// The controller's client for the VM's helper, as [`helper_user`].
pub fn client() -> PrivClient {
    let vm = vm_node();
    PrivClient::for_node(&pool(vm), &helper_user(), &vm.host)
}

/// A runner over its own pool, for controller code that takes one
/// (`ZfsManager`, the compose engine).
pub fn runner() -> Arc<OpenSshRunner> {
    Arc::new(OpenSshRunner::new(pool(vm_node())))
}

/// One raw connection to the helper through the real relay channel, for the
/// cases the typed client cannot express (a malformed or oversized request,
/// an unknown method). The pool is returned with it: dropping the pool
/// closes the session.
pub async fn raw_connection() -> (Arc<SessionPool>, HelperConn) {
    let vm = vm_node();
    let pool = pool(vm);
    let transport = RelayTransport::new(pool.clone(), helper_user(), vm.host.clone());
    let conn = transport
        .connect()
        .await
        .unwrap_or_else(|e| panic!("connecting to the helper through the relay: {e:?}"));
    (pool, conn)
}

/// Send `bytes` on a fresh raw connection, half-close it, and return every
/// line the helper wrote before it closed, parsed as JSON. Bounded by 60 s.
pub async fn raw_exchange(bytes: &[u8]) -> Vec<Value> {
    let (_pool, mut conn) = raw_connection().await;
    // The helper may answer and close before reading everything (a parse
    // error closes); a failed write is then not the answer, the read is.
    let _ = conn.write.write_all(bytes).await;
    // Closing the channel's stdin is the half-close: the relay passes it on
    // to the helper as the socket's EOF. A pipe's `shutdown` closes nothing.
    drop(std::mem::replace(
        &mut conn.write,
        Box::new(tokio::io::sink()),
    ));
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), conn.read.read_to_end(&mut out))
        .await
        .expect("the helper answered within 60 s")
        .ok();
    out.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            serde_json::from_slice(l).unwrap_or_else(|e| {
                panic!(
                    "helper line is not JSON ({e}): {}",
                    String::from_utf8_lossy(l)
                )
            })
        })
        .collect()
}

/// The `error.data.kind` of a raw response line, if it is an error.
pub fn raw_error_kind(response: &Value) -> Option<&str> {
    response.pointer("/error/data/kind").and_then(Value::as_str)
}

/// The helper error kind an [`HlError`] carries (§4.5), as its wire name.
///
/// Kinds with a dedicated `HlError` variant map back to their kind; every
/// other kind is kept whole in `HlError::Helper`.
pub fn kind(e: &HlError) -> String {
    match e {
        HlError::Denied { .. } => "denied".into(),
        HlError::NotFound { .. } => "not_found".into(),
        HlError::Locked { .. } => "locked".into(),
        HlError::StaleRead { .. } => "stale_read".into(),
        HlError::ValidationFailed { .. } => "validation_failed".into(),
        HlError::InvalidInput { .. } => "invalid_input".into(),
        HlError::Schema { .. } => "schema".into(),
        HlError::UnsupportedOperation { .. } => "unsupported_operation".into(),
        HlError::Helper { error, .. } => error.kind.as_str().to_string(),
        other => format!("<not a helper error: {other:?}>"),
    }
}

/// `data` of a helper error, for the kinds that carry it.
pub fn data(e: &HlError) -> serde_json::Map<String, Value> {
    match e {
        HlError::Denied { data, .. }
        | HlError::NotFound { data, .. }
        | HlError::Locked { data, .. } => data.clone(),
        HlError::Helper { error, .. } => error.data.clone(),
        _ => serde_json::Map::new(),
    }
}

/// Assert `e` is a helper error of `want`, and return its data.
#[track_caller]
pub fn expect_kind(e: &HlError, want: &str) -> serde_json::Map<String, Value> {
    assert_eq!(kind(e), want, "wrong error kind: {e:?}");
    data(e)
}

/// Assert `e` is `denied` with rule `rule`.
#[track_caller]
pub fn expect_denied(e: &HlError, rule: &str) {
    let d = expect_kind(e, "denied");
    assert_eq!(
        d.get("rule").and_then(Value::as_str),
        Some(rule),
        "wrong denied rule: {e:?}"
    );
}

/// Run `cmd` on the guest as root (the login user has passwordless sudo).
/// For setup and for checking the guest after a refusal; never the path
/// under test.
pub fn guest_root(cmd: &str) -> SshOutput {
    let quoted = cmd.replace('\'', r"'\''");
    ssh::ssh(vm_node(), &format!("sudo sh -c '{quoted}'"))
}

/// [`guest_root`], panicking unless it exits 0; returns stdout.
#[track_caller]
pub fn guest_root_ok(cmd: &str) -> String {
    let out = guest_root(cmd);
    assert!(
        out.status == 0,
        "guest command failed (exit {}): {cmd}\nstdout: {}\nstderr: {}",
        out.status,
        out.stdout,
        out.stderr
    );
    out.stdout
}

/// `stat -c '%u %g %a %h'` of a guest path: `(uid, gid, mode in octal, nlink)`.
#[track_caller]
pub fn guest_stat(path: &str) -> (u32, u32, String, u64) {
    let out = guest_root_ok(&format!("stat -c '%u %g %a %h' -- '{path}'"));
    let f: Vec<&str> = out.split_whitespace().collect();
    assert_eq!(f.len(), 4, "stat output: {out:?}");
    (
        f[0].parse().unwrap(),
        f[1].parse().unwrap(),
        f[2].to_string(),
        f[3].parse().unwrap(),
    )
}

/// sha256 of a guest file, as `sha256sum` prints it.
#[track_caller]
pub fn guest_sha256(path: &str) -> String {
    let out = guest_root_ok(&format!("sha256sum -- '{path}'"));
    out.split_whitespace()
        .next()
        .expect("sha256sum output")
        .to_string()
}

/// Whether a guest path exists (without following a final symlink).
pub fn guest_exists(path: &str) -> bool {
    guest_root(&format!("test -e '{path}' || test -L '{path}'")).status == 0
}
