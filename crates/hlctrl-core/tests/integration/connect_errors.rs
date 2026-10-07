//! VM integration tests: a connect failure says *why* it failed.
//!
//! Every test is `#[ignore]` + `#[serial]` and requires a live QEMU VM (for its
//! host, key and a port nothing listens on). Run via:
//!   cargo test -p hlctrl-core --test integration connect_errors -- --ignored --test-threads=1
//!
//! The real ssh client supplies the text, so these run against the actual
//! `openssh` error chain that unit tests cannot construct.

use serial_test::serial;

use crate::common::vm::vm_node;

use hlctrl_core::error::{SshError, error_chain};
use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::{OpenSshRunner, SshOpts, SshRunner};
use hlctrl_core::ssh_pool::SessionPool;

fn runner_on_port(port: u16) -> OpenSshRunner {
    let vm = vm_node();
    OpenSshRunner::new(
        SessionPool::new(SshOpts {
            port: Some(port),
            identity_file: Some(vm.ssh_key_path.clone()),
            strict_host_checking: false,
            connect_timeout: 5,
            ..Default::default()
        })
        .expect("SSH control directory"),
    )
}

async fn connect_failure(host: &str, port: u16) -> SshError {
    let cmd = RemoteCmd::new("true").expect("`true` is quotable");
    runner_on_port(port)
        .run_remote(host, &vm_node().user, &cmd)
        .await
        .expect_err("the connection must fail")
}

/// A name that can never resolve (RFC 6761 `.invalid`) reports the resolver
/// failure, not just "failed to connect".
#[tokio::test]
#[ignore]
#[serial]
async fn test_unresolvable_host_names_the_resolver_failure() {
    let err = connect_failure("no-such-host.invalid", vm_node().port).await;
    assert!(matches!(err, SshError::Connection { .. }), "got: {err:?}");
    let shown = error_chain(&err);
    assert!(
        shown.contains("Could not resolve hostname"),
        "the resolver failure must reach the caller: {shown}"
    );
}

/// A port nothing listens on reports the refusal, and keeps the
/// `ConnectionRefused` kind rather than only its text.
#[tokio::test]
#[ignore]
#[serial]
async fn test_refused_port_names_the_refusal() {
    let err = connect_failure(&vm_node().host, 65432).await;
    assert!(matches!(err, SshError::Connection { .. }), "got: {err:?}");
    let shown = error_chain(&err);
    assert!(
        shown.contains("Connection refused"),
        "the refusal must reach the caller: {shown}"
    );
    let kind = std::error::Error::source(&err)
        .and_then(|s| s.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind);
    assert_eq!(kind, Some(std::io::ErrorKind::ConnectionRefused), "{err:?}");
}
