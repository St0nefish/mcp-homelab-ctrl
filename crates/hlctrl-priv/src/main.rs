//! `hlctrl-priv`: the node helper binary.
//!
//! `hlctrl-priv serve` is started by `hlctrl-priv@.service` once per
//! connection on `/run/hlctrl-priv.sock` (§3.3): the accepted socket is fd 0
//! and fd 1.
//!
//! `hlctrl-priv relay` is sshd's `ForceCommand` for the `hlctrl` login
//! (§3.1): it runs as `hlctrl` and copies the SSH channel to and from that
//! socket (§3.2).

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::Arc;

use hlctrl_priv::fsops::accounts::AccountDb;
use hlctrl_priv::lock::{LockDirs, Locker};
use hlctrl_priv::ops::policy::{
    self, CONFIG_DIR_ENV, CONFIG_URL_ENV, RECOVERY_PEER_ACCOUNT, SyncConfig,
};
use hlctrl_priv::ops::{Runtime, RuntimePolicySource, register_all};
use hlctrl_priv::policy::load::{
    CheckOpts, FailedPolicySource, LoadConfig, POLICY_PATH_ENV, check, load,
};
use hlctrl_priv::proto::types::AccountName;
use hlctrl_priv::proto::version::BUILD_VERSION;
use hlctrl_priv::proto::{HELPER_SOCKET_PATH, RELAY_EXIT_UNAVAILABLE};
use hlctrl_priv::relay::{self, RelayError};
use hlctrl_priv::server::{Dispatcher, PolicySource, ProbedHost, Server};

const USAGE: &str = "\
usage: hlctrl-priv serve
       hlctrl-priv relay
       hlctrl-priv --version
       hlctrl-priv check-policy <path> [--no-owner-check] [--no-host-check]

check-policy runs the helper's startup validation of the policy file <path>, read
exactly as named. The policy is YAML (no anchors or aliases, no duplicate keys, one
document): a <path> whose file name does not end in .yaml or .yml is refused.
The file must be a regular file (no symlink), at most 1 MiB, not group- or
other-writable and owned by root, and must parse and validate. It never looks at
the directories above the file, /proc/sys/fs/protected_hardlinks or /run/hlctrl-priv;
`serve` checks those. It also checks that peer_uid exists in /etc/passwd and that
every root is an existing directory reached without a symlink.
  --no-owner-check  skip only the check that the file is owned by root (the
                    group/other-writable check still applies)
  --no-host-check   skip only the peer_uid-in-/etc/passwd check and the roots-exist
                    check; the file and policy validation still apply
exit status: 0 valid (the file read is printed), 1 refused (the typed error is
printed), 2 usage

serve reads the policy from /etc/hlctrl/policy.yaml, or from the absolute path in
HLCTRL_POLICY_PATH, which must end in .yaml or .yml as check-policy's <path> does;
every directory above that file must be root-owned and not group- or
other-writable. When the policy does not load, serve answers only meta.hello
and policy.sync, and only to root and the hlctrl account.

policy.sync creates the config clone itself when none exists and HLCTRL_CONFIG_URL
names the repository (https://, ssh:// or file://): it clones shallow and sparse
into HLCTRL_CONFIG_DIR (default /var/lib/hlctrl-config), which must hold the
configured policy as <dir>/nodes/<host>/policy.yaml. An existing
clone is never touched.

relay copies stdin/stdout to and from /run/hlctrl-priv.sock until the helper
closes it. It takes no arguments and reads nothing from the environment.
exit status: 0 the helper closed, 1 an I/O error, 69 the socket could not be
connected to (nothing was written to stdout)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["serve"] => serve(),
        ["relay"] => relay(),
        ["--version" | "-V"] => {
            println!("hlctrl-priv {BUILD_VERSION}");
            ExitCode::SUCCESS
        }
        ["--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        ["check-policy", path, flags @ ..] => check_policy(path, flags),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// `check-policy <path>`: the helper's startup validation of the policy file,
/// against `path`. Exit 0 when it would load, 1 with the typed error printed
/// otherwise. `--no-owner-check` accepts a file not owned by root (one not yet
/// installed); `--no-host-check` accepts a `peer_uid` absent from the passwd
/// file and roots absent from the disk.
fn check_policy(path: &str, flags: &[&str]) -> ExitCode {
    let mut opts = CheckOpts::default();
    for flag in flags {
        match *flag {
            "--no-owner-check" => opts.skip_owner = true,
            "--no-host-check" => opts.skip_host = true,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let mut config = LoadConfig::production();
    config.policy_path = path.to_string();
    match check(&config, opts) {
        Ok(checked) => {
            println!("policy ok: {}", checked.path);
            for w in checked.policy.warnings() {
                println!("warning: {w}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("policy refused: {e}\n{e:?}");
            ExitCode::FAILURE
        }
    }
}

/// The connection's two halves, taken from fd 0 and fd 1 as systemd passes
/// them (`StandardInput=socket`, `StandardOutput=socket`).
fn stdio_socket() -> std::io::Result<(UnixStream, UnixStream)> {
    let read = std::io::stdin().as_fd().try_clone_to_owned()?;
    let write = std::io::stdout().as_fd().try_clone_to_owned()?;
    Ok((UnixStream::from(read), UnixStream::from(write)))
}

/// `relay`: the SSH channel (fd 0 and fd 1) to and from the helper's
/// socket. stdin and stdout are taken as raw fds, so nothing is buffered on
/// the way through.
fn relay() -> ExitCode {
    let fds = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .and_then(|i| Ok((i, std::io::stdout().as_fd().try_clone_to_owned()?)));
    let (input, output) = match fds {
        Ok((i, o)) => (std::fs::File::from(i), std::fs::File::from(o)),
        Err(e) => {
            eprintln!("hlctrl-priv relay: cannot take fd 0/1: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut output = output;
    match relay::run(std::path::Path::new(HELPER_SOCKET_PATH), input, &mut output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e @ RelayError::Connect { .. }) => {
            eprintln!("hlctrl-priv relay: {e}");
            ExitCode::from(RELAY_EXIT_UNAVAILABLE)
        }
        Err(e @ RelayError::Io(_)) => {
            eprintln!("hlctrl-priv relay: {e}");
            ExitCode::FAILURE
        }
    }
}

fn serve() -> ExitCode {
    let (read, write) = match stdio_socket() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("hlctrl-priv: cannot take the connection from fd 0/1: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Every handler that locks takes a clone of `locker` (§9).
    // The platform and the programs are probed once per process (§6.5).
    let host = ProbedHost::probe();
    // A bad HLCTRL_POLICY_PATH refuses every call, like any other load failure.
    let (config, path_error) =
        match LoadConfig::from_env_value(std::env::var_os(POLICY_PATH_ENV).as_deref()) {
            Ok(config) => (config, None),
            Err(e) => (LoadConfig::production(), Some(e)),
        };
    let locker = Locker::new(config.lock_dirs.clone().unwrap_or_else(LockDirs::system));
    let mut dispatcher = Dispatcher::new();
    hlctrl_priv::lock::register(&mut dispatcher, &locker);
    // `policy.sync` needs no loaded policy: it is served with the policy and,
    // when the policy does not load, as the one recovery op, so that a sync
    // can repair it.
    let sync = Arc::new(
        SyncConfig::new(config.clone(), host.programs().clone()).with_bootstrap_env(
            std::env::var_os(CONFIG_DIR_ENV).as_deref(),
            std::env::var_os(CONFIG_URL_ENV).as_deref(),
        ),
    );
    policy::register(&mut dispatcher, &sync);
    let mut recovery = Dispatcher::new();
    policy::register(&mut recovery, &sync);
    // The policy is loaded once per process (§3.5). A load failure leaves
    // the file ops unregistered and the server refusing every call with the
    // cause (§5.4); later segments register their ops on the same runtime.
    let loaded = match path_error {
        Some(e) => Err(e),
        None => load(&config),
    };
    let policy: Box<dyn PolicySource> = match loaded {
        Ok(loaded) => {
            // Stderr goes to the journal.
            for w in loaded.policy.warnings() {
                eprintln!("hlctrl-priv: policy {}: {w}", loaded.path);
            }
            let rt = Arc::new(Runtime::new(
                loaded,
                locker.clone(),
                host.programs().clone(),
            ));
            register_all(&mut dispatcher, &rt);
            Box::new(RuntimePolicySource(rt))
        }
        Err(e) => Box::new(FailedPolicySource(e)),
    };
    let server = Server::new(policy, Box::new(host), dispatcher)
        .with_sessions(Box::new(locker))
        .with_recovery(recovery, recovery_peer_uid());
    server.serve(read, write);
    ExitCode::SUCCESS
}

/// The uid of [`RECOVERY_PEER_ACCOUNT`] in the passwd file: the non-root
/// peer the recovery ops are served to when the policy does not load. `None`
/// (root only) when the account or the file cannot be read.
fn recovery_peer_uid() -> Option<u32> {
    let name = AccountName::parse(RECOVERY_PEER_ACCOUNT).ok()?;
    AccountDb::system().uid_of(&name).ok().flatten()
}
