# Wave 0b Implementation Blueprint — openssh Crate Migration

**Status:** Historical decision record — implemented. This was the pre-implementation
blueprint for migrating `hlctrl-core::ssh` off hand-rolled `ssh`/`rsync` subprocess
management onto the `openssh` crate's native-mux transport. The migration is complete:
`crates/hlctrl-core/src/ssh.rs` implements `OpenSshRunner` and `classify_openssh_error`
exactly as designed, and `crates/hlctrl-core/src/ssh_pool.rs` implements the `SessionPool`
this document specifies (two-level locking, lazy connect, `get_or_connect`). Kept for the
API-mapping and error-classification rationale still worth citing, not as a contract for
future work.

**Target crate:** `openssh` v0.11.x (jonhoo/openssh-rs)
**Scope:** `crates/hlctrl-core/src/ssh.rs`, `crates/hlctrl-core/src/error.rs`,
`crates/hlctrl-deploy/src/error.rs`, `crates/hlctrl-deploy/src/ssh_push.rs`,
`crates/hlctrl-deploy/src/storage/zfs.rs`, `crates/hlctrl-deploy/src/storage/btrfs.rs`,
plus the deploy entry point that constructs the runner.

> IMPORTANT: This blueprint was written from research; **verify every `openssh` API
> against docs.rs / context7 before writing code** (method names, `Child`/`OwningCommand`
> shapes, `control_socket`, the mux connect path). Adapt where the live API differs.
> Full runtime behavior (multiplexing, rsync-over-mux-socket, TOFU, streaming) can only
> be validated by the CI integration job that boots the real charlie VM — locally, get
> compile + unit tests (MockSshRunner) green.

---

## 1. openssh API Mapping

### 1.1 Feature selection — use `native-mux`

```toml
openssh = { version = "0.11", default-features = false, features = ["native-mux"] }
```

`process-mux` (default) forks a local `ssh` per command and its `Error::Disconnected`
re-introduces the exact exit-255 ambiguity we are removing. `native-mux` speaks the
OpenSSH mux protocol directly: transport failures surface as `Error::SshMux`/`Error::Connect`
*before* an exit code, while a remote process exiting 255 comes back as `Ok(output)` with
`code == Some(255)`. That structural split is the 255-disambiguation fix. Exclude
`process-mux` via `default-features = false`.

### 1.2 SshOpts → SessionBuilder

| SshOpts field | SessionBuilder method | Notes |
|---|---|---|
| user (at call site) | `.user(user)` | |
| port: Option<u16> | `.port(port)` | conditional |
| identity_file: Option<PathBuf> | `.keyfile(path)` | |
| connect_timeout | `.connect_timeout(Duration)` | |
| server_alive_interval | `.server_alive_interval(Duration)` | |
| server_alive_count_max | (no direct method) | openssh default is 3 == current value; drop the field with a comment |
| control_persist | `.control_persist(...)` | openssh manages; field can be removed |
| strict_host_checking: bool | `.known_hosts_check(KnownHosts::Strict | ::Add)` | true→Strict, false→Add |

### 1.3 Session / command shapes (verify against docs)

- Establish: `SessionBuilder::default()....control_directory("/tmp/homelab-ctrl-ssh-<pid>").connect_mux(host).await?`
- Buffered: `session.shell(command).output().await?` → `std::process::Output`
- Streaming: `session.arc_command("sh").arg("-c").arg(command).stdout(piped).stderr(piped).stdin(null).spawn().await?` → `Child<Arc<Session>>`; `child.stdout().take()` / `child.stderr().take()` implement tokio `AsyncRead` → reuse the existing pump loop.
- Stdin: same but `.stdin(piped)`, `child.stdin().take()`, spawn a writer task then `wait_with_output`.
- Control socket: `session.control_socket() -> &Path` for rsync/git reuse.

Use `session.shell(cmd)` (wraps in `sh -c`) for all current callers — they pass full
shell pipelines, not bare programs. Use `arc_command` for spawned children so the `Child`
owns an `Arc<Session>` and does not borrow the pooled session.

---

## 2. Session Lifetime & Ownership — the crux

An `openssh::Session` is a **live** multiplexed connection (unlike today's stateless
`SystemSshRunner`). It must survive a whole deploy and be shared by SshPush/Zfs/Btrfs.

Introduce a `SessionPool` in `hlctrl-core/src/ssh_pool.rs`:

```text
pub struct NodeKey { user: String, host: String, port: u16 } // None→22
type PooledSession = Arc<Mutex<Option<openssh::Session>>>;
pub struct SessionPool { opts: SshOpts, sessions: Mutex<HashMap<NodeKey, PooledSession>> }
```

- `get_or_connect(user, host)`: lock the map only long enough to find/insert the slot,
  then lock the slot's inner `Mutex<Option<Session>>` to connect lazily (never hold the
  map lock across a slow TCP connect).
- After retrieving a cached session call `session.check().await`; on `Err`, replace the
  slot with a fresh connect (handles a node rebooting mid-deploy).
- `close_all()` iterates and `session.close().await` (log errors, don't propagate).
- Owned once at the deploy entry point as `Arc<SessionPool>`, injected into the runner.
- NodeKey includes port → the 2.8 collision cannot recur.

---

## 3. Trait + impl

Keep the `SshRunner` trait and `MockSshRunner` unchanged. Replace `SystemSshRunner` with
`OpenSshRunner { pool: Arc<SessionPool> }`.

- `run_remote` → pool.get_or_connect → `session.shell(cmd).output()` → classify (see §4).
- `run_remote_streaming` → spawn via `arc_command` + reuse `pump_child` (refactor it to take
  `impl AsyncRead` handles rather than `tokio::process::Child` so it is backend-agnostic).
- `run_remote_with_stdin` → spawn piped + writer task + `wait_with_output`.
- Delete `build_args`, `control_path_hash`, `ensure_control_dir` (openssh owns ControlPath).

Add a trait method (default `None`) for subprocess reuse:

```text
fn control_socket(&self) -> Option<&std::path::Path> { None }
```

---

## 4. New SshError model + structural DeployError

Rename `SshError::Command` → `RemoteExit { node, code, stderr }`; keep `Connection`,
`Quote`; add `Signaled { node }`, `Spawn { node, source }`, `Timeout { node }`.

`classify_openssh_error(host, e)`:

- `Connect | SshMux | Disconnected | Master` → `Connection`
- `Ssh | ChildIo` → `Spawn`
- `RemoteProcessTerminated` → `Signaled`
- else → `Spawn`

`classify_output(host, output)`: `Some(0)`→Ok; `Some(n)`→`RemoteExit{code:n}`;
`None`→`Signaled`. **No more `255 → Connection` branch.**

Structural boundary (the theme-3.4 fix): change
`DeployError::Ssh(String)` → `DeployError::Ssh(#[from] SshError)` and
`DeployError::Deployment(String)` → `Deployment(#[from] HlError)`; delete the manual
`.to_string()` `From` impls. `HlError::Ssh(SshError)` already chains, so structure
survives `SshError → HlError → DeployError`.

**Callers to update** (match `SshError::Connection` today; update arm names, no logic change):

- `storage/zfs.rs` (~:49, ~:257)
- `storage/btrfs.rs` (two sites: subvolume_exists + rollback pre-check)
- `ssh_push.rs` (~:254 prepare_directory; and any `DeployError::Ssh(format!(...))` → `?`)
- test helpers constructing `SshError::Command` (`fail`, `fail_with_stderr`) → `RemoteExit`.

---

## 5. rsync/git subprocess reuse via the ControlMaster socket

`SshPush::rsync` spawns local `rsync -e "ssh ..."` opening its own TCP connection. Add a
`control_socket: Option<&Path>` param to `build_rsync_args`; when present append
`-o ControlMaster=no -o ControlPath=<socket>` to the `-e ssh` string and drop the
ConnectTimeout/ServerAlive flags (properties of the master, not the slave). `SshPush::rsync`
fetches the socket via `self.runner.control_socket()`. When absent (mock), preserve current
behavior. git push: `GIT_SSH_COMMAND="ssh -o ControlMaster=no -S <socket>"`. zfs/btrfs call
`run_remote` only — no change needed now.

---

## 6. Implementation sequence (each step compiles where possible)

1. Add openssh dep (workspace + hlctrl-core) + `ssh_pool.rs` stubs (`unimplemented!()`).
2. New SshError model: rename Command→RemoteExit, add variants; fix all references in
   hlctrl-core + hlctrl-deploy (incl. test helpers); update error display tests. **Build+test green.**
3. DeployError structural upgrade (`#[from]`); convert `DeployError::Ssh(format!())` sites to
   `?`. **Build+test green.**
4. SessionPool impl (two-level lock, check()/reconnect, close_all); `pub mod ssh_pool`.
5. OpenSshRunner::run_remote + the two classifiers.
6. OpenSshRunner::run_remote_streaming (pump_child refactor to AsyncRead handles).
7. OpenSshRunner::run_remote_with_stdin.
8. `control_socket` trait method + OpenSshRunner override.
9. rsync socket reuse in ssh_push.rs (+ tests both paths).
10. Wire OpenSshRunner into the deploy entry point (replace SystemSshRunner::new).
11. Delete SystemSshRunner + build_args + control_path_hash + ensure_control_dir + unused
    sha2 dep. **Full build+test+clippy+fmt green, no dead-code warnings.**

---

## 7. Risk & re-validation checklist (CI/VM)

- One master per (user,host,port) across a deploy; `check()` reconnect on dead session.
- `native-mux` default max 10 multiplexed sessions/node (sequential deploy is fine; document).
- KnownHosts::Add appends to ~/.ssh/known_hosts (not a temp file); Strict rejects → Connection.
- Password-less auth only (key/agent) — that is our model; confirm SSH_AUTH_SOCK is honored.
- Streaming: confirm openssh child stdout/stderr are tokio AsyncRead (pump loop compatible).
- Stdin: confirm ChildStdin is AsyncWrite; keep the writer-task deadlock-prevention.
- rsync over `-o ControlPath=<native-mux socket>`: verify with a real node (one TCP conn via `ss`).
- close_all() runs even on failure (Drop/scopeguard); socket cleanup best-effort under kill -9.

---

## 8. Effort ~14h; do as 3 agent passes: (1) steps 1–3, (2) steps 4–7, (3) steps 8–11 + integration
