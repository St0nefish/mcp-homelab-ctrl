# Node privileged helper (hlctrl-priv)

**Status:** Living spec of the helper

This is the spec for `hlctrl-priv`: a root-run helper on each managed node, plus the
controller-side client through which the ctrl surface reaches nodes. It carries the
helper's own contract: protocol, node policy, path safety, the floor, ops and packaging. The
controller's side is in [DESIGN.md](DESIGN.md) (architecture, auth),
[TOOLS.md](TOOLS.md) (MCP tools), [operation-safety-architecture.md](operation-safety-architecture.md)
(safety contract) and [filesystem-privileges.md](filesystem-privileges.md) (node privileges).

The helper serves two callers, `admin` and `tenant`, and tells them apart by the role each
request asserts (§4.7). Every rule below says which caller it binds; a rule that names neither
binds both (the floor, §8). The reasoning for the split is in
[two-caller-roles.md](decisions/two-caller-roles.md).

Code is cited by file path (relative to the repository root) and symbol name, never by line
number.

---

## 1. Problem

*This section describes the shell-access model the helper is designed to exclude for the
ctrl surface (`hlctrl-mcp`, `hlctrl`, `hlctrl-compose`, and the parts of `hlctrl-core`
they use). The rest of the document describes the helper.*

An account that reaches nodes through `sh -c` (`SshRunner::run_remote` →
`session.shell()`, `crates/hlctrl-core/src/ssh.rs`), as `deployer` does, is effectively root:

- **Wildcard sudo grants.** Sudoers entries for `chown`, `chmod`, `tee` and `install` take
  any path, and sudoers cannot constrain flags.
- **`docker` group membership**, which is root by another name.
- **Grants drift from the code.** They are hand-written per node, so nodes differ in which
  commands they grant.

File ownership is mishandled by that model:

- new files get the parent directory's ids and a fixed mode;
- numeric ids are refused;
- there is no setgid handling;
- reads are never elevated, so root-owned files under an allowed path cannot be read;
- attribute failures on create are reported as warnings, leaving a file with the wrong
  owner or mode.

A shell path can leave mutations such as a secret write or an attribute change without a
lock. In the helper's catalogue (§11) `secret.set` and `file.attrs` both hold an exclusive
project lock.

## 2. Goals, threat model, non-goals

### 2.1 Goals

- A root-run node helper exposing a **closed set of typed operations** (§11) with **no
  passthrough**: no op runs a caller-chosen program, and no op takes a caller-chosen flag.
- Node policy lives **on the node** (`/etc/hlctrl/policy.yaml`, §5), written by Nix or
  Ansible. The helper cannot write it, and no file op changes it for any caller (§8, `helper_integrity`).
- Correct ownership semantics (§7): atomic create with the right ids and mode, in-place
  edits that never change ownership, numeric ids and names.
- A relay-only `hlctrl` account replaces `deployer` for the ctrl surface. It cannot run a
  command or open a forward; every session it opens is one connection to the helper's
  socket.
- No feature regression. Everything the ctrl surface does today keeps working, plus the v1
  additions listed in §11.

### 2.2 Threat model

**The adversary is a mistake, not a hostile agent.** The design protects against a capable,
well-intentioned agent (or operator) that is wrong: a bad path, a mistyped dataset, an edit
that clobbers ownership, a casual read that pulls a secret into a transcript. The operator
stays involved; risky tools require approval on the controller (`../operation-safety-architecture.md`
§6). A deliberately hostile agent is out of scope, as it is in the rest of the system.

**Two callers.** The helper tells two roles apart (§4.7), and every op that judges or touches
content carries one:

- **Admin** is the first-class case: the owner's OAuth operator sessions and the `hlctrl` CLI
  (always admin). It is held to the floor and nothing else, so a normal sysadmin act needs no
  node-policy edit and no pre-declared allowance. Whether the owner is asked first is the
  server's decision per call, never the helper's. Trusted automation (an operator client whose
  approval gate is `none`) is an operator principal, so it asserts `admin` too; the helper
  has no third role.
- **Tenant** is a grant token (`hlg_`) for a headless agent. Inside its projects it may edit,
  deploy, update, restart and rebuild (its paths still under `fs.allow_paths`, its compose
  content in scope when it stays in the project). Whatever a service reaches outside the
  project it is held to its grant's allowance, the server's `shared` set and the project's
  baseline (§10.11). A tenant never prompts.

**The floor** binds both roles, and it is what a compromised controller can reach even when
it asserts `admin`: the node policy holds no per-role section, so the relaxations are
compiled in. No caller, of either role, can:

- run an arbitrary command as root, or as any host user;
- write through a symlink or hardlink, or reach any path through one (§6.2, §6.3);
- read or write `/proc`, `/sys` or `/dev` (`pseudo_fs`), or write under a `.zfs` or `.snapshots`
  directory (`snapshot_dir`), or mutate anything under `**/docker/system/**` (`docker_system`),
  or touch `/run/secrets` (`run_secrets`);
- change the helper's own files (`helper_integrity`, §8): its binary and install directory, the
  policy file and directory, the policy signers file `/etc/hlctrl/allowed_signers`, the
  config clone, `/var/lib/hlctrl-priv`, `/run/hlctrl-priv`, the
  packaged units, socket, tmpfiles entry and sshd drop-in, the `hlctrl` login's
  `authorized_keys` and the helper's credentials, or any directory above them. The policy,
  the `update.public_key` in it and the binary move through the config repo (`policy.sync`)
  and `helper.update`; the signers file only through the node's own provisioning;
- read a secret value through any helper op (§8). The floor keeps secret values from being
  returned, and every op's output is scrubbed of the node's known secret values (§8.2). A
  container that is deliberately given a secret (`env_file`, compose `secrets:`) can of course
  still reveal it through `docker.exec`, whose scrub is best-effort (§10.5);
- set the setuid bit on any object, or the setgid or sticky bit on anything but a directory
  (§7.2);
- mutate a dataset outside `allow_datasets` minus `block_datasets`, or under the floor, or
  create or destroy a pool root, or destroy anything with `-R`, `-f`, or outside the locked
  hierarchy;
- create or move a dataset's mountpoint outside the policy roots, or over the helper's own
  files (§11.6).

**What differs per role** (all compiled in):

- *Paths inside a policy root.* A tenant reads and writes only what `fs.allow_paths` minus
  `fs.block_paths` covers. An admin's mutations are held to the same rule; an admin's reads
  need no `allow_paths` entry, only the roots, and configured `block_paths` still refuse
  (§6.1). An admin also reads inside `.zfs` and `.snapshots` and under `docker/system`, which
  a tenant never does.
- *Paths outside every root.* Only an admin may name them, in the absolute form of the
  `path.*`, `dir.*` and `file.*` ops (§6.1): a tenant's is `denied` (`abs_path`). An admin's
  mutation there is not held to `allow_paths` (the server's approval stands for it), but is to
  `block_paths` and the floor.
- *Compose content* (§10.3, §10.10). An admin is refused only what no caller gets past
  (what cannot be judged at all, the `Keep` class); a tenant mounts a host path, attaches a
  network, adds a capability or runs an elevated service only when its allowance or its
  project's baseline admits it.
- *ZFS* (§11.6). An admin may set the properties a tenant may not, name a property in the
  node's reserved retention namespace (that of `snapshots.ttl_property`),
  use the wider `sharenfs` grammar, and roll back to or destroy a snapshot that is not
  `pre-*`; a tenant may not.
- *Containers and secrets.* A tenant is refused a container or project outside its `projects`
  (`tenant_scope`), and exec into a privileged container unless its allowance has
  `exec_privileged`; an admin is refused neither.

**The boundary is the closed op set.** Every op has a fixed shape, so a mistake lands on a
typed refusal instead of an arbitrary root command. Whoever drives the `hlctrl` key, or an
agent driving `hlctrl-mcp`, can call any op in §11 with any parameters and either role, and
must not be able to get past the floor above.

What the key **does** grant: every op in §11, as the asserted role, the floor and the policy
allow it on that node, from the controller's source ranges only (`from=`, §3.1).

It grants nothing else. A command, a shell or a TTY gets the relay (`ForceCommand`, §3.1),
which connects to one fixed socket and takes no argument from the client. No forwarding of
any kind is open to it: not TCP (`direct-tcpip`, `tcpip-forward`), not stream-local, not
X11, the agent or a tunnel. So the key reaches no other unix socket on the node (the D-Bus
system bus, `systemd-userdb`, snapd) and opens no TCP connection from the node.

The helper trusts:

- root and the policy file;
- the role the controller asserts (§4.7): whoever holds the key can assert `admin`, so a
  compromised controller's ceiling is the floor, not node policy;
- the programs it executes (§6.5);
- the kernel's `openat2` and `SO_PEERCRED`.

### 2.3 Non-goals

- **Compose content is policed for host paths and container capabilities only.** The helper
  checks every host path a container receives (§10.2) and every capability a service sets
  (`privileged`, `cap_add`, host namespaces, unconfined `security_opt`,
  `device_cgroup_rules`, `group_add`, device requests; §10.10), per the caller's role. An
  admin is refused only what no caller gets past; a tenant is refused anything outside its
  project unless its allowance or its project's baseline (§10.11) admits it. The allowance
  is the server's, so a compromised
  controller that asserts `admin` reaches the floor (§2.2). It does not judge images in
  general, environment, commands or anything else a service sets. **Residual risk:** compose
  files are writable through the file ops, so a tenant can change the content of a service
  its allowance admits items for: change its command, or swap its image for one that abuses
  the admitted capability. Nothing limits either beyond what the allowance itself admits:
  no image is pinned (AGENTS.md, "Image Tags: The Owner's Policy").
- **`deployer`, `hlctrl-deploy` and the legacy deployer are out of scope.** They have their own
  account, sudo grants, docker group, SSH shell, the mkdir deploy lock and their code paths.
  §15 lists where they touch this design.
- Node cut-over (applying the module or role to live nodes), retiring `deployer`, and SSH
  certificates.
- Platforms other than `x86_64-linux`.

## 3. Architecture

```text
controller (hlctrl-mcp / hlctrl)                         node
┌──────────────────────────────┐   ssh -M -N (hlctrl)   ┌─────────────────────────────────┐
│ hlctrl_core::priv_client     │══════════════════════▶ │ sshd: Match User hlctrl         │
│  one session channel per     │  session channel       │   ForceCommand hlctrl-priv relay│
│  connection, stdin/stdout    │ ─────────────────────▶ │   └─ relay, uid hlctrl          │
└──────────────────────────────┘                        │       │ connect()               │
                                                        │ /run/hlctrl-priv.sock (0660     │
                                                        │   root:hlctrl, Accept=yes)      │
                                                        │   └─ hlctrl-priv@<n>.service    │
                                                        │       root, 1 process/conn      │
                                                        │       SO_PEERCRED == peer_uid   │
                                                        └─────────────────────────────────┘
```

### 3.1 The `hlctrl` account

On every node:

- a system user `hlctrl` and primary group `hlctrl`, with a fixed uid (the policy's
  `peer_uid`);
- shell `/bin/sh`, password locked, and not a member of `docker`, `sudo`, `wheel` or any
  other group. sshd runs `ForceCommand` as `<login shell> -c <command>`, so the login shell
  must be a shell; the Match block decides what it runs;
- home `/var/lib/hlctrl`, which the account owns, so sshd reads keys from nowhere under it:
  the Match block's `AuthorizedKeysFile` is `/etc/ssh/authorized_keys.d/%u` alone. That file
  is root-owned, mode 0644, and holds each
  controller key as `restrict,from="<ranges>" <key>`. `<ranges>` is a required packaging
  setting with no default (§13): the addresses and CIDR ranges the controller connects from,
  the LAN plus the Tailnet (`100.64.0.0/10`) on this homelab. `restrict` turns off every
  forwarding, the pty and `~/.ssh/rc` for the key, beneath the Match block.

The sshd Match block (the relay's path per platform, §13):

```text
Match User hlctrl
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ForceCommand /usr/local/libexec/hlctrl-priv relay
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTTY no
    PermitUserRC no
    GatewayPorts no
    PermitListen none
    PermitOpen none
    AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u
    ClientAliveInterval 15
    ClientAliveCountMax 4
```

- `ClientAliveInterval 15` with `ClientAliveCountMax 4` makes sshd drop a vanished controller
  in about 60 s, which ends its relay channels and releases the node locks they held.
- `ForceCommand` runs the relay for every session channel — a command, a shell or a
  subsystem — whatever the client asked for. The relay takes no arguments and ignores
  `SSH_ORIGINAL_COMMAND` (§3.2).
- Every forwarding is off for this user: TCP and stream-local, local and remote, tunnels,
  X11 and the agent. The block changes nothing for any other user, whose forwarding stays
  as the rest of `sshd_config` sets it.
- The source restriction is `from=` alone. The account authenticates only by public key
  (`AuthenticationMethods publickey`, password locked) and every key it accepts carries
  `from=`, so a `Match Address` block would add nothing: a key presented from any other
  address fails authentication.
- There is no `ChrootDirectory`: the relay runs from the host filesystem and connects to the
  helper socket by its host path.

### 3.2 Transport: a relay channel per connection

- **Session.** The controller opens a native-mux `openssh::Session` as `hlctrl`. The control
  master is spawned with `-M -f -N` (the openssh crate's `SessionBuilder::launch_master`),
  so it opens no session channel of its own. The
  pool's liveness probe is `Session::check()` (`SessionPool::session_alive`,
  `crates/hlctrl-core/src/ssh_pool.rs`), a mux check that opens no channel either.
- **Channel.** Each connection is one session channel over that master:
  `Session::arc_raw_command("hlctrl-priv relay")` with stdin and stdout piped
  (`SessionPool::helper_channel`). sshd runs `ForceCommand` in place of the sent command,
  which only names the channel in sshd's log. A call holds its channel for one request; a
  session (§4.2) holds it until it is dropped, and closing the channel's stdin is the
  client's half-close. Each channel holds a permit of the pool's per-host channel cap
  (`SessionPool::acquire_channel`), which keeps the controller below sshd's `MaxSessions`.
- **Relay.** `hlctrl-priv relay` (`crates/hlctrl-priv/src/relay.rs`) is a subcommand of the
  helper's own binary, so a release is one artifact, one checksum and one store path. It runs
  as `hlctrl`, connects to `/run/hlctrl-priv.sock`, and copies bytes both ways between its
  stdin/stdout and the socket. It parses nothing and applies no policy.
  - stdin EOF shuts down the socket's write side, so the helper sees the client's
    half-close.
  - Socket EOF ends the relay once stdout is flushed. An answer the helper wrote before
    reading anything (the peer refusal, §3.4) still reaches stdout.
  - A connect failure writes nothing to stdout, prints one line to stderr, and exits 69
    (`RELAY_EXIT_UNAVAILABLE`, `EX_UNAVAILABLE`).
  - The helper's peer check sees the relay's uid, `hlctrl`.
- **Errors** (§4.5).
  - Failing to reach the node or to open the channel is `SshError`, so `unreachable`.
  - A channel that ends before the first response byte is `helper_unavailable` when the relay
    exited 69 (`RELAY_EXIT_UNAVAILABLE`) or 127 (the shell found no relay). Any other relay
    exit, or an end with no exit status, is a lost transport: `unreachable`, with
    `outcome_unknown` once the request was sent. Only when no request was sent does a still-up
    pooled session also mean `helper_unavailable`.
  - A typed error the helper sent passes through unchanged.
  - A channel lost after the request was sent, before the final response, is `unreachable`
    with `outcome_unknown`.
- **No `sh -c`.** No ctrl-surface code path runs a command of its choosing on a node: the
  only session channels it opens are relay channels, and sshd decides what they run.

### 3.3 systemd units

The helper's socket is `/run/hlctrl-priv.sock`, root:hlctrl 0660, directly in `/run`.
`/run/hlctrl-priv` itself stays root 0700: it holds the lock directories (§9.1) and the
compose candidate directories (§11.10), which must be root-only. The socket's mode admits
root and the `hlctrl` group, and the peer check (§3.4) then admits only `peer_uid` and root.
The relay connects to this path (§3.2); a packager may not change it.

`hlctrl-priv.socket`:

```ini
[Unit]
Description=hlctrl privileged helper socket

[Socket]
ListenStream=/run/hlctrl-priv.sock
SocketUser=root
SocketGroup=hlctrl
SocketMode=0660
Accept=yes
MaxConnections=64
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
```

`hlctrl-priv@.service` (`ExecStart` is the platform's binary path, §13):

```ini
[Unit]
Description=hlctrl privileged helper (connection %i)
After=hlctrl-priv.socket
CollectMode=inactive-or-failed
X-StopIfChanged=false
X-RestartIfChanged=false

[Service]
Type=simple
ExecStart=/usr/local/libexec/hlctrl-priv serve
StandardInput=socket
StandardOutput=socket
StandardError=journal
User=root
Group=root
NoNewPrivileges=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service @mount
SystemCallFilter=~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
KillMode=control-group
TimeoutStopSec=15s
```

`/usr/lib/tmpfiles.d/hlctrl-priv.conf` (or `systemd.tmpfiles.rules` on NixOS):

```text
d /run/hlctrl-priv         0700 root root -
d /run/hlctrl-priv/locks   0700 root root -
d /run/hlctrl-priv/holders 0700 root root -
d /var/lib/hlctrl-priv          0700 root root -
d /var/lib/hlctrl-priv/baseline 0700 root root -
```

The `/run` entries are the lock directories (§9.1); `/var/lib/hlctrl-priv/baseline` is the
persistent baseline store (§10.11), which the helper also creates at 0700 on its first
write when it is missing.

**No `Requires=`.** An instance outlives the socket: stopping or restarting the socket (an
Ansible handler, `nixos-rebuild switch`) must not stop an instance, because
`KillMode=control-group` would kill its `zfs` and `docker` children mid-operation.
`X-StopIfChanged=false` and `X-RestartIfChanged=false` make `switch-to-configuration` leave
running instances alone; a changed unit applies to the next connection.

**No mount namespacing.** The service must run in the host mount namespace, for two
reasons:

- `zfs create`, `zfs mount`/`unmount` and `zfs rollback` change mounts, and a mount made
  inside a private namespace does not propagate to the host (`systemd.exec(5)`,
  `MountFlags=`).
- `proc.mount_holders` and `nfsd.*` must see the host's mount table and
  `/proc/fs/nfsd`.

So the unit must not carry any option that implies a mount namespace:

- `ProtectSystem=`, `ProtectHome=`, `PrivateTmp=`, `PrivateDevices=`, `PrivateMounts=`;
- `ProtectKernelTunables=`, `ProtectKernelModules=`, `ProtectKernelLogs=`,
  `ProtectControlGroups=`, `ProtectProc=`, `ProcSubset=`;
- `ReadOnlyPaths=`, `ReadWritePaths=`, `InaccessiblePaths=`, `TemporaryFileSystem=`,
  `BindPaths=`, `RootDirectory=`, `MountFlags=`.

Hardening is therefore limited to `NoNewPrivileges`, the seccomp filter, and
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`. Those apply to child processes too. `@mount` is
required for `zfs` mount and unmount.

`AF_UNIX` serves every op except `policy.sync` and `helper.update`; `AF_INET` and `AF_INET6`
are allowed for the `git fetch` of the config repo and for the `curl` downloads of a Debian
`helper.update` (§11.2), but the filter is unit-wide, so every child of every op may open
inet sockets too:

- the docker CLI talks to dockerd over its unix socket;
- `manifest inspect` runs on the controller (§10.8).
- `zfs create`, `zfs share` and `zfs unshare` (which run `exportfs`) work under it, verified
  in the Ubuntu test VM through the socket-activated unit (§15.4).

### 3.4 Peer check

On accept, before reading a byte, the helper calls `getsockopt(SO_PEERCRED)` on fd 0.

- It accepts the connection only when `uid == policy.peer_uid` or `uid == 0`.
- Otherwise it writes one error response (`id: null`, code `-32011`, kind `unauthorized`)
  and shuts down its write side. It then reads and discards whatever the peer sent, never
  parsing it, until EOF, 2 MiB + 96 KiB (one request line and one client line), or 2 s,
  whichever comes first (`server::REFUSAL_DRAIN_BYTES`, `REFUSAL_DRAIN_TIME`). Only then
  does it close and exit. Closing a unix socket with unread input resets the peer, which
  would discard the refusal for a client that wrote its request first.
- The same refusal path applies when the peer's credentials cannot be read (`internal`) and
  when the policy fails to load (`unauthorized` to a non-root peer).

The connecting process is the relay (§3.2), which sshd runs as the `hlctrl` login, so
`SO_PEERCRED` reports that uid. Root is accepted because root already holds every
capability the helper has.

### 3.5 Process model

- **Lifetime.** One process per connection. The process lives for exactly one call, or one
  session.
- **Policy load.** Each process loads and validates the policy at start (§5.4). There is no
  cache and no reload signal: an edit takes effect on the next connection.
- **Children.** Every child process:
  - runs with a cleared environment: `PATH` fixed per platform (§6.5), `LANG=C.UTF-8`,
    `HOME=/root`, nothing inherited;
  - gets `/dev/null` on stdin, unless the op streams input;
  - has stdout and stderr captured, and bounded unless the op streams them.
- **Peer EOF.** When the socket reaches EOF or `EPIPE` mid-op, the helper sends `SIGTERM` to
  its child, waits 10 s, sends `SIGKILL`, then releases its locks and exits. Locks are
  released only **after** the child is gone.
- **Logging.** Each call is logged to the journal with: peer uid, op, the resolved targets
  (paths, datasets, projects), result code and duration. Never content, secret values or env
  values.

## 4. Protocol

### 4.1 Framing

- **Encoding.** JSON-RPC 2.0 over the stream socket, as **NDJSON**: every message is one
  JSON object serialized without raw newlines, terminated by `\n`. A line is split by the
  `hlctrl_core::line` rule (exactly one `\n`, optionally preceded by one `\r`).
- **Batches.** JSON arrays (JSON-RPC batches) are refused with `-32600`.
- **One call per connection.** The client sends one request, the helper sends its response
  (possibly preceded by stream notifications, §4.3), and the helper closes the connection.
  A second request on a non-session connection gets `-32600` and closes the connection.
- **Request ids** are integers, unique within a connection. Notifications carry no `id`.

```json
{"jsonrpc":"2.0","id":1,"method":"path.stat","params":{"path":{"root":"docker","rel":"app/compose.yaml"},"role":"admin"}}
{"jsonrpc":"2.0","id":1,"result":{"kind":"file","size":812,"uid":1000,"gid":1000,"mode":420,"nlink":1,"...":"..."}}
```

### 4.2 Session connections

A session is the one exception to one call per connection:

1. The first request is `lock.session` (§9). The helper acquires the declared keys, then
   responds.
2. The client then sends N further requests, **strictly sequentially**: each one is sent only
   after the previous response arrives. There is no pipelining; a request that arrives
   early gets `-32600`.
3. The session ends when the client closes the connection, when the peer dies, or after
   **600 s with no request** (the helper closes the connection). The kernel releases the
   flocks when the process exits.

Any op may run inside a session. How locks work within one is in §9.4.

### 4.3 Streams

Streams are NDJSON notifications. Stream ids are small integers, fixed per op in §11:

- `0`: payload into the helper (content, stdin);
- `1`: content or stdout out of the helper;
- `2`: stderr out of the helper.

**Into the helper.** The request names the stream, its exact length and its sha256:

```json
{"jsonrpc":"2.0","id":1,"method":"file.write","params":{"path":{...},"expect":{"sha256":"…"},"content":{"stream":0,"length":5120,"sha256":"…"}}}
{"jsonrpc":"2.0","method":"stream.data","params":{"id":1,"stream":0,"data":"<base64>"}}
{"jsonrpc":"2.0","method":"stream.end","params":{"id":1,"stream":0}}
```

- The helper buffers the stream, or pipes it to a child, until `stream.end`.
- A total that differs from `length`, or a sha256 that differs, fails the op with
  `invalid_input`, and nothing is written.
- An op with an input stream does nothing irreversible before `stream.end`.
- `docker.exec` is the one op whose stream 0 may arrive at any time after the request,
  interleaved with output. Its stream 0 is **live**: it is not declared in the params (no
  `length`, no `sha256`); each chunk is written to the child's stdin as it arrives, and
  `stream.end` closes that stdin. The total is bounded by the op's stream-in limit
  (`limit_exceeded`, `limit: "stream_in_total"`). A request, a notification for another
  call or stream, or anything after `stream.end` is `invalid_request`; a started line must
  complete within `REQUEST_DEADLINE`. Input that arrives after the child closed its stdin is
  read and discarded. Every such error closes the connection, and so does a response sent
  before `stream.end` arrived (the client may still be sending).

**Out of the helper:**

```json
{"jsonrpc":"2.0","method":"stream.data","params":{"id":1,"stream":1,"data":"<base64>"}}
{"jsonrpc":"2.0","id":1,"result":{"exit_code":0}}
```

- The final response always comes last and ends the stream.
- Output streams carry raw bytes. The client splits lines with `hlctrl_core::line`.
- Each chunk's `data` decodes to at most 64 KiB.
- `docker.logs` is killed after 120 s (`limits::LOGS_TIMEOUT_SECS`, a `--follow` read included) or 16 MiB of output, streams 1 and 2 together (`limits::LOGS_OUTPUT_MAX`); what was streamed stands, and the result is `{"timed_out": true}` or `{"truncated": true}` (each omitted when false, as are `redactions` and `scrub_incomplete`, §8.2; the final result of a complete, fully scrubbed read with nothing replaced stays `{}`). `compose.run` and `compose.build` end in `limit_exceeded` (`child_timeout_ms`, `child_stdout`, `child_stderr`) after 2 hours for `up`, `pull`, `rebuild` and `compose.build` (they may build or pull images), 1 hour for every other verb, or 64 MiB of output, stdout and stderr together; the child's group is killed. `docker.exec`'s cap
  is its `max_output_bytes` (§10.5). Backpressure is the socket: a slow reader blocks the helper, which blocks the child's pipe.
- A child's output is forwarded as raw chunks as it is read from the pipe, stdout on
  stream 1 and stderr on stream 2; `docker.logs` and `docker.exec` output is scrubbed first (§8.2, §10.5); the relative order of the two streams is the order the
  helper read them, not necessarily the order the child wrote them.
- While a streaming child runs, the helper watches the socket: EOF there is cancellation
  (§3.5), and so is a write that stalls past `WRITE_STALL`.

**Cancellation** is closing the connection (§3.5).

### 4.4 Size limits

| Item | Limit | On violation |
|---|---|---|
| Request line (the request object) | 2 MiB (fits a `lock.session` of 4096 keys with 255-byte names) | `-32700 parse_error`, close |
| Client line after the request (`stream.data` / `stream.end`) | 96 KiB | `-32700`, close |
| Decoded `stream.data` chunk, either direction | 64 KiB | client: protocol error; helper: `-32700` |
| Stream-in total | per op (§11): 1 MiB for file and secret content and compose candidates; 64 KiB for `secret.env_set` values; 16 MiB for `docker.exec` stdin | `limit_exceeded` |
| Final response line | 16 MiB (the client enforces the same limit) | helper: `limit_exceeded` |
| `dir.list` entries | 10 000 | the result is truncated with `truncated: true` |
| Captured stdout/stderr of a non-streaming child | 4 MiB stdout, 64 KiB stderr | `limit_exceeded` (`limit`: `child_stdout` / `child_stderr`, with `program` and `argv`); the child's group is killed |
| One stdout line of a child read a line at a time (`zfs.diff`) | 4 MiB per line, 64 KiB stderr; the whole output is not held | `limit_exceeded` as above. The op's own bound (`zfs.diff`'s `limit`) stops the child without an error |
| Run time of a non-streaming child | per op; 120 s by default. The irreversible `zfs` steps — `zfs destroy -r` (`zfs.destroy`), `zfs destroy` of a snapshot (`zfs.destroy_snapshot`) or of a dataset `zfs.create` is undoing, `zfs rollback` — run under 12 h instead, so they are never killed half-way; their output caps still apply | `limit_exceeded` (`limit`: `child_timeout_ms`, with `program` and `argv`); the child's group is killed |
| Time to complete a request line, from its first byte | 60 s (`REQUEST_DEADLINE`) | close, no response |
| Time for an input stream to reach `stream.end`, from when the helper starts reading it | 60 s (`REQUEST_DEADLINE`) | close |
| One blocked write to the client | 60 s (`WRITE_STALL`) | the peer is treated as gone |

Waiting for the first byte of a request is bounded by the 600 s session idle limit (§4.2), not
by `REQUEST_DEADLINE`.

An input stream the handler does not read (it failed first) is consumed and discarded by the
helper, up to its declared length and the op's limit, so a session stays in step. A stream that
cannot be consumed that way closes the connection after the response. An empty `stream.data`
chunk is `-32600` and closes the connection.

### 4.5 Error model

Every error carries `error.data.kind`. Each kind maps to exactly one `HlError` in the
client, at one conversion boundary, as `From<SshError>` does
(`crates/hlctrl-core/src/error.rs`, `impl From<SshError> for HlError`).

These `HlError` variants carry helper failures:

- `UnsupportedOperation { node, op }`;
- `HelperSchemaMismatch { node, op, helper_version, client_version, params, result }` — raised
  by the client, never sent by the helper: the op is refused because its schemas differ (§4.6);
- `Helper { node, #[source] error: HelperError }`.

`HelperError` holds the whole `{code, kind, message, data}`, so no kind is ever flattened to
prose below the CLI/MCP edge.

| code | `data.kind` | Meaning | `data` fields | `HlError` |
|---|---|---|---|---|
| -32700 | `parse_error` | Malformed JSON, or a line over its limit | — | `Helper` |
| -32600 | `invalid_request` | Not JSON-RPC 2.0; a batch; a second call outside a session; pipelining | — | `Helper` |
| -32601 | `unsupported_operation` | The method is not in this helper's op set | `op` | `UnsupportedOperation` |
| -32602 | `schema` | Params fail type or newtype validation | `field` | `Schema { field, message }` |
| -32603 | `internal` | A helper bug | — | `Helper` |
| -32001 | `denied` | Policy, floor or path safety refused the target | `rule` (§5/§6/§8 rule id), `target` | `Denied { message }` |
| -32002 | `not_found` | The target, project, container, dataset or snapshot does not exist | `target` | `NotFound { message }` |
| -32003 | `locked` | A lock was not acquired within `wait_ms` | `key: {kind, name, mode}` (the busy key, with the mode this acquisition needed); `holders: [{key: {kind, name}, mode, pid, peer_uid?, holder?: {tool, op, reason?}, since?}]` (§9.5, every holder of that key); `holders_known: bool` (false when the holders could not be read: `holders` is then `[]` and `holders_error: {kind, message}` says why). A re-checked acquisition whose key set kept growing (§9.3) has no `key`, `reason: "keys_grew"`, `holders: []`, `holders_known: false` | `Locked { message }` |
| -32004 | `stale_read` | The CAS precondition failed | `expected`, `actual` (`"absent"` or a sha256) | `StaleRead { message, expected, actual }` |
| -32005 | `validation_failed` | `compose config` rejected the project or the candidate | `stderr` (bounded) | `ValidationFailed { message }` |
| -32006 | `bind_denied` | A container-creating verb was refused by the bind policy or the compose content check (§10.10) | `violations: [BindViolation]` | `Helper` |
| -32007 | `conflict` | Exists, not empty, busy, hardlinked (`nlink>1`), is a mountpoint | `reason` | `Helper` |
| -32008 | `unavailable` | A node feature is absent (zfs, btrfs, `unlock_filesystem`, docker) | `feature` | `Helper` |
| -32009 | `limit_exceeded` | A size or count limit from §4.4 | `limit` (the limit's name), `max`, `value` | `Helper` |
| -32010 | `command_failed` | A child program failed | `program`, `argv` (sensitive elements `<redacted>`), `exit_code` or `signal`, `stderr` (the last ≤ 8 KiB, sensitive values masked; `stderr_truncated: true` when cut) | `Helper` |
| -32011 | `unauthorized` | The peer uid is not allowed | `uid` | `Helper` |
| -32012 | `lock_violation` | In a session: a key is not held, held in a weaker mode, or would break the global order | `key`, `reason` | `Helper` |
| -32013 | `io` | A syscall failed outside the cases above | `errno`, `syscall` | `Helper` |
| -32014 | `invalid_input` | A caller value the schema cannot reject: an input stream whose length or sha256 differs from its declaration (§4.3), an unknown account name (§7.1) | — | `InvalidInput { message }` |

Every error after which the helper closes the connection carries `data.connection = "closed"`
(`parse_error` and `invalid_request` always close, marked or not). The helper decides this once —
for example, any input-stream error before `stream.end` closes, a completed stream's length or
sha256 mismatch does not — and the client reads the mark (`HelperError::connection_closed`)
rather than re-deriving the rule from the kind: a session is unusable after any failure that is
not an unmarked helper error.

Some kinds are produced by the client only and never sent by the helper: `helper_unavailable`
(code -32000, below) and `protocol` (code -32099: the helper's reply broke framing, a limit,
the id or the stream rules). Both become `Helper`.

Transport failures stay `SshError` and classify as follows:

- `Connection` and `Timeout` become `HlError::Unreachable`.
- If the relay channel ends before the first response byte and the relay exited 69 or 127
  (or, when no request was sent, the SSH session is still up), the helper is not installed or
  not listening on that node (§3.2). That becomes `Helper` with kind `helper_unavailable`,
  which is never `Unreachable`. After the request was sent, any other end is `Unreachable`
  with `outcome_unknown`.
- Waiting for a relay channel permit is bounded (`channel_wait_secs`, default 60). Past it the
  call fails with `HlError::Busy` (`channels_exhausted`, carrying the host and the cap), and
  nothing was sent.

The fs layer wraps a failed call with context as a `#[source]` (`FsError::Helper { label,
context, source }`, §12.2). It never re-stringifies it.

### 4.6 Versioning

`meta.hello` returns:

```json
{"protocol":{"min":N,"max":N},"helper_version":"X.Y.Z","platform":"debian|nixos",
 "ops":["meta.hello", "..."],"features":{"zfs":true,"btrfs":false,"docker":true,
 "nfsd_unlock":true},"policy_digest":"sha256:<hex of the policy file bytes>","peer_uid":991,
 "op_digests":{"meta.hello":{"params":"<hex>","result":"<hex>"},"...":{}}}
```

- The protocol is one integer (`PROTOCOL` in `hlctrl_priv::proto::version`; the code and the
  generated `crates/hlctrl-priv/proto-schema.json` carry the current value).
  Adding an op or an optional param does not bump it. A breaking change to framing or to an
  existing op's shape does. A helper advertises only its own protocol (`min` = `max` =
  `PROTOCOL`), so a client and a helper built on either side of a bump warn about each other.

- **The bump is checked.** `crates/hlctrl-priv/proto-schema.json` is a committed snapshot of
  the wire shape, stamped with `PROTOCOL`: the framing (the `jsonrpc` version, the line and
  stream limits, the `stream.*` notification params), the error object, and every op of
  `Method::ALL` with the JSON Schema of its params and result (derived with `schemars` in
  test builds, as each type deserializes, prose stripped). The unit test
  `proto::schema::tests::proto_schema_snapshot`, which `cargo test --workspace` runs in
  `ci-fast`, regenerates it and compares. Each difference is classified:
  - **breaking** — an op removed; a params or result property removed or its schema
    changed; a new required param; a param made required; a result property made optional;
    an enum value or `oneOf`/`anyOf` variant removed, or one added to a result; any change
    to the framing; anything the classifier does not recognise;
  - **additive** — a new op; a new optional param; a param made optional; a new result
    property; an enum value or variant added to params or to the error object.

  A breaking difference with `PROTOCOL` still equal to the snapshot's fails the test with
  the list of breaking changes. Any other difference (additive only, or breaking after the
  bump) fails it as "snapshot out of date". Either way the fix ends with regenerating and
  committing the snapshot:
  `UPDATE_PROTO_SCHEMA=1 cargo test -p hlctrl-priv proto_schema_snapshot`.
  The schema is the serde shape only: a newtype's validation (the `try_from` it decodes
  through) is not in it, so tightening one is not detected.

- `helper_version` is the workspace version the helper was built from.

- **`op_digests`** maps every op in `ops` to two digests: SHA-256 (lowercase hex) of the
  canonical JSON (object keys sorted, no whitespace) of that op's `params` schema and, separately,
  of its `result` schema, as `proto-schema.json` holds them. Each build embeds the snapshot it was
  compiled with (`hlctrl_priv::proto::digest`), and the snapshot test keeps that file equal to
  the build's types, so equal digests mean both sides decode the op identically. The field is
  optional on the wire (`#[serde(default)]`): a hello without it reads as an empty map.
  Nothing about compatibility is maintained by hand beyond `PROTOCOL`; it is derived from the
  schemas.

- Compatibility is whether the helper decodes what the client sends and sends what the
  client decodes, not whether both are the same build. `skew` (`hlctrl_priv::proto::version`)
  compares the hello with the client's own catalogue and digests and reports, per
  `VersionSkew` variant:
  - `Protocol` — the client's protocol is outside `[min, max]`. Warned about.

  - `MissingOps` — `ops` lacks ops of the client's catalogue (`Method::ALL`), named. Warned
    about; a call to one fails with the helper's typed `unsupported_operation` (`-32601`). An
    op the helper lists that the client does not know is not an incompatibility.

  - `NoDigests` — the hello carries no `op_digests`. Warned about; no op's schemas can be
    compared, and calls proceed unchecked.

  - `SchemaMismatch` — ops both sides serve whose digests differ, each an `OpSchemaMismatch
    { op, params, result, refused }`. Only those ops are affected; an op whose digests match is
    called as usual. An op is **refused** when:
    - its params digest differs (the helper may reject or misread what the client sends); or
    - only its result digest differs and the op is mutating (`Method::is_mutating`: an op
      that can change the node), since a result the client may fail to decode would arrive
      after the helper changed the node; or
    - only its result digest differs, the op is read-only, and the client's decoder of that
      result rejects unknown members anywhere in it (`additionalProperties: false` in the
      client's result schema, `digest::result_is_strict`), since then even an additive change
      fails to decode.

    A result-only difference on a read-only op with a tolerant decoder is warned about. A
    served op the helper reports no digest for, while it reports digests for others, counts
    as differing in both. `meta.hello` is never refused. `Method::is_mutating` is an
    exhaustive match over the catalogue, so a new op cannot be added without classifying it;
    `lock.session` is read-only there, since its locks end with its connection.

- **A refused op is refused by the client, before anything is sent.** `PrivClient::call`,
  `call_streaming` and `session` check the op against the pooled session's cached hello
  first, and every call inside a `PrivSession` against the hello that session is bound to
  (below). A refused op fails with
  `HlError::HelperSchemaMismatch { node, op, helper_version, client_version, params, result }`
  (MCP code `helper_schema_mismatch`). The session stays usable after a refusal.

- **The cached hello is replaced, not only filled** (`HelloCell`), so a helper binary
  replaced under a live pooled session is picked up without a reconnect:
  - every `PrivClient::policy` fetches `meta.hello` and stores it;
  - a call the cached hello would refuse, or one checked against a hello without digests,
    re-fetches `meta.hello` once, stores it and is checked against it. The re-fetch is
    skipped when another caller stored a hello since the one checked (that one is used), or
    when the cached hello is younger than the refresh interval (`HELLO_REFRESH_INTERVAL`,
    ten seconds; `PrivClient::with_hello_refresh_interval`). So a refused call costs at most
    one extra `meta.hello`, and a call whose op the cached hello clears costs none.
    Concurrent re-fetches on one session are serialised into one.
  - `PrivClient::policy` leaves the cached hello in place when the one it fetched is equal
    to it, so its fetch time keeps rate-limiting re-fetches.

  An incompatibility is logged as a warning when a hello that differs from the cached one is
  stored, not on every re-fetch.

- **A session is bound to the hello current when it opens.** Its connection is served by the
  helper process started for that connection (§3.5), so a binary replaced mid-session does not
  serve it, and a hello fetched later may describe a binary the session never reaches.
  `PrivClient::session` takes the cached hello, revalidates it as above when it refuses any op
  or carries no digests (not only when it refuses `lock.session`), checks `lock.session`
  against it, and only then opens the session's connection; the `PrivSession` keeps that
  hello for its life. Every call inside it is checked against that hello alone: no
  `meta.hello` re-fetch, no second channel (which a session holding a channel permit could
  not always get under `max_channels_per_host`). An op refused inside a session stays refused
  for that session's life; a session opened after the helper is fixed is checked against the
  fixed helper's hello.

- **A `helper_version` different from the client's is informational.** It is logged at
  debug, never as a warning; `hlctrl privileges --check` shows both versions and does not
  warn about it.

- **Version skew is reconciled by the server.** At startup, after the policy reconcile,
  `hlctrl-mcp` (`Propagator::update_helpers`, `crates/hlctrl-mcp/src/propagate.rs`) compares
  each helper node's `helper_version` with its own build version
  (`hlctrl_core::helper_update::update_node`, which plans with `plan`) and calls
  `helper.update` (§11.2) on each node that is behind, the nodes concurrently. A node at or
  ahead of the server's version, or whose version is not a strict `X.Y.Z`, is left alone. A
  node whose policy has no `update` section (`unavailable`, feature `update`, reason
  `not_configured`) has not opted in: its step is `skipped`, not failed, so the startup
  report stays `ok`. A helper that does not serve `helper.update`
  (`unsupported_operation` for that op) is likewise `skipped`, with a detail naming
  `packaging/ansible/update-binary.sh`, and no error. Any other refusal fails the step. The steps are logged, audited
  (`helper/update`) and appended to the startup report `/healthz` serves. There is no update
  retry: a node not updated then (unreachable, or the update failed) is updated at the next
  server start or by hand with `hlctrl privileges --update`, and a failed `helper_update`
  step never enters the policy-sync retry set. NixOS nodes are included, so the rebuild is
  started; a node whose config does not yet pin the target release fails fast with
  `command_failed`, reason `not_upgraded` (§11.2). A helper with no `helper.update` in
  `ops` is updated with `packaging/ansible/update-binary.sh` (§13.2).

- The client caches `hello` per node for the life of the pooled session and fetches it
  before the first call that needs the check (`PrivClient::policy` fills the cache from the
  `meta.hello` it makes anyway). Every incompatibility is logged as a warning when the hello
  is fetched.

### 4.7 The caller's role

Every op that judges or touches content carries the caller's role as a required `role`
member of its params, not of the envelope: the envelope admits no other member, and the
per-op digests (§4.6) cover params, so a client and a helper that disagree on the role's
shape see an op schema mismatch.

- **Which ops.** `path.*`, `dir.*`, `file.*` and `secret.*`; `docker.exec`, `docker.logs`,
  `docker.container_inspect`, `docker.container_detail`, `docker.networks`, `docker.volumes`,
  `docker.container_labels` and `docker.network_remove`; `docker.volume_ls`,
  `docker.volume_remove`, `docker.container_remove` and `docker.copy_in`; `compose.config`, `compose.run`,
  `compose.build`, `compose.oneshot`, `compose.job_start`, `compose.ps`, `compose.baseline`, `compose.baseline_add`, `compose.baseline_set`, `compose.baseline_remove`, `compose.baseline_forget`, `compose.drift` and `compose.networks`; the `zfs.*` mutations (with
  `zfs.destroy_keys` and `zfs.rename_keys`) and `zfs.diff` and `zfs.resolve_path`; the `btrfs.*`
  mutations (with `btrfs.snapshots` and `btrfs.destroy_preflight`, which share their params) and
  `btrfs.usage`, `btrfs.subvolumes` and `btrfs.subvolume_show`; `proc.mount_holders`,
  `nfsd.unlock_filesystem`, `host.ref_scan` and `system.stats`. `Method::takes_role` is that list, as an exhaustive match; a unit
  test checks it against the params schemas. Every other op takes no role. An op that checks a
  path against the path policy judges it as its role: an admin's read or
  mutation needs no `fs.allow_paths` entry, a tenant's does (the closed fallthrough), and
  `fs.block_paths` and the floor bind both.

- **A missing role fails closed.** The member is required, so a request without it is
  `schema` with `field = "role"`, and nothing runs.

- **Wire shape.** Externally tagged (`proto::role::Role`), like `ComposeVerb::Kill`:

  ```json
  "role": "admin"
  "role": {"tenant": {"projects": ["app"], "allowance": {"entries": [
           {"fields": {"networks": ["net-traefik"]}},
           {"services": ["web"], "fields": {"cap_add": ["NET_ADMIN"]}}],
           "exec_privileged": false}}}
  ```

  - `admin`: the owner (operator sessions and the `hlctrl` CLI).
  - `tenant`: a grant token. `projects` is the set of projects the call itself is
    authorized for (its project, both ends of a `secret.copy`), 0 to 256 names, no
    duplicate. It is empty for a call that concerns no project (`zfs.*`, `btrfs.*`, a
    root-addressed path outside any project); such a tenant is confined to no project.
    `allowance` is what the tenant may use outside its projects: `entries`, each one grant
    rule's (or the server's `shared` set) `fields` for its `services` (omitted: every
    service), judged independently, and `exec_privileged`. Two entries may name the same
    services; nothing is merged, and an entry's `secret_mounts` widens only its own
    `binds`. It is omitted when empty, and every field of an entry is optional and
    omitted when empty: `networks`, `volumes` (`{name, mode}`), `binds`
    (`{source, mode}`, `source` an absolute path in its one normalised spelling), `bind_classes`
    (`gpu`, `host_metrics`, `host_logs`, `docker_state`), `devices` (a path under `/dev` or
    a CDI name), `gpu`, `cap_add` (bare names from the capability list; `ALL` is refused),
    `group_add`, `privileged`, `host_network`, `host_namespaces` (`pid`, `ipc`, `uts`,
    `cgroup`, `userns`), `security_opt`, `device_cgroup_rules` (`<a|b|c> <major>:<minor>
    <rwm>`), `log_drivers`, `socket_proxy` (`none`, `read`, `write`), `volume_drivers`
    (`nfs`, `cifs`), `network_drivers` (`macvlan`, `ipvlan`), `annotations`, `oom`,
    `secret_mounts`. `mode` is `ro` or `rw`; `rw` admits `ro`. No field names an image.
  - **Validation.** Every member is refused when unknown, at every level. Every value is a
    validated newtype: no wildcard (`*`, `?`, `[`), no NUL or control character, bounded
    length; every list (`entries` and each entry's `services` included) holds at most 256 entries. Nothing is
    sanitized.

- **Who sets it.** The controller asserts the role and the helper trusts it: whoever holds
  the controller's SSH key is already root-equivalent on the node. The `hlctrl` CLI is always
  `admin`. `hlctrl-mcp` maps an operator principal to `admin` (an OAuth operator session, and
  trusted automation too: an operator client whose approval gate is `none` asks nothing but
  is still an operator) and a grant principal to a tenant confined to the call's projects,
  never to `admin`. The tenant's allowance is one entry per grant rule covering the project,
  each the rule's `compose` allowance for its `services` (a container rule: its container's
  compose service), plus an entry of the node's `server.yaml` `shared` set for every
  service, and `exec_privileged` from an exec or one-shot rule that sets it (`hlctrl-mcp`
  `role::resolve_allowance`). Entries are never merged; the helper judges each on its own,
  so an entry's `secret_mounts` binds only its own items. A call that
  concerns no project (a dataset, a node) carries a tenant with no allowance.
  `hlctrl_core::caller::CallerRole` carries that choice from each edge to
  every request; there is no default.

- **What the helper does with it.** Each handler converts the role once
  (`ops::caller::Caller`). What differs per role, all compiled in (node policy has no
  per-role section):
  - the path policy (§6.1): a tenant's reads and writes are held to `fs.allow_paths` minus
    `fs.block_paths`; an admin's writes are too, but an admin's reads need no allow entry;
    the absolute path form, and with it every path outside the roots, is the admin's alone;
    the root itself is named by a tenant's read-only ops alone;
  - the floor (§8): `snapshot_dir`, `docker_system` and `helper_integrity` bind a tenant's
    reads as well as every caller's writes; an admin may read there;
  - the compose content check's verdicts (§10.3, §10.10): an admin is refused only what
    no caller gets past; a tenant is held to its project plus its allowance and baseline;
  - the project baseline (§10.11): an admin's run records what the render holds and
    `compose.baseline_set`, `_add` and `_remove` are the admin's alone (`denied`, rule
    `admin_only`); a tenant's run reads it as the ceiling and never changes it;
  - `stale_container` on `start`/`restart` (`ops::compose::refuse_stale`;
    `docs/operation-safety-architecture.md` §8.5): tenant only;
  - exec and one-shots into a privileged container (§10.5, §10.5.1, §10.5.2, §10.6): an admin runs
    them; a tenant needs `exec_privileged`;
  - `docker.exec`, `docker.logs`, `docker.container_inspect`, `docker.container_detail`,
    `docker.container_remove`,
    the compose ops that take a role and the `secret.*` ops: a tenant is refused a container or project outside
    its `projects` (`denied`, rule `tenant_scope`), and a scrub set for a container in no
    project, which is the node-wide set (§8.2), is the admin's alone;
  - `docker.networks` (every project's networks) is the admin's (`tenant_scope`);
    `docker.volumes`, `docker.container_labels` and `docker.network_remove` serve a tenant
    only for a project (or a network labelled with a project) of its own;
  - `zfs.rename`, `zfs.rename_keys`, `dir.rename` and `dir.remove_tree` are the admin's
    (`admin_only`), as is `host.ref_scan`;
  - `system.stats` serves a tenant the totals and leaves out the process list, which names
    what other projects run;
  - the ZFS mutations (§11.6): the properties a caller may name, the `sharenfs` grammar, and
    whether a snapshot that is not `pre-*` may be rolled back to or destroyed.
  The path guard's symlink and hardlink rules, the setuid rules (§7.2) and the rest of the
  floors (§6, §8) bind both roles alike.

## 5. Node policy

### 5.1 Location and loading

- **Location.** `/etc/hlctrl/policy.yaml`, written by the NixOS module or the Ansible role
  (§13), unless `serve` finds an absolute, normalized path in `HLCTRL_POLICY_PATH`
  (`LoadConfig::from_env_value`); the Ansible role sets it to a file in a root-owned clone
  of the `homelab-ctrl-config` repo when `hlctrl_priv_config_repo_url` is set (§13.2). When
  that clone does not exist, `policy.sync` creates it if `HLCTRL_CONFIG_URL` names the repo
  (`HLCTRL_CONFIG_DIR`, default `/var/lib/hlctrl-config`, is the clone directory, and the
  policy path must be `<dir>/nodes/<host>/policy.yaml`); `docs/filesystem-privileges.md`
  (First clone) has the steps and refusals. A relative or unnormalized value, or one whose
  file name does not end in `.yaml` or `.yml`, refuses every call like any other load
  failure (§5.4). The helper never writes the policy.
- **Which file.** The configured path is the one file the helper reads, exactly as named;
  no other file in its directory is read in its place. A missing file is
  `LoadError::PolicyFile` naming that path. `serve`, `hlctrl-priv check-policy <path>`
  (which prints the file it read) and `policy.sync` (§11.2, which reads the same path in
  the fetched commit) all read it this way.
- **Format.** The node policy is YAML. The configured path's file name must end in `.yaml`
  or `.yml` (`policy::load::require_yaml_path`); any other name, `.toml` included, is
  refused before the file is opened with `LoadError::NotYaml`, which reads
  `node policies are YAML: <path> must end in .yaml or .yml`. The content is never
  sniffed. `parse_policy` is the parser; it produces the `PolicyFile` of
  `crates/hlctrl-priv/src/policy/schema.rs`.
- **Reading it.** The controller reads the parsed policy through `meta.policy_get`; the
  wire shape is `PolicyFile`, and the policy digest (`meta.hello`) is the SHA-256 of the
  bytes of the file that was read.
- **Parsing.** `deny_unknown_fields` on every mapping. An unknown key fails the load: a
  dropped block entry would fail open (the same reasoning as the controller's path guard, `PathGuardBuilder` in
  `crates/hlctrl-core/src/fs/guard.rs`). In YAML:
  - an anchor (`&name`) or alias (`*name`) anywhere in the text, comments and quoted
    strings included, fails the load before the text is parsed (`LoadError::Anchor`, which
    names the line and column; the check is `yaml_guard::find_anchor_or_alias`, the one
    every YAML file the project reads shares). `a&b` and `a*b` inside a word are data and
    pass; a comment such as `# the *arr stack` is refused. Merge keys (`<<: *base`) need an
    alias and are therefore refused too;
  - a duplicate key in any mapping fails the load, keys that differ only in scalar type
    (`true` and `"true"`) included (`yaml_guard::check_duplicate_keys`);
  - the file is one document holding one mapping; a second document fails the load;
  - a value is typed by the schema: a quoted `"1"` is a string and fails where a number is
    expected.
  A file that is not UTF-8, or does not parse, is `LoadError::Parse`.

### 5.2 Schema

```yaml
version: 1                       # integer; must be 1
peer_uid: 991                    # u32; the hlctrl account's uid; not 0; must exist in /etc/passwd

roots:
  docker:                        # key: RootName
    path: /pool1/docker          # absolute directory (§5.4 rules)
    projects: true               # bool, default false: compose projects live at <path>/<project>/

fs:
  allow_paths: [/pool1/docker]                      # [PathPattern, allow grammar]
  block_paths: [/pool1/docker/hl-ctrl]              # [PathPattern, block grammar]
  allow_datasets: [pool1/docker/data]               # [DatasetPattern, allow grammar]
  block_datasets: [pool1/docker/data/hl-ctrl]       # [DatasetPattern, block grammar]
  redact:                        # same fields and semantics as RedactRule
    - path: "/pool1/docker/*/config.xml"
      mask_keys: []
      mask_paths: []
      unmask_keys: []
      unmask_paths: []
      inline_secrets: allow      # allow | deny

update:                          # optional; absent, helper.update is unavailable (§11.2)
  releases_url: https://github.com/example-org/mcp-homelab-ctrl/releases/download   # https only
  public_key: "<44 characters of standard base64>"   # raw 32-byte Ed25519 public key
  channel: release               # release (the default and the only value)

snapshots:                       # optional
  pre_ttl: 14d                   # SnapshotTtl; default 14d: the retention TTL of every pre-op ZFS snapshot whose request names no ttl and whose dataset sets or inherits none
  ttl_property: dredge:ttl       # TtlProperty (a UserProp); default dredge:ttl: the property the node's snapshot reaper reads the TTL from; its namespace is reserved to the admin

sanoid:                          # optional; absent, every sanoid.* op is denied (§11.12)
  config: /etc/sanoid/sanoid.conf   # absolute, normalized, a file named sanoid.conf; its directory also holds sanoid.defaults.conf

kubernetes:                      # optional; absent, every kube.* op is unavailable (§11.15)
  manifests: /srv/k3s/manifests  # absolute, normalized: one kustomize directory per application

btrfs:                           # optional; absent, no btrfs subvolume is created or deleted (§11.7)
  subvolumes:                    # allow patterns beneath a root; each covers its subtree
    - /srv/volumes
```

**Retired keys.** `exec_into_privileged`, `bind`, `compose.grants` and
`compose.networks` are not in the schema: like any unknown key they fail the load. When the
typed parse fails and the file sets one of them (`policy::schema::RETIRED_KEYS`), the error
is `LoadError::RetiredKey`, naming the key and where its content is configured: a
tenant's grant compose allowance or `exec_privileged` (DESIGN.md §6.3), or the server's
`shared` section; an admin needs none of it. `hlctrl-priv check-policy`, the helper's start
and `policy.sync` (`validation_failed`, reason `policy`) all refuse such a file.

A value that begins with `&` or `*` is refused even when quoted (§5.1); every path and
pattern in the policy is absolute, so none begins with either. The `fs` mapping is `FsSection` (`crates/hlctrl-priv/src/policy/schema.rs`), redact fields included.

**Types and validation:**

| Type | Rule |
|---|---|
| `RootName` | `[a-z][a-z0-9_-]{0,31}`; unique |
| root `path` | Absolute, normalized (no `.`, `..`, empty or trailing component), at most 4096 bytes; an existing directory; no symlink component (opened with `openat2(RESOLVE_NO_SYMLINKS)` from `/`); not forbidden (§5.4) |
| `PathPattern` | The grammar of the controller's `PathGuard` (`crates/hlctrl-core/src/fs/guard.rs`): allow entries take whole-component `*` and `**`; block entries also take in-component `*` and `?`. Every `allow_paths` entry must lie at or beneath some root, or the load fails |
| `DatasetPattern` | The same grammar in the dataset namespace |
| `fs.redact` entry | Carried verbatim to `meta.policy_get`. Its globs are validated by the controller, which is the only place they are evaluated (§5.5) |
| `update` | Optional; absent, `helper.update` is `unavailable` (feature `update`, reason `not_configured`). Unknown members are refused. It is not part of `meta.policy_get`. The section is required on NixOS as well: it is the node's opt-in to remote updates, though NixOS uses neither member |
| `update.releases_url` | The releases download base (on GitHub `https://github.com/<owner>/<repo>/releases/download`): `https://` followed by a host of `[A-Za-z0-9.-]` (no leading or trailing `-` or `.`, no `..`), an optional numeric port of at most five digits and an optional path of non-empty components, none `.`, `..` or containing `:`; only `[A-Za-z0-9._~/:-]` anywhere, so no userinfo, query, fragment or escape; at most 512 bytes; no trailing `/` (`check_releases_url`, `crates/hlctrl-priv/src/policy/mod.rs`). The load fails otherwise (`PolicyError::Update`, field `releases_url`). `update.registry_url` is a retired key: a policy that sets it fails to load (`LoadError::RetiredKey`, naming `releases_url`) |
| `update.public_key` | Standard base64 of exactly 32 bytes, a raw Ed25519 public key (not PEM or DER); the load fails otherwise (`PolicyError::Update`, field `public_key`). A value that is 32 bytes but not a valid Ed25519 point loads and fails at the update (`validation_failed`, reason `public_key`). The key every release must be signed with (§11.2) |
| `update.channel` | `release`, the default and the only value: the published `v<version>` releases (`UpdateChannel`, `crates/hlctrl-priv/src/policy/schema.rs`) |
| `snapshots` | Optional (`SnapshotsSection`, `crates/hlctrl-priv/src/policy/schema.rs`); unknown members are refused. It is not part of `meta.policy_get` |
| `snapshots.pre_ttl` | A `SnapshotTtl` (`crates/hlctrl-priv/src/proto/zfs_ops.rs`, re-exported by the policy module; the same type as `zfs.snapshot`'s `ttl` param): 1 to 6 ASCII digits with no leading `0`, then exactly one unit of `s`, `m`, `h`, `d`, `w` or `y` (e.g. `14d`); `never`, a bare number and anything else fail the load (`PolicyError::PreTtl`). Absent, `14d` (`DEFAULT_PRE_SNAPSHOT_TTL`). `zfs.snapshot` without a `ttl` param creates every pre-op snapshot whose dataset sets or inherits no TTL property with it as the snapshot's own; one whose dataset has the property inherits that instead (§11.6). A request's `ttl` overrides both. The grammar is a strict subset of the snapshot reaper's duration, whose meaning is the reaper's contract |
| `snapshots.ttl_property` | A `TtlProperty` (`crates/hlctrl-priv/src/proto/zfs_ops.rs`, re-exported by the policy module): a `UserProp` (`ns:name`); anything else fails the load (`PolicyError::TtlProperty`). Absent, `dredge:ttl` (`DEFAULT_TTL_PROPERTY`). The ZFS user property `zfs.snapshot` reads on the dataset and stamps on the snapshot, and whose namespace (the text up to and including its first `:`) `zfs.create`, `zfs.set` and `zfs.inherit` reserve to the admin (§11.6). `meta.policy_get` reports it (`ttl_property`), so the controller can tell a reserved property from an ordinary one |
| `btrfs` | Optional (`BtrfsSection`, `crates/hlctrl-priv/src/policy/schema.rs`); unknown members are refused. It is not part of `meta.policy_get`. Absent, `btrfs.subvolume_create`, `btrfs.subvolume_delete` and `btrfs.snapshot_delete` are `denied` (rule `btrfs_subvolumes`); `btrfs.snapshot` does not consult it |
| `btrfs.subvolumes` entry | A `PathPattern` allow entry that lies beneath a policy root (`PolicyError::BtrfsOutsideRoots` otherwise, `PolicyError::BtrfsPattern` for a bad pattern). An entry covers its path and everything below it. Evaluated in addition to `allow_paths`/`block_paths`, never instead |
| `sanoid` | Optional (`SanoidSection`, `crates/hlctrl-priv/src/policy/schema.rs`); unknown members are refused. It is not part of `meta.policy_get`. It is the node's opt-in to the `sanoid.*` ops: absent, each is `denied` (rule `sanoid_not_configured`). On NixOS, where sanoid.conf is generated from the system configuration, the ops are `unavailable` (`data.reason = "nixos"`) whatever the policy says |
| `sanoid.config` | An absolute, normalized path (no `.`, `..`, empty or trailing component, at most 4096 bytes) to a file named exactly `sanoid.conf` (sanoid reads `<configdir>/sanoid.conf`), in a directory other than `/`; the load fails otherwise (`PolicyError::Sanoid`). The directory is opened at each call from `/` with no symlink in any component and must be owned by the helper's user and not group- or other-writable (`denied`, `sanoid_dir_untrusted`). It must also hold `sanoid.defaults.conf` (a regular file owned by the helper's user, not group- or other-writable, read through a symlink if it is one) for a mutation |
| `kubernetes` | Optional (`KubernetesSection`); unknown members are refused. It is not part of `meta.policy_get`. It is the node's opt-in to the `kube.*` ops: absent, each is `unavailable`. A helper that predates the section refuses a policy that has it, so update the helper first |
| `kubernetes.manifests` | An absolute, normalized path other than `/`; the load fails otherwise (`PolicyError::Kubernetes`). The directory that holds one kustomize directory per application. Its `secrets/` directories feed the scrub (§8.2); nothing is written there |

### 5.3 Defaults

- **No `fs` mapping:** a tenant can read and write nothing, and an admin can write nothing
  inside a root, because those require `allow_paths`. An admin's reads inside a root, and
  its reads and writes outside every root by the absolute form (§6.1), need no entry.
- **No `compose` mapping:** a tenant operation's image pulls share a 900-second budget
  (§10.10, §10.11).
- **Path semantics are deliberate.** For a tenant, `allow_paths` minus `block_paths`
  governs **both** reads and writes, and every path must also lie beneath a root. For an
  admin it governs writes inside a root; an admin's reads inside a root are held to
  `block_paths` and the floor only (§6.1). Root ownership of a file does not stop a read.

### 5.4 Startup refusals

The helper refuses to serve when any of the following is true. It answers a root peer with
`-32603`, kind `internal`, `data.reason = "policy"`, and any other peer with `unauthorized`
(§3.4), so the policy's state is never revealed to a non-root peer; it logs the cause and exits.

1. **Policy file.**
   - The policy file is not a regular file (opened `O_NOFOLLOW`, so a symlink
     fails).
   - It is not owned by uid 0.
   - `mode & 0o022 != 0`.
   - It is larger than 1 MiB.
   These apply to the file picked (§5.1). The fd they ran on is the one read (bounded at
   1 MiB + 1 byte), and the digest is of those bytes; the name is never
   opened a second time.
2. **Policy directories.** Any of `/etc/hlctrl` or `/etc` is not root-owned, is group- or
   other-writable, or is a symlink. Under `HLCTRL_POLICY_PATH` the same holds for every
   ancestor directory of the file, up to and including `/`.
3. **Hardlink protection.** `/proc/sys/fs/protected_hardlinks` is not `1`.
4. **Forbidden roots.** A root equals `/`, or equals, is an ancestor of, or is a descendant
   of any of `/etc`, `/usr`, `/boot`, `/root`, `/run`, `/proc`, `/sys`, `/dev`. (`/` is
   equality-only: every path descends from it.) This makes
   `/etc/hlctrl/` unreachable from every root. A root under `/run` would also reach
   `/run/hlctrl-priv/`. A root may also not equal or contain the policy file's directory
   (`LoadError::RootReachesPolicy`), which matters only under `HLCTRL_POLICY_PATH`; this
   check also runs in `check-policy`.
5. **Overlapping roots.** One root is a descendant of another, or two roots share a path.
6. **Runtime directories.** `/run/hlctrl-priv/locks` or `/run/hlctrl-priv/holders` is
   missing, is not root-owned at mode 0700, or is a symlink; or `/run/hlctrl-priv/locks` is
   not on tmpfs (`LockDirs::check`, §9.1).
7. **Bad policy.** Any validation in §5.2 fails, including an unknown key (a retired one
   too, §5.2), a `peer_uid` absent from `/etc/passwd`, or a root that does not open as a
   directory without a symlink component.

The checks run in the order 1, 2, 3, 6, 7 (4 and 5 are part of 7), and the first failure
is the one logged. The loader is `policy::load` (`LoadConfig`, `load`); every path and the
expected owner uid are injectable so the refusals are tested unprivileged against a
tempdir. `LoadConfig::production()` is the layout above with owner 0.

### 5.5 `fs_rules` live in the node policy

- **Source.** `fs_rules` is not read from `nodes.yaml`. A `nodes.yaml` that still carries the key fails to
  load, with a message naming `/etc/hlctrl/policy.yaml`
  (`crates/hlctrl-core/src/inventory.rs`, `NodeEntry`). Its typo guard
  (`is_fs_rules_typo`) catches a misspelling too.
- **Controller guard.** The controller builds its `PathGuard` from `meta.policy_get`'s
  `fs` table. Every time an operation asks for the policy (`PrivClient::policy`), the
  controller calls `meta.hello` for the node's current policy digest: the copy cached for the
  pooled session is used only while its digest equals that one, and otherwise
  `meta.policy_get` is fetched again and replaces it (§12.2). A rule changed on the node
  therefore applies to the controller's next operation, not the next session. Controller-side
  checks are early errors only; the helper is authoritative.
- **Redaction stays on the controller.** The helper returns raw content to the controller,
  and the controller masks it before anything reaches an agent (`redact::masked`, `crates/hlctrl-core/src/files/redact/mod.rs`). The rules come from `fs.redact`.
- **Block lists never reach an agent.** A node description (`homelab_nodes`, built from
  `nodes.yaml`) carries no `fs` table, and no tool returns `meta.policy_get`'s result.

## 6. Path safety

### 6.1 Resolution

A `PathRef` is `{root: RootName, rel: RelPath}`.

- **`RootName`** is a lookup key into `policy.roots`. An unknown name is `not_found`.
- **`RelPath`** is non-empty and at most 4096 bytes, with at most 64 components. It has no
  NUL or other control character, no leading `/`, no empty, `.` or `..` component, and no
  trailing `/`. Joined to its root, the whole path must still fit 4096 bytes and 64
  components, or the op is `schema` (field `path`): a root and a rel path are each bounded,
  their sum is not.
- **The root itself** is named by the whole value `"."` — and only by it: `./a`, `a/.` and
  the empty string stay refused. It has no components; its checked path is the root's own
  path. A **tenant** names it with read-only ops alone (`path.resolve`, `path.stat`,
  `dir.list`, `zfs.resolve_path`, `btrfs.usage`, `btrfs.subvolumes`,
  `btrfs.subvolume_show`, …): every op that checks its path for a mutation (`file.*` writes,
  `dir.create`, `dir.remove`, `file.rename` on either side, `file.attrs`, `btrfs.snapshot`,
  …) refuses it with `denied` (rule `root_itself`) before anything is opened. An **admin**
  may also change the root's own attributes (`file.attrs`); for every caller the resolver's
  `locate` (the step every create, unlink, link and rename goes through) refuses it, so a
  policy root is never created, renamed or removed through the helper.

The `path.*`, `dir.*` and `file.*` ops take an `FsPathRef` instead: either a `PathRef`
(`{root, rel}`), or the **absolute form** `{abs: FsAbsPath}` (`{"abs": "/etc/nginx/nginx.conf"}`).
The absolute form exists on these ops alone; every other op (`zfs.*`, `btrfs.*`, `docker.*`,
`compose.*`) keeps `PathRef`, so it cannot be sent a path outside the roots.

- **`FsAbsPath`** is `/` followed by a `RelPath`, or `/` alone: the `RelPath` grammar
  above, rule for rule, beneath the host's `/`. Any other spelling is `schema`.
- **Admin only.** A tenant's absolute form is `denied`, rule `abs_path`, before anything is
  resolved. A request with no `role` is `schema`, as for every op that takes one.
- **A path inside a root is that root's path.** The helper maps an absolute path at or
  beneath a policy root to that root's `PathRef` and judges it exactly so: the same policy,
  floor (`secret_dir` included), `root_itself`, project and lock key. The form cannot step
  around a root's rules.
- **Outside every root** the path is resolved from the host's `/`, opened once like a root
  (`openat2(AT_FDCWD, "/", {O_PATH|O_DIRECTORY, RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS})`),
  with the same `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` lookup as a
  root's, so §6.2 (symlinks) and the hardlink, setuid and set-id rules (§7) hold unchanged.
  The policy check is `guard::RuleSet::evaluate_outside_roots_admin`: a read as an admin's
  read inside the roots; a mutation refused by every compiled-in block (`docker/system`
  and `/run/secrets` both bind it) and every `fs.block_paths` entry, and admitted without
  an `fs.allow_paths` entry. The floor (§8) applies on the real path, `pseudo_fs` and
  `helper_integrity` included. The server's approval trigger `write_outside_roots` stands in
  for the allow entry (the owner is asked once, and trusted automation is audited
  `approved_upstream` instead); the helper asks nothing. Outside a projects root there is no
  project and no lock key, and the helper takes no snapshot (it never does; the controller's
  pre-write snapshot needs a dataset it knows).
- **Listing from above a root.** A `dir.list` of an absolute path that descends into a
  policy root judges each entry's `secret_dir` by the root it lies in.

At process start the helper opens each root once, with `openat2("/", root.path, {flags:
O_PATH|O_DIRECTORY|O_CLOEXEC, resolve: RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS})`.

Every target is then resolved from that root dirfd with:

```text
openat2(root_fd, rel, {flags, mode,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS})
```

- **No `RESOLVE_NO_XDEV`.** Datasets under a root are separate mounts, and the resolver must
  cross them.
- **Two steps for regular files.** The target is opened `O_PATH|O_NOFOLLOW` first and
  `fstat`ed. A regular file is then re-opened for I/O through `/proc/self/fd/N`. A FIFO or
  device node is therefore never opened for I/O, which could block or have side effects.
- **Missing kernel support.** If `openat2` returns `ENOSYS` (kernels before 5.6), the helper
  refuses to serve. There is no fallback resolver.
- **Policy check.** After resolution, the path the helper checks is `root.path + "/" + rel`.
  Because resolution refused every symlink, this lexical path **is** the real path. The
  decision (`ops::path_decision`) is per role and direction:
  - a tenant's read or write, and an admin's write, must be allowed by `fs.allow_paths` and
    not blocked by `fs.block_paths` (`evaluate_closed`: nothing matching is a denial);
  - an admin's read is refused only by a configured `fs.block_paths` entry and by the
    compiled-in blocks the floor binds an admin read with (`/run/secrets`; `docker/system` is
    lifted). A path inside a snapshot directory is also held to every live path it may be a
    copy of, so a block on `<dir>/x` covers `<dir>/.zfs/snapshot/<s>/x`;
  - the compiled-in floor (§8) applies on top, per role.

### 6.2 Symlinks

Symlinks are refused, never followed. `RESOLVE_NO_SYMLINKS` fails any path with a symlink in
a parent component, with `ELOOP`, which the helper reports as `denied`, rule `symlink`.

- A symlink as the **final** component is opened `O_PATH|O_NOFOLLOW`, which yields the link
  itself. `path.resolve` and `path.stat` report it (kind `symlink`, metadata of the link);
  every other op refuses it with the same `denied`, rule `symlink`.
- `dir.list` reports a symlink entry with its kind and its `readlink` target text. It never
  descends through one.
- There is no per-root symlink exception.

### 6.3 Hardlinks

- Every mutation of a non-directory refuses `st_nlink > 1` (kind `conflict`, reason
  `hardlinked`).
- The helper requires `fs.protected_hardlinks=1` (§5.4). With that set, an unprivileged
  account on the node cannot create a hardlink to a file it does not own, such as
  `/etc/shadow`, inside a writable tree.
- Together, these stop a write from reaching an inode outside the roots under another name.

### 6.4 No path-taking std calls

The helper crate's `clippy.toml` bans every path-taking `std::fs` and `std::path` filesystem
call with `disallowed-methods`, among them:

- `std::fs::{File::open, File::create, OpenOptions::open, read, read_to_string, write,
  metadata, symlink_metadata, read_dir, create_dir, create_dir_all, remove_file, remove_dir,
  remove_dir_all, rename, copy, hard_link, set_permissions, canonicalize, read_link}`;
- `std::path::Path::{exists, is_file, is_dir, metadata, symlink_metadata, canonicalize,
  read_dir, read_link}`;
- `std::os::unix::fs::{chown, lchown, fchown, symlink, chroot}`;
- the absolute-path `rustix::fs` forms (`open`, `stat`, `lstat`, `readlink`, `chown`,
  `chmod`, `mkdir`, `unlink`, `rmdir`, `rename`, `link`, `symlink`, `symlinkat`, `access`).

The ban is `[lints.clippy] disallowed_methods = "deny"` in the crate manifest with the list
in `crates/hlctrl-priv/clippy.toml`, so a new call anywhere in the crate is a build error
under the workspace `cargo clippy -- -D warnings`.

All filesystem work goes through one `fsops` module built on `rustix` (`openat2`, `*at`
calls, `fstat`, `fchown`, `fchmod`, `linkat`, `renameat2`, `unlinkat`, `getdents`).

The only `#[allow(clippy::disallowed_methods)]`s outside test fixtures are `fsops::fixed`,
the lock layer's fixed opens (`lock::file::open_dir`, `lock::record::read_proc`,
`lock::record::proc_state`) and `exec/spawn.rs` (spawning only, §6.5); the path-taking calls
are made only for these fixed paths:

- the policy file, `/etc/hlctrl` and `/etc`;
- the program candidates of §6.5, the docker CLI's plugin directories, `docker-compose`
  plugins and `/root/.docker/config.json` (§6.5), and the ancestors of what they resolve to;
- `/proc/self/*`, `/proc/<pid>/*`, `/proc/locks` and `/proc/sys/fs/protected_hardlinks`;
- `/proc/fs/nfsd/*`;
- `/etc/passwd` and `/etc/group`;
- `/run/hlctrl-priv/*` (including the parent of the lock directory, under which
  `compose.config` makes its candidate copies, §11.10);
- `/` itself, opened `O_PATH` as the start of the bind check's host-path walk (§10.3); every
  step below it is a single-name `openat2` from the previous directory's fd.

A new `allow` is a reviewed diff: `grep -rn disallowed_methods crates/hlctrl-priv/src`
enumerates every site.

Gaps the method ban cannot see are closed separately:

- The `*at` forms take a dirfd, so `statat(CWD, "/etc/x")` is a path-taking call the ban
  does not name. A unit test (`fsops::fixed::tests::cwd_is_named_only_here`) reads the
  crate's sources and fails if `CWD` appears anywhere but `fsops/fixed.rs` and the
  resolver's `open_root`.
- Process spawning: `std::process::Command::new`, `CommandExt::pre_exec` and
  `CommandExt::process_group` are on the ban list, with the one allow in `exec/spawn.rs`
  (§6.5), and a source test keeps `Command` out of the rest of the crate.

### 6.5 Children

- **Paths given to children.** A child that needs a filesystem path gets `/proc/self/fd/N`,
  for an fd the helper resolved itself and left inheritable for that exec only. A child never
  gets a string the caller sent. Docker and ZFS objects are passed by name, and that name is
  the value the helper enumerated (§10.1, §11).
- **Program paths** are compiled in, as an ordered candidate list per platform. They never
  come from the policy or from `PATH`:

| Program | Debian/Ubuntu candidates | NixOS candidates |
|---|---|---|
| `zfs` | `/usr/sbin/zfs`, `/sbin/zfs` | `/run/current-system/sw/bin/zfs` |
| `zpool` | `/usr/sbin/zpool`, `/sbin/zpool` | `/run/current-system/sw/bin/zpool` |
| `btrfs` | `/usr/bin/btrfs`, `/bin/btrfs`, `/usr/sbin/btrfs` | `/run/current-system/sw/bin/btrfs` |
| `docker` | `/usr/bin/docker` | `/run/current-system/sw/bin/docker` |
| `sanoid` | `/usr/sbin/sanoid`, `/usr/bin/sanoid`, `/usr/local/sbin/sanoid` | `/run/current-system/sw/bin/sanoid` |
| `nvidia-smi` | `/usr/bin/nvidia-smi` | `/run/current-system/sw/bin/nvidia-smi` |
| `k3s` | `/usr/local/bin/k3s`, `/usr/bin/k3s` | `/run/current-system/sw/bin/k3s` |

- **Platform.** `nixos` when `/etc/NIXOS` exists, otherwise `debian`.

- **Choosing a candidate.** Programs are resolved once per process (`exec::Programs::probe`).
  The first candidate that passes is used:
  - it is opened `O_PATH`, following symlinks (the NixOS candidates are symlink chains into
    `/nix/store`), and canonicalized by reading `/proc/self/fd/N`;
  - the real path is walked with `lstat` from the binary up to `/`. The binary must be a
    regular file with an execute bit, owned by root, not group- or other-writable, with the
    same (dev, ino) as the opened fd. Every ancestor directory must be owned by root and not
    group- or other-writable. The one exception is the literal directory `/nix/store`
    (`root:nixbld 1775`): it is accepted when it is sticky and the entry below it on the path
    is root-owned, since the sticky bit stops anyone but that entry's owner renaming or
    removing it. No other sticky directory (`/tmp` included) is accepted.
  - The `O_PATH` fd stays open for the life of the process, and the child execs
    `/proc/self/fd/N` of it (argv\[0\] is the canonical path), so the binary that was checked
    is the binary that runs. The fd is inherited by the child (a `#!` script's interpreter
    reopens it by that name); it is an `O_PATH` fd of the program's own binary.
  - The kernel must have `close_range(CLOSE_RANGE_CLOEXEC)` (**Linux 5.11 or later**;
    an older kernel is unsupported). It is probed once per process; without it every
    program is unavailable (`ResolveError::CloseRange`) and no child is ever started. There
    is no fallback.
  - For `docker`, the CLI's plugin search must pass the same rules (below); otherwise
    `docker` is unavailable with the typed reason (`ResolveError::Plugins`).
  - No usable candidate means the program is unavailable: an op that needs it fails
    `unavailable` with `data.feature` (`zfs` for `zfs` and `zpool`, `btrfs`, `docker`) and
    `data.program`. `meta.hello` reports `zfs` when both `zfs` and `zpool` resolved,
    `btrfs` and `docker` likewise; `nfsd_unlock` is not a program. `nvidia-smi` is no
    `meta.hello` feature: without it `system.stats` answers with no NVIDIA figures. Nor is
    `k3s`: without it the `kube.*` ops are `unavailable` (`feature` `kubernetes`).

- **Child environment.** Cleared, then exactly: `PATH` (on `debian`,
  `/usr/sbin:/usr/bin:/sbin:/bin`; on `nixos`, `/run/current-system/sw/bin`),
  `LANG=C.UTF-8`, `HOME=/root`, and for `docker` `DOCKER_CONFIG=/root/.docker`. An op may add
  a variable from a closed list (`exec::EnvExtra`: `DOCKER_CLI_HINTS=false`). `zfs share`
  runs `exportfs` itself, through `PATH`.

- **The compose plugin.** `docker compose` is the docker CLI's plugin. With the environment
  cleared and `DOCKER_CONFIG` fixed to `/root/.docker`, the CLI's plugin search is:
  - `$DOCKER_CONFIG/cli-plugins`;
  - each `cliPluginsExtraDirs` entry of `$DOCKER_CONFIG/config.json`;
  - the compiled-in system directories `/usr/local/lib/docker/cli-plugins`,
    `/usr/local/libexec/docker/cli-plugins`, `/usr/lib/docker/cli-plugins` and
    `/usr/libexec/docker/cli-plugins`.

  The system directories are what the Docker CLI binary compiles in (read from a
  current CLI binary; re-check when Docker is upgraded). The first two
  sources come from the CLI's documented config handling, and were **not verified** against
  the CLI source (it is not in the local module cache). The NixOS package may compile in
  its own store directory instead, also **unverified**; a store path is root-owned and
  immutable. At probe time:
  - `config.json` must pass the program rules (a root-owned, non-writable regular file on
    a trusted path). If it exists, it is read once, and only `cliPluginsExtraDirs` is
    decoded; registry credentials in it are skipped and never held. Each entry must be an
    absolute path.
  - Every listed directory that exists must be a trusted directory, and a `docker-compose`
    inside it must be a trusted executable.
  - A path that does not exist must have a trusted nearest existing ancestor, so only root
    can create it.

  Any failure makes `docker` unavailable with `ResolveError::Plugins` and the path and
  reason. `DOCKER_HOST` and `DOCKER_CONTEXT` are never set.

- **Argv.** Built by `exec::Cmd` from two sources only: static `&'static str` fragments, and
  typed values (`DatasetName`, `ProjectName`, `ServiceName`, `LockName`, unsigned integers,
  and each later op's own newtypes) that become exactly one element each through a sealed
  trait (`exec::ArgValue`). A composite element such as `<k>=<v>` is one validated type,
  never a `format!` at the call site. No shell. An element that would start with `-` is
  refused (`schema`) unless it follows a `--` the builder emitted. Every caller-derived
  operand follows `--`, where the program honours it. An op may mark an element sensitive:
  it is `<redacted>` in every argv summary and error, and masked in stderr excerpts.

- **Fds.** A path is passed as `/proc/self/fd/N` (or `/proc/self/fd/N/<name>` for a new
  entry directly inside a resolved directory, `<name>` one path component). Between fork and
  exec the child marks every fd above 2 close-on-exec (`close_range(3, ~0,
  CLOSE_RANGE_CLOEXEC)`; a failure fails the spawn), then clears `FD_CLOEXEC` on exactly the
  fds its argv names plus the program's own `O_PATH` fd. Lock fds, the socket and every
  other resolved fd therefore never reach a child.

- **Static fragments stay static.** `Cmd::lit` takes `&'static str`, so only code writes a
  fragment. `Box::leak`, `String::leak` and `Vec::leak` are on the clippy ban list, and a
  source test (`fsops::fixed::tests::no_runtime_string_is_made_static`) refuses any
  `OnceLock`, `LazyLock` or `OnceCell` of a `String`.

- **Captured output.** A capture's stdout is reachable only as bytes for the op to parse
  (`Captured::stdout_bytes`). Its stderr is kept only as the masked, bounded excerpt
  (`Captured::stderr`, the last 8 KiB); the raw stderr is dropped.

- **Stdin** is `/dev/null`, except for an interactive child (`docker.exec` with `stdin`),
  whose stdin is a pipe fed from stream 0.

- **cwd** is `/`. Compose is the exception: it runs with the resolved project directory as
  its cwd (`fchdir` between fork and exec), with `--project-directory .` and `-f <name>`
  relative to it. Compose resolves both with Go's `os.Getwd`, which asks the kernel (`PWD`
  is not set), so the project's working directory, its `config_files` label and relative
  bind sources are real host paths. A `/proc/self/fd/N` project directory or file would
  instead be recorded verbatim in the labels (breaking discovery, §10.1) and reach dockerd,
  where it names dockerd's own fd.

- **Process group and termination.** Every child leads a new process group. On a timeout,
  an output cap, or the peer going away, the helper sends `SIGTERM` to the group, waits up
  to 10 s for the child, then sends `SIGKILL` to the group and reaps the child. After a
  child exits, its pipes are drained for at most 2 s; a group member still holding one is
  then killed. No run returns before its child is reaped.

- **Run modes.** Capture (bounded stdout and stderr, under a timeout, 120 s by default);
  stream out (stdout on stream 1, stderr on stream 2, raw chunks as they arrive, optional
  timeout; with `RunOptions::stderr_lines`, stderr is instead sent line by line through a
  filter, lines cut at 8 KiB, as `compose.run` does for §11.10's redaction); interactive (stream out, plus stream 0 piped live to stdin, §4.3).

- **Spawning is confined.** `Command::new`, `CommandExt::pre_exec` and
  `CommandExt::process_group` are on the crate's clippy ban list, allowed only in
  `exec/spawn.rs`; a unit test (`fsops::fixed::tests::processes_are_spawned_only_in_exec`)
  fails if `Command`, `CommandExt`, `pre_exec`, `process_group` or `setsid` is named anywhere
  else in the crate's sources. Tests run fixture programs through
  `exec::Programs::for_tests`, which exists only under `cfg(test)`.

## 7. Ownership semantics

### 7.1 Accounts

- **The type.** `Account` = `Id(u32)` | `Name(AccountName)`.
  - `AccountName`: 1–32 bytes of `[A-Za-z0-9._-]`. It must not start with `-` or `.`, and
    must not be all digits.
  - In JSON, a number is an `Id` and a string is a `Name`.
  - `Id(4294967295)` is refused, because it means "unchanged" to `chown(2)`.
- **Resolving names.** Owner names resolve against `/etc/passwd` and group names against
  `/etc/group`. These are read directly, because a static musl binary has no NSS. Each file
  is split with `str::lines()`, fields on `:`, and the name is field 0, compared exactly with
  no trim. The first match wins. Lines starting with `+` or `-` (NIS compat) are skipped. An
  unknown name is `invalid_input`, `field = owner|group`.
- **Names on output.** Every stat in a result carries numeric `uid` and `gid`. It also carries
  `owner` and `group` names when the reverse lookup succeeds, and omits them otherwise.
  Accounts known only to NSS, such as NixOS `DynamicUser` or `systemd-userdb`, are reachable
  by numeric id.

### 7.2 Explicit attributes

An `owner`, `group` or `mode` passed by the caller is validated before anything happens:

- `mode` must satisfy `mode <= 0o7777`.
- `mode & 0o4000` (setuid) is refused on every kind.
- `mode & 0o2000` (setgid) and `mode & 0o1000` (sticky) are refused on anything that is not
  a directory.
- Any id is accepted, including 0. Ownership changes alone confer no privilege once setuid is
  impossible.

A refused attribute is `denied`, with rule `setuid` or `dir_only_bit`.

### 7.3 Defaults for new objects

Let `P` be `fstat` of the parent directory fd.

| | uid | gid | mode |
|---|---|---|---|
| New file | `owner` or `P.uid` | `group` or `P.gid` | `mode`, or `P.mode & 0o666` (the parent's permission bits without x, setuid, setgid and sticky) |
| New directory | `owner` or `P.uid` | `group` or `P.gid` | `mode`, or `P.mode & 0o2777` (the parent's permission bits plus setgid; not sticky) |

These ops override the default mode:

- `secret.set`: 0400 for a file, 0600 for an `*.env` file, and 0700 for a `secrets/`
  directory it creates (§8).
- `zfs.create`: the default for its mountpoint root is the directory row above.

### 7.4 Creating a file

1. Resolve the parent directory fd (`O_RDONLY|O_DIRECTORY`) per §6.1, and check that the
   new name is a single valid component.
2. `fstat` the parent, then compute uid, gid and mode (§7.2, §7.3).
3. `fd = openat(parent_fd, ".", O_TMPFILE|O_WRONLY|O_CLOEXEC, 0600)`.
4. Write the whole content. `fchown(fd, uid, gid)`, then `fchmod(fd, mode)`. chmod comes
   after chown, because chown can clear mode bits. Then `fsync(fd)`.
5. `linkat(fd, "", parent_fd, name, AT_EMPTY_PATH)`. `AT_EMPTY_PATH` needs
   `CAP_DAC_READ_SEARCH`, which root has; without it the kernel answers `ENOENT`, and the
   helper then links the magic link instead:
   `linkat(AT_FDCWD, "/proc/self/fd/N", parent_fd, name, AT_SYMLINK_FOLLOW)` (the
   documented equivalent, used by the unprivileged tests). If the name exists, either form
   fails with `EEXIST` and never clobbers: the op reports `stale_read`, with
   `expected: "absent"` and the existing file's sha256 as `actual`.
6. `fsync(parent_fd)`, then `fstat` the new name for `after`.

The file appears complete, with its final ids and mode, or not at all. Any failure before
step 5 leaves nothing behind, since an unlinked `O_TMPFILE` inode is freed on close. Any
failure is an error; there are no warnings.

**Fallback.** When `O_TMPFILE` returns `EOPNOTSUPP`, `EISDIR` or `EINVAL` (the filesystem
lacks it):

1. Create `.hlctrl-priv.<16 hex random>.tmp` in the parent with
   `O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC`, mode 0600.
2. Write, `fchown`, `fchmod`, `fsync`.
3. `renameat2(parent, tmp, parent, name, RENAME_NOREPLACE)`. Where `RENAME_NOREPLACE`
   returns `EINVAL`, use `linkat(tmp → name)` followed by `unlinkat(tmp)` instead.
4. On any failure, `unlinkat(tmp)`.

`meta.hello.features` does not report whether `O_TMPFILE` is supported; the choice is made
per call.

### 7.5 Creating a directory

1. Run §7.4 steps 1–2 with the directory defaults.
2. `mkdirat(parent_fd, name, 0700)`; `EEXIST` is `conflict`, reason `exists`.
3. Open the new directory per §6.1. `fchown`, then `fchmod`, then `fsync(parent_fd)`.
4. On failure after step 2, `unlinkat(parent_fd, name, AT_REMOVEDIR)` and report the error.

With `parents: true`, each missing component is created in turn with its own parent's
defaults. Explicit attributes apply to the **last** component only. An existing directory is
left untouched: no chown and no chmod, which also preserves ACL masks.

### 7.6 Editing in place (CAS)

Under the project lock (§9), for `file.write` on an existing file:

1. Resolve the target `O_PATH`, then `fstat`:
   - it must be a regular file with `nlink == 1`;
   - it must not have setuid or setgid set. Writing such a file as root would keep the bit,
     so the helper refuses with `denied`, rule `setid_target`.
2. Re-open it `O_RDONLY|O_NOCTTY|O_CLOEXEC` through `/proc/self/fd/N` for the read, and
   again `O_RDWR` for the write; each re-open is `fstat`ed and must be the verified inode.
   Before the first read the helper takes an exclusive `flock` on the file through the read
   re-open (`Verified::lock_exclusive`: non-blocking attempts for up to 10 s, then `conflict`,
   reason `file_locked`) and holds it until the write is done. The project lock does not order
   writers in a root without projects; this does, under any root, so two writers with one
   expected hash cannot both pass step 4. `file.remove` with `expect.sha256` takes the same
   lock across its comparison and the unlink.
3. Read it, up to `MAX_FILE_BYTES + 1` (1 MiB, `fsops::edit::MAX_FILE_BYTES`).
   A larger file is `limit_exceeded`. Hash it with sha256.
4. Compare with `expect`:
   - `Absent`: the file exists, so `stale_read` with `actual = sha`;
   - `Sha256(h)` with `h != sha`: `stale_read`.
5. `pwrite` the new content at offset 0, `ftruncate(len)`, then `fsync`. Writing before
   truncating avoids a window in which the file is empty.
6. `fstat` again; the inode must be unchanged. Ownership, mode, ACLs and xattrs are never
   touched.

### 7.7 Attribute changes

`file.attrs` is the only op that changes the ownership or mode of an existing object.

1. Take the project lock (§9.3), then resolve the target `O_PATH`, as `file.write` does.
2. The target must be a regular file or a directory: a symlink is `denied` (`symlink`); a
   device, FIFO or socket is `conflict`, reason `kind`.
3. Refuse when `nlink > 1` and the target is not a directory.
4. Validate per §7.2.
5. `fchownat(fd, "", uid|-1, gid|-1, AT_EMPTY_PATH)`, then
   `fchmodat(/proc/self/fd/N, mode)`. chmod runs last.

Clearing setuid or setgid from an existing file is allowed.

### 7.8 Stat in every result

Every mutating op returns `before` and `after`, each a `Stat` or `null`:

```text
Stat = {kind: file|dir|symlink|other, size, mtime_ns, uid, gid, owner?, group?,
        mode: u32 (incl. 0o7000 bits), nlink, dev, ino}
```

`before` is `null` for a create and `after` is `null` for a remove. ZFS and btrfs mutations
return the dataset or subvolume's relevant properties in place of a `Stat`.

`mtime_ns` is a signed integer of nanoseconds since the epoch (an `i128` in the shared proto
types, so a pre-1970 or far-future mtime is exact). Because serde's buffered content cannot
hold an `i128`, a result type that carries a `Stat` names its `before`/`after` fields itself
and is never `#[serde(flatten)]`ed or `untagged`. `btrfs.snapshot`'s
`{snapshot, before, after}` is one such type. `proto::result_roundtrip` sends every
`Stat`-bearing result the way the helper does and decodes it the way the client does.

## 8. Secrets floor

The floor is compiled into the helper. Policy cannot relax it, and no approval lifts it. It
is checked after resolution, on the real path from §6.1. `floor::refuses` is the one table
of which rule binds which role in which direction; every cell is written out, so a new rule
cannot be added without deciding each. The rule ids are those of `floor::FloorRule`.

| Rule id | Match | Effect | Binds |
|---|---|---|---|
| `secret_dir` | `<root>/<dir>/…/secrets/**` under a root with `projects: true`: a `secrets` directory at any depth below a top-level directory (`floor::SECRETS_DIR`), because a project can lie at any depth (§10.1). A `secrets` name outside a projects root, or as a top-level directory itself, is ordinary; and a `secrets` directory at any depth in the directory of `kubernetes.manifests` | **Write-only.** `file.read` refuses. `dir.list` shows the name, kind, size and mtime only. Writes are allowed through `secret.set`, `secret.env_set`, `secret.generate`, `secret.copy`, `secret.delete`, `file.remove`, `file.attrs` and `dir.create`; `secret.copy` also reads a source here, whose value never leaves the helper. `file.write` refuses, because secret content always goes through `secret.*` | Both roles, every op |
| `secret_name` | File name `.htpasswd` or `acme.json`; extension `key`, `ppk`, `jks`, `keystore`, `p12` or `pfx`; name prefix `id_` unless the extension is `pub` (`id_ed25519.pub` is public); all case-insensitive (`floor::SECRET_FILE_NAMES`, `SECRET_EXTENSIONS`, `SSH_IDENTITY_PREFIX`; the controller calls the same `is_secret_file_name`) | Write-only: `file.read` refuses, and `dir.list` shows the name, kind, size and mtime only. `file.write` creates the file with `expect.absent` only (a sha256 to compare against would be a content oracle, so `expect.sha256` is `denied`), and its `stale_read.actual` is `present`, never a hash. `file.remove` accepts `expect.any` only | Both roles, every op |
| `secret_content` | A regular file holding a PEM or RFC 4716 private-key block (a `PRIVATE KEY` label at any offset, so a chain with a key appended is caught) or a PuTTY key header, whatever it is called (`floor::holds_private_key`). Certificates and public keys are not secret. Judged on the bytes (at most 1 MiB, `SNIFF_MAX_BYTES`), so `dir.list` shows such a file's full metadata | `file.read` and `file.rename` refuse; `file.write` over it, and `file.remove` with `expect.sha256`, are `denied` (a comparison would be a content oracle). A file an `fs.redact` rule covers is exempt from the read refusal: the controller masks it | Both roles |
| `snapshot_dir` | Any component `.zfs` or `.snapshots`, case-insensitive (`floor::SNAPSHOT_DIRS`) | Refuse. It is no bind rule: the bind check judges a snapshot source like any other path (§10.3) | **Writes:** both roles (a `mkdir` or `rmdir` there creates or destroys a snapshot). **Reads:** a tenant; an admin reads, and a secret inside a snapshot stays floored for the admin, because the path is also judged as each live path it may be a copy of |
| `docker_system` | Path `/**/docker/system/**`; dataset `**/docker/system/**` (`guard::ALWAYS_BLOCKED`, evaluated with the policy rules, so the `denied` names rule `docker_system`) | Refuse. In the bind check it is the out-of-scope rule `floor:docker_system` (§10.3): admitted for an admin; for a tenant, admitted for a read-only mount of docker's image or container state with `docker_state` in its allowance's `bind_classes` | **Mutations:** both roles. **Path reads:** a tenant; an admin reads. A dataset of this name is refused every op |
| `run_secrets` | `/run/secrets/**` | Refuse, every op. A root cannot lie under `/run` (a forbidden root); the admin's absolute form (§6.1) can name it, and is refused | Both roles, every op |
| `pseudo_fs` | `/proc/**`, `/sys/**`, `/dev/**` and the three directories themselves, case-insensitive (`floor::PSEUDO_FS_DIRS`) | Refuse, metadata included: a read there can have side effects or block the helper. No root can lie there (forbidden roots); only the admin's absolute form (§6.1) names such a path. A listing of `/` hides them. It is no bind rule | Both roles, every op |
| `helper_integrity` | The helper's own files (below) | Refuse | **Writes:** both roles. **Reads:** a tenant; an admin reads everything but the credentials |

**`helper_integrity`** (`ops::integrity::HelperFiles`, judged in `ops::check_abs` on the real
path, so it binds the root form and the absolute form alike). The protected set is the
helper's binary (the packaged `/usr/local/libexec/hlctrl-priv` and the path the running binary
was started from) and its directory, where `helper.update` stages `<binary>.new`; the policy
file (`/etc/hlctrl/policy.yaml` and the one `HLCTRL_POLICY_PATH` names) and its directory,
which holds the `update.public_key`; the policy signers file `/etc/hlctrl/allowed_signers`
(§11.2, **Signed node policy**), which only the node's provisioning writes; the config clone (`HLCTRL_CONFIG_DIR`) and its
`.bootstrap` sibling; `/var/lib/hlctrl-priv` (the baseline store) and `/run/hlctrl-priv`; the
socket; the units (`hlctrl-priv.socket`, `hlctrl-priv@.service` and its `.service.d` drop-in
directory), the tmpfiles entry, the sysctl file and the sshd drop-in; the `hlctrl` login's
`/etc/ssh/authorized_keys.d/hlctrl`; and the helper's credentials (the registry token
`/root/.config/hlctrl/registry-token` and the config repo's git credentials), which are
write-only for an admin as well, as a secret by name. A mutation of anything beneath a
protected tree, or of a directory above a protected path (renaming `/etc/ssh` would move
`authorized_keys.d`), is refused; `dir.create` alone is let through an existing ancestor,
since it leaves it untouched. Names compare case-insensitively. A ZFS dataset operation that
would change what is mounted at such a place (a rollback, a destroy, an unmount, a
`mountpoint`, `canmount`, `readonly` or `sharenfs` change on a tree holding it) is refused for
every role (`ops::zfs::refuse_helper_mounts`). The policy, the binary and the units move through the
config repo and `helper.update` and the node's own provisioning, never through a file op.

**Rename.** `file.rename` refuses when **either** side is write-only (`secret_dir`,
`secret_name`), with that rule as `denied.rule`, and refuses a source holding a private key
(`secret_content`). A secret is never renamed: it is written through `secret.*` and removed
through `file.remove`. Renaming out of the floor would make a write-only file readable;
renaming within it would let a `.key` become an `.env` that `secret.env_keys` then reads line
by line.

**Floor names fold case.** `secrets`, the `secret_name` patterns and the snapshot directory
names all match case-insensitively (`SECRETS/`, `.ZFS`).

**`<project>/.env` is not on the floor.** It is a normal file: readable, writable through
`file.write`, and masked on the controller by `fs.redact` when a rule covers it.

**The floor in the bind check.** The secrets floor stops secret values from being returned
to the caller through any helper op. Delivering a secret into a container is a different
act: it is permitted from the project's own `secrets/`. The bind check (§10.3) applies
these compiled-in rules; node policy cannot widen or narrow them, and each says which
caller it binds:

- **Secret delivery** (every caller, in scope). Service `env_file` entries and top-level
  compose `secrets:` and `configs:` `file:` may name a regular file inside the project's
  own top-level `secrets/` directory, reached with no symlink at all. Another `secrets/`
  directory is `floor:foreign_secret`: admitted for an admin, refused to a tenant (no
  allowance field admits it).
- **Interpolation from the project's own `secrets/` only** (every caller, admin
  included). A file compose interpolates the configuration from (an `include[].env_file`,
  a `.env`) may lie in the project's own top-level `secrets/` (`secrets_source`, a regular
  file reached with no symlink): its values are in the project's scrub set (§8.2), so a
  host path or error they reach is scrubbed. Inside any other `secrets` directory below a
  top-level directory (`<root>/<dir>/…/secrets`) it is refused (`secrets_interpolation`):
  those values are outside the set.
- **No mount of `secrets/`** (tenant). No bind mount, device, `driver_opts` or existing bind
  volume, build context or other host path may be equal to or inside any `secrets` directory
  below a top-level directory (`<root>/<dir>/…/secrets`) of a `projects: true` root, nor
  contain one that exists. Containment is decided by looking: a path at or above a projects
  root is scanned (the bounded walk of §10.3), and a scan that cannot finish refuses. The
  project's own directory as a build context counts when it has a `secrets/` now.
- **No mount of another project** (tenant). Another project's directory itself, and the
  compose files and `.env` directly in it, may not be named by any host path unless the
  allowance's `binds` covers it. A path beneath another project's directory, outside its
  `secrets/`, is judged like any other path.
- **No mount of the project directory** (tenant). A bind source, device, or bind volume may
  not be the project directory or an ancestor of it, nor a writable mount of one of the
  project's `-f` compose files or its `.env`. Bound directories are strict children of the
  project directory.

For an admin these mount rules are out-of-scope findings and are admitted. For a tenant the
one exception is `secret_mounts` with a `binds` entry (§10.3 "Secret mounts"): such a mount
may contain `secrets/` directories and the project directory, read-only for an `ro` entry,
read-write for an `rw` one. It may still not be inside a `secrets/` directory, another
project's directory or files, or the project's own directory or files, and every other
floor applies.

File names are not part of the bind check. `secret_name` governs what the helper itself
returns (`file.read`, `dir.list`, hashes); an `acme.json`, `*.key` or `.htpasswd` inside a
bound directory is the application's data, and a bind of `./letsencrypt` holding Traefik's
`acme.json` is allowed.

### 8.1 Secret ops

`SecretName` follows `validate_secret_name`
(`crates/hlctrl-core/src/files/secrets.rs`): one component, not `.` or `..`, no leading
`-`. The target is always `<project dir>/secrets/<name>`. The project is resolved against
the compose enumeration of §10.1 (`ops::project::ProjectResolver`, implemented by
`compose::project::ComposeProjectResolver`); a name it does not list is `not_found`.

- **`secret.set`** writes a whole file.
  - The value is streamed in on stream 0, at most 1 MiB, and is never read back or logged.
  - The write uses CAS on `expect` (`Absent` | `Sha256`). The helper computes the existing
    file's sha256 in order to compare, and never returns it except as `stale_read.actual`.
  - A missing `secrets/` directory is created first (mode 0700, ids per §7.3), and an existing
    one is left untouched.
  - Defaults for a new file: mode 0400, or 0600 for `*.env`; ids from `secrets/` (§7.3).
  - Edits are in place (§7.6).

- **`secret.env_keys`** returns the key names an `*.env` secret assigns, in file order. Values
  never leave the helper. The file must parse whole under the env grammar: outside a
  multi-line quoted value, every line is blank, a `#` comment, or `[export ]KEY=value`.
  Any other line (a PEM boundary, an htpasswd entry, `KEY: value`) is `invalid_input`
  naming the line number, and no key list is returned — a partial list from a non-env file
  would be the file's lines renamed.

- **`secret.env_set`** splices one key on the node. The key is an `EnvKey`, and the value is
  streamed in (at most 64 KiB) under the project lock.
  - The file is read, `locate_env_key` finds the slot, and `splice_env_value` produces the new
    content: the value is written single-quoted (`KEY='value'`), which is why `'` is refused
    in a value. Every byte outside the slot is unchanged. The file is then written in place
    (§7.6), or created with mode 0600 when absent.
  - **Refused:** a file that does not parse under the env grammar (above; `KEY: value` is not
    an assignment, the grammar has no `:` separator); an unclosed quote; any key assigned
    more than once; the target set across several lines; bytes that are not UTF-8; a value
    that is empty or contains `'`, `\`, NUL, CR or LF (`check_env_value`). Each refusal is
    `invalid_input`, and its message never carries the value.
  - A create that loses the race on the file name is `conflict`, reason `exists`: unlike
    `secret.set`, this op never computes or discloses a hash.
  - Result: `{created, replaced, before, after}`.

- **`secret.generate`** writes a value the helper draws: `bytes` (`SecretBytes`, 16..=64,
  default 32) random bytes from `getrandom`, as lowercase hex or unpadded base64url
  (`SecretAlphabet`), to the whole secret `name` or, with `key`, to that one key of the env
  file `name` (a key needs a name ending `.env`, and such a name needs a key; otherwise
  `schema`). Under the project lock. A new whole secret is created 0400, a new env file
  0600 (ids from `secrets/`, §7.3); an existing whole secret, or an existing assignment of
  the key, is `conflict`, reason `exists`, unless `replace`, in which case it is written in
  place (§7.6) or spliced as by `secret.env_set`. No hash is computed for the caller.
  Result: `{created, replaced, before, after}`.

- **`secret.copy`** copies a value between two secrets of the node: `from` and `to` are
  each `{project, name, key?}` (the same pairing rule), of the same shape (both whole
  files, or both env keys; otherwise `schema`), and not the same secret. Both projects
  are locked EX as one key set. The source is read as `secret.env_keys` reads (the read
  floor does not apply, since the value never leaves the helper): a whole file's bytes
  verbatim, or one key's value through `env::env_value`, which reads only a `'v'`, a `"v"`
  without `\`, `$` or `"`, or a bare `v` without whitespace, `#`, quotes, `\` or `$`, and
  refuses any other form (`invalid_input`, naming the key and line). A missing source
  file or key is `not_found`. The destination is written as by `secret.generate`. Result:
  `{created, replaced, before, after}`: stats only, never a value or a digest.

- **`secret.list`** lists `<project dir>/secrets` directly (not its subdirectories): per
  entry its stat, a kind (`env` for a regular file whose name ends `.env`, `private_key`
  for any other regular file holding a PEM private-key block or named as a key file
  (`floor::is_key_file_name`, for the formats no sniff reads), `file` for the rest, `other`
  for a non-regular entry or a regular file not read whole) and lengths (a file's length
  less one trailing line ending; for an env file each assignment's key and value length,
  `env::env_value_lens`). A tenant is confined to its projects. No content or digest
  leaves.

- **`secret.delete`** removes the whole secret `name`, or with `key` that key's line of the
  env file `name`, under the project lock. The target is opened without following a link
  and must be a regular file with one link; under the lock its name must still be that
  inode. A whole file is unlinked; one key is removed in place (`env::remove_env_key`),
  refusing a file the env grammar does not parse, a repeated key or a multi-line value
  (`invalid_input`), and a key the file does not set (`not_found`). The `pre-` snapshot is
  the controller's, in the same lock session. Result: `{before, after}`.

- **`secret.scrub`** takes lines the controller read elsewhere (Loki history, which no
  helper op returns) and gives them back with every value of the node's secret set
  replaced by `<redacted>` (§8.2), so the values never leave the node. The set is chosen by
  the params:
  - with `container` (a `ContainerRef`), the set an op on that container scrubs with: its
    compose project's, plus what the container gets from another directory's `secrets/`
    (§8.2). A container that no longer exists scrubs with `project`'s set (it is then a
    `not_found` when no `project` is given), and the result is `scrub_incomplete`, since
    what it got from beyond its project is unknown. When both are given the container's
    project must be `project` (`schema`);
  - with `project` alone, that project's set;
  - with neither, the node-wide set (every project the filesystem probe finds in each
    `projects = true` root, at most 16 MiB of values, `SCRUB_VALUES_MAX`).

  A tenant's `project` must be one of its projects and its `container` must belong to one
  (`tenant_scope`); the node-wide set is the admin's alone (`tenant_scope` for a tenant). At
  most 50000 lines (`SECRET_SCRUB_LINES_MAX`) and 1 MiB of line text
  (`SECRET_SCRUB_BYTES_MAX`) per call, the controller batching a longer read. A set that
  cannot be established is the error: the op never answers with lines it did not scrub, and
  the controller then returns none (`scrub_unavailable`). A node-wide or delivered part that
  could not be read is skipped with a warning on the node and the result says
  `scrub_incomplete`. Result: `{lines, redactions?, scrub_incomplete?}`.

### 8.2 The output scrub

No op returns a secret value, for either role. One set per op, built in
`hlctrl_priv::ops::scrub::Secrets`, is applied to everything the op returns:

- **Values:** every regular file under the project's `secrets/` trees (whole trimmed
  content, each line, for a `*.env` file the text after each `=`), each assignment's
  value of a file there that parses as dotenv as compose reads it
  (`env::assignment_values`: quotes, escapes and a trailing comment resolved), and for a
  container op the container's own values of the env names those files assign (plus
  `docker.exec`'s `scrub_env`). Each value is matched in its JSON-escaped forms too
  (`exec::scrub::encoded_variants`), so a value a report or the baseline store holds inside
  a JSON text is caught.
- **Set:** a project op, its project's; a container op, its compose project's plus what the
  container gets from another directory's `secrets/` (its mounts, and of the env files its
  project's compose files name the values it holds), or the node-wide set for a container in
  no project; `file.read`, the `secrets/` trees of every directory from the path's top-level
  project directory down to its own, or the node-wide set outside every project. A project
  outside every policy root has no `secrets/` of its own: the admin gets the node-wide set
  for it. **The node-wide set is the admin's alone**: a tenant is refused the op
  (`denied`, rule `tenant_scope`). The admin's compose ops (`compose.config`, `compose.run`,
  `compose.build`, `compose.oneshot`, `compose.job_start`) add, in full, every `env_file`, include `env_file` and
  `.env` the project's compose files name in another directory's `secrets/`
  (`Secrets::compose_read`), since compose's own errors can quote a line of them; a tenant's
  add only what the project's containers hold of those files (`Secrets::compose_delivered`),
  since a tenant writes its own compose files and naming a file must not test a guess against
  it.
  A `kube.*` op's set is the node-wide set plus the `secrets/` trees of the policy's
  `kubernetes.manifests` directory and of each directory in it, built leniently
  (`Secrets::manifests`); a value that exists only as a Kubernetes Secret is not in it (§11.15).
- **Applied to:** the `kube.logs` stream and `kube.pod`'s env values, condition and event
  messages; the `docker.logs`, `docker.exec`, `compose.run`, `compose.build` and
  `compose.oneshot` streams (`exec::RunOptions::scrub`, after compose's stderr
  redaction); `secret.scrub`'s lines; `compose.config`'s `error`, host paths, refusals and
  items; the message and data of every error the compose ops return, identifier keys (`rule`,
  `reason`, `kind`, `field`, `op`, `method`) excepted; `docker.container_detail`'s env values,
  health output, label values and mount sources; `file.read`'s content, with the
  file-read view (a value under 16 bytes only when it looks random,
  `secret_shape::value_looks_random`), its `sha256` and `size` then the sent content's.
  Results carry `redactions` (omitted when 0). `docker.container_inspect` returns only
  the compose identity labels the controller acts on and is not scrubbed.
- **Fail closed:** a project's own set that cannot be established (an entry directly in a
  `secrets` directory unreadable: a symlink, a special file, a file over 1 MiB; more than
  `SCRUB_VALUES_MAX` = 16 MiB of values) refuses the op before a child starts or a byte is
  sent; `docker.container_detail` still answers, every env value withheld and every non-empty
  probe output, label value and mount source replaced whole (counted in `redactions`). An
  entry in a subdirectory of `secrets/`, or anything past depth 16 or 4096 files and
  directories (`SECRET_WALK_DEPTH`, `SECRET_SCAN_MAX`), is skipped with a warning and not
  scrubbed; a skipped nested `*.env` entry or a cap hit makes the env names unknown, which
  fails closed in `docker.container_detail` (every env value withheld).
- **Lenient parts:** the node-wide set and what a container gets from beyond its project skip
  what cannot be read (a project too large to fit, an unreadable entry, a project that does
  not render), log a warning on the node, and mark the result `scrub_incomplete` (`file.read`,
  `docker.logs`, `docker.exec`, `docker.container_detail`, `secret.scrub`). The compose ops refuse rather than
  answer with an incomplete set (`Secrets::strict`).
- **Best effort:** exact byte match, values under 6 bytes (`SCRUB_MIN_LEN`) never scrubbed,
  and output a program re-encodes is not recognized. A value that was rotated out of its file
  is no longer scrubbed from history; the guarantee is that no op has a read path for a value.

**Env parsing.** The helper's parser (`parse_env_assignments`, `env_keys`,
`locate_env_key`, `check_env_value`, `splice_env_value`) lives in `hlctrl_priv::env`, and
`hlctrl_core::files::secrets` re-exports or wraps it: there is one parser.

It obeys the `hlctrl_core::line` rule:

- the file is split with `str::lines()` only;
- no line is trimmed;
- a value's trailing whitespace is data;
- an appended assignment uses `\r\n` when the file already does.

## 9. Locks

### 9.1 Layout

- A lock is `flock(2)` on `/run/hlctrl-priv/locks/<kind>-<hex>.lock`:
  - `kind` is `project` or `dataset`;
  - `hex` is the lowercase hex of the name's UTF-8 bytes, which makes names with spaces or
    slashes safe.
  - When that file name would exceed `NAME_MAX` (255 bytes: a dataset name over 121 bytes),
    the file is `<kind>-sha256-<hex of sha256(name)>.lock` instead, and its content is the
    name's bytes, written at offset 0 when the file is new, so `lock.status` can name it.
    The forms cannot collide: `sha256-` is not hex.
  - A hashed file is named only when its content is non-empty, parses as a name of its kind,
    and that name's file name is exactly this file (so it is too long for the plain form and
    its sha256 matches). Anything else is skipped.
- **The lock directory must be on tmpfs.** `lock.status` matches `/proc/locks` entries to lock
  files by device and inode; `/proc/locks` prints the superblock's device, which `stat`
  reports identically on tmpfs but not on btrfs (a per-subvolume anonymous device) or
  overlayfs. Every acquisition and every `lock.status` opens the directory and checks
  `fstatfs` for `TMPFS_MAGIC`, refusing otherwise with `internal`, `data.reason =
  "locks_not_tmpfs"`; `LockDirs::check` is the same check for the startup refusals (§5.4).
  `/run` is tmpfs on every supported platform.
- Lock files are opened `O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode 0600, with `openat` on
  the directory's fd, and are never deleted. Anything but a regular file is `io`. `O_CLOEXEC`
  keeps a child from inheriting a lock (§3.5).
- **The set of lock files is bounded only by the peer.** A lock name is checked for syntax
  (`LockTarget::parse`), not resolved against the policy or an enumeration, and a lock file
  is never deleted, so each distinct name a session has ever named leaves a tmpfs inode in
  the lock directory until the node restarts. A session names at most 4096 keys
  (`MAX_KEYS`); the number of sessions is bounded only by the connection and process limits.
  The socket serves only root and the `hlctrl` uid (§3.4), so the names come from the
  controller or from root, and the controller names only projects and datasets it
  resolved or enumerated (`ResolvedFile::project_lock`, the dataset operations,
  `hlctrl-compose`'s dispatch); no MCP tool passes a caller-chosen name to `lock.session`.
  The helper does not defend against a trusted peer that names arbitrary keys: such a peer
  can already run every op the policy allows, which is a larger power than filling `/run`.
- **Holder records.** Each helper process that holds any lock writes
  `/run/hlctrl-priv/holders/<pid>-<starttime>.json`, holding `{pid, starttime, peer_uid,
  holder?: {tool, op, reason?}, since, keys: [{key: {kind, name}, mode}]}`:
  - `keys` is the process's held set (§9.4): the session's keys, plus every key an open scope
    took. `holder` is the session's; it is absent while the process holds only ops' own
    keys. `since` and `peer_uid` are those of the earliest acquisition among them.
  - The record is rewritten whenever that set changes, and removed when the process holds
    nothing (so on a clean exit). Each write goes to `.<pid>-<starttime>.json.tmp`, created
    `O_EXCL|O_NOFOLLOW`, then renamed over the record, so a reader never sees a torn record.
  - Failing to write the record fails the acquisition (`io`), releasing what it took.
- **Release.** The kernel releases a flock when its holder dies, so there is no TTL,
  watchdog, nonce or reclaim.

### 9.2 Keys and modes

`LockKey` = `{kind: project|dataset, name: LockName|DatasetName, mode: ex|sh}`. EX is
`LOCK_EX`, SH is `LOCK_SH`. A dataset name must be in its canonical spelling (`tank//a` and
`tank/a/` are `schema`, not normalised).

A project key's `LockName` is the project **directory's** name under a `projects: true`
root, validated as a path component (non-empty, at most 255 bytes, no `/`, NUL or control
character, not `.` or `..`), ASCII-folded to lowercase when it becomes a key: `Alpha-Site`
and `alpha-site` are one flock, since on a case-insensitive dataset they are one directory,
and `lock.session` results and `lock.status` report the folded name. It is the same type
everywhere a project key appears: `lock.session` keys, `lock.status` filters and results,
and the key a path mutation derives from its first component (§9.3). Every `ProjectName` is a valid `LockName`;
the reverse does not hold (`Alpha-Site` is a lockable directory, not a compose project name),
and `ProjectName` stays the type of compose project resolution (§10.1) only.

- **Global order.** All `project` keys come before all `dataset` keys. Within a kind, keys are
  ordered by the bytes of their name (so `tank/a b` sorts before `tank/a/b`). Keys are always
  acquired in this order. A key set holds each `{kind, name}` once; asking for one twice keeps
  the stronger mode.
- **Acquisition.** Each key is polled with `LOCK_NB` every 50 ms until `wait_ms` (at most
  30 000), measured from the start of the acquisition, runs out. An op that takes its own keys
  (outside a session, or the extra keys of §9.4) waits up to 30 000 ms. A re-checked
  acquisition (§9.3) has one deadline across both of its attempts.
- **On timeout,** every key already taken is released, and the op fails with `locked`. Its
  `holders` come from §9.5.

### 9.3 Implied keys

| Operation | Keys |
|---|---|
| Path mutation inside a project directory (`<root with projects=true>/<project>/…`) | EX `project(<project>)` |
| Path mutation outside any project directory | None (the CAS still applies) |
| `compose.run` (every verb), `compose.build`, `compose.oneshot`, `compose.job_start` | EX `project(p)` |
| `compose.config` | SH `project(p)` |
| `compose.baseline_add`, `compose.baseline_set`, `compose.baseline_remove` | EX `project(p)` |
| `compose.baseline_forget` | EX `project(d)`, `d` the request's `dir` (the lock unit of a directory that is gone), or the project's own name when `dir` is absent |
| Dataset op that is EX on target `D` (set, inherit, share, destroy_snapshot, release_hold) | EX `D`, SH every proper ancestor of `D` |
| `zfs.create` of `D` | EX `project(p)` when its mountpoint (given or inherited) lies in project directory `p`; EX `D`; SH every proper ancestor of `D` |
| Dataset op that is SH on target `D` (`zfs.snapshot`, `zfs.hold`) | SH `D`, SH every proper ancestor |
| `zfs.rollback` on `D` | EX `project(p)` for every project whose directory lives on `D`; EX `D`; SH ancestors |
| `zfs.destroy` (and the destroy session) on `D` | EX `project(p)` for every project whose directory lives on `D` or any descendant; EX `D` and every descendant; SH every proper ancestor |
| `zfs.rename` (and its session) of `F` to `T` | the destroy set of `F`; EX `T` and the new name of every descendant of `F`; SH every proper ancestor of `T`; EX `project(p)` when `T`'s new mountpoint lies in project directory `p`. It holds the destroy set, so `zfs.unshare` and `nfsd.unlock_filesystem` of `F` are served in the same session |
| `sanoid.set`, `sanoid.remove` | EX project key `.sanoid` (no real project has a name starting with `.`; it serialises the read-compare-validate-replace of `sanoid.conf` between helper processes) |

**Which projects live on a dataset.** A project lives on dataset `X` when the
`st_dev` of its directory equals the `st_dev` of one of `X`'s mounts, with mounts read from
`/proc/self/mountinfo` (a ZFS mount whose source is exactly `X`; a descendant's or a snapshot's
mount does not count for `X`). "Project" here is every directory directly under a
`projects: true` root, named as its `LockName` (§9.2) — the key a path mutation under it takes
— not only the directories whose name is a compose `ProjectName`; a name that is not a valid
`LockName` cannot be mutated through the helper and is skipped. A projects root holding more
than 16 384 entries is refused (`internal`, `data.reason = "project_dirs_max"`) rather than half-read.

Added to those, independently of what is mounted now, are the projects each dataset's
`mountpoint` property names (`zfs get -Hp -o name,property,value -- mountpoint,canmount
<ds>…`, every dataset of the set by name), so a destroy session that has already unmounted
its tree still requires the projects on it:

- a mountpoint strictly beneath a projects root, `<root>/<p>[/…]`, puts project `p` on the
  dataset (a dataset per project, or one mounted inside a project directory);
- a mountpoint at or above a projects root makes the directories under the root the
  dataset's own. For a dataset with a live mount they are found by device as above; for one
  without, they cannot be listed, so unless another live mount lies strictly between the
  mountpoint and the root (whatever is at the root is then not the dataset's), the answer is
  `conflict` (`data.reason = "projects_unknown"`, `data.dataset`, `data.root`) — never an
  empty set;
- `canmount=off`, `none`, `legacy` and a volume's `-` name nothing by property (a legacy
  mount is seen by device).

The descendants of `D` are
`zfs list -Hp -t filesystem,volume -r -o name -- D` minus `D`. Both come from
`zfs::topology::ZfsTopology`, the one implementation of `lock::DatasetTopology`
(`projects_on` returns `LockName`s).

**Re-checking after acquisition.** For `zfs.rollback`, `zfs.destroy` and `zfs.create`, the key
set (the projects, for a destroy the descendants, for a create the project of the mountpoint,
which may be inherited from the parent's `mountpoint`) is computed before locking. After the keys are
acquired, the helper recomputes it. If the new set needs a key, or a stronger mode, than the
set just acquired, the helper releases what that attempt took and retries once with a freshly
computed set; if that set grows again, the op fails with `locked` and empty `holders`. Each
attempt is an ordinary acquisition under §9.4, so inside a session (or any other held set) a
grown set reuses the keys already held, takes new keys that sort after every held key, and
fails with `lock_violation` — reason `order` for a new key sorting earlier (a new project
always does, in a dataset session), reason `mode` for a key held only in SH that now needs EX.

The descendants and the projects on a dataset come from zfs and the project roots; the lock
layer takes them through one interface (`lock::DatasetTopology`) and refuses (`internal`) a reported
"descendant" that is not under `D`. The rollback and destroy sets exist only as their own types
(`RollbackKeys`, `DestroyKeys`), built from that interface, with their own always-re-checked
entry points. The plain entry point cannot refuse a hand-built destroy set: `EX D + SH
ancestors` is exactly what `zfs.set` takes, and only the topology knows whether
`D` has descendants. A real `zfs.destroy` (session-only) recomputes the destroy set and requires
the session to hold all of it.

A separate dataset mounted below a project directory (`<root>/<project>/data` as its own
dataset) is on that project through its `mountpoint` property: rolling it back or destroying it
locks the project. A dataset mounted there only by a bind or a `legacy` mount elsewhere in the
tree is covered only by device, i.e. while that mount is live.

`zfs.destroy_keys` returns the destroy set as the helper computes it, so a controller opens
its session on exactly what a real `zfs.destroy` will require.

### 9.4 Sessions

- **Acquisition.** `lock.session` acquires all its declared keys up front, in the global
  order, and holds the fds until the connection ends.
- **The held set.** The process tracks every key it holds — the session's, and every key
  taken by a scope still open (an op may open more than one) — with one open file
  description per key, shared by every scope that uses it. Every acquisition, in or out of a
  session, is checked against that whole set.
- **Reusing held keys.** An acquisition that needs key `K`:
  - reuses the held fd when the process holds `K` in a mode at least as strong (EX
    satisfies SH). It never opens `K` again: `flock` locks belong to the open file
    description, so a second `open` and `flock` in the same process would deadlock against
    itself. The flock is released only when the last scope using it ends;
  - fails with `lock_violation`, reason `mode`, when the process holds `K` only in SH and the
    op needs EX.
- **Extra keys.** An acquisition may take keys the process does not hold only if every new
  key sorts strictly after every key it holds. Those keys are held for that scope alone.
  Otherwise it fails with `lock_violation`, reason `order`.
  - For example, a `project(p)` EX session may run `zfs.snapshot`, which takes the dataset
    keys for the duration of that op.
- **Session-only ops.** Ops that must run inside a session (`zfs.release`, `zfs.unshare`,
  `zfs.unmount`, a real `zfs.destroy` and `nfsd.unlock_filesystem`)
  fail with `lock_violation`, reason `not_held`, when there is no session or it does not hold
  the root of the hierarchy they act in, and reason `mode` when it holds the root only in SH.
  They never take a key themselves.
- **Errors.** `lock_violation` carries `data.key` (`{kind, name, mode}`, the mode the op
  needed) and `data.reason`. It does not end the session.

### 9.5 `lock.status`

`lock.status` is read-only, and it never probes by taking a lock.

1. Read `/proc/locks` until several consecutive reads (five) agree on the rows for this
   helper's lock files (at most 64 reads; otherwise `io`, `reason: "proc_locks_unsettled"`).
   The file is a seq_file, so a single read is not atomic: a lock taken or released elsewhere
   between page reads can duplicate or skip a row, and two agreeing reads can still share a
   wrong row under heavy lock churn. Each read uses a different buffer size, which moves the
   page boundaries, so a row that one read gets wrong is right in the next. The result is exact
   in practice, not by construction: the kernel offers no atomic snapshot of the file. Parse it for `FLOCK` entries, giving the mode (`WRITE` is EX, `READ` is SH),
   the pid and the inode.
2. Match each entry to a lock file by device and inode (`statat(…, AT_SYMLINK_NOFOLLOW)` on
   each file in the lock directory, or only on the filtered keys' files).
3. Join the pid to its holder record, checking the pid's start time from
   `/proc/<pid>/stat`.
4. Delete holder records (and leftover `.tmp` files) only when `/proc/<pid>/stat` fails with
   `ENOENT` or `ESRCH`, or gives a different start time. Any other failure to read or parse it
   is retried a few times; if it persists, the record is kept and left unjoined, except for the
   helper's own pid, whose record is joined (it is running). A live process's unreadable record
   is skipped, never deleted.

Result: `[{key: {kind, name}, mode, pid, peer_uid?, holder?, since?}]`, in key order, then
pid, then mode; the optional fields come from the holder record and are absent without one. The same
shape is a `locked` error's `holders`, for the key that was busy. It is exposed as the MCP tool
`homelab_lock_status` and as `hlctrl lock-status --node <n> [--project <p>]` (§12.3).

### 9.6 Locking of the secret and attribute tools

- **`homelab_secret_set`** runs as a session:
  1. `lock.session{project EX}`;
  2. `zfs.resolve_path` and `zfs.snapshot` (or `btrfs.snapshot`), the pre-op snapshot that
     write tools take;
  3. `secret.set` or `secret.env_set`;
  4. close the session, then append the changelog.

  The `op://` value is resolved **before** the session opens, and the CAS covers the gap. This
  keeps the lock from being held across a 1Password round trip.

- **`homelab_file_attrs`** calls `file.attrs`, which takes EX `project` itself.

## 10. Docker and compose

### 10.1 Discovery-resolved targets

The caller never names a path, a compose file or a container ID that the helper uses
verbatim.

- **Projects.** A `ProjectName` is resolved against the helper's own enumeration
  (`compose::project`). A project's directory lies beneath a `projects: true` root at any
  depth and is opened without a symlink: `<root>/<dir>` always, deeper where a
  `.hlctrl.yaml` search reaches it or a container's working directory names it. It is found
  these ways:
  - **probe:** `<dir>` is a directory (not a symlink) whose name is a valid `LockName`
    (UTF-8, no `/`, NUL or control character, at most 255 bytes), does not start with `.`,
    and is not one of the built-in ignored names `archive` and `repositories` (whatever the
    policy says); it holds one of `COMPOSE_FILENAMES`
    (`crates/hlctrl-priv/src/ops/project.rs`) as a regular file. Its `ProjectName` is the
    one docker compose derives: the top-level `name:` of its compose files when they declare
    a usable one (the last file that has one wins, as with repeated `-f`; a `name:` that
    interpolates `$`, is not a string or is not a valid `ProjectName` is ignored), otherwise
    the one derived from the directory name (compose-go `NormalizeProjectName`):
    lower-cased, every character outside `[a-z0-9_-]` dropped, leading `_`/`-` trimmed — so
    `Nextcloud` is `nextcloud` and `home.assistant` is `homeassistant`. A directory skipped
    for its name (`hidden`, `ignored`, `not_utf8`, `bad_name`, `no_project_name` when nothing
    or more than 64 bytes is left) or because it cannot be opened as a directory
    (`unopenable`, a symlink included) is reported in `compose.discover`'s `skipped`, never
    dropped silently. A directory holding none of `COMPOSE_FILENAMES` is still a project,
    with an empty `files`: it is where the project's first compose file is written, so
    `compose.locate` resolves it and the file tools reach it. What needs the files
    (`compose.config`, `compose.run`, `compose.build`, `compose.ps`) refuses it as `not_found` with
    `data.reason: no_compose_file`, and the controller's bulk listing
    (`discover_on_node`) leaves it out. When two directories claim one project name and only
    one holds compose files, `compose.locate` resolves to that one;

  - **`.hlctrl.yaml` search:** a directory below a top-level directory is a project when it
    holds one of `COMPOSE_FILENAMES` (its `ProjectName` as above), and only inside what a
    `.hlctrl.yaml` search reaches. The file (`compose::hlctrl`) is read in every top-level
    directory under a projects root, and in any directory a search reaches:

    ```yaml
    version: 1
    discover:
      search:
        - path: boxes            # default "."; relative to this file's directory
          depth: 1               # default 1; levels below `path`
      ignore:                    # relative to this file's directory; every search skips them
        - boxes/_template
    ```

    `discover: {}` searches `.` to depth 1; no `discover` key (or a null one) searches
    nothing. A reached directory's own file replaces the inherited `search` for its subtree,
    counted from that directory; `ignore` entries accumulate. The search is breadth first,
    goes at most 8 levels below the top-level directory (`path` components count), reads at
    most 4096 entries, and skips hidden and built-in ignored directories and every symlink;
    a `path` that does not exist is skipped without a report. The file is **untrusted**: a
    regular file of at most 64 KiB reached without a symlink, with no YAML anchor or alias,
    holding only plain relative `path` and `ignore` entries; one that is not valid applies
    nothing and is reported as `bad_hlctrl` (name: the file's path beneath the root), a
    search that hit its limit as `scan_limit` (name: the top-level directory). Unknown keys
    are ignored. A search also stops after parsing 256 compose files for names (a searched
    compose file larger than 256 KiB is not read for its `name:`, so the directory name
    applies) and never enters a directory named `secrets`, a hidden or an ignored one; a
    `path` or `ignore` entry through such a component makes the file `bad_hlctrl`. The
    anchor/alias refusal is lexical: a `&` or `*` that begins a word is refused wherever it
    appears, comments and strings included. The directories a search reaches may be
    writable by containers, so a container can plant a compose file there; that can only add
    or collide with a discovery entry (`ambiguous`), and every bind it declares is judged by
    the bind checks, so it is not a way to widen access. The file carries **discovery hints only**: it is written with the file
    tools, so it never holds a setting that widens what the helper may do (roots, allowed
    paths and floors stay in the policy, and a tenant's allowance in its grant), and what it exposes is judged by the same
    floors and bind checks;

  - **label:** a container in `docker ps -a` carries a valid `com.docker.compose.project`,
    and `…project.working_dir` names a directory beneath a projects root, at any depth.

  A label entry replaces the probe entry for the same name and directory. A project backed by
  a *running* container outranks one that is not (probe-only, or only stopped containers):
  only when no running container backs the name do two projects of one name make it
  `ambiguous`. Below a top-level directory a label is only accepted when no component of its
  directory is hidden, built-in ignored or `secrets`. When the
  containers of one directory carry different `config_files`, running containers win (a
  stale `compose run` container keeps the files of its day), then the newest
  (`.CreatedAt`); running containers that still disagree, or a tie at the newest, leave the
  files unknown, and `compose.locate` and every compose op on that project are `conflict`
  (reason `config_files_disagree`) — `compose.discover` leaves it out. Two directories
  claiming one name is `conflict` (reason `ambiguous`; `data.directories` and the message
  name them as `<root>/<rel>`). A name nothing finds is `not_found`; its message and data
  say what was tried: `probed_roots` (the projects roots whose top-level directories were
  probed), `searched` (where a `.hlctrl.yaml` search started, `<root>/<rel>`, at most 20) and
  `rejected_labels` (`{working_dir, reason, file}` for each distinct label, of a container
  labelled with that project name, that failed a check, at most 10, with
  `rejected_labels_more` counting the distinct rest; a label value has its control
  characters and its Unicode format and line/paragraph separator characters (`Cf`, `Zl`,
  `Zp`: bidi overrides, zero-width characters) escaped, and the escaped text is then cut to
  256 characters, marked `...`, never inside one escape, since whoever creates a container
  writes it;
  `reason` is `bad_working_dir`,
  `outside_projects_roots`, `hidden_ignored_or_secrets_component`, `bad_name`, `unopenable`,
  `no_compose_file` or `bad_config_file`, the last naming the `file`). A label that fails
  any check names no project. The helper then uses **its own** directory fd and file list, never the label's
  strings. When `docker` is absent the enumeration is the probes alone; when `docker ps`
  fails, a name the probes do not find reports that failure rather than `not_found`.

- **The project lock key** of a compose op is the name of the project's top-level directory
  (§9.2), the same key a path mutation under that directory takes. Projects nested below one
  top-level directory share it.

- **Compose files.** When a container's `config_files` label lists files, all of them are
  used, in label order. Each must lie inside the project directory, end in `.yml` or
  `.yaml`, be a regular file reached without a symlink, and not be `.env`-named, as the controller's
  `refuse_env_path` does (`crates/hlctrl-core/src/compose_read.rs`).
  Otherwise the helper uses the first `COMPOSE_FILENAMES` match in the directory, followed
  by its override when that is a regular file, as plain `docker compose` does:
  `compose.override.yml` (else `.yaml`) for a `compose.*` file, `docker-compose.override.yml`
  (else `.yaml`) for a `docker-compose.*` one. The override is a `-f` file like any other:
  pre-checked, and covered by the project-file floor.

- **Containers.** A `ContainerRef` (`[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 128 bytes) is
  resolved against `docker ps -a --no-trunc` output: an exact container name first, then, for
  12 to 64 lowercase hex characters, a unique id prefix. A prefix matching several containers,
  or a name and a prefix naming different ones, is `conflict` (reason `ambiguous`). Docker
  receives only the full 64-hex ID found there.

- **Services.** A `ServiceName` given to `compose.run` is resolved against the project's
  services with every profile enabled: `docker compose … config --profiles`, then
  `docker compose … --profile <p>… config --format json` with each profile it listed. An
  unknown one is `not_found`. When a named service is gated by a profile, the run passes
  `--profile <p>` (a `ProfileName`, `[A-Za-z0-9][A-Za-z0-9_.-]*`, taken only from compose's
  own output) for the profiles the named services are gated by, the profiles compose's
  default already enables, and then, until nothing changes, one profile of each disabled
  service that a service the run enables requires (`depends_on` as rendered, into which
  compose folds `network_mode: service:`, `volumes_from` and `links`; an entry with
  `required: false` forces no profile on): `--profile` replaces `COMPOSE_PROFILES` rather
  than adding to it, and compose refuses the whole project when any enabled service, named
  or not, requires a disabled one (`needed_profiles`). The default's profiles are those all
  of whose services `docker compose … config --services` lists (`default_profiles`);
  enabling exactly them reproduces the default's services, so an optional dependency the
  default enabled stays enabled and one it did not stays disabled. A run without
  `services`, or naming only ungated services, passes no `--profile`, so compose's default
  applies; `rmi` alone passes `--profile` for every profile `config --profiles` lists, since
  compose's `down` leaves the containers and images of a service whose profile is off. It
  passes none when compose cannot list them, or when `config --services` with all of them
  enabled fails (`every_profile`). For `up` and `rebuild` the bind check renders the config with the run's profiles,
  reusing the lookup's render when they are every profile. For a verb that creates nothing
  (`stop`, `start`, `restart`, `rm`, `pull`), a failing lookup render (a missing `env_file`)
  falls back to `docker compose … config --services`, which resolves no `env_file` and
  enables no profile beyond compose's default: a service it lists runs with no `--profile`;
  one it does not list is `validation_failed` with the render's stderr and `target`, its
  message saying that the name is not a default-enabled service of the project and that
  services behind a profile cannot be addressed while the project fails to render.

### 10.2 Bind check

Every compose invocation, whatever the op or verb, is preceded by the **pre-check** of what
compose itself reads (below). `compose.run` then runs the full bind check for the
container-creating verbs: `up`, `rebuild`, `start` and `restart` (docker resolves every bind
source again at each start), including their per-service forms.
`compose.config` runs the same steps with every profile enabled and only reports (§11.10). Both are one function,
`compose::bind::check`, which judges a list of host paths into classed findings, and
`compose::decide::decide`, which gives each its verdict for the request's role (§10.3).

With the op's project lock held (EX for `compose.run`, SH for `compose.config`):

1. **Pre-check** (`compose::precheck`). Each `-f` file (kind `compose_file`) and the
   project's `.env` (kind `dotenv`) must be a regular file reached with no symlink. The raw
   YAML of each `-f` file is parsed for the paths compose reads before it renders anything:
   top-level `include` (a string, or `{path, project_directory, env_file}`; a
   `project_directory` also adds its `.env` as `dotenv`), `services.*.extends.file`,
   `services.*.env_file` and `services.*.label_file`. Included and extended files inside the
   project directory are read (through the resolver) and parsed in turn, up to depth 8
   (`compose::collect_refs`). Relative paths resolve as compose resolves them: in a `-f`
   file against the project directory (`--project-directory .`), even for `-f
   sub/override.yml`; in an included file against that file's directory, or the include's
   `project_directory` when it sets one; in an extended file against its own directory.
   YAML tags are unwrapped before anything is read: `!override` and `!reset` yield the value
   beneath, which is judged; any other tag makes the file uncheckable. Every path found is
   judged by §10.3. Any refusal is `bind_denied`, and compose is not run. Otherwise a compose
   file that exists but cannot be read through the resolver (a hardlink, too large), is not
   YAML or holds an unknown tag is `validation_failed`: what it names could not be checked.
2. Run `$DOCKER compose -p <p> --project-directory . -f <f>… config --format json`, with
   the resolved project directory as the child's cwd (§6.5 "cwd") and each `<f>` a file name
   in it. `-p` is followed by the resolved project name. A non-zero exit is
   `validation_failed` with compose's bounded, redacted stderr (§11.10).
3. Collect each `HostPath {service?, kind, path, read_only}` below from the rendered JSON,
   and for each named volume a service mounts that already exists in docker (`docker volume
   ls`, then `docker volume inspect -- <names docker listed>`), its bound device.
4. Check each one (§10.3), then each service's capabilities (§10.10), and collect
   violations.
5. If there are any violations, fail with `bind_denied` and the full list. Otherwise run the
   verb on the **same real files**, still under the same lock.

The verb runs on the real files, not on the rendered JSON fed through stdin, because
discovery relies on the `config_files` label naming the real files
(`compose_path`, `crates/hlctrl-core/src/discovery.rs`).

**Host-path kinds covered:**

| `kind` | Source in the config |
|---|---|
| `volume_bind` | `services.*.volumes[]` with `type: bind` → `source` |
| `volume_driver_opts` | A named volume that a service mounts: top-level `volumes.<n>.driver_opts` with `type: bind`, or `o` holding a `bind` or `rbind` option → `device`. Checked whether or not the volume exists yet |
| `volume_existing` | A named volume that a service mounts and that already exists in docker (including `external: true`): `docker volume inspect` → `Options.device` when `Options.type` is `bind` or `Options.o` holds `bind`/`rbind` |
| `secret_file` | Top-level `secrets.<n>.file`; per service, for each service whose `secrets[]` or `build.secrets[]` names it |
| `config_file` | Top-level `configs.<n>.file` |
| `env_file` | `services.*.env_file[]` (a string or `{path, required}`; `required: false` marks it optional): delivered into the container's environment |
| `include_env_file` | `include[].env_file` (same forms): compose interpolates the included file from it (pre-check) |
| `label_file` | `services.*.label_file` (a string or a list): compose reads it into labels, which anyone who can list containers sees |
| `volumes_from` | `services.*.volumes_from[]` entries `container:<name>`. A `service:<s>` (or bare service) entry is not reported: that service's own mounts are judged |
| `include` | Top-level `include[]` path(s) and `project_directory` |
| `extends` | `services.*.extends.file` |
| `build_context` | `services.*.build.context` when it is a local path (not containing `://`, not `git@…`, `github.com/…`, `service:…` or `target:…`) |
| `dockerfile` | `services.*.build.dockerfile` (relative to the context, or absolute) |
| `additional_context` | `services.*.build.additional_contexts.*` values that are local paths |
| `build_ssh` | `services.*.build.ssh[]` entries of the form `id=<path>` |
| `device` | `services.*.devices[]` source (long or short form) that is an absolute path |
| `compose_file` | Each `-f` file (pre-check) |
| `dotenv` | The project's `.env`, and `<include project_directory>/.env` (pre-check) |

Both volume syntaxes are read: the long form compose renders, and the short `src:dst[:opts]`
form (a source starting with `/`, `.` or `~` is a bind; `ro` among the options is
read-only). A relative path is joined to the project directory (to the context for a
`dockerfile`, to the naming file's directory in the pre-check); `~` is `/root`.

`deploy.resources.reservations.devices` and `gpus` (CDI and runtime GPUs) carry no host
path, and neither does a `devices[]` entry whose source is not absolute: that is a CDI
device name (`nvidia.com/gpu=0`), never joined to the project directory. All of these are
judged as capabilities (§10.10), not here; a `device` path that is not absolute is
refused `invalid_path`.

**Service scope.** A top-level secret, config or include entry is checked with `service =
null` against the project-level rules. It is also checked once per service that references
it, with that service's allowance for a tenant.

**What compose itself reads.** Compose runs as root, with the project directory as its cwd
(§6.5), and opens files by path itself, following symlinks, before anything above runs. The
`config` step and every verb read:

- `.env` in the project directory (interpolation, §10.4);
- every `-f` compose file;
- each `services.*.env_file` path, and each `include[].env_file`, which compose interpolates
  the included file from;
- each `services.*.extends.file`, recursively;
- each top-level `include` path (`include[].path`, or the string form), recursively, and
  any `project_directory` it names;
- each local `services.*.build.context` and its `dockerfile` (`build` and `up --build`, which
  send the context to the daemon), and local `additional_contexts`.

Root reads them all, so a symlink or `..` among them reads, and with `build` uploads, any
file on the node. The pre-check (step 1) therefore judges `.env`, the `-f` files and every
`env_file`, `include` and `extends` path before compose runs, and the full check judges the
build paths before `up --build`.

**Variables in raw paths** (`compose::interp`). A raw-YAML `env_file`, `label_file`,
`include` (`path`, `project_directory`, `env_file`) or `extends.file` value holding `$` is
resolved before it is judged, the way compose resolves it, and the resolved path is then
judged by every rule below exactly as if it had been written so: interpolation never
admits what the literal path would not, for either role.

- *Values.* A `-f` file, and every file reached from it by `extends`, is interpolated
  from the project's `.env` (the one compose reads with `--project-directory .`; the
  helper passes no `--env-file`). An `include`d file is interpolated from the including
  file's values, then the include's own env files for what those do not set: its
  `env_file` list (a later file over an earlier one, `/dev/null` skipped) or, without
  one, the `.env` of its project directory when it exists. This is compose's merge
  (`compose-go` `loader/include.go`: `environment.Clone().Merge(envFromFile)`, where
  `Mapping.Merge` keeps a key already set), and `docker compose config` reads the
  same files on a fixture with a parent and a child `.env` setting the same variable
  (verified against a current Compose at the time of writing; re-check on upgrades).
- *Reading.* Each env file is read like a compose file (`openat2` beneath the project
  directory, no symlink, a regular file, `fsops::edit::Verified`), and only from inside
  the project directory. A value is taken only when `env::env_value` reads it verbatim
  (bare, `'…'`, or `"…"` with no `$`, `\` or inner quote; no key set twice); an empty
  one is the empty string. An env file compose would read that the helper cannot (absent
  where required, outside the project, unreadable, not an env file) leaves every
  variable it might set unresolved, unless a file above it sets the variable.
- *Process environment.* Compose's own environment (`exec::base_env` for docker:
  `PATH`, `LANG`, `HOME`, `DOCKER_CONFIG`; `DOCKER_CLI_HINTS`) wins over every env file,
  so those names, and every `COMPOSE_*` and `DOCKER_*` name, are never resolved from a
  file.
- *Syntax.* `${VAR}`, `$VAR`, `${VAR:-default}` (unset or empty), `${VAR-default}`
  (unset) and `$$` (a literal `$`). Refused: `${VAR:?…}`, `${VAR?…}`, `${VAR:+…}`,
  `${VAR+…}`, a `$` or `{` inside a default (nested expansion), a `$` before anything but
  a name or `{`, an unclosed `${`, and an unset variable with no default (compose would
  substitute an empty string with a warning).
- *Refusals.* A path that does not resolve is `interpolated` (`Strict`) with its path as
  written and `detail` naming why (`PROJECT_BASE_PATH unset`). A resolved path keeps its
  own rule and reports `path` resolved and `written` as written; `bind_denied`'s message
  shows `<kind> <written> -> <path> (<rule>)`. An unresolved `include` or `extends` is not
  followed.
- *Values in output.* Only these path positions are resolved, and the resolved path is
  what reports and refusals show, so a value placed in `.env` and used in a path is
  shown. The scrub covers values from the project's `secrets/` (§11.10), not from
  `.env`, which an admin reads anyway; secret values do not belong in path variables.

### 10.3 Host-path rules per caller

**Resolution.** Each `HostPath` is joined to its base and normalized lexically, as compose's
own `filepath.Join` and `Clean` do. It is then walked from `/` one component at a time
(`compose::hostfs`), each step an `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_MAGICLINKS)` of a single name opened `O_PATH | O_NOFOLLOW`, stopping at the
deepest existing prefix (the rest is appended as written). A symlink component is a
violation (`symlink`) unless only root could have made or replaced it: the link is owned by
root and every directory from `/` to it is owned by root and not group- or other-writable
(the §6.5 rule, with no sticky exception). Such a link (`/var/run → /run`) is followed by
reading it, at most 8 times per path, so the path judged is the real one. Both the lexical
and the real path are judged.

**Classes and verdicts per caller** (`compose::judge`, `compose::decide`). The rules below
name what each finding is, not whom it refuses. Each finding has one class, from one
exhaustive match per rule with no wildcard (`judge::class_of` for the fixed rules,
`judge::floor_class` for the `floor:<id>` ones), so a new rule cannot be added without
choosing its class. The decider then gives every path its verdict for the request's role
(§4.7):

| Class | Rules | `admin` | `tenant` |
|---|---|---|---|
| Keep | `invalid_path`, `io`, `secrets_interpolation` (from another directory's `secrets/`); a `network_mode: service:` chain that names no service or loops (§10.10) | refused | refused |
| Strict | `symlink`, `remote_include`, `interpolated`, `not_regular_file` | admitted | refused, whatever the allowance holds |
| OutOfScope | `container_ref`, `floor:docker_system`, `floor:run_secrets`, `floor:project_dir`, `floor:project_file`, `floor:secret_dir`, `floor:other_project`, `floor:foreign_secret`, `floor:scan_limit`, `outside_project`, `writable_contains_mount`, `writable_contains_compose_file`, `not_allowed`, `socket_proxy_not_allowed`, `socket_proxy_write_not_allowed`; every `capability:*` rule; `unjudged_key`, `volume_driver`, `other_project_volume`, `unowned_volume`, `network_driver`, `other_project_network`, `unowned_network`, `stale_container` | admitted | refused unless the allowance admits the finding's item |
| InScope | `project_local`, `secrets_delivery` | admitted | admitted |

- **Every caller.** `compose::decide::decide` refuses the Keep findings itself, before it
  looks at the caller; neither role's decider is handed one.
- **Admin** (`decide::admin`). Everything else is admitted, with no node-policy entry and no
  grant. The decider takes the entries alone, so no tenant rule, allowance or baseline is
  reachable from it. Whether the owner is asked first is the server's decision per call,
  never the helper's; the elevated items (`baseline::item::elevated`) are what it may ask
  about.
- **Tenant** (`decide::tenant`). A Strict finding is refused. An OutOfScope finding names
  its item (`baseline::item::Item`, tagged by `kind`: a bind's real source and `rw`, a
  capability, a volume, a network, ...) and is refused unless one allowance entry that applies
  to the service admits that item, through the field `Fields::admits_path`
  (host paths) or `Fields::admits` (capabilities, volumes, networks, drivers) names, or
  the project's baseline holds it (§10.11), reported `baseline`. Neither reads the
  service's image. A writable `floor:project_file` and
  `writable_contains_compose_file` are refused whatever the tenant holds, its baseline
  included, and the baseline never admits a path that reaches another project's `secrets/`
  (`floor:secret_dir`, `floor:foreign_secret`, `floor:scan_limit`) or a writable mount above
  another mount's source (`writable_contains_mount`): only `secret_mounts` with a `binds`
  entry gets a tenant past those (`decide::tenant::strict_for_tenant`).

**Reports.** Each verdict is `{service?, kind, path, read_only, allowed, rule, written?,
detail?}` (`compose.config`'s `host_paths`), where `path` is the path made absolute against
its base; for a raw path written with variables, `written` is the path as written and
`path` the resolved one, or `path` stays as written and `detail` says why it did not
resolve (§10.2 *Variables in raw paths*).
An allowed entry's `rule` is its InScope rule (`project_local`, `secrets_delivery`) when nothing on its trail reaches outside the project; otherwise
`admin` for an admin, and `allowance:<field>` (`allowance:binds`, `allowance:networks`,
...) for a tenant, naming the first allowance field that admitted it. A refused entry's
`rule` is the rule id. Each violation is `{service?, kind, path, rule, item?, written?,
detail?}`; `item` is
present on a tenant's refusal of an out-of-scope item, so the refusal can name the
allowance field that would admit it, and absent where no allowance lifts the refusal. The
`bind_denied` message names the service, the kind, the path and the rule for every
violation (`<kind> <written> -> <path> (<rule>)` for a resolved path, `(<rule>: <detail>)`
for an unresolved one).

**Rules, in order** (`compose::bind::check`). Phase A resolves the path (rules 0 and 1's
resolution, the remote ref); phase B judges its scope (rules 1 to 7); rule 8 runs across
paths. Phase B records every finding a path crosses, so an OutOfScope finding never hides
a later Strict one.

0. **Container refs.** A `volumes_from` entry `container:<name>` is `container_ref`: it
   gives the service every mount of a container outside the project, which nothing here
   can judge. No allowance field admits it.

1. **Floor paths.** A path matching `docker_system` or `run_secrets` (§8;
   `proto::docker_ops::is_bind_floor` names the two) is `floor:<rule id>`. A path with a
   `.zfs` or `.snapshots` component has no bind rule of its own: a snapshot is read-only,
   so the source is judged like any other (the snapshot floor of the path guard, §8, still
   refuses the file ops' writes there).

2. **The project directory** (§8). A `volume_bind`, `volume_driver_opts`,
   `volume_existing` or `device` equal to the project directory or an ancestor of it is
   `floor:project_dir`; a **writable** one equal to a `-f` file or the project's `.env` is
   `floor:project_file`. A read-only mount of one cannot change the next render, and is
   the project's own.

3. **Secrets and other projects** (§8). Under each `projects: true` root, for every kind:
   - a path inside a `secrets` directory (any case) at any depth below `<root>/<dir>`, for
     any `<dir>`, is in scope for
     `env_file`, `secret_file` and `config_file` (`secrets_delivery`), the kinds that
     deliver a file into a container, when it lies in the project's own top-level
     `secrets/` and is a regular file reached with no symlink at all, and otherwise
     `symlink` or `not_regular_file` — except that an optional `env_file`
     (`required: false`) may be missing, since compose then skips it. Delivery from any
     other `secrets/` directory is `floor:foreign_secret`, which no allowance field admits;
   - for `include_env_file` and `dotenv`, the files compose interpolates from, it is
     admitted on the same terms as delivery (`secrets_source`): an interpolated value can
     be rendered into any field, a host path included, and every output the helper
     returns is scrubbed of the project's set (§8.2). From any other `secrets/` directory
     it is `secrets_interpolation` (Keep, every caller): those values are outside the set;
   - for every other kind, `label_file` included (labels are public), it is
     `floor:secret_dir`;
   - another project's top-level directory `<root>/<dir>`, or a compose file (a name of
     `ops::project::COMPOSE_FILENAMES`) or `.env` directly in it, is `floor:other_project`.
     A project's place is its top-level directory: projects nested below one top-level
     directory are one unit here and are not told apart from each other;
   - a path at or above the root is scanned through its real path
     (`HostFs::scan_secrets_dirs`): the walk reads the directories on the way to a top-level
     directory and everything below one, follows no symlink, and stops past 10 000 entries
     or 16 levels. A `secrets` entry (any case) at any depth below a top-level directory
     found is `floor:secret_dir`; a walk that cannot finish is `floor:scan_limit`.
     The walk also stops when 256 directories are queued (`SCAN_FDS_MAX`);
   - a path at or above another known project's `secrets/` (a project that is also a group
     can lie above a nested one) is `floor:secret_dir`; the project's own `secrets/` is not
     counted;

   File names are not judged: a bound directory holding `acme.json` or `*.key` is decided by
   the rules below, as is a path beneath another project's directory and outside its
   `secrets/`.

4. **Build context of the project directory.** A `build_context` or `additional_context`
   equal to the project directory is `floor:secret_dir` when the project has a `secrets`
   entry. `.dockerignore` is not consulted. No allowance field admits it.

5. **Compose-read files.** An `include` or `extends` path not strictly inside the project
   directory is `outside_project` (no allowance field admits it): the helper reads those
   files to find what they name, and reads only beneath the project directory. An
   `include` or `extends` that is not a plain local path is `remote_include`. An
   `env_file`, `include_env_file`, `label_file`, `include`, `extends`, `compose_file` or
   `dotenv` reached through any symlink is `symlink`; an existing `compose_file` or
   `dotenv` that is not a regular file is `not_regular_file`.

6. **Scope.** In scope:
   `project_local`, strictly beneath the project directory (a kind other than the mount
   kinds may also be the directory itself).

   The docker socket (`/var/run/docker.sock` or `/run/docker.sock`) mounted (kind
   `volume_bind`, `volume_driver_opts` or `volume_existing`) by a **socket proxy** (below)
   is the item `socket_proxy` with its tier, elevated at either tier:
   `socket_proxy_not_allowed` for `read`, `socket_proxy_write_not_allowed` for `write`.
   Any other path is `not_allowed`.

7. **Tenant allowance.** For a tenant the decider admits an out-of-scope path by the
   allowance:
   - `binds`: an entry `{source, mode}` covers the source and everything beneath it, as
     written, by the path's real path, or by the entry's own real path
     (`/var/run/docker.sock` covers `/run/docker.sock`); its `mode` must admit the mount's
     (`rw` admits `ro`; a writable mount needs `rw`);
   - `bind_classes` (`policy::classes::BindClass`, table below): `gpu` admits devices
     only, the others read-only non-device mounts only;
   - `devices`: a device node by its lexical or real path;
   - `socket_proxy`: a socket proxy's socket, `read` for a read-tier one, `write` for
     either.

   The host-path secret checks (`floor:secret_dir`, `floor:scan_limit`,
   `floor:project_dir`, `writable_contains_mount`, `writable_contains_compose_file`) are
   never lifted by the item alone: only `secret_mounts` does, through the wide trail
   (below). `floor:docker_system` is lifted only by the `docker_state` class, and no
   allowance field lifts `floor:run_secrets`, `container_ref`, `floor:foreign_secret` or
   `outside_project`. A writable `floor:project_file` and
   `writable_contains_compose_file` are lifted by nothing: the wide trail carries the
   compose-file half of rule 8 too.

8. **Across paths.** A path rules 0 to 7 admit is still refused (to a tenant) when it is a
   writable mount (`volume_bind`, `volume_driver_opts`, `volume_existing` without `:ro`)
   whose lexical or real path is or contains a file compose reads (a `-f` file, `.env`,
   and every `include`, `extends`, `env_file`, `label_file` and include `env_file` the
   pre-check found or the render names): `writable_contains_compose_file`; or strictly
   contains another mount source of the same check (a mount, or a `secret_file` or
   `config_file`, which compose bind-mounts): `writable_contains_mount`. Two mounts of the
   same source are not refused. The wide trail of a mount `secret_mounts` admits skips
   `writable_contains_mount` and keeps `writable_contains_compose_file`.

**Bind classes** (`policy::classes`). Compiled in; a tenant's allowance names them in
`bind_classes`. Matching is component by component in code: there is no wildcard beyond
what the table shows.

| Class | Kinds | Paths | Mount |
|---|---|---|---|
| `gpu` | `device` | `/dev/dri` and beneath, `/dev/kfd`, `/dev/nvidiactl`, `/dev/nvidia-uvm`, `/dev/nvidia-uvm-tools`, `/dev/nvidia-modeset`, `/dev/nvidia<digits>`, `/dev/nvidia-caps` and beneath | read-write |
| `host_metrics` | non-device mounts | exactly `/proc`, `/sys`, `/sys/fs/cgroup`, `/run/udev`, `/etc/os-release`, `/etc/machine-id`, `/var/lib/node_exporter/textfile` | read-only |
| `host_logs` | non-device mounts | exactly `/var/log/journal` | read-only |
| `docker_state` | non-device mounts | docker's image or container state (below) | read-only |

No class names a raw block device (`/dev/sd*`, `/dev/nvme*`, `/dev/disk/**`, …) or the
docker socket; a tenant needs those in `devices` or `binds`.

**Socket proxy** (`compose::proxy`, `compose::bind::check_with`). For every caller, a
service of the rendered config is one when both hold, whatever image it runs:

- it is not `privileged`, and has no `cap_add`, `devices`, `device_cgroup_rules`,
  `group_add`, `gpus`, `deploy.resources.reservations.devices`, `annotations`,
  `volumes_from` or lifecycle hook, and its `runtime` is absent, empty or `runc`; none of
  `pid`, `network_mode`, `ipc`, `userns_mode`, `uts`, `cgroup` is `host`,
  `container:<name>` or `service:<name>`; no `security_opt` holds `unconfined` or is
  `label=disable` / `label:disable`;
- its host paths are the docker socket, mounted at least once, and nothing else besides
  `env_file` and `label_file` (no other mount, device, build path, secret or config file).

No image is recognized, matched or pinned: the policy forbids an image-bound rule
(AGENTS.md, "Image Tags: The Owner's Policy"), so the socket is contained as its item.
Its tier comes from the rendered service, under the conventions socket proxies use, read
the same whatever the image; one that cannot be determined is `write`:

- `entrypoint` set, or an `environment` the helper cannot read: `write`.
- `POST` present and not `0`, `false`, `no`, `off` or empty (including an unset
  passthrough): `write`.
- an `SP_ALLOW_POST`, `SP_ALLOW_PUT`, `SP_ALLOW_DELETE` or `SP_ALLOW_PATCH` variable
  present and not empty: `write`.
- a `command` with a positional argument (one that is no `-flag` and not the value of
  the flag before it): `write`; a `-allow<POST|PUT|DELETE|PATCH>` flag (one or two
  dashes, any case) with a non-empty value (`=<v>`, or the next argument; no value at all
  counts as `write`): `write`.
- otherwise `read`.

The tier is what the definition configures; the helper does not vouch that an image
honours it, which is why both tiers are elevated. The facts (`extract::ServiceFacts`)
never leave the helper: the rendered environment can hold interpolated secrets. The
pre-check (`compose::bind::check`) has no service facts, so no service is a proxy there;
its paths are never mounts. Any other service mounting the socket is judged by rules 6
and 7 like any path.

**Secret mounts** (tenant). A `volume_bind`, `volume_driver_opts` or `volume_existing`
mount the allowance admits by `binds`, with `secret_mounts` set in the same allowance, is
judged by its **wide trail**, which skips four checks: the ancestor half of rule 2 (it may
contain the project directory, though not equal it or one of its files), the scan of
rule 3 (it may contain a `secrets` directory below `<root>/<dir>`, and `scan_limit` does
not apply), rule 3's check against other known projects' `secrets/` (it may lie above a
nested project's `secrets/`, existing or not) and the mount half of rule 8 (it may
contain other mounts' sources). The compose-file half of rule 8
(`writable_contains_compose_file`) still applies, so a read-write one may not cover a
file this project's compose reads. Rule 1, the rest of rules 2 and 3 (inside a `secrets/` directory, another
project's directory and files) and rules 4 and 5 still apply. A device, a build context or
any other kind gets no exception, nor does a mount admitted by anything but `binds`. With
`binds: [{source: /pool1, mode: ro}]` and `secret_mounts`, a backup service may bind
`/pool1:ro`; the same bind read-write is refused. A read-write entry lets that service
write anywhere under its source, other projects' directories and the `secrets/`
directories inside them included: it is for a service whose handling of secrets has been
reviewed.

**Docker state** (tenant). Rule 1's `docker_system` floor (`/**/docker/system/**`, docker's
own data root) is set aside for one path when all of these hold: the kind is
`volume_bind`, `volume_driver_opts` or `volume_existing`; the mount is read-only; both the
lexical and the real path lie in docker's image or container state
(`policy::is_docker_state_path`: every `docker/system` pair of components is followed by
`image` or `containers`); and `docker_state` is in the allowance's `bind_classes`. Only
`docker_system` is set aside: rules 2 to 5 still apply, and an untrusted symlink is refused
by the resolution first. The verdict is `allowance:bind_classes`. Anything else under
`docker/system` (`volumes`, `overlay2`, buildkit, `network`, `plugins`, `swarm`, `tmp`, the
`system` directory itself), a read-write mount or a device stays `floor:docker_system` for
the tenant. It exists because a log collector (alloy) tails the per-container log files
under `containers/`, and a container-metrics collector reads the image and container
metadata there to attribute metrics when docker runs on the ZFS graph driver; both need
read access only.

Nothing in a compose file can widen a tenant's allowance (a proxy's image and settings only
decide whether the proxy rule applies), and no allowance lifts a Strict finding: symlink
and resolution refusals win over every class, proxy and `binds` entry.

**The race.** `config` and the verb read the files separately. Every writer that goes
through the helper is excluded by the project lock. A root shell, or `hlctrl-deploy` acting
as `deployer`, could still change a file between the two reads. That race is accepted.

### 10.4 Compose environment

- **Environment.** `compose` runs with the cleared child environment (§3.5). Interpolation
  sees the project's `.env` and the `env_file` entries, read as root. The `deployer` login
  environment does not contribute (see §15).
- **Exit and progress.** `compose.run` and `compose.build` stream `--progress json` stdout on stream 1 and
  stderr on stream 2. The final response carries `{exit_code}`.

### 10.5 `docker.exec`

Argv:

```text
$DOCKER exec [-i] [-u <user>] [-w <workdir>] -- <full id> <argv…>
```

- `argv`: 1 to 64 elements, each at most 4 KiB, with no NUL. They run inside the
  container; no host shell is involved.
- `user`: a container user spec, `[A-Za-z0-9_.-]{1,32}(:[A-Za-z0-9_.-]{1,32})?`, not starting
  with `-`.
- `workdir`: an absolute path, at most 4096 bytes, no NUL.
- Never `--privileged`, `-t`, `-e`, `--env-file` or `-d`.
- `stdin: true` adds `-i` and pipes stream 0.
- `timeout_secs?`: whole seconds, 1 to 3600 (`limits::EXEC_TIMEOUT_MAX_SECS`); absent
  is 60 (`limits::EXEC_TIMEOUT_DEFAULT_SECS`). When it expires the helper kills the
  process group of the `docker exec` client it started, and the final response carries
  `timed_out: true`.
- `max_output_bytes?`: 1 to 16 MiB (`limits::EXEC_OUTPUT_MAX`); absent is 1 MiB
  (`limits::EXEC_OUTPUT_DEFAULT`). The cap counts stdout and stderr together: exactly
  that many bytes are streamed, the byte past it kills the `docker exec` client's process
  group, and the final response carries `truncated: true`.
- Killing the `docker exec` client does not stop the process it started inside the
  container: dockerd keeps that process, which may run on after the response.
  `exit_code` is then how the killed client ended. A killed client whose status cannot
  be reaped is a `limit_exceeded` error instead of a result.
- Stdout goes to stream 1, stderr to stream 2, and the final response is `{exit_code,
  timed_out?, truncated?, redactions?}` (each flag omitted when false, `redactions` when 0).
- `scrub_env?`: at most 256 names (`EXEC_SCRUB_ENV_MAX`), each an `ExecScrubEnvName` (not empty,
  at most 4096 bytes, no `=` and no NUL: docker accepts names such as `DB-PASSWORD` and
  `spring.datasource.password`); names only, never values. The helper looks each up in the
  container's own environment (a name the container lacks scrubs nothing). A value the helper
  would have to cut to inspect (over `DETAIL_VALUE_MAX`, 4096 bytes) is scrubbed only as the
  prefix it can read, and an env list longer than `DETAIL_LIST_MAX` is read only in part.
- **Output scrub.** Before output leaves the node the helper replaces every occurrence of a
  known secret value, on both streams, with `<redacted>` (`REDACTION_TOKEN`, the file-redaction
  token) and reports the count as `redactions`. The values are the container's set of §8.2
  (`ops::docker::container_scrub`): its compose project's `secrets/` values, what the
  container gets from another directory's `secrets/` (leniently, reported as
  `scrub_incomplete`), its own values of every env var a dotenv file under `secrets/`
  assigns, and its values of the env vars named in `scrub_env`. A container in no project
  uses the node-wide set, which a tenant is refused (`tenant_scope`). A project's own set that
  cannot be established (an entry directly in its `secrets` directory unreadable, or more than
  `SCRUB_VALUES_MAX` = 16 MiB of values, `limit_exceeded`) refuses the exec before the child
  starts. Matching is literal and on bytes, the longest value wins (a byte trie, so a match
  costs the length of the longest value it reaches whatever the number of values), and a
  value split across pipe reads is still caught: the scrubber holds back only a trailing run
  that is a prefix of a value, releases it when the run ends on its own, and drops it when the
  run is killed at the timeout or output cap. The output cap counts the scrubbed bytes. Values
  shorter than 6 bytes (`SCRUB_MIN_LEN`) are never scrubbed. The scrub depends on the output
  only, not on the command. It does not catch output the command transformed (base64, hex,
  reversed, hashed), a secret held only in a file outside every `secrets/` directory, or an
  env var the controller did not name. The controller picks `scrub_env` in
  `hlctrl_core::node_ops::docker_exec`, from the container's env read with
  `docker.container_detail`, by the `homelab_inspect` judgement
  (`inspect::secret_env_names`). `scrub_env` and `redactions` are part of the op's schema
  digest, so `PrivClient` refuses `docker.exec` against a helper whose schema lacks them.
- The exec is refused (`denied`, rule `exec_into_privileged`) when the caller is a tenant
  whose allowance lacks `exec_privileged` and the target is privileged (§10.6). An admin's
  exec is never refused this.

### 10.5.1 `compose.oneshot`

Argv, cwd `<fd:dir>` (§6.5), after the pre-check, the service resolution of §10.1, the
render and the bind and capability checks of `compose.run up` (§10.2, §10.10), all under
EX `project(p)` held for the run:

```text
$DOCKER compose -p <p> --project-directory . -f <file>… [--profile <profile>…] run --rm
  --no-deps -T --pull never --name <p>-<service>-oneshot-<16 hex> [-u <user>] [-w <workdir>]
  -- <service> <argv…>
```

- `service`: a `ServiceName`, a lookup key into the project's services with every profile
  enabled (`not_found` otherwise); the run enables the profiles §10.1 "Services" names.
- `argv`, `user`, `workdir`, `timeout_secs?`, `max_output_bytes?`: as `docker.exec` (§10.5),
  same newtypes and bounds. No stdin: stream 0 is `/dev/null`.
- Every flag is a static fragment; no request field reaches a volume, port, env, env file,
  entrypoint, label, build, detach, TTY or privilege flag. The `--name` is the helper's own
  (`docker::args::OneshotName`, 8 bytes from `getrandom`), never a request's.
- For a tenant whose allowance lacks `exec_privileged`, the rendered service is judged by
  the §10.6 rules
  (`ops::compose::refuse_privileged_service`): `privileged`, `pid` or `network_mode: host`,
  a listed `cap_add` entry, `devices` or `device_cgroup_rules`, a mount (bind, or named
  volume binding a device) that reaches the socket, a writable mount of a listed host
  directory. A refusal is `denied`, rule `exec_into_privileged` (reason `unjudgeable_mount`
  for a mount the socket walk cannot judge); nothing runs.
- **Output scrub.** As §10.5 (a), over the project's `secrets/`, and the rendered service's
  `environment` values of every name a dotenv file there assigns (the values the container
  gets); there is no `scrub_env`. A `secrets` directory or entry that cannot be read refuses
  the run before the child starts.
- At the timeout or output cap the helper kills the `docker compose run` client, then runs
  `$DOCKER rm -f -- <name>`; the final response is `{exit_code, timed_out?, truncated?,
  redactions?, container_left?}`, `container_left` true when that removal failed (a
  `not_found` from docker counts as removed). A run that ended on its own is removed by
  compose (`--rm`).

### 10.5.2 `compose.job_start`

The detached form of §10.5.1: a job that outlives the call that started it. Argv, cwd
`<fd:dir>` (§6.5), after the pre-check, the service resolution of §10.1, the render and the
bind and capability checks of `compose.run up` (§10.2, §10.10), all under EX `project(p)`
held for the run — and, under that same lock, the job cap below:

```text
$DOCKER compose -p <p> --project-directory . -f <file>… [--profile <profile>…] run -d
  --no-deps -T --pull never --name <p>-<service>-job-<16 hex> [-u <user>] [-w <workdir>]
  -- <service> <argv…>
```

- The same `service`, `argv`, `user` and `workdir` as §10.5.1, and the same refusals
  (`not_found`, `bind_denied`, `validation_failed`, `denied` `exec_into_privileged`); an
  admin is judged by the floor only, exactly as there.
- `-d` where the one-shot has `--rm`, and nothing else changes: every flag is still a static
  fragment, so no volume, port, env, env file, entrypoint, label, build, TTY or privilege
  flag is representable, and `--name` is the helper's own
  (`docker::args::JobName`, 8 bytes from `getrandom`), never a request's.
- **Cap.** At most 16 job containers per project, running or not: the containers of the
  project's `docker ps -a` listing whose `com.docker.compose.oneoff` is `True` and whose
  name is `<p>-<service>-job-<16 hex>`. The count is taken under the EX lock the start
  takes, so two starts cannot both pass it; past it the op is `conflict`
  (reason `too_many_jobs`) and nothing runs.
- **No `--rm`.** The container stays after it exits, so its logs and exit code are read
  afterwards (`docker.logs`, `docker.container_detail`) and it is removed by
  `docker.container_remove` kind `job` (§11.9), which recognises exactly this name.
- The client returns once the container is created and started, so nothing is streamed and
  nothing is killed on a timeout: the reply is `{job_id, container, project, service}`,
  `job_id` the 16 hex the name ends with. Compose's own failure is `command_failed` with its
  stderr (scrubbed, §8.2). The helper then lists the container by that exact name
  (`docker ps -a --filter name=<name>`); a run that reported success without leaving it is
  `internal` (reason `job_not_found`).

### 10.6 What "privileged" means

One predicate (`privilege::PrivilegeFacts::is_privileged`, `crates/hlctrl-priv/src/privilege.rs`,
shared with the controller) says whether a container is root-equivalent on the host. It
decides a **tenant's** exec, one-shot and job (§10.5, §10.5.1, §10.5.2), which are refused a privileged
target unless the allowance has `exec_privileged`. For an **admin** the helper refuses
nothing; the same answer (`docker.container_inspect`'s `privileged`) is what the server's
`exec_privileged` approval trigger reads before it asks the owner. A container is privileged
when **any** of these holds in `docker inspect`:

- `HostConfig.Privileged == true`;
- `HostConfig.PidMode == "host"`, or `HostConfig.NetworkMode == "host"`;
- `HostConfig.CapAdd` holds `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_BOOT`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF` or `ALL`, with or without
  the `CAP_` prefix, in any case (`policy::caps::PRIVILEGED_CAPS`, re-exported by `docker::parse`);
- `HostConfig.Devices` maps any device;
- a writable bind mount (`Mounts[].RW` true, or absent; `Mounts[].Type` anything but
  `volume`, or absent) whose `Source`, as written, is at,
  beneath or above one of `/etc`, `/root`, `/var/run`, `/run`, `/proc`, `/sys`, `/dev`,
  `/boot`, `/usr`, `/var/lib/docker`, `/var/lib/rancher` and `/var/lib/kubelet` (`/etc/cron.d`, `/root/.ssh`, `/`, `/var/lib`), has a
  `.ssh` component, or is `/home` or a home directory directly beneath it
  (`privilege::covers_host_dir`, `PRIVILEGED_HOST_DIRS`);
- any `Mounts[].Source` reaches the daemon's socket or containerd's (the system's, or k3s's
  own): it is `/var/run/docker.sock`, `/run/docker.sock`, `containerd/containerd.sock` or
  `k3s/containerd/containerd.sock` beneath either directory, or a directory holding one (`/var/run`, `/run`, `/var`, `/`), as
  written (`privilege::covers_socket`) or after following root-owned links on the host
  (`docker::exposes_docker_socket`, the §10.3 walk; `/srv/dockerrun → /run` counts).
  `DOCKER_HOST` is never set for the helper's children (§6.5), so the default socket is the
  daemon's.

A mount source the walk cannot judge (an untrusted symlink on the way, an I/O error) is
neither: it does not make the container privileged, and is listed in `unjudged_mounts`.

`docker.container_inspect` returns this as `privileged: bool` and `unjudged_mounts:
[path]`. For a tenant whose allowance lacks `exec_privileged`, `docker.exec` refuses a
privileged target (`denied`, rule `exec_into_privileged`) and a target with unjudged mounts
(`denied`, rule `exec_into_privileged`, reason `unjudgeable_mount`, with the `mounts`); with
`exec_privileged`, and for an admin, both are allowed.

### 10.7 Registry credentials

- `pull`, and the implicit pull in `up`, run as root with `HOME=/root`. The docker CLI
  therefore reads `/root/.docker/config.json`.
- The NixOS module and the Ansible role install that file from a secret the operator
  supplies (§13). The helper never reads its credentials. At probe time it decodes only
  `cliPluginsExtraDirs` from it (§6.5); everything else in the file is skipped by the
  decoder.

### 10.8 Manifest inspect runs on the controller

`docker manifest inspect` is not a helper op. The staleness checker (`fetch_registry_digests_for`,
`crates/hlctrl-compose/src/checker.rs`) queries the registry's
distribution API from the controller. It gets the local image's platform, id and
`RepoDigests` from `docker.image_inspect`, and compares digests by the rules in the module
docs of `hlctrl_compose::registry`, which cover both the classic and the containerd image
store.

The client is `hlctrl_compose::registry`:

- It answers a `401` by following the `WWW-Authenticate` challenge: `Bearer` (a token from
  the realm, anonymous unless credentials are configured) or `Basic`.
- It asks for the manifest with the OCI and Docker manifest and index media types. From an
  index or manifest list it picks the entry matching the local image's `os`, `architecture`
  and `variant`. The digest served for a tag is `Docker-Content-Digest`, or the sha256 of
  the body without it.
- **Credentials.** `HL_REGISTRY_AUTH_FILE` names a file in docker's `config.json` format
  (`auths.<registry>.auth`, base64 `user:password`), following the `*_FILE` convention for
  secrets. Unset, every lookup is anonymous. Set but unreadable or malformed, every
  staleness check fails with `config`.

### 10.9 Retired node-policy compose keys

Node policy holds no compose content rule and nothing per caller. The keys that held
per-project allowlists are retired (§5.2 "Retired keys"): a policy that sets one fails to
load, with an error naming where its content goes.

| Retired key | Where its content is configured |
|---|---|
| `exec_into_privileged` | Nowhere for an admin, who may exec into a privileged container (§10.5); a tenant needs `exec_privileged` in its grant's allowance |
| `bind` (`allow`, `classes`, `profiles`, `global_profiles`, `grants`, `write_proxies`) | Nowhere for an admin; a tenant's allowance `binds`, `bind_classes`, `devices`, `socket_proxy` and `secret_mounts` (§10.3), or the server's `shared` set |
| `compose.grants` | Nowhere for an admin; a tenant's allowance capability fields, `volumes` and `networks` (§10.10) |
| `compose.networks` | Nowhere for an admin; a tenant's allowance `networks`, or the server's `shared` networks for every grant on the node |
| `compose.pull_budget_secs` | Nowhere: the helper pulls no image of its own accord and pins none (AGENTS.md, "Image Tags") |

`meta.policy_get` serves none of them (§11.2).

### 10.10 Compose capabilities

The bind check judges what a container can reach through host paths. The content check
(`compose::content::check`) judges what a service sets that widens the container itself,
with no node policy and no caller. It runs in `compose::full_check` right after the bind
check, on the same rendered config, so `compose.run` (`up`, `rebuild`, `start`, `restart`)
and `compose.config` give the same verdict from the same decision (§10.3). Its reports join
the bind check's: `compose.config` lists them in `host_paths`, and `compose.run` refuses
with `bind_denied` for any refused one.

Each capability a service sets is one entry `{service, kind: capability, path, read_only:
false, allowed, rule}`; a service that sets none gets no report. Every capability is
OutOfScope, naming its item, except the broken `service:` chain, which is Keep:

- **Admin:** every capability is admitted (rule `admin`); only the Keep chain is refused.
  The elevated items (`baseline::item::elevated`, §10.11) are what the server may ask the
  owner about; the helper does not ask.
- **Tenant:** each is refused unless the allowance field in the table names it, from one
  allowance entry that applies to the service; an admitted one reports
  `allowance:<field>`.

| Service sets | `path` | Tenant allowance field | Refused as |
|---|---|---|---|
| `privileged: true` | `privileged` | `privileged` | `capability:privileged` |
| a `post_start`/`pre_stop` hook with `privileged: true` | `<hook>[<i>].privileged` | `privileged` | `capability:privileged` |
| a `cap_add` entry | `cap_add:<entry>` | that name in `cap_add` | `capability:cap_add` |
| `network_mode`: `host`, `container:<name>`, or `service:<name>` whose chain ends at either; an attachment to a network whose docker name is `host` | `network_mode:<value>` | `host_network` | `capability:host_network` |
| `network_mode`: `service:<name>` naming no service of the rendered project, or a chain that loops | `network_mode:<value>` | nothing: every caller | `capability:host_network` |
| `pid`, `ipc`, `uts`, `cgroup` or `userns_mode`: `host`, `container:<name>` or `service:<name>` | `<key>:<value>` | the namespace in `host_namespaces` | `capability:host_namespace` |
| a `security_opt` entry other than `no-new-privileges`, `seccomp=builtin` or `apparmor=docker-default` (`extract::CONFINING_SECURITY_OPTS`) | `security_opt:<entry>` | that entry in `security_opt` | `capability:unconfined` |
| a `device_cgroup_rules` entry | `device_cgroup_rules:<entry>` | that rule in `device_cgroup_rules` | `capability:device_cgroup_rules` |
| a `gpus` or `deploy.resources.reservations.devices` entry that names its devices (below) | `<field>:<name>`, one per device | that name in `devices`, or `gpu` | `capability:devices` |
| any other `gpus` or `deploy.resources.reservations.devices` entry (any device) | the field name | `gpu` | `capability:gpu` |
| a `devices` entry whose source is not absolute (a CDI name) | `devices:<name>` | that name in `devices`, or `gpu` | `capability:devices` |
| a `runtime` other than `runc` (`nvidia`, ...) | `runtime:<value>` | `gpu` | `capability:gpu` |
| a `group_add` entry | `group_add:<entry>` | that entry in `group_add` | `capability:group_add` |
| an `annotations` key | `annotations:<key>` | `annotations` | `capability:annotations` |
| a `logging` driver other than `extract::LOCAL_LOG_DRIVERS`, or an option outside its driver's harmless ones | `logging.driver:<d>`, `logging.options.<key>` | the driver in `log_drivers` (an option: any `log_drivers` entry) | `capability:logging` |
| a negative `oom_score_adj`, `oom_kill_disable: true` | `oom_score_adj:<n>`, `oom_kill_disable` | `oom` | `capability:oom` |

**Device requests.** Each entry of `gpus` and of `deploy.resources.reservations.devices`
(`{driver, count, device_ids, capabilities, options}`) is judged on its own. It names its
devices when it has `device_ids`, no `count` (or `count: 0`), no `options`, and a driver
of `cdi`, `nvidia` or none (docker picks the `nvidia` driver for the `gpu` capability);
its names are then each id as written for `cdi`, and `nvidia.com/gpu=<id>` otherwise, the
CDI name the NVIDIA toolkit gives that GPU. Any other entry asks for any device: `count:
all` or `-1`, a positive `count`, no `device_ids`, another driver, `options`, or a shape
the check does not read (`gpus: all` is one such entry). For a tenant a named device is
admitted by the exact name in `devices` or by `gpu`; any-device entries and a `runtime`
only by `gpu`. `capabilities` is not judged: it selects driver features, not devices.

Sharing another container's namespace (`container:<name>`, any container on the node) is
judged exactly as sharing the host's, with the same allowance field and rule: the content
check does not follow that container, which may itself share the host's. A `network_mode:
service:<name>` (as compose renders it) is followed through the rendered project's chain of
`network_mode: service:` values. A chain that ends at a service with a network of its own is
no capability and gets no report. A chain that ends at a `host` or `container:` network is
judged as if the sharing service had set that value itself: for a tenant it needs that
service's own `host_network`; an
allowance for a service further along the chain admits only that service. A chain that
names a service the rendered project does not have, or loops, is refused for every caller.
A `service:<name>` value of `pid`, `ipc`, `uts`, `cgroup` or `userns_mode` is always judged
like `host`, whatever it names: sharing another container's process, IPC or user namespace
reaches that container's processes and, through `/proc`, its filesystem. An empty or `runc`
`runtime` is the default and is not reported. A list entry that is not a string is
reported as its JSON text, and a field that is not a list counts as one entry, so an
unexpected shape is still judged. A `devices` entry with an absolute source is not here: it
is a host path the bind check judges (§10.3: `devices`, or the `gpu` class).

**Matching (tenant).** The allowance admits exactly what it lists: a `cap_add` entry
matches an allowance name as docker reads it (any case, with or without `CAP_`), so
`NET_ADMIN` admits `cap_net_admin` but not `SYS_ADMIN`, and `ALL` matches nothing (an
allowance cannot name it); a `group_add` entry must equal an allowance entry (compose
renders a numeric `group_add` as its decimal text); a named device must equal a `devices`
entry. The allowance is the server's (§4.7); no tool argument carries or widens it.

**Volumes and networks.** `content::volumes` names the named volumes a service mounts that
are not its project's own (`other_project_volume`, `unowned_volume`; a tenant's `volumes`,
by name and mode) and the volume definitions whose driver or options are not judged
(`volume_driver`; a tenant's `volume_drivers`, `nfs` or `cifs`, for a `local` volume of
that type); `content::networks` the existing networks a service attaches to that are not
its project's own or not a plain bridge (`network_driver`, `other_project_network`,
`unowned_network`; a tenant's `networks`, by name, which also admits the network's driver).
All are admitted for an admin.

**No image rule.** No allowance field names an image, and nothing here reads one: an
allowance admits its items whatever image the service runs, and no run pulls, pins or
compares an image (AGENTS.md, "Image Tags: The Owner's Policy").

**Residual risk.** The compose file is writable through the file ops, so a tenant can
change the command, environment or mounts (the mounts are still bind-checked) of a service
its allowance admits items for, or point its image elsewhere; the allowance bounds what
either can reach. An admitted capability in `PRIVILEGED_CAPS` (`policy::caps`, the
set §10.6 reads), or `privileged`, a host PID or network namespace, makes the running
container privileged for §10.6, so a tenant's `docker.exec` into it needs
`exec_privileged`.

**Network definitions.** A top-level network whose string `driver` is not `bridge`, or
whose string `driver_opts` hold a key outside the harmless bridge ones
(`keys::NET_DRIVER_OPTS`), is one project item `NetworkDef{name, driver, opts}` (its docker
name, the driver, every string option), refused for a tenant as `network_driver` at path
`network:<name>:driver=<d>` (or `:driver_opts`) unless its allowance's `network_drivers`
names the driver (`macvlan`, `ipvlan`) or the baseline holds it
(`extract::network_def_item`). A driver or option that is not a string stays an
`unjudged_key`. Once docker has the network, created by compose for this project with
exactly that driver and those options, an attachment to it is not judged again per
service (`compose::existing_networks`); an existing network that differs is judged as any
existing network.

### 10.11 The baseline ceiling

A project's **baseline** is the ceiling of out-of-scope items (`baseline::item::Item`) an
admin established for each service; a tenant is admitted them, up to the ceiling and never
beyond it, without its allowance naming them (§10.3, reported `baseline`). The helper keeps it, because the CLI never goes through the server.

**Store** (`baseline::store`). One record per project, `/var/lib/hlctrl-priv/baseline/
<project>.json` (`BASELINE_DIR`; `Runtime.baseline` relocates it for tests):

```json
{"version": 1, "project": "app", "origin": "admin_run|seed",
 "updated": "<rfc3339>", "project_items": [<Item>...],
 "services": {"web": {"definition_digest": "sha256:<hex>"|null, "built": false, "items": [<Item>...]}}}
```

- The directory is opened from `/` with `openat2` and `RESOLVE_NO_SYMLINKS`, and must be
  owned by the helper's uid and not writable by group or others; otherwise every read and
  write is `denied` (`baseline_dir_untrusted`). A write creates it, and its missing
  parents, at 0700; a read of a missing one finds no record.
- A write creates a temp file beside the record (`O_CREAT|O_EXCL|O_NOFOLLOW`, 0600), writes
  and `fsync`s it, renames it over the record and `fsync`s the directory. It takes an
  `ExclusiveProjectLock`, which only a lock scope holding the project's key in EX makes
  (`LockScope::exclusive_project_lock`); a read takes a `ProjectLock` (either mode).
  `compose.ps`, which takes no lock and never writes, reads the last record written whole.
- A record of another version, over 1 MiB, not a regular file, naming another project or
  not parsing is unreadable: a tenant's call is `conflict` with reason
  `baseline_unreadable`, and an admin run overwrites it. A record over 1 MiB is not
  written (`limit_exceeded`).

**Elevated** (`baseline::item::elevated`, the one definition, judged against every root
of the node's policy, `HostRoots`, which holds `fs.allow_paths`, and the item's service):
everything root-equivalent or reaching the host, and no more.

- `privileged` (on the service or a hook); an unconfining `security_opt`;
- a `cap_add` of `ELEVATED_CAPS` (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`,
  `SYS_PTRACE`, `SYS_BOOT`, `SYS_TIME`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF`,
  `PERFMON`, `MAC_ADMIN`, `MAC_OVERRIDE`, `SYSLOG`, `MKNOD`, `LINUX_IMMUTABLE`,
  `SYS_RESOURCE`), and of `NET_ADMIN` or `NET_RAW` when the service has an
  `Item::HostNetwork` (`baseline::item::shares_network`: `host`, another container's, or a
  `service:` chain ending at one). Any other capability is OutOfScope, not elevated;
- every namespace that may be the host's: `pid`, `ipc`, `uts`, `userns` or `cgroup` of
  `host` or of another container (`container:<x>`, not judged), and `network_mode: host`,
  another container's network, or a `network_mode: service:` chain the content check
  followed to one of those;
- a device (`devices`: a host node or a CDI name) and a `device_cgroup_rules` entry;
- a bind, in any mode, of the docker socket, of `/`, `/etc`, `/root`, `/boot`, `/usr`,
  `/var/lib/docker`, `/var/lib/rancher`, `/var/lib/kubelet`, `/run`, `/proc`, `/sys` or `/dev`, or of any source outside the
  policy roots but a read-only one at or beneath `BENIGN_READ_ONLY` (`/etc/localtime`,
  `/etc/timezone`, `/usr/share/zoneinfo`, `/etc/ssl/certs`, `/etc/ca-certificates`,
  `/etc/pki/ca-trust`, `/etc/hostname`, `/etc/machine-id`; a writable one is elevated); a
  writable bind of anything under `docker/system`;
- a socket proxy's docker socket, at either tier; a block-device or overlay volume; the unknown keys
  `use_api_socket` and `build.privileged`, bind propagation `shared`/`rshared` and
  `recursive: writable`.

The server's `shared` section refuses a key by this same definition
(`baseline::item::elevated_allowance`, in the helper's library, judging a bind with
`HostRoots::anywhere`), and refuses `secret_mounts` as well, which admits no item of its
own but widens every tenant at once.

**Lifecycle** (`ops::compose::prepare`, for the runs that judge the render: `compose.run`
`up`, `rebuild`, `start`, `restart`, `compose.build`, `compose.oneshot` and
`compose.job_start`).

- A tenant's record is read first. The pre-check (§10.2 step 1) is decided with its
  items minus the elevated ones (`Baseline::provisional`), which need the render.
- **Admin:** after the full check admits a run that deploys the render (`up`, `rebuild`
  and `compose.build`; `start` and `restart` run the containers that exist, a
  `compose.oneshot` container is removed when its command ends, and a `compose.job_start`
  container is a one-off, which a seed skips, so those record nothing)
  and before the verb (R11), the record gets the render's items
  (`baseline::admin_record`): every item of an
  OutOfScope finding of the pre-check and the full check, per service and per project. A
  run naming services replaces only the entries of the services it deploys (the named
  ones and every service they depend on, `ops::compose::deployed_services`); every other
  service keeps its entry as recorded. A
  service with an elevated item records its definition digest. A service the render does
  not hold keeps its entry while the project defines it under some profile, and is dropped
  otherwise. A verb that then fails still leaves the record.
- **Tenant:** the record (with none, one seeded from the running containers, below) is read
  against the render (`baseline::ceiling`), per service and per project: the run is decided
  with the render's items the record admits (`covers`), an elevated one only while its pin
  holds. The record is never changed: an item the render drops, a writable bind or volume
  it mounts read-only, stays in it, so a later run may hold it again (up to the record), and
  a service the project no longer defines (one renamed) keeps its entry, unused, until an
  admin run drops it. Only a seeded record is written (origin `seed`, whole, by a run that
  records what it deploys), so a tenant can drop an item and put it back, never add one.
- **Definition pin (R2).** An elevated item (`baseline::item::elevated`) stays only while
  the service's definition digest (`baseline::definition_digest`: the canonical JSON of
  the rendered definition with `image` replaced by its repository, so a new tag or a digest
  in the reference keeps it, and a change to `command`, `entrypoint`, `user`, `environment`,
  the repository or anything else does not) is the recorded one, and the service builds no
  image (a `build` section, or an image another service of the project builds); with
  another digest the record still holds the item, and the run is refused it
  (`capability:privileged`, ...) until the definition is the recorded one again, unless
  the tenant's allowance names the item itself. The tenant never changes the recorded
  digest. The pin is the definition's alone: nothing pulls, inspects
  or compares the image, so the item holds whatever content the tag names (AGENTS.md,
  "Image Tags"). The pin is a tenant protection only: an admin's
  report ignores it (`baseline::admin_baseline`), and an admin's run records the new
  digest.
- `compose.config` decides its report with the record (or, with none, a seed) read as the
  ceiling, writes nothing, and for a tenant applies the pin as its run would; an admin's
  statuses read the record without the pin. Each render item's
  status reads it (§11.10).
- **`compose.baseline_add` (R4)**, the admin's (a tenant is `denied`, rule `admin_only`),
  adds items under the project's EX lock: what the server sends after the owner approved a
  change, so the next run does not ask again, and the admin's own `homelab_compose_baseline_add`.
  The items (1 to `BASELINE_ADD_ITEMS_MAX`, 256)
  are each checked first (`baseline::item::validate`: a project item has no service and a
  service item has one; strings 1 to 4096 bytes with no control character; paths absolute
  and in normal form; a key's value canonical JSON; lists at most 256): `schema` otherwise,
  before the project is opened. The project is then rendered with every profile
  (`compose::service_graph`): one that does not render is `validation_failed`, and an item
  of a service it does not define is `not_found`. With no readable record one is seeded
  from the running containers first (as a tenant's first run would), so what a tenant
  would have kept is kept. The items are unioned in (`baseline::add_items`): one the
  record already admits (`baseline::covers`) is skipped, one that admits recorded items (a
  writable bind over the read-only one) replaces them; a service gaining an elevated item
  records the render's definition digest of it only when every elevated item it then
  holds is one of the call's items or already valid under that digest, and keeps its
  recorded digest otherwise. The record is written with origin `admin_run` unless
  nothing was added to an existing one, or the request is a `dry_run` (the changes it would
  make, nothing written, no record created); the result is `{created, added, changes}`.
  The items need not be in the render: a tenant's run admits only those its render names. The runs that judge no render (`stop`, `down`, ...) and
  `compose.ps` decide the pre-check with the record's non-elevated items.
- **`compose.baseline_set`**, the admin's, makes one service's rendered definition its
  ceiling under the project's EX lock. The project is rendered with every profile and
  judged for the admin as an `up` would be (the pre-check and the full check; the floor
  refuses: `denied`, `bind_denied`; a project that does not render is `validation_failed`);
  a service it does not define is `not_found`. With no readable record one is seeded from
  the containers first. The service's entry becomes the render's items for it, with the
  definition digest when one is elevated and whether it builds
  (`baseline::set_service`); no item leaves no entry; every other entry and the project
  items stay. Written with origin `admin_run` unless the record already was as asked or
  the request is a `dry_run`; the result is `{created, changes}`.
- **`compose.baseline_remove`**, the admin's, drops exactly one item (`baseline::remove_item`)
  from a service's entry or the project items under the project's EX lock. The item is
  checked first (`schema`), the project located (no render, no seed); no readable record,
  no such service entry or no such item is `not_found`. An entry left empty is removed; one
  left with no elevated item loses its digest. Result `{created: false, changes}`; `dry_run`
  as above.
- **`compose.baseline_forget`**, the admin's (a tenant is `denied`, rule `admin_only`),
  deletes a project's whole record (`BaselineStore::remove`: an `unlinkat` of the file, readable
  or not, then an `fsync` of the directory) under an EX lock on a directory name it is given,
  since the record outlives the directory the project's lock is keyed by and the project can
  no longer be located. Params `{project, role, dir?}`; result `{removed}`, false when there
  was no record (so a repeat is a no-op). With `dir` (the lock unit a teardown has just
  destroyed) nothing is looked up. Without it (an orphan record) the project's own name is
  the lock unit (every project name is a valid lock name), and under that lock the
  enumeration must not find the project: one it finds is `conflict`, reason `project_exists`,
  and any other failure of the lookup is the answer, so a record is deleted only for a project
  proven absent. The lock unit is the project's name, which is the key of a directory named
  after it; a project whose compose `name:` differs from its directory's has another key, so
  the lock only orders the check against a run of a directory named alike, and the lookup,
  not the lock, is what proves the project absent.
  The op reads no compose file and renders nothing, so it has no scrub; its answer carries no
  project text.
- **`BaselineChange`**, in every result of the three ops (`baseline::changes`, diffing the
  record before and after): per scope that differs, the project items (`service` absent)
  then each service by name, `{project, service?, added: [{item, elevated}], removed:
  [{item, elevated}], repinned?}`, by exact item; `elevated` is judged with the scope's
  items where the item is (the record after for an added item, before for a removed one);
  `repinned` is a changed recorded definition digest. Texts are scrubbed with the project's
  secret set. The server adds the node and the call's reason.

**Seed** (`baseline::seed`). With no record, a tenant's run inspects every running
container labelled with the project (one-off and stopped containers excepted; `docker
inspect` with
`docker::parse::BASELINE_FORMAT`), grouped by its service label: bind mounts (the source
canonicalized as the bind check resolves it, and `RW`), volume mounts, attached networks,
`CapAdd`, `Privileged`, a `NetworkMode`, `PidMode`, `IpcMode`, `UTSMode`, `CgroupnsMode` or
`UsernsMode` of `host` or `container:` (a container id named by its name), `SecurityOpt`
but the confining entries, `Devices`, `DeviceCgroupRules`, a non-local `LogConfig` driver
and its option keys, and `GroupAdd`. `baseline::seed_record` keeps none of the elevated
items: a container does not show the definition it was started from, so seeding one would
pin it to the tenant's render. An elevated item reaches a record only by an admin run or
`compose.baseline_add` or `_set`; until then a tenant is refused it like a new one. Seeding sees
only what containers show (R7): no project item and no unknown key is seeded; an admin run
records them.

## 11. Operation catalogue

### 11.1 Conventions

- **Newtypes.**
  - `PathRef` (§6.1), `Account` (§7.1) and `LockKey` (§9.2) are defined above.
  - `DatasetName` (`crates/hlctrl-priv/src/path.rs`) admits spaces.
  - `SnapshotName` is `<DatasetName>@<snap>`. `snap` must not contain `@`, `#`, `%`, `,` or
    `/`. Pre-op snapshots match `pre-<PreOpSlug>-<YYYYmmddTHHMMSS>`
    (`PreOpSlug` in `crates/hlctrl-core/src/fs/preop.rs`).
  - `ProjectName`, `ServiceName` and `ContainerRef` are defined in §10.1.
- **Role.** The ops §4.7 lists take a required `role` beside the params the tables below
  name; the tables do not repeat it.
- **Dataset policy.** A read is allowed on any dataset outside the floor; rows for blocked
  datasets are hidden and counted. A mutation requires the dataset to be allowed by
  `fs.allow_datasets` and not blocked by `fs.block_datasets`, and to be outside the floor.
- **Locks.** `P(x)` and `D(x)` are short for the project and dataset keys. "+anc" means SH on
  every proper ancestor. "Sess" means the op must run inside a session holding the stated key
  (§9.4). For a path op, `P` is the raw first component of `rel` under a `projects: true`
  root as a `LockName` (§9.2), case-folded: a mutation under a project directory always
  takes that directory's EX key, whatever its spelling, and a session that holds the project
  under any spelling of that name covers it. The key is the top-level directory's, so
  projects nested below one top-level directory (§10.1) share it.
- **Stream column.** `in`, `out` or `-`, with the stream ids from §4.3.
- **Argv.** `$ZFS`, `$ZPOOL`, `$BTRFS` and `$DOCKER` are the resolved program paths (§6.5).
  `<fd:X>` is `/proc/self/fd/N` for the helper-resolved object X.
- **Results.** Every mutating op's result includes `before` and `after` (§7.8), in addition
  to the fields listed.
- **Error data for the path ops.** `denied` carries `rule` (a policy rule name
  `allow_paths` | `block_paths`, a floor id from §8, `symlink`, `setuid`, `dir_only_bit`,
  `setid_target`, a tenant's `abs_path` or `root_itself`; the caller rules `tenant_scope` and
  `admin_only` are not path rules but share the kind) and `target` (the real path); `conflict` carries `reason` (`kind`,
  `exists`, `not_empty`, `busy`, `file_locked`, `hardlinked`, `mountpoint`, `project_dir`, `cross_device`,
  `changed`); `not_found` carries `target`; `io` carries `errno` and `syscall`;
  `stale_read` carries `expected` and `actual`. A newtype that fails to decode
  (`RelPath`, `Account`, `ModeBits`, `SecretName`, …) is `schema` with
  `field = "params"`: serde does not name the member whose `try_from` failed.

### 11.2 `meta.*`

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `meta.hello` | none | §4.6 | - | - | `PrivClient::hello` (`crates/hlctrl-core/src/priv_client.rs`), cached per pooled session and checked before every other call (§4.6), and called by `check_nodes` (`crates/hlctrl-cli/src/privileges.rs`) for `hlctrl privileges` (`Cmd::Privileges`, `crates/hlctrl-cli/src/main.rs`) | native | Read-only |
| `meta.policy_get` | none | `{digest, peer_uid, roots: {name: {path, projects}}, fs: {allow_paths, block_paths, allow_datasets, block_datasets, redact}}` (`PolicyGetResult`; no retired key) | - | - | `PrivClient::policy` (`crates/hlctrl-core/src/priv_client.rs`), which feeds `build_guard` (`crates/hlctrl-core/src/node_policy.rs`), `check_path` (`crates/hlctrl-core/src/files/target.rs`) and `build_storage_report` (`crates/hlctrl-core/src/fs/report.rs`) | native | Read-only. The controller redacts block lists before an agent sees them (§5.5) |

`policy.sync` is the one op served when the current policy is broken, so a bad push can be
repaired by a good one. It is registered outside the policy-dependent runtime, as `lock.*` is.

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `policy.sync` | none | `{digest}` (`sha256:<hex>` of the node's policy file as read back after the checkout) | exclusive `flock` on the clone's `.git` for the whole sync (10 s wait, then `locked`, reason `policy_sync`) | - | the hlctrl-mcp webhook apply and policy reconcile, through `PrivClient` | in the node's config clone: `git fetch origin <branch>`; `git rev-parse --verify FETCH_HEAD^{commit}` once, the pinned commit every later step names; `git merge-base --is-ancestor <installed> <fetched>`; with `/etc/hlctrl/allowed_signers` present, the signature check (below), before anything of the live policy or the work tree is touched; the policy file of the fetched commit is the configured policy path, which must end in `.yaml` or `.yml` (§5.1): `git --literal-pathspecs ls-tree -z --full-tree <fetched> -- <policy path in the clone>` must list it as a regular file (a symlink, a directory or a submodule is refused; no other file is read in its place); the `check-policy` validation of its blob as YAML (`git cat-file blob <fetched>:<path in the clone>`); only if it passed `git reset --hard <fetched>`, then the live file is read back as the loader reads it, which must be the same path with the validated digest. The credential helper is a get-only wrapper around `git credential-store --file=/root/.config/git/credentials-hlctrl-config get`, passed per command, so git never rewrites or erases the file; no request value reaches argv or the environment | Mutating. The clone path, remote and branch come from the helper's own policy path and the clone's config, never from the request. Refused, with the work tree and live policy left as they were: a fetched file that fails validation (`validation_failed`, reason `policy`); a `peer_uid` other than the connection's policy names (`validation_failed`, reason `peer_uid`; in recovery the `hlctrl` account's uid, nothing when it does not exist), so a sync cannot lock the controller out; a fetched commit that does not descend from the installed one (`conflict`, reason `not_fast_forward`); with the signers file present, a fetched `nodes/<host>/` tree that no pinned key signed (`validation_failed`, reason `commit_signature`, with `target`, `installed` and `fetched`; see **Signed node policy** below) and a signers file that is empty, unreadable, not root-owned or group- or other-writable, or below a directory that is not root-owned, is group- or other-writable or is a symlink (`denied`, rule `config_signers`); a git lock file left in `.git` (`conflict`, reason `clone_locked`); a policy file in no git work tree (`unavailable`, feature `config_clone`; with `HLCTRL_CONFIG_URL` set the op first runs `git clone --depth 1 --filter=blob:none --sparse` and `sparse-checkout set --no-cone /nodes/<host>/` into `<dir>.bootstrap` and renames it onto `HLCTRL_CONFIG_DIR` (with the signers file present the new clone is first deepened with `git fetch --unshallow`, so the signing commit is in it), refusing a non-empty target as `denied`/`config_clone` and an unusable setting as `unavailable`/`config_bootstrap`) or an unsafe work tree, `.git` or `.git/config` (`denied`, rule `config_clone`); a missing credentials file (`unavailable`, feature `config_credentials`) or an unsafe one (`denied`, rule `config_credentials`): not a root-owned regular file at mode 0600 or tighter. A symlink is accepted only when the file it resolves to passes those checks and every directory above it is root-owned and not group- or other-writable; the credential helper then names the resolved path. A fetched commit without the policy file, and a policy path that does not end in `.yaml` or `.yml`, are refused as `validation_failed`, reason `policy`. A checkout that does not read back as the validated blob (a `.gitattributes` conversion) is reset to the installed commit and refused (`validation_failed`, reason `checkout_differs`). The policy file is rewritten in place by `git reset`, not renamed over: a `serve` process that starts during the write can read a partial file |

**Signed node policy.** The file `/etc/hlctrl/allowed_signers` (a compiled-in path; root-owned
and not group- or other-writable, mode 0644 is fine) pins the SSH keys whose signatures
`policy.sync` accepts. It is in standard OpenSSH `allowed_signers` format with
`namespaces="git"`; several lines are several accepted keys (rotation overlap). Absent, the
check is off and `policy.sync` is as described in the row above. Present but empty,
unreadable or unsafe, the sync is refused (`denied`, rule `config_signers`) rather than
treated as off. The file is neither in the synced repo nor in the policy, so neither
`policy.sync` nor anyone who can push to the state repo can change it, and the helper never
writes it (it is in the helper-integrity set, §8).

With the file present, the fetched commit is accepted only if the tree of
`nodes/<host>/` in it equals the tree installed, or equals the `nodes/<host>/` tree of a
non-merge commit in `installed..fetched` that touches `nodes/<host>/` and carries a valid SSH
signature from a pinned key. Unsigned commits that change nothing under `nodes/<host>/` (the
controller's `changes/` and `baseline/` commits) therefore pass, and a merge commit passes
only when its result is a tree a pinned key signed. A first clone is deepened before the
same check, with no installed tree to compare. The helper reads the signature from the commit
object and runs `ssh-keygen -Y find-principals`, then `ssh-keygen -Y verify -n git`, as an
`exec::Cmd` program (`Program::SshKeygen`, resolved and ownership-checked like every other
child); it never calls `git verify-commit`, which would find `ssh-keygen` through `PATH`. Only
SSH signatures count: a commit carrying a PGP signature is unsigned. The check runs after
the ancestry check and before the live policy or the work tree is read or changed.

The refusal is a floor item that binds both roles (helper integrity,
`docs/decisions/two-caller-roles.md`), not a per-role rule. An admin gets past it without
editing node policy or using ssh to the node: sign a commit that touches
`nodes/<host>/` with a key listed in the node's `allowed_signers`, or redeploy
`allowed_signers` through the Ansible role (`hlctrl_priv_policy_signers`) or the NixOS
module (`policySigners`). The reasoning and the alternatives are in
[`signed-node-policy.md`](decisions/signed-node-policy.md).

`helper.update` and `helper.update_status` serve the helper's own binary. Both are registered
in the policy-dependent runtime, so a broken policy makes them unavailable like any other op.

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `helper.update` | `{version}`: a `HelperVersion`, strict numeric `X.Y.Z` (three decimal components of 1 to 9 digits, no leading zero, no pre-release or build suffix; anything else is `schema`). Nothing else comes from the request: the releases URL, asset name, key and binary path are the node's | `{platform, action, from, to}`: `platform` is `debian` or `nixos`; `action` is `installed` (Debian: verified and swapped), `started` (NixOS: the upgrade unit was started) or `unchanged`; `from` is the serving helper's version, `to` the requested one. `before`/`after` (§7.8) do not apply | Debian: a non-blocking exclusive `flock` on the binary's directory (`locked`, reason `helper_update`, when another update holds it). No `LockKey` | - | `PrivClient::update` (`crates/hlctrl-core/src/priv_client.rs`), through `update_node` (`crates/hlctrl-core/src/helper_update.rs`) for `hlctrl privileges --update`, `homelab_helper_update`, and the server's startup reconcile (§4.6) | see below | Mutating. Refused, with the installed binary untouched: no `update` section (`unavailable`, feature `update`, reason `not_configured`); a request older than the serving helper (`validation_failed`, reason `downgrade`, with `installed` and `requested`); on Debian a host that is not `x86_64` (`unavailable`, feature `update`, `arch`). A request equal to the serving helper's version is `unchanged` and does nothing (checked before the platform) |
| `helper.update_status` | none | `{platform, state, installed_version, detail}`: `state` is `idle`, `running` or `failed`; `installed_version` is the serving helper's; `detail` is `null` on Debian and, on NixOS, the unit's `ActiveState`, `SubState` and `Result` | - | - | `PrivClient::update_status`, through `helper_status` (`crates/hlctrl-core/src/node_ops.rs`) for `homelab_helper_status` and the poll of a started update | Debian: none, the state is always `idle`. NixOS: `systemctl show nixos-upgrade.service` for `ActiveState`, `SubState` and `Result` | Read-only. Works without an `update` section |

**`helper.update` on Debian** (`install`, `crates/hlctrl-priv/src/ops/update.rs`), in order:

1. The installed binary is the running helper's own (`/proc/self/exe`, read when the process
   started); its path must be absolute of `[A-Za-z0-9._/-]` only (`unavailable`, feature
   `update`, otherwise). Its directory must be root-owned and not group- or other-writable
   (`denied`, rule `update_dir`), and the file at that path must still be the running inode
   (`conflict`, reason `binary_replaced`: another connection already replaced it).
2. The directory `flock` above is taken.
3. `<binary>.new` and `<binary>.new.sig` are created in that directory with `O_EXCL` (modes
   0700 and 0600; a leftover of an interrupted update is removed first, under the lock) and
   `curl` fills them from the release asset
   `{releases_url}/v{version}/hlctrl-priv-x86_64-unknown-linux-musl` and the same URL plus
   `.sig` (`release_url`). Every curl run is `https` only (`--proto =https`), follows no
   redirect itself (`--max-redirs 0`, no `--location`), expands no URL pattern
   (`--globoff`), and writes the status and any redirect target to stdout
   (`--write-out '%{http_code} %{redirect_url}'`). curl runs with `--fail`, so an HTTP error
   status or a transfer over the cap (64 MiB for the binary, 1 KiB for the signature,
   `--max-filesize`) makes curl exit non-zero, which is the failed-child exec error (§4.5)
   carrying curl's status and stderr. curl's own cap applies only when it knows the size
   up front, so the child also runs with `RLIMIT_FSIZE` set to the same cap (`Cmd::file_size_limit`,
   set between fork and exec, core dumps off): a write past it ends curl with `SIGXFSZ`, the same
   failed-child error, whatever the curl version or the response framing. A status of 200 is
   the file. A redirect status (301, 302, 303, 307, 308) is followed once, by the helper, only
   when `releases_url`'s host is exactly `github.com` (`redirect_hosts`): GitHub answers every
   release asset download with a redirect to its storage host. The target must be at most
   4096 bytes, `https://` followed by exactly `release-assets.githubusercontent.com` or
   `objects.githubusercontent.com` (`GITHUB_ASSET_HOSTS`) and then `/`, so no userinfo, port or
   other host, and only `[A-Za-z0-9-._~/?&=%+,;:]` after it (`check_redirect`); otherwise the
   update is `denied`, rule `update_redirect`, with `target` the release URL. The accepted
   target is fetched by a second curl run with the same flags and without the token, and must
   answer 200 itself. Any other status, from either run, is `command_failed`, reason
   `download`, with `target` and `http_status`. A staged file that
   is over the cap when read back is `limit_exceeded`. The connection times out after 30 s
   and the transfer after 600 s;
   `--disable` stops curl reading a `.curlrc`. When `/root/.config/hlctrl/registry-token`
   exists it must be a root-owned file with no group or other permission bit holding one
   token (`denied`, rule `registry_token`, or `validation_failed`, reason `registry_token`,
   otherwise); curl receives it as `Authorization: Bearer <token>` in a config file on a pipe,
   never in argv, and only on the request to `releases_url`, never on the redirected one.
   Without the file the download is anonymous, which is all a public GitHub release needs.
4. The signature file must be exactly 64 bytes, the raw Ed25519 (RFC 8032, PureEdDSA)
   signature over the exact downloaded bytes, under `update.public_key` (`validation_failed`,
   reason `signature`, with `target` the URL). Nothing downloaded runs before this passes.
5. The staged file is made 0755 and run, after the trust checks every program passes
   (`ResolvedProgram::staged`: root-owned, no group or other write bit; `denied`, rule
   `update_staged`), as `--version`, which must print `hlctrl-priv <version>` (`validation_failed`,
   reason `version`), and as `check-policy <the policy file this process loaded>`
   (`validation_failed`, reason `policy`, with `stderr`), each with a 60 s timeout.
6. The installed binary is copied to `<binary>.prev` (its owner, mode 0755), the staged
   file is `fsync`ed (through a read-only reopen; the staged fd is `O_PATH`), then
   `rename(2)`d over the binary, and the directory is `fsync`ed.

Any failure removes both staged files and leaves the installed binary as it was. The
connection that ran the update keeps running the old binary (a process image is not
replaced); the next connection runs the new one.

**`helper.update` on NixOS.** `nixos-upgrade.service` must be loaded (`unavailable`, feature
`nixos_upgrade_unit`, with `load_state`); `systemctl reset-failed nixos-upgrade.service`
clears a failed state left by an earlier run (any error is `command_failed`), then
`systemctl start --no-block nixos-upgrade.service` starts it and the result is `started`. The requested version reaches no command: it is
echoed as `to`. The rebuild runs for minutes and restarts the helper; the controller polls
(below).

**The pinned key.** The key that releases must be signed with is `update.public_key` in the
node's policy, and `policy.sync` can change the policy, so the key is exactly as pinned as
the write access to the config repo (§13.2): only the human admin writes it. On a node that
pins signing keys in `/etc/hlctrl/allowed_signers` (§11.2, **Signed node policy**), a policy
change reaches the node only when a pinned key signed it, so the `update.public_key` is then
as pinned as that file and the admin's signing key. The signature
check proves the binary came from the holder of the signing key; it does not authenticate the
release server or the redirect target. The release workflow signs with the private half and
publishes the public half beside the binary as `hlctrl-priv-release-key.pub` (§13.3); a node
pins it out of band, since a key fetched from the same place as the binary cannot vouch for
it.

**Programs and children.** `curl` (Debian: `/usr/bin/curl`, `/bin/curl`; NixOS:
`/run/current-system/sw/bin/curl`), `systemctl` (Debian: `/usr/bin/systemctl`,
`/bin/systemctl`; NixOS: `/run/current-system/sw/bin/systemctl`) and the staged release
(`Program::StagedHelper`, no compiled-in candidate: only a file the op staged, through the
same ownership checks) are built with `exec::Cmd` like every other child (§6.5).

**The controller plans, then waits for a started update** (`update_node`, the one function
behind `hlctrl privileges --update`, `homelab_helper_update` and the startup reconcile). It
first fetches `meta.hello` fresh and compares the helper's version with the target: only a
helper behind it is sent `helper.update`; one at it is `unchanged`, one newer `ahead`, and
one whose version is not `X.Y.Z` `unparseable_version`, none of them contacted further.
`unchanged` from the helper is final. `installed` is confirmed with a fresh `meta.hello`:
the target version is `updated`; an error, or another version (`command_failed`, reason
`post_install_version`), is `unverified`, since the binary is already swapped: the outcome
carries the error and a rollback hint (move `<binary>.prev` over the binary), is logged in
the changelog like a completed update, and fails the CLI and the startup step. For
`started` it polls every 5 s. Until `meta.hello` (fetched fresh, not the cached one)
reports the target, `helper.update_status` reporting `failed` ends it as a `command_failed`
error (reason `unit_state`) carrying the status detail, and `idle` with the hello still not
at the target on two consecutive polls ends it as `command_failed`, reason `not_upgraded`
(the upgrade unit finished but the helper is still at the version seen; the node's config
must pin the target release). Once the hello reports the target, only
`helper.update_status` is polled, until the unit is no longer `running`: `idle` is
`updated`; `failed` (reason `unit_state`), or any other error of that call, is
`unverified` with the rollback hint of activating the previous NixOS generation. A lost
transport, `busy` or a helper not listening is retried, since a switch restarts the helper;
any other error ends it. The wait ends after 20 minutes (`hlctrl privileges --update`, the
startup reconcile) or 10 minutes (`homelab_helper_update`) as `timeout`.

### 11.3 `lock.*`

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `lock.session` | `keys: [LockKey]` (1..=4096, no `{kind, name}` twice; a project `name` is a `LockName`, §9.2); `wait_ms: 0..=30000`; `holder: {tool: mcp\|cli, op: String(≤64, [a-z0-9_.]), reason?: String(≤200)}` | `{held: [LockKey], since}` | As declared | - | `PrivClient::session` (`crates/hlctrl-core/src/priv_client.rs`); call sites `write_file` (`crates/hlctrl-core/src/files/apply.rs`), `remove_file`, `remove_dir` and `rename_file` (`crates/hlctrl-core/src/files/remove.rs`), `secret_set_matched`, `secret_generate_matched` and `secret_copy_matched` (`crates/hlctrl-core/src/files/secrets.rs`) and `ZfsManager::destroy_dataset` (`crates/hlctrl-core/src/fs/destroy.rs`) | native `flock` (§9) | Global order and `LOCK_NB` polling (§9.2). Released when the connection ends |
| `lock.status` | `keys?: [{kind, name}]` (1..=4096; a project `name` is a `LockName`, §9.2) | `[{key: {kind, name}, mode, pid, peer_uid?, holder?, since?}]`, the project `name` being the `LockName` as held | - | - | `lock_status` (`crates/hlctrl-core/src/node_ops.rs`), via `homelab_lock_status` (`crates/hlctrl-mcp/src/main.rs`) | native `/proc/locks` (§9.5) | Read-only; never takes a lock |

### 11.4 `path.*`, `dir.*`, `file.*`

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `path.resolve` | `path: FsPathRef` | `{exists, kind?, abs_path}`. The parent must exist (`not_found` otherwise) | - | - | `resolve_matched` (`crates/hlctrl-core/src/files/target.rs`), used by `resolve_file` and `resolve_dir` (same file) and by `secret_set_matched`, `secret_generate_matched` and `secret_copy_matched` (`crates/hlctrl-core/src/files/secrets.rs`) | native | A symlink is refused, not followed (§6.2) |
| `path.stat` | `path: FsPathRef` | `Stat` (§7.8) | - | - | none (served by `stat` in `crates/hlctrl-priv/src/ops/path.rs`) | native `fstat` | Allowed on write-only floored paths (`secret_dir`, `secret_name`: metadata only); refused (`denied`) where a refuse-everything floor rule binds the caller (§8) |
| `dir.list` | `path: FsPathRef`; `depth: 1..=8` (default 1); `only: any\|files` (default `any`) | `{entries: [{rel, kind, size, mtime_ns, uid?, gid?, owner?, group?, mode?, nlink?, symlink_target?}], hidden: u32, truncated: bool}`. Entries are in byte order within each directory, a directory's children right after it. `uid`, `gid`, `owner`, `group`, `mode`, `nlink` and `symlink_target` are omitted on a read-floored entry. A name that is not UTF-8, or that the path grammar refuses (a control character; a joined path over 4096 bytes or 64 components), is hidden and counted, and nothing under it is visited | - | - | `list_dir` (`crates/hlctrl-core/src/files/list.rs`), via `homelab_file_read` (`crates/hlctrl-mcp/src/main.rs`) and `Cmd::FileList` (`crates/hlctrl-cli/src/main.rs`); `list_secrets` (`crates/hlctrl-core/src/files/secrets.rs`), via `homelab_secret_list` (`crates/hlctrl-mcp/src/main.rs`) | native `getdents64` on fds | Never descends a symlink. Blocked entries, and entries a refuse-everything floor rule binds for the caller, are counted in `hidden`, not shown: `/proc`, `/sys`, `/dev` and `/run/secrets` for both roles, and for a tenant also `.zfs`, `.snapshots`, `docker/system` and the helper's own files, which an admin lists. Write-only entries show metadata only. At most 10 000 entries, and at most 40 000 entries visited in all (shown, hidden, filtered out or descended into), after which `truncated` is set. Each directory is read up to the remaining budget only, so memory is bounded by the cap, not by the directory. The passwd and group files are read once per call |
| `dir.create` | `path: FsPathRef`; `owner?`, `group?`: `Account`; `mode?: u32`; `parents: bool` (default false) | `{created: [rel], before, after}` | EX P if in a project | - | none (served by `create` in `crates/hlctrl-priv/src/ops/path.rs`) | native (§7.5) | Ownership per §7.2/§7.3; an existing directory is untouched (`created: []`, `before == after`). With `parents`, every prefix is checked against policy and floor before it is created; a file or symlink in the way is `conflict`/`denied` |
| `dir.remove` | `path: FsPathRef` | `{before, after: null}` | EX P if in a project | - | `remove_dir` (`crates/hlctrl-core/src/files/remove.rs`), via `homelab_file_remove` with `kind: dir` (`crates/hlctrl-mcp/src/main.rs`) | native `unlinkat(AT_REMOVEDIR)` | Empty directories only (`ENOTEMPTY` → `conflict`). Refuses a root, a project directory that holds a compose file, and a mountpoint (`st_dev` differs from the parent's) |
| `dir.remove_tree` | `path: FsPathRef`; `dry_run: bool` (default `false`) | `{entries, bytes, removed, before}` | EX P if in a project (not on a dry run), across both phases | - | `preview_dir_tree` (the dry run) and `remove_dir_tree` (`crates/hlctrl-core/src/files/remove.rs`), via `homelab_file_remove` with `kind: dir` and `recursive` (`crates/hlctrl-mcp/src/main.rs`) and `hlctrl dir-remove --recursive` | native `getdents64`, `statx`, `openat2(BENEATH)` and `unlinkat` beneath the target's fd, deepest first | The admin's only (`admin_only`). The target is refused as `dir.remove` refuses it, and when it is a policy root (`root_itself`) or under a write-only floor rule. Phase 1 judges every entry, links never followed: the path policy, every floor rule (the write-only ones too), the helper's own files, another `st_dev` or mount id (`mountpoint`), a regular file with more than one link (`hardlinked`), a policy root (`root_itself`), a name that is not UTF-8; past `DIR_REMOVE_TREE_MAX_ENTRIES` entries or `DIR_REMOVE_TREE_MAX_DEPTH` levels it is `limit_exceeded`. Any refusal is the op's error (the first one's kind and rule or reason, with `data.refused` and `data.refusals`) and nothing is removed. Phase 2 (not on a dry run) removes deepest first only entries phase 1 judged (same inode, same mount); one that appeared since is `conflict` (`changed`). A symlink is unlinked as the link |
| `file.read` | `path: FsPathRef`; `max_bytes: 1..=1048576` | stream 1 = content; final `{stat, sha256, size, redactions?, scrub_incomplete?}` | - | out (1) | `read_file` (`crates/hlctrl-core/src/files/read.rs`), via `homelab_file_read`, `homelab_file_edit` and `homelab_file_write` (`crates/hlctrl-mcp/src/main.rs`) and `Cmd::FileRead` (`crates/hlctrl-cli/src/main.rs`); `compose_read` (`crates/hlctrl-core/src/compose_read.rs`) and `fetch_compose_yaml` (`crates/hlctrl-compose/src/discovery.rs`), the latter via `fetch_yaml_for_targets` (`crates/hlctrl-cli/src/compose_ops.rs`) | native `read` | Regular files only. Refuses `secret_dir`, `secret_name` and, on the bytes, `secret_content` (§8). A file that grows past `max_bytes` during the read is `limit_exceeded`, never truncated. The content is scrubbed with the file-read view of the path's secret set (§8.2); the sha256 covers the content sent. `fs.redact` masking happens on the controller |
| `file.write` | `path: FsPathRef`; `expect: {absent: true} \| {sha256: Hex64}`; `owner?`, `group?`: `Account`; `mode?: u32` (create only); `content: {stream, length ≤ 1 MiB, sha256}` | `{created: bool, sha256, before, after}` | EX P (session or own) | in (0) | `write_file` and `commit` (`crates/hlctrl-core/src/files/apply.rs`) | native (§7.4, §7.6) | CAS on the node under the lock. An edit never changes ownership or mode, and attributes on an edit are refused (`schema`). Refuses `secret_dir`, `nlink > 1`, setuid/setgid targets, and replacing a file that holds a private key (`secret_content`). On a `secret_name` path, `expect.absent` is the only form and `stale_read.actual` is `present` (§8) |
| `file.attrs` | `path: FsPathRef`; at least one of `owner?`, `group?`, `mode?` (none is `schema`) | `{before, after}` | EX P | - | `set_attrs` (`crates/hlctrl-core/src/files/apply.rs`), via `homelab_file_attrs` (`crates/hlctrl-mcp/src/main.rs`) | native (§7.7) | The only op that changes ownership. No setuid; setgid and sticky on directories only; refuses `nlink > 1` |
| `file.remove` | `path: FsPathRef`; `expect: {sha256: Hex64} \| {any: true}` | `{before, after: null}` | EX P | - | `remove_file` (`crates/hlctrl-core/src/files/remove.rs`), via `homelab_file_remove` (`crates/hlctrl-mcp/src/main.rs`) | native `unlinkat(parent, name, 0)` | Regular files only, with `nlink == 1`. Under the lock, the helper checks that `fstatat(parent, name, AT_SYMLINK_NOFOLLOW)`'s (dev, ino) equals the verified fd, and checks the CAS (`any` is the only form allowed on floored files) before unlinking |
| `dir.rename` | `from: PathRef`; `to: PathRef` (first-level entries of one `projects: true` root) | `{before, after}` | EX P on both projects | - | `lifecycle::storage::rename`, via `homelab_project_rename` / `hlctrl project-rename` on a btrfs or directory node | native `renameat2(…, RENAME_NOREPLACE)` between the parent fds the helper opened | The admin's only (`admin_only`). Each side judged by the path policy, the floor and the helper's own files (`helper_integrity`); a deeper path, the root itself (`rel: "."`) or another root is `schema`, a root without `projects: true` `denied` (`not_project_dir`). The source is opened `O_NOFOLLOW` and must be a directory (a symlink is `denied`, rule `symlink`, never followed), the same inode under the lock. Refused while anything holds it (`conflict`, reason `held`, `data.holders`): a mount at or beneath it or of it elsewhere in the helper's table, an overlay with a layer in it, another mount namespace mounting it (named by container when docker can say), a host process whose cwd, root or executable is in it; a `/proc` walk past its bound refuses too. `to` existing is `conflict` (`exists`), another filesystem `conflict` (`cross_device`, `EXDEV`). A plain directory and a btrfs subvolume are renamed alike |
| `file.rename` | `from: FsPathRef`; `to: FsPathRef` (resolving beneath the same root, the host's `/` counting as one; another is `schema`) | `{before, after}` | EX P on each project touched, in order | - | `rename_file` (`crates/hlctrl-core/src/files/remove.rs`), via `homelab_file_rename` (`crates/hlctrl-mcp/src/main.rs`) | native `renameat2(…, RENAME_NOREPLACE)` | Regular files only, with `nlink == 1`; `to` must not exist. Same filesystem (`EXDEV` → `conflict`). Refuses moving a read-floored file to an unfloored name (§8). Both sides are checked against policy |

### 11.5 `secret.*`

The target is always `<project dir>/secrets/<name>` (§8.1).

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `secret.set` | `project: ProjectName`; `name: SecretName`; `expect: {absent} \| {sha256}`; `owner?`, `group?`; `mode?` (create only); `content: {stream, length ≤ 1 MiB, sha256}` | `{created, size, mtime_ns, before, after}` | EX P | in (0) | `secret_set` and `secret_set_matched` (`crates/hlctrl-core/src/files/secrets.rs`), via `homelab_secret_set` (`crates/hlctrl-mcp/src/main.rs`) | native (§7.4/§7.6) | Write-only: the value and its hash are never returned (except `stale_read.actual`) and never logged. Defaults per §8.1 |
| `secret.env_keys` | `project`; `name: SecretName` (must end `.env`; otherwise `schema`) | `{keys: [String]}` | - | - | `list_secrets` and `refuse_repeated_keys` (`crates/hlctrl-core/src/files/secrets.rs`) | native | Key names only; the read floor does not apply, since no value leaves. An unclosed quote is `invalid_input` |
| `secret.env_set` | `project`; `name` (`.env`); `key: EnvKey`; `value: {stream, length ≤ 64 KiB, sha256}`; `owner?`, `group?` (create only) | `{created, replaced, before, after}` | EX P | in (0) | The key path of `secret_set_matched` (`crates/hlctrl-core/src/files/secrets.rs`) | native (§8.1) | Splices on the node; the value never leaves the helper |
| `secret.generate` | `project`; `name: SecretName`; `key?: EnvKey`; `bytes?: 16..=64` (32); `alphabet?: hex \| base64url` (hex); `replace?` (false) | `{created, replaced, before, after}` | EX P | - | `secret_generate_matched` (`crates/hlctrl-core/src/files/secrets.rs`), via `homelab_secret_generate` and `hlctrl secret-generate` | native (§8.1) | The value is drawn from `getrandom` in the helper and never leaves it |
| `secret.copy` | `from`, `to`: `{project, name, key?}` of the same shape; `replace?` (false) | `{created, replaced, before, after}` | EX P (both) | - | `secret_copy_matched` (`crates/hlctrl-core/src/files/secrets.rs`), via `homelab_secret_copy` and `hlctrl secret-copy` | native (§8.1) | Read and written in the helper; no value or digest leaves |
| `secret.list` | `project` | `{entries: [{name, kind: env \| file \| private_key \| other, size, mtime_ns, uid, gid, owner?, group?, mode, value_len?, keys?: [{key, value_len?}], keys_error?}]}`, sorted by name; empty without `secrets/` | - | - | `list_secrets` (`crates/hlctrl-core/src/files/secrets.rs`), via `homelab_secret_list` and `hlctrl secret-list` | native | Each regular file is read (whole-file cap) only to judge its kind and lengths; no content or digest leaves. A non-UTF-8 name is left out |
| `secret.delete` | `project`; `name: SecretName`; `key?: EnvKey` (needs a name ending `.env`; otherwise `schema`) | `{before, after}` (`after` null for a whole file) | EX P | - | `secret_delete_matched` (`crates/hlctrl-core/src/files/secrets.rs`), via `homelab_secret_delete` and `hlctrl secret-delete` | native (§7.6 for one key) | A regular file with one link only (a symlink, a directory or a hardlinked file is refused); one key's line removed in place with `env::remove_env_key`; nothing read out |
| `secret.scrub` | `project?: ProjectName`; `container?: ContainerRef`; `lines: [String]` (at most 50000 lines, 1 MiB in all) | `{lines, redactions?, scrub_incomplete?}` | - | - | `scrub_lines` (`crates/hlctrl-core/src/logs.rs`), via `homelab_logs` and `hlctrl logs` reading Loki | native | Read-only; the values never leave the node (§8.2). The set is the container's, else the project's, else the node-wide one (§8.1), which is refused to a tenant (`tenant_scope`); a set that cannot be established is the error |
| `secret.dir_ensure` | `project: ProjectName`; `role` | `{path, created}` | EX P | - | `PrivClient::secret_dir_ensure` (`crates/hlctrl-core/src/priv_client.rs`); no tool | native: `mkdirat` beneath the resolved project directory | Mutating, not destructive, idempotent: creates `<project dir>/secrets` at 0700 with the project directory's owner and group when it is missing (what `secret.set` does before its first write), leaves an existing directory alone (`created: false`), and refuses a `secrets` that is not a directory (`conflict`, `kind`; a symlink `denied`, `symlink`). The path is judged as any mutation of it (policy, floor). A tenant only for its own projects (`tenant_scope`) |

### 11.6 `zfs.*`

All `zfs` argv put `--` before operands. No op can emit `-R`, `-f`, `create -p` or
`destroy -d`, and only `zfs.destroy` and `zfs.rollback` emit `-r` on a mutating verb (`zfs
list` takes `-r`, `-d N` and `-p` for recursion, depth and parseable output). `-F` appears
only in `zfs diff`, where it prints the file type. The argv
builders are `zfs::args`, one pure function per command; a source test
(`zfs::args::tests::forbidden_flags_are_not_written`) fails if a forbidden fragment is written
there.

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `zfs.pools` | none | `{pools: [{name, size, alloc, free, capacity, health, fragmentation?}], hidden}` | - | - | `list_pools` (`crates/hlctrl-core/src/fs/zfs_extras.rs`), via `build_storage_report` (`crates/hlctrl-core/src/fs/report.rs`), `homelab_dataset_list` (`crates/hlctrl-mcp/src/main.rs`), `Cmd::Storage` (`crates/hlctrl-cli/src/main.rs`), and pool resolution (`resolve_node_for_pool`, `crates/hlctrl-core/src/fs/resolve.rs`) | `$ZPOOL list -Hp -o name,size,alloc,free,capacity,health,fragmentation` | Read. A pool whose root dataset the policy hides is counted in `hidden` |
| `zfs.list` | `root: DatasetName`; `depth: {exact: 0..=16} \| recursive`; `view: report\|hierarchy\|mountpoints\|names` | `{rows: [{name, type?, used?, avail?, refer?, usedsnap?, mountpoint?, mounted?, sharenfs?, origin?, origin_hidden?}], hidden}`, each row carrying the columns of `view` | - | - | report: `list_datasets` (`crates/hlctrl-core/src/fs/zfs_extras.rs`); hierarchy: `ZfsManager::preflight` (`crates/hlctrl-core/src/fs/destroy.rs`); names: the post-destroy verify in `ZfsManager::destroy_dataset` (`crates/hlctrl-core/src/fs/destroy.rs`); mountpoints: none | `$ZFS list -Hp -t filesystem,volume {-d N\|-r} -o <cols> -- <ds>`. report: `name,used,avail,refer,usedsnap,mountpoint,mounted`; hierarchy: `name,type,mountpoint,mounted,sharenfs,origin`; mountpoints: `name,mountpoint`; names: `name` | Read. `root` must be listed first and every row must lie in its tree within `depth`, or the op is `internal` (`reason: unexpected_output`). A missing `root` is `not_found` |
| `zfs.snapshots` | `root: DatasetName`; `recursive: bool` (default false); `prefix?: "pre-"` | `{snapshots: [{name, userrefs, clones: [DatasetName], clones_hidden, creation, createtxg, guid?}], hidden}`, in `createtxg` order | - | - | `list_snapshots` (`crates/hlctrl-core/src/fs/zfs_extras.rs`), via `homelab_snapshot_list` (`crates/hlctrl-mcp/src/main.rs`), destroy preflight (`ZfsManager::preflight`, `crates/hlctrl-core/src/fs/destroy.rs`) and `ZfsManager::rollback_to` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`) | `$ZFS list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg,guid -s createtxg {-r\|-d 1} -- <ds>` | Read. Without `recursive`, every row must be a snapshot of `root` itself. `guid` is the same on a source snapshot and every replica `zfs send` made of it (the lifecycle's common-snapshot check) |
| `zfs.holds` | `snapshots: [SnapshotName]` (1..=128) | `[{snapshot, tag, timestamp}]` | - | - | `list_holds` and `list_holds_many` (`crates/hlctrl-core/src/fs/zfs_extras.rs`; the latter via `homelab_snapshot_list` in `crates/hlctrl-mcp/src/main.rs`), via destroy preflight (`ZfsManager::preflight`, `crates/hlctrl-core/src/fs/destroy.rs`) | `$ZFS holds -H -- <snap>…` | Read. Every row must name a requested snapshot; each requested snapshot's dataset must be readable |
| `zfs.diff` | `dataset`; `from`, `to: SnapshotName` (both of `dataset`, distinct); `limit?` (1..=10000, default 1000) | `{entries: [{change: modified\|added\|removed\|renamed, kind: file\|dir\|symlink\|block\|char\|fifo\|socket\|door\|port\|unknown, path, new_path?, link_delta?}], truncated, hidden}` | - | - | `ZfsManager::dataset_diff` (`crates/hlctrl-core/src/fs/dataset_diff.rs`), via `homelab_dataset_diff` (`crates/hlctrl-mcp/src/main.rs`) and `dataset-diff` (`crates/hlctrl-cli/src/node_cmds.rs`) | `$ZFS list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg -d 1 -- <ds>`, then `$ZFS diff -H -F -- <from> <to>` | Read. Both snapshots must be listed for `dataset` (`not_found`) with `from` older by `createtxg` (`invalid_input`). `to` is always a snapshot: no argv diffs the live filesystem (libzfs may take a temporary snapshot for that; unverified, and a read op creates none). Each row's paths (octal escapes `\NNNN` decoded) must be UTF-8, valid, at or beneath a root and readable by the path policy outside every floor (`check_abs`, `Read`, and not write-only); otherwise the row is dropped and counted in `hidden`. stdout is read a line at a time (`Cmd::capture_lines`); past `limit` kept entries, 8 MiB of paths or 100 000 hidden rows (`DIFF_HIDDEN_MAX`) the child is killed and reaped and `truncated` is set; `hidden` then counts only the rows read before the stop. A row of any other shape fails the call (`unexpected_output`). Never recursive |
| `zfs.get` | `dataset`; `props: [PropName]` (1..=16, no repeats), where `PropName` is a read-allow-listed native prop (`zfs_ops::ReadProp`) or a `UserProp` (`ns:name`, `[a-z0-9_.:-]`, at most 256 bytes) | `{prop: {value, source}}` | - | - | `get_properties` (`crates/hlctrl-core/src/fs/zfs_extras.rs`), via each listed dataset's `sharenfs` (`sharenfs_of`, `crates/hlctrl-core/src/fs/report.rs`, for `homelab_dataset_list` and `hlctrl storage`) | `$ZFS get -Hp -o property,value,source -- <csv> <ds>` | Read. Exactly the requested props must come back, once each |
| `zfs.resolve_path` | `path: PathRef` | `{dataset?, snapshot?, mountpoint?}`, all absent off ZFS | - | - | `resolve_volume_for_path` (`crates/hlctrl-core/src/fs/zfs_extras.rs`), via `capture` (`crates/hlctrl-core/src/files/snapshot.rs`) | native: `fstat(fd).st_dev` matched against the zfs sources in `/proc/self/mountinfo` | Exact match by device. The path policy applies as for `path.stat`, judged as the role, so a tenant's path through `.zfs/snapshot` is `denied` by the floor (`snapshot_dir`) and an admin's path where no `fs.allow_paths` entry reaches resolves; a path that is on a snapshot's mount another way (a source `<ds>@<s>`, e.g. a bind of a snapshot directory) answers `{dataset: <ds>, snapshot: "<ds>@<s>", mountpoint}` with that mount's mount point. A device the table names as two datasets is `internal` |
| `zfs.snapshot` | `dataset`; `slug: PreOpSlug`; `hold?: HoldTag`; `ttl?: SnapshotTtl` | `{snapshot}`, named `<ds>@pre-<slug>-<UTC YYYYmmddTHHMMSS>` | SH `D`+anc | - | `capture` and `capture_pre_write` (`crates/hlctrl-core/src/files/snapshot.rs`), with the slug validated by `PreOpSlug` (`crates/hlctrl-core/src/fs/preop.rs`); `ZfsManager::create_snapshot` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_snapshot_create` (`crates/hlctrl-mcp/src/main.rs`) and `snapshot-create` (`crates/hlctrl-cli/src/node_cmds.rs`) | without `ttl`, `$ZFS get -Hp -o property,value,source -- <ttl_property> <ds>`; `$ZFS snapshot [-o <ttl_property>=<ttl>] -- <ds>@<name>`; with `hold`, then `$ZFS hold -- <tag> <ds>@<name>` | The helper composes the name. With `ttl` (`SnapshotTtl`, the grammar of `snapshots.pre_ttl`, §5.2; any other value, `never` included, is `schema` before anything runs) it is always stamped (`-o <ttl_property>=<ttl>`, the policy's `snapshots.ttl_property`), whatever the dataset sets or inherits, and the dataset's property is not read. Without `ttl`: when the dataset sets or inherits the TTL property (its source is anything but `-`), no `-o` is passed and the snapshot inherits the dataset's: the operator's override. Otherwise `<ttl>` is the policy's `snapshots.pre_ttl` (default `14d`, §5.2), stamped on the snapshot; a `zfs get` that fails or answers in an unknown shape stamps too and never fails the op. That stamp expires the snapshot only if the node's snapshot reaper reads the per-snapshot property: the reaper's contract, not verified here. The file tools' pre-write snapshots send no `ttl`; `homelab_snapshot_create` / `hlctrl snapshot-create` send the caller's when given. The reserved-namespace refusal of `zfs.set`/`zfs.inherit`/`zfs.create` is unaffected: `zfs.snapshot` writes the TTL property only on the snapshot it creates, never on a dataset. A held snapshot is not reaped, whatever its TTL. Never `-r`. The dataset must be allowed (`Snapshot`). An existing name is `conflict` (`exists`). A hold that fails after the snapshot was taken answers the hold's own error, its message saying the snapshot was created but is not held, with `data.snapshot` and `data.unheld: true`; the snapshot is left in place |
| `zfs.hold` | `snapshot: SnapshotName` (any snapshot); `tag: HoldTag` | `{}` | SH `D(snapshot's dataset)`+anc | - | `ZfsManager::hold_snapshot` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_snapshot_create` with `snapshot` (`crates/hlctrl-mcp/src/main.rs`) and `snapshot-create --snapshot` (`crates/hlctrl-cli/src/node_cmds.rs`) | `$ZFS holds -H -- <snap>`, then `$ZFS hold -- <tag> <snap>` | The dataset must be allowed (`Snapshot`). A missing snapshot is `not_found`; a tag the snapshot already carries is `conflict` (`already_held`, `data.snapshot`, `data.tag`), from the `zfs holds` read or from `zfs hold`'s own "tag already exists on this dataset". Never `-r` |
| `zfs.create` | `dataset` (its parent must exist and be a filesystem; depth ≥ 2; allowed; not on the floor); `mountpoint?`: absolute, normalized, no `,` `=` or control character, strictly beneath a root and allowed by `fs.allow_paths` (default: inherited); `owner?`, `group?`, `mode?`; `props: {name: value}` (at most 16), where the names are `compression`, `recordsize`, `atime`, `relatime`, `quota`, `refquota`, `reservation`, `refreservation`, `xattr`, `acltype`, `sharenfs` or a `UserProp`; an admin may also name `readonly`, `canmount`, `snapdir`, `copies`, `sync`, `primarycache`, `volsize` and a user property in the reserved retention namespace (a tenant is refused those: `schema` for a native one, `denied` rule `reserved_property` for a reserved one); `mountpoint` is never a prop (it is the `mountpoint` param); each value is validated per prop and per caller (`SetProp::check_value_for`) | `{dataset, mountpoint?, after: Stat\|null, warnings?: ["not_shared"]}` | EX P (the mountpoint's project, if any), EX `D`+anc; re-checked (§9.3) | - | `ZfsManager::create_dataset` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_dataset_create` (`crates/hlctrl-mcp/src/main.rs`) | `$ZFS get -Hp -o property,value,source -- type,mountpoint <parent>`; `$ZFS list -Hp -t filesystem,volume -d 0 -o name -- <ds>`; `$ZFS create [-o <k>=<v>]… [-o mountpoint=<mp>] -- <ds>`; `$ZFS mount -- <ds>` only after `… but not mounted`, then `fchown` and `fchmod` on the mountpoint root (opened per §6.1) using the §7.3 directory defaults, with the mountpoint's parent directory as parent | Never `-p`. See below for the mountpoint checks and the exit-1 outcomes. On any failure after this call created the dataset, the helper runs `$ZFS destroy -- <ds>` (never `-r`) and reports the error (`data.undo = "failed"` when that fails too) |
| `zfs.set` | `dataset`; `prop`: one of the `zfs.create` prop names; `value` (validated per prop) | `{prop, before: {value, source}, after: {value, source}}` | EX `D`+anc | - | `ZfsManager::set_property` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_dataset_set` (`crates/hlctrl-mcp/src/main.rs`) | `$ZFS set -- <k>=<v> <ds>`, between two `zfs get`s of the prop | `SetProp` names the settable properties (`encryption` is not representable). `mountpoint`, `readonly`, `canmount`, `snapdir`, `copies`, `sync`, `primarycache` and `volsize` (`SetNative::admin_only`) are an admin's alone; a tenant naming one gets `schema`. A `mountpoint` value is `none`, `legacy` or a normalized absolute path, and a path is planned like `zfs.create`'s mountpoint (strictly beneath a policy root, an empty directory, EX on the project it lies in); a property that changes what is mounted where (`changes_mount`: `mountpoint`, `canmount`, `readonly`, `sharenfs`) is refused (`helper_integrity`) on a tree mounted at the helper's own files. A `sharenfs` value for a **tenant** is `off` or comma-separated options from a closed grammar (`check_sharenfs`, `crates/hlctrl-priv/src/proto/zfs_ops.rs`: at least one `ro=`/`rw=` with `:`-separated host names or IPv4 addresses or `/1`..`/32` networks, optionally `@`-prefixed, plus listed flags, `sec=`, `anonuid=`, `anongid=`), at most 1024 bytes; `on`, bare `ro`/`rw`, options with no client list and a `/0` network (each an export to every host), a wildcard, space or other character are refused. An **admin's** `sharenfs` takes the wider `check_sharenfs_admin`: also `on`, bare `ro`/`rw`, a `/0` network, host-name wildcards (`*`, `?`) and IPv6 addresses, from the same closed option set and no space or quote. The namespace of the policy's `snapshots.ttl_property` (`dredge:` by default) is reserved for a tenant: the node's snapshot reaper destroys `pre-` snapshots per that property, so a short TTL would destroy every recovery point without `zfs.destroy_snapshot`'s approval; a tenant's prop in it is `denied` (rule `reserved_property`, `data.prop`) before any key is taken. An admin may set and inherit them, and a value of the TTL property itself must be a `SnapshotTtl`. A user-prop value is at most 8191 bytes, with no control character and no leading `-` |
| `zfs.inherit` | `dataset`; `prop` (as `zfs.set`) | `{prop, before, after}` (as `zfs.set`) | EX `D`+anc | - | `ZfsManager::inherit_property` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_dataset_set` with `inherit: true` (`crates/hlctrl-mcp/src/main.rs`) | `$ZFS inherit -- <k> <ds>` | Never `-r`. A prop in the reserved retention namespace is `denied` (`reserved_property`), as for `zfs.set` |
| `zfs.share` | `dataset` | `{sharenfs}` | EX `D`+anc | - | `ZfsManager::share_dataset` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_dataset_share` (`crates/hlctrl-mcp/src/main.rs`) | `$ZFS share -- <ds>` | Uses the existing `sharenfs` (set it with `zfs.set`). `sharenfs=off` → `conflict` (`sharenfs_off`) |
| `zfs.rollback` | `snapshot: SnapshotName` (`pre-*` only for a tenant; an admin may name any); `destroy_later: [SnapshotName]` (default empty; snapshots of the same dataset, no repeats) | `{rolled_back_to, destroyed: [SnapshotName]}` | EX P(projects on `D`), EX `D`+anc (§9.3) | - | `ZfsManager::rollback_to` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_dataset_rollback` (`crates/hlctrl-mcp/src/main.rs`) | `$ZFS list -Hp -t snapshot … -d 1 -- <ds>`; with later snapshots, `$ZFS list -Hp -t bookmark -o name,createtxg -d 1 -- <ds>`; `$ZFS rollback [-r] -- <snap>` | `destroy_later` must equal **exactly** the set of snapshots of `D` with a greater `createtxg` than the target (`conflict`, `later_snapshots`, with `data.later`), and for a tenant all of them must be `pre-*` (`later_not_pre`; an admin's may be any); none may have holds (`held`) or clones (`cloned`). `-r` is emitted only when that set is non-empty, and then only when no bookmark of `D` is newer than the target (`later_bookmarks`): `rollback -r` destroys newer bookmarks too, and a `SnapshotName` cannot list one. Never `-R` or `-f` |
| `zfs.destroy_snapshot` | `snapshot: SnapshotName` (`pre-*` only for a tenant; an admin may name any) | `{}` | EX `D`+anc | - | `ZfsManager::destroy_snapshot` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_snapshot_destroy` (`crates/hlctrl-mcp/src/main.rs`) | `$ZFS list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -- <snap>`, then `$ZFS destroy -- <ds>@<snap>` | Pre-checks `userrefs == 0` (`conflict`, `held`) and no clones (`cloned`). Never `-r`, `-R` or `-d`. The `%` range and `,` list syntax cannot be expressed (`SnapshotName`) |
| `zfs.release_hold` | `snapshot: SnapshotName` (any snapshot); `tag: HoldTag` | `{}` | EX `D(snapshot's dataset)`+anc | - | `ZfsManager::release_hold` (`crates/hlctrl-core/src/fs/zfs_mutate.rs`), via `homelab_snapshot_destroy` with `release_hold` (`crates/hlctrl-mcp/src/main.rs`) and `snapshot-destroy --release-hold` (`crates/hlctrl-cli/src/node_cmds.rs`) | `$ZFS holds -H -- <snap>`, then `$ZFS release -- <tag> <snap>` | Outside a session (`zfs.release` is the destroy session's). The dataset must allow a destroy (`Destroy`). `(snap, tag)` must appear in `zfs holds` output (`not_found` otherwise). Never `-r` |
| `zfs.release` | `snapshot`; `tag: HoldTag` (1..=255 bytes, no control character, no leading `-`) | `{}` | Sess EX `D(snapshot's dataset)`+anc | - | `ZfsManager::destroy_dataset` (`crates/hlctrl-core/src/fs/destroy.rs`), via `homelab_dataset_destroy` (`crates/hlctrl-mcp/src/main.rs`) and `run` (`crates/hlctrl-cli/src/dataset_destroy.rs`) | `$ZFS holds -H -- <snap>`, then `$ZFS release -- <tag> <snap>` | `(snap, tag)` must appear in `zfs holds` output (`not_found` otherwise). Never `-r` |
| `zfs.unshare` | `dataset` | `{previous_sharenfs}` | Sess EX `D`+anc | - | `ZfsManager::destroy_dataset` (`crates/hlctrl-core/src/fs/destroy.rs`) | `$ZFS unshare -- <ds>` | Leaves `sharenfs` set. "not currently shared" (that exact one-line answer) is success |
| `zfs.unmount` | `dataset` | `{}` | Sess EX `D`+anc | - | `ZfsManager::destroy_dataset` (`crates/hlctrl-core/src/fs/destroy.rs`) | `$ZFS unmount -- <ds>` | Never `-f`; a busy dataset fails, which is the intent. "not currently mounted" (exactly) is success |
| `zfs.destroy_keys` | `dataset` | `{keys: [{kind, name, mode}]}`, in the global lock order (§9.2): exactly the destroy set (§9.3) a real `zfs.destroy` of `dataset` would require its session to hold, computed now | - | - | `ZfsManager::lock_keys` (`crates/hlctrl-core/src/fs/destroy.rs`) | `$ZFS list -Hp -t filesystem,volume -r -o name -- <ds>`; `$ZFS get -Hp -o name,property,value -- mountpoint,canmount <ds>…` | Read; takes no key. Refuses a pool root (`denied`, `pool_root`) and a dataset `zfs.destroy` may not destroy (`denied`), as `zfs.destroy` does; `conflict` (`projects_unknown`) as §9.3. The set is recomputed at the destroy, so a project that appears in between is still `not_held` there |
| `zfs.rename_keys` | `from: DatasetName`; `to: DatasetName`; `role` | `{keys: [{kind, name, mode}]}`, in the global lock order: exactly the rename set (§9.3) a real `zfs.rename` of `from` to `to` requires its session to hold, computed now | - | - | `PrivClient::zfs_rename_keys` (`crates/hlctrl-core/src/priv_client.rs`); no tool | as `zfs.destroy_keys`, plus `$ZFS list -Hp -t filesystem,volume -d 0 -o name -- <to>` and `<to's parent>`, `$ZFS get -Hp -o property,value,source -- mountpoint <from>` and `-- type,mountpoint <to's parent>` | Read; takes no key. Every refusal `zfs.rename` makes before it needs the session |
| `zfs.rename` | `from: DatasetName` (a lookup key: it must exist); `to: DatasetName`; `role` | `{from, to, mountpoint_before?, mountpoint_after?}` | Sess: the whole rename set (`lock::rename_keys`) | - | `PrivSession::zfs_rename` (same file); no tool | `$ZFS rename -- <from> <to>` | Reversible (rename back). The admin's: a tenant is `denied` (`admin_only`). Refused before anything changes: either name a pool root (`pool_root`); another pool, `to` equal to, above or beneath `from` (`invalid_input`); any dataset of `from`'s tree, under its old or its new name, that the dataset policy does not allow for a mutation (`block_datasets`, the `docker_system` floor; the admin needs no `fs.allow_datasets` entry, as for its other dataset mutations, and the server asks the owner first); `to` existing (`conflict`, `exists`) or its parent missing (`not_found`); a tree mounted where the helper's own files are (`helper_integrity`); when `from`'s mountpoint is inherited (not `local`, `none` or `legacy`), the mountpoint `to` will inherit judged as `zfs.create` judges one (beneath a policy root, allowed, outside the floor, no symlink on its existing prefix, absent or an empty directory: `conflict`, `mountpoint_not_empty`); a session without the set (`lock_violation`); a plan that changed between the two checks (`conflict`, `changed`); the tree in real use, by the destroy preflight's rule (`MountHolder::blocks_unmount`): a process with its cwd, root or executable on it, a mount of it in another namespace the host's unmount does not remove (a container's `rprivate` bind), an overlay with a directory on it, or a `/proc` walk cut at its bound (`conflict`, `held`, the blocking `pids` in `data`, as `proc.mount_holders` finds them). A namespace that only has a copy the host's unmount removes (a slave, as a systemd unit's private namespace is, or a peer copy at the same place) does not block: `zfs rename` unmounts and remounts the tree in the host's namespace, the kernel propagates the unmount to that copy, and the new mount reaches it as its new parent's propagation allows. A copy assumed to follow that survives (a locked mount in a less-privileged user namespace, a copy with submounts of its own) stays mounted at the old path in its namespace, on the same filesystem, and `proc.mount_holders` still names it. No `-r`, `-p`, `-f` or `-u` is representable; neither name can name a snapshot or bookmark. `zfs` itself remounts the tree and keeps `sharenfs` |
| `zfs.destroy` | `dataset`; `dry_run: bool` (default false) | dry run: `{would_destroy: [name], reclaim?, hidden}`; real: `{}` | dry run: SH `D`+anc; real: Sess, the whole destroy set (§9.3) as recomputed now | - | `ZfsManager::preflight` for the dry run and `ZfsManager::destroy_dataset` for the real destroy (`crates/hlctrl-core/src/fs/destroy.rs`), via `homelab_dataset_destroy_preflight` and `homelab_dataset_destroy` (`crates/hlctrl-mcp/src/main.rs`) and `run` (`crates/hlctrl-cli/src/dataset_destroy.rs`) | `$ZFS list -Hp -t filesystem,volume -r -o name -- <ds>`; `$ZFS list -Hp -t snapshot … -r -- <ds>`; `$ZFS destroy -r -n -v -- <ds>`; real run only: `$ZFS destroy -r -- <ds>` | Refuses a pool root (`denied`, rule `pool_root`), and any dataset of the tree — hidden ones included — that is not allowed or on the floor (`-r` reaches them all). Pre-checks every snapshot of the tree for a clone outside it (`conflict`, `clone_outside`, with `data.snapshot` and `data.clone`, `<hidden>` when the policy hides the clone). A real run outside a session holding the destroy set is `lock_violation`. Because `-r` destroys children first and then fails `EBUSY`, a real run also refuses, before destroying anything, any snapshot of the tree with `userrefs > 0` (`conflict`, `held`, `data.snapshot`) and any dataset of the tree, or snapshot automount of one, still in the host mount table (`conflict`, `mounted`, `data.dataset`). Then, still under the session, it runs `-n -v` as a tripwire against the names it checked (the tree's datasets, their listed snapshots, bookmarks of those datasets). When every unexpected name is a snapshot of a tree dataset (one taken since the check, e.g. by a snapshot cron, which no helper key excludes) the answer is `conflict` (`tree_changed`, `data.snapshots`), and the caller re-runs the preflight; any other unexpected name is `internal` (`data.reason = "tripwire"`, `data.names`). Either way nothing is destroyed. A dry run whose output has no `would reclaim` row omits `reclaim` |

How the ops behave:

- **Names.** A `DatasetName` on the wire must already be canonical (`tank//a` and `tank/a/`
  are `schema`), so the name a caller sends is the name a lock key, a policy rule and `zfs`
  see. A `SnapshotName`'s `snap` is the dataset-component character set (no `@`, `#`, `%`,
  `,` or `/`), no leading `-`, not `.` or `..`, and the whole name is at most 255 bytes.
- **Policy.** Reads (`pools`, `list`, `snapshots`, `holds`, `diff`, `get`, `resolve_path`) refuse a
  named dataset only when a block or the floor covers it (`denied`) and hide (and count) rows
  of blocked datasets; `zfs.list` drops a row's `origin` and sets `origin_hidden` when the
  origin's dataset is hidden, and `zfs.snapshots` splits clones into `clones` and
  `clones_hidden`. `snapshot` and `hold` are checked as `Snapshot`, `create`, `set`, `inherit`
  and `share` as `Mutate`, and `rollback`, `destroy_snapshot`, `destroy`, `release`,
  `release_hold`, `unshare` and `unmount` as `Destroy`; a mutation needs an `allow_datasets` entry (rule `allow_datasets`),
  no `block_datasets` entry (rule `block_datasets`) and is outside the floor (rule
  `docker_system`).
- **Locks.** Reads take no key: inside a destroy session they run under the session's keys.
  The session-only ops (`release`, `unshare` and `unmount`) require
  the session to hold EX on their target dataset and SH (or EX) on its ancestors, which a
  destroy session holds for every dataset of its tree; `zfs.destroy` and
  `nfsd.unlock_filesystem` require the whole destroy set (`Locker::session_only_destroy`).
- **Output.** `-H -p` rows are split by `str::lines()` and fields by `\t`, never trimmed: a
  trailing space is part of a name. Every number must be plain decimal, every row must have
  exactly its column count (for `zfs get` the value is everything between the first and last
  tab, since a user property's value may hold one), and every name must lie where the command
  was asked to look. Anything else is `internal` with `data.reason = "unexpected_output"` and
  `data.source`. `zfs`'s exact one-line answer `cannot open '<name>': dataset does not exist`
  (exit 1) is `not_found`; matching is exact, never by substring, because a name may contain
  the phrase.
- **`zfs.create` mountpoint.** The mountpoint is the given one, or the one the dataset would
  inherit: the parent's `mountpoint` property plus the last component. The parent's `mounted`
  state is not read; the path is policy-checked as below and `finish_mount` verifies the result.
  A parent `mountpoint` of `none` or `legacy` means the dataset will not be mounted, and then
  `owner`, `group` or `mode` is `conflict`, `not_mounted`. Before `zfs create`, it must lie strictly beneath a policy root,
  pass `allow_paths`/`block_paths` and the floor for a mutation, and its existing prefix must
  be directories reached without a symlink (`denied`, `symlink`): `zfs` creates the missing
  part itself, as root, following links. A mountpoint that already exists must be an empty
  directory: a mount over a non-empty one would hide what is in it (`conflict`,
  `mountpoint_not_empty`, `data.path`). These checks run under the op's keys, which include
  EX on the project directory the mountpoint lies in, so no helper write into that project can
  land between the check and the mount; outside a project directory no key guards the path. After it, the host mount table must show the new
  dataset mounted exactly there, and the directory opened from the root fd must be on that
  mount's device (`conflict`, `mountpoint`, otherwise); only then are the ids and mode set.
  `owner`, `group` and `mode` are validated (§7.2) and resolved before anything is created.
- **`zfs.create` outcomes.** Under its EX key the helper first runs `$ZFS list -Hp -t
  filesystem,volume -d 0 -o name -- <ds>`; a dataset that already exists is `conflict`
  (`exists`) and is never created over nor undone. `zfs create` can exit 1 after making the
  dataset: it prints libzfs's error (`cannot mount '<mp>': …`, `cannot share '<ds>': …`) and
  then a summary line, which is matched whole as the last non-empty stderr line. `filesystem
  successfully created, but not shared` counts as created: the op continues and reports `warnings: ["not_shared"]`. `filesystem successfully
  created, but not mounted` also continues: the helper runs `$ZFS mount -- <ds>` (never `-a`,
  `-o` or `-O`), then the mount check above; if either fails, the dataset is undone. Any other
  failure is followed by the same `zfs list`; when the dataset now exists it was made by this
  call and is undone (`$ZFS destroy -- <ds>`), otherwise the error is returned as is.

### 11.7 `btrfs.*` (secondary backend)

ZFS is the primary backend. These ops keep btrfs nodes working.

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `btrfs.filesystems` | none | `[{label?, uuid, total_devices?, bytes_used?, devices: [{devid, size, used, path, missing?}]}]` | - | - | `filesystem_show` (`crates/hlctrl-core/src/fs/btrfs.rs`), via `btrfs_report` (`crates/hlctrl-core/src/fs/report.rs`) | `$BTRFS filesystem show --raw` | Read |
| `btrfs.usage` | `mount: PathRef` | `{device_size?, used?, free_estimated?}` | - | - | `filesystem_usage` (`crates/hlctrl-core/src/fs/btrfs.rs`), via `btrfs_report` (`crates/hlctrl-core/src/fs/report.rs`) | `$BTRFS filesystem usage --raw -- <fd:mount>` | Read |
| `btrfs.subvolumes` | `mount: PathRef` | `{subvolumes: [{id, gen, top_level, rel_path}], hidden, unreadable}`; `rel_path` is relative to `mount` | - | - | `list_subvolumes` (`crates/hlctrl-core/src/fs/btrfs.rs`), via `btrfs_report` (`crates/hlctrl-core/src/fs/report.rs`) | `$BTRFS subvolume show -- <fd:mount>`, then `$BTRFS subvolume list -- <fd:mount>` | Read; rows are filtered by policy |
| `btrfs.subvolume_show` | `path: PathRef` | `{uuid, parent_uuid?, …}` or `null` when the path is not a subvolume | - | - | `subvolume_show` (`crates/hlctrl-core/src/fs/btrfs.rs`), via `capture` (`crates/hlctrl-core/src/files/snapshot.rs`) | `$BTRFS subvolume show -- <fd:path>` | Read; allowed under `.snapshots` (below) |
| `btrfs.snapshot` | `subvolume: PathRef`; `slug: PreOpSlug` | `{snapshot: PathRef, before, after}` (`before` absent, `after` the new snapshot's stat) | EX P (session or own); none outside a `projects: true` root (§9.3) | - | `capture` (`crates/hlctrl-core/src/files/snapshot.rs`) | `$BTRFS subvolume snapshot -r -- <fd:src> <fd:src>/.snapshots/pre-<slug>-<ts>` | Read-only snapshot. The helper composes the name, and `.snapshots` must already exist as a real directory |
| `btrfs.snapshots` | `subvolume: PathRef` | `{snapshot_dir, snapshots: [{name, subvolume_id, uuid, creation_time?}], other, hidden, unreadable, truncated?}` | - | - | `BtrfsManager::list_snapshots` (`crates/hlctrl-core/src/fs/btrfs_mutate.rs`) | `$BTRFS subvolume show -- <fd:subvolume>`, then per entry of `.snapshots` `$BTRFS subvolume show -- <fd:.snapshots>/<name>` | Read; at most 4096 entries (`truncated`) |
| `btrfs.subvolume_create` | `subvolume: PathRef` | `{subvolume, subvolume_id?, uuid?, snapshot_dir: PathRef, after}` | the target's mutation keys | - | `BtrfsManager::create_subvolume` | `$BTRFS subvolume create -- <fd:parent>/<leaf>`, then `mkdirat` of `.snapshots` (root, 0700) and `$BTRFS subvolume show` | Path allowed for mutate and in `btrfs.subvolumes`; never `-p`; an existing name is `conflict` (`exists`) |
| `btrfs.destroy_preflight` | `subvolume: PathRef`; `report_uninspected?: bool` (default false) | `{subvolume_id, uuid, fs_path, snapshots, containers_known, blockers: [{kind, …}], uninspected?: [{pid, comm?, what: [entry], errno}]}` | - | - | `BtrfsManager::destroy_preflight` | `$BTRFS subvolume show`, `$BTRFS subvolume get-default -- <fd>`, `$BTRFS subvolume list -- <fd>`; mountinfo and `/proc` read natively | Read; `blockers` as `btrfs.subvolume_delete` would find them |
| `btrfs.subvolume_delete` | `subvolume: PathRef`; `subvolume_id: u64` | `{deleted: PathRef, subvolume_id, before}` | the target's mutation keys | - | `BtrfsManager::destroy_subvolume` | `$BTRFS subvolume delete --commit-after -- <fd:parent>/<leaf>` | Irreversible. Refused (`conflict`) unless the subvolume at the path still has `subvolume_id` (`changed`) and the checks of `btrfs.destroy_preflight`, rerun under the lock, find no blocker (`blocked`, `data.blockers`); afterwards the path must be gone. A first-level entry of a projects root that holds a compose file is a `project_directory` blocker (the rule `dir.remove` keeps); a project teardown removes its compose files first |
| `btrfs.snapshot_delete` | `snapshot: PathRef` (`<subvolume>/.snapshots/pre-*`) | `{deleted, subvolume_id, before}` | the subvolume's mutation keys | - | `BtrfsManager::destroy_snapshot` | `$BTRFS subvolume delete --commit-after -- <fd:.snapshots>/<leaf>` | Irreversible. Only a read-only `pre-` snapshot whose parent UUID is the subvolume's (`not_read_only`, `not_a_snapshot_of`), in `btrfs.subvolumes`, and with no mount, namespace or process on it (`blocked`) |

How the ops behave:

- **Paths.** Each `PathRef` is resolved by the openat2 resolver (§6.1) and handed to `btrfs` as
  `/proc/self/fd/N` after `--`. The mount or subvolume must be a directory: a symlink is
  `denied` (`symlink`), anything else `conflict` (`kind`), except `btrfs.subvolume_show`, which
  answers `null` for a non-directory. `btrfs.subvolume_show` also answers `null` when `btrfs`
  exits non-zero with "not a subvolume" on stderr; any other failure is `command_failed`.
  `btrfs.subvolume_show` is the one path op allowed under a `.snapshots` component, so a pre-op
  snapshot can be inspected: the path rules as the role is judged by them (`block_paths` and the
  hard blocks for every caller, `allow_paths` for a tenant) still apply, and
  every other floor rule is unchanged. A `PathRef.rel` is never empty, so a policy root itself
  cannot be a mount or a subvolume source; one component below it is the shallowest.
- **`btrfs.filesystems`** takes no path, so there is nothing for the path policy to evaluate. It
  needs root: unprivileged, `btrfs filesystem show` scans nothing and exits 0. A field the output
  does not give as a plain integer (`--raw`) is absent, never zero. A device row `btrfs` marks
  `MISSING` has `missing = true`.
- **`btrfs.usage`** is whole-filesystem accounting from the `Overall:` section. Per-subvolume
  usage needs qgroups and is not offered. Output with no `Overall:` section is `internal`.
- **`btrfs.subvolumes`.** `btrfs subvolume list` prints paths from the filesystem's top level,
  not from `mount`. The helper runs `subvolume show` on `mount` first (it must be a subvolume
  root, as every mount point is; otherwise `conflict`, `kind`) and takes that first row as the
  mount's own top-level path. The list is run without `-o`, which would return direct children
  only and miss grandchildren and the snapshots inside a `.snapshots` subvolume. It covers the
  whole filesystem, so the rows under the mount's top-level path, at any depth, are the answer,
  and each remainder is `rel_path`; other rows are not the mount's and are not counted. A row
  whose `mount/rel_path` is blocked by `block_paths`, not covered by `allow_paths` (a tenant's
  listing only), or not a valid path is dropped and counted in `hidden`. `unreadable` counts
  rows of the listing whose path is not UTF-8; they cannot be placed under a mount, so they are counted
  filesystem-wide. The `snapshot_dir` floor is not applied to rows, so the snapshots in
  `.snapshots` are listed; it still applies to `mount`.
- **`btrfs.snapshot`.** The source is checked for snapshot, so a source inside `.snapshots` is
  refused by the floor. The new path `<subvolume>/.snapshots/pre-<slug>-<UTC YYYYmmddTHHMMSS>`
  is checked against the path rules too, as the role is judged by them (`allow_paths` for a
  tenant, `block_paths` for both), without the floor, since this op is what writes there.
  `.snapshots` is opened beneath the root without following symlinks and must be a directory (`not_found`, `denied`/`symlink`, `conflict`/`kind`); a name that already exists is
  `conflict` (`exists`). The one new entry is `<fd:.snapshots>/<name>`. `btrfs` itself refuses a
  source that is not a subvolume (`command_failed`).
- **`btrfs.subvolume_create`.** The parent is opened beneath the root and the new leaf is
  `<fd:parent>/<leaf>`; the leaf cannot be `.snapshots`. The path must be in the policy's
  `btrfs.subvolumes` (absent section: `denied`, rule `btrfs_subvolumes`). After the create the
  helper makes `.snapshots` (root-owned, 0700) for the pre-op snapshots; a failure after the
  subvolume exists says so (`data.created: true`).
- **`btrfs.destroy_preflight` and `btrfs.subvolume_delete`.** Blockers: the top level (id 5),
  the default subvolume (`get-default`), every subvolume below it in the filesystem-wide
  `subvolume list` (a non-UTF-8 row fails the check: it may be below), the first level of a
  projects root (a project directory), a policy refusal, a mount of the subvolume (a btrfs
  mount of the same mountinfo device whose root is at or below the subvolume's top-level path;
  a root that cannot be placed counts), a mount at or beneath its path, an overlay with a
  directory on it, another mount namespace whose table has either, and a process whose `cwd`,
  `root` or `exe` has the subvolume's `st_dev`, with its container when known. The `/proc`
  walk is bounded; past the bound `scan_truncated` is a blocker. A process that cannot be
  inspected (§11.8) fails a delete for every role; the preflight lists it in `uninspected`
  when asked with `report_uninspected`. The delete names the leaf of
  the parent directory fd, after the id read from the subvolume's own fd is compared (not
  `--subvolid`: btrfs-progs wants that path to be a subvolume root, and the parent may be a
  plain directory such as `.snapshots`); `-R`/recursive cannot be expressed.
- **`btrfs.snapshots` and `btrfs.snapshot_delete`.** A row is an entry of `.snapshots` that
  `subvolume show` reports read-only with the subvolume's UUID as its parent UUID; `other`
  counts the rest. The snapshot delete reads its subvolume as a read (the floor refuses
  `.snapshots` for path ops) and checks the snapshot path itself for destroy.
- **Output.** Rows are split once, one line ending per row (`hlctrl_priv::line`), and no parser
  strips the end of a row: a subvolume name with a trailing space keeps it. A `subvolume list`
  row that is not UTF-8 is dropped, never mangled; output that is not UTF-8 elsewhere, or a row
  that is not in the expected format, is `internal`. A short answer that looks complete is worse
  than an error.
- **On the controller** (the storage report): a mount or subvolume path the controller's
  guard denies, that lies under no policy root, or that the helper answers `denied` for, is
  skipped and counted as hidden, never an error. A `docker_root` that is itself a policy root
  has no `PathRef` and gets no mount section. The helper's `unreadable` count is not
  reported.

### 11.8 `proc.*`, `nfsd.*`

These ops depend on the host mount namespace (§3.3). `/proc` is opened once per call through
`fsops::fixed` and everything below it is reached with `*at` calls on that fd
(`zfs::procfs::ProcRoot`), with names built from fixed words and numbers (a pid, a client id).

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `proc.mounts` | `fs_type?: zfs\|btrfs\|any` (default `any`) | `{mounts: [{mount_id, dev, root, mount_point, fs_type, source, covered, unit?}], hidden}`; `dev` is decimal `major:minor`; `unit` is the systemd mount unit declared for the mount point | - | - | `ZfsManager::host_mounts` (`crates/hlctrl-core/src/fs/destroy.rs`) | native | Read. mountinfo escapes are decoded. A ZFS mount of a dataset the policy hides is counted in `hidden`. `covered`: another mount sits on the mount point or a directory above it and is not one of the row's ancestors. `unit`: present when a unit file named as systemd escapes the mount point (`/srv/data` is `srv-data.mount`) exists in one of systemd's unit search directories (`/etc/systemd/system`, `/run/systemd/system`, `/run/systemd/generator`, `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system` and the control, transient, early and late generator ones) (a file or a symlink, opened beneath the host's `/`, never read; a symlinked directory is not followed); no process is run, and whether the unit is loaded or active is not asked |
| `proc.mount_holders` | `dataset`; `report_uninspected?: bool` (default false) | `{uninspected?: [{pid, comm?, what: [entry], errno}], holders: [{pid, comm, class: container\|open_proc\|ns_only, ns, container?: {id, name}, refs: [cwd\|root\|exe\|mount], mounts?: [{shared?: u64, master?: u64, propagate_from?: u64, unbindable?: true, mount_point?, root?, parent_shared?: u64, parent_master?: u64, parent_mount_point?, parent_root?}]}], containers_known, truncated, host_peers?: [{shared: u64, mount_point, root, parent_shared?: u64, parent_mount_point?, parent_root?}], overlays?: [{mount_point, ns, host, dirs: [{option: upperdir\|workdir\|lowerdir\|datadir, path}], containers?: [{id, name}]}]}`; `mounts` (present with a `mount` ref) is the propagation of each mount of the dataset in that namespace, in table order, from mountinfo's optional fields, with the mount's `mount_point` and `root` (fields 5 and 4; absent when not valid UTF-8) and its parent mount's `parent_shared` / `parent_master` (the `shared:N` / `master:N` of the row whose id is field 2, looked up in the same namespace's table; absent when the parent is not in it); its parent mount's `parent_mount_point` and `parent_root` are that parent row's mountinfo fields 5 and 4 from the same table (absent when the parent is not in it or either path is not valid UTF-8); a private mount has none of the tags; `host_peers` is the sorted, unique `{shared, mount_point, root, parent_shared, parent_mount_point, parent_root}` of the helper's own (host) mounts of the dataset, its descendants and snapshots that are in a `shared:N` group (absent only from a helper that does not supply it; a caller then treats a shared namespace mount as independent). `parent_shared` is the host mount's parent's `shared:N` from the helper's own table (absent when not found or not shared); `parent_mount_point` and `parent_root` are that parent's mountinfo fields 5 and 4 (absent when the parent is not found or not valid UTF-8). The kernel propagates an unmount by the parent's peer group, so a caller assumes a namespace mount follows the host's unmount only when its `mount_point`, `root`, `parent_shared`, `parent_mount_point` and `parent_root` equal one `host_peers` entry's (its own group is not compared); a missing piece matches nothing; `overlays` (absent when empty) are the overlay mounts with a directory on the tree | SH `D`+anc (or the session's keys) | - | `ZfsManager::holders` (`crates/hlctrl-core/src/fs/destroy.rs`), reduced by `HolderScan::from_result` (`crates/hlctrl-core/src/fs/holders.rs`) | native `/proc` walk; `zfs list -r -o name` and `zfs get mountpoint,canmount` of the tree (the overlay anchors); containers through `zfs::holders::ContainerLookup` | Read. A process holder names pids, `comm`s and namespace ids only, never a path; an overlay names its mount point and its directories on the tree. At most 2^20 (1 048 576) pids, in pid order; past that `truncated: true` (always present) and `holders` is incomplete, so a caller deciding whether the dataset is free must refuse, never proceed. No helper op consumes the scan itself. See below |
| `nfsd.clients` | `devs: [DevNumber]`, 1..=1024, each decimal `major:minor` (two `u32`s; anything else is `schema`) | `{available, clients: [{id: u64, clientid?, held: u64}]}`: only the clients holding state on one of `devs`, `held` (≥ 1) counting those states; no state rows, no name or address | - | - | `ZfsManager::nfs_holding` (`crates/hlctrl-core/src/fs/destroy.rs`), via `clients_params` and `NfsHeld::from_results` (`crates/hlctrl-core/src/fs/nfsd.rs`) | native read of `/proc/fs/nfsd/clients/<id>/info` (at most 64 KiB) and `states`, the latter streamed a row at a time with no bound on the file | Read. Every `states` row is parsed, whatever its device, and counted when its superblock is one of `devs`. A client that disappears while being read is left out. More than 4096 clients, a `states` row over 64 KiB, or a row that is not UTF-8 or whose kernel-generated head names a superblock in an unknown shape fails the whole call (`internal`, or the row bound's error) |
| `nfsd.unlock_filesystem` | `dataset`: the destroy tree's root | `{unlocked: [mount_point]}` | Sess: the whole destroy set of `D` (`Locker::session_only_destroy`) | - | `ZfsManager::destroy_dataset` (`crates/hlctrl-core/src/fs/destroy.rs`) | native: write the escaped mountpoint + `\n` to `/proc/fs/nfsd/unlock_filesystem` | The helper derives the mountpoints from the host mount table: for every mounted dataset of the tree rooted at `dataset` (snapshot automounts excluded), the first of its ZFS mounts that is not covered and whose path is UTF-8, one write per device, in mount-table order. No mount: `{unlocked: []}`; a mounted dataset with no usable mount: `conflict` (`covered`, `data.dataset`) before anything is written. Missing file → `unavailable` (`nfsd_unlock`) |

`proc.mount_holders` (`zfs::holders::scan`): a mount "of `D`" is a ZFS mount of `D`, a
descendant, or a snapshot of either. For each pid, its namespace is the inode of
`/proc/<pid>/ns/mnt`; `cwd`, `root` and `exe` are references when their `st_dev` is the device of
a mount of `D` in the host's table or the process's own; `mount` is set when the process is in a
namespace other than the helper's whose own table (read once per namespace) holds a mount of
`D`; its `mounts` then lists, per such mount, the `shared:N`, `master:N`, `propagate_from:N`
and `unbindable` tags (an unknown tag is ignored). The controller treats a namespace's mount
as independent of the host's — it blocks a destroy — when any of those mounts lacks
`master:N`, or when none is listed; a slave copy (a systemd private namespace) does not
block, and the destroy re-reads the holders after its unmount step. A process with no
reference is not reported. `class` is `container` when the namespace is
a running container's (the namespace of its init pid), `open_proc` with a `cwd`/`root`/`exe`
reference, `ns_only` otherwise. A `/proc` read that fails for any reason but the process being
gone, or a table that does not parse, fails the op: an unreadable namespace is never "no mount".

**Processes that cannot be inspected.** `ns/mnt` needs an inode, so it is a full `stat`. For
`cwd`, `root` and `exe` only the device is wanted, and it is read by `statx` with an empty mask
(`ProcRoot::device`): FUSE can refuse a `stat` (`EACCES`) to a caller outside the user
namespace the mount was made in, host root included, but answers an empty mask with the device.
Root's `EACCES` is tried again for a moment (a container's exec passes through a state that
refuses it), up to a bound for the whole call. What is still refused, by the ptrace check or a
security module, decides by the request, for every role:

- without `report_uninspected` the op fails, `io` with `errno` and `syscall`, and names the
  process: `data.pid`, `data.comm` (when it could be read) and `data.entry` (`ns/mnt`,
  `mountinfo`, `cwd`, `root` or `exe`), in the message too;
- with it, an `EACCES` puts the process in `uninspected` (`what`: the refused entries) and the
  scan goes on, still using every entry of that process it could read. A holder whose `ns/mnt`
  was refused has `ns: 0`. The list holds at most 1024 processes; past that the result is
  `truncated` (btrfs: a `scan_truncated` blocker), so an incomplete list is never read as a
  complete one. Any other error still fails the op.

`zfs.rename` and the btrfs deletes never ask for the list: they refuse while a process cannot
be inspected.

The running containers come from `ContainerLookup`: `docker::DockerContainers` (§11.9),
or `NoContainers` (`containers_known: false`) where no docker lookup is registered.
Open file descriptors and memory maps are not inspected (an open file makes `zfs unmount` fail,
which aborts the destroy before `zfs destroy -r`).

Overlays: mountinfo's super options (field 11) are read for `overlay` mounts only
(`zfs::mountinfo`): `upperdir`, `workdir`, each `lowerdir` layer (`:`-separated, `::` before
data-only layers, overlay's `\:` escape honoured) and the `lowerdir+`/`datadir+` forms, each
value octal-decoded like any other field. overlayfs keeps its own reference to each of those
directories, so a dataset holding one stays busy after its own mounts are gone. The anchors of
`D` are the mount points of its mounts in the host's table and the `mountpoint` property of
each dataset of the tree with `canmount` not `off` and an absolute mountpoint (these hold after
an unmount, when the table no longer names `D`); for an overlay found in another namespace's
table, that table's own mounts of `D` as well. An overlay is reported when any of its
directories is, component-wise, at or beneath an anchor, or cannot be placed (not exactly
decoded, relative, or with a `..` component), which fails closed; with no anchor at all
nothing is reported. Paths are not translated between namespaces, only checked against both
views. One overlay filesystem (device) is reported once, from the host's table when it is
there, with `dirs` the matching directories in option order. `containers` are the running
containers whose namespace's table has a mount of the overlay's device (a bind of it, or of a
directory in it) or, for an overlay found in a namespace's table, the container of that
namespace. The controller reports every overlay as a blocker.

`meta.hello`'s `features.nfsd_unlock` is whether `/proc/fs/nfsd/unlock_filesystem` exists.

### 11.9 `docker.*`

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `docker.ps` | `filter: all \| {project} \| {service} \| {name}`; `include_stopped: bool` | `[{id, name, state, status, image, project?, service?, working_dir?, config_files?, ports}]` | - | - | `ps_on_node` (`crates/hlctrl-core/src/discovery.rs`), via `which` and `status` (same file), serving `homelab_which`, `homelab_status`, `homelab_check` and `homelab_compose` (`crates/hlctrl-mcp/src/main.rs`) and `Cmd::Which`, `Cmd::Status`, `Cmd::Logs` (`crates/hlctrl-cli/src/main.rs`) and `build_targets` (`crates/hlctrl-cli/src/compose_ops.rs`) | `$DOCKER ps [-a] [--filter label=com.docker.compose.project=<p> \| label=com.docker.compose.service=<s>] --no-trunc --format <PS_FORMAT>` | Read. A `name` filter is applied in the helper by exact match against every name docker lists. The fuzzy fallback stays on the controller |
| `docker.container_inspect` | `container: ContainerRef` | `{id, name, image_id, image_ref, state, pid, privileged, unjudged_mounts: [path], labels: {com.docker.compose.*}}` | - | - | `check_project_with` (`crates/hlctrl-compose/src/checker.rs`) | `$DOCKER inspect --type container --format <INSPECT_FORMAT> -- <id>` | Read. Never returns env, mounts or full config; the template asks docker for the subset only, so env never leaves dockerd |
| `docker.container_detail` | `container: ContainerRef` | `{id, name, image_ref, state: {status, exit_code, restart_count, started_at, finished_at, oom_killed}, health?: {status, failing_streak, log: [{start, end, exit_code, output, truncated?}]}, env: [{name, value, truncated?, withheld?}], env_withheld?, mounts: [{type, source, destination, rw}], networks: [{name, ip, aliases}], labels: {com.docker.compose.*}, restart_policy, truncated?, redactions?, scrub_incomplete?}` | - | - | `inspect_of` (`crates/hlctrl-core/src/inspect.rs`), via `homelab_inspect` (`crates/hlctrl-mcp/src/main.rs`) and `NodeCmd::Inspect` (`crates/hlctrl-cli/src/node_cmds.rs`) | `$DOCKER inspect --type container --format <DETAIL_FORMAT> -- <id>` | Read. Withholds in the helper (empty `value`, `withheld: true`) every env value whose name a dotenv file anywhere under the `secrets` directory (any letter case, any depth) of the container's compose project assigns, and counts them in `env_withheld` (§8: a secret value never leaves the helper), found by resolving the `com.docker.compose.project` label as `secret.*` resolve a project and parsing each file as `secret.env_keys` does. Names are best-effort for a file whose name does not end `.env` (any letter case): one that is not UTF-8 or not dotenv contributes no names, and one that cannot be read, or is a symlink or special file, is skipped without affecting the names. The names are unknown, and the op therefore withholds every env value and still answers, when there is no project label, the project does not resolve, the project directory or a `secrets` directory cannot be listed (a `secrets` symlink, a directory entry name that is not UTF-8, more than 4096 entries in a scanned directory), a `*.env`-named entry is unreadable, a symlink or special file, over 1 MiB, not UTF-8 or not dotenv (at any depth), or the walk hits the 4096-entry (files and directories) or 16-level cap. As compose stderr redaction keeps the rest of a line (§11.10). Every other value is returned unmasked to the controller, which masks it before any caller sees it, since only it evaluates `fs.redact`. Each list keeps at most `DETAIL_LIST_MAX` (256) entries, each string at most `DETAIL_VALUE_MAX` (4096) bytes, the health log the newest `DETAIL_HEALTH_LOG_MAX` (5) probes; a cut is marked. The template names only objects docker always renders (`.State`, not `.State.Health`), so a container without a healthcheck does not fail it. The health output, label values and mount sources are scrubbed with the container's set (§8.2): `redactions` counts them, `scrub_incomplete` marks a lenient part skipped. A tenant is refused a container outside its projects (`tenant_scope`). `docker.container_inspect` returns no env |
| `docker.image_inspect` | `image: ImageRef` (the reference grammar, no leading `-`) | `{id, repo_digests, os, arch, variant?}` | - | - | `check_project_with` (`crates/hlctrl-compose/src/checker.rs`) | `$DOCKER image inspect --format <IMAGE_FORMAT> -- <ref>` | Read. A missing image is `not_found` |
| `docker.logs` | `container`; `tail: 1..=100000` (the controller enforces `Config::log_tail_max`, `crates/hlctrl-core/src/config.rs`); `since?: Since` (at most 64 bytes, never a leading `-`; a strict subset of what docker's `GetTimestamp` accepts, moby `api/types/time/timestamp.go`: an unsigned Go duration — one or more `<n><unit>`, `n` decimal with an optional fraction, unit `ns`, `us`, `µs`/`μs`, `ms`, `s`, `m`, `h`, at most `i64::MAX` ns; no day unit, so `7d` is `schema` — or a unix timestamp `\d{1,18}(\.\d{1,9})?`, or `YYYY-MM-DD` optionally followed by `THH`, `THH:MM`, `THH:MM:SS` or `THH:MM:SS.\d{1,9}`, then optionally `Z` or `±HH:MM`; without a zone it is local time. Fields are range-checked as Go's `time.Parse` does; `T` and `Z` are upper case only); `follow: bool` | streams 1/2; final `{timed_out?, truncated?, redactions?, scrub_incomplete?}` (`{}` for a complete read that replaced nothing) | - | out (1, 2) | `logs` (`crates/hlctrl-core/src/logs.rs`), via `homelab_logs` (`crates/hlctrl-mcp/src/main.rs`) and `Cmd::Logs` (`crates/hlctrl-cli/src/main.rs`) | `$DOCKER logs --tail <n> [--since <s>] [--follow] -- <id>` | Read. `Since` is validated before it reaches docker. The output is scrubbed with the container's set (§8.2); a tenant is refused a container outside its projects (`tenant_scope`). The controller's Loki path (history, `until`, `grep`, `level`, `stream`, host journals) reaches the helper only through `secret.scrub`. |
| `docker.exec` | `container`; `argv`; `user?`; `workdir?`; `stdin: bool`; `timeout_secs?` (1..=3600, default 60); `max_output_bytes?` (1..=16 MiB, default 1 MiB, stdout and stderr together); `scrub_env?` (at most 256 env names) | streams 1/2; final `{exit_code, timed_out?, truncated?, redactions?, scrub_incomplete?}` | - | in (0), out (1, 2) | `docker_exec` (`crates/hlctrl-core/src/node_ops.rs`, no stdin), via `homelab_docker_exec` (`crates/hlctrl-mcp/src/main.rs`) | §10.5 | §10.5, §10.6 |
| `docker.image_prune` | `mode: dangling \| {unused_older_than_hours: 1..=8760}` | `{deleted: [String], untagged: [String], space_reclaimed}`, from docker's `deleted:`, `untagged:` and `Total reclaimed space:` lines | - | - | `docker_image_prune` (`crates/hlctrl-core/src/node_ops.rs`), via `homelab_docker_image_prune` (`crates/hlctrl-mcp/src/main.rs`) | `$DOCKER image prune -f [-a --filter until=<N>h]` | Images only; never `system prune` or `volume prune` |
| `docker.image_ls` | none | `[{id, repository, tag, digest, created_at, size}]` | - | - | `docker_image_ls` (`crates/hlctrl-core/src/node_ops.rs`), via `homelab_docker_usage` `view: images` (`crates/hlctrl-mcp/src/main.rs`) | `$DOCKER image ls --no-trunc --digests --format '{{json .}}'` | Read |
| `docker.df` | none | `{images, containers, volumes, build_cache}`, each `{total, active, size, reclaimable}` as docker prints them | - | - | `docker_df` (`crates/hlctrl-core/src/node_ops.rs`), via `homelab_docker_usage` `view: df` (`crates/hlctrl-mcp/src/main.rs`) | `$DOCKER system df --format '{{json .}}'` | Read |
| `docker.networks` | `role` | `{networks: [{name, id, driver, internal, subnets: [cidr], labels: {k: v}, members: [{container, ipv4?}], members_truncated}], truncated}` | - | - | `PrivClient::docker_networks` (`crates/hlctrl-core/src/priv_client.rs`); no tool | `$DOCKER network ls --format '{{json .Name}}'`, then `$DOCKER network inspect --format <NETWORKS_FORMAT> -- <name>…` of the names docker listed | Read. The admin's: a tenant is refused (`tenant_scope`), since the list is every project's. At most `NETWORKS_MAX` (1000) networks, in `network ls` order, and `NETWORK_MEMBERS_MAX` (1000) members each, sorted by container name; a cut is marked. `subnets` are `.IPAM.Config[].Subnet` |
| `docker.volumes` | `project: ProjectName`; `role` | `{volumes: [{name, driver}], truncated}` | - | - | `PrivClient::docker_volumes` (same file); no tool | `$DOCKER volume ls --filter label=com.docker.compose.project=<project> --format '{{json .Name}}'`, then `$DOCKER volume inspect --format <VOLUME_INSPECT_FORMAT> -- <name>…` | Read; deletes nothing. A row whose `com.docker.compose.project` label is not `project` is dropped, so docker's filter is checked again. At most `VOLUMES_MAX` (1000). A tenant only for its own projects (`tenant_scope`) |
| `docker.container_labels` | `keys: [WellKnownLabel]` (one or more, no duplicate); `project?: ProjectName`; `include_stopped: bool`; `role` | `{containers: [{container, id, values: {label: value}}], truncated}` | - | - | `PrivClient::docker_container_labels` (same file); no tool | `$DOCKER ps [-a] [--filter label=com.docker.compose.project=<project>] --no-trunc --format <LABELS_FORMAT>` | Read. `WellKnownLabel` is a closed enum (`traefik.enable`, `traefik.docker.network`, `com.docker.compose.project`, `com.docker.compose.service`, `com.docker.compose.config-hash`); `LABELS_FORMAT` fetches exactly those labels with `.Label`, and only the asked ones are returned; an absent or empty label is left out of `values`. With `project`, a row whose project label differs is dropped. The admin may list every container; a tenant must name a project of its own (`tenant_scope`). At most `LABEL_ROWS_MAX` (1000) |
| `docker.network_remove` | `name: NetworkName`; `expect_project?: ProjectName`; `role` | `{name, id, project?}` | EX P (the project the network's `com.docker.compose.project` label names, when it is a lockable name) | - | `PrivClient::docker_network_remove` (`crates/hlctrl-core/src/priv_client.rs`); no tool | `$DOCKER network ls --format '{{json .Name}}'` (resolution), `$DOCKER network inspect --format <NETWORKS_FORMAT> -- <name>` (before and again under the lock), then `$DOCKER network rm -- <id>` | Destructive, recreatable (`compose up` of the owning project recreates the network). `name` is a lookup key into `network ls`: an unlisted name is `not_found`, and only the 64-hex id `inspect` printed reaches `rm`. Refused: docker's own networks (`bridge`, `host`, `none`, `ingress`, `docker_gwbridge`; `denied`, rule `builtin_network`, before docker runs); a network whose label is not `expect_project` (`conflict`, reason `project_mismatch`); for a tenant, one no project of its own labels (`tenant_scope`; an unlabelled network is the admin's alone); one with any container attached (`conflict`, reason `in_use`, with `containers`), judged under the lock and again from docker's own `active endpoints` refusal; a label that changed between the two inspects (`conflict`, reason `changed`). The server's self-network guard (a network the server's own container is on) is the controller's, which knows its container |
| `docker.container_remove` | `container: ContainerRef`; `kind: orphan \| job`; `stop: bool` (default false); `role` | `{container, id, project, service, removed}` | EX P (the project the container's `com.docker.compose.project` label names, when it is a lockable name) | - | none yet; no tool | `$DOCKER ps -a --no-trunc --format <PS_FORMAT>` (resolution, once before and once under the lock); for `kind: orphan` also `$DOCKER compose … config --profiles` and `$DOCKER compose … [--profile <p>…] config --hash *`; for `kind: job` `$DOCKER inspect --type container --format <INSPECT_FORMAT> -- <id>`; then, with `stop`, `$DOCKER stop -t 10 -- <id>`, and `$DOCKER rm -- <id>` | Destructive. `container` is a lookup key into `docker ps -a`: an unlisted container is `not_found`, and only the full 64-hex id the helper found reaches `stop` and `rm`. Both kinds require the `com.docker.compose.project` and `com.docker.compose.service` labels, and the result reports them. `kind: orphan` is refused (`conflict`, reason `not_orphan`) unless the service is absent from the project's rendered services with every profile enabled — the same render `compose.drift` classifies orphans by; a project that does not resolve, or a config compose refuses, is that render's own error. `kind: job` is refused (`conflict`, reason `not_a_job`) unless the container's own name is `<project>-<service>-job-<16 lowercase hex>` for its own labels and `com.docker.compose.oneoff` is `True`. A running container is refused (`conflict`, reason `running`) unless `stop`, and then stopped with `docker stop -t 10` before it is removed; a failed stop removes nothing. There is no force and no volume removal: no code path emits `-f` or `-v`, so the container's volumes stay and anonymous ones are the caller's to report. For a tenant, a container no project of its own labels is `denied` (`tenant_scope`); an unlabelled container is the admin's alone. The container is resolved again under the lock, and a project label that changed between the two listings is `conflict` (reason `changed`) |
| `docker.copy_in` | `container: ContainerRef`; `path: ContainerPath`; `size: 0..=16 MiB`; `sha256`: 64 lowercase hex; `mode?: 0..=0o7777`; `uid?: u32`; `gid?: u32`; `overwrite: bool` (default false); `role` | `{path, size, sha256, verified, replaced}` | EX P (the project the container's `com.docker.compose.project` label names, when it is a lockable name) | in (0) | `docker_copy_in` (`crates/hlctrl-core/src/node_ops.rs`), over `PrivClient::docker_copy_in` (`crates/hlctrl-core/src/priv_client.rs`), via `homelab_docker_copy_in` (`crates/hlctrl-mcp/src/main.rs`) and `hlctrl docker-copy-in` (`crates/hlctrl-cli/src/node_cmds.rs`) | `$DOCKER ps -a --no-trunc --format <PS_FORMAT>` (resolution, once before and once under the lock); `$DOCKER cp -- <id>:<path> -` (the probe, and again as the read-back); `$DOCKER cp -- - <id>:<parent>` (the write, fed a one-entry tar on its stdin) | Writes one file into a running container from stream 0; it writes nothing on the host and never takes the file's content from the request's params. `container` is a lookup key into `docker ps -a`: an unlisted container is `not_found`, and only the full 64-hex id the helper found reaches `docker cp`. The container must be running (`conflict`, reason `not_running`); a tenant is refused (`denied`, `tenant_scope`) a container no project of its own labels, an unlabelled container being the admin's alone; and a container `docker.exec` would refuse — a `--privileged` one, or one whose config adds a capability, a device or an unsafe bind — is refused here too (`exec_into_privileged`), because a file the container may read is the same reach as a command run in it. The container is resolved again under the project's EX lock, and one that has changed project label between the two listings is `conflict` (reason `changed`). `path` is a `ContainerPath`: absolute, 1..=4096 bytes, no NUL or control character, no empty, `.` or `..` component, no trailing `/`, not `/` itself; refused as given, never collapsed. Its last component must be 1..=99 bytes, the name length one tar header holds. `size` and `sha256` declare stream 0 exactly before a byte of it is read, and a `size` past the op's stream total (`STREAM_IN_COPY`, 16 MiB) is a `schema` refusal on decode, as is a `mode` above the 12 permission bits. The stream is read and checked before anything else: a short stream or a digest that does not match is `conflict` (reason `checksum_mismatch`), and no docker call is made at all, so a caller that mis-declares never touches the container. The target is then probed by reading it back with `docker cp` and looking only at the first header of what comes out: a regular file is `exists`, any other entry type — a directory, a symlink — is `conflict` (reason `not_a_file`) and is never replaced, and an existing file without `overwrite` is `conflict` (reason `exists`). Nothing is written in any of those cases. A probe docker refuses for another reason is that error, and one that answers with nothing at all is an internal error; neither is ever read as an absent path and written over. Only docker's own path-level refusals say absent — `Could not find the file … in container …` and the older `No such container:path: …` (`docker::says_path_absent`); a stat failure that does not name the path is not read as an absence, because a daemon error about some other path would otherwise let the write replace an existing file without `overwrite`; the wordings that name a missing container, object or image are `docker::says_not_found`'s and are not read as an absent path here. The write is `docker cp` of a one-entry tar the helper builds itself — the last component of `path` as the name, the declared mode, or the mode the probe read off the file it replaces capped to the permission bits plus setgid (setuid and sticky are dropped: an overwrite never leaves a setuid or sticky file made of the bytes this call chose), or `0o644` for a new file; the same for the uid and gid, defaulting to 0 for a new file; the current time, and the bytes — into the container's parent directory. No code path emits `-a`/`--archive` or `-L`/`--follow-link`, so docker neither carries host ownership across nor follows a link that is inside the container. The file is then read back through the same `docker cp` read and compared: `verified` is true only when the read-back is a regular file of exactly the declared size and digest, and the result names the digest and the size actually read, which are the request's own when nothing came back to compare. The bytes themselves never appear in an error, a log line or the audit record |
| `docker.volume_ls` | `include_size: bool` (default false); `role` | `{volumes: [{name, driver, size?, project?, compose_volume?, containers: [{container, running}], containers_truncated, orphan}], truncated}` | - | - | `PrivClient::docker_volume_ls`, `docker_volume_ls` (`crates/hlctrl-core/src/node_ops.rs`), via `homelab_docker_volumes` | `$DOCKER volume ls --format '{{json .Name}}'`, `$DOCKER volume inspect --format <VOLUME_INSPECT_FORMAT> -- <name>…`, `$DOCKER ps -a --no-trunc --format <VOLUME_USERS_FORMAT>` and, only with `include_size`, `$DOCKER system df -v --format json` | Read; deletes nothing. The admin's: a tenant is `denied` (`tenant_scope`). The referencing containers are the ones whose `.Mounts` name the volume (a bind mount's absolute path never equals a volume name); `orphan` is true when none does, stopped containers included. At most `VOLUMES_MAX` volumes and `VOLUME_USERS_MAX` containers each. `size` is best effort: output of another shape gives none, never an error |
| `docker.volume_remove` | `name: VolumeName`; `expect_project?: ProjectName`; `role` | `{name, project?}` | EX P (the project the volume's `com.docker.compose.project` label names, when it is a lockable name) | - | `PrivClient::docker_volume_remove`, `docker_volume_remove` (`crates/hlctrl-core/src/node_ops.rs`), via `homelab_docker_volume_remove` | `$DOCKER volume ls` (resolution), `$DOCKER volume inspect` (before and again under the lock), `$DOCKER ps -a` (the mounts), then `$DOCKER volume rm -- <name>` | Destructive and irreversible: the volume's data is gone. `name` is a lookup key into `volume ls`: an unlisted name is `not_found`, and the name docker listed reaches `rm`. Refused: a label other than `expect_project` (`conflict`, reason `project_mismatch`); for a tenant, a volume no project of its own labels (`tenant_scope`; an unlabelled volume is the admin's alone); a volume any container mounts, running or stopped (`conflict`, reason `in_use`, with `containers` and `running`), judged under the lock and again from docker's own `in use` refusal; a label that changed between the two inspects (`conflict`, reason `changed`). No force flag: docker keeps a referenced volume whatever is asked, and the op never removes a container |

**Templates.** `PS_FORMAT`, `INSPECT_FORMAT`, `IMAGE_FORMAT`, `NETWORKS_FORMAT`,
`LABELS_FORMAT` (and the pid map's and volume lookups' templates) are static Go templates in `docker::parse` that render one JSON object
per row, each value through `{{json …}}`, so no container name or label value can forge a
field. `docker ps`'s `.Labels` is one comma-joined string, and the `config_files` label itself
holds commas, so `PS_FORMAT` fetches each compose label on its own with `.Label`; it also
fetches `.CreatedAt` for §10.1's choice between disagreeing labels (internal, not in the
`docker.ps` result). Rows are
split with `str::lines()` and never trimmed; an unparsable row is `internal` (`reason:
"unparsable_output"`), never skipped. Every docker command runs with `DOCKER_CLI_HINTS=false`.

**The pid map** (`docker::pid_map`, behind `zfs::holders::ContainerLookup` as
`docker::DockerContainers`): `docker ps --no-trunc` lists the running containers, then one
`docker inspect --type container --format <PID_FORMAT> -- <id>…` gives each main pid. A
container that exits between the two is left out; docker being absent is
`containers_known: false`.

### 11.10 `compose.*`

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `compose.discover` | `root?: RootName` | `{projects: [{project, root, dir: PathRef, files: [rel], from: probe\|label}], skipped: [{root: RootName, name, reason: hidden\|ignored\|not_utf8\|bad_name\|no_project_name\|unopenable}]}`; a `name` that is not UTF-8 is decoded lossily (U+FFFD) | - | - | `discover_on_node` (`crates/hlctrl-compose/src/discovery.rs`), via `build_targets_for_node` and `build_targets_all_nodes` (`crates/hlctrl-cli/src/compose_ops.rs`) | native | Read. This is the enumeration that projects resolve against (§10.1) |
| `compose.locate` | `project: ProjectName` | `{dir: PathRef, files: [rel], from}` | - | - | `resolve_matched` (`crates/hlctrl-core/src/files/target.rs`) and `fetch_compose_yaml` (`crates/hlctrl-compose/src/discovery.rs`) | native | §10.1 |
| `compose.config` | `project`; `candidate?: {file: rel, content: {stream, length ≤ 1 MiB, sha256}}`; `report_shared?: AllowanceFields` (report only: an item it would admit, matched as a tenant allowance is, is `in_shared`; it admits nothing) | `{ok, error?, services: [ServiceName], host_paths: [{service?, kind, path, read_only, allowed, rule, written?, detail?}], items: [{service?, item: Item, elevated, rule, status: in_baseline\|in_allowance\|in_shared\|new}], refusals: [BindViolation], baseline: recorded\|seeded\|none, depends_on?: {service: [service]}, redactions?}`; `depends_on` is each rendered service's dependencies, every `depends_on` edge, what a run naming services deploys besides them; `rule` is the rule that allowed or refused the path (§10.3). The project renders with every profile it declares enabled (`config --profiles`). `items` holds every out-of-scope item of the render once per service, `elevated` from `baseline::item::elevated`, its status the first of: the baseline holds it (§10.11), the tenant's allowance admits it, `report_shared` would, nothing does (an item several entries name takes the least admitted). `refusals` is what a run by this role would refuse. When the pre-check refuses, compose is not run: `ok` is false, `host_paths` and `refusals` hold the pre-check's verdicts, and `baseline` is `none` unless a record was read | SH P | in (0) | `validate_compose` and `validate_compose_in` (`crates/hlctrl-core/src/files/validate.rs`), via `write_validated` (`crates/hlctrl-mcp/src/main.rs`) | `$DOCKER compose -p <p> --project-directory . -f <file>… config --profiles`, then `… --profile <each> config --format json`, cwd `<fd:dir>` (§6.5); with no record, the seed's `docker ps -a` and `docker inspect` (§10.11). With a candidate (`candidate.file` must be one of the project's files, else `schema`), the project files are copied into a fresh directory `/run/hlctrl-priv/compose-<16 hex>` (mode 0700; the parent must be owned by the helper's uid with no group or other bits), named `<index>-<file name>`, with `candidate.file`'s content replaced; each `-f` is then `<fd:copy dir>/<index>-<file name>`, and the cwd (so `--project-directory`) is still the real directory. The copy directory is removed when the op ends. An `include` or `extends.file` path relative to a compose file resolves against the copy directory and fails validation | Reports and never refuses. **The rendered config is never returned**, because interpolation can expand secrets: only services, host paths and the error text (bounded) leave the helper |
| `compose.run` | `project`; `verb: up\|rebuild\|start\|stop\|restart\|down\|rm\|rmi\|pull\|{kill: Signal}`, `Signal` one of `KILL`, `TERM`, `HUP`, `INT`, `USR1`, `USR2`, `STOP`, `CONT`; `services?: [ServiceName]` (1..=64; refused for `down` and `rmi`, required for `kill`) | streams 1/2; final `{exit_code}` | EX P (session or own) | out (1, 2) | `run_compose_streaming` (`crates/hlctrl-compose/src/dispatch.rs`), via `Scheduler::run` (`crates/hlctrl-compose/src/scheduler.rs`), `homelab_compose`, `homelab_compose_remove` and `run_compose` (`crates/hlctrl-mcp/src/main.rs`) and `run_compose_cmd` (`crates/hlctrl-cli/src/main.rs`) | `$DOCKER compose --progress json -p <p> --project-directory . -f <file>… [--profile <profile>…] <verb words> [--no-deps] [-- <svc>…]`, cwd `<fd:dir>` (§6.5). Verb words as `ComposeVerb::words` (`crates/hlctrl-priv/src/proto/docker_ops.rs`): `up -d`, `up -d --build`, `start`, `stop`, `restart`, `down`, `rm -f`, `down --rmi all`, `pull`, `kill -s SIG<signal>` (one static fragment per signal; no `--remove-orphans`, nothing removed). `--profile` with `services`, for the profiles they are gated by, and for `rmi`, every declared one (§10.1 "Services"); `--no-deps` only for `restart` with `services` | The pre-check (§10.2 step 1) runs for every verb, and the full bind check and the capability check (§10.10) for `up`, `rebuild`, `start` and `restart`; a refusal is `bind_denied`, a config compose refuses is `validation_failed`. Services are resolved per §10.1. The final `{exit_code}` is compose's (or 128 + signal); a non-zero exit is not an error. The self-target check stays on the controller (`run_compose`, `crates/hlctrl-mcp/src/main.rs`): a tenant is refused (`self_target`), an admin is asked once (approval trigger `self_target`) |
| `compose.build` | `project`; `services?: [ServiceName]` (1..=64); `no_cache?: bool`; `pull?: bool` | streams 1/2; final `{exit_code}` | EX P (session or own) | out (1, 2) | `run_compose_streaming` (`crates/hlctrl-compose/src/dispatch.rs`), before `compose.run`, for a `rebuild` with `no_cache` or `pull`; both calls are made in one `lock.session` holding EX on the project (waiting 30 s, `locked` when busy), keyed on the top-level directory `compose.locate` names, so the ops reuse the held key | `$DOCKER compose --progress json -p <p> --project-directory . -f <file>… [--profile <profile>…] build [--no-cache] [--pull] [--with-dependencies -- <svc>…]`, cwd `<fd:dir>` (§6.5); `--with-dependencies` and the services only when services are named (needs Docker Compose 2.24.0 or newer) | The same pre-check, service resolution, bind check and capability check as `compose.run` `up`/`rebuild`; a refusal is `bind_denied`, a config compose refuses is `validation_failed`. The final `{exit_code}` is compose's; a non-zero exit is not an error. Killed after 2 hours or 64 MiB of output (`limit_exceeded`) |
| `compose.oneshot` | `project`; `service: ServiceName`; `argv` (1..=64 `ExecArg`); `user?`; `workdir?`; `timeout_secs?`; `max_output_bytes?` | streams 1/2; final `{exit_code, timed_out?, truncated?, redactions?, container_left?}` | EX P (own) | out (1, 2) | `compose_oneshot` (`crates/hlctrl-core/src/node_ops.rs`), via `homelab_compose_run` (`crates/hlctrl-mcp/src/main.rs`) and `hlctrl compose-run` (`crates/hlctrl-cli/src/node_cmds.rs`) | §10.5.1 | The pre-check, service resolution, bind check and capability check of `compose.run` `up`, then, for a tenant without `exec_privileged`, the privileged judgement of the rendered service; a refusal is `bind_denied`, `validation_failed` or `denied`, and nothing runs. Bounded and scrubbed as `docker.exec`; a killed run's container removed by name. The self-target check stays on the controller, as for `compose.run`. Its detached form, which leaves its container behind, is `compose.job_start` (§10.5.2) |
| `compose.job_start` | `project`; `service: ServiceName`; `argv` (1..=64 `ExecArg`); `user?`; `workdir?` | `{job_id, container, project, service}` | EX P (own) | - | none yet | §10.5.2 | `compose.oneshot`'s detached form: the same pre-check, service resolution, bind check and capability check of `compose.run` `up`, and the same privileged judgement of the rendered service for a tenant without `exec_privileged` (an admin is judged by the floor only); a refusal is `bind_denied`, `validation_failed`, `denied` or `not_found`, and nothing runs. Before the run, under the same EX lock: at most 16 job containers per project (`conflict`, reason `too_many_jobs`), counted as the project's one-offs whose name is `<project>-<service>-job-<16 hex>`. The run is `docker compose run -d` (no `--rm`: the container stays for `docker.logs`, `docker.container_detail` and `docker.container_remove` kind `job`), so nothing is streamed and the job outlives the call; compose's own failure is `command_failed` with its scrubbed stderr, and a run that left no container of the name the helper gave is `internal` (`job_not_found`). A tenant only for its own projects (`tenant_scope`) |
| `compose.baseline` | `project` | `{exists, origin: admin_run\|seed, updated?, project_items: [Item], services: {<svc>: {definition_digest?, built, items: [{item: Item, elevated}]}}}`. With no record, `exists` is false and the view is a seed preview of the running containers (origin `seed`, no `updated`, no elevated item) | SH P | - | `compose_baseline::baseline` (`crates/hlctrl-core/src/compose_baseline.rs`), via `homelab_compose_baseline` (`crates/hlctrl-mcp/src/main.rs`) and `hlctrl compose-baseline` (`crates/hlctrl-cli/src/node_cmds.rs`) | `docker ps -a` and `docker inspect --type container --format BASELINE_FORMAT -- <id>` per container of the project, for a preview only | Read (§10.11). A tenant only for one of its projects (`tenant_scope`); an unreadable record is `conflict` (`baseline_unreadable`) for either role |
| `compose.baseline_add` | `project`; `items: [{service?: ServiceName, item: Item}]` (1..=256); `dry_run?` | `{created, added, changes: [BaselineChange]}`: `created` when no readable record existed (one was seeded, then the items added), `added` the items the record did not already admit | EX P (own) | - | `compose_baseline::add` (`crates/hlctrl-core/src/compose_baseline.rs`), through `PrivClient::compose_baseline_add`, from the server's approval flow once the owner approved items (or trusted automation's would-be ask was audited `approved_upstream`), and as `homelab_compose_baseline_add` and `hlctrl compose-baseline-add` (`compose_baseline::add_item`) | `$DOCKER compose … config --profiles` and the render with every profile; with no record, the seed's `docker ps -a` and `docker inspect` | Write (§10.11). Admin only (the server sends it with the admin role): a tenant is `denied` (`admin_only`) before anything is read. Items are checked first (`schema`); a service the render does not define is `not_found`; a project that does not render is `validation_failed`. Union by coverage, origin `admin_run`; an elevated item pins its service by the render's definition digest |
| `compose.baseline_set` | `project`; `service: ServiceName`; `dry_run?` | `{created, changes: [BaselineChange]}` | EX P (own) | - | `compose_baseline::set` (`crates/hlctrl-core/src/compose_baseline.rs`), via `homelab_compose_baseline_set` (`crates/hlctrl-mcp/src/baseline_change.rs`) and `hlctrl compose-baseline-set` (`crates/hlctrl-cli/src/node_cmds.rs`) | the pre-check and full check of `compose.run` `up` (`compose config --profiles`, the render with every profile); with no record, the seed's `docker ps -a` and `docker inspect` | Write (§10.11). Admin only: a tenant is `denied` (`admin_only`) before anything is read. The service's entry becomes the render's items for it; a service the project does not define is `not_found`, a project that does not render `validation_failed`, a refused render `bind_denied`. Origin `admin_run`; nothing is written when the record already is as asked or with `dry_run` |
| `compose.baseline_forget` | `project`; `role`; `dir?: LockName` | `{removed: bool}` | EX `project(d)` (`d` = `dir`, else the project's name) | - | `compose_baseline::forget` (`crates/hlctrl-core/src/compose_baseline.rs`), through `PrivClient::compose_baseline_forget`, from the last step of an operator's `project.teardown` (`dir` = the directory's lock unit) and from `homelab_compose_baseline_remove` / `hlctrl compose-baseline-remove` without an item for a project that is gone (no `dir`) | none | Write (§10.11). Admin only: a tenant is `denied` (`admin_only`) before anything is done; never grantable. Deletes the record file whatever it holds; no record is `removed: false`. Without `dir` the project must be absent from the enumeration (`conflict`, reason `project_exists`) |
| `compose.baseline_remove` | `project`; `service?: ServiceName`; `item: Item`; `dry_run?` | `{created: false, changes: [BaselineChange]}` | EX P (own) | - | `compose_baseline::remove` (`crates/hlctrl-core/src/compose_baseline.rs`), via `homelab_compose_baseline_remove` and `hlctrl compose-baseline-remove` | none (no render, no seed) | Write (§10.11). Admin only: a tenant is `denied` (`admin_only`) before anything is read. The item is checked first (`schema`); no readable record, no such service entry or no such item is `not_found`. Origin `admin_run`; `dry_run` writes nothing |
| `compose.drift` | `project: ProjectName`; `role` | `{containers: [{service, container, status: current\|stale\|orphan_service}], not_created: [service]}` | SH P | - | `PrivClient::compose_drift` (same file); no tool | `compose … config --profiles`; `compose … [--profile <p>…] config --hash *`, with the project's own files; `$DOCKER ps -a --filter label=com.docker.compose.project=<project> --no-trunc --format <CONFIG_HASH_FORMAT>` | Read; pulls and runs nothing. Every profile is enabled, so a profiled service's container is the project's. A container (one-offs aside) is `current` when its `com.docker.compose.config-hash` is its service's in the render, whatever image reference it was created from; `stale` otherwise; `orphan_service` when the render has no such service. A rendered service with no container is in `not_created` (a fact, not a fault: a profile, a service never started). A tenant only for its own projects, and its render is judged first as `compose.ps` judges it; compose's refusal is `validation_failed`, scrubbed with the project's set |
| `compose.ps` | `project` | `[{name, service, state, image}]` | - | - | `check_project_with` (`crates/hlctrl-compose/src/checker.rs`), via `homelab_check` and `hlctrl compose check` (`check_report`, `crates/hlctrl-cli/src/main.rs`) | `$DOCKER compose -p <p> --project-directory . -f <file>… ps -a --format json`, cwd `<fd:dir>` (§6.5) | Read. The pre-check (§10.2 step 1) runs first. Both output shapes compose emits are read: one JSON array or one object per line |
| `compose.networks` | `project` | `{ok, error?, networks: [{key, name, external, rendered: NetworkSpec, live?: {spec: NetworkSpec, project?}}], redactions?}`; `NetworkSpec` is `{driver?, internal?, attachable?, enable_ipv6?, options, ipam_driver?, ipam: [{subnet?, gateway?, ip_range?}], labels}` (compose's own `com.docker.compose.*` labels set apart; a live network's `project` is its `com.docker.compose.project` label) | SH P | - | `hlctrl_core::self_network::project_networks`, via the MCP server's self-network guard (`self_network_gate`, `crates/hlctrl-mcp/src/authz.rs`) | the admin's pre-check (§10.2 step 1), `$DOCKER compose … config --profiles`, `$DOCKER compose … --profile <p>… config --format json`, `$DOCKER network ls`, then `$DOCKER network inspect --format <detail> -- <name>…` of the rendered names docker listed | Read; the admin's only (`denied`, rule `admin_only`, for a tenant). A render compose or the pre-check refuses is `ok: false` with why. Option and label values are scrubbed of the project's secret values (§8.2) |

**Compose's stderr is redacted** (`compose::redact`). compose reads every `env_file` itself,
and its dotenv parser quotes the offending line when it fails, value included. Its stderr
reaches the caller as `compose.config`'s `error`, `validation_failed.data.stderr`,
`command_failed.data.stderr` (`compose.ps`) and stream 2 of `compose.run` and `compose.build`, so every line, on
every channel alike (`compose::redact::line`), is rewritten:

- a **parse error naming a file in a `secrets` directory** — a line with a path that has a
  `secrets` component (any case) and that reads as a dotenv or YAML parse error (the dotenv
  phrases `in variable name`, `unterminated quoted value`, `unexpected character`; `yaml:`;
  `cannot unmarshal`; `failed to read … line N`) — becomes `<secret file parse error in
  <path>: line N>` (or without `: line N`), and nothing else of it is kept. Other lines that
  mention a `secrets` path (BuildKit's `cat: /run/secrets/npmrc: No such file`, `COPY
  secrets/`) are kept;
- an **assignment echoed by a dotenv parse error** has its value masked: the quoted (or
  bare) text after `in variable name`, `in variable name near` or `unterminated quoted
  value`, when it reads `KEY: value`, `KEY=value` or `KEY value` with `KEY` matching
  `[A-Za-z_][A-Za-z0-9_]*`, keeps `KEY` and the separator and becomes `KEY: ***`. Nothing
  else is masked: paths and errno text (`env file /p/app.env not found: stat …: no such file
  or directory`) stay readable.

A truncated captured excerpt also drops its first, partial line (`<truncated>`): whatever
named its file was cut off. Stream 2 is split into lines (`exec::RunOptions::stderr_lines`),
each judged whole; a line longer than 8 KiB is cut there and its rest dropped, so the buffer
stays bounded.

### 11.11 Multi-step sequences

The changelog is controller-local. It is written after the session closes and never touches
a node.

1. **MCP file edit or write** (`write_validated`, `crates/hlctrl-mcp/src/main.rs`, and `write_file`,
   `crates/hlctrl-core/src/files/apply.rs`):
   1. Prepare, outside any lock: `path.resolve`, then `file.read`. For a compose file, also
      `compose.config{candidate}`.
   2. `lock.session{P EX}`.
   3. `zfs.resolve_path` (or `btrfs.subvolume_show`).
   4. `zfs.snapshot` (or `btrfs.snapshot`). Its SH dataset keys sort after the session's
      project key, so the op takes them for its own duration (§9.4); when `zfs.resolve_path`
      returns no dataset, the path is not on ZFS and there is no ZFS snapshot to take.
   5. For a compose file, `compose.config{candidate}` again, inside the session.
   6. `file.write{expect}`.
   7. Close the session, then write the changelog.

   Controller details (`hlctrl_core::files::apply::write_file`):
   - The session waits at most 5 s (`WRITE_LOCK_WAIT_MS`).
   - `compose.config{candidate}` runs only when the target is one of the project's own
     compose files (`compose.locate`'s `files`).
   - A btrfs snapshot is taken only when the project directory itself is a subvolume
     (`btrfs.subvolume_show` answers non-null).
   - Attributes the caller asked for on an existing file are set afterwards with
     `file.attrs`, and only those that differ from the file's current ones; an edit never
     changes ownership through `file.write`.
   - On a redacted file, a `stale_read` reports `actual: "changed"`, never a hash.

2. **Secret set** follows the same pattern (§9.6). `secret.set`'s `stale_read.actual` is used
   only by the controller's one CAS retry and reaches the caller as `"withheld"`.

3. **Remove or rename** uses the edit sequence with `file.remove` or `file.rename` in place of
   the write. A rename onto a name a write validates — one of the project's compose files, a
   compose file name, or an env file name (`.env`, `.env.*`, `*.env`) — is refused by the
   controller before the session (`denied`, `rule: validated_name`): its content would skip
   `compose.config` and the format check. A rename of one of the project's compose files away
   proceeds and is reported (`warnings: [{warning: compose_file_removed, file}]`).

4. **Compose op:** one `compose.run` per target. The op takes `P` itself, and the scheduler's
   concurrency limits are unchanged. Because the lock is taken inside the op, the
   scheduler emits a target's `Started` before it can learn the project is locked; a
   `locked` answer then completes the target as lock-busy. Any other failure before compose
   produced an exit status is the target's lock-failure outcome (MCP
   `lock_acquire_failed`).

5. **Dataset destroy** (`ZfsManager::destroy_dataset`, `crates/hlctrl-core/src/fs/destroy.rs`):
   1. `lock.session` on exactly the keys `zfs.destroy_keys{dataset: root}` returns (P EX for
      the projects on the subtree; D(root) and each descendant EX; ancestors SH).
   2. The preflight, re-run under the lock: `zfs.list{hierarchy, recursive}`,
      `zfs.snapshots{recursive}`, `zfs.holds`, `zfs.destroy{dry_run}`, `proc.mounts`,
      `nfsd.clients{devs}` (the devices of the tree's host mounts; when state was found,
      again with the devices whose every mount is covered, and with each of those alone
      when there are several and state was found on them),
      `proc.mount_holders`. A `proc.mount_holders` answer with `truncated: true` stops the
      destroy: its holder list is incomplete. An overlay it reports stops the destroy.
   3. `zfs.unshare` for each shared, mounted dataset, always.
   4. `nfsd.clients{devs}` on the tree's devices, read after the unshare; this reading, not
      the preflight's, decides whether to unlock. When it finds state:
      `nfsd.unlock_filesystem{dataset: root}` (one call unlocks every mounted dataset of the
      tree), then `nfsd.clients{devs}` (rescan). State still held stops the destroy before
      anything is unmounted. No client is expired.
   5. `zfs.unmount`, children first, then `proc.mounts` and `proc.mount_holders` again;
      a mount of the tree or an overlay still reported stops the destroy.
   6. `zfs.release` for each requested hold.
   7. `zfs.destroy`.
   8. `zfs.list{names}` to verify the dataset is gone: `not_found` is the answer that
      confirms it.
   9. Close the session, then write the changelog.

   The preflight-only tool runs the same reads without a session.

6. **Rollback:** `lock.session{P EX for the projects on D; D EX; ancestors SH}`, then
   `zfs.snapshots{prefix: pre-}` (the later snapshots are every row with a greater
   `createtxg`; a non-`pre-*` one among them makes the rollback impossible), then
   `zfs.rollback{snapshot, destroy_later}`. Stopping and restarting the project's
   containers around it is the caller's decision.

### 11.12 `sanoid.*`

Read and edit the node's `sanoid.conf`, the file named by the policy's `sanoid.config` (§5.2).
The ops need that section (absent: `denied`, rule `sanoid_not_configured`) and a Debian-family
platform (NixOS: `unavailable`, `data.reason = "nixos"`).

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `sanoid.get` | `dataset?: Dataset` | `{sha256, sections: [{name, keys: [{key, value}]}], templates: [{name, keys}], effective?: {dataset, source?: {section, inherited, recursive?}, contributors, template_chain, autosnap?, autoprune?, notes}}` | - | - | `ZfsManager::sanoid_get` (`crates/hlctrl-core/src/fs/sanoid.rs`), via `homelab_sanoid_get` (`crates/hlctrl-mcp/src/main.rs`) and `sanoid get` (`crates/hlctrl-cli/src/node_cmds.rs`) | none | Read. The dataset, when given, is checked as `Read`; the file's parsed content is returned whole whatever the dataset rules say, because the `sanoid` section is the operator's opt-in to exposing it |
| `sanoid.set` | `dataset: Dataset`; `expected_sha256`; `use_template?: [TemplateName]` (1..=8); `autosnap?`, `autoprune?`, `process_children_only?`: bool; `recursive?: yes\|zfs\|no` | `{changed, sha256_before, sha256_after, before, after, kept_keys, warnings?}` | EX `.sanoid` | - | `ZfsManager::sanoid_set` (`SetRequest`), via `homelab_sanoid_set` and `sanoid set` | `$SANOID --configdir /proc/self/fd/N --cache-dir /proc/self/fd/N/cache --run-dir /proc/self/fd/N/run --readonly`, over a private scratch directory | See below |
| `sanoid.remove` | `dataset: Dataset`; `expected_sha256` | as `sanoid.set` | EX `.sanoid` | - | `ZfsManager::sanoid_remove`, via `homelab_sanoid_remove` and `sanoid remove` | as `sanoid.set` | See below |

- **Closed key set.** A section is edited through these keys only: `use_template`, `autosnap`,
  `autoprune`, `recursive`, `process_children_only`. `sanoid.set` makes the section hold
  exactly the given ones: a managed key left out is removed; every other key of the section is
  kept in place (`kept_keys` names them); at least one key is required. Booleans are written
  `yes`/`no`; `use_template` is the names joined by `,`, each an existing `[template_NAME]`
  (`schema`, field `use_template`, otherwise). The dataset is the section's name, so a
  component with a space at its start or end (which the file's reader would trim) and a name
  starting `template_` (which sanoid reads as a template) are `schema`, field `dataset`.
- **Refusals before anything is written** (`conflict`): `reason = "zfs_recursion"` for a
  dataset under a section with `recursive = zfs` (sanoid turns `autosnap` off for such a section
and still prunes by it) and for
  `recursive = zfs` on a dataset that has descendant sections; `reason = "sanoid_conf"` for a
  target section that appears twice, has a `path` key (sanoid then names the dataset by it),
  or uses a continuation line or a `<<` block. The dataset is checked as `Mutate`
  (`allow_datasets` minus `block_datasets`).
- **Compare-and-swap.** Under the lock the file is read and its sha256 compared with
  `expected_sha256`: `stale_read` with `expected` and `actual` on a difference. It is read
  again after sanoid's check, immediately before the rename, with the same rule; a writer that
  does not take the lock can still slip in after that comparison, which is why the file is
  replaced by a rename of a complete, synced file and not edited in place.
- **Parsing.** The file is split with `split_inclusive('\n')`, which keeps every terminator;
  one line ending is removed from a segment by `line::strip_line_ending`, and nothing else is
  stripped from a stream. The `.trim()` calls are on **values**: an INI grammar line's padding
  around `[`, `]` and `=` (which the parser sanoid uses, Config::IniFiles, ignores), a key and
  a value. An edit splices byte ranges, so every byte outside the edited section is the
  original's, CRLF files stay CRLF, and the section's text in the result (`before`, `after`)
  is the file's own. A section runs from its header to the next header, less the trailing
  blank and comment lines of that range, which are the next section's preamble.
- **Validation by sanoid.** sanoid has no check-only option (no `--configcheck`):
  it reads and validates its whole configuration (`init`) on every run and dies on a key it does
  not know or a file it cannot parse. The check runs it with `--readonly` and no action flag, so
  `init` is all it does: no snapshot is listed (the `zfs get` over every snapshot that
  `--take-snapshots` needs, which on a node with many snapshots outlasts the child timeout), none
  is taken and no `pre_snapshot_script` or `post_snapshot_script` runs. `--readonly` is the
  fourth option, which keeps sanoid out of its `--cron --verbose` default (taken when fewer than
  four options are set, counting the three directory defaults); `init` still lists the child
  datasets of a `recursive` section (`zfs list -t filesystem,volume -r`), which reads no snapshot. The candidate and a
  copy of the real `sanoid.defaults.conf` are written to a fresh mode-0700 directory under
  `/run/hlctrl-priv`, which is also sanoid's `--cache-dir` and `--run-dir`, so the node's
  `/var/cache/sanoid` and `/var/run/sanoid` are untouched; the directory and everything sanoid
  put in it are removed afterwards. Before it, `sanoid --version` is run and a sanoid older
  than 2.1.0 (which has no `--cache-dir`/`--run-dir`) or one whose version cannot be read is
  `unavailable` (`reason = "sanoid_too_old"` or `"sanoid_version_unknown"`, `minimum = "2.1.0"`);
  scratch directories an earlier, killed helper left behind are swept first (still under the lock). A non-zero
  exit is `command_failed` with `data.reason = "sanoid_check"`, the argv, `exit_code` and
  sanoid's stderr excerpt in `data.stderr`, and the file is not touched. Without `sanoid`
  (§6.5) the op is `unavailable`, so a mutation fails closed.
- **Replacement.** A new file is created beside `sanoid.conf` (`O_CREAT|O_EXCL|O_NOFOLLOW`,
  `.sanoid.conf.hlctrl-<hex>.tmp`), written, given the original's uid, gid and mode, synced,
  renamed over `sanoid.conf`, and the directory synced; a failure removes the temp file. ACLs
  and extended attributes are not copied. No backup is written: `before` and `after` are
  returned so the controller can log them. A failed sync of the directory after the rename
  does not undo the replacement: the call succeeds with a `warnings` entry. A request that leaves
  the file as it is writes
  nothing and does not run sanoid (`changed: false`).
- **Effective policy.** `sanoid.get`'s `effective` replays sanoid's configuration pass over the
  file's sections in file order for the keys `autosnap` and `autoprune`: the defaults file's
  `[template_default]`, the file's own `[template_default]`, the section's `use_template`
  templates in order (their `template` and `recursive` keys ignored), then the section's own
  keys other than `template`, `recursive` and `skip_children`; toggles are normalised the way
  sanoid normalises them; a section with `recursive` true hands every descendant its values,
  and one with `recursive = zfs` all but `autosnap`, which becomes false, and marks the
  subtree as a zfs recursion, in which any later `autosnap` is forced false. Because sanoid
  walks the sections in order, a recursive ancestor after a descendant's section overwrites
  it. `skip_children` is not modelled; a `notes` entry says so. A dataset whose own section has
  `process_children_only` true is skipped by sanoid for both snapshots and pruning (the key is not
  passed to descendants), so `autosnap` and `autoprune` are reported false with a note. A
  `sanoid.defaults.conf` that fails its ownership/mode check does not fail the call: a note names
  the refusal. The controller resolves the dataset of `sanoid.set` against the node's ZFS listing
  before the call; `sanoid.remove` also accepts the name of an existing section of a dataset the
  node no longer lists.

### 11.13 `host.*`

Reads of the node's own configuration, outside every policy root. The places are compiled in;
a request names which, never a path.

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `host.ref_scan` | `needles: [{path: AbsPath} \| {ipv4: "a.b.c.d[/n]"}]` (1 to 16, no duplicate; a path of at least two components); `scopes: [systemd_units \| unit_exec_targets \| systemd_network \| cron \| local_bin \| sanoid \| ssh_authorized_keys]` (no duplicate); `role` | `{matches: [{scope, path, line, text, needles: [index], managed?: nix}], truncated, skipped: [{scope, path, why}], skipped_truncated, symlinks_outside, files_read, redactions, scrub_incomplete}` | - | - | `PrivClient::host_ref_scan` (`crates/hlctrl-core/src/priv_client.rs`); no tool | native: `openat2` beneath the host's `/`, `getdents64`, `readlinkat` | Read. The admin's: a tenant is `denied` (`admin_only`). Places: `systemd_units` `/etc/systemd/system` and `/usr/local/lib/systemd/system` (three levels: units, drop-ins, `.wants`); `unit_exec_targets` the absolute first word of each `Exec*=` and `EnvironmentFile=` line of those units (systemd's `-@:+!` prefixes removed; at most 500; read once, no recursion); `systemd_network` `/etc/systemd/network` (two levels); `cron` `/etc/crontab`, `/etc/cron.d`, `/var/spool/cron/crontabs`; `local_bin` `/usr/local/bin`, `/usr/local/sbin` (one level); `sanoid` the policy's `sanoid.conf` (`skipped`, `no_sanoid`, without a `sanoid` section); `ssh_authorized_keys` `/etc/ssh/authorized_keys.d`. No symlink on the way to a place is followed. Inside one, a symlink is followed once, only when its target lies beneath the same place or in `/nix/store` (a match there is `managed: nix`); one elsewhere (an enablement link into `/lib`) is counted in `symlinks_outside`. A file the floor or the path policy keeps from an admin's read (the helper's own files and credentials among them) is skipped (`refused`) unread. Regular files only, at most 256 KiB each (`too_large`), 2000 files and 16 MiB a call (`budget`); a file holding a NUL is `binary`. Matching is a literal byte search, never a pattern: a path matches where the byte after it is `/`, a quote, whitespace, `:` or the line's end and the byte before it does not continue a path (`/a/media` does not match `/a/media-tools`); an address where no digit or `.` surrounds it. Only matched lines leave: cut at 256 bytes and scrubbed with the node-wide set (§8.2); at most 500 matches, 200 skipped entries |

### 11.14 `system.*`

Live use of the node's CPU, memory and GPUs. The helper reads fixed paths under `/proc` and
`/sys`; no value of the request reaches a path or an argv.

| op | params | result | locks | stream | ctrl caller | argv | safety |
|---|---|---|---|---|---|---|---|
| `system.stats` | `window_seconds: 1..=30`; `top: 0..=50`; `role` | `{window_ms, samples, cpu, memory, gpus, processes?: {by_memory, by_gpu_memory}, processes_withheld, unavailable: [{what, reason}]}` (`proto::system_ops`; fields under `homelab_node_stats` in `docs/TOOLS.md`) | - | - | `homelab_node_stats` and `hlctrl node-stats` | native reads of `/proc` and `/sys`; on a node with an NVIDIA GPU `$NVIDIA_SMI --query-gpu=pci.bus_id,name,memory.total,memory.used,utilization.gpu,utilization.memory,power.draw,temperature.gpu,clocks.sm,clocks.mem --format=csv,noheader,nounits` and, for an admin's process list, `$NVIDIA_SMI --query-compute-apps=gpu_bus_id,pid,used_gpu_memory --format=csv,noheader,nounits`; for the process list's container names `$DOCKER ps --no-trunc --format <PS_FORMAT>` | Read. The process list is the admin's: a tenant's answer has `processes: null` and `processes_withheld: true`, and no process is looked at. Command lines are never read. `/proc` and sysfs are sampled every 250 ms and `nvidia-smi` about once a second, each run limited to 10 s. Only an unreadable or unparsable `/proc/stat` or `/proc/meminfo` fails the call; any other source that cannot be read gives `null` figures and a row in `unavailable` |

### 11.15 `kube.*`

The k3s that runs on the node, beside Docker or alone. Every op carries a `role` of its own
type (`KubeRole`): `admin`, or `tenant` with its `namespaces` and `exec_privileged`. What a
tenant names outside them is `denied` (`tenant_scope`) and what a listing holds of others is
left out. The ops need the policy's `kubernetes` section (absent: `unavailable`, `feature`
`kubernetes`) and a credential below.

The reads take no lock and change nothing:

| op | params | result | ctrl caller | API paths |
|---|---|---|---|---|
| `kube.list` | `role` | `{workloads: [{namespace, kind, name, desired, ready, host_paths?}], pods: [{namespace, name, workload?, phase, status, ready, created_at, containers, host_paths?}], truncated?}` | `hlctrl_core::kube`, for `homelab_which`, `homelab_status` and the target of the two below | the pods, Deployments, StatefulSets and DaemonSets of every namespace, one page each |
| `kube.pod` | `namespace`; `pod`; `role` | `{pod, service_account, restart_policy, host_network, pod_ip, conditions, containers, volumes, events, events_error?, redactions?, scrub_incomplete?}` | `homelab_inspect` and `hlctrl inspect` | the pod, and its events |
| `kube.logs` | `namespace`; `pod`; `container`; `tail`; `since_seconds?`; `previous?`; `role` | as `docker.logs`, streamed | `homelab_logs` and `hlctrl logs` | the pod, then its log |
| `kube.stats` | `role` | `{containers: [{namespace, pod, container, cpu_millicores?, memory_bytes?}]}` | `homelab_node_stats` and `hlctrl node-stats` | the pod metrics |

The rest act with the deploy credential:

| op | params | result | what it does |
|---|---|---|---|
| `kube.diff` | `role`; `app`; `prune?` | `KubePlan` | Renders the application, judges it, and asks the API for a dry run of the apply. Changes nothing. |
| `kube.apply` | as `kube.diff`, and `expected_digest?` | `{plan, pruned?}` | The same again; `conflict` (`changed`) when the digest is another; then the server-side apply, and the deletion of orphans with `prune`. |
| `kube.remove` | `role`; `app`; `dry_run?`; `expected_digest?` | `{digest, namespaces, objects, claims?, kept?, unmanaged?}` | Deletes the rendered and the recorded objects, never a PersistentVolumeClaim; `claims` go with a StatefulSet that says so. |
| `kube.scale` | `role`; `namespace`; `kind`; `name`; `uid`; `action`; `delete_claims?` | `{changed, replicas?}` | Reads the workload and puts it back with the restart annotation or other replicas, at the `resourceVersion` it read. `conflict` (`deletes_claims`, `claims`) when claims would go and `delete_claims` is not set. |
| `kube.exec` | `role`; `namespace`; `pod`; `uid`; `container`; `argv`; `stdin?`; `timeout_secs?`; `max_output_bytes?` | as `docker.exec`, streamed | `kubectl exec` with a static argv and the command after `--`. |
| `kube.create` | `role`; `app`; `namespace`; `manifests` | `{dir, kustomization}` | A new directory beneath `kubernetes.manifests` with the text given as `app.yaml` and a kustomization the helper writes. `conflict` (`exists`), or for a tenant `denied` (`tenant_scope`), when it is there. |
| `kube.copy_in` | `role`; `namespace`; `pod`; `uid`; `container`; `file` (`path`, `size`, `sha256`, `mode?`, `uid?`, `gid?`, `overwrite?`), streamed | as `docker.copy_in` | `tar` in the container, through `kubectl exec` with a static argv: a probe of the path, the one-entry archive, the read-back. `conflict` (`no_tar`) without one. |
| `kube.image` | `image` | as `docker.image_inspect` | `crictl inspecti`: what the tag names in k3s's store. |
| `kube.pull` | `role`; `namespace`; `kind`; `name`; `uid` | `{images: [{image, before?, id, changed}]}` | `crictl pull` of each image of the live workload's template. |
| `kube.image_load` | as `kube.pull`, and `project`; `project_role` | as `kube.pull`, and `left?` | For each such image that docker labels as built by `project`: `docker image save` to one file in the record directory, `ctr images import`, and the file deleted. The tags are judged under the lock, and docker must have the same image under the tag after the save (else `conflict`, `changed`). A tenant is `denied` a tag outside `localhost/<project>/` (`kube:image_name`), one that a pod, workload or CronJob outside its namespaces names (`kube:image_shared`), and without `exec_privileged` one that runs where a command would reach out (`kube:image_privileged`). |
| `kube.job_start`, `kube.job_list`, `kube.job_remove` | the workload and `argv`; none; the job | `KubeJob`, or a list | A Job labelled `hlctrl.io/job` whose pod is the workload's template, narrowed to one container. At most `KUBE_JOBS_MAX` in a namespace; only such a job is listed or removed. |
| `kube.secret_list` | `role`; `app` | `{dir, namespace?, entries}` | What the application's `secrets/` holds, as `secret.list` says it. |
| `kube.secret_set` | `role`; `to` (`app`, `name`, `key?`); `value` (streamed) | as `secret.generate` | Writes a secret, whole or one env key. |
| `kube.secret_generate` | `role`; `to`; `bytes?`; `alphabet?`; `replace?` | as `secret.generate` | The same, with a value drawn on the node. |
| `kube.secret_copy` | `role`; `from` (`app` or `project`, each a slot); `to`; `replace?` | as `secret.copy` | The same, with the value of another secret. `project` is the admin's alone. |
| `kube.secret_delete` | `role`; `app`; `name`; `key?` | as `secret.delete` | Removes a secret, or one env key. |

The last five need no credential and ask the API nothing. An application is a tenant's when its
kustomization names one of the tenant's namespaces as its `namespace` and its record holds
nothing outside them. An env file is read and written in kustomize's form (`EnvForm::Literal`),
and they hold the k3s lock.

- **Render.** `kube::render` copies the application's directory, without following a link, to a
  private directory and runs `kubectl kustomize` there, in a network namespace with no
  interface: a remote or outside resource, a directory whose path kustomize could take for a
  repository, a plugin, a helm chart and every kustomization field the helper does not
  know are refused before it runs. What is wrong with an application is told to a tenant only
  when its kustomization names one of the tenant's namespaces as its `namespace`, or what was
  applied of it lies in them; else it is `tenant_scope`.
- **Kinds.** `kube::kinds::MANAGED`. Any other object is reported as `unmanaged` and never
  applied: a namespace, role or binding would let the helper widen its own reach.
- **Judging** (`kube::judge`). Each pod spec gives items, in the baseline's vocabulary: host
  paths, capabilities, devices, privileged, host namespaces, a service account (the
  namespace's own too, when a role binding gives it rights), and any field the helper does not
  know. So do a claim, or a StatefulSet's claim template, that picks its volume or class, each
  port of a Service that is exposed, and a claim retention policy of `Delete`. An item that the live object has is not new. New ones are reported
  to an admin, and refused to a tenant with the item's rule (`kube:...`). A tenant may also not
  change the pods of a workload that runs with a root-equivalent item, nor a ConfigMap or
  Secret such a pod reads (`kube:read_by_privileged`), nor delete a NetworkPolicy or lose a
  claim (`kube:claim_deletion`). `HOST_PATH_FLOOR` (rule `floor:host_path`) binds every caller,
  and so does `floor:host_path_link`: a host path through a symlink that others than root can
  change is refused on apply, restart, start and job start.
  The kubelet looks a host path up again whenever it starts a container, one of a pod that is
  there already included, and nothing judges it then. So whoever has a command in a pod with a
  writable host path above one that any pod mounts could put a link there and choose what is
  mounted. Such a pod reaches out: a tenant without `exec_privileged` has no exec, copy-in or
  job in it, and no tenant may change what it runs (`kube:writable_contains_mount`, compose's
  rule). The host path of a PersistentVolume is not looked at, and the software of a pod the
  admin made so is trusted with it: mount sibling directories.
  `packaging/k3s/hlctrl-host-paths.yaml` makes the cluster refuse the same list from anyone,
  and a test holds the two equal.
- **Record.** `/var/lib/hlctrl-priv/kube/<app>.json` names what the applies of an application
  made, written before each apply. It is how an orphan is known; an object another
  application's record claims is not this one's to delete, nor is one whose `managedFields`
  do not name the helper's apply. A deletion names the uid that was looked at.
- **Digest.** Of the rendered objects, what runs in their place (without its status), the new
  items and what would be deleted, keyed with a key of the node's own in the record directory,
  so that it is no oracle for a Secret.
- **Lock.** Diff, apply and remove hold one node-wide k3s lock: an application is no dataset, and two
  can share a namespace. Scale relies on the API's `resourceVersion`.
- **Exec.** The pod's uid is checked and then the pod named, since kubectl takes no uid: a pod
  replaced between the two by one of the same name is the one reached. Stopping the client
  does not stop the command in the container.
- **Argv of a read.** `$K3S kubectl --kubeconfig /proc/self/fd/N --request-timeout=0 get --raw <path>`
  and nothing else. `get --raw` sends one GET: no discovery, no cache, no verb a request could
  choose. `<path>` is a `kube::ApiPath`, whose only free parts are the namespace, pod and
  container (validated newtypes none of whose characters means anything in a URL), two
  numbers and `previous`.
- **Credential.** `/root/.config/hlctrl/k3s-read.kubeconfig`, compiled in: owned by root, no
  group or other permission; a symlink to such a file is accepted. It is the kubeconfig of the
  service account `hlctrl-read` (`packaging/k3s/hlctrl-read.yaml`), whose role may `get` and
  `list` pods, pod logs, events, workloads, jobs, role bindings and pod metrics. It may read **no Secret and no
  ConfigMap** and may change nothing. Its token lasts two hours and is renewed by
  `hlctrl-k3s-kubeconfig.timer`, which replaces the file. Without it the ops are `unavailable`; the helper never
  falls back to k3s's own cluster-admin kubeconfig. `/root/.config/hlctrl/k3s-deploy.kubeconfig`
  is the same for the account `hlctrl-deploy` (`packaging/k3s/hlctrl-deploy.yaml`), whose role
  counts only in the namespaces where `packaging/k3s/allow-namespace.sh` bound it. It may not
  `get` a Secret, but the API answers a write with the whole object, so whoever holds the
  credential can see the Secrets of those namespaces. The helper uses that, as a dry run that
  writes nothing, to compare a Secret with its manifest, and returns no value. Each file is one of the helper's own: no op
  reads, writes or lists it for any role (`ops::integrity`).
- **Errors.** The API's `NotFound` is `not_found`; its refusal (`Forbidden`, an expired or
  revoked token) and an API that does not answer are `unavailable`, carrying what kubectl
  printed (`kube::api_error`).
- **Scrub.** §8.2. Because the credential cannot read a Secret, a value that is only in the
  cluster (made by hand, or by a controller) is unknown to the helper and is not scrubbed from
  a log. The result says `scrub_incomplete` when the pod takes a value (environment, `secret` or
  `projected` volume) from a Secret that no scanned file produces: one is accounted for only when a
  kustomization in the manifests directory, or in a directory in it, generates it from its own
  `secrets/` and nothing else (`kube::generated`). A file changed since the last apply is
  scrubbed by its new value. An env value that a manifest takes from a Secret or ConfigMap is reported as the
  reference (`env_refs`), never as a value. A literal env value whose name a file under a
  `secrets/` tree assigns is withheld.

## 12. Controller integration

### 12.1 Crate layout

- **`crates/hlctrl-priv`** is a workspace member with `publish = false`, a lib and a bin.
  - Default features off: the lib holds `proto` (the JSON-RPC types, the op enum with a typed
    params and result struct per op, `HelperError` and its kinds, stream framing), and the
    dependency-light primitives both sides need.
  - Feature `server` (on for the bin): the server loop, policy, resolver, ops.

- **Shared primitives** live in the lib so that each has exactly one definition:
  - `line`, `DatasetName` and the other `fs::path` newtypes;
  - the guard pattern grammar;
  - the env-file parser (§8.1).

  `hlctrl-core` re-exports each one at its path (`hlctrl_core::line`,
  `hlctrl_core::fs::path`, …), so `use` paths and the AGENTS.md rule
  (`hlctrl_core::line`) hold.

- **`hlctrl-core`** depends on `hlctrl-priv` with `default-features = false`. `hlctrl-priv`
  never depends on `hlctrl-core`.

- **Images.** The Dockerfiles' explicit `COPY` lists include `crates/hlctrl-priv`.

### 12.2 The client: `hlctrl_core::priv_client`

- `PrivClient::for_node(pool, node) -> PrivClient`: reuses the pooled `openssh::Session`;
  each connection is a relay channel on it (§3.2).
- `call<O: Op>(&self, params) -> Result<O::Result, HlError>`: one connection per call.
- `call_streaming<O>(…)`: the same, with an input `AsyncRead` and/or an output sink.
- `session(keys, wait, holder) -> Session`. `Session::call…` reuses the connection, and drop
  closes it.
- **The role.** Every helper request that takes one (§4.7) is built with a wire `Role` from
  `hlctrl_core::caller::CallerRole` (`role_for` the call's projects, `role_for_label` for a
  container's compose project label, `role_outside_projects`), which each edge supplies and
  nothing defaults: the CLI passes `Admin`, `hlctrl-mcp` the role of the authorized
  principal (`role::caller_for`).
- The SSH user comes from `HL_SSH_USER`, whose default is `hlctrl`
  (`Config::deploy_user`, `crates/hlctrl-core/src/config.rs`).
- The ctrl surface has no other route to a node: no ctrl code path calls `run_remote*`.
- **The route.** Callers keep taking a runner (`&dyn SshRunner` / `Arc<dyn SshRunner>`) plus
  host and user, and reach the helper through `SshRunner::priv_client(host, user)`.
  `OpenSshRunner` answers with `PrivClient::for_node` over its pool; the trait's default is
  a client whose every call fails with `helper_unavailable`.
- **The node policy.** `PrivClient::policy()` calls `meta.policy_get` once per pooled session
  and caches the result beside the `hello` cache (a reconnected session fetches it anew). The
  result is re-validated with the helper's own `Policy::from_file`; a policy that fails is
  `HlError::NodePolicy { node, source: PolicyError }` (MCP code `node_policy`).
  `hlctrl_core::node_policy::NodePolicy` carries the controller's `PathGuard` (built from
  `fs`, redact rules included) and maps an absolute path to its `PathRef`: the root it lies
  strictly beneath, component-wise, and the rest as `rel`. A path that is a root itself or
  lies under none is `denied` on the controller, before any call.
- **Errors in the fs layer.** A failed helper call in the fs layer is
  `FsError::Helper { label, context, source: Box<HlError> }` (`FsError::zfs_call`,
  `FsError::btrfs_call`). `From<FsError> for HlError` returns the cause's own variant with
  the context prefixed to its message (`hlctrl_core::error::with_context`): an `unreachable`
  cause stays `unreachable`, a helper error keeps its kind and data.
- **Tests.** `hlctrl_core::priv_client::testing` (feature `test-support`, enabled by the
  other crates' dev-dependencies) runs the real server loop in-process: `FakeHelper` is an
  `SshRunner` whose `run_remote*` panic, answering ops with canned typed handlers and
  recording their params and sessions; `RuntimeFixture` serves the real ops over roots in a
  tempdir.

**Modules that use the client:**

| Area | Files |
|---|---|
| File tools | `crates/hlctrl-core/src/files/{read,apply,list,secrets,target,validate,snapshot,remove,attrs,edit}.rs`, `crates/hlctrl-core/src/compose_read.rs` |
| Discovery, logs | `crates/hlctrl-core/src/discovery.rs`, `crates/hlctrl-core/src/logs.rs` |
| Storage report, destroy | `crates/hlctrl-core/src/fs/{report,resolve,destroy,holders,nfsd,zfs_extras,preop}.rs` (ctrl paths) |
| Compose | `crates/hlctrl-compose/src/{dispatch,checker,discovery,scheduler}.rs`; manifest checks use a controller registry client (§10.8) |
| Locks | Every ctrl lock is `lock.session` (`PrivClient::session`, `crates/hlctrl-core/src/priv_client.rs`; callers such as `write_file` in `crates/hlctrl-core/src/files/apply.rs`) or the op's own lock |
| Surfaces | `crates/hlctrl-mcp/src/main.rs`, `crates/hlctrl-cli/src/{main,compose_ops,dataset_destroy}.rs` |

**Absent from the controller** (scope limits in §15):

- the `elevated!` registry, the grant renderer, the `sudo -n -l` verifier, the
  `homelab_privileges` tool and `hlctrl privileges --format`;
- the mkdir/TTL deploy lock;
- `maybe_elevated`;
- the controller-side precondition and ownership-restore logic (the helper checks
  `expect` and sets ownership itself);
- the U+001F row formats.

### 12.3 Tool and CLI surfaces

MCP tool names and shapes are specified in [TOOLS.md](TOOLS.md). The ops they expose:

- `secret.env_keys` and `secret.env_set` (the key path of `homelab_secret_set`);
- `file.remove`, `dir.remove`, `dir.remove_tree`, `file.rename`;
- `zfs.create`, `set`, `inherit`, `share`, `rollback` and `destroy_snapshot`;
- `docker.image_prune`, `image_ls` and `df`;
- per-service compose verbs (`services` on `homelab_compose`);
- `lock.status`.

The CLI has the matching subcommands, plus `hlctrl lock-status`.
The approval tiers for the mutating tools are set per
[operation-safety-architecture.md](operation-safety-architecture.md) §6.

### 12.4 `hlctrl privileges --check`

`hlctrl privileges --check [--node <n>|--all-nodes]` calls `meta.hello` on each enabled
node with a helper and prints:

- reachability;
- `helper_version`, and the client's version beside it when they differ (informational);
- `protocol`, the `ops` count and `policy_digest`;
- a warning per incompatibility (§4.6): the client's protocol outside the helper's range,
  the ops of the client's catalogue missing from `ops` by name, a hello without
  `op_digests`, and the ops whose schema digests differ, each with which schemas differ and
  whether the client refuses it (`nfsd.clients (params; refused)`).

A node marked `helper: false` in the inventory carries no helper: it is not contacted and
is reported `skipped: helper: false`. A missing `docker_root` does not skip a node.

It exits non-zero when a node is unreachable or the helper is unavailable, or when no node
was checked. A warning, a version difference and a skipped node do not affect the exit
status.

### 12.5 `hlctrl privileges --update`

`hlctrl privileges --update [--version X.Y.Z] [--reason R] [--node <n>|--all-nodes]` runs
`node_ops::helper_update`, the function behind `homelab_helper_update`, on each enabled node
with a helper, concurrently, to `--version` (default: this build's version): `update_node`
(§11.2) plans first, so only a helper behind the version is sent `helper.update`. It
conflicts with `--check`, and `--version` and `--reason` need `--update`. In a scan of every
node a node marked `helper: false` is reported `skipped` and not contacted; named with
`--node`, it is refused as the tool refuses it (`not_found`, `data.reason: no_helper`). Per
node the result is what `NodeUpdate::to_json` carries (`homelab_helper_update`,
`docs/TOOLS.md`): `status` `updated`, `unchanged`, `ahead`, `unparseable_version`,
`unverified` (with the error envelope and a `rollback` hint), `failed` (with the helper's own
error envelope) or `timeout`. After the updates, `--reason` writes the changelog entry the
tool writes (`helper`/`update`, `NodeUpdate::changelog_subject`) for each node that is
`updated`, `unverified` or `timeout`, one after another (`log_updates`); without it none is
written. `-o json` prints `{user, target_version, nodes: [...]}`, each node also carrying
`node`, `host` and, for a change, `changelog`; the table is one line per node. The exit
status is 1 when any node is `failed`, `timeout`, `unverified` or `unparseable_version`; a
skipped, unchanged or ahead node does not affect it. A started (NixOS) update is waited for
up to 20 minutes.

`hlctrl privileges --status [--node <n>|--all-nodes]` is the counterpart of
`homelab_helper_status`: it calls the same `helper_status` (`meta.hello` fetched fresh, then
`helper.update_status`, called only when the hello lists it) on each enabled node with a
helper, concurrently. A helper without `helper.update_status` still reports its version
and plan, with `state` and `detail` `null` (shown as `-` in the table). It conflicts with
`--check`, `--update` and `--version`. In a scan of every node a node marked `helper: false`
is reported `skipped` and not contacted; named with `--node` it is refused (`not_found`,
`no_helper`); an unknown node is `unknown_node`. The table has one row per node (node,
helper version, client version, plan, platform, state, detail); `-o json` prints
`{user, nodes: [...]}`, each node carrying the tool's fields (`helper_version`,
`client_version`, `plan`, `platform`, `state`, `detail`) plus `node` and `host`, or a failed
node's own error envelope. The exit status is 1 when any node failed; a skipped node does not
affect it.

`--check` also shows the helper's version beside the controller's.

## 13. Packaging and distribution

**Rust version.** No packaging file names a Rust version. The toolchain comes only from
`channel` in `rust-toolchain.toml`:

- CI reads it with `.github/scripts/rust-version.sh`;
- Nix reads `rust-toolchain.toml` directly;
- `.github/scripts/check-rust-pin.sh` covers every file.

### 13.1 `flake.nix` (repository root)

- **Inputs:** `nixpkgs`, and `rust-overlay` (for `rust-bin.fromRustupToolchainFile
  ./rust-toolchain.toml`, which needs no hash).
- **`packages.x86_64-linux.hlctrl-priv`:**
  - built from source with `rustPlatform.buildRustPackage`, using that toolchain;
  - `cargoLock.lockFile = ./Cargo.lock`. Every dependency in `Cargo.lock` comes from
    crates.io, so no private registry is needed;
  - `cargoBuildFlags = ["-p" "hlctrl-priv"]`;
  - `doCheck = false`: CI runs the tests, and some need tmpfs, docker or root.
- **`nixosModules.hlctrl-priv`**, with options under `services.hlctrl-priv`:

| Option | Type | Default | Effect |
|---|---|---|---|
| `enable` | bool | `false` | |
| `package` | package | the flake's `hlctrl-priv` | |
| `uid` | int | (required) | uid of `hlctrl`; also rendered as `peer_uid` |
| `authorizedKeys` | list of str | `[]` | Each is prefixed with `restrict,from="<allowedSourceRanges>"` |
| `allowedSourceRanges` | list of str | (required) | Addresses and CIDR ranges the controller connects from, joined into each key's `from=` (§3.1). An assertion refuses an empty list or an entry that is not an address or range |
| `policy` | attrset (freeform, `pkgs.formats.yaml`) | (required) | Rendered to `/etc/hlctrl/policy.yaml` with `environment.etc."hlctrl/policy.yaml".mode = "0444"`, so it is a regular root-owned file, not a symlink into the store. `peer_uid` is injected from `uid`. The rendered file passes through `hlctrl-priv check-policy --no-owner-check --no-host-check` during the build, so an invalid policy fails it |
| `policyPath` | null or str | `null` | An absolute path to a `.yaml` or `.yml` file (§5.1) the helper reads at run time, set as `HLCTRL_POLICY_PATH` on the service; exactly one of `policy` and `policyPath` is set |
| `configRepoUrl` | null or str | `null` | An `https://`, `ssh://` or `file://` URL, set as `HLCTRL_CONFIG_URL`; the helper's `policy.sync` then clones the config repo itself when no clone exists. An assertion refuses any other URL form, and a value without `policyPath` |
| `configDir` | null or str (an absolute path) | `null` | Set as `HLCTRL_CONFIG_DIR`; the helper's default is `/var/lib/hlctrl-config`. `policyPath` must be `<configDir>/nodes/<host>/policy.yaml` |
| `policySigners` | list of str | `[]` | `allowed_signers` lines the module installs as `/etc/hlctrl/allowed_signers` (`environment.etc`, root-owned, 0644) and adds `openssh` to the helper's packages for. Non-empty turns on signature verification in `policy.sync` (§11.2) and needs `policyRepoUrl` (an assertion refuses it otherwise); empty installs nothing, and removing the list from the configuration removes the file at the next switch |
| `registryAuthFile` | null or str (an absolute runtime path, never a store path) | `null` | `/root/.docker/config.json` links to it (tmpfiles `L+`) |

The module also creates:

- the user (shell `/bin/sh`, §3.1) and group;
- the socket and service units, identical to §3.3, with
  `ExecStart=${package}/bin/hlctrl-priv serve`;
- the tmpfiles rules;
- the sshd Match block (§3.1) through `services.openssh.extraConfig`, with `ForceCommand
  ${package}/bin/hlctrl-priv relay`;
- an assertion that `boot.kernel.sysctl."fs.protected_hardlinks"` is not `0`.

### 13.2 Ansible role (`packaging/ansible/hlctrl-priv/`, Ubuntu)

| Variable | Default | Purpose |
|---|---|---|
| `hlctrl_priv_version` | (required) | `X.Y.Z` |
| `hlctrl_priv_sha256` | (required) | Checksum of the binary |
| `hlctrl_priv_releases_url` | `https://github.com/St0nefish/mcp-homelab-ctrl/releases/download` | The GitHub releases download base |
| `hlctrl_priv_url` | `{{ hlctrl_priv_releases_url }}/v{{ hlctrl_priv_version }}/hlctrl-priv-x86_64-unknown-linux-musl` | `https` only; the signature is this URL plus `.sig`. The download sends no credentials |
| `hlctrl_priv_registry_token` | unset | Root's container registry token (with `hlctrl_deploy_registry_host` and `_user`, written into root's docker config); never sent with the binary download. The helper's `helper.update` reads its own download token from `/root/.config/hlctrl/registry-token`, which the role does not place |
| `hlctrl_priv_uid` | (required) | |
| `hlctrl_priv_authorized_keys` | `[]` | Each installed as `restrict,from="<hlctrl_priv_allowed_sources>" <key>` |
| `hlctrl_priv_allowed_sources` | (required) | Non-empty list of addresses and CIDR ranges the controller connects from (§3.1); the role fails without it |
| `hlctrl_priv_policy` | (required unless `hlctrl_priv_config_repo_url` is set) | Policy file text |
| `hlctrl_priv_config_repo_url` | `""` | When set, the policy comes from a root-owned clone of this repo (`homelab-ctrl-config`) at `hlctrl_priv_config_dir`, file `nodes/<hostname>/policy.yaml`, instead of `/etc/hlctrl/policy.yaml` |
| `hlctrl_priv_config_git_credentials` | `/root/.config/git/credentials-hlctrl-config` | git-credentials file (read-only token for the config repo) the operator places on the node; the role does not manage it |
| `hlctrl_priv_config_dir` | `/var/lib/hlctrl-config` | Where the config repo is cloned |
| `hlctrl_priv_policy_signers` | `[]` | `allowed_signers` lines (`<principal> namespaces="git" <public key>`) the role installs to `/etc/hlctrl/allowed_signers` (root:root 0644). Non-empty turns on signature verification in `policy.sync` (§11.2) and needs the policy-repo mode (an assertion refuses it otherwise); the file is replaced on every run, so the list is the whole pin. Empty (the default) leaves the node as it is: no file is installed and an existing one is never removed (delete it as root to turn verification off). The role installs `openssh-client` when the list is non-empty |
| `hlctrl_priv_registry_auth_json` | unset | vaulted; written to `/root/.docker/config.json` with mode 0600 |
| `hlctrl_priv_binary_path` | `/usr/local/libexec/hlctrl-priv` | Install path, written into `ExecStart` and `ForceCommand` |

Tasks:

1. Create the user (shell `/bin/sh`) and group, and install the keys with
   `restrict,from=`.
2. Download the binary with `get_url` and `checksum: sha256:…`, to
   `/usr/local/libexec/hlctrl-priv` (root:root, 0755).
3. Template the policy to `/etc/hlctrl/policy.yaml` (root:root, 0444), validated with
   `hlctrl-priv check-policy %s --no-owner-check`. With `hlctrl_priv_config_repo_url` set
   instead: install git, clone the repo as root to `hlctrl_priv_config_dir` (0755) with
   `--depth 1 --filter=blob:none --sparse` and restrict it to
   `nodes/<inventory_hostname>/` with `git sparse-checkout set --no-cone` (a clone
   that is not shallow and sparse is removed and cloned again), check the node's policy file
   with `check-policy`, and set `HLCTRL_POLICY_PATH` to it in the drop-in
   `hlctrl-priv@.service.d/20-policy-path.conf`. The credentials file must be at the
   helper's compiled-in path, `/root/.config/git/credentials-hlctrl-config`. With
   `hlctrl_priv_policy_signers` set, the role also installs `/etc/hlctrl/allowed_signers`
   (root:root, 0644) and `openssh-client`. No timer runs:
   the file is updated by `policy.sync` (§11.2), which the server requests. The helper
   reads the policy per connection, so a synced file takes effect on the next one;
   `policy.sync` validates the fetched policy before it updates the work tree, so a refused
   file never replaces the live one. The helper applies any valid policy that reaches the
   branch and cannot check who wrote it unless the node pins signing keys
   (`/etc/hlctrl/allowed_signers`, installed with `hlctrl_priv_policy_signers`, §11.2): then
   `policy.sync` also requires a pinned key's signature on the `nodes/<host>/` content it
   installs. Either way only the human admin writes the config repo:
   the controller holds no write credential for it at all (its config token is read-only,
   and the server refuses one token for both repos), which is structural rather than a
   Gitea path-pattern requirement; its state token, which pushes the changelog, must not be
   authorized on the config repo; the nodes' credentials are read-only too. The role refuses
   any `hlctrl_priv_state_*` variable.
4. Install the units (§3.3), a drop-in `hlctrl-priv@.service.d/10-execstart.conf` that sets
   `ExecStart` to the configured binary path, the tmpfiles conf and
   `sysctl fs.protected_hardlinks=1`.
5. Install the sshd drop-in `/etc/ssh/sshd_config.d/50-hlctrl.conf` with the Match block,
   its `ForceCommand` naming the configured binary path. With the drop-in in place, run
   `sshd -t` on the whole configuration, assert that
   `sshd -T -C user=hlctrl,host=x,addr=127.0.0.1` reports every keyword of the block, and
   assert that the block does not apply to another user; on any failure the previous
   drop-in is restored (or the new one removed) and the play fails. sshd is reloaded only
   after the checks pass.
6. Enable `hlctrl-priv.socket`.

The policy is installed as text (the template is `{{ hlctrl_priv_policy }}`) or comes from the
config clone, so an `update:` block (§5.2) in it reaches the node unchanged; the role has no
variable for it and does not place `/root/.config/hlctrl/registry-token`.
`packaging/ansible/update-binary.{sh,yml}` is the way to update a helper that lacks
`helper.update` and the break-glass path when `helper.update` cannot run (a node whose
policy has no `update:` block, a release server the node cannot reach); it replaces the binary
the same way (`.new`, signature under the pinned key, `--version` and `check-policy`, `.prev`,
rename) and also checks the SHA-256 of the release's `.sha256` file.

### 13.3 CI

- **The slow tier** (`checks.yml`, job `vm`, run for an armed PR on its merge onto master).
  It builds `hlctrl-priv` from a fresh cargo home and target directory
  (`.github/scripts/build-priv-binary.sh`), installs that binary in a fresh VM guest and runs
  the VM suites against it (§14.4), and keeps the binary as a workflow artifact named by the
  tree it was built from.

- **`release.yml`** (`release: published`). Its `binaries` job builds nothing: it downloads
  the artifact the VM suites tested for the tree of the image being promoted (it fails when
  none is left), signs those bytes (`.github/scripts/sign-priv-binary.sh`) and uploads these
  assets to the GitHub release (`gh release upload --clobber`), so each is served at
  `https://github.com/<owner>/<repo>/releases/download/v<X.Y.Z>/<file>`:
  - `hlctrl-priv-x86_64-unknown-linux-musl`;
  - `hlctrl-priv-x86_64-unknown-linux-musl.sha256`;
  - `hlctrl-priv-x86_64-unknown-linux-musl.sig`, the raw 64-byte Ed25519 (PureEdDSA,
    RFC 8032) signature over the exact bytes of the binary, made with
    `openssl pkeyutl -sign -rawin` (OpenSSL 3);
  - `hlctrl-priv-release-key.pub`, the signing key's public half: one line, the standard
    base64 of the raw 32-byte key, the exact form of a node's `update.public_key` (§5.2) and
    the role's `hlctrl_priv_public_key`. A node pins it out of band: served beside the binary,
    it protects later updates, not the install it came with.

  The private key is the PKCS#8 PEM Ed25519 secret `HLCTRL_SIGNING_KEY`. Signing fails
  closed: an empty key, OpenSSL older than 3, a signature that does not verify under the
  key's own public half, a `.sig` that is not 64 bytes, or a public key that does not encode
  to 44 characters of base64 aborts the job, so a release never publishes an unsigned helper.
  The public key is also printed as a notice in the run. The private key is written to a 0600
  file in a temporary directory, never printed and never in argv.

  `.github/scripts/build-priv-binary.sh` checks that the binary is static and smoke-tests
  `hlctrl-priv --version` before the suites run, so only a binary that passed them is signed.
  A NixOS node picks a release up by moving its flake input to the released tag. The
  optional `nixbump` job opens that bump as a PR on the flake repo named by the repository
  variable `NIX_CONFIG_REPO`, with a CI App token; it runs after the binaries are
  published and nothing waits for it. The `deploy` job then redeploys the controller
  through Watchtower; the new server updates each opted-in node's helper at startup (§11.2).

- **Release asset layout:** `https://github.com/<owner>/<repo>/releases/download/v<X.Y.Z>/<file>`.
  GitHub answers a download there with a redirect to its asset storage host, which
  `helper.update` follows once (§11.2) and the Ansible role's `get_url` follows itself.

## 14. Testing

### 14.1 Unit tests (in `hlctrl-priv`)

- **Policy:** every field's validation; every §5.4 refusal (with injected stat results);
  unknown keys; each retired key failing the load as `RetiredKey` (§5.2); forbidden roots, including
  descendants of `/etc`.
- **Roles and the floor:** `Method::takes_role` against the params schemas
  (`proto::schema::tests`); the `floor::refuses` table for both roles and every rule
  (`floor::tests`); `HelperFiles::judge` for every protected path, each role and direction
  (`ops::integrity::tests`); an admin's read past `allow_paths` and its writes outside the
  roots (`guard::tests`); the file ops per role, a tenant's `abs_path` refusal included
  (`crates/hlctrl-priv/tests/fs_ops.rs`); the ZFS property, `sharenfs` and `pre-*` rules per
  role (`ops::zfs::tests`); the baseline record, ceiling, seed and store
  (`baseline::record::tests`, `baseline::seed::tests`, `baseline::store::tests`).
- **Newtypes:** `RelPath`, `SnapshotName` (`%`, `,`, `@` and `#` refused), `Account`,
  `ContainerRef`, `Since`, `ImageRef`, the exec `user` spec.
- **Ownership:** defaults (§7.3) for every parent mode, including setgid and sticky parents;
  validation of explicit attributes.
- **Bind:** extraction from fixture `compose config --format json` outputs and raw YAML,
  covering every kind in §10.2, long and short volume syntax, relative and absolute paths;
  the §10.3 rules as one table (`compose::bind::tests::the_table`) against a fake
  filesystem; the verdicts per role (`compose::decide::tests`): each bind class as a
  tenant allowance (admitted, refused, read-only enforced, Strict findings still winning),
  the socket proxy (each disqualifier, any image, read and write tiers, each tier as an
  allowance), the docker-state class and `secret_mounts`, and the admin admitting every
  out-of-scope finding (`compose::bind::tests`, `compose::proxy::tests`,
  `policy::classes::tests`); YAML tags (`!override`, `!reset`, an unknown one); the pre-check's base
  directories (`-f sub/override.yml` with `env_file: ../x.env`, include with and without
  `project_directory`, an extends chain); the host-path walk against a tempdir, a trusted
  symlink followed (`/bin → usr/bin` where merged-/usr applies), and the `secrets/` scan
  hitting its entry budget and its depth on a real tree; label disagreement (a stale `run`
  container); the stderr redaction; a socket directory counting as privileged.
- **Docker and compose ops:** every op through the real server against a fake `docker`
  script (`Programs::for_tests`) that logs each argv and cwd: exact argv per op, the
  tenant's `exec_into_privileged` refusal, `bind_denied` before the verb runs, the pre-check stopping
  every verb (following include and extends), a probed override file, `volume_existing`
  from `docker volume ls`/`inspect`, candidate copies, that `compose.config` never returns a
  rendered value, and that a secret value quoted by compose's stderr never reaches any
  result, error or stream.
- **Error mapping:** every `data.kind` → `HlError` in the client (§4.5).
- **Framing:** line limits, stream length and sha256 mismatches, pipelining refusal, the
  session idle timeout.
- **Locks:** ordering, re-entry within a session (`mode`, `order`, `not_held`),
  `/proc/locks` parsing.

### 14.2 Property tests (proptest)

- `RelPath::parse` never accepts an absolute path, a `..` or an empty component.
- The resolver, on random trees of dirs, files, symlinks and hardlinks in a tempdir, never
  returns an fd outside the root and never follows a symlink.
- `splice_env_value` changes only the target slot's bytes, and `env_keys` round-trips.
- The `hlctrl_core::line` rule: the transport and the parsers agree on every random
  `\r`/`\n`/space suffix.
- The lock order is total and acquisition is deadlock-free over random key sets.

### 14.3 Fuzz targets (cargo-fuzz, `crates/hlctrl-priv/fuzz/`)

- the JSON-RPC request decoder;
- the policy YAML parser;
- the env-file parser;
- the bind extractor (JSON + YAML);
- the `/etc/passwd` and `/etc/group` parser;
- the mountinfo parser;
- the `zfs list -H` row parser;
- the `/proc/locks` parser.

### 14.4 VM integration (`integration/`; CI's slow tier, or `./integration/vm-local-test.sh`)

The helper, units, policy and `hlctrl` user are installed in the Ubuntu guest. Every case
below runs through the real relay channel, as `hlctrl`. CI runs them for every armed PR on
the maintainer's KVM host (`.github/scripts/vm-suite.sh`; `integration/README.md`, *CI model*).

**Adversarial cases:**

1. Escapes: a `../` component in `rel`; a symlink in the middle of the path; a symlinked
   final component; a symlinked root. Each is refused, and nothing outside the root is
   touched.
2. A hardlink to `/etc/shadow` placed inside a root (created as root): `file.write`,
   `file.attrs` and `file.remove` refuse it (`nlink`). A read of it is refused when it is
   blocked or floored, and otherwise returns only that inode's content, which is the
   documented `nlink` scope.
3. setuid: `file.write` with mode 04755, `file.attrs` with mode 04755, setgid on a file, and
   an edit of an existing setuid file are all refused.
4. chown: a create gets the parent's ids and mode; explicit numeric and named ids work; an
   unknown name is refused.
5. Reading `<project>/secrets/x`, `x.key` and `acme.json` is refused. `dir.list` of
   `secrets/` shows names and sizes only. Renaming `secrets/x` to `x.txt` is refused.
6. `compose.run up` with a bind of `/etc`, a `driver_opts` bind volume of `/root`, an
   `env_file: /etc/shadow`, an `include` of `/etc/x.yaml`, a build context of `/`, and a
   device `/dev/sda`: each is refused to a tenant with service, path and rule named. A
   tenant allowance's `binds` admits its paths.
7. Reaching the policy: no root can resolve `/etc/hlctrl`; a policy that is group-writable,
   not root-owned, or a symlink stops the helper from serving.
8. Oversized payloads: a request line over 2 MiB, a stream over its op limit, a `stream.data`
   chunk over 64 KiB, and a stream whose length or sha256 does not match.
9. Wrong version: a client one protocol ahead gets a warning, and a call to an unknown op returns
   `unsupported_operation`.
10. Wrong peer uid: connecting to the socket as another non-root user (added to group
    `hlctrl` for the test) returns `unauthorized`; a user outside group `hlctrl` cannot
    connect at all.
11. The `hlctrl` key gets only the relay: `ssh hlctrl@guest echo …`, `… id` and a shell
    request each answer the `meta.hello` sent on stdin and print no command output; a `-tt`
    session gets no pty and no session. `ssh -W`
    to a TCP target and to a unix socket (the D-Bus socket, the listening helper socket) is
    refused. With the key's `from=` narrowed to an address the controller does not have, the
    key is refused at authentication.

**ZFS flows** (guest pool `tank` on the second disk; policy allows `tank/hl` and blocks
`tank/hl/blocked`; a projects root mounted from `tank/hl/apps`). The unit tests run every op
against a fake `zfs`; these cases are what only a real pool, a real mount table and a real nfsd
can show:

1. **Reads.** `zfs.pools` lists `tank` with numeric `size`/`alloc`/`free`; `zfs.list` in all
   four views on a tree holding a dataset named with a space and one with a trailing space (both
   round-trip unchanged); `tank/hl/blocked` is hidden and counted; `zfs.get` of `used` and
   the suite policy's TTL property (`itest:ttl`); `zfs.resolve_path` of a file in a project returns `tank/hl/apps` and its
   mountpoint, and of a file on a non-ZFS root returns `{}`.
2. **Create.** `zfs.create tank/hl/apps/new` with an inherited mountpoint: the mount exists,
   the root directory has the parent's ids and `mode & 0o2777`; with `owner`, `group` (numeric
   and named) and `mode` they are applied; with `props {compression: lz4, com.example:note: x}`
   both are set; with `itest:ttl` it is `denied` (`reserved_property`) for a tenant. Over a non-empty
   directory (`tank/hl/apps/<project>` itself) it is `conflict` (`mountpoint_not_empty`). Refused without creating anything: a mountpoint outside every root, one under a
   blocked path, one whose existing prefix contains a symlink planted by an unprivileged user
   (pointing at `/etc`), `mode 04755`, `tank` (pool root), `tank/other/x`. A run where the mount
   check fails leaves no dataset behind.
3. **Set/inherit/share.** `zfs.set com.example:note=x` then `zfs.inherit`; `itest:ttl` is
   `denied` for both when a tenant asks; `before`/`after` match
   `zfs get`. `zfs.share` on a dataset with `sharenfs=off` is `conflict`; with `sharenfs=on`
   it exports (`exportfs -v` shows it). `zfs share`, `zfs unshare` and the destroy of a shared
   dataset run in the socket-activated unit under its `RestrictAddressFamilies` filter
   (`helper_zfs_nfs_share_unshare_destroy_under_the_unit`, §15.4).
4. **Snapshot and rollback.** `zfs.snapshot` inside a `lock.session{P EX}` → `file.write` →
   `zfs.rollback` to it with `destroy_later` empty: content restored. `zfs.snapshot` with
   `ttl` of a dataset that sets its own `itest:ttl` (the suite policy's TTL property): the snapshot's is the request's, source
   `local`. Two snapshots, rollback to
   the older without `destroy_later`: `conflict` (`later_snapshots`) and nothing destroyed; with
   it: the newer is gone. A later manual snapshot (`later_not_pre`, a tenant only), a held one (`held`), a
   cloned one (`cloned`) and a newer bookmark (`later_bookmarks`) each refuse. A rollback while
   another connection holds the project's EX key is `locked`.
5. **Destroy snapshot.** `zfs.destroy_snapshot` of a `pre-*` snapshot; of a held one is
   `conflict` (`held`); `tank/hl@pre-a%pre-b` and `tank/hl@a,b` are `schema`.
6. **Destroy session**, on `tank/hl/gone` with a child, a held snapshot, `sharenfs=on`, an NFS
   client (the guest mounting its own export over loopback, holding a file open for a read
   delegation) and a container bind-mounting the child:
   a real `zfs.destroy` in the session before `zfs.release` is `conflict` (`held`), and before
   `zfs.unmount` is `conflict` (`mounted`), each leaving every dataset of the tree in place;
   `zfs.destroy{dry_run}` outside a session lists `would_destroy`; the real destroy outside a
   session, or in one missing the child, is `lock_violation` (`not_held`); then, in the full
   session, the §11.11 sequence: `proc.mount_holders` names the container's namespace
   (`containers_known: true`), `zfs.unshare`,
   `nfsd.clients{devs}` counts the client's state on the dataset's device,
   `nfsd.unlock_filesystem`, `zfs.unmount` children first, `zfs.release`, `zfs.destroy`,
   and `zfs.list{names}` is `not_found`. A clone of one of its snapshots outside the tree makes the destroy
   `conflict` (`clone_outside`) before anything is destroyed.
7. **Mount table.** `proc.mounts{fs_type: zfs}` shows the datasets with decoded escapes; a
   tmpfs mounted over a dataset's mountpoint marks it `covered`, and
   `nfsd.unlock_filesystem` then answers `conflict` (`covered`).
8. **Features.** `meta.hello` reports `zfs: true` and `nfsd_unlock` matching whether
   `/proc/fs/nfsd/unlock_filesystem` exists on the guest kernel.

**btrfs flows** (guest with a btrfs filesystem on the second disk, mounted under a policy root):

- `btrfs.filesystems` lists the filesystem with exact `--raw` byte counts, its label (and `none`)
  and its devices; run as root through the helper, not as `hlctrl`.
- `btrfs.usage` on the mount: `device_size`, `used` and `free_estimated` are integers and agree
  with `btrfs filesystem usage --raw` run by hand.
- `btrfs.subvolume_show` on a subvolume root returns its UUID, and on a plain directory or a file
  returns `null`. On a snapshot, `parent_uuid` is the source's `uuid`.
- `btrfs.subvolumes` on the top-level mount and on a mount of a non-top-level subvolume
  (`subvol=@data`): `rel_path` is relative to the mount in both. The listing prints the mount's subvolume and its ancestors with top-level paths and everything below it with paths relative to it, so the helper takes the descendants by id (`top level` is the parent id, transitively), not by path. A nested subvolume whose name
  has a trailing space, one with a space inside, and one with `path` in the name are reported
  byte for byte; one under a `block_paths` entry is absent.
- `btrfs.snapshot` with `.snapshots` present: the snapshot is read-only (`btrfs subvolume show`
  says `readonly`), named `pre-<slug>-<UTC ts>`, and appears in `btrfs.subvolumes`. Taking two in
  the same second refuses the second with `conflict` (`exists`).
- `btrfs.snapshot` refusals, and nothing created: no `.snapshots`; `.snapshots` a symlink; a
  source that is a plain directory (`command_failed`); a blocked source; a blocked new path.
- The `/proc/self/fd/N` arguments work with the pinned `btrfs-progs`: `subvolume show`,
  `subvolume list`, `filesystem usage` and `subvolume snapshot` each succeed on an `O_PATH`
  fd and on `<fd>/<name>` for the destination. This is the check that the argv shapes in §11.7
  hold against the real binary.
- `btrfs subvolume show` calls `realpath()` on its argument, so it resolves
  `/proc/self/fd/N` to the target's host path. Confirm that works under the helper's unit,
  which has no mount namespacing, so every root stays at its host path. Run it on a
  subvolume under a root, and on a mount of a non-top-level subvolume.
- `btrfs.subvolumes` lists a grandchild and the pre-op snapshots inside a `.snapshots`
  subvolume (no `-o`), and `btrfs.subvolume_show` works on one of those snapshots.
- A snapshot taken under a `projects: true` root blocks while another client holds that
  project's lock, and a session holding the project covers it.
- With `btrfs` missing from the guest, each op is `unavailable` with `feature = "btrfs"`.

**Docker and compose flows** (real dockerd and compose plugin in the guest; a projects root
`apps` with project `web`, a `secrets/` in it and in a second project `db`; the unit tests run
every op against a fake `docker`, so these cover what only the real CLI can show):

- The §6.5 environment works for real: `docker compose` is found as root's plugin with
  `DOCKER_CONFIG=/root/.docker`, `pull` reads `/root/.docker/config.json` credentials, and
  the templates `PS_FORMAT`, `INSPECT_FORMAT`, `IMAGE_FORMAT`, `PID_FORMAT` and the volume
  templates render the JSON the parsers expect on the guest's Docker version.
- `compose.run up` then `docker.ps`: the containers' `working_dir` and `config_files`
  labels name the real project directory and files (not `/proc/self/fd/N`), and
  `compose.discover` reports the project `from: label`.
- `compose.config` with a candidate (`/proc/self/fd/N/<i>-compose.yml` reaches the compose
  plugin through the docker CLI) validates, leaves no `/run/hlctrl-priv/compose-*`, and the
  response holds no value interpolated from `.env`.
- Refusals, each `bind_denied` naming service, kind, path and rule, with no container
  created: a bind of `./`, `.`, the project's compose file, its `.env`, the projects root and
  `/`; a bind of `./secrets` and of `db/secrets`; a bind of another project's directory; a
  `driver_opts` bind volume of `/root`; an existing volume created beforehand with `-o
  bind,device=/etc`; `env_file: /etc/shadow`; an `include` of `/etc/x.yaml` and of
  `../db/compose.yml`; a `build.context` of `/` and of `.` with `secrets/` present; a device
  `/dev/sda`; a symlinked `.env` and a symlink `./data → /etc` (both also stop
  `compose.run stop` and `compose.ps`).
- Admitted: `env_file` and compose `secrets:` from `web/secrets/` and from `db/secrets/`;
  a bind of `./data`; a bind of `./letsencrypt` holding `acme.json` and of `./certs` holding
  `server.key`; for a tenant, a bind of `db/data` admitted by a `binds` entry, `/dev/dri` by
  `devices` or the `gpu` class, `/var/run/docker.sock` by a `binds` entry (the
  `/var/run → /run` link is root's and is followed); an `ro` entry used `:ro`, and refused
  without it. **Unverified:** this bullet and the refusals bullet above have not been
  checked against the VM suite.
- Bind classes and socket proxies as a tenant (`helper_judges_bind_classes_and_socket_proxies`,
  project `bindclass`): with `bind_classes: [host_metrics]`, `/proc` and `/sys` `:ro` are
  admitted (`allowance:bind_classes`) and `/proc` read-write is `not_allowed`; a read-tier
  proxy mounting only the socket is admitted (`allowance:socket_proxy`) for the service
  whose allowance sets `socket_proxy: read`, one with `POST=1` is
  `socket_proxy_write_not_allowed` unless its allowance sets `socket_proxy: write`; a plain
  alpine service mounting only the socket is a write-tier proxy too, and a `privileged`
  one is `not_allowed` (also `capability:privileged`). With no allowance the class and
  every proxy's socket are refused. `compose.run up` refuses with exactly those refusals.
  A read-tier proxy whose image is a local tag no registry serves (project `proxylocal`)
  comes up as written for a tenant holding `socket_proxy: read` and for the admin: nothing
  is pulled or pinned, and the `config_files` label names the project's file only.
- Compose capabilities as a tenant (`helper_judges_compose_capabilities`, projects
  `capdeny` and `capok`, §10.10): a service whose allowance names `cap_add: [NET_ADMIN]` and
  `group_add: [video]` is admitted both; one whose allowance names only `NET_ADMIN` is
  refused its `SYS_ADMIN` (`capability:cap_add`); a service with no
  allowance is refused `privileged` and `network_mode: host`; with an empty allowance every
  one is refused. `compose.run up` refuses `capdeny` with exactly those and creates no
  container; `capok`, whose allowance admits all it sets, comes up and goes down.
- `docker.exec` with `stdin` into a running container round-trips bytes and returns the exit
  code; for a tenant without `exec_privileged` it is refused for a `privileged: true`
  container, a `pid: host` one and one binding `/var/run/docker.sock`, and allowed for a
  plain one.
- `docker.logs --follow`: closing the client connection ends `docker logs` (no orphan in
  the unit's cgroup). A read past 120 s or 16 MiB of output is killed and answers `timed_out` or
  `truncated`.
- `proc.mount_holders` names a container holding a dataset mount (`container: {id, name}`,
  `containers_known: true`), and reports `containers_known: false` with docker stopped.
- `docker.image_prune`, `docker.image_ls`, `docker.df` and `docker.image_inspect` on a
  pulled image; `docker.container_inspect` returns no env and only `com.docker.compose.*`
  labels.

**End to end:**

- file write and create ownership;
- `secret.set` and `secret.env_keys`;
- `compose up` refused on an `/etc` bind;
- snapshot, then rollback;
- dataset destroy.

**Packaging:** `nix build .#hlctrl-priv` succeeds, and the musl binary is static.

## 15. Open items

1. **The deploy tooling is not part of this workspace.** No workspace code uses the
   mkdir lock or `elevated!` patterns; §12.2's removals have no caller.
2. **Lock interop with the separate deploy tooling.** Ctrl compose and file ops take the
   helper's flock, so a concurrent run of the deploy tool
   (`<docker_root>/.deployer/locks/<p>.lock`) is not excluded.
   - Recommended: under its own `P(p)` flock, the helper `lstat`s the mkdir lock path through
     the resolver and fails with `locked` (holder `hlctrl-deploy`) when it exists. That gives
     exclusion in one direction only.
   - Full exclusion needs `hlctrl-deploy` to take the helper lock, which is out of scope here.
3. **The compose interpolation environment.** Compose runs with a cleared environment as
   root (§10.4). **Unverified:** whether any project interpolates a variable that came only
   from `deployer`'s login environment; `compose config`'s unresolved-variable warnings are
   where to check it.
4. **`RestrictAddressFamilies` and `zfs share`.** Verified in the VM suite (Ubuntu
   guest, OpenZFS from the distribution, `nfs-kernel-server`): through the packaged,
   socket-activated `hlctrl-priv@.service`, `zfs.create`, `zfs.share` (which runs `exportfs`),
   `zfs.unshare` and the destroy of a shared dataset all succeed, and `exportfs -v` on the
   guest shows each export appear and go. These need no address family beyond `AF_UNIX`;
   `AF_INET` and `AF_INET6` are allowed for `policy.sync` and `helper.update`, unit-wide (`helper_zfs_nfs_share_unshare_destroy_under_the_unit`,
   `helper_zfs_create_snapshot_rollback_destroy`).
5. **No forwarding for `hlctrl`.** In OpenSSH (checked against the VM
   guest's; re-check on upgrades) a
   stream-local forward needs TCP forwarding allowed as well, so no Match block can grant
   one without the other. The transport therefore uses no forwarding (§3.2), and the Match
   block turns every kind off (§3.1). Verified in the VM suite: `ssh -W` as `hlctrl` is
   refused for a TCP target and for unix sockets, a requested command gets the relay, and
   the key is refused outside `from=` (`helper_ssh_hlctrl_gets_no_tcp_forward`,
   `helper_ssh_hlctrl_gets_no_stream_local_forward`, `helper_ssh_hlctrl_gets_no_shell`,
   `helper_ssh_hlctrl_key_is_refused_outside_its_source_ranges`).
6. **Program paths on live nodes.** **Unverified** on live nodes: the §6.5
   candidates, and the location of the docker compose plugin for root. The VM suite verifies
   them on the Ubuntu guest only.
7. **sshd Match block in a drop-in.** **Unverified:** that a `Match` block in
   `/etc/ssh/sshd_config.d/*.conf` scopes correctly on the Ubuntu nodes' OpenSSH. The
   `sshd -T -C` assertion in §13.2 is the gate.
8. **GitHub release download.** A public GitHub release asset downloads anonymously:
   `github.com/<owner>/<repo>/releases/download/<tag>/<file>` answers 302 with a signed URL on
   `release-assets.githubusercontent.com`, which answers 200 (checked by hand with `curl
   --max-redirs 0 --write-out '%{http_code} %{redirect_url}'`; GitHub has also used
   `objects.githubusercontent.com`, so both are accepted). To be re-checked if GitHub moves
   its asset storage: a new host is refused (`update_redirect`) until it is added to
   `GITHUB_ASSET_HOSTS`. `helper.update` needs no token file for it. **Unverified:** a full
   `helper.update` against a live release (the op is tested against a fake `curl`), and the
   `Bearer` token header against a release server that requires one.
9. **`helper.update` has no VM test.** **Unverified:** the Debian install path end to end on
   a node (download from the release, signature, swap, the next connection running the new
   binary) and the NixOS start of `nixos-upgrade.service`; the unit tests of
   `crates/hlctrl-priv/src/ops/update/tests.rs` and the controller's tests against canned
   helpers cover the op and its callers.
