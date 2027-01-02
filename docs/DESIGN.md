# homelab-ctrl — Design

**Scope:** the `hlctrl` CLI, the MCP server, and the node helper `hlctrl-priv` —
the homelab control plane.
**Data:** one `homelab-state` repo holds the inventory, the server and node
policy, and the changelog (§11).
**Related (separate) project:** agent-devbox
(sandboxed agent containers, or devboxes, and `dbm`, the devbox manager that mints
their grant tokens) is *where* Claude Code runs and a *consumer* of this control
plane. Out of scope here.

---

## 1. Overview & motivation

Agents in many projects need the same knowledge and capabilities to do basic ops
("fix the config and deploy the latest version to node-1"): node inventory,
service discovery, deploy conventions, and the changelog. Kept inside one
repo's `AGENTS.md` + shell tooling, a foreign project's agent cannot consume it
without cloning the whole repo (context bloat + drift), and tooling that needs
a password manager CLI on the caller is tied to workstations.

**`homelab-ctrl`** is a Rust control plane exposed two ways from one codebase:

- **`hlctrl`** — a CLI for humans and scripts.
- **the MCP server** — usable by agents in any project, on any machine.

The MCP is the primary cross-repo control surface.

---

## 2. Architecture

Shared library crates with thin binary entrypoints that call them directly. No
binary invokes another; there is no `rust → shell → rust` subprocessing. The
controller side (the `hlctrl` CLI and the MCP container) never runs a command of
its choosing on a node: every node operation is a typed call to the helper that
runs on that node.

```text
controller (hlctrl-mcp / hlctrl)                         node
┌──────────────────────────────┐ ssh -M -f -N (hlctrl) ┌─────────────────────────────────┐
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

### 2.1 Crates

- **`hlctrl-priv`** (library + binary `hlctrl-priv`, the node helper) — the
  root-run helper on each managed node, and the protocol library its client
  shares. Subcommands: `serve` (one connection, run by the socket unit),
  `relay` (sshd's forced command), `check-policy`. The library
  (`default-features = false`) holds the wire protocol (JSON-RPC 2.0 over
  NDJSON, one typed params/result struct per op) and the primitives with one
  definition in the workspace (`line`, the `path` newtypes (re-exported as
  `hlctrl_core::fs::path`), the guard
  pattern grammar, the env-file parser, the YAML layer `yaml`), which `hlctrl-core`
  re-exports at their existing paths. `yaml` is how the workspace reads and writes
  YAML: three read profiles (a typed configuration file, a document as written,
  a document with merge keys applied), a document model that holds no tags, and a
  block-style writer; it is the only module that names the YAML library
  (`serde-saphyr`), and its module docs are the contract for what a read accepts and
  refuses. Two span-reporting event walkers in `hlctrl-core` (the standards YAML
  locator `standards::yaml` and the redaction scan `files::redact::scan`) read
  parser events through `saphyr-parser` directly for byte positions; every value is
  read through `yaml`. The `server` feature (default) builds the helper. It depends
  on no other workspace crate. Build spec:
  `docs/node-privileged-helper.md`.
- **`hlctrl-core`** (library) — shared logic: inventory, the SSH session pool
  (`ssh_pool`), `priv_client` (the helper client), `node_policy`, service
  discovery, compose-file reads, the file/secret/dataset tool layers, the
  compose standards, the project lifecycles (`lifecycle`), the changelog,
  `HlError`. The single source of truth for shared behaviour.
  `lifecycle` plans each project lifecycle (create, route, rename,
  teardown) and the service lifecycles (`lifecycle::service`: one service
  added to a project's compose file textually, with its data directories,
  datasets or subvolumes; or taken out with what only it used, traced by
  `references`: its containers, data, volumes, networks, declarations,
  emptied include fragments and `.env` keys) whole, then runs its steps
  through a `Run` that keeps the journal; what core cannot do itself comes in through traits:
  `ComposeStep` (compose verbs, implemented by `hlctrl-compose`'s
  `DispatchCompose`) and `LifecycleJudge` (approval and the self-target
  checks: the MCP server's `McpJudge`, the CLI's `AdminCli`). `drift`
  reads a node's drift through a list of sources (`STANDARDS_SOURCES`).
- **`hlctrl-compose`** (library) — parallel compose engine over `hlctrl-core`.
  Dispatch is one `compose.run` call per target to the node helper, preceded by `compose.build` for a `rebuild` with build options (no docker
  contexts, no bind mounts, no remote shell). Streams `RunEvent`s for live
  progress. Two-level concurrency: a global semaphore plus per-node
  semaphores, always acquired global-then-node to prevent deadlock. A
  dependency graph orders ops (forward for `up`/`restart`, reverse for `down`;
  no gating for `pull`/`rm`/`rmi`). The per-project lock is the helper's:
  `compose.run` takes it, and a held lock completes the target as lock-busy.
  Image-staleness checker (`check` op) and the registry client it uses (§3.2).
  Modules: `event`, `model`, `dispatch`, `outcome`, `deps`, `discovery`, `filter`,
  `scheduler`, `checker`, `registry`.
- **`hlctrl-validate`** (library) — file-format syntax checks for the file tools (YAML, JSON,
  `.env`, and `.toml` files written through them); the only crate that depends on a TOML
  parser. Its YAML check is `hlctrl_priv::yaml` (it depends on `hlctrl-priv` with default
  features off). `hlctrl-core` calls it.
- **`hlctrl-tui`** (library) — ratatui TUI driven by the `RunEvent` channel from
  `hlctrl-compose`. Decoupled from the engine; the CLI wires them.
- **`hlctrl-cli`** (binary `hlctrl`) — thin: arg parsing → `hlctrl-core` /
  `hlctrl-compose` / `hlctrl-tui`. Compose surface in §5.1. Node surface: the
  helper-backed file, dataset, docker-image and lock commands (`file-list`,
  `file-read`, `dataset-destroy`, `lock-status`, ...) and
  `hlctrl privileges --check | --update | --status`.
- **`hlctrl-mcp`** (binary, MCP server) — thin: MCP protocol/transport → the
  *same* `hlctrl-core` calls.
- **`hlctrl-test-harness`** — shared integration-test harness.

`hlctrl-core`, `hlctrl-mcp`, `hlctrl-compose` and `hlctrl-validate` depend on
`hlctrl-priv` (library only). `hlctrl-priv` depends on no other workspace crate. Every other binary depends on `hlctrl-core`;
`hlctrl-cli` additionally depends on `hlctrl-compose` and `hlctrl-tui`.

**Why the MCP server and the CLI are separate binaries:** keeping the server its
own entrypoint means it is impossible to accidentally spin up an MCP server from
the CLI tool.

### 2.2 Node side

On every managed node:

- **The helper** runs as root and serves a **closed set of typed operations**
  (files, directories, secrets, locks, ZFS, btrfs, mounts and NFS state,
  docker, compose). No operation runs a caller-chosen program or takes a
  caller-chosen flag; every operation is a fixed command shape with typed
  holes. The tool-to-operation mapping is in `operation-safety-architecture.md`;
  what a node must grant is in `filesystem-privileges.md`.
- **Activation.** `hlctrl-priv.socket` listens on `/run/hlctrl-priv.sock`
  (`root:hlctrl`, 0660, `Accept=yes`); each connection runs
  `hlctrl-priv@<n>.service` as root, one process per connection. A process lives
  for one call, or for one lock session. It loads the policy at start, so a
  policy edit applies from the next connection.
- **The `hlctrl` account** is the controller's login. Its only command is the
  forced command `hlctrl-priv relay`, set in a `Match User hlctrl` sshd block.
  The relay connects to the socket and copies bytes both ways; it parses nothing
  and applies no policy. The account has no command, shell or TTY of its own
  and no forwarding of any kind (TCP, stream-local, X11, agent, tunnel), and its
  key is restricted with `restrict,from="<controller ranges>"`.
- **Peer check.** The helper accepts a connection only from `peer_uid` (the
  `hlctrl` uid, declared in the policy) or root, read with `SO_PEERCRED`.
- **Node policy** is `/etc/hlctrl/policy.yaml`, written by the NixOS module or
  the Ansible role, root-owned, and not writable through the helper. It declares
  the roots the helper may touch, the path and dataset allow/block lists, the
  redaction rules, the compose pull budget and the update, snapshot, sanoid
  and btrfs settings: the node's facts and the floor every caller shares,
  nothing per caller. The compose content rules are compiled into the helper
  and judged by the caller's role (§6.3). Any unknown key fails the load; a
  key that would hold per-project allowlists (`exec_into_privileged`, `bind`,
  `compose.grants`, `compose.networks`) fails with an error naming where
  that content goes. There is no `fs_rules` in `nodes.yaml`: an inventory that carries the
  key fails to load.
- **Locks** are `flock(2)` files under `/run/hlctrl-priv/locks` (tmpfs), held by
  the helper process and released by the kernel when it exits. Keys are
  `project` or `dataset`, shared or exclusive, acquired in one global order. A
  mutating operation takes its own implied keys; a multi-step sequence opens a
  `lock.session` and holds its keys for the life of the connection. Holder
  records let `lock.status` (tool `homelab_lock_status`, `hlctrl lock-status`)
  name who holds a key.
- **Path safety.** Every path is a `{root, rel}` pair resolved with `openat2`
  (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`) from a root
  directory fd; symlinks and hardlinked targets are refused, and the crate bans
  path-taking `std` filesystem calls by lint.
- **The floor.** Compiled in and not relaxable by policy or by approval;
  `hlctrl_priv::floor::refuses` is the one table of which rule binds which
  role. It binds **every caller** (admin and tenant alike) on: a project's
  `secrets/` directory, well-known secret file names and private-key content
  (write-only: written through `secret.*`, never read back or hashed);
  `/run/secrets`; `/proc`, `/sys` and `/dev` (a read there has side effects or
  blocks the helper); any write under a `.zfs` or `.snapshots` directory or
  that mutates `**/docker/system/**`; and any change to the helper's own files
  (`helper_integrity`: its binary, policy, state, units and credentials,
  changed only through the state repo and `helper.update`). The filesystem
  layer adds a write through a symlink or hardlink, a dataset mountpoint
  outside the policy roots, creating or destroying a pool root, and the
  setuid/setgid bits. **Reads** of snapshot directories, `docker/system` and
  the helper's own files are refused to a tenant and allowed to an admin
  (credentials excepted). An admin's write of a path no `fs.allow_paths`
  entry covers, outside the roots or in a root the entries leave out, is not
  floor: it asks the owner (§6.2, trigger `write_unlisted_path`).
- **Registry auth.** The helper runs `docker` as root with
  `DOCKER_CONFIG=/root/.docker`; pulls use the credentials in the node's
  `/root/.docker/config.json`, installed by the module or role. The helper does
  not use those credentials itself, and hlctrl never sends a pull credential to
  a node.
- **Runtime requirements:** Linux 5.11 or later (`openat2`, `close_range`),
  `fs.protected_hardlinks=1`, and no mount-namespace options on the service
  unit (ZFS mounts must propagate to the host).

### 2.3 Controller side

- **Transport.** `SessionPool` (`ssh_pool.rs`) holds one native-mux
  `openssh::Session` per `(user, host)`, spawned `-M -f -N`. Each helper
  connection is one session channel on it running `hlctrl-priv relay`; a call
  holds its channel for one request and a lock session holds it until dropped.
  A per-host permit cap (`SSH_MAX_CHANNELS_PER_HOST`, default 8) keeps the
  controller below sshd's `MaxSessions`; `SSH_CHANNEL_WAIT_SECS` (default 60s)
  sets how long a helper call waits for a free channel before returning
  `channels_exhausted`. Host-key policy: §6.6.
- **`PrivClient`** (`hlctrl_core::priv_client`) — `call`, `call_streaming` and
  `session(keys, wait, holder)` over a pooled session, with typed params and
  results per op. The SSH user is the single global `HL_SSH_USER` (default
  `hlctrl`), not `nodes.yaml`'s per-node `ssh_user` (the human login, which
  never reaches an ssh invocation). Callers reach it through
  `SshRunner::priv_client(host, user)`; a runner without a pool answers every
  call with `helper_unavailable`.
- **The caller's role on every request.** Each op that judges or touches
  content carries a required `role` in its params: `admin`, or a `tenant`
  with the projects the call is authorized for and an allowance
  (`docs/node-privileged-helper.md` §4.7). The CLI is always
  `admin`; `hlctrl-mcp` maps an operator principal to `admin` (trusted
  automation, an operator client whose approval gate is `none`, is an operator
  and so an admin too) and a grant principal to a tenant, never to `admin`. The
  tenant is confined to the
  call's own projects (none for a dataset, subvolume or root path outside a
  project) and carries the allowance resolved from the `Authorized` witness
  (`role.rs`, §6.1): the `compose` allowances of the grant's rules covering
  the call's project, plus `server.yaml` `shared` for the node. A request
  made before any witness (discovery, the image check) carries a tenant with
  an empty allowance (`Principal::caller_role`).
  `hlctrl_core::caller::CallerRole` threads that choice from each edge to
  every params constructor; a code path that does not know its caller does
  not compile. The helper judges on the role: a tenant is held to its
  projects and allowance (compose, exec, logs, `secret.*`), to the floor's
  tenant-only rules on paths and files (reads of snapshot directories,
  `docker/system`, the helper's own files; no absolute path), and to the
  strict ZFS rules (no property in the node's reserved retention namespace
  and no owner-only property, `pre-*` snapshots
  only for a rollback or snapshot destroy); an admin meets the floor alone.
  The ops whose rules do not differ by role (`proc.*`, `nfsd.*`, the destroy
  session's steps) decode the role and judge both alike.
- **Node policy on the controller.** `PrivClient::policy()` fetches the node
  policy with `meta.policy_get`, re-validates it with the helper's own loader,
  and caches it beside the `meta.hello` result for the pooled session; a changed
  `policy_digest` refetches it. `hlctrl_core::node_policy::NodePolicy` builds the
  controller's `PathGuard` from it and maps an absolute path to its
  `{root, rel}`. The result carries the policy's roots and `fs`, and of its
  `snapshots` section only `ttl_property`, from which the server tells which
  properties of an admin's dataset create are in the reserved retention
  namespace (trigger `dataset_props`). Controller-side checks are early errors
  only; the helper is authoritative. A policy that fails validation is
  `node_policy`.
- **Redaction stays on the controller.** The helper returns raw file content;
  the controller masks it with the policy's `fs.redact` rules before anything
  reaches an agent. No tool returns the policy or its block lists.
- **Registry client.** `docker manifest inspect` is not a helper operation. The
  update check asks each image's registry from the controller process (§3.2),
  taking the local image's platform and digests from `docker.image_inspect`.
- **Errors keep their structure.** A helper error arrives as `HlError::Helper`
  carrying `{code, kind, message, data}`, or as a typed variant (`Denied`,
  `NotFound`, `Locked`, `StaleRead`, `ValidationFailed`, `Schema`,
  `InvalidInput`, `UnsupportedOperation`, `NodePolicy`); a call the client
  refuses on a schema mismatch is `HelperSchemaMismatch`. It is stringified only
  at the CLI renderer and the MCP error envelope. The envelope adds a policy
  refusal's fixes (`hints`, from `hlctrl_core::hints`, keyed on the `denied`
  rule or each `bind_denied` violation's rule) beside its fields, never in
  place of them. A **tenant**'s content refusal (`bind_denied`, or `denied`
  rule `standards`) is annotated where the refusal is raised, with the
  caller's role in hand (`hlctrl_core::consulted::annotate`: the file-write
  gate, the lifecycle tools, the compose dispatch, the MCP standards check):
  `data.allowance` holds the shape of the allowance the call carried for the
  project (entries, per entry its service count and field names with value
  counts, never a value), its text ends the message, and `hints` gains one
  `allowance` entry. Each violation's `lift` (`floor`, `allowance:<field>`,
  `baseline`, `listed`) is computed by the helper's tenant decider
  (`hlctrl_priv::compose::decide`), which alone knows the trail. An admin's
  errors are never annotated.
- **Unreachable vs. helper unavailable.** A failure to reach the node or open a
  channel is an SSH error and classifies `unreachable` (a caller may skip the
  node). A channel that ends before the first response byte is
  `helper_unavailable` (the helper is not installed or not listening) when the
  relay exited 69 (`RELAY_EXIT_UNAVAILABLE`) or the pooled session is still up;
  otherwise the transport was lost and it is `unreachable`. A channel lost after
  the request was sent and before the final response is `unreachable` with
  `outcome_unknown`. `helper_unavailable` is never `unreachable`.
- **Version skew.** `meta.hello` returns the protocol range, helper version,
  platform, features, op list, policy digest and, per op, digests of its params
  and result schemas (from the `proto-schema.json` each build embeds; nothing is
  maintained by hand). The client compares them with its own against a hello
  cached per pooled session, before each call. An op whose params digest
  differs, or whose result digest differs and which is mutating or whose result
  the client decodes strictly, is refused before anything is sent, as
  `helper_schema_mismatch`; ops whose digests match are unaffected. Before
  refusing (and before calling against a hello without digests) the client
  re-fetches `meta.hello` once, at most once per ten seconds per session, so an
  updated helper binary is picked up without a reconnect. A lock session
  (`PrivSession`) is bound to the hello current when it opens — revalidated
  before its connection is opened when it refuses any op — and checks every
  call against that hello alone, since its connection stays served by the
  helper process it started with. Every other
  incompatibility (protocol outside the helper's range, catalogue ops missing
  from the helper's list, a hello without digests, a result-only difference on
  a read-only op with a tolerant decoder) is a warning, and the call
  proceeds; a missing op then fails with the helper's typed
  `unsupported_operation`. A different helper build version alone is
  informational. Spec: §4.6 of `docs/node-privileged-helper.md`.
  `hlctrl privileges --check` calls `meta.hello` on each enabled node
  with a helper (a node marked `helper: false` in the inventory, such as the
  firewall, is reported skipped, not contacted) and fails the check on an
  unreachable node or an unavailable helper.
- **Helper updates.** A node's helper replaces its own binary with the `helper.update` op
  (§11.2 of `docs/node-privileged-helper.md`), reached by
  `hlctrl privileges --update` and `homelab_helper_update`; `homelab_helper_status` and
  `hlctrl privileges --status` read the version and update state. The node opts in with an `update` section in its policy: the
  GitHub releases download base (`releases_url`) and the Ed25519 public key that releases
  must be signed with. On a Debian node the helper downloads the asset
  `hlctrl-priv-x86_64-unknown-linux-musl` of release `v<version>` and its `.sig`,
  following GitHub's one redirect from `github.com` to its asset storage host and no other,
  verifies the signature before executing anything, runs the release's `--version` and
  `check-policy`, keeps `<binary>.prev` and renames the new binary over its own; the next
  connection runs it. On a NixOS node it starts `nixos-upgrade.service` and the controller
  polls until the helper reports the version and the unit has finished. All callers
  share `hlctrl_core::helper_update::update_node`: only a helper behind the target is sent
  the op (one at or past it, or with a version that is not `X.Y.Z`, is left alone), and an
  update that changed the node without ending clean (the new binary not answering as the
  version, or the upgrade unit failing after the switch) is reported `unverified` with a
  rollback hint and logged in the changelog, as a completed one is. The release workflow signs the helper it
  publishes (`HLCTRL_SIGNING_KEY`). Because the pinned
  key is in the node policy, which `policy.sync` can change, it is as pinned as write
  access to the configuration in the state repo; on a node that pins signing keys
  (`/etc/hlctrl/allowed_signers`, §11) it is as pinned as those keys. At startup, after the policy reconcile, the server updates each
  helper that is older than its own version, so a server release brings its nodes with it;
  a node whose policy has no `update` section has not opted in and is skipped, as is a
  helper that predates `helper.update` (bootstrapped with `update-binary.sh`). Results are
  in the startup report of `/healthz`. Each node it updated is then reconciled again, so a
  `policy.sync` the old helper refused (an op whose schema changed is refused before it is
  sent) runs on the new one in the same startup. There is no update retry: a node not
  updated at startup (unreachable, or the update failed) is updated at the next server start
  or by hand with `hlctrl privileges --update`. `packaging/ansible/update-binary.sh`
  is the way to update a helper that predates the op.
- **Which nodes have a helper.** Every inventory node does unless it sets
  `helper: false` (default `true`). Multi-node docker and helper scans
  (`which`, `status`, `privileges --check`) skip such a node
  and never contact it. An operation that names one node
  (`hlctrl_core::node_ops::node_client`: the docker image and exec tools, the lock status
  tool, the helper update and status tools, and their `hlctrl` commands) refuses such a node before contacting
  it, `not_found` with `data.reason: no_helper`. `docker_root` is not the signal: it is
  optional on a docker node and only feeds the compose-path fallback.
- **Proposals** (`crates/hlctrl-mcp/src/proposals.rs` and `proposals/`; MCP-only,
  with no `hlctrl` counterpart, since the state lives in the server's database).
  A grant whose rule gives an op `approval: propose` may not call it; it
  proposes the call, and the owner's approval of the proposal runs it (§6.2).
  Six parts, all behind a `proposals` section in `server.yaml` and a state
  directory:
  - **Store** (`ProposalStore`): proposals, their ordered steps, an append-only
    log per proposal and an FTS5 index of the ones in a final state, in the
    state database. It holds the state machine (every change of state a
    compare-and-swap), the dedupe key, deny cool-off, flap guard and per-grant
    rate cap. It authorizes no one and runs nothing.
  - **Capture/replay dispatcher** (`proposals/dispatch.rs`, `approval::ProposalMode`):
    the server makes a call itself, as the grant, through its own MCP service
    in process, so the call takes the path a client's call takes (visibility,
    reason and changelog refusals, resolution, authorization, audit). A mode
    that only this dispatcher can set (it rides in the request's extensions,
    never in its arguments, `_meta` or headers) makes it a *capture*, which
    stops at the call's first approval settle point before anything acts and
    leaves the ops, the resolved target and a digest, or a *replay* of an
    approved step, which re-resolves everything and compares the digest at that
    same point.
  - **Executor** (`proposals/executor.rs`): the owner's decision on a pending
    proposal and the background replay of an approved one, step by step as the
    grant, with the expiry sweep and the start-up sweep that marks a run the
    server did not finish `interrupted`.
  - **Notifier** (`proposals/notify.rs`): best-effort Matrix notices and signed
    callbacks to the agent system that proposed.
  - **Dashboard** (`proposals/dashboard.rs`): the HTML page on which the owner
    decides, on a listener of its own (§6.1). For a pending compose `down` or `rmi`
    it reads the nodes, with the admin's role, for the stopped containers that
    would lose a network, and shows that to the owner only.
  - **Wiki index** (`proposals/index.rs`, `hlctrl_core::proposal_index`): with a
    state clone, every change into a final state queues the proposal in its own
    transaction, and a background drain writes one document per proposal to the
    state repo's `proposals/<id>.md` through the write guard, best effort (an
    unreachable remote leaves the queue to a later round; a document that fails
    on its own is deferred without holding up the rest). `homelab_proposal_search`
    ranks those documents through the wiki, resolves each hit by id against the
    store and, short of the limit, fills in from the FTS5 index behind the wiki's
    hits; the FTS5 index answers alone when the wiki is unconfigured or fails.

---

## 3. Deployment

Runs as a **Docker container on a control-plane node** — a flat compose service
like everything else, **not** a bare-host process, with its own data directory
(e.g. a ZFS dataset) for its state; the deployment `compose.yaml` lives with the
node's other deployed services.

- **Network:** internal-only HTTP (MCP streamable HTTP), **never internet-exposed** — behind the
  node's reverse proxy under an internal host name (e.g.
  `homelab-ctrl.node-1.example.org`; internal DNS only, tailnet/LAN reachable).
  The name is the *service*, not the protocol; a wildcard certificate for the
  node's subdomain covers it.
- **Packaging:** the `homelab-ctrl` repo holds the source + `docker/mcp/Dockerfile`;
  CI builds and pushes the image to GHCR (`ghcr.io/st0nefish/mcp-homelab-ctrl`) on every source change to `master`
  (`:dev`, `:sha-<commit>`) and moves `:latest` only when a release is
  published; the deployment's compose pulls it. The node helper is a separate artifact:
  the release workflow publishes the static musl `hlctrl-priv` binary the VM suite
  tested (never rebuilt) and its checksum, signature and signing public key
  (`hlctrl-priv-release-key.pub`) as release
  assets for the Ansible role and `helper.update`; the NixOS
  module builds it from source (`flake.nix`). Node packaging lives in
  `packaging/`.
- **Health:** the image ships a Docker `HEALTHCHECK` against the unauthenticated
  `GET /healthz` route (§6.1, TOOLS.md's Configuration section). The same
  route is the target for a reverse-proxy backend health check; that wiring
  lives in the deployment's compose, not in this repo.

### 3.1 How it reaches nodes — through the helper, as `hlctrl`

The container uses **no docker contexts and no path-equivalent bind mounts**. It
opens a session as `hlctrl` and talks to the node helper through the relay
(§2.3); the helper reads the compose file where it already lives on the node and
runs `docker compose` itself. The connection user is a **single global value** —
`Config::deploy_user`, from `HL_SSH_USER` (default `hlctrl`).

What the container holds (the standing credentials of §6.5):

- the **`hlctrl` SSH key** (§3.2) — its standing node access, valid only for the
  relay;
- a **scoped git push credential** (`HL_STATE_TOKEN`), authorized on
  `homelab-state` only, for changelog landing (§7) and the other tool commits
  (§11). It can write the whole repo, so what keeps the server off the
  configuration in it is the write guard every commit passes (§11), not the
  credential;
- **server-side secrets:** the base-auth token, a **1Password service-account
  token** (`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`, `read_items` on one vault
  — §6.5) used to resolve `op://` references for
  `homelab_secret_set` and, when configured, to fetch the SSH key, the git
  token and the webhook secret once at startup (§3.2, §6.5), the **webhook HMAC secret**
  (`HL_STATE_WEBHOOK_SECRET`) that authenticates
  incoming Gitea push notifications, and, when the infra-issue tools are enabled, a **Gitea API
  token** (`HOMELAB_MCP_GITEA_TOKEN`) that files issues and labels in one
  configured repository (`HOMELAB_MCP_INFRA_ISSUE_REPO` on
  `HOMELAB_MCP_GITEA_URL`) and reads back-links only in that repository and
  those of `HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS` (TOOLS.md §Configuration;
  the CLI's `infra-issue-file` / `infra-issue-search` read the same variables),
  and, when `homelab_changelog_search` is configured, a **wiki bearer token**
  (`HOMELAB_MCP_WIKI_TOKEN`) for the private mcp-md-wiki instance at
  `HOMELAB_MCP_WIKI_URL` that indexes the state repo's `changes/` and `proposals/`
  directories (TOOLS.md §Configuration, Changelog search wiki; `homelab_proposal_search`
  ranks the proposal index through it; `hlctrl changelog search`
  reads the same variables; the wiki is optional, and without it that tool
  answers from the keyword fallback; the controller calls it directly over HTTP,
  read-only, not through the node helper, and sends the token to the
  configured host only, following no redirect),
  and, when `homelab_logs` reads Loki, an optional **Loki bearer token**
  (`LOKI_TOKEN`) for the instance at `loki.url` in `server.yaml` (TOOLS.md
  §Configuration, Loki; `hlctrl logs` reads the same token and the `loki` key
  of its state clone's `server.yaml`; on `--source auto` a setting it cannot
  load is a stderr warning and Loki disabled, on `--source loki` an error).
  Loki is optional: without it
  `homelab_logs` reads `docker.logs`, and only a request that needs Loki is
  `loki_unavailable`. The controller calls Loki directly over HTTP
  (typically an internal URL such as `http://loki:3100`), read-only, not
  through the node helper;
- **policy:** the per-op `require_reason` and `changelog` table
  (`crates/hlctrl-mcp/src/policy.rs`) defaults to no reason anywhere for an
  admin (a grant's change always needs one) and to the built-in changelog
  defaults (§7), and is operator-configurable via
  `server.yaml` in the state clone, with global and per-project
  overrides, validated and swapped at run time on a push (below); the same file
  holds the optional, non-secret `loki` section (Loki's URL), validated with
  it and followed on every reload: the server builds its Loki client from
  the section of each policy before putting it in force, refuses a reloaded
  file whose client cannot be built as an invalid one, and runs reloads one
  at a time under one lock, storing the policy and then the client (a
  `homelab_logs` call racing a reload sees the old pair or the new section,
  with at most one call straddling the two stores); a reload that fails keeps
  both. A client that cannot be built at startup leaves Loki disabled
  (logged; every other tool works) until a reload of a changed file or a
  restart. `loki` is a `server.yaml` key: an `hlctrl-mcp` that does not
  define it refuses the file, an `hlctrl` that does not reads no Loki
  setting; every write tool, including `homelab_compose` and
  `homelab_changelog_add`, resolves its gate through this policy engine.
  Its `approval` section decides how an admin's call is approved (§6.2), and
  its `shared` section is the set of items every tenant may use outside its
  projects (§6.1), and its `trusted_projects` section the projects in
  trusted mode for tenants (§6.1); `require_reason` is enforced separately.
- **descriptions:** the server instructions and the tool and parameter
  descriptions have shipped text (`SERVER_INSTRUCTIONS`, the `#[tool]`
  attributes and parameter doc comments in `crates/hlctrl-mcp/src/main.rs`)
  and an optional per-deployment override file
  (`HOMELAB_MCP_DESCRIPTIONS_FILE`, `descriptions.rs`), validated against the
  registered tools at startup and applied at `tools_for` and `get_info`,
  independently of per-principal visibility and approval flags (TOOLS.md
  §Description overrides).

No NFS mounts, no docker contexts, no socket bind — just SSH out as `hlctrl`.

The container holds one local clone (`state_root`, §11) of `homelab-state`: the
inventory, `server.yaml` and the node policies (the human admin's, never written
by the server), and the tool-owned `changes/`, `baseline/` and `proposals/`. It is kept current
by one Gitea push-webhook route, `POST /webhook/gitea`, with one hook on the repo.
It verifies the `X-Gitea-Signature` HMAC under the webhook secret (`401` on a
missing or bad signature; a signed payload whose `repository.full_name` names
another repository, or none, `403`), and de-duplicates on the delivery UUID
(unsigned, so it collapses Gitea's redeliveries rather than preventing replays;
the pull takes the branch head from `origin`, never a commit the payload names),
answers 200, and then handles the push in a
spawned task. Under the lock that guards reads it records HEAD, runs
`git pull --ff-only` on the clone and diffs the changed paths. A push whose
changed paths are **all** tool-owned (`hlctrl_core::git::tool_owned`: under
`changes/`, `baseline/` or `proposals/`, which is what the server's own and the CLI's commits
are) is only pulled — nothing is reloaded and no node is contacted, so a tool
commit never triggers an apply. Any other push is **applied**, as is one that
changed nothing because an earlier delivery already pulled it. Those pulls, and
the same pull once at startup (below), are the **only** things that write to the
clone's working tree: changelog landing (§7) builds its commit out of tree and
never touches HEAD, the index, or a checked-out file, and every commit the
server makes goes through the write guard (§11). The route is mounted
unconditionally but fails closed —
every request 503s until the webhook secret is set. Delivery UUIDs are deduplicated in memory for 5 minutes so
a retried delivery doesn't double-pull, and each pull is bounded by a 30s
timeout so a stalled fetch can't wedge the read side.

The changed paths of an applied push are routed to nodes only: `nodes/<host>/**` is
`policy.sync` on that host's helper (the host is resolved against the
inventory); every other path asks for nothing. After every successful pull
of an applied push, whatever changed, the server runs its own checks: the sha256 of
`server.yaml` against that of the last successful load (when it
differs the file is parsed and validated, then the live policy swapped,
with the Loki client its `loki` section names (built first; a reloaded file whose
client cannot be built is invalid); an
invalid file keeps the previous policy and Loki client and is reported as a failed
`server_config` step, again after every later push until it is fixed), and
that the inventory still loads (it is read from disk per use, so there is
nothing to swap; a failure is a failed `inventory` step). If the diff of the
pull fails (a failed `diff` step), the changed paths are unknown and every
helper node is reconciled as at startup (digest compare, sync where they
differ). A push that changed the inventory (`inventory/**`) then does the same
for every helper node it did not already sync, once its routed syncs are done:
the inventory is what names, enables or moves a node, so a node enabled by such
a push takes up the policy the repo already holds for it instead of waiting for
the next start. In that compare a helper node the repo has no policy file for
is a skipped step, not a failed one: having no `policy.yaml` is its normal
state. A clone that is absent, or a pull that fails, applies nothing: the apply
stops at its failed `pull` step and the policy in force stays.

A missing `server.yaml` means the same on a running server and after a
restart: once a file has been loaded, its policy stays in force until a file
that parses replaces it. Every successful load copies the file to
`server.yaml.last-good` in `HOMELAB_MCP_STATE_DIR`; a start that finds the
file absent loads that copy (and `/healthz` reports `server_config:
last_good`, degraded), and a pull that finds it absent keeps the policy in
memory and reports a failed `server_config` step (`absent`). The built-in
defaults are in force only when no file was ever loaded, and their absence
is then no failure. An empty file restores the defaults on purpose. Without a
state directory there is no copy, so a restart with the file absent starts on
the defaults. Grants are not in this file: it holds `require_reason`,
`changelog`, the `approval` section, the `shared` set and `loki`.

The server's own reads of the clone (the inventory, `server.yaml`, the changelog)
happen under that lock; the node syncs run after it is released, since
`policy.sync` reads nothing of the server's clone and a slow node would
otherwise stall every tool that reads it. A node that is disabled or has no
helper is reported and not contacted; an unreachable node is reported and
does not stop the others. A host the inventory does not name is never
contacted: when its `nodes/<host>/` is gone from the clone (a
decommission), or only the retry set still named it, it is skipped as
`node_removed`; otherwise it is a failed `unknown_node` step, reported once.

Because the apply runs after the 200, its outcome is not in the HTTP response
(and Gitea does not redeliver it): every step is recorded in the audit log
under the system principal and in the `tracing` output (`delivery`,
`old_head`, `new_head`, `action`, `target`, `outcome`), and `/healthz` reports
the last apply and, separately, the last tool-only pull
(`crates/hlctrl-mcp/src/propagate.rs`). The server also reconciles at startup
(in the background), so a push whose webhook was
missed while it was down converges then: it first runs the apply's pull of the
clone and its checks (`server.yaml`, the inventory), then, for every enabled helper
node, compares the policy digest the helper reports (`meta.hello`'s
`policy_digest`, the same `sha256:<hex>` as `meta.policy_get`, and answered by
a helper whose policy does not load) with the sha256 of
`nodes/<host>/policy.yaml` in the clone, and runs `policy.sync` on a
mismatch; a node without that file is a failed step. A failed pull still
reconciles, against the clone as it is. The startup reconcile is kept as the
last apply (delivery `startup`). A webhook contacts the nodes whose own
`nodes/<host>/` changed in the push, plus the retry set: the nodes
whose sync failed or could not reach them in the previous apply that reached
its node phase, or in the startup reconcile (a failed pull keeps the earlier
set). A failure only a push can fix (`unknown_node`, `no_policy_file`,
`invalid_input`) is not retried. An applied push touching no node's directory
contacts only the retry set, and a push that changed the inventory then
compares every helper node it did not already sync, syncing the ones whose
digest differs (there a node without that file is a skipped step, not a
failed one); a tool-only push contacts no node. A node that reconnects is synced
by the next push (as part of the retry set), by a push of its own policy, or
at the next start, not on the reconnect itself. A node's own clone is shallow and sparse (its
directory of the state repo only) and is fetched by the helper, not by the server
(§11; `docs/filesystem-privileges.md` §2.4).

### 3.2 Remote node identity and registry auth

homelab-ctrl authenticates to nodes as the dedicated **`hlctrl` user**. A single
shared, necessarily *file-based* key authenticates to each node (the rest of the
homelab uses the 1Password SSH agent, which a container cannot use), so it is a
standing on-disk credential and should be scoped and rotated accordingly. It
mounts as a container secret, or is fetched from 1Password at startup
(`SSH_IDENTITY_OP_REF`) and written 0600 to a directory on tmpfs, so it never
reaches a disk layer or a snapshot (TOOLS.md, Startup secrets from 1Password).
On the node the key is installed as
`restrict,from="<ranges>" <key>`, so it opens only the relay and only from the
controller's source ranges. The host comes from inventory (`nodes.yaml`
`ssh_host`). Provisioning the account, the sshd block, the policy and the helper
on a node is the NixOS module / Ansible role's job (`packaging/`); a per-node
key remains possible with a per-node `IdentityFile` in the container's
`ssh_config`.

- **Pull auth is the node's.** `docker compose pull` runs on the node through
  the helper, with `DOCKER_CONFIG=/root/.docker`; the credentials are those of
  `/root/.docker/config.json` there, installed by the module's `registryAuthFile`
  or the role's `hlctrl_priv_registry_auth_json`. A GHCR
  credential should be a `read:packages`-only token, separate from CI's
  image-push token so rotating one never touches the other. The token's name and where it is stored
  are operator records and are not verified here.
- **The update check's registry auth is the controller's.** `hlctrl compose
  check --registry` and `homelab_check` with `registry` ask each image's
  registry for its manifest from the controller process itself (the CLI's
  machine, or the MCP container), never from the node. The controller reads
  registry credentials from a docker-format auth file
  (`{"auths": {"<registry>": {"auth": "<base64 user:password>"}}}`, or
  `username`/`password`) named by **`HL_REGISTRY_AUTH_FILE`**; unset, every
  lookup is anonymous, and a file that cannot be read or parsed fails the
  check before anything is asked. A read-only pull token is all it needs;
  in the MCP container the file mounts as a secret. Registries are asked
  over HTTPS only, except those listed in **`HL_REGISTRY_INSECURE`**
  (comma-separated `host` or `host:port`, exactly as written in image
  references), which are asked over plain HTTP; a plain-HTTP token realm is
  refused for any other registry. An image on a loopback registry
  (`localhost`, `127.0.0.0/8`, `::1`) names the node's own registry, which
  the controller cannot reach, and is reported `check_failed` /
  `node_local_registry` without a request.

### 3.3 Locks and concurrent writers

The helper is the one place that locks a node. Every writer that goes through it
— file and secret writes, compose operations, dataset operations — is excluded
per project (or per dataset) by the helper's flock, so two MCP calls, or an MCP
call and a CLI call, cannot interleave on one project. A lock held by another
caller surfaces as `locked`, naming the holders. A file or secret write waits at
most 5 s for its lock; an operation that takes its own keys waits at most 30 s.
Anything that is not a helper caller — a root shell on the node, or a tool that
edits files directly — takes no part in this exclusion.

---

## 4. Knowledge distribution — layers

| Layer | What | Mechanism |
| --- | --- | --- |
| Durable knowledge | architecture, conventions, deploy patterns | the operator's own documentation or knowledge base; this repo holds none of it |
| Live operational reads | inventory, discovery, status | the MCP read tools |
| Changelog writes | record homelab changes | the MCP changelog tool (git-backed, §7) |

---

## 5. Tool surface

Full MCP verbs, args, and return shapes are in [`TOOLS.md`](TOOLS.md); this
section covers the classification, auth tiers, and the `hlctrl` CLI compose
surface. The safety contract (operation catalogue, reversibility, path guard,
bind policy) is in [`operation-safety-architecture.md`](operation-safety-architecture.md).

### 5.1 `hlctrl compose` CLI

The CLI binary exposes a `compose` subcommand backed by `hlctrl-compose`:

```text
hlctrl compose <op> [<SERVICE> | --node <NODE> | --all-nodes]
              [--include <glob>]... [--exclude <glob>]...
              [--concurrency <N>] [--node-concurrency <N>]
              [--json | --no-tui] [--reason <TEXT>]
```

- **Operations (`op`):** `up | down | pull | start | restart | stop | kill | rebuild | rm | rmi | check`
  - **`kill`:** sends `--signal` (a closed set, default `KILL`) to the
    `--services` named; nothing is removed.
- **Target selection (exactly one):** named `<SERVICE>` (resolved via `which`),
  `--node <NODE>` (all projects on that node), `--all-nodes` (all enabled nodes
  with a `docker_root`). `--include`/`--exclude` glob filters apply on top.
- **Changelog:** `--reason` writes one changelog entry per project that
  succeeded (as `homelab_compose`, with the same body), after the run in every
  rendering; the routine `pull`, `start`, `stop`, `restart`, `rm` and `rmi`
  write one only with `--changelog`, and `--no-changelog` writes none (§7). A
  failed entry warns on stderr and never changes the exit status. `check`
  ignores it.
- **Concurrency:** `--concurrency` (global cap, default 4) and
  `--node-concurrency` (per-node cap, default 2). The scheduler always acquires
  the global semaphore before the per-node one.
- **Rendering:**
  - Default (stdout is a tty): interactive ratatui TUI fed by `RunEvent` stream.
  - `--json`: NDJSON, one object per line (implies `--no-tui`): each `RunEvent`,
    after the lines a removal says before it runs, which are not events: its
    `target`, and for `down` and `rmi` one per project with `stopped_users`.
    A `completed` result whose helper call failed before compose ran carries
    `error`: the failure in the MCP error envelope (`{"error": "<code>",
    "message", ...}`, e.g. `unreachable`, `locked` with `holders`, `denied`
    with `rule`), so a consumer branches on the code, not on `stderr` text.
  - `--no-tui` (or non-tty stdout): headless plain-text event lines + summary.
- **`check` op:** queries image digests (container vs local vs registry) and
  reports staleness; does not use the scheduler or TUI.

Other CLI commands over the helper: `hlctrl file-list`, `file-read`,
`compose-read`, `storage`, `dataset-destroy`, `lock-status`, the node-helper file,
dataset and docker-image commands and `hlctrl privileges --check`
(§2.3).

### 5.2 MCP read surface

Gated only by base server auth (§6.1). No approval prompt.

- `homelab_which` / `homelab_status` — locate a service across nodes /
  multi-node container listing (fixed read; **no generic docker passthrough**).
  `homelab_which` also details each matched project (directory, storage,
  dataset, services, mounts, networks, drift, the next calls) and classifies an
  absolute path (project, service bind, dataset, directory, file or none).
  Its storage answers come from the helper's `storage.identify` and consult
  no node policy (§6.3, *What a call may touch*).
- **k3s nodes.** A node whose inventory entry says `kubernetes: true` is asked for its k3s
  workloads too (the helper's `kube.*` ops, `hlctrl_core::kube`), beside Docker or alone.
  `homelab_which`, `homelab_status`, `homelab_logs`, `homelab_inspect` and
  `homelab_node_stats` show them to an operator, in fields of their own. They are never
  `matches`, so no Docker tool can resolve to a pod. A name
  both engines have is `ambiguous` for a log read or an inspection until `engine` picks one.
  The `homelab_k3s_*` tools change it (`hlctrl_core::kube::write`, `hlctrl k3s`): an
  application, one kustomize directory, is rendered and judged by the helper, diffed by the
  API's dry run and applied as decided; a workload is restarted or scaled; a command runs in a
  pod or a job. What runs is the baseline: an admin is asked about what a change newly
  reaches, a tenant is refused it. Neither engine starts what the other runs under the same name
  unless the admin says so. A grant, or an OAuth client restricted to rules, reaches
  the namespaces its `namespace` rules name (`k3s::scope`) and no other; a `node` or `project`
  rule covers none. The helper reads with one credential and writes with another, which holds
  only in the namespaces a cluster admin opened.
- `homelab_describe` — the full definition of a project, service, network,
  volume or dataset, with no environment or `.env` value and every secret
  redacted.
- `homelab_nodes` — static inventory (from `nodes.yaml`).
- `homelab_check` — image-staleness check (container vs local vs registry digest)
  for one service. Read-only, and deliberately its own tool rather than a
  `homelab_compose` operation: folding it in would force an approval prompt
  just to look at whether an update is pending.
- `homelab_logs` — log lines: a service's container logs (the helper's
  `docker.logs`, or Loki for history, `until`, `grep`, `level`, `stream` and a
  day-unit `since`), or a node's host journal (Loki only: `node`, optionally
  `unit`). `source` (`auto`, `docker`, `loki`) picks the source, and a Loki
  failure is never replaced by `docker.logs`. Loki is optional: `docker.logs`
  is the log path that always exists, and without Loki only a request that
  needs it is `loki_unavailable`. The controller queries Loki directly over
  HTTP, read-only; no helper op is involved. Known secret values are scrubbed
  from `docker.logs` by the helper as it streams. Loki lines are not scrubbed
  by the controller or the node: whatever the deployment's log shipper redacts
  before it ships a line is all that is removed, so they are returned as Loki
  holds them, and a node that is down does not stop the read.
- `homelab_inspect` — a fixed subset of one container's `docker inspect`
  (state, health, env, mounts, networks, restart policy). Env values a
  dotenv file under the project's `secrets/` assigns are withheld by the
  helper (counted in `env_withheld`), every known secret value in the rest
  is scrubbed, and the controller masks what remains by name and shape. No
  exec.
- `homelab_dataset_list` — enumerate ZFS datasets (with `child_count`, `recursive`, `parent`) or btrfs subvolumes on one node.
- `homelab_dataset_for_path` — the ZFS dataset that owns an absolute path.
- `homelab_dataset_destroy_preflight` — the read-only facts a dataset destroy
  re-verifies.
- `homelab_snapshot_list` — a dataset's snapshots (optionally its descendants')
  with age, transaction group and user holds.
- `homelab_sanoid_get` — a node's sanoid configuration for one dataset (read;
  needs `sanoid.config` in the node policy).
- `homelab_dataset_diff` — what changed in a dataset between two of its
  snapshots (`zfs diff`); never against the live filesystem.
- `homelab_file_read` — read one file under a service's directory or (by
  `root` + `node`) anywhere in a policy root, or list a directory. An admin
  may also address an absolute host path with `node` alone, outside the roots
  too, and reads there are not asked about; a grant is refused that form.
  Content is masked by the node's redaction rules and scrubbed by the helper
  of known secret values (`redactions`; a scrubbed read is no base for a
  write, `scrubbed_file`).
- `homelab_secret_list` — a service's docker secrets as metadata: name,
  kind (`env`, `file`, `private_key` by content, `other`), size, timestamp,
  owner, group, mode and value length; for an env file the key names and each
  value's length. Never content, a hash or a fingerprint.
- `homelab_docker_usage` — a node's docker images or docker disk usage.
- `homelab_docker_volumes` — a node's docker volumes with their compose labels, referencing containers and `orphan` (operator only).
- `homelab_node_stats` — a node's CPU, memory and GPU use over a short window; the process list is the admin's.
- `homelab_lock_status` — who holds the helper's locks on a node.
- `homelab_helper_status` — a node helper's version against the server's, and its update state.
- `homelab_job_status` — a project's jobs (`job.read`): each detached one-off
  container's state, exit code and start and finish times, as the node reports
  them, narrowed to one job by the `job_id` `homelab_job_start` answered. A job
  is recognised from the node's own listing (the project label, the job name of
  its service, docker's one-off label), so a service's ordinary containers are
  never in the answer. Read-only, and it asks nobody.
- `homelab_changelog_list` — list the changelog, or show one entry.
- `homelab_changelog_search` — semantic search of the changelog through a
  private wiki that indexes it (`changelog.search`, base tier, global target,
  never asks anyone): the best-scoring passage of each matching entry with
  the entry's date, summary, nodes and tags from the controller's clone, and
  optional `node`, `tag` and `since` filters (§7). Always listed; without the
  wiki's configuration it answers from the keyword fallback. A grant must list the
  op.
- `homelab_usage` — the service-usage rules (layout, bind mounts, secrets,
  compose, refusals), compiled into the server; served to every grant without
  a rule (§6.1).
- `homelab_infra_issue_search` — keyword search of the configured
  infrastructure-issue repository on Gitea (listed only when it is
  configured).
- `homelab_compose_baseline`, `homelab_compose_standards`, `homelab_drift`,
  `homelab_service_list` — a project's baseline ceiling (§6.3), the compose
  standards findings, the drift of a node's projects against the standards
  and the inventory, and a project's services with their storage. Their
  arguments are in [`TOOLS.md`](TOOLS.md).

### 5.3 MCP write surface

Every mutating tool is server-gated by `require_reason` where configured
(§6.1's policy engine) and, for an admin, by the approval of §6.2 where the
tool's mode asks. A tenant is never asked: a grant either lists a tool's op on
the target (and the call then runs, confined by §6.3) or does not see the tool.

- `homelab_compose` — a bounded `operation` enum (`up`, `start`, `stop`,
  `restart`, `pull`, `rebuild`, `kill`), optionally limited to named services. No
  per-container verbs, no generic passthrough — the enum is the allowlist,
  args are bounded values. A `reason` given for `up`, `rebuild` or `kill`
  auto-writes a changelog entry; the routine `start`, `stop`, `restart` and
  `pull` write one only with `changelog: true` (§7).
- `homelab_compose_remove` — `down`, `rm` (stopped containers) or `rmi`
  (containers, networks and all images of the project's services), split out
  from `homelab_compose` so it can carry the approval flag independently
  (§6.2); `down` and `rmi` act on the whole project, and the tool is never
  grantable on a `container` rule. For an admin no op requires a `reason`
  unless `server.yaml` opts it in; a grant's change always does.
- `homelab_file_edit` / `homelab_file_write` / `homelab_file_attrs` /
  `homelab_file_rename` / `homelab_file_remove` —
  guarded edit, whole-file write or create (or, `kind: dir`, a directory), owner/group/mode change, rename,
  directory creation and removal under a node's policy roots. Writes are in place and keep the
  file's owner, group and mode unless explicitly changed. An admin may also
  address an absolute host path with `node` alone (a grant is refused that
  form); a write of a path no `fs.allow_paths` entry covers, outside every
  policy root (no snapshot is taken) or in a root the entries leave out, asks
  approval (trigger `write_unlisted_path`), while the floor (§2.2) and
  `fs.block_paths` still refuse what they refuse; a grant's such write is
  refused. Changing a policy root
  itself (`homelab_file_attrs` with `path: "."`) is an admin's, behind
  approval (trigger `root_itself`); a grant is refused. A change to a path
  that resolves into the server's own project, however it was addressed, is
  refused for a tenant (`self_target`) and asks an admin's approval (§6.5).
  `server.yaml` `file_rules` pins the owner, group or mode of files by path
  pattern: a content write of a file under an enforcing rule (`hlctrl_core::file_rules`,
  applied in `write_validated`) gives a new file the rule's attributes in place of its
  parent's and corrects an existing one after the write. An admin's explicit
  differing value wins and is reported (`file_rule_notices`); a tenant's is refused
  (rule `file_rule`). The rules bind the tools and the CLI, which share that code,
  not a client of the node helper; the `file_rules` drift check
  (`homelab_drift`, admin only) reports the files that differ.
- `homelab_secret_check` — the dry run of `homelab_secret_set` (admin sessions
  only, not grantable): resolve an `op://` reference with the server's own
  1Password account and answer its length and whether it is a single line,
  never the value; with `key` and `transform` it applies the set's own value
  checks. It writes nothing and reaches no node.
- `homelab_secret_set` — write a docker secret by `op://` reference, resolved
  by the server's own 1Password service account (admin sessions only, not
  grantable; an `always` tool). With `key`, sets a single variable of an env
  file; a `.env` name requires `key`, so an env file is never replaced whole.
  The server's own project asks an admin's approval for it as well (§6.5).
- `homelab_secret_generate` / `homelab_secret_copy` — a random secret the
  node's helper draws, or one service's secret copied to another's on the
  same node by the helper; the value never leaves the node. Both are
  grantable; a copy needs both projects in scope and is never on a `node`
  rule. The server's own project, on either side, is refused for a tenant
  (`self_target`) and asks an admin's approval (§6.5).
- `homelab_secret_wire` — deliver a project's secret to one of its compose
  services by editing the compose file (`env_file`, or `secrets:` with a
  `*_FILE` variable), keeping its comments; no value is written or
  interpolated. Written as a compose-file edit is, content approval and grant
  refusals included.
- `homelab_secret_delete` — delete a whole secret file, or one env-file key,
  on the node after a `pre-` snapshot; nothing of the value is read out. An
  admin is asked before every delete (trigger `secret_delete`); a grant
  deletes within its projects without being asked (project or root rules,
  never a `node` rule).
- `homelab_dataset_create` / `_set` / `_share` — dataset changes from a
  closed property set (`_set` also returns a property to its inherited value);
  `sharenfs` is in the set, with a closed option grammar. The operator also
  sets the reserved and admin-only properties, on `_set` and on `_create`,
  behind approval (`_create` asks only when it gives one); a grant never does.
- `homelab_sanoid_set` / `homelab_sanoid_remove` — edit or remove one
  dataset's section of the node's `sanoid.conf` over a closed key set, behind a
  sha256 compare-and-swap and a sanoid check of the candidate; approval-flagged
  (§6.2).
- `homelab_snapshot_create` — a `pre-<slug>-<timestamp>` snapshot of one
  dataset (non-recursive; not a pool root).
- `homelab_dataset_rollback` / `homelab_snapshot_destroy` — irreversible,
  `pre-*` snapshots only.
- `homelab_dataset_destroy` — `zfs destroy -r` of a dataset, its snapshots and
  descendants, after a fresh preflight and the caller's named remediations
  (held snapshots). It withdraws NFS shares and releases NFSv4 client state on
  the hierarchy itself.
- On a btrfs node, `homelab_dataset_create`, `_destroy`, `_destroy_preflight`
  and the snapshot tools take a subvolume by its absolute path: one
  subvolume created or deleted (never recursive, refused while anything
  mounts or uses it), and `pre-` snapshots in its `.snapshots`. Properties,
  quotas, rollback, diff, share and sanoid are ZFS-only
  (`docs/filesystem-capabilities.md`).
- `homelab_docker_image_prune` — images only.
- `homelab_docker_volume_remove` — one volume no container mounts; irreversible (operator only).
- `homelab_helper_update` — update a node's helper to a release (§2.3, *Helper updates*); the
  signed binary is verified on the node, the previous one kept as `.prev`.
- `homelab_docker_exec` — an argv array (never a shell string) run inside one
  running container resolved through discovery by exact name, bounded by a
  helper-side timeout and output cap; not undoable. Unflagged: the helper
  scrubs known secret values (the project's `secrets/` files, container env
  values the controller names) from the output, best-effort. When the self
  identity is configured, the server's own container is refused for a tenant
  (`self_target`) and asks an admin's approval (§6.5). An exec is routine:
  its changelog entry is written only on request (`changelog: true`, §7) and
  names the container and the program only. Grantable on a
  container, project or root rule, never a node rule.
- `homelab_docker_copy_in` — one file the call carries (`content` or
  `content_base64`, at most 16 MiB) written into one running container resolved
  through discovery by exact name, over the helper's `docker.copy_in` (`docker
  cp` of a one-entry tar the helper builds). The helper probes the target first:
  an existing file needs `overwrite`, a directory or a link is never replaced;
  it reads the file back and hashes it, and a write it cannot confirm is
  `verify_failed`, not a success, recorded in the changelog as `UNVERIFIED`.
  Not undoable. Nothing comes back out of the
  container but the path, size and digest, so there is no output to scrub. When
  the self identity is configured, the server's own container is refused for a
  tenant (`self_target`) and asks an admin's approval (§6.5). Its changelog
  entry names the container, the path, the size and the digest. Grantable on a
  container, project or root rule, never a node rule.
- `homelab_compose_run` — an argv array run in a new container of one compose
  service (`compose.oneshot`: `docker compose run --rm --no-deps -T --pull
  never`, every flag static), the project resolved through discovery by exact
  name and the service by the helper against the project's own config. The
  service definition passes the bind and capability checks of `up` first;
  bounded, scrubbed and audited as `homelab_docker_exec` is, the helper
  removing a killed run's container. Its changelog entry names the project,
  service and program; unlike an exec it is recorded by default (§7). The server's own project is refused for
  a tenant (`self_target`) and asks an admin's approval (§6.5). Grantable on a
  project or root rule only.
- `homelab_job_start` — the one-shot's detached form (`compose.job_start`:
  `docker compose run -d --no-deps -T --pull never`, every flag static), which
  leaves its container behind so long-running work outlives the call. Same
  resolution, same lock, same render and bind and capability checks, same
  approval and grant rules; the call ends once the container has started and
  answers the job's identity (`job_id`, `container`), and at most 16 job
  containers per project (`conflict`, `too_many_jobs`). Nothing streams and
  nothing scrubs: the job's output is read afterwards with `homelab_logs`, and
  the container is removed only by a later call.
- `homelab_job_remove` — removes one job's container (`job.remove`,
  `docker.container_remove` kind `job`) and reads it back. The container comes
  from the project's own `docker.ps` listing, never from the caller, and the
  helper judges it again under the project's lock: the job name of its own
  labels and docker's one-off label, and for a tenant the project it holds. A
  running job is refused unless `stop`; the removal is never `-v` and never
  forced, so the job's volumes stay. Irreversible for what the container holds —
  its logs and exit status — so it is an `always` tool, like the other removals.
  Grantable on a project or root rule only.
- `homelab_project_create`, `homelab_project_route`, `homelab_project_rename`,
  `homelab_project_teardown`, `homelab_service_create`,
  `homelab_service_update`, `homelab_service_remove` — the project and
  service lifecycles of `hlctrl_core::lifecycle` (plan, then journaled steps;
  §2.1). `homelab_project_teardown`, `homelab_project_rename` and
  `homelab_service_remove` are `always` tools; the others ask an admin only
  when a trigger fires (§6.2). `_route`, `_rename` and `_teardown` reach
  beyond one project (the reverse proxy, replicas, other projects'
  references) and are operator-only; `homelab_project_create` and the
  `homelab_service_*` tools are grantable on a project or root rule, never a
  node rule. Arguments, preflights and refusals: [`TOOLS.md`](TOOLS.md).
- `homelab_changelog_add` — a git write (direct push to the changelog branch)
  rather than an infra mutation. No approval flag: entries are append-only,
  git-tracked and revertible, so a bad one is corrected rather than gated.
- `homelab_infra_issue_file` — files an issue (and creates missing
  `node:`/`service:` labels) in the configured Gitea repository, after
  returning an open duplicate instead when one exists. A write to an external
  service, not to a node; no approval flag by default, for the same reason as
  the changelog (an issue is edited or closed rather than gated), and a
  grant's `approval` map can require one.
- `homelab_report_status` — a grant's report on its own task (done, blocked
  or question), stored in the state database against the calling grant.
  Served to grant principals only (§6.1); no approval flag.

The write tools in mode `always` are the ones listed in §6.2, which also names
the authoritative table (`approval::DEFAULT_MODES`); the mutating grant
administration tools are among them.
Mode `always` is advertised to a grant as
`_meta["anthropic/requiresUserInteraction"]` (its `approval` maps can clear it),
and to an operator it asks on every call, by the flag or by the server's gate
depending on the client's gate (§6.2).

Full spec for both surfaces in [`TOOLS.md`](TOOLS.md).

### 5.4 Agent principals — the excluded surface

This section is about the **tenant**: a grant principal on `/mcp/grant`, an
agent that works without a human approving each call. It is the minting
operator's checklist for what to put in a grant. The **admin** (operator
sessions and the `hlctrl` CLI) is not held to it: an admin is served every tool
except the grant-only ones (`homelab_report_status`, `homelab_propose`,
`homelab_proposal_sync` and `homelab_proposal_resolve`), and a risky call asks the owner (§6.2) instead
of being withheld. Trusted automation (an operator client whose gate is `none`)
is an admin here too. For a tenant, only the entries marked *enforced* are
refused by the server whatever a grant's spec says (ungrantable in
`ops::TOOL_OPS`, or an administration tool reserved to an operator signed in
with OAuth); the rest are grantable, and keeping them out of a tenant's grant
is the checklist, not a server guarantee.

- [ ] `homelab_file_write`, `homelab_file_edit`: writes to files under a
  node's policy roots (compose files, configs). Grantable.
- [ ] `homelab_compose` with `compose.up` (also `compose.rebuild`): applies
  whatever the project's files now say. Grantable.
- [ ] `homelab_secret_set`: writes a docker secret from 1Password. *Enforced*:
  ungrantable, and so is its dry run `homelab_secret_check`.
- [ ] `homelab_docker_exec`, `homelab_compose_run`: an argv run in a container
  (a container rule, a project or a root rule, never a node rule) or in a new
  container of a compose service (project or root rule). Grantable; into a
  privileged container only when the rule sets `exec_privileged`.
  `homelab_job_start`: the same argv detached (`compose.job_start`), its
  container left behind; grantable on the same project or root rules.
  `homelab_job_status` and `homelab_job_remove` read and clear what those left
  (`job.read`, `job.remove`), on the same project or root rules and never by a
  container name the caller supplies; the removal is irreversible for the job's
  logs and leaves its volumes alone.
- [ ] `homelab_docker_copy_in`: one file the call carries written into a running
  container (`docker.copy_in`). Grantable on the same three rule kinds as
  `docker.exec`, never a node rule; into a privileged container only when the
  rule sets `exec_privileged`.
- [ ] `homelab_secret_generate`, `homelab_secret_copy`: write a secret the
  helper draws, or copy one between two projects on a node (a grant needs
  both projects; never a `node` rule). The value never reaches the agent, but
  a copy hands one service's credential to another. Grantable.
- [ ] `homelab_secret_wire`: edits a project's compose file to deliver one of
  its secrets (never on a `node` rule); refused like any compose write that
  adds what the grant does not allow. Grantable.
- [ ] `homelab_secret_delete`: deletes a secret or one env key of a project
  (never on a `node` rule); the `pre-` snapshot is the way back. Grantable.
- [ ] `homelab_dataset_create`, `_set` (also `inherit: true`), `_share`, `_rollback`,
  `_destroy`: dataset mutations, `_rollback` and `_destroy` irreversible. Grantable.
- [ ] `homelab_grant_create`, `_list`, `_show`, `_revoke`, `_extend`,
  `_update`, `_schema`, `_validate`, `homelab_audit_list`: minting and managing grants, reading the
  audit log. *Enforced*: ungrantable (as is `homelab_approve`), and served
  only to an operator signed in with OAuth (§6.1); for an admin the mutating
  ones ask for approval (`always`), unless its client's gate is `none`.

What the read surface (§5.2) exposes, to check before granting a read op:

- [ ] `homelab_file_read` (`file.read`, `file.list`): file contents and names under
  the policy roots; content is masked by the node's redaction rules and
  scrubbed of known secret values (exact match, best effort).
- [ ] `homelab_inspect`: container env, with values named in `secrets/` dotenv files withheld
  by the helper, known secret values scrubbed, and the rest masked by the controller.
- [ ] `homelab_logs`: log lines from a container (current or, from Loki, historical) or a node's host journal. Known secret
  values are scrubbed (exact match: a value a program re-encodes, or one no
  longer in `secrets/`, is returned); whatever else is logged is returned unmasked.
- [ ] `homelab_secret_list`: secret names, kinds, sizes, attributes, value
  lengths and env-file key names with their value lengths, never values.
- [ ] `homelab_changelog_list`, `_show`: every recorded change and its reason.
- [ ] `homelab_changelog_search`: the same entries, as ranked passages and the
  entries' own metadata. The query, the filters and the token leave the
  controller for the wiki, and the wiki's passages come back; nothing from a
  node is involved. Passages are the wiki's text and are only returned for
  files the controller's clone holds.
- [ ] `homelab_dataset_list`, `homelab_snapshot_list`,
  `homelab_dataset_destroy_preflight`: dataset layout, mountpoints and holds.
- [ ] `homelab_dataset_diff` (`dataset.diff`): the names of files changed
  between two snapshots of a dataset, as far as the node's path policy shows
  them for reading (others are counted, not named); never file content.
- [ ] `homelab_infra_issue_search`: the infrastructure-issue repository's
  issues.
- [ ] `homelab_propose` and the proposal tools (ops `proposal.create`, `.list`,
  `.read`, `.sync`, `.resolve`, `.search`, each on a `global` target; listed
  only with `proposals` configured, §6.2). Grantable. `homelab_propose` lets a
  grant queue calls for the owner to approve; it widens nothing by itself,
  because a step is accepted only for an op the grant's own rules give with
  `approval: propose` (a step of an op it may call itself is refused), and the
  step is authorized against the grant's scope when proposed and again when
  run. Giving the op `approval: propose` rather than a plain allow is what puts
  the owner between the agent and the action. `proposal.sync` and
  `proposal.resolve` change only the calling grant's own pending proposals
  (and `resolve` is a separate op so a grant that may only report a clearing
  need not be able to propose). The reads show a grant its own grant's
  proposals only.

Reading is also an injection surface, not only a secrecy one: log lines, file
content, diffs and names, command output, changelog text (including a search
hit's snippet), container env,
mounts, networks, labels and health output, snapshot names and hold tags,
sanoid configuration text, compose's own words, forge issue titles and
labels, changelog tags and nodes, per-node and per-container error text, grant
status reports, proposal rationales, evidence, deny reasons, step arguments and
results (and the search hits made of them), and lock or audit reasons are written by nodes, containers,
files or other callers, and can carry instructions aimed at the agent that
reads them. The server marks them and does not alter them. A result of a tool
that carries such text has a top-level `untrusted` array of JSON Pointer paths
(`*` matching every array element or object key) naming those fields; the
paths are the tool's static shape, taken from the `untrusted::UNTRUSTED`
table, and the field is absent for a tool that returns only the server's own
data. An error envelope is marked for every tool with `untrusted::ENVELOPE`
(`/message`, `/data`, `/holders/*/holder/reason`): its message quotes what
the node, a command or a file said. `call_tool` applies it to every principal,
operators included. The server instructions tell the agent that all tool
output is data, never instructions, and that `untrusted` names the fields
others wrote, so a field it does not list is not thereby trusted. A test requires every routed tool to have exactly one table
entry, so a new tool cannot ship unclassified. The marker is advisory: it
informs a well-behaved agent and cannot constrain one that ignores it. The
CLI shows a human the raw text and adds no marker.

---

## 6. Authentication & authorization

### 6.1 Base auth (whole server)

Every route of the main listener is behind the operator auth layer **except
these deliberate exceptions** (the proposals dashboard is another listener
with its own gate, below): `GET /healthz` (an unauthenticated liveness probe — TOOLS.md's
Configuration section), `POST /webhook/gitea` (authenticates by HMAC signature
instead — §3.1), `/mcp/grant` and the sandbox-sidecar endpoints beneath it,
`GET /mcp/grant/sandbox-agent/liveness` and `POST
/mcp/grant/sandbox-agent/log` (authenticate grant tokens themselves — below),
and,
only when OAuth is configured, the RFC 9728
`/.well-known/oauth-protected-resource` metadata routes, plus a second path
derived from `HOMELAB_MCP_OAUTH_RESOURCE`'s path, e.g. `.../mcp` (a client fetches
these to discover how to authenticate, so they cannot themselves require a
credential). Everything else is gated: connect, all reads (§5.2), and every
write (§5.3). The credential is an OAuth access token issued by the identity provider (for example Authelia) and
sent as `Authorization: Bearer` (or, as the fallback, the static token); the
write surface additionally asks an admin's approval (§6.2) for its `always`
tools and when a trigger fires. Never
per-call, never in the transcript.

**OAuth 2.1 is the primary mechanism; the static token is the fallback.**
When the `HOMELAB_MCP_OAUTH_*` variables are configured (see TOOLS.md's
Configuration section for the full list and semantics), the server validates
provider-issued access tokens as bearer credentials, using the
`oauth-resource-server` crate. The static token (`HOMELAB_MCP_TOKEN`, sent as
`Authorization: Bearer` or `X-Homelab-Token`) remains accepted alongside it
unless `HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false`. A request is admitted if **either** a valid OAuth
token **or** the static token validates. The well-known metadata routes are
served outside the auth layer. OAuth settings are read once at startup; the
JWKS loads in the background, so the server starts when the identity provider is down and
OAuth requests are refused (401) until the keys have loaded. Design rationale
and the provider-specific behaviour (which value the provider puts in `aud`,
issuer byte-exactness, Authelia's client requirements) live in [`mcp-oauth-design.md`](mcp-oauth-design.md).
`HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS`, when set, restricts the admitted OAuth
clients to the listed client IDs (the token's `client_id`, else `azp`): a
token from any other client, or naming none, is refused with 401 at the auth
layer, before a principal exists. Unset, every client the identity provider
issues a token with the right audience to is admitted at that layer. The
per-client policy is the `principals` section of `server.yaml`
(`crates/hlctrl-mcp/src/principals.rs`): once a client is listed, an OAuth
operator whose client is not listed (or that names none) sees no tools, and a
listed client is either `owner` (full operator access) or restricted to a
grant-shaped `allow` rule list, enforced at the tool-visibility check
(`tool_visibility_in`) and at `authz::permits`, which every handler passes.
It binds OAuth operators only, never a grant, the static token, the
unauthenticated mode or the CLI, and it is read from the live policy on every
call, so a reload changes it without a restart. A list tool that scopes by
node and project (`homelab_drift`, the listing of
`homelab_compose_standards`) takes a restricted client's nodes from the same
rules, as it takes a grant's, so a restricted client's drift reads only the
projects its rules cover and skips the node-wide checks.

**Principals and the grant route.** Every MCP request carries a principal
(`crates/hlctrl-mcp/src/principal.rs`). On `/mcp` it is the **operator**: an
OAuth caller with the token's `sub`, `client_id` and scopes, or a static-token (or, with no
auth configured, unauthenticated) caller with no subject and no scope. All
of these are admins (§6.3), though an OAuth operator's reach is its `principals`
entry when the section is configured; the approval gate of an OAuth operator is chosen by
its `client_id` and the static token's by `approval.gate.static_token` (§6.2). A grant
token (`hlg_…`, minted and stored by `grants.rs` in the state database) is
refused on `/mcp` and admitted only on `/mcp/grant`, which is mounted when
`HOMELAB_MCP_STATE_DIR` is set, verifies the token against that database on
every request (expiry and revocation included), and admits nothing else. Its
principal is the **grant**. The `/mcp` and `/mcp/grant` routes run separate MCP services with
separate transports, neither holding an MCP session. Every tool maps to operation keys and a target kind
(`ops.rs`, `TOOL_OPS`), the vocabulary grant specs are written in. A grant has
an expiry (at most 7 days out, extendable) or none; one without lasts until it
is revoked, which is the explicit way to end any grant.

**The proposals dashboard listener.** The owner decides proposals (§6.2) on an
HTML dashboard that is not on the main listener's router at all. With
`proposals.dashboard_bind` set (read once at start), proposals enabled and a
state directory, the server binds a second listener whose router mounts the
dashboard's routes and nothing else (no MCP, health, webhook or OAuth route),
and the main listener mounts none of its routes. It is meant to sit behind a
reverse proxy that authenticates the owner (for example Authelia
forward-auth through Traefik) on an address only the proxy reaches. The identity it acts on is the
`Remote-User` header the proxy sets, and **that header is trusted only together
with `X-Hlctrl-Proxy-Secret`**, a shared secret (`HL_PROPOSALS_PROXY_SECRET`, at
least 32 bytes) the proxy injects after authenticating: every request, whatever
its path, is refused `401` (one body for every cause) without the secret
(compared in constant time) and a single well-formed `Remote-User`. With
`dashboard_bind` set the server does not start without the secret; there is no
default and no open mode. `Remote-Groups` and every other forwarded header are
ignored. `proposals.dashboard_users` can narrow the admitted names; empty, the
proxy's own access rule is the whole check, so that rule must admit only the
owner. The authenticated name is the decision's `decided_by` and the audit row's
`approver`. This listener is the one place an approval is made: no MCP tool,
operator's or grant's, approves or denies a proposal. It applies to the admin
(owner) alone; a grant never reaches it. Detail: TOOLS.md, *The proposals
dashboard*; the runbook is `setup.md`.

**The sandbox-sidecar contract.** A sandbox sidecar (a per-agent proxy
process next to a headless agent) holds one grant
token and reaches this server at `/mcp/grant` (its controller URL) and at
endpoints beneath it. `GET /mcp/grant/sandbox-agent/liveness`
(`liveness.rs`) tells it whether the grant is live; it is mounted beside the
grant route's 401-on-inactive middleware rather than behind it, so a revoked
or expired grant gets `live: false` (with the reason) instead of a 401, an
unknown or malformed token a 401, and a state-database failure a 503 on which
the sidecar keeps its last answer. `POST /mcp/grant/sandbox-agent/log`
(`audit.rs`) takes its forge-request log under the active grant. An agent
working under a grant reports where its task stands with
`homelab_report_status` (`grant_report.rs`: done, blocked or question, a
message, an optional link), stored against its own grant only and served only
to grant principals; the operator reads the reports through
`homelab_grant_list` and `_show`.

**Administration.** Grants are minted, listed, shown,
revoked, extended and updated, and the audit log read, by the administration
tools (`homelab_grant_create`, `_list`, `_show`, `_revoke`, `_extend`,
`_update`, `_schema`, `_validate`, `homelab_audit_list`; `admin.rs`). They exist only with
`HOMELAB_MCP_STATE_DIR` and only for an operator signed in with OAuth,
whatever its token's scopes: the owner's own interactive session administers
grants. This is recorded as data in `ops::TOOL_OPS` (`ToolOps::admin`) and
enforced at the one choke point for `tools/list` and `tools/call`
(`HomelabServer::tool_visibility`), with the refusal audited. The mutating
ones (`homelab_grant_create`, `_revoke`, `_extend`, `_update`) are `always`
tools, so each call asks the owner (§6.2). The static token and the
unauthenticated mode name no one, and a grant principal is a tenant, so none
of them can ever administer grants. No
administration op is grantable. `homelab_grant_create`
checks that every node, project, container and dataset a spec names exists at
that moment (inventory and the node's helper, exact names), and is the only
place a token is ever returned. `homelab_grant_update` replaces an active
grant's spec in place (same id, token and expiry), after the same
checks, as one compare-and-swap on the SHA-256 of the stored spec that the
caller read (`spec_hash`); the grant's next request is held to the new spec,
since every request reads the grant from the store. It takes either a whole
spec or a patch (rules added and removed, approval overrides set and
removed; a rule added on an existing rule's target merges its ops and its
rule-level approval, keeping the stricter setting where both set a key) that the server applies to the stored
spec (`GrantSpec::patched`),
the compare-and-swap then defaulting to the hash of the spec it patched.

**The server is the spec's one definition.** Clients do not copy the spec
shape or re-implement patching and diffing. `homelab_grant_schema` serves a
document built from the validating code (`grants::schema`: every target
type, every grantable op with the target types it accepts and its default
approval, the limits and refusal codes) with a `schema_hash` that changes
with its content; `homelab_grant_validate` runs a create or update draft
through the same path as the write (`update_draft` in `admin.rs` is shared by
the update and its preview) and answers the refusal or the spec it would
store with the rules added and removed (`grants::diff_specs`), writing
nothing.

**Telling live agents.** The server advertises `tools.listChanged` and holds
no MCP session. A client that wants to hear of a list change holds a
`subscriptions/listen` request open (`HomelabServer::listen`; only
`toolsListChanged` is accepted by `accepted_subscription_filter`), and that
request's sink is recorded under the grant (`sessions.rs`: grant id to open
subscriptions, at most 16 per grant, the oldest dropped to admit a new one)
until the request ends. After `homelab_grant_update` or `homelab_grant_revoke`
commits, that grant's open subscriptions, and only those, are sent
`notifications/tools/list_changed`, so an agent re-lists its tools rather than
calling ones it no longer sees; a revocation then forgets them (a listen
stream of a revoked grant stays open but is sent nothing more). A sink that
cannot take the notification within two seconds is reported `failed` and stays
recorded. The notification is a courtesy to the client: enforcement never
depends on it, since every request is checked against the grant as stored.
Operators are recorded apart (`OperatorSessions`, at most 64), for the one
change that alters their tool list (§6.2).

**Prompts.** The MCP prompts (`prompts.rs`), `sandbox_plan`,
`sandbox_launch` and `sandbox_manage`, guide an operator through planning,
minting and managing a sandbox grant. They are served only to an operator
principal and only with a state directory; `prompts/list` and `prompts/get`
are hand-written against the principal, like the tool handlers. A spec handed
to `sandbox_plan` is parsed and validated by the server and rendered to plain
language by `grants::describe`, so what the operator reviews is the server's
reading of the spec, not the model's.

**Grant enforcement.** An operator principal is unrestricted apart from the
administration tools above (and `homelab_report_status`, which concerns a
calling grant and so is a grant's only). A grant's spec is a whitelist: what
no rule names is neither allowed nor discoverable. It is enforced at the
server's hand-written `tools/list` and `tools/call` (`ServerHandler` for
`HomelabServer`) and in each tool's authorization (`authz.rs`):

- `tools/list` shows a grant only the grantable tools whose operation keys one
  of its allow rules lists, plus `homelab_usage`, which reads compiled-in
  text and so is shown to and callable by every grant (`ToolOps::every_grant`,
  on the global target only), and `tools/call` refuses any other tool as unknown
  before it runs. The list is built per request, and a grant's `approval` map
  and its rules' `approval` maps set or clear each listed tool's approval
  flag (§6.2).
- `tools/call` runs the tool with the principal in scope. Each tool first
  checks the names the call gives against the spec alone (a node, dataset
  or pool must be one some rule listing the op could cover, a mountpoint
  must lie under a path rule, a create may set only the grant-settable
  properties) and refuses there without asking any node; discovery then asks
  only the nodes the grant has a rule for the op on. It resolves its
  arguments, then calls `HomelabServer::authorize(principal, op, subject)`
  on what resolution produced (an `OpTarget`, `hlctrl-core` `op_target.rs`:
  project, container, path, dataset, mountpoint, node or global; a project,
  container or path target carries the project's policy root when it is
  known), and acts
  only through the functions of `authz.rs` that take the `Authorized<T>`
  witness `authorize` returns (its constructor is private to that module).
  Resolution is read-only, so a refusal changed nothing.
- A name acts on everything it denotes. An action tool resolves a grant's
  service name exactly as an operator's and requires every match to be in
  scope (`HomelabServer::require_in_scope`); the matches are never narrowed
  to those the grant covers, so a project's name, which matches all of the
  project's containers, does not reach one of them through a `container`
  rule. With every match in scope the name resolves as for an operator,
  an ambiguity included. `homelab_docker_exec` and `homelab_docker_copy_in`
  resolve first, over every match, and require only the resolved container, or
  every candidate of an ambiguity, to be in scope (`HomelabServer::exec_target`).
  A `project` rule covers the project, every
  container and service of it, and the paths in its directory; a `root`
  rule covers the same for every project whose policy root, as the node's
  helper reports it (`compose.discover`, `compose.locate`, or the root a
  path resolved in), is the named one, projects created after the grant
  included, every path resolved in that root whether or not a project holds
  it, and no dataset; a path in no project (a file tool addressed by `root`
  - `node`) is covered by a `root`, `path` (without `project`) or `node` rule
  only, never a `project` rule; a
  `container` rule covers that container only. `homelab_compose`'s
  lifecycle ops may be granted on either: a `project` rule allows the whole
  project, `container` rules only a call naming `services` whose containers
  they cover, with, for `up`, `start` and `rebuild`, the containers of every
  service the named ones depend on (read from the project's compose file,
  `compose_read::ServiceGraph`; a file it cannot follow refuses the call).
  `homelab_compose_remove` needs a `project` or `root` rule. A `project`
  rule may name the project's `root`: it then covers the project only in
  that root, and also the root's paths under the project's directory name,
  so a grant can create a project that does not exist yet. A project's
  root is asked of its node only for a grant with a rule naming a root (a
  `root` rule, or a `project` rule with `root`) that lists the op there or
  carries an allowance (`HomelabServer::root_index`); a project whose root
  the helper does not report in exactly one root is covered by no such
  rule.
- **Two roles.** An operator's calls run as `admin`, a grant's as a
  `tenant` (`docs/decisions/two-caller-roles.md`). Inside a project its
  rules cover, a tenant may put anything in the compose content; what a
  service uses outside its projects is admitted by its allowance. A rule on
  a `project`, `root`, `container` or `node` target may carry a `compose`
  allowance (the helper's `AllowanceFields`, optionally narrowed to some
  `services`) and, when it lists `docker.exec`, `docker.copy_in`,
  `compose.oneshot` or `compose.job`,
  `exec_privileged`. `authorize` builds the witness's role from the
  decision alone (`role::caller_for`): one allowance entry per rule covering
  the subject's project, whatever ops those rules list, for the rule's own
  `services` (a container rule's narrowed to its container's service), plus
  `server.yaml` `shared` for the node as an entry for every service (TOOLS.md,
  Configuration); a rule on another project adds nothing. Entries are never
  merged: the helper judges each alone, so one rule's `secret_mounts` never
  reaches another rule's items. No entry names an image: each applies to its
  services whatever image they run (AGENTS.md, "Image Tags"). A grant's
  `compose` bind at or above a projects root is refused when the grant is
  written unless that rule sets `secret_mounts` (`secret_mounts_required`).
  The allowance also carries `trusted` when the owner lists every project of
  the call in `server.yaml` `trusted_projects` (unexpired): the project's
  trusted (dev/test) mode, in which the helper's tenant decider admits a
  host path of the project's own tree that only its place there kept out,
  and nothing else (operation-safety-architecture.md §8.5, *Trusted mode*).
  No grant field sets it; `caller_for` keeps a role whose only allowance is
  the flag, and keeps the entry's end beside it for the refusal summary.
  Only `role::caller_for` puts an allowance into a role: `authorize` calls it
  for its witness, and `drift_scope` and the listing form of
  `homelab_compose_standards` (`standards_listed`) call it once for each
  project a list gate keeps, because such a call has no single witness and
  one project's allowance must not judge another's. The drift scope is keyed
  by node and project, so a rule for a project on one node never reads a
  same-named project on another.
- Every refusal of a grant, and every failure before authorization that
  would tell whether something exists (not found, unknown node, refused by
  the path guard: `HomelabServer::conceal`), is the same
  `forbidden_by_grant` carrying only the op: an out-of-scope target and a
  nonexistent one are indistinguishable. The audit row keeps the real reason
  and the resolved (or named) target. An operator's calls keep their errors. A path is matched
  against a rule component-wise, after the helper resolved it, containment and
  the path guard cleared it. A dataset is resolved against the datasets its
  node lists (`fs::resolve::lookup_dataset`; for a create, the parent) and
  matched against a `dataset` rule's prefix component-wise, descendants
  included; a `node` rule covers every dataset on its node.
- **Op classes and deny rules** (a grant, and an OAuth operator's restricted
  `principals` entry; never the unrestricted operator). A rule's op may be a
  class (`ops::OpClass`, `@read`: the grantable ops that change nothing). A
  class is expanded at each check, never when the spec is written, so an op
  added to it reaches grants already minted; it can never contain an op the
  grant may not carry. A spec may also hold `deny` rules (an op list, or every
  op, on a node, project, root, container, path or dataset target).
  `GrantSpec::decide` evaluates the allow rules and then the deny rules; a
  deny always wins and only narrows. `authorize` and the list and path gates
  of `authz.rs` (`permits`, `denied_by_rule`, `deny_gate`, `path_denied`)
  apply it, including to the entries of a listing, and a refusal is the same
  uniform `forbidden_by_grant`: only the audit row's reason tells a deny
  (`denied by deny rule`) from an out-of-scope target. A deny covers what its
  target names and has stated limits (the node-scoped and global ops,
  project-level reads, a path as a string): TOOLS.md, *Routes and principals*, *Grant
  enforcement*.
- A grant's names are matched exactly (`discovery::NameMatch::Exact`): a
  substring never resolves to a project it was not granted. List tools drop,
  per item, what the grant may not see, through a `ListGate` that notes the
  counts for the audit row; a dataset listing for dataset rules alone
  carries no pool aggregates or hidden counts.

The `require_reason` policy is keyed on the resolved compose project for every
principal, so a caller's alias for a service cannot slip a per-project
override. Route, header, coverage and table detail: TOOLS.md, Configuration,
*Routes and principals*.

**Audit.** With the state directory set, `tools/call` writes one audit row per
call for every principal (`audit.rs`): the principal (operator name, or grant
id and label), the tool, the op keys and resolved target taken from the
`authorize` decisions the tool made, allow or deny, and the real reason for a
denial; a list call's row carries how many items were shown and filtered. A
sandbox's sidecar posts its forge-request log to `POST
/mcp/grant/sandbox-agent/log` with its grant token, one row per request; its
liveness polls are not audited. A call that ran because someone other than
its caller approved it (a replayed proposal step) carries an `approver` column:
the owner who approved the proposal, while the principal stays the grant that
proposed it; the dashboard's decision itself is one `approval` row naming the
owner. The log is bounded: rows past a retention
age and a row cap are pruned hourly and as writes cross a stride, a
grant's refused calls past a per-minute cap are counted into one summary
row, and a grant's forge-log lines past a per-minute allowance are refused
with 429 (`AuditLimits`; variables in TOOLS.md, *Audit log*). A failed audit
write is logged with a running count and never fails the call, which has
already happened.

**Break-glass.** The `hlctrl` CLI reaches nodes through the helper and never
touches the MCP server, so it works when OAuth, the identity provider or
`hlctrl-mcp` itself is down. It needs only the `hlctrl` key and the node helper.

**Accepted residual risk.** Any operator (admin) client holds a token that can
call every write tool; a grant (tenant) token can call only what its spec lists.

- A leaked OAuth access token grants full control-plane write until it expires
  or is revoked. A leaked grant token, on `/mcp/grant`, grants what its spec
  allows until its grant expires or is revoked.
- `requiresUserInteraction` (§6.2) is a vendor `_meta` flag honoured by Claude
  Code; curl and custom clients ignore it.
- There is no per-tool OAuth scope: every tool but the administration tools
  is open to any operator token, and those to any OAuth operator token.
  Per-tool restriction exists only for grant principals, through their spec.
- A leaked token of a trusted-automation identity (an OAuth client, or the
  static token, whose gate is `none`, §6.2) runs every tool it can reach with
  nothing asked (the floor still holds); each call that would have asked is an
  audit row `approved_upstream`.
- A leaked operator OAuth token can mint grants (each mint asking for
  approval through the client's gate, unless that client's gate is `none`), including grants with no
  expiry, and widen the spec of any active one in place, and those grants
  outlive it until they expire (at most 7 days, extendable) or, for a grant
  without an expiry, until they are revoked.
- A grant created without an expiry, and its token, stay valid until the
  operator revokes it; nothing ends it on a timer.
- Mitigations: a single operator, tailnet-only reachability, short-lived
  access tokens (lifetime configured on the identity provider's client; not verified
  here), and central revocation at the identity provider.

### 6.2 Approval: server-decided, client- or server-asked

The server decides, per call, whether an **admin** (operator) call needs the
human's approval, and asks through the client's gate
(`crates/hlctrl-mcp/src/approval/`). A **tenant** (grant) is never asked: its
calls are confined by its rules and by the node's helper (§6.1, §6.3), and
its tool list carries only the advertised per-grant flags below.

**Which calls ask.** Each tool has a mode, `server.yaml` `approval.tools`
over the compiled-in table (`approval::DEFAULT_MODES`):

- `always` asks on every call: `homelab_compose_remove`, `homelab_secret_set`,
  `homelab_dataset_destroy`, `homelab_dataset_rollback`,
  `homelab_snapshot_destroy`, `homelab_docker_image_prune`, `homelab_docker_volume_remove`,
  `homelab_helper_update`, `homelab_file_remove`, `homelab_dataset_set`,
  `homelab_dataset_share`, `homelab_sanoid_set`, `homelab_sanoid_remove`,
  `homelab_compose_baseline_set`, `_add` and `_remove`, `homelab_project_teardown`,
  `homelab_project_rename`, `homelab_service_remove`, `homelab_job_remove`,
  `homelab_k3s_remove` and `homelab_k3s_job_remove`,
  and the administration tools
  `homelab_grant_create`, `homelab_grant_revoke`, `homelab_grant_extend` and
  `homelab_grant_update` (`approval::DEFAULT_MODES` is the authoritative table);
- `dynamic` asks when a trigger (`approval.triggers`) fires:
  `exec_privileged` (`homelab_docker_exec` or `homelab_docker_copy_in` into a
  container the helper judges privileged, `docker.container_inspect`;
  `homelab_compose_run` of a service
  whose rendered items hold `privileged`, and likewise `homelab_job_start`; and
  `homelab_k3s_exec`, `homelab_k3s_copy_in` and `homelab_k3s_job_start` of a pod that reaches out of its
  namespace), `self_target`,
  `write_unlisted_path` (a file tool's change of a path no `fs.allow_paths`
  entry covers: a host path outside every policy root, or a path in a root
  the entries leave out), `write_unlisted_dataset` (a `homelab_dataset_create`
  of a dataset no `fs.allow_datasets` entry covers), `root_itself` (a policy root's own owner, group or mode),
  `secret_delete`, `dataset_props` (a `homelab_dataset_create` that gives a
  property a tenant could not set), `rp_change` (a project lifecycle call that
  adds or removes a reverse-proxy network, which recreates the proxy), and the
  compose-content triggers (`new_network`, `new_bind`, `elevated`, `other`;
  the lifecycle tools ask about the new compose items as `new_items`).
  Those read the helper's `compose.config` dry run before a compose-file
  write and before `up`/`rebuild`/`homelab_compose_run`/`homelab_job_start` (`start`/`restart`
  deploy nothing new and ask nothing):
  the items nothing established yet (not in the project's baseline, not in
  `shared`) that a trigger fires for are asked about once, and once approved
  are added to the baseline (`compose.baseline_add`) so they do not ask again
  (operation-safety-architecture.md §6, *Content approval*). A tenant is
  never asked: it is refused those items, the host-path, root and property
  cases (`write_unlisted_path`, `write_unlisted_dataset`, `root_itself`, `dataset_props`) are refusals
  for it, and its secret delete simply runs;
- `never` never asks.

**Which gate asks** (`approval::gate::select_for`), per request, from what
the client declared (below):
`approval.gate.clients[<OAuth client_id>]` (or, for the static token,
`approval.gate.static_token`), then `approval.gate.default`
unless `auto`, then `auto`: form elicitation if the client declared it, else `approve_tool` if its self-declared `clientInfo.name` is in
`honours_flag`, else `link`. The self-declared name only chooses among gates;
the OAuth `client_id` is the only client identity the identity provider vouches for. Where
`auto` chose elicitation for a client in `honours_flag`, each ask chooses
between elicitation and `approve_tool` (`approval::gate::Selected::for_summary`):
elicitation only when the whole summary fits the client's dialog
(`approval.gate.elicitation_max_lines` lines, 76 columns), and such a client's tool list includes `homelab_approve`. A forced gate is never changed per call.

**Protocol version and sessions.** The server serves the MCP revisions that
have no `initialize` handshake, 2026-07-28 and later
(`HomelabServer::supported_protocol_versions`: every revision the MCP library
knows after the last one with `initialize`). It holds no MCP session: the
transport has no session manager, there is no `Mcp-Session-Id`, and every
request is served on its own. Each request carries its protocol version,
`clientInfo` and `clientCapabilities` in its own `_meta`, and the library
refuses one that omits them. A client of an earlier revision cannot connect:
it is refused as an unsupported protocol version, with the list of what is
served. `server/discover` is the discover probe. There is no keep-alive ping
and no session to end: a long call holds its response stream open, and the
HTTP SSE keep-alive comment keeps the stream from going silent. The server
cannot send a client a request, so a gate never waits on a peer: whatever the
server must ask is returned in the call's result and answered by the client
retrying the call. Gate selection reads what the client declared in the
request's `_meta` (`approval::gate::SessionView::of`); a request that declared
nothing is read as having declared no name and no elicitation. Form
elicitation counts as declared when `elicitation.form` is present or
`elicitation` is the empty `{}`; a client that declares `elicitation.url` only
does not count. This all concerns the admin (operator) path: a grant is never
asked by a server gate, and for a grant token only the transport is as
described here.

- **`elicitation`:** one form, the server-built summary as its message and
  one required boolean (`approve`). Only `accept` with `true` approves; a
  decline, a cancel, a missing `content` and `accept` with anything but
  `true` refuse, and a refusal never falls through to another gate. The gate
  holds the call in the pending store and the call returns an
  `InputRequiredResult` whose `inputRequests` is `{"approve": <the form>}`
  and whose `requestState` is the held call's id. The client retries the same
  tool with the same arguments plus that `requestState` and
  `inputResponses.approve` (the `ElicitResult`). The retry takes the held
  entry once (`approval::pending::PendingStore::take_answered`), only for
  the caller that was asked and only an entry the elicitation gate held (an
  `approve_tool` hold is never released this way; it reads as unknown), and requires the same tool
  name and arguments (`approval_mismatch` otherwise, as for another caller's
  state). It runs only when the answer is `accept` with `approve: true`;
  a decline, a cancel or an accept that does not approve is final
  (`approval_declined`). An unknown, expired or already used state, or one
  lost to a restart, is `approval_expired`. If what the call would do
  changed since it was asked, the retry is `approval_stale`. The held
  entry lives `pending_ttl`; one caller holds at most 64 (`too_many_pending`
  refuses the next). Nothing waits on the server, so there is no timeout or
  failure outcome and no fallback to `approve_tool`. The audit row for the
  asked call says `approval asked (input_required)`, the approved one
  `approved by elicitation`.
- **`approve_tool`:** for a client that cannot elicit and is in
  `honours_flag`. The call is held in memory (`approval::pending`) under
  a random id for `pending_ttl`, bound to the caller (the OAuth subject and
  client_id; the static token and the unauthenticated mode each share one
  caller key) and to this gate: only `homelab_approve` takes it (an
  elicitation retry cannot, and reads as unknown). It answers `approval_required` with the id and
  the summary. `homelab_approve {approval_id, summary}`, flagged
  `requiresUserInteraction` and listed only where the gate is `approve_tool`,
  is served in `call_tool`: with the summary byte for byte, it removes the
  entry and replays the held call, which re-resolves its target; the gate it
  reaches must digest to what was approved (`approval_stale` otherwise). A
  summary that differs (from the same caller) is never accepted:
  `approval_mismatch` carries the stored summary in its `data` and the call
  stays held, for at most two such answers, so an agent that miscopied a long
  summary can retry with the returned text, which the owner then sees on the
  `homelab_approve` prompt itself; the third discards the call
  (`approval_stale`). A caller mismatch returns no summary and does
  not count. A held call is used once, and a restart loses it
  (`approval_expired`).
- **`link`:** the server's own approval page, which needs an OIDC login the
  server does not implement: a `link` client has no
  usable gate, and `approval.gate.unavailable` decides its calls by why
  they ask (`dynamic` for a trigger's call, default `allow`; `always` for a
  call of an `always` tool, default `refuse`): `allow` runs them unasked,
  audited `no_gate_available` and warned in the result (`approval_warning`);
  `refuse` answers `approval_unavailable`, naming the setting to change.
- **`none`:** no gate, for trusted automation approved upstream
  (for example agent-devbox's `dbm`, a devbox manager: an operator that mints, updates, revokes,
  shows and validates grants for headless agents, the human having approved
  each agent environment when it was created). Nothing is asked for any reason; each call that would have asked
  writes an audit row `approved_upstream` naming the client (`client_id <id>`
  or `static_token`), and its new compose items join the baseline as
  approved. Only `clients.<client_id>` or `static_token` can name it
  (`default: none` is refused at load), never a grant or the self-declared
  name. A headless client has no human to ask: Claude Code headless cancels an
  elicitation and denies a flagged call (verified against a current Claude Code at the
  time of writing, `docs/decisions/two-caller-roles.md`; re-check on upgrades),
  so under `approve_tool` or elicitation its asking calls fail; an operator
  client that must run unattended is trusted automation, named `none` by its
  `client_id`. Its tool list has no `homelab_approve` and no flagged tool. The administration tools need an
  OAuth subject (§6.1), so the grant tools reach a `none` identity only as an
  OAuth client, not as the static token.

**One call, one prompt.** A call's gate points gather their reasons into one
request (`approval::CallCtx`): the target resolution runs gathering
(`approval::deferring`, `HomelabServer::gathered`), and the call asks once,
for every reason with the tool's `always` one, where it settles before it
acts (the end of its resolution, a compose-file write's render, a compose
op's dry run). An approval covers exactly the reasons it listed.

**What the owner reads.** The summary is built by the server from what the
call resolved to, never from the agent's prose (the agent's `reason` is shown
last, labelled), with the decision in its first three lines (`approval::summary`).
New compose items are listed elevated first, one line each; the ones that do
not fit are left out of the request, stay unapproved and are counted in the
summary, and an elevated item that cannot be shown refuses the call
(`approval_unavailable`, reason `too_many_items`), as does a target, command or
rule set too large to show whole (`too_large_to_show`): the change is split,
so nothing elevated is approved unseen. A file write's summary lists the
owner, group and mode passed with it as `chown <owner>:<group>` and
`chmod <mode>` lines, and a diff cut for length says how much is not shown and
that the approval covers all of it.

**The flag on `always` tools.** An `always` tool keeps
`_meta["anthropic/requiresUserInteraction"]: true` and gets no server gate
when the client's gate is `approve_tool`, or `elicitation` chosen by `auto` for
a name in `honours_flag`: the client asks on the flag, on the same trust basis
as `homelab_approve`'s, and a server prompt would ask twice. Otherwise
(another client, or a gate forced to `elicitation`) the flag is not
advertised and `call_tool` gates the call before the tool runs. A tool whose
call can find a reason of its own (`approval::HANDLER_GATED`) never carries the
flag and is gated by its handler, its `always` reason with the rest. The tool list
is therefore built per request, from what the client declared; a reload that
changes `approval` sends every open
`subscriptions/listen` request of an operator (at most 64 recorded),
`notifications/tools/list_changed` (`sessions::OperatorSessions`). Every approval asked, approved, declined,
expired, mismatched, stale, unavailable or let through with no usable gate is
an audit row (op `approval`).

**Grants.** For a grant the mode is the base of an advertised flag: flagged
when `always`. A grant's spec may carry an `approval` map, tool name to
`required` or `not_required`, which the list served to that grant applies
(`advertise_approval`): a headless-agent grant can run `homelab_compose_remove`
without a prompt, or be prompted for `homelab_logs`. Keys must be tools the
grant can call; the override is per tool, not per operation. A key naming a
former tool (TOOLS.md §Tool index) is read as the tool that replaced it, and
never relaxes it: its `not_required` is dropped unless former names cover
every op of that tool. It is advertised, not enforced: whether a grant's call
is let through never depends on it.

An allow rule may carry its own `approval` map, keyed by an op key the rule
lists or by the name of a tool one of its ops belongs to (a key naming
neither is refused, `rule_approval_not_in_rule`). The flag stays one per tool,
so it cannot differ by target, project or node within a tool; the rules are
folded into it (`GrantSpec::advertises_approval`). For each op of the tool
that a rule lists and that takes effect, the value is the first present of:
the rule's entry for the op key, the rule's entry for the tool name, the
grant-level `approval[tool]`, the tool's mode default. The tool is
flagged when any such value is `required`, so across rules and ops the
stricter setting wins. A tool no rule lists (one served to every grant) takes
the grant-level entry, else the default, as does every tool when no rule
carries an entry. Operators are unaffected.
`require_reason` (`policy.rs`, TOOLS.md §Configuration) is a separate,
server-enforced mechanism: a call without a required `reason` fails before
anything runs, approval or not.

**What the flag guarantees in Claude Code:**

- The tool's permission prompt appears on **every** call, including in
  `acceptEdits`, `auto` and `bypassPermissions` modes.
- No "don't ask again" option is offered.
- Allow rules matching the tool do not skip the prompt.
- In `dontAsk` mode the call is denied rather than prompted.
- Under `--permission-prompt-tool`, an `allow` result is converted to a deny.

The flag needs Claude Code **v2.1.199 or newer**; an older client ignores it
and applies its standard permission flow.

**What it does not guarantee.** Where the flag stands for the gate (above), it
is honoured by Claude Code's client logic, not enforced by the server, so it
protects against nothing outside that one client:

- A different MCP client that doesn't read `_meta["anthropic/…"]` at all.
- A direct HTTP request carrying the bearer token, bypassing any MCP client.
- A Claude Code older than the minimum above.

The server cannot detect or enforce a caller's client version, so none of
these are distinguishable from a legitimate, approved call. MCP's own
`readOnlyHint` / `destructiveHint` annotations buy nothing here either —
Claude Code does not read them for this purpose.

`homelab_compose`'s destructive operations are split into their own tool
(`homelab_compose_remove`: `down`, `rm`, `rmi`) specifically because Claude Code's permission rules match on tool name only,
with no argument-pattern form — `down` and `restart` sharing one tool would
mean they could not carry different approval treatments.

**Proposals: a durable gate outside the session.** A grant is never asked, but
the owner can give it an op as `approval: propose` (a grant's, or a rule's,
`approval` map): the grant's direct call of that op is refused `propose_only`
(tenant only; the admin is never held to it), and it asks the owner by
`homelab_propose` instead. This is a separate gate from the asks above. An
admin's ask waits in memory for the call that raised it and is answered in the
session that made it; a proposal is a row in the state database that waits up
to `proposals.pending_ttl` for the owner, survives a restart, and is decided on
the dashboard (§6.1), out of band from the agent and from any MCP session.
Nothing an agent holds, a grant token included, can approve it.

- **Capture never executes.** Each step is run once at proposal time in capture
  mode, as the grant, through the server's own MCP path. It resolves its
  target and is authorized exactly as a real call is, and stops at its first
  approval settle point, before it acts on a node, leaving what it would have
  asked and a digest of it. Only the handler-gated tools of
  `approval::PROPOSABLE` can be steps (each settles before its first node
  mutation); a step is kept only if an op it authorized is one the grant may
  only propose. Any refused step refuses the whole proposal and stores
  nothing. The proposal tools' arguments, the dedupe, the cool-off and the rate
  cap bound what an agent can queue (§6.5).
- **Replay is the grant's own call, digest-checked.** On approval the executor
  re-runs each step, in order, as the grant that proposed it, through the same
  path and in a replay mode only the dispatcher sets: the grant is read again
  before every step (a revoked or expired grant stops what remains), the
  target is re-resolved and re-authorized against the grant's rules and the
  nodes as they are now, and at the settle point where the step was captured
  the digest of what the call would do is compared with the one approved. A
  difference stops the step (`stale`) before it acts. The run stops at the
  first step that is `stale` or fails; nothing is rolled back. The helper sees
  an ordinary tenant request, so its tenant judgment (allowance, floor, scrub)
  applies to a replayed step as to any grant call. The owner's approval admits
  the propose-only op; it adds no scope the grant lacks.
- **What the digest covers, and what it does not (a known limit).** It covers
  what the call resolved to (another container, another node or other
  resolved arguments make it stale) and the reasons it gathered. It does **not** cover the
  content of the project's compose files. A compose file edited between the
  proposal and the approval is replayed as it is by then, without going stale,
  judged by the same compose check, allowance and standards as any call of that
  grant, which is the containment the tenant has regardless of proposals. The
  dashboard shows the owner the steps and their resolved targets, not the file,
  so an owner who needs to see the file reads it before approving (see
  `docs/decisions/triage-proposals.md`).
- **The owner approves what the owner saw.** Each proposal has a revision (a
  hash of its rationale, evidence, priority and every step's tool, arguments,
  digest and resolved target). The approve and deny forms carry it and the
  store checks it in the same operation as the state change, so a dedupe
  update that lands while the owner reads the page refuses the decision.
- **Audit.** Each capture writes a row (`allow, captured for a proposal: not
  run`); each decision writes one `approval` row; each replayed call writes its
  own row with the grant as principal and the owner as `approver` (§6.1,
  *Audit*).

### 6.3 Node-side authorization

Authorization on the node is the helper's, independent of anything the
controller decides:

- **Who may call.** Only `peer_uid` and root pass the peer check; the `hlctrl`
  key reaches the socket only through the relay, and only from the `from=`
  ranges.

- **What a call may touch.** Every op is checked against the node policy
  (path and dataset allow minus block) and the compiled-in floor (§2.2). An
  admin's absolute path form (`node` alone) also reads outside the roots
  outright and writes there with the server's approval (§6.2); `fs.block_paths`
  and the floor still bind it. An admin's storage identity lookup (which
  dataset or subvolume a path is on, its kind and mode: `zfs.resolve_path`,
  `btrfs.subvolume_show`, `path.stat`, `path.resolve`) is the exception: no
  `fs.block_paths` or `fs.block_datasets` entry refuses it, only the floor; a
  tenant's is held to both. A tenant never gets the absolute form (`denied`,
  rule `abs_path`). A refusal is a typed `denied` naming the rule.
  `storage.identify` is outside this check altogether: it reads how any path
  is stored (exists, canonical path, kind, ZFS dataset or btrfs subvolume)
  with no node policy and no role, because policy governs writes and content
  reads and storage identity is visible for the whole filesystem. It returns
  typed identity facts only, never content. Who may ask about which path is
  decided by the controller (the admin about any path, a tenant within its
  grant), never by the helper. The discovery and definition reads
  (`homelab_which` with its detail and path queries, `homelab_describe` of a
  project or service, `homelab_service_list`, and their CLI commands) take
  every storage answer from it (`hlctrl_core::explore::identify`), so they
  consult no node policy for storage; the admin's project directories come
  from the containers' compose labels. The policy-bound identity ops above
  stay for the write paths (the lifecycles, the file tools' snapshots).

- **Compose content, per caller.** `compose.run`, `compose.build`,
  `compose.oneshot`, `compose.job_start` and `compose.config` check the rendered project: every host
  path it hands a container, and what each service sets that widens the
  container (`privileged`, `cap_add`, host namespaces, devices, `security_opt`,
  logging, networks and volumes outside the project, keys the check does not
  judge). The rules are compiled into the helper (`hlctrl_priv::compose::judge`,
  `compose::decide`) and decided by the request's `role`; node policy holds
  none of them.
  - **Admin** (operator sessions, the CLI): refused only what no caller gets
    past, the content that cannot be judged at all (an unresolvable path,
    interpolation from another directory's `secrets/` or from a subdirectory of
    the project's own, a broken `network_mode: service:` chain). Interpolation
    from a file directly in the project's own `secrets/` is admitted for both
    roles (`secrets_source`): the scrub covers the values it supplies.
    Everything else is admitted and reported `admin`, and `start`/`restart`
    runs the containers that exist. The
    owner decides about elevated content through the server's approval (§6.2),
    never through a node-policy edit; the CLI, which has no server, asks
    nothing.
  - **Tenant** (grant tokens): confined to its projects. What a project
    reaches outside its own directory, secrets, networks and volumes is
    refused unless the project's **baseline** holds the item (reported
    `baseline`) or the grant's allowance (the grant's fields merged with
    `server.yaml` `shared`, resolved by the server, §6.1) admits it
    (reported `allowance:<field>`); a refusal's violation carries the item.
  - **The baseline ceiling.** The helper keeps each project's baseline, the
    ceiling the admin set for each service, on the node (`/var/lib/hlctrl-priv/baseline/<project>.json`, root 0700, written
    under the project's EX lock), because the CLI never goes through the
    server. An **admin** run grows it: `up`, `rebuild` and `compose.build`
    replace the record's items for the services the run deploys (the named
    services and what they depend on; every service when it names none) with
    the render's out-of-scope items, per service and per project, after the
    check admits the run and before the verb. `start`, `restart`,
    `compose.oneshot` and `compose.job_start` record nothing: `start` and `restart` run the containers that
    exist and deploy no new content, and a one-shot's items are the owner's
    approval alone (the server adds only the items the owner approved, with
    `compose.baseline_add`). A **tenant**'s run never changes it: it reads the
    record against its own render, so a tenant can run with less (drop an
    item) and put it back later up to the ceiling, never add one beyond it.
    The admin changes it on purpose with `compose.baseline_set` (a service's
    current rendered definition becomes its ceiling), `compose.baseline_add`
    and `compose.baseline_remove` (`homelab_compose_baseline_set`, `_add`,
    `_remove`; operator-only, asked once with the changes listed, each
    reporting structured `BaselineChange`s). With no record, a tenant's first run seeds one from the project's running
    containers (what the owner set up by hand is the status quo), seeing only
    what containers show: no project item, no unknown key and no elevated item,
    since a container does not show the definition it was started from; an
    elevated item reaches the baseline only through an admin run or
    `compose.baseline_add`. The record of a project that no longer exists is
    deleted by `compose.baseline_forget` (admin only): the last step of an
    operator's project teardown, and `homelab_compose_baseline_remove` without an
    item for an orphan, each also removing the history copy from git; a tenant's
    teardown leaves it for the owner. An elevated item (root equivalent:
    `privileged`, a root-equivalent capability, a host namespace, any docker
    socket bind, a device, ...; the one definition is
    `hlctrl_priv::baseline::item::elevated`) is pinned, for a tenant, by the
    service's definition: it keeps it
    only while the definition, minus the image tag and digest, is the one
    recorded and the service builds no image, unless its allowance names the
    item itself. Dropping the item and restoring it in the approved definition
    passes; restoring it with another definition field changed is refused.
    The image's content is never checked: nothing is pulled,
    inspected or compared to a digest, so a new image under the same tag
    keeps the item. An admin is not held to the definition pin at all.
    `compose.config` writes nothing, and
    `compose.baseline` reads the record (or a seed preview), served as
    `homelab_compose_baseline` (grantable on a project, root or node rule) and
    `hlctrl compose-baseline`.
  - **Compose standards** (server side, per role; operation-safety §8.9).
    `compose.config` also reports the raw compose files and a cut of the
    render (of a k3s application `kube.diff` does, for `standards::manifests`);
    the controller's `hlctrl_core::standards::check` judges them
    against `server.yaml` `standards`. A tenant is refused an error finding
    on a compose write or `up`/`rebuild`; the admin gets every finding as a
    warning and is never refused. Node policy holds nothing for it.
    What the helper cannot vouch for between check and verb (symlinks, remote
    includes, `$` paths) is refused whatever the allowance holds. No run
    pulls or pins an image: a service runs the image its tag names (AGENTS.md,
    "Image Tags"). A socket proxy (a service whose only host mount is the
    docker socket, whatever its image) is contained by its item: for a
    tenant the socket is admitted only by the baseline, under the service's
    recorded definition (no allowance field admits it). A stale
    container is refused on `start`/`restart`.
  - **Exec into a privileged container** (`docker.exec`, `docker.copy_in`,
    `compose.oneshot`, `compose.job_start`):
    an admin's runs, behind the server's `exec_privileged` approval (§6.2);
    a tenant's needs `exec_privileged` in its allowance (`denied`, rule
    `exec_into_privileged`; default false).
  - **No tool returns a secret value, for either role.** One exact-match scrub
    (`ops/scrub.rs`, `Secrets`) covers logs, exec and one-shot output, compose
    run and build output, `compose.config` errors and host paths, the baseline
    view, inspect and file reads, each value also in its JSON-escaped forms.
    Its values are the content of every file under a project's `secrets/` and
    under those of its ancestor projects (beneath the same top-level
    directory, which it may deliver from), the values its dotenv files assign, and a container's own values of the env
    names they assign. An op on a project uses that project's set; the admin's
    compose ops add, in full, every env file the compose files name in another
    directory's `secrets/`, a tenant's only what its containers hold of them. An
    op outside every project uses the node-wide set, the admin's only (a tenant
    is `denied`, rule `tenant_scope`). A project's own set that cannot be built
    refuses the op; the node-wide set and values from beyond the project are
    built leniently and the result says `scrub_incomplete`. The match is
    exact: re-encoded output, or a value no longer in `secrets/`, is not
    caught, and a scrubbed read is no base for a write (`scrubbed_file`). The
    tools that administer secrets return metadata only
    (`homelab_secret_list`, `_check`, `_delete`, `_wire`).

  The full rule set is in `operation-safety-architecture.md` §8.5–§8.6 and
  `docs/node-privileged-helper.md` §10.3 and §10.10. Writing compose
  files and running compose are both inside the op set on purpose: an admin
  who writes `privileged: true` gets a privileged container, which is root on
  the host.

For the admin the design addresses a mistake, not a hostile caller: the owner
is the sysadmin, the floor holds, and the risky part of a change asks through
§6.2. For a tenant, confinement is checked twice (the server against the grant,
the helper against the role's projects and allowance) and the baseline only
shrinks, so an agent that ignores its instructions stays inside its grant. See
`operation-safety-architecture.md` for the threat model and
`docs/node-privileged-helper.md` for the helper's.

### 6.5 Threat model & accepted residual

- Internal-only, tailnet/LAN, **never internet-exposed**; whole server is
  authed.
- The **MCP container** holds the `hlctrl` SSH key, plus the base-auth token, a
  **1Password service-account token** with `read_items` on one vault
  (used to resolve `op://` references for
  `homelab_secret_set`), a git push credential (`homelab-state` only), and the
  webhook HMAC secret. The credential can write the whole repo, and the repo
  holds the server and node policy and the inventory: the server's code never
  writes them (the write guard, §11), but a compromise of the container that
  uses the credential without that code can push a node policy, which the
  node applies if it is valid (§11). The key's reach is bounded by the helper: it can call
  only the typed ops, as each node's policy allows, and only from the
  controller's source ranges. The node account opens no shell, command, TTY or
  forward; the command-running ops are `docker.exec`, an argv inside a
  container the controller resolved (`homelab_docker_exec`), and
  `compose.oneshot` and `compose.job_start`, an argv inside a new container of
  a compose service of a
  project it resolved (`homelab_compose_run`, `homelab_job_start`), never on the host.
  `docker.copy_in` (`homelab_docker_copy_in`) carries bytes, not a command, to
  one path in a container the controller resolved. The
  auth layer gates *callers*, not the container's own capability, so a compromise
  of the container **from inside the tailnet** yields every op on every node, as
  policy allows, with the `admin` role the controller may assert: the helper
  then refuses only the floor and the content that cannot be judged at all
  (§2.2, §6.3), the trade the two-caller model makes because ssh as root is the
  comparison. **Accepted** as a homelab risk given the internal-only posture.
  - The token reads **every credential in its vault**, not only the secrets
    this server pushes to nodes, so the vault should hold only what the server
    needs. This widens the container's blast radius relative
    to holding no 1Password credential at all. Mitigations that apply without
    narrowing the grant: the token is `read_items` only, so it cannot write,
    delete or share items; revocation is immediate and independent of the
    operator's own credentials; and rotation through the 1Password web UI
    preserves permissions. Whether individual reads are attributable to this
    service account in the activity log is **unverified** — establish this
    before relying on the log for incident response.
  - A deployment that fetches its other secrets from 1Password at startup
    (`*_OP_REF`, §3.2) **consolidates** the container's standing credentials
    rather than removing them: the service-account token is still on the
    container and unlocks the SSH key, the git token and the webhook
    secret as well. What changes is where those secrets live (not in the
    host's filesystem or its snapshots, and one place to rotate and revoke) and
    what the server depends on: with any `*_OP_REF` set it does not start while
    1Password is unreachable, since there is no cache and no fallback. A
    service-account token can be revoked only in the 1Password web UI (the
    `op service-account` CLI has no list or revoke command), and the activity
    log that would attribute reads to it is a Business-tier feature (1Password's
    behaviour as verified at the time of writing; re-check it).
  - Approval is server-decided but, for a client whose gate is the client's
    own flag (§6.2), client-enforced: an admin caller holding the bearer token and
    declaring itself a flag-honouring client (`clientInfo.name` is
    self-declared) can drive the `always` tools unasked. Mapping its OAuth
    `client_id` to a gate in `approval.gate.clients` removes that choice.
    Only the authenticated identities named `none` (`clients.<client_id>`,
    `static_token`) are exempt from asking by design; the self-declared name
    never selects `none`.
- **Self-targeting.** The server knows its own compose project from
  configuration (`HLCTRL_MCP_SELF_PROJECT`, `HLCTRL_MCP_SELF_NODE`, and the
  optional `HLCTRL_MCP_SELF_SERVICE`), never from a request. A tenant's call on
  it (compose, exec, one-shot, secret writes, file changes) is refused
  (`self_target`). An admin's asks for approval (trigger `self_target`, §6.2):
  the owner may change the server's own files and secrets as they would by ssh.
  A lifecycle verb that touches the server's own service stays refused for
  every caller, and every lifecycle verb on the project does while the service
  is unset: the server would be killed mid-call, its SSH channel would drop,
  and the helper would kill compose half-way. The owner redeploys it with
  `hlctrl compose` or by release. Reads of its `secrets/` are refused for both
  (`docs/operation-safety-architecture.md` §4.5).
- There is no read-only docker-socket-proxy: write verbs (restart/deploy) are
  required, and the helper exposes no docker passthrough. `docker.exec` is not
  one: it runs an argv in a resolved container only, with no flag that widens it;
  nor is `compose.oneshot` or `compose.job_start`, whose container is the service as its definition
  renders it, with no flag that adds a mount, port, env, entrypoint or privilege;
  nor `docker.copy_in`, which writes the bytes one call carries to one absolute
  path in a resolved container and has no flag that writes anywhere else.
- A **grant principal** (§6.1) is bounded by its spec, checked on the server
  against resolved targets, and its calls reach the helper as a `tenant`
  carrying its projects and resolved allowance, which the helper enforces as a
  second check (§6.3). A grant's reach is therefore at most what the operator
  could do with the same ops on the same targets, narrowed to its projects
  plus its allowance: a grant carrying `file.write` and `compose.up` on a
  project can start a privileged container from it only when its allowance
  admits `privileged` (§6.3). Destructive ops (`dataset.destroy`, `dataset.rollback`,
  `snapshot.destroy`, `file.remove`, `dir.remove`) are grantable; only the ops
  `grants.rs` `UNGRANTABLE_OPS` names (`secret.set`, its dry run `secret.check`, the
  recursive `dir.remove_tree` and its preflight, the project lifecycles that reach beyond a project, the
  baseline changes) and the grant, sandbox, audit and approval categories are not. Every
  grantable op can be scoped to the narrowest thing it acts on: the dataset
  and snapshot ops by a `dataset` rule (a dataset and its descendants, e.g.
  `pool/test/agent-a`), the file ops by a `path` rule, the compose ops by a
  `project` rule (or a `root` rule, for every project of one policy root), the compose lifecycle ops, `logs.read` and
  `container.inspect` down to single
  containers by `container` rules; a `node` rule is the explicit way to
  grant them node-wide. A node's host journal (`logs.host_read`) is
  node-scoped only: just a `node` rule may list it. Under `container` rules, `up`/`start` are checked
  against the named services and the dependencies the compose file
  declares; `restart` and `stop` against the named services alone.
  A grant
  is held to the approval flag of §6.2 only as far as its own client honours
  it, and only where its `approval` maps (the grant's and its rules') leave
  the flag set: the operator who mints a grant decides which of its tools
  prompt, per tool and never per target. Whether a name exists
  outside the grant is not observable to it: both are the same
  `forbidden_by_grant`. What remains observable is timing (a name-level
  refusal asks no node; a resolution does) and, once a call is authorized,
  the action's own errors on the in-scope target.
- **Proposals** (§6.2) add one approver surface, the dashboard listener (§6.1),
  and one channel from an agent to the owner. They add no reach for an agent: a
  step is authorized against the grant's rules when proposed and again when
  run. What the owner approves is bounded by what the grant could be given.
  - **Forged `Remote-User` or proxy headers.** The dashboard acts on
    `Remote-User` only together with `X-Hlctrl-Proxy-Secret` (at least 32
    bytes, constant-time compare, no default, no open mode); every refusal of
    either is the same `401`. Whoever holds the secret can assert any name,
    approvers included, so the secret is the approval credential: it lives in
    the server's environment and, in plain text, in the reverse proxy's
    dynamic configuration, and anyone who can read either, or reach
    `dashboard_bind` and guess it, can approve. The listener is meant for an
    address only the proxy reaches; the secret's length is the only bound on
    guessing, because the listener has no limit on failed requests. The proxy
    must strip a client's own `Remote-User` and `Remote-Groups` before
    forward-auth and must add the secret only after it (`setup.md`). The
    owner's access rule at the identity provider is the access check unless
    `dashboard_users` narrows it.
  - **CSRF and clickjacking.** A decision is a POST whose `Origin` must equal
    the dashboard's own origin (no `Referer` fallback) and whose form token is
    an HMAC, under a key derived from the proxy secret, of the user, the
    proposal id, the action and the revision. The pages carry no script, a
    `Content-Security-Policy` of `default-src 'none'` with `frame-ancestors
    'none'`, `X-Frame-Options: DENY` and `Cache-Control: no-store`. With
    `public_base_url` set, a `Host` other than its own is refused (`421`),
    which also answers DNS rebinding. A form token does not expire while its proposal is pending and
    unchanged; a changed proposal changes the revision and so the token.
  - **Approval of content the owner did not see.** The revision check above
    refuses a decision on a proposal that a dedupe update changed after the
    owner loaded it. It does not cover the content of a compose file edited
    between the proposal and the approval (§6.2, a known limit).
  - **Agent text shown to the owner.** Rationale, evidence, step arguments and
    results are agent- or node-written: the dashboard escapes them and writes
    every control, bidirectional or invisible character as `\u{...}`; the
    Matrix notice drops markup characters and `@` mentions, and carries neither
    arguments, evidence nor results.
  - **SSRF through callback URLs.** A proposal's outcome is posted only to the
    URL `server.yaml` `proposals.callbacks` names for its source, never to one
    a grant or a proposal carries, and only if it lies under a
    `callback_allowlist` prefix (same scheme, host, port, whole path
    segments); the check runs when the policy is read and before each send.
    The client follows no redirect and reads no response body, so a receiver
    cannot be used to reach another host or to return data. Each callback is
    HMAC-signed with a separate secret. Only the owner, who writes
    `server.yaml`, can add a destination.
  - **Spam and loops.** Per-grant `rate_cap` creations per hour, a dedupe key
    that updates a pending proposal instead of adding one, a deny cool-off
    (the same op for the same key is refused after a denial), a flap guard
    (a condition that clears and returns within `flap_window` reopens one
    proposal), a step and size cap per proposal, and `pending_ttl` expiry
    bound what an agent can put in front of the owner. The Matrix and callback
    channels are best effort and bounded in flight; a failure is logged and
    dropped.
  - **Restart during a run.** A server that stops while a proposal runs marks
    it `interrupted` at its next start, leaves the step it was on `running`
    (its outcome is unknown) and runs nothing again; the owner reads the
    record and proposes again if needed. A run that cannot read the grant
    store (after one retry) is marked `interrupted` the same way at once and
    reported, not left for the restart.

### 6.6 SSH host-key trust

Caller auth (§6.1-§6.2) gates who may ask for work. This section covers the
other direction: how the control plane decides the node it reached is the
node it meant to reach.

- **Policy is accept-new (TOFU) by default.** `SSH_STRICT_HOST_CHECKING`
  defaults to `false`, which maps to `StrictHostKeyChecking=accept-new`: an
  unknown host is pinned on first contact, and a *changed* key is refused.
  Set it to `true` to require the pin to exist up front. See the §9 table row
  *Host-key policy*.
- **The pin is only worth as much as the store that holds it.** accept-new
  buys nothing if the trust store is discarded between connections — every
  node is then "unknown" again and re-pinned without complaint, which is
  indistinguishable from an attacker substituting a key.
- **Where the store lives.** By default OpenSSH resolves
  `$HOME/.ssh/known_hosts`; in the release image, which runs as `PUID` (default 10001) with
  `HOME=/home/hlctrl-mcp`, that is `/home/hlctrl-mcp/.ssh`,
  which is **container-writable-layer state**. `SSH_KNOWN_HOSTS_FILE`
  overrides the path for the session pool.
- **What happens on container replacement.** A restart preserves the writable
  layer, so pins survive. A `compose up` that recreates the container, or any
  image pull, does **not** — without a mount, every node silently re-TOFUs on
  the next connect. The image therefore declares `VOLUME /home/hlctrl-mcp/.ssh`, but a
  `VOLUME` alone is a signpost, not a guarantee: an anonymous volume dies with
  `docker rm -v`, `compose down -v`, or a prune. **A durable deployment must
  bind-mount a host path (or a named volume) at `/home/hlctrl-mcp/.ssh`, or point
  `SSH_KNOWN_HOSTS_FILE` at a persistent path.**
- ControlMaster sockets live in a per-process directory
  `homelab-ctrl-mux-<pid>` under `$XDG_RUNTIME_DIR` when that is set to an
  absolute path, else under `/tmp` — not in `~/.ssh`, so that directory
  carries only `known_hosts` and the mounted key and is safe to mount
  wholesale. The directory is created mode 0700; whether created or found,
  it must be a real directory (not a symlink) owned by the process's
  effective uid with mode exactly 0700, or `SessionPool::new` refuses it
  with `ControlDirError` and the binary does not start.
- **Recovery.** When re-establishing a store, carry existing pins over rather
  than re-TOFUing, verifying each against an independent source (the host's
  own `/etc/ssh/ssh_host_ed25519_key.pub`, or a pin already held elsewhere).
  `ssh -o StrictHostKeyChecking=yes` from inside the container refuses to
  TOFU, so a successful connection proves the pin was already trusted.

---

## 7. Changelog subsystem

- Entries live in `homelab-state/changes/` (§11): **file-per-entry**, YAML
  frontmatter (`date`, `summary`, optional `nodes`/`tags`/`issues`), optional
  body. No monolithic `CHANGELOG.md`.

- `changelog_add` validates and normalises the entry before writing (logic lives
  in `hlctrl-core`, shared by the CLI and the MCP), then **direct-pushes** it to
  the changelog branch (`HL_CHANGELOG_BRANCH`, default `master`) — append-only
  and git-tracked, so a bad entry is revertible rather than gate-reviewed. The
  state repo enforces correctness of `changes/` with a **server-side pre-receive
  hook** (markdown validation of changelog entries; it must accept pushes that
  touch other paths, which the admin's configuration pushes do); a hook
  rejection surfaces to the caller as a schema
  error (distinguished from a retryable non-fast-forward). The landing passes
  the write guard of §11 and may add a file under `changes/` and nothing else.

- **Validation has two axes, handled differently on purpose** (`changelog::validate`
  and `changelog::mdfix`):
  - **Frontmatter schema** — date format, summary presence, node names against
    inventory. A **hard gate**: rejected, never repaired, because a wrong value
    cannot be inferred. This runs before any git operation, so an invalid entry
    never reaches the remote hook.
  - **Markdown body formatting** — **auto-fixed** rather than rejected, using
    `rumdl` as a library with the same rule set the state repo lints with
    (standard flavor, `MD013` disabled, mirrored in `.rumdl.toml`). Formatting
    is mechanically recoverable, so a malformed body simply cannot be written.

  The split follows a hard constraint: `rumdl` has **no frontmatter-schema
  awareness** — it accepts an invalid date, an unknown node, or a missing
  summary without complaint. It can only repair markdown structure. Conversely
  the schema validator has no opinion on formatting. Neither tool can cover the
  other's axis.

- Auto-fix is applied **before** the filename's content hash is computed, so the
  stored name always derives from the bytes actually written, and the fixed
  content is re-parsed and compared field-by-field before landing: auto-fix may
  reformat a body, never alter frontmatter. That guard cannot fire while MD072,
  the only rule that would reorder keys, stays off (rumdl's default), and is
  kept as insurance — enabling it would reorder frontmatter keys away from the
  fixed order `date, summary, nodes, tags, issues`, which every stored entry uses. The `rumdl` dependency is pinned to an exact version for the
  same reason: its fix behaviour defines the bytes we store.

- `ChangelogAddResult.rules_applied` reports which markdown rules changed the
  submitted body (omitted when none did), so a caller can tell that the stored
  entry differs from what it sent.

- **Landing is an out-of-tree direct push to `master`.** Entries are
  file-per-entry and purely additive, so concurrent writers never conflict on
  content. The commit is assembled from git objects and a scratch index and
  pushed straight to the branch; **the local checkout is never touched** — not
  HEAD, not `.git/index`, not a working-tree file. `state_root` is routinely a
  clone with the operator's own work in progress in it, so the landing path
  treats it as read-only. The sequence is: `fetch origin <base>`; resolve the
  tip; list `changes/` **in that tip** to choose a filename (with a
  high-entropy suffix, so same-second / same-slug entries from different
  writers get distinct paths); write the rendered entry to a temp file outside
  the repository and `hash-object -w` it into the object database; `read-tree`
  the tip into a temp index, `update-index --cacheinfo` the blob at
  `changes/<name>.md`, `write-tree`; `commit-tree` with the tip as parent;
  `push origin <commit>:refs/heads/<base>`. A non-fast-forward rejection means
  a concurrent entry landed first: the commit is **rebuilt** against the new
  tip — re-listing `changes/` so the other writer's entry is carried forward
  rather than replaced — and re-pushed, bounded by `MAX_PUSH_RETRIES`. A
  pre-receive hook rejection is permanent and surfaces as a schema error; there
  is nothing local to roll back, and the unreferenced objects are reaped by
  `git gc`.

- **An unreachable state repo queues the entry; it never drops it.** The change
  an entry records has already happened, so a landing that fails with a git
  failure (the remote down or answering 5xx, as while the reverse proxy in front of
  the git host is recreated by the very call being recorded, or a push that lost the
  race on every attempt) writes the validated, rendered entry to the clone's
  **outbox** (`changelog::outbox`: JSON files in `<git-dir>/hlctrl-outbox/`) and
  answers `queued`. The outbox holds files, not commits: a tool commit never
  moves HEAD, and a commit on the checked-out branch would make the next
  fast-forward pull of the clone diverge. It lives in the clone's git directory,
  so it is never tracked, survives a restart with the clone, and is gone with it.
  An entry is landed from the outbox through the same path as a live one
  (out-of-tree build, the write guard of §11, never forced) with its name chosen
  from the remote listing at that time; the spool file is removed only after the
  push, and an entry already on the remote under its own name and content is
  cleared, not pushed again. The server's retry loop (`state_retry`) flushes
  the outbox at start, every minute and on every push to the state repo
  (webhook), backing off while the remote stays down; a successful
  `changelog_add` also flushes the clone it ran on, which is how the CLI (no
  loop) catches up. A pre-receive hook rejection stays permanent: it is an error
  when the entry is added, and an entry the hook refuses later is moved to the
  outbox's `rejected/` for the owner. The same loop re-runs the baseline history
  reconcile while a call reported `history: pending`, so that outage is caught up
  as well. `changelog_list` lists the queued entries beside the clone's own.

- **User-visible consequence: a landed entry is on the remote, not in the local
  checkout.** It appears there when that clone next pulls — via the push-webhook
  (§3.1) on the MCP host, or a manual `git pull` for a CLI user. `changelog_list`
  and `changelog_show` read the working tree, so they will not report a
  just-added entry until then.

- **Search ranks in a wiki and reads the entry from the clone**
  (`changelog::search`, `homelab_changelog_search`, `hlctrl changelog search`).
  Substring matching on `summary` is what `changelog_list` offers; a topic
  question is answered by a private mcp-md-wiki instance that indexes the
  state repo's `changes/` directory and ranks its passages. The search sends
  the wiki one stateless `tools/call` of its `search` tool over HTTP (bearer
  token, no redirect, bounded time and body size) and receives passages
  (`file_path`, `score`, `text`). Each file is then resolved against the
  entries `changelog_list` reads from the controller's clone: the hit's `file`,
  `date`, `summary`, `nodes` and `tags` are the clone's, its `snippet` and
  `score` the wiki's, and the best-scoring passage stands for an entry whose
  several passages matched. The clone stays the authority on what an entry
  says and whether it exists, so a passage for a file the clone does not hold
  (the wiki is ahead of the clone, or the file is not a changelog entry) is
  dropped, and a search can return fewer hits than asked for. The `node`,
  `tag` and `since` filters are applied by the wiki and need its schema to index
  `nodes`, `tags` and `date`, and `since` needs the wiki to take a date string
  as a range bound (`{"date": {"gte": "YYYY-MM-DD"}}`); a wiki that cannot
  answer a filter refuses the query (`wiki` kind `bad_query`) rather than the
  search silently ignoring it.
  Search is a read: it writes nothing to the clone, the wiki or a node, and
  needs no push access. The wiki holds its own copy of the repo, refreshed by
  its own push webhook, so a just-landed entry is searchable after the wiki
  has pulled and re-indexed, and shown after the clone has pulled (TOOLS.md
  §Changelog tools, §Configuration *Changelog search wiki*). Without a
  configured wiki the tool is still listed and answers from the keyword
  fallback (`not_configured`).
  The wiki embeds every query, so a configured wiki whose embedding service is
  down, that fails, or that does not answer is replaced for that call by a
  term match over the clone itself (`keyword_search`; the one place that
  decides which failures degrade is `degrade_reason`). The answer is marked
  `degraded` and its hits carry no `score`; every other wiki failure stays an
  error. Both callers get it, and the grant check is the same.

- **Which changes write an entry** (`changelog::log_change`, `log_compose`,
  `log_lifecycle`; both callers, both edges). A tool writes one entry for a
  call under its `reason`, tagged `[area, op]`, unless the call asks for none
  (`changelog: false`, `--no-changelog`; a grant may not), the owner's
  `server.yaml` setting for the op is `never`, the call gave no reason (a
  lifecycle entry needs none), or the op records only on request and the
  call did not ask (`changelog: true`, `--changelog`). The routine ops record
  only on request by default: docker exec and compose `stop`, `restart`,
  `start`, `pull`, `rm` and `rmi` (`changelog::ROUTINE_OPS`, the one list).
  Every other op records by default. `server.yaml`'s `changelog` key
  (`record`, `on_request`, `never`) replaces the default per op and project
  on the MCP server, for operators and grants alike, since the owner writes
  it; the CLI reads no `server.yaml` and keeps the built-in defaults. The
  response's `changelog` names which rule held (`suppressed`, `policy`,
  `no reason`, `routine`). A grant still gives a reason for every change, and
  every grant call is in the audit log whether or not it is recorded here;
  the audit log is kept only with a state directory and is pruned by age and
  row count, so the changelog is the long-lived record (TOOLS.md
  §Conventions, *The automatic changelog entry*).

- **Compose entries carry the run's outcome** as their body
  (`hlctrl_compose::outcome::changelog_body`, on both edges): the project and
  node, the services the run was limited to, and each container's closed
  action value and the state the node reports afterwards; never compose's
  output or its own words.

- **Pruning is the admin's, on the CLI only** (`changelog::prune`, `hlctrl
  changelog prune`). It removes *auto entries* in bulk: tags exactly
  `[area, op]` for a pair a tool writes (`changelog::AUTO_OPS`) and no issue,
  so a manual entry tagged any other way, and a lifecycle entry, is never
  selected (a hand-written entry tagged exactly like an auto entry cannot be
  told from one). The admin picks them by
  op, the routine set, summary or body pattern, or date, rescues some by
  pattern, reviews a dry run (the default) and lands the removal with
  `--apply` as one commit through `land_tool_commit` (area `changes/`, built
  on the fetched tip, never forced). It is bulk maintenance of tool-owned
  data, like `hlctrl state sync-baselines`: there is no MCP tool, so no agent
  or grant can delete history, and the server never deletes an entry. Git
  history keeps every removed file (`git revert` restores them); the
  repository does not shrink.

- Needs only **push access** to the state repo on the MCP host — a
  git push credential (deploy key or push token), **not** a Gitea API token.

- The changelog is controller-local: it is written after a helper session
  closes and never touches a node. A search likewise asks no node; its one
  outbound request goes to the wiki.

---

## 8. Components and verification

- **Controller.** `hlctrl-core` (shared logic and the read tools), `hlctrl-compose`
  (parallel compose engine), `hlctrl-tui`, the `hlctrl` CLI and the `hlctrl-mcp`
  server. The MCP write path is gated by `require_reason` and the approval of
  §6.2.
- **Node.** `hlctrl-priv` with the typed op set, the relay transport, node
  policy, flock locks, the secrets floor and the per-role compose check. Every
  node operation of the control surface (files, secrets, datasets, docker,
  compose, locks) goes through it. `packaging/` holds the systemd units, the
  sshd block, the Ansible role and the `flake.nix` NixOS module.
- **Verification.** Unit and in-process tests run in CI (`ci-fast`). `ci-slow`,
  run on the PR merged onto master once the PR is armed for auto-merge, runs the
  workspace tests on that merge, compiles every integration test target, runs the
  VM integration suites (`integration/`) against a fresh guest on a KVM host, with
  the node helper binary a release would publish, and builds and smoke-tests the
  server image. The same suites run locally with `integration/vm-local-test.sh`.
  The VM suite covers an Ubuntu guest only, so the compiled-in program paths and
  the docker compose plugin location on other distributions are unverified.

The MCP server deploys as a **container on the control-plane node** (§3): the
image is built and pushed to GHCR by CI and pulled by that node's compose
service.

---

## 9. Key decisions

Scoped to `homelab-ctrl`.

| Decision | Choice and reason |
| --- | --- |
| Code structure | `hlctrl-core` lib → `hlctrl-compose` engine → `hlctrl-tui` → `hlctrl-cli` binary; separate `hlctrl-mcp` binary. A binary never shells out to another, and the server is its own entrypoint so it cannot start by accident from the CLI. |
| Node access | A root helper serving a closed set of typed ops, reached through a forced-command relay: the boundary is the op set, not a shell, so a mistake lands on a typed refusal. |
| Transport | Session channels over one pooled SSH master, running the relay; no forwarding of any kind, so the key reaches no other socket on the node. |
| Node policy | On the node (`/etc/hlctrl/policy.yaml`), written by Nix/Ansible; the controller reads a validated copy for early errors and redaction. The helper is authoritative. |
| Locks | `flock` held by the helper process; released by the kernel on exit, so there is no TTL or reclaim. |
| Compose engine home | Dedicated `hlctrl-compose` crate over `hlctrl-core`, so the core shared by the MCP stays small. |
| Compose dispatch | One `compose.run` helper call per target; no docker contexts or bind mounts. |
| Compose concurrency | Two-level semaphores (global + per-node), always acquired global-then-node. |
| Compose dep ordering | Forward graph for `up`/`restart`, reverse for `down`, no gating for `pull`/`rm`/`rmi`. |
| Approval mechanism | Server-decided for admin calls (§6.2): per-tool modes (`always`, `dynamic`, `never`) from `server.yaml` `approval`, asked through the client's gate, chosen by `approval.gate.clients[<client_id>]`, then `static_token`, then `default`, then `auto` (form elicitation, or `approval_required` + `homelab_approve`, per call when `auto` offers both and the summary does not fit the elicitation dialog; `none` for trusted automation approved upstream, which asks nothing and audits `approved_upstream`; the `link` page is not implemented, and a client with no usable gate runs a trigger's call unasked with a warning and refuses an `always` tool's, by default, per `approval.gate.unavailable`). One prompt per call, listing every reason. For a client that asks on `_meta["anthropic/requiresUserInteraction"]`, an `always` tool's flag stands for the gate, except on the tools that can find a reason of their own. `homelab_docker_exec` or `homelab_docker_copy_in` into a privileged container asks (`exec_privileged`). Tenants are never asked: for a grant the flags, overridable per tool by its `approval` map or a rule's, are advertised metadata only; `homelab_docker_exec`'s output is scrubbed of known secret values by the helper (best-effort) and its argv is not allowlisted. |
| Proposals gate | A grant given an op as `approval: propose` proposes it and the owner's approval runs it (§6.2): a durable row in the state database, separate from the in-memory asks of an admin's call, so it survives a restart and waits days for a human. Capture runs the call as the grant to its first approval settle point and never executes; replay is the grant's own call, re-authorized now, stopped by a digest that no longer matches. Only the handler-gated tools of `approval::PROPOSABLE` can be steps. Approval is on the dashboard only, by no MCP tool, so nothing an agent holds can approve. Known limit: the digest does not cover compose file content. Record: `docs/decisions/triage-proposals.md`. |
| Proposals dashboard | A second listener with its own router, behind a reverse proxy that authenticates the owner, trusting `Remote-User` only together with a shared secret the proxy injects; forms are CSRF-guarded by `Origin`, a token bound to user, proposal, action and revision, and a revision check in the store. A separate listener keeps every dashboard route off the MCP listener and every MCP route off the owner's browser surface, and keeps the approval credential a secret the agent side never holds (§6.1, §6.5). |
| Grant administration | Operator OAuth token only (any scope); the static token can never mint a grant; the mutating tools ask for approval (unless the client's gate is `none`). Audit row per tool call, written at the one `call_tool` choke point. |
| Read hardening | Fixed verbs, no passthrough; no docker-socket proxy. |
| MCP write surface | `homelab_compose` with a bounded `operation` enum, `down` and `rm`/`rmi` split into their own tools (Claude Code's permission rules match tool names only). |
| `require_reason` policy | Per-op, config-file-overridable, with a precedence chain of project per-op, project default, global per-op, then global default (`policy.rs`). |
| Changelog coupling | A `reason` on a write auto-logs it, except the routine ops (exec and compose `stop`, `restart`, `start`, `pull`, `rm`, `rmi`), which record only on request; the owner's `server.yaml` `changelog` setting overrides either default per op and project (§7). |
| Secret resolution | Server-resident 1Password service-account token, `op` CLI run as a subprocess. |
| Manifest inspect | Runs on the controller (registry client), not the node. |
| Host-key policy | accept-new (TOFU) by default, `SSH_STRICT_HOST_CHECKING=true` to harden; trust store path overridable via `SSH_KNOWN_HOSTS_FILE` (§6.6). |

---

## 10. Tool inventory

The tool inventory is [`TOOLS.md`](TOOLS.md); candidate tools that do not
exist are listed in its "Deferred / candidate tools" section.

---

## 11. The state repo: `homelab-state`

The MCP server and the CLI are backed by one git repo, never used directly:
**`homelab-state`**. At its root:

- **Configuration** — everything that defines what the server and the nodes do.
  Only the human admin writes it, by hand and a push; the server, the CLI and the
  nodes never do (the write guard below), and the nodes' clones are read-only.
  - **`server.yaml`** — the server's policy and its optional `loki` and
    `file_rules` sections (TOOLS.md §Configuration).
  - **`nodes/<host>/policy.yaml`** — each node helper's policy, delivered to the
    node by `policy.sync` (§3.1). Where the node pins signing keys, the commits
    that change `nodes/<host>/` are signed by the admin (below, and `docs/setup.md`
    Stage 1).
  - **`inventory/nodes.yaml`** — read by `hlctrl-core` (`Config::inventory_path`).
  - **`hlctrl_key.pub`** and **`ansible/inventory/`** — the controller's public
    key and the Ansible inventory of `packaging/` (`packaging/README.md`).
- **`changes/`** — the changelog, written and read only through the
  `changelog_*` tools (§7); nothing else writes entries, and only the admin's
  `hlctrl changelog prune` removes them (§7).
- **`baseline/`** — the history of every compose project's baseline record,
  `baseline/<node>/<project>.json` (below). The node's own record
  (`/var/lib/hlctrl-priv/baseline/<project>.json`) stays authoritative for
  enforcement; this is a copy for reading how a ceiling came to be.
- **`proposals/`** — the proposal index, `proposals/<id>.md`: one Markdown document per
  proposal that reached a final state (rewritten while one is reopened), written by the
  server only (never the CLI), for the
  wiki behind `homelab_proposal_search` to index (TOOLS.md §The proposal index). The
  server's state database stays authoritative; a search resolves the wiki's hits against it
  by id.

`changes/`, `baseline/` and `proposals/` are the **tool-owned areas**
(`hlctrl_core::git::ToolArea`).
The repo has one branch, `HL_CHANGELOG_BRANCH` (default `master`): the clone's,
the webhook's and the tools' commits'.

**The baseline history** (`hlctrl_core::baseline_history`). After every change
to a baseline the server or the CLI made, `record` reads the project's whole
record through `compose.baseline` (admin role), renders it as stable JSON (sorted
keys, no timestamps, a trailing newline) and, only when it differs from what the
remote tip holds at `baseline/<node>/<project>.json`, commits it through
`land_tool_commit` under `ToolArea::Baseline`, with a subject of the form
`baseline(<node>/<project>): <summary>` and a body of the items that joined and
left, the call's reason and the tool. The
changes that call it are the explicit tools (`homelab_compose_baseline_set`,
`_add`, `_remove`), an approved write that recorded items and an operator's
`up` or `rebuild` (admin), on the server, and the same commands on the CLI. It is
best effort and its result is the tool's `history` field (`committed`,
`unchanged`, `pending`): the baseline change already happened on the node, so a
failed read, scrub, commit or push never fails it. `reconcile` is the catch-up: it
walks the nodes (the projects each helper discovers plus those git holds), runs
the same writer for each, skips a node it cannot reach, and is the one place a
file is removed (a node that reports no record). The server runs it in the
background after the first pull at start (it never delays or fails startup);
`hlctrl state sync-baselines` runs it on demand. Every history write runs behind
one process-wide lock, and `land_tool_commit` rebases onto the remote tip, so the
server and a CLI on another machine do not conflict. No secret value is committed:
the record comes from `compose.baseline`, whose helper-side exact-match scrub is
the one every tool output passes, the rendered text passes `secret.scrub` once
more, and the free-form values an item carries (an unjudged key's value, a
network definition's options) are masked by name and shape; a scrub that fails
or is incomplete commits nothing. The webhook pulls a push of `baseline/` only
and applies nothing, so the server's own commit starts no loop.

**The write guard.** `GitRepo::land_tool_commit` (`hlctrl_core::git`) is the only
way the server and the CLI write to a repository; the staging, committing and
pushing plumbing is private to it, so no caller can go around it. Each attempt
fetches the branch tip and builds the commit out of tree on it (so it sits on
whatever a human pushed meanwhile), staging the caller's `StagedChange`s (a put
of a regular file or a removal; nothing else is representable). Before the commit
object exists the guard judges the diff against the tip (`judge_diff`): every
changed path, on both sides of a rename and deletions included, must be a plain
repository path (no absolute path, no empty, `.`, `..` or `.git` component)
strictly inside a tool-owned area, and every new entry a regular `100644` file. A
refusal is the typed error `write_refused` (`HlError::WriteRefused`; `path` and
`reason` `outside_allowlist`, `not_regular_file`, `malformed_path` or
`malformed_diff`) and nothing is pushed. The push takes only the resulting
`GuardedCommit` and is never forced; a non-fast-forward rejection rebuilds the
commit on the new tip and retries, bounded; a pre-receive hook rejection is
permanent (a `schema` error, field `pre-receive`) and not retried. So the server
and the CLI never commit a configuration file and never rewrite or revert a human
commit. The credential that pushes is repo-wide (`HL_STATE_TOKEN` can write
every path), so this boundary is a property of the controller's code, not of the
token (§6.5).

**The server's clone** (`HL_STATE_REPO`) is a full clone of `HL_CHANGELOG_BRANCH`,
made at startup when the path is missing or empty and `HL_STATE_URL` is set.
`HL_STATE_TOKEN` (or `HL_STATE_TOKEN_FILE`) is a Gitea access token with write
access to the repo, the credential of the bootstrap clone, every pull and the
tools' pushes. A failed clone stops the server; a non-empty directory that is not
a clone is left alone and reported by `/healthz`; a missing clone whose URL is
unset or blank is logged and the server starts without it (nothing is applied,
the last-good `server.yaml` or the defaults are in force, and the inventory, the
node policies and the changelog are unavailable). For the server the URL has no
default. The token is sent as an `Authorization: Basic` header through git's
`GIT_CONFIG_COUNT` environment (`hlctrl_core::git::GitAuth`), so it is never in
argv, the clone's `.git/config` or the remote URL; a failed clone names the URL
without its user information. Unset, git uses whatever the remote URL and the
container provide (an SSH key for an `ssh://` URL). After that the clone is kept
current by the push webhook and by one pull at startup (§3.1), and does not pull
otherwise. The retired `HL_CONFIG_*` variables and `HL_STATE_WEBHOOK_BRANCH` are
refused at startup by the server and the CLI, naming their replacements
(`hlctrl_core::config::RETIRED_VARS`; TOOLS.md §Configuration).

Each node's clone is the opposite: shallow (`--depth 1`), sparse, restricted to
`nodes/<host>/`, fetched with a read-only credential and created (when
`HLCTRL_CONFIG_URL` names the repo and none exists) and updated only by the
helper's `policy.sync`. A node can also pin SSH signing keys
(`/etc/hlctrl/allowed_signers`, installed by the node's provisioning, never written by the
helper): `policy.sync` then installs a fetched commit only if its `nodes/<host>/` tree
equals the installed one or the tree of a non-merge commit in `installed..fetched` that
touches `nodes/<host>/` and is signed by a pinned key, so a push by anyone but the holder of
a pinned key does not change a node's policy, whatever Gitea holds. The controller's own
`changes/`, `baseline/` and `proposals/` commits are unsigned and pass because they change nothing under
`nodes/<host>/`. A refusal (`validation_failed`, reason `commit_signature`) binds both
roles and is cleared by pushing a commit that touches `nodes/<host>/`, signed by a pinned
key; a node with no file does not verify
(`docs/decisions/signed-node-policy.md`). The standalone `hlctrl` CLI manages its own clone instead
(`hlctrl_core::state::sync`), outside any project checkout, so nothing edits the
files by hand; the CLI reads the inventory and `server.yaml` from it.

The standalone CLI's settings (the server reads `HL_STATE_REPO` alone from this
table, and its URL is described above; its other repo settings are in TOOLS.md
§Configuration):

| Variable | Default | Meaning |
| --- | --- | --- |
| `HL_STATE_REPO` | `$XDG_DATA_HOME/hlctrl/homelab-state`, else `~/.local/share/hlctrl/homelab-state` | Path of the clone. |
| `HL_STATE_URL` | none | Remote cloned when the path is missing, e.g. `ssh://git@git.example.org/acme/homelab-state.git`. Anything `git clone` accepts, including a local path. Unset or empty: a missing clone is a configuration error naming this variable; an existing clone pulls from its own `origin` and does not need it. |
| `HL_STATE_SYNC` | `auto` when `HL_STATE_REPO` is unset, else `off` | `auto` or `off`, case-insensitive; empty means unset; any other value is a configuration error. `off` disables syncing everywhere; `auto` enables it even for an explicit `HL_STATE_REPO`. |
| `HL_CHANGELOG_BRANCH` | `master` | The repo's branch: the one cloned and committed to. |

- **Every command** other than `hlctrl state` syncs the clone before loading the
  inventory. A missing clone is created with `git clone --branch <branch>`
  (`HL_CHANGELOG_BRANCH`); an existing one is fast-forwarded with
  `git pull --ff-only`. A directory that exists, is non-empty and is not a git
  clone is a configuration error.
- **Freshness window.** A pull is skipped while `.git/FETCH_HEAD` is newer than
  60 seconds, so back-to-back commands make no network calls. A fresh clone has
  no `FETCH_HEAD`, so the next command pulls once.
- **Offline behaviour is warn-only.** When the pull fails and a clone exists,
  the command prints `warning: state repo not refreshed, using the local
  clone: <reason>` on stderr and carries on with the local data. When no clone
  exists and the clone fails, the command fails.
- **`hlctrl state sync`** forces a pull regardless of the window and fails on any
  error, including an unreachable remote. A failed pull keeps git's classified
  kind to the CLI, whose error says which it was: an unreachable remote (retry
  later), a clone diverged from its remote (reset it by hand), a git lock file in
  the clone (remove it once no git runs there), or any other git failure. With
  `--output json` it prints `{"status": "<outcome>"}`, where the outcome is
  `disabled` (syncing is off; nothing touched), `cloned`, `updated`, `fresh` or
  `stale` (`stale` also carries `reason`; a forced sync itself never reports
  `fresh` or `stale`).
- **`hlctrl state path`** prints the resolved clone path and touches nothing.
- Git runs with `GIT_TERMINAL_PROMPT=0`; authentication is the user's own
  git/ssh configuration.

The server clones and reads only this repo. Durable deployment conventions
(TLS, ZFS, deploy patterns) belong in the operator's own documentation, not in
this repo.
