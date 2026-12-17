# CLAUDE.md

Rust workspace implementing the control plane for the homelab: SSH-driven
Docker Compose operations, service discovery, a changelog subsystem, and an
MCP server that lets agents drive homelab ops.

## Who This Tool Serves (project-wide, non-negotiable; read before adding any restriction)

There are two callers, and the order matters.

- **The admin is the first-class case.** The tool exists to give the owner
  better sysadmin control than ssh does.
- **The tenant is a close second, never at the admin's expense.**
- **Usability is a requirement, not a trade-off.** A design that makes the admin
  path awkward is wrong even if it is "more secure". Locking things down past
  the point of usability gets the tool bypassed, which is the least secure
  outcome there is.

Every change, and every doc, states which caller a behaviour applies to. A
change that alters either caller's experience updates every doc that describes
it, in the same PR (see **Docs Stay In Sync With The Code**).

**1. The owner, as sysadmin (primary).** The owner drives the homelab through
interactive Claude sessions (the OAuth operator tier of `hlctrl-mcp`) and the
`hlctrl` CLI. This is their main sysadmin tool, and it is the more important of
the two paths.

- **The baseline is ssh as root, not a locked-down agent.** Even a loosely
  restricted controller is far safer to hand an agent than ssh. A restriction
  that blocks the owner doesn't make anything safer: it makes the owner skip the
  tool and use ssh, where nothing is checked, logged or snapshotted.
- **Risky operations ask; they don't refuse.** For the operator, the server
  decides per call from what the change adds, then asks the owner. It asks by
  elicitation, through a flagged `homelab_approve`, or with an approval link,
  depending on the client. A change that adds nothing risky just runs.
- **No hoops.** A normal sysadmin action does not need a node-policy edit, a
  pre-declared allowlist entry or a grant. Shared networks, bind mounts,
  devices, capabilities, host networking, other projects' resources and
  external volumes are all normal sysadmin actions.
- **Friction is a cost, not a free safety win.** Typed CLI confirmations,
  mandatory reasons and required config keys each add a little; added together
  they make the tool unusable. Add friction only where the action is
  irreversible, and prefer the approval flag.

**2. Grant tokens (`hlg_`, role `tenant`) for headless agents (restrictive).**
A grant token is handed to an agent, usually on a devbox, that works on one
project without supervision.

- **Inside its scope, the agent may do everything:** edit, deploy, update,
  restart, rebuild, read logs and so on, without bothering the owner.
- **Outside its scope, it is contained.** It must not creep into other projects,
  attach to their networks, mount their paths or secrets, or widen its own
  reach. Containment rules exist for this caller.
- **The status quo stays; nothing new gets added.** What an admin set up in the
  project (an external network, a capability, a bind) stays usable by the
  tenant. A tenant may remove such an item, but it can't bring it back, and it
  can't add a new one outside its grant.

**Where restrictions live.**

- **Scope and permissions belong in the server.** They go in `hlctrl-mcp`'s
  access control and the grant definition (ops × targets, approval, and any
  allowance for networks, paths or capabilities a grant needs). That's where the
  owner can give or change them in one place, and where the caller kind is known.

- **Node policy is hard to edit and blind to the caller.** The helper's
  `nodes/<host>/policy.yaml` can't tell the owner from a grant. It holds only the
  node's own facts and the floor every caller shares: the filesystem layout
  (datasets, roots), where projects may live, and the update settings.

- **Don't put per-project or per-caller allowlists in node policy.** Anything
  there applies to the owner as a refusal, and an onerous one gets opened wide to
  keep it out of the way, which leaves it protecting nothing.

- **A hard refusal for every caller is only for host-safety floors.** The floor
  covers:
  - writes that escape the filesystem through links;
  - `/proc`, `/sys` and `/dev`;
  - writes under `.zfs`/`.snapshots`;
  - dockerd's own storage;
  - pool roots;
  - the helper's own integrity;
  - the helper running an arbitrary host command (see **Node Operations**).

  The list and its reasons are in `docs/decisions/two-caller-roles.md`.
  Everything else is either grant-scope containment, which never applies to
  the operator, or an approval prompt.

- **Each helper request carries the caller's role** (`hlctrl_priv::proto::Role`,
  threaded as `hlctrl_core::caller::CallerRole`, with no default). The helper's
  judging by role is being built on `feature/two-caller-model`. Check the code
  for what already differs per role. The controller asserts it:
  `admin` for operator sessions and the CLI, `tenant` with the grant's allowance
  for grant tokens. Anything that judges per caller judges on that role, never
  on node policy.

- **Trusted (dev/test) mode is project-level, owner-set and tenant-only.** The
  owner lists a project in the controller's `server.yaml` `trusted_projects`
  (node, project, a required `reason`, an optional `until`); no tool writes it
  and no grant can set it. A grant token's role then carries `trusted`, and the
  helper's tenant decider admits a host path of the project's own tree that
  only its place there kept out. Every floor stays on: the secret checks,
  `floor:project_file`, `writable_contains_compose_file`,
  `writable_contains_mount`, `floor:docker_system`, `floor:run_secrets`,
  unlisted paths outside the project, and every item that names no path. The
  admin is unaffected.

When a change adds a refusal, say in the PR which caller it applies to and why
the owner needs neither a config edit nor ssh to get past it.

## Image Tags: The Owner's Policy (project-wide, non-negotiable)

**Images run `:latest`.** That is the default for every service.

The one exception is a **major-version tag** (`postgres:16`, `redis:7`), and only on a key service where a major upgrade breaks things, such as a database. That line carries a comment saying why.

**Nothing in this project pins an image to a digest or holds a service to a particular image.** That rules out:

- no code that resolves a tag to a registry digest and runs, records or compares that digest in place of the tag;
- no "pull and pin" step before a run;
- no rule that admits an item only for one image (no image field on a grant or allowance, no image pin on a baseline item, no vetted-image list that a service must match by digest);
- no standards rule, hint, scaffold or doc that recommends pinning.

The only image checks allowed are the ones that enforce this policy: a digest in a compose file is refused (`standards:image_digest`), and a tag other than `latest` needs its comment (`standards:image_pin`).

An image-based safety check is never the answer to a security finding. Contain the item itself instead: its bind, capability or device, the role, or the service definition.

## Structure

- `crates/hlctrl-priv` (lib + bin `hlctrl-priv`) — the node-side privileged
  helper: runs as root, socket-activated, and serves a closed set of typed
  JSON-RPC ops. Spec: `docs/decisions/node-privileged-helper.md`. `hlctrl-core`
  depends on its lib, which owns `line`, the path newtypes and the YAML layer
  `yaml` (`serde-saphyr`; the only module that names the YAML library, and the
  one place every crate reads a YAML value and writes YAML: profiles `Config`,
  `Document` and `DocumentMerged`, `scan` for tags and merge checks, a
  block-style writer; its module docs are the contract). The exception is two
  span-reporting event walkers in `hlctrl-core`, the standards YAML locator
  (`standards::yaml`) and the redaction scan (`files::redact::scan`), which read
  parser events through `saphyr-parser` directly for byte positions. Each op that
  judges or touches content carries the caller's `role` (`proto::role`: `admin`,
  or `tenant` with its projects and allowance). The helper applies the floor
  (`floor`, `ops::integrity`) to every role, the compose and path rules and the
  per-project baseline (`baseline`) to a tenant, and scrubs known secret values
  from tool output (`ops::scrub`).
- `crates/hlctrl-validate` (lib) — file-format syntax checks for the file tools (YAML,
  JSON, `.env`, and `.toml` files written through them). The only crate that depends on a
  TOML parser; no other crate may parse TOML. Its YAML check is `hlctrl_priv::yaml`
  (`hlctrl-priv` with default features off). `hlctrl-core` calls it.
- `crates/hlctrl-core` (lib) — shared logic: inventory, SSH dispatch, service
  discovery, compose-file reads, changelog, the project lifecycles
  (`lifecycle`: create, route, rename, teardown, drift; plan then journaled
  steps, compose verbs through the `ComposeStep` trait), the infra-issue Gitea client
  (`infra_issue`, shared by the MCP tools and the CLI), the helper client (`priv_client`),
  and the filesystem layer (`fs`: path guard, ZFS/btrfs handles, dataset
  destroy), the service-usage rules served to agents (`usage`, from
  `docs/service-usage.md` in the crate, compiled in) and the refusal hints (`hints`).
  Every role-carrying function takes a `CallerRole` (`caller`): the CLI is always
  admin, and `hlctrl-mcp` maps an operator to admin and a grant to tenant.
  `baseline_history` copies a project's baseline record (read through `compose.baseline`,
  scrubbed again by `secret.scrub`) to the state repo after every change, best effort
  (`history`: `committed`, `unchanged`, `pending`), and `reconcile`s it (the server at start, `hlctrl
  state sync-baselines`); node records stay authoritative and nodes never push.
  `proposal_index` renders a finished proposal as a wiki document under `proposals/` and
  writes it the same best-effort way (`committed`, `unchanged`, `pending`); the server's
  indexer queue retries it.
  `approval_gate` is the content gate of a compose-file write; `compose_baseline`
  reads a project's baseline (the ceiling a tenant works up to) and makes the admin's
  changes to it (`set`, `add_item`, `remove`); `standards` is the homelab compose standards check
  (`server.yaml` `standards`): a tenant is refused an error finding, the admin warned.
- `crates/hlctrl-compose` (lib) — parallel compose engine on top of
  `hlctrl-core`: dispatch through the node helper (ops `compose.run` and
  `compose.build` over `SshRunner::priv_client`; the helper runs `docker compose
  --progress json`), `RunEvent` streaming, two-level concurrency (global +
  per-node semaphores), dependency-ordered scheduling, image-staleness
  checking, per-container outcomes (what a run did to each container, and
  its state afterwards). Modules: `event`, `model`, `dispatch`, `outcome`,
  `deps`, `discovery`, `filter`, `scheduler`, `checker`, `registry`.
- `crates/hlctrl-tui` (lib) — ratatui TUI driven by `hlctrl-compose`'s
  `RunEvent` stream.
- `crates/hlctrl-cli` (bin `hlctrl`) — thin CLI over the libraries above.
  Compose surface: `hlctrl compose <up|down|pull|start|restart|stop|kill|rebuild|rm|rmi|check|standards>`,
  with single-service / `--node` / `--all-nodes` targeting and
  TUI (default) / `--json` (NDJSON) / `--no-tui` rendering. Other subcommands mirror
  the MCP tools (`nodes`, `which`, `status`, `logs`, `compose-read`, `file-list`,
  `file-read`, the file, secret, dataset, snapshot, docker, lock, sanoid and
  infra-issue commands, `storage`, `usage`, `changelog`, `compose-baseline`, `compose-baseline-set|add|remove`); each tool's *CLI* paragraph
  in `docs/TOOLS.md` names its command. `hlctrl privileges
  --check [--node X | --all-nodes]` calls `meta.hello` on each node's helper and
  lists the ops whose request schema differs from this build's (per-op schema
  digests; `PrivClient` refuses those ops until the helper is updated).
  `hlctrl privileges --update [--version X.Y.Z] [--node X | --all-nodes]` (no
  confirmation; `--yes` is accepted and ignored) runs the helper's `helper.update` op (it verifies a signed release and replaces its own
  binary; on NixOS it starts `nixos-upgrade.service`); a node opts in with an `update:`
  policy section. `hlctrl privileges --status [--node X | --all-nodes]` shows each helper's
  version, plan against this build and update state (`homelab_helper_status`).
  `packaging/ansible/update-binary.sh` remains for a helper that predates
  the op.
  The CLI owns one clone, `$XDG_DATA_HOME/hlctrl/homelab-state`
  (`HL_STATE_REPO`, `HL_STATE_URL`, `HL_STATE_SYNC`, branch
  `HL_CHANGELOG_BRANCH`): the configuration (`inventory/nodes.yaml`,
  `server.yaml`, `nodes/<host>/policy.yaml`; read-only to every tool, written
  only by the human admin) and the tool-owned `changes/` (the changelog) and
  `baseline/` (the history of every project's baseline record,
  `baseline/<node>/<project>.json`, `hlctrl_core::baseline_history`) and `proposals/` (the
  proposal index: one wiki document per finished proposal, written best effort by the server only,
  `hlctrl_core::proposal_index`). `HL_STATE_SYNC=auto|off`, unset = sync only when `HL_STATE_REPO`
  is unset. It clones/pulls before each command (`hlctrl_core::state`);
  `hlctrl state sync|path` for scripts. `hlctrl state sync-baselines [--node X |
  --all-nodes]` reconciles the baseline history (CLI only: a maintenance command for the
  workstation that owns the clone). `HL_STATE_URL` has no default: a clone
  that must be made without it is a config error naming the variable; an
  existing clone pulls from its `origin`. A retired variable of the former
  config repo (`hlctrl_core::config::RETIRED_VARS`: `HL_CONFIG_*`,
  `HL_STATE_WEBHOOK_BRANCH`) stops the CLI and the server, naming its
  replacement. Never edit the clone by hand; the server clones its own at
  startup when missing (`HL_STATE_URL` with `HL_STATE_TOKEN`, which can push)
  and the webhook keeps it current. **Every commit the server or the CLI makes
  goes through `hlctrl_core::git::GitRepo::land_tool_commit`**: built out of
  tree on the fetched tip, its diff judged by `judge_diff` (every changed path
  a regular file strictly inside a `ToolArea`: `changes/`, `baseline/` or `proposals/`),
  else `write_refused` and nothing pushed; never forced. The plumbing that
  commits and pushes is private to `git.rs` and there is no working-tree
  commit: keep it that way.
- `crates/hlctrl-mcp` (bin `hlctrl-mcp`) — MCP server exposing homelab ops
  (inventory, discovery, compose operations, file and storage tools, changelog) to agents. See `docs/TOOLS.md`
  for the tool inventory (naming, auth tiers, error model). Besides operator
  sessions (OAuth), it serves scoped grant tokens (`hlg_`, route `/mcp/grant`,
  state in `HOMELAB_MCP_STATE_DIR`): a whitelist of ops × targets, enforced at
  one choke point (`authz`, `ops`, `grants`), with per-grant approval flags,
  per-rule compose allowances (resolved into the tenant role in `role`) and an
  audit log. Once `server.yaml`'s `principals` section lists an OAuth client, an
  operator's client must be listed (`owner`, or restricted to a grant-shaped
  `allow`); it binds OAuth operators only (`principals`, `authz::permits`).
  An operator's (admin's) calls are approved as the server decides
  (`approval`: gate per client or per call, per-tool modes, content triggers).
  The server serves only the MCP revisions without an `initialize`, 2026-07-28 and
  later, and holds no session: each request declares itself in its `_meta`, and an
  approval by elicitation is answered by retrying the call.
  An operator client or the static token whose gate is `none` in `server.yaml`
  (`approval.gate.clients.<client_id>`, `approval.gate.static_token`) is trusted
  automation: asked nothing, every would-be ask audited `approved_upstream`. A
  grant (tenant) is never asked: what its grant and `shared` do not cover is
  refused. The one durable ask is a proposal (`proposals.rs`, `proposals/{tools,dispatch,executor,notify,dashboard}.rs`;
  `server.yaml` `proposals`): a grant op given `approval: propose` is refused
  `propose_only` and proposed instead (`homelab_propose`, grant ops `proposal.*`); a store,
  a capture/replay dispatcher (`approval::ProposalMode`: capture never runs the call,
  replay is the grant's own call, digest-checked), an executor, a Matrix/callback notifier
  and a dashboard on its own listener (`dashboard_bind`; `Remote-User` trusted only with
  `HL_PROPOSALS_PROXY_SECRET`). The owner approves only on that dashboard: no MCP tool
  approves or denies, and proposals are MCP-only (no CLI twin). A new grantable tool needs an `ops::TOOL_OPS` entry and an
  `Authorized` witness from `HomelabServer::authorize` before it acts, and a decision on
  `@read` membership: op classes live in `ops::OpClass` beside `TOOL_OPS`, and the test
  `every_grantable_op_is_classified_or_deliberately_not` forces that decision. A grant spec
  also carries `deny` rules, evaluated after the allow rules in `GrantSpec::decide`; a deny
  always wins. The server's policy
  (`require_reason`, `shared`, `approval`, Loki)
  is `server.yaml` in the state clone, which it never writes (the push apply
  holds a `hlctrl_core::git::ReadOnlyClone` view; the tools' commits go through
  the write guard). The Gitea webhook serves the one repo with one secret
  (`HL_STATE_WEBHOOK_SECRET`) and is applied change-aware: a push whose every
  changed path is tool-owned (`hlctrl_core::git::tool_owned`, e.g. the tools'
  own commits) is only pulled; any other is applied (`server.yaml` reload,
  `nodes/<host>/**` -> helper `policy.sync`, `inventory/**` reload).
- `crates/hlctrl-test-harness` — shared integration-test harness used by the
  other crates' test suites.
- `docker/mcp/` — Dockerfile for the
  `hlctrl-mcp` release image (built `FROM rust:<pinned>-alpine3.21`, explicit
  `COPY` list rather than full build context). The server runs as the
  unprivileged `hlctrl-mcp` user, `HOME=/home/hlctrl-mcp` (volumes
  `/home/hlctrl-mcp/.ssh` and `/var/lib/hlctrl-mcp`), uid/gid from build args
  `HLCTRL_UID`/`HLCTRL_GID` (default 10001), moved at start to `PUID`/`PGID`
  (linuxserver.io convention). The image has no `USER`: its entrypoint
  (`docker/mcp/entrypoint.sh`, functions in `entrypoint-lib.sh`, tested by
  `.gitea/scripts/tests/mcp-entrypoint-test.sh`) starts as root, refuses id 0
  or an invalid id or a PUID another image user holds (a PGID another group
  holds becomes the user's primary group), chowns only the image-owned dirs, and
  `su-exec`s the server; under `user:` it execs the server unchanged. The
  entrypoint files are in `image-src-key.sh`'s inputs and re-included by the
  `.dockerignore`. The smoke test (`.gitea/scripts/smoke-test-image.sh`)
  asserts the default, `PUID`/`PGID`, `PUID=0` and `--user` starts.
- `integration/` — canonical KVM/QEMU VM integration-test harness (2-disk
  Ubuntu guest with Docker, ZFS, btrfs), for the VM suites of the node helper and
  the other crates. `integration/scripts/provision-helper.sh` installs the static
  helper, the `packaging/` units and sshd block, the suite policy
  (`integration/helper/policy.yaml`) and fixtures in the guest; the helper suite
  itself is `crates/hlctrl-core/tests/integration/helper_*.rs`. See
  `integration/README.md` for the full boot/test/teardown sequence and config
  reference.
- `docs/DESIGN.md` — architecture, auth model, components and verification (source of
  truth for how the pieces fit together). `docs/TOOLS.md` — MCP tool
  inventory/spec. `docs/setup.md` — the runbook for standing up a controller and
  its nodes (written for a coding agent to execute). The other `docs/*.md` files
  are living specs too: `docs/operation-safety-architecture.md`,
  `docs/filesystem-privileges.md`, `docs/file-management-design.md` (file and
  secret tools) and `docs/mcp-oauth-design.md` (OAuth resource server).
  `docs/decisions/` holds the point-in-time records (migration plans,
  code-review write-ups); its paths and names are as of when each was written.

## Commands

```bash
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                        # unit tests
cargo test --workspace --all-targets --no-run # compile-check integration suites, no VM
.gitea/scripts/cargo-test.sh                  # unit tests the way CI runs them (see below)
UPDATE_PROTO_SCHEMA=1 cargo test -p hlctrl-priv proto_schema_snapshot  # regenerate crates/hlctrl-priv/proto-schema.json after a helper protocol change (bump PROTOCOL first if it is breaking)
```

The helper's test fixtures (the `hlctrl-priv` unit and integration tests for the file,
secret, lock, docker, zfs, btrfs, sanoid and update ops) name the test's own uid as the
policy's `peer_uid`, and a policy may not name uid 0, so they cannot run as root. A test
that cannot run for want of a precondition (root, a tmpfs for the lock directories,
`/dev/shm`, the `git` binary) returns early, which the Rust harness reports as `ok`. Every
such return goes through `require::skip` (`crates/hlctrl-priv/tests/support/require.rs`;
the unit tests reach it as `crate::test_require`), and `hlctrl-core`'s `RuntimeFixture`
follows the same rule: with `HLCTRL_REQUIRE_FULL_TESTS` set (any value but empty or `0`)
the skip is a panic naming the missing precondition; unset, it prints `skipping: ...` and
the test returns. A new test that can skip uses `require::skip`, never a bare `eprintln!`
and `return`. A test that only means something as root uses `require::skip_needs_root` or
`#[ignore = "needs root"]`; `HLCTRL_REQUIRE_ROOT_TESTS` makes the former a panic.

`.gitea/scripts/cargo-test.sh` is what CI runs in place of a bare `cargo test --workspace`
(and the default of `docker/dev/run.sh`, whose container is root). It exports
`HLCTRL_REQUIRE_FULL_TESTS=1`. As a normal user it is one `cargo test --locked --workspace`.
As root it runs every crate but `hlctrl-priv` as before, builds `hlctrl-priv`'s tests as root
and runs them as an unprivileged uid (`HLCTRL_TEST_UID`, default 65534) through cargo's
target runner (`setpriv`), then runs the root-only tests (the
`an_ancestor_owned_by_another_uid_is_refused` unit test and the `--ignored` tests of
`tests/fs_ops.rs` and `tests/server.rs`) as root with `HLCTRL_REQUIRE_ROOT_TESTS=1`. The
runner must provide `setpriv`; the checkout, the target directory and the temp directory
searchable by that uid and the temp directory writable; a tmpfs temp directory or
`/dev/shm` for the lock directories (the helper refuses any other filesystem); and a
target directory on a disk filesystem (one lock test needs a non-tmpfs directory). The
script checks the uid's access first and names what is missing. To see that nothing skips
locally, run `HLCTRL_REQUIRE_FULL_TESTS=1 cargo test -p hlctrl-priv` as a normal user.

`hlctrl-priv` only compiles on Linux, so on macOS the commands above fail for
every crate that depends on it. `docker/dev/run.sh` runs them in a Linux
container (image from `docker/dev/Dockerfile`, built on the toolchain pinned in
`rust-toolchain.toml`; needs a Docker daemon such as `colima start`):

```bash
docker/dev/run.sh                             # fmt --check, clippy, workspace unit tests
docker/dev/run.sh cargo test -p hlctrl-mcp    # any command
docker/dev/run.sh --shell                     # interactive shell
```

`flake.nix` (NixOS module, `hlctrl-priv` package, checks) is validated without a
host Nix install by `docker/dev/nix-check.sh`, which runs the flake's checks directly
when `nix` is on PATH (the CI runner image) and otherwise in a pinned `nixos/nix`
container (`NIX_DIRECT=0` or `1` forces one).
`git add` new files first; flakes only see tracked files:

```bash
docker/dev/nix-check.sh                      # nix flake check (builds hlctrl-priv)
docker/dev/nix-check.sh module-policy-modes  # one check; this one is eval-only
```

VM-backed integration tests are `#[ignore]`d and require a live QEMU VM (see
`integration/README.md`). CI runs them in the `vm` job that `ci-slow` gates, on every
PR that touches a code path, on the PR merged onto master
(`.gitea/scripts/vm-suite.sh`). Locally (needs
`integration/vm.conf.local` and the `x86_64-unknown-linux-musl` target):

```bash
./integration/vm-local-test.sh            # boot, provision the helper, run every VM suite, tear down
./integration/vm-local-test.sh helper_    # only tests whose name matches the filter
./integration/vm-local-test.sh --shell    # boot and provision, then keep the VM up
```

## Conventions

- Rust edition 2024; the toolchain version is written in exactly one place,
  `channel` in `rust-toolchain.toml`. Bumping it means
  editing that line and nothing else: the workflows read it with
  `.gitea/scripts/rust-version.sh` and pass it to `dtolnay/rust-toolchain`
  (`toolchain:`), and the image jobs pass it to the Dockerfile as the
  `RUST_VERSION` build arg (image-build `build-args`; the arg has no default, so a
  build without it fails at `FROM`; the image's COPY list excludes the file).
  `.gitea/scripts/check-rust-pins.sh` runs in CI and fails on any other file
  that hard-codes a Rust version, so never write one in a workflow,
  Dockerfile or doc. To build an image by hand:
  `docker build --build-arg RUST_VERSION="$(.gitea/scripts/rust-version.sh)" -f docker/mcp/Dockerfile .`
- `rustfmt.toml` only pins `edition = "2024"`; otherwise default rustfmt
  style.
- Commit messages follow Conventional Commits style: `type(scope): summary`
  (e.g. `fix(ci): give each test VM a unique bridge MAC`,
  `feat(mcp): read secrets from *_FILE so docker secrets work`,
  `chore(docker): build release images on the same Rust CI validates`).
  Scope is usually a crate area (`mcp`, `priv`, `ssh`, `tui`, `ci`,
  `docker`) or omitted for cross-cutting changes.
- Workspace crates publish to a private Gitea cargo registry
  (`.cargo/config.toml`, registry `gitea`); every member crate sets
  `publish = ["gitea"]` so `cargo publish` can never reach crates.io.

### Dependencies stay current

- **The policy.** The workspace tracks the latest release of every dependency, major
  versions included. Falling behind is a defect: we went from rmcp 1.8 to 3.x without
  noticing, and a security advisory (RUSTSEC-2026-0462) only surfaced through another
  project.
- **When to update.** Any PR that touches dependencies, and any session that finds an
  outdated crate, updates it. A major bump is done in its own commit, with the breaking
  changes handled, not deferred.
- **How to check.** `cargo deny check advisories` (RustSec; `deny.toml`) and
  `.gitea/scripts/check-outdated.sh` (every direct dependency against its newest stable
  crates.io release, majors included; it reads `cargo metadata --locked`, because
  `cargo outdated` skips `workspace = true` dependencies). CI enforces both: `ci-fast`'s
  `lint` job runs the advisory check on every PR
  (`.gitea/scripts/check-advisories.sh`, a pinned, checksum-verified cargo-deny), and
  `.gitea/workflows/deps-weekly.yml` runs both every Monday and on dispatch. That run fails
  on any finding and keeps one open issue, "deps: outdated or advised dependencies", in step
  with the result. The advisory check is a PR gate; the outdated check is not (a release
  elsewhere must not fail an unrelated PR), so a PR that touches dependencies runs
  `check-outdated.sh` itself.
- **Exceptions.** An exception (staying behind deliberately) is recorded in the PR, with
  the reason and an issue to clear it. A deliberately outdated direct dependency is listed in
  `.gitea/outdated-exceptions.txt` (crate, reason, issue); an advisory ignore in `deny.toml`
  carries a `reason` that names its issue the same way.

## CLI And MCP Share The Capability, Not The Output

`hlctrl` and `hlctrl-mcp` are two ingress paths onto the same code in
`hlctrl-core` (and `hlctrl-compose`). **The MCP server is the primary
surface**: its results are structured data an agent can act on without parsing
text, and nothing is held back from them for the CLI's sake. The CLI serves a
human at a terminal: it shows the operation's real output, progress bars and
tables. The two have different readers, so a result's *shape* may differ.

**A capability that exists on one exists on the other, built in the same PR**,
unless the PR says why not. A new MCP tool ships with its `hlctrl` command, and
a new `hlctrl` command with its MCP tool; a change to one's arguments or
validation is made to both. A change to the shared function's result type lands
on both edges; each renders it for its reader.

- **Both edges are thin.** The logic lives in the shared function; each edge
  parses its arguments with the same `hlctrl-core` parsers (`AttrRequest`,
  the path and name newtypes), calls it, and renders the result. Neither
  edge re-implements validation, and neither adds behaviour the other lacks.
- **Same argument rules, same refusals.** Flag and argument names follow the
  tool's (`--path`, `--mode`, ...); the same input is refused for the same
  reason. The CLI's `-o json` body carries the tool's fields, but the CLI may
  show more (compose's own output) or render less; it never withholds from the
  tool what it shows a human.
- **The CLI escapes terminal control characters.** Text that came from a node
  (container output, compose progress, names, helper messages) is printed through
  `hlctrl_core::display_escape` (`escape_line` for one line, `escape_text` for several), so
  an escape sequence is shown as `\u{1b}`, never obeyed. It runs last, after
  `hlctrl_core::line`, and only on the terminal sinks: `-o json` and MCP results carry the
  data as it is.
- **What legitimately differs is the edge, not the capability:** the MCP
  tool's auth tier, grant op key and approval mode; the CLI's typed
  confirmation (only on the irreversible `dataset-destroy`, `dataset-rollback`
  and `snapshot-destroy`), `--yes` and table rendering. Surfaces that exist for only one
  ingress by nature (OAuth sessions and grants are MCP; the TUI and config/state
  sync are CLI) are the exception, and a PR that adds a one-sided capability
  says why in its description.
- **Each side is tested and documented.** Both get a test against the shared
  function's canned helper, and `docs/TOOLS.md` names the CLI command beside
  the tool (the *CLI* paragraph of its section).

## Errors Keep Their Structure

**Preserve the structured error; flatten to a string only where it is shown to
a human.** A `format!("… {e}")` that discards a typed error is a lossy
conversion performed too early, and everything downstream — the caller, the
MCP error code, an agent deciding whether to retry — is left parsing prose.

- **Transport failures keep their `SshError`.** `Connection` and `Timeout`
  classify to `HlError::Unreachable`, which is what lets a caller skip a node
  that is down. `Signaled`, `Spawn` and `RemoteExit` are equally worth keeping;
  a caller that wants to know *how* something failed should not have to grep a
  message.
- **Context is added, not substituted.** When a failure needs saying which
  dataset or subvolume it concerned, attach the context and keep the cause as a
  `#[source]`. Do not replace the cause with a sentence mentioning it.
- **Stringify at the edge.** The CLI renderer and the MCP error envelope are
  where a typed error becomes text. Nothing below that boundary should be
  deciding how an error reads.

The failure this prevents is concrete and has already happened here more than
once: a helper deliberately preserved `FsError::Ssh`, a caller one frame up
re-wrapped it in `FsError::Zfs(format!(…))`, and a powered-off node stopped
being reportable as `unreachable` — while a second caller of the same helper
still classified it correctly. Two callers, one helper, two different answers.

## Whitespace Belongs To The Data (project-wide, non-negotiable)

**Exactly one place decides what a line ending is, and nothing re-decides it
downstream.** That place is `hlctrl_core::line` — `strip_line_ending` for
`&str`, `strip_line_ending_bytes` for the streaming read path. A line ending
is one `\n`, optionally preceded by one `\r`. Nothing else: not a trailing
space, not a tab, not a second `\r`, not a blank line.

The rule holds for **every** stream this project reads — SSH output, local
subprocess output, file contents, anything added later — not only the paths
that happened to prompt it.

**1. The splitter strips; the parser trusts.** A byte passes through at most
one strip:

- **The transport**, for whole-output text — `classify_output` and the
  streaming pump each remove one trailing line ending per captured stream.
- **The splitter**, for rows within an output — `str::lines()`, whose contract
  is exactly the rule above.

A per-line parse function therefore removes nothing. Every byte it receives is
data. **Do not wrap `str::lines()` and do not re-trim its output** — a
defensive trim layered on the splitter is not belt-and-braces, it is a second,
subtly different rule applied to bytes the splitter already ruled on. That is
not hypothetical: private trim helpers, one per backend file, each
stripping *all* trailing `\r` rather than one, would disagree with the transport on
`"a\r\r\n"`.

**2. Trimming a stream is not the same as trimming a value.** `.trim()` is
correct on a value whose surrounding whitespace is known to be noise — a
`y/n` answer typed at a terminal, a trailing `/` on a configured URL, leading
indentation in a config line. It is wrong on command output, where the
trailing byte may be the last field's own content. Before writing `.trim()` on
anything derived from a command, state which of the two it is; if the answer
is "a stream", use `hlctrl_core::line` and let the value keep its whitespace.

**3. An over-trim below the parser is unrecoverable.** A caller that wants
aggressive trimming can always call `.trim()` on what it received. Nothing can
restore a byte a lower layer already discarded — which is why the minimum is
the only safe default at the transport, and why this is a project rule rather
than a per-parser preference.

**4. The danger is silence, not failure.** A row with a trailing space would
fail name validation and raise a loud parse error, but ZFS dataset names
and btrfs subvolume names legitimately admit spaces, so the same row parses, and
an over-trim produces a confident wrong answer instead of a visible error:
a rollback pre-check reporting a snapshot the node never listed, retention
handing a trimmed name to `zfs destroy` and reaping the wrong snapshot
irreversibly, a recursive subvolume delete mis-trimming a child into a
sibling's name. The consequences land on destructive operations, which is why
this sits alongside the node-operation rules rather than under style.

## Docs Stay In Sync With The Code

Documentation is part of the change, not a follow-up. A PR that alters
behaviour and leaves the docs describing the old behaviour is incomplete.

- **`docs/DESIGN.md`** — architecture and auth model. Update when the shape of
  the system changes.
- **`docs/setup.md`** — the runbook for standing up a controller and its nodes.
  Update in the same commit as any change to the server's environment variables
  or startup refusals, the node install steps or packaging, the inventory or
  policy schema, or the image build.
- **`docs/TOOLS.md`** — the MCP tool contract. Update in the same commit as any
  change to a tool's name, arguments, response shape, auth tier, or error codes.
  Spec it from the code, never from a neighbouring entry.
- **`docs/operation-safety-architecture.md`** — the safety contract: layering,
  the operation catalogue, reversibility, approval, the path guard. Update when
  any of those change. Its *Implementation status* table must reflect reality.
- **`docs/filesystem-privileges.md`** — what privileges the tooling needs on a
  node, and why. Update when a helper op's privilege needs change.
- **`crates/hlctrl-core/docs/service-usage.md`** — the rules agents read through
  `homelab_usage` / `hlctrl usage`: service layout, bind mounts, secrets, `.env`,
  file editing, compose ops, refusals. Update in the same commit as any change to the
  bind policy, the secrets floor, the path guard, file validation, discovery or a
  refusal rule. A new refusal rule id also needs its entry in `hints`; for bind rules
  the build enforces it (`BindRule` in `hlctrl_priv::proto::docker_ops` is their one
  definition, and `hints` matches it exhaustively). Other documentation (a
  knowledge base, a deployment's runbooks) points at this tool and does not copy
  its rules.

**Every doc is written for both callers** (see **Who This Tool Serves**). A
refusal, approval or limit is documented with the role it applies to: `admin`,
`tenant`, or the floor that binds both. Never write a rule as though every
caller were an untrusted agent. The usage text served to agents
(`service-usage.md`) tells an admin session that anything short of the floor
can be approved, and tells a tenant that its scope is final.

Three rules for how, not just whether:

1. **Specs describe what the system is — never how it got there.** No rejected
   alternatives, no evolution narratives, no "previously this said X", no
   document-history sections. Git holds the history. A reader hunting the actual
   contract should not have to skip past what was considered and discarded.
2. **A doc that has rotted is worse than a missing one**, because it is trusted.
   If a claim cannot be verified against the code, either verify and fix it, or
   mark it explicitly as unverified. Point-in-time records — completed migration
   plans, review write-ups, campaign trackers — belong in `docs/decisions/`,
   not alongside the living specs.
3. **Docs never carry this project's own release, protocol or store-schema
   numbers.** Say "the previous release" or "the current protocol"; the code and
   the generated `crates/hlctrl-priv/proto-schema.json` carry the numbers. A
   version in a doc rots into a correctness bug. The same goes for counts that
   grow with the code (tools, ops, rules, tests: point at the list that
   generates them instead) and for the version of other software a fact was
   tested with or measured on (say what the behaviour is, and that it is to be
   re-checked on upgrades). Placeholders (`X.Y.Z`) in examples, the
   workspace-version rules above, and a third-party version that is a hard
   requirement or minimum, written as one ("needs Engine 28 or newer"), may
   stay.

## Node Operations (project-wide, non-negotiable)

Every operation on a managed node is a typed JSON-RPC op served by the
`hlctrl-priv` helper, which runs as root on the node. The controller reaches it
through `hlctrl_core::priv_client::PrivClient`: each connection is an SSH session
channel on the pooled session (`SshRunner::priv_client`), whose forced command on
the node is the relay `hlctrl-priv relay`; the `hlctrl` login has no forwarding. The controller builds no
shell command for a node and holds no `sudo` grant: there is no sudoers file,
no elevated-command registry, and `RemoteCmd` refuses any command that would
run `sudo`. A new node-side capability is a new op in `hlctrl-priv`, with its
validation attached, never a new command string in a controller crate.

These rules apply to **all** node operations — ZFS, btrfs, Docker, compose,
NFS, file management, anything added later — not only to the areas that
happen to have prompted them.

**1. The caller never chooses the verb — only fills typed holes.**
Destructiveness is a property of the *verb*, not the argument. The helper
serves a closed set of ops (the `Method` enum); a request names one of them and
supplies typed params. The helper never runs an arbitrary command on the
**host**: there is no "run this command on the node" op, and none may be added.
The one carve-out is container exec (`docker.exec`), which runs a
caller-supplied argv *inside a container the helper resolved*. The container is
a lookup key, resolved by the controller (`discovery::exec_container`, exact name,
running containers only) to the name of a container it enumerated, and the helper is sent that name (which it resolves to
the id), never the caller's string; the command is an
argv array only (no shell string); and no TTY, `--privileged`, detach or
environment flag is representable. The carve-out also covers the compose
one-shot (`compose.oneshot`), which runs a caller-supplied argv inside a new
container of a compose service: the project is the one the controller
enumerated, and the service a lookup key the helper resolves against the
project's own rendered services; the command is an argv array only; the
`docker compose run` flags are static, and no TTY, privileged, detach, env,
volume, port, entrypoint, build or name flag is representable; the service
definition is judged by the same bind and capability checks as `up` before
anything runs. `compose.job_start` is that one-shot's detached form (`docker
compose run -d`, for a job that outlives the call): the same restrictions, plus a
container name the helper chooses (`<project>-<service>-job-<16 hex>`), no `--rm`,
and at most 16 job containers per project. A third carve-out, `docker.copy_in`, writes caller-supplied *bytes* rather
than a command: the file arrives on the op's input stream, declared by size and digest, and
reaches a container the helper resolved through `docker cp` with static argv and a typed
path, so it adds no command surface at all. An op's destructive variants are separate ops, not a flag on a
read op.

**2. Children are built with `exec::Cmd`, never from a string.**
Inside the helper, the one module that runs a program is
`hlctrl_priv::exec`. A `Cmd` is the resolved absolute path of a program (from
compiled-in candidates, verified root-owned; never `PATH`, the policy or a
request), static fragments (`lit`), and typed `ArgValue`s — no shell, a cleared
environment, `--` discipline. There are **three** distinct escapes to close,
and they are commonly conflated — closing one does nothing for the others:

- **Shell metacharacters** (`.; rm -rf /`) — closed by never involving a
  shell: argv is passed as an array.
- **Flag injection** (a value like `--now` read as an option) — an argument
  after `end_of_options()` cannot be a flag, and a value with a leading `-` is
  rejected where the program has no `--`.
- **The target program's own argument semantics** — `zfs destroy 'pool/a*'`
  or `systemctl status 'foo*'` glob-match *inside the program*, long after
  argv is built; `docker`, `zfs` and `find` each have their own such
  behaviours. Only per-operation knowledge closes this, which is why
  operations belong in a catalogue with their validation attached, never
  behind a generic "run any command" helper.

**3. Where an enumeration exists, resolve as well as escape.**
For mutating operations on objects the system can discover — datasets, pools,
nodes, services, containers, snapshots — treat a caller-supplied name as a
**lookup key** against a set this codebase enumerated itself, and send *our*
value to the helper, never theirs. A hostile string then fails to match and
yields a clean not-found. `homelab_compose` already works this way:
`operation` is a Rust enum and `service` is resolved via `discovery::which`
against running containers. This is a strengthening on top of rule 2, not a
replacement for it, and it does not generalize — plenty of legitimate
operations (arbitrary path stat) have no enumeration to resolve against, and
rule 2 alone must carry them.

Also, at the MCP boundary specifically:

- **Closed value sets are Rust enums.** If the set is finite, the agent picks
  from an enum and cannot express anything outside it.
- **Reject wildcards** (`*`, `?`, `[`) rather than expanding them.
- **Values become validated newtypes at the handler boundary**, not deeper. A
  raw `String` from a request must not travel more than a few lines before it
  is a parsed type or an error.
- **Values used in path positions get canonicalize-and-contain checks**, not
  just character validation — the check applied to a filename must also be
  applied to any value spliced into a path. The helper resolves a path
  beneath a policy root and operates on the resolved fd.
- **Fail closed; never sanitize.** Reject a bad parameter. Do not strip
  characters and continue — that turns "was it rejected?" into "what did it
  become?"

**4. Destructive operations carry structural guards, not conventional ones.**
Prefer making a dangerous thing *unrepresentable* over checking for it at
runtime: no code path that can emit a recursive flag, a constructor that
cannot be called without a guard, an API that offers no way to widen a
deny-list. A check someone can forget to call is not a guard.

**The raw SSH transport.** `SshRunner::run_remote`, `run_remote_streaming` and
`run_remote_with_stdin` still exist, taking a `&RemoteCmd`
(`hlctrl_core::remote_cmd`). Production code does not call them; node work goes
through the helper. Their only caller is the VM integration test
`hlctrl-core/tests/integration/connect_errors.rs` and a unit test of the
`FakeHelper` fake; every other mention is an `SshRunner` impl or test double.
`RemoteCmd` shell-quotes every runtime value passed to `.arg()` / `.args()`,
takes structure only as a `Frag` (`frag!("...")`, a `&'static str`, which fails
the build if it names `sudo`), and rejects a runtime `sudo` in command
position.

## Workflow

The pipeline reads every deployment value (registry host, owner and bot logins, VM
host, deploy endpoints) from Gitea repository variables and secrets, listed under
**Settings** below; the workflow files name none. Account names and other notes
that apply only to the upstream deployment are in **This deployment** at the end
of this section.

**At a glance (`pr-manual-release`).**

- PR open -> `ci-fast` and `ci-slow` (gate over parallel `test`/`vm`/`image`, incl. the
  VM suite) side by side, plus the `merge-gate` status (`merge-gate.yml`: the merge
  policy by author class, below). The forge's native auto-merge ("merge when checks
  succeed"), armed by whoever opened the PR, makes the merge commit once all three
  hold: the owner arms their own PR (UI, or `tea api -X POST
  repos/<owner>/homelab-ctrl/pulls/<n>/merge -f Do=merge -F merge_when_checks_succeed=true`),
  the bot arms the roll and bump PRs itself. Arming is not a trust signal.
  Never push to master; no squash/rebase.
- **Minimize the number of PRs: one PR per working session or task, however many
  fixes it holds.** CI is long-running and expensive (a full `ci-slow` with the VM
  suite runs for many minutes), so never split work into several PRs. Barely related
  changes go in as separate **commits** of the one PR, each with its own
  Conventional Commits message. Do not open a second PR for a follow-up while the
  first is open: add the commit to the first branch. This is the project owner's
  rule, not a preference to weigh.
- A master merge ships images only: `:dev`, `:sha-<commit>`, `:x.y.z-dev.N`, plus a
  `verified` commit status. `:latest` = last release; `:dev` = every code merge.
- Release is MANUAL, owner-only: `tea releases create --repo <owner>/homelab-ctrl
  --tag vX.Y.Z --target <full verified master sha> --title vX.Y.Z`. Tag must equal
  `[workspace.package] version` in the root `Cargo.toml`, which on master always holds
  the NEXT version. The release workflow never builds: it promotes the tested image,
  publishes the crates and the tested `hlctrl-priv`, deploys, then opens and arms a
  roll PR to the next patch. Minor/major bumps are made by hand in the PR that warrants them.

This is a **Gitea** repository — use the `tea` CLI for remote operations
(issues, PRs, CI). `gh` talks only to GitHub and will not work against this
host.

**Workflow: `pr-manual-release`** (see **This deployment** for where the pattern
is documented). `master` is protected and
takes no direct pushes. All work goes on a branch and lands through a PR as a
**merge commit** titled `<PR title> (#<number>)` (squash and rebase off; read
history with `git log --first-parent`); the branch is deleted on merge. A merge
ships nothing durable: **releases are created only by the owner, by hand.**

**`.gitea/workflows/ci.yml`** (`pull_request`: opened, synchronize, reopened;
concurrency `pr-<n>`), with these jobs:

- **`ci-fast`** — always runs; the gate over `lint` (general runner) and `rust`
  (`heavy` runner), which run side by side. `lint`: YAML lint, actionlint (pinned, checksum-verified,
  no suppressions but the ci-tools URL form), `shellcheck -x .gitea/scripts` (and `packaging/ansible/hlctrl-priv/files`; the
  release binary pinned in `install-shellcheck.sh` by version and tarball sha256), the script tests
  (`.gitea/scripts/tests/*-test.sh`), the Rust-version pin check, the action pin check
  (`check-action-pins.sh`: every `uses:` in a workflow is `owner/repo@vX.Y.Z`, an exact release tag,
  a shared ci-tools action by URL at an exact tag (`https://github.com/<owner>/ci-tools/actions/<name>@vX.Y.Z`,
  the form Gitea needs; `.gitea/actionlint.yaml` ignores actionlint's complaint about that form),
  or a local `./` path; a floating major tag or a branch fails, so a bump is a visible edit. An action
  with no release tags (`dtolnay/rust-toolchain`) is pinned to a full commit SHA with a comment instead.
  An exact tag can still be moved by its publisher; the owner accepted that for readability. This is
  about CI actions, not the image policy),
  the workspace version rules (`check-workspace-version.sh`), the RustSec advisory check
  (`check-advisories.sh`: cargo-deny pinned in `install-cargo-deny.sh` by version and
  tarball sha256, configured by `deny.toml`; it needs a toolchain, so `lint` installs the
  pinned Rust like `rust` does, and no secret) and the flake's
  eval-only `module-policy-modes` check (`docker/dev/nix-check.sh`, direct when
  `nix` is on PATH, else a pinned `nixos/nix` container; `flake.nix` is not a code path). `rust`: when a code
  path changed (`.gitea/scripts/code-paths.sh`: `crates/`, `docker/`,
  `integration/`, `packaging/`, `.cargo/`, `.gitea/{workflows,scripts}/`,
  `Cargo.toml`/`Cargo.lock` beyond the workspace's own version,
  `rust-toolchain.toml`, `rustfmt.toml`; never `*.md`, except under `crates/*/docs/`,
  which the crates compile in): fmt, clippy, workspace
  tests (`.gitea/scripts/cargo-test.sh`: a skipped test fails; see Commands), a compile
  of every test target and `cargo publish --workspace --dry-run`
  (with no token: the registry's cargo index is public, and a dry run uploads
  nothing). `lint` and `rust` run PR-head code, so neither is given a
  repository secret.
- **`prepare`, `test`, `vm`, `image`, `ci-slow`** — start alongside `ci-fast`
  (the heavy stages do not wait for it). `prepare` requires a same-repository PR (a
  fork's head never reaches the jobs that hold a secret, reach the VM host or write to
  the registry; a branch of this repository is trusted: write access is the boundary).
  Then it
  merges the head onto current master (`merge-tree.sh`) and reports the tree. The
  other three need `prepare`, each re-creates that tree
  (`enter-merged-tree.sh`) and, when a code path changed, runs in parallel:
  `test` (workspace tests via `cargo-test.sh`), `vm` (the static `hlctrl-priv`
  (`build-priv-binary.sh`, from a fresh `CARGO_HOME` and target dir, never the
  cargo cache that PR jobs can write), the **VM suite** with that helper installed in a
  fresh guest (`vm-suite.sh`), the helper kept as generic package
  `hlctrl-priv-tree/<tree>`) and `image` (the `hlctrl-mcp` image built and
  smoke-tested as `:build-tree-<tree>` by the shared ci-tools `image-build` action
  with `tag-tree: "false"`; relabelled from an earlier image when its
  `:src-<key>` exists, `src-key` computed by `image-src-key.sh`; the smoke script
  and the key come from the merged tree's `.gitea/scripts`, kept aside in
  `$RUNNER_TEMP/ci-scripts`).
  `ci-slow` is the gate: `needs` all of them, `if: always()`, so it **fails,
  never skips**, unless ci-fast, prepare and (code path changed) test, vm and
  image succeeded; then it checks that the image job's digest is what
  `:build-tree-<tree>` (or an existing `:tree-<tree>`) names and tags it with the
  job's `promote-tags` (`:tree-<tree>`, plus `:src-<key>` for a build from
  source) through the ci-tools `retag-image` action. No code path → green without a build.
No job in `ci.yml` merges or holds `GIT_PUSH_TOKEN`: the forge merges (native
auto-merge), as whoever armed it.

**`.gitea/workflows/merge-gate.yml`** (`pull_request_target` opened/reopened/synchronize,
`workflow_run` of `CI`, and a `*/5` `schedule` sweep; all run from `master`, never the PR;
no `pull_request_review`, which on Gitea runs the PR's own copy with the secret) — the
ci-tools `merge-gate` action posts the `merge-gate` commit status on the PR's head SHA,
as the dedicated `merge-gate` user (`MERGE_GATE_TOKEN`). Policy by author class:
the owner (`stonefish`): both CI checks green; `courier-bot`: CI green and an approval
on the head by `claude-reviewer` or the owner; `ci-bot` (the roll, ci-tools bump PRs):
CI green; anyone else: CI green and the owner's approval. A push makes an approval
stale; a dismissal is picked up by the next sweep (up to ~5 minutes), so arm only after.

**`.gitea/workflows/claude-review.yml`** (`pull_request_target` `labeled`, from `master`):
the `claude-review` label, applied by the owner (any PR) or by `courier-bot` (its own
PRs), runs the ci-tools `claude-review` action: a Claude review posted as
`claude-reviewer` (`CLAUDE_REVIEWER_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`), at most 3 rounds.
It spends the owner's Claude account; the `if:` and the action both check the labeller.

Required checks: exactly `CI / ci-fast (pull_request)`, `CI / ci-slow (pull_request)`
and `merge-gate` (no flat approval count: it cannot express the class rules);
`protected_file_patterns` `.gitea/**` makes a PR that touches `.gitea/` unmergeable
until the owner force-merges it (`tea api -X POST repos/<owner>/homelab-ctrl/pulls/<n>/merge
-f Do=merge -F force_merge=true`): the ci-tools bump PRs included. PR branches need
**not** be up to date with `master` (`block_on_outdated_branch: false`) — do not rebase a
branch because master moved, and never add a bot that force-pushes PRs. Gitea reads
`ci.yml` from the PR head, so a PR defines its own jobs.

**`.gitea/workflows/deps-weekly.yml`** (`schedule`, Mondays 05:17 UTC, and
`workflow_dispatch`; runs on the default branch): `deps-weekly.sh` runs the advisory check and
`check-outdated.sh`, fails on any finding, and with `GIT_PUSH_TOKEN` (as `GITEA_TOKEN`) opens
or updates the one issue "deps: outdated or advised dependencies" with the list, closing it
when both are clean. Filing needs the bot token to carry `write:issue`; if the API refuses,
the run only warns and still fails on the finding.

**`.gitea/workflows/ci-tools-bump.yml`** (`schedule`, Mondays 05:41 UTC, and
`workflow_dispatch`): the ci-tools `bump-pins` action moves every St0nefish/ci-tools pin to
the newest tag and, as the CI bot (`GIT_PUSH_TOKEN`), opens a PR from `ci-tools-<version>`
and arms native auto-merge on it. It edits `.gitea/workflows`, so the merge waits for the
owner's force-merge. The two ci-tools actions pinned to a commit SHA (`merge-gate`,
`claude-review`: no release tag yet) are not moved by it; re-pin them by hand to the
first tag.

**`.gitea/workflows/master.yml`** (every push to master; `master-plan.sh`):
`tag` — `:tree-<tree>` exists (ci-slow tested this tree): add `:sha-<commit>`
and `:<x.y.z>-dev.<n>`, move `:dev` if still master's tip, no rebuild; `build` —
the FALLBACK for an untested tree (master moved after ci-slow): everything
ci-fast and ci-slow run, VM suite included, then `image-build` (which tags
`:tree-<tree>` itself, the tests having passed) and the same tags; `inherit` — a
docs-only commit reuses its parent's digest; `none` — a version-only commit
(roll PR, hand bump) gets nothing. Its `verified` commit status is what a
release requires. It also rebuilds the `ci-test` image and the VM base image
(`base-ubuntu-zfs-ctrl-<ver>`) when their sources changed.

**Image tags** (`<REGISTRY>/<REGISTRY_OWNER>/hlctrl-mcp`): **`:dev`** is the
newest tested master commit (moves on every code merge); **`:latest`** is the
current release (moves only when the owner releases); `:vX.Y.Z` is immutable
(pin it to roll back); `:sha-<commit>` is what a release promotes;
`:<x.y.z>-dev.<n>`, `:tree-<tree>`, `:build-tree-<tree>` (staging, before the
smoke test) and `:src-<key>` are CI's. `/healthz` reports
`version` and `sha` = the first 7 characters of the image's git **tree** (its
`org.opencontainers.image.revision` label). `<key>` hashes everything that decides
the `hlctrl-mcp` binary and its image (`image-src-key.sh`: the crates it is built
from, `Cargo.toml`/`Cargo.lock`, the toolchain, the Dockerfile, the ISO week): a tree
with the key of an already tested image gets that image relabelled with its own
revision and sha (the ci-tools `image-build` action's `src-key` and
`relabel-lines`, seconds) instead of a compile;
`check-image-inputs.sh` (ci-fast) fails when the crate list misses one `hlctrl-mcp`
depends on.

**Releasing (owner only).** The version lives once, in the root `Cargo.toml`
`[workspace.package] version`, and **on master it always names the NEXT
release**. Every crate inherits it (`version.workspace = true`); the internal
`hlctrl-*` pins in `[workspace.dependencies]` carry `version = "X.Y.Z"`
(cargo needs them to publish) and must equal it — `ci-fast` and the release
both enforce this. To release, the owner runs:

```bash
tea releases create --repo <owner>/homelab-ctrl \
  --tag vX.Y.Z --target <full sha of a verified master commit> --title vX.Y.Z
```

`X.Y.Z` is the manifest version at that commit. The target must be `verified`
(a code merge, or a docs merge that inherited its parent's image); a
version-only commit fails closed. Always pass the full sha, never `master`.
Nothing else ever creates a release.

**`.gitea/workflows/release.yml`** (`release: published` only; runs from the
tagged commit; never builds, runs no suite): `check` fails closed unless the
sender is in `RELEASE_SENDERS` (the owner), not draft/prerelease, tag ==
workspace version with every member inheriting it and every pin equal, commit
on master, highest stable tag, `verified`, and `:sha-<commit>`'s revision label
is the commit's code; `notes` fills an empty body with the first-parent PR
subjects since the previous release; `image` smoke-tests the pinned digest and
retags it `:vX.Y.Z` + `:latest`; `crate` publishes every publishable crate
(`--no-verify`, dependency order) to the Gitea cargo registry; `binaries`
signs the `hlctrl-priv` the VM suite tested for that tree (Ed25519,
`HLCTRL_SIGNING_KEY`) and publishes it with its `.sha256` and `.sig` as generic package
`hlctrl-priv/<X.Y.Z>`; `nixbump` then opens a bump PR on the GitHub flake repo
`NIX_CONFIG_REPO` (optional: skipped when that variable is unset; never gates
`roll`); `deploy` (which waits for `image` and `binaries`, so the
new server's startup helper update finds the published `hlctrl-priv`) pokes Watchtower and
gates on `/healthz`; then
**`roll`** opens the **roll PR** as the CI bot (`release/roll-v<next>`,
`release: roll version to <next>`, `cargo release version patch`) and arms native
auto-merge on it, so it merges once the checks are green. A roll PR that conflicts with
a hand bump stays red until the next release's roll closes it.

**Bumps.** Patch: automatic (the roll PR). Minor/major: by hand, in the PR that
warrants it — `cargo release version minor --execute --no-confirm` (moves the
workspace version, every pin and `Cargo.lock`; never edit them by hand).

Recovery: re-run failed jobs (all idempotent). A broken release is not
repaired: `tea releases delete --repo <owner>/homelab-ctrl --confirm
--delete-tag vX.Y.Z`, merge the fix (master still names X.Y.Z), release again.

**Settings** (Gitea API): merge commits only, delete branch on merge; branch
protection `master` with `enable_push=false`, the required checks (CI and `merge-gate`),
`protected_file_patterns` `.gitea/**`, `block_on_outdated_branch=false`, 0 approvals,
`block_admin_merge_override=false` (the owner's force-merge); the CI bot, `courier-bot`
(write), `merge-gate` (write) and `claude-reviewer` (read) as collaborators; label
`claude-review`; tag protection `v*` whitelisting the owner and the CI bot
(a resume path only — no workflow creates a tag).

| Name | Kind | Purpose |
|------|------|---------|
| `REGISTRY` | variable (required) | Container registry host (the Gitea host), e.g. `git.example.org`; images are `<REGISTRY>/<REGISTRY_OWNER>/hlctrl-mcp` and `.../homelab-ctrl/ci-test` |
| `REGISTRY_OWNER` | variable (optional) | Registry namespace and `docker login` user; unset, the repository owner |
| `RELEASE_SENDERS` | variable (required) | Space-separated logins allowed to publish a release: the owner. Unset, every release fails closed |
| `CI_COMMIT_EMAIL` | variable (optional) | Commit e-mail of the roll PR's and the `nixbump` commits (the bot account's address) |
| `GIT_PUSH_TOKEN` | secret (repo) | CI bot token (`write:repository`, `write:package`; add `write:issue` for the weekly dependency issue): posts `verified`, fills release notes, opens and arms the roll and ci-tools bump PRs, files the "deps: outdated or advised dependencies" issue. Not in `ci.yml` |
| `MERGE_GATE_TOKEN` | secret (repo) | PAT of the dedicated `merge-gate` user (non-admin, write on the repo, scope `write:repository`): the only credential that posts the `merge-gate` status; used by `merge-gate.yml` only |
| `CLAUDE_REVIEWER_TOKEN` | secret (repo) | PAT of `claude-reviewer` (read collaborator, scope `write:repository`): posts the review; `claude-review.yml` only |
| `CLAUDE_CODE_OAUTH_TOKEN` | secret (repo) | `claude setup-token` token of the owner's Claude account; `claude-review.yml` only, handed to the model step alone |
| `PACKAGE_REGISTRY_TOKEN` | secret (user-level) | owner token: images, cargo registry (`Bearer` prefix), generic packages |
| `HLCTRL_SIGNING_KEY` | secret | PKCS#8 PEM Ed25519 private key: the release signs `hlctrl-priv` with it; the public half is the `update.public_key` in node policies. An empty key fails the release |
| `NIX_CONFIG_REPO` | variable (optional) | `owner/name` of a GitHub repo whose `flake.nix` pins `homelab-ctrl.url = "git+<this repo's URL>?ref=refs/tags/vX.Y.Z"`; unset, the `nixbump` job is skipped |
| `NIX_CONFIG_PAT` | secret (optional) | GitHub PAT that can push branches and open PRs on `NIX_CONFIG_REPO`; unset, the job warns and skips |
| `VM_HOST_SSH_KEY` | secret | Private key of `VM_HOST_USER@VM_HOST_ADDR`, for the VM suite and the base-image build; written to a job temp dir and removed when the job's use ends (`vm-host-ssh.sh`), never to `~/.ssh` |
| `VM_HOST_KNOWN_HOSTS` | variable (required for the VM suite) | known_hosts lines for `VM_HOST_ADDR`: every connection to the VM host checks its key against them (`StrictHostKeyChecking=yes`). Unset, the VM jobs fail (and the VM base-image rebuild in `master.yml`) |
| `VM_HOST_ADDR` | variable (required for the VM suite) | KVM host the suite boots its VM on |
| `VM_HOST_USER` | variable (optional) | SSH login on the VM host; unset, `integration/vm.conf`'s `deployer` |
| `VM_BRIDGE` | variable | Host bridge the guest's second NIC joins; unset, user-mode networking only |
| `VM_GUEST_SUFFIX` | variable | LAN domain, with its leading dot, under which the guest's DHCP hostname `hlctrl-testvm-ci-<run>` resolves (e.g. `.lan.example.org`); unset, the bare hostname |
| `VM_IMAGE_DIR`, `VM_RUN_DIR` (+ optional `VM_EXTRA_SSH_KEY`, `VM_DEBUG`) | variables | VM host paths and overrides |
| `WATCHTOWER_URL` | variable (user-level, shared) | Full URL of Watchtower's `/v1/update` endpoint |
| `WATCHTOWER_TOKEN` | secret | Watchtower HTTP API token |
| `DEPLOY_CONTAINER` | variable | Container to update (anchored regex `^name$`) |
| `DEPLOY_HEALTHZ_URL` | variable | Deployed `/healthz`; the deploy gate: it must report the release's version and the promoted image's short tree |

Without `WATCHTOWER_URL` and `WATCHTOWER_TOKEN` the deploy job warns and skips
the redeploy. Watchtower is poked asynchronously (`async=true`, HTTP 202); a 401/403 fails
the job, any other answer only warns, and the `/healthz` poll (5s interval, one re-poke at
120s, 300s deadline) decides. Without `DEPLOY_HEALTHZ_URL` the job warns that the rollout
is unverified and passes. The target container needs the
`com.centurylinklabs.watchtower.enable=true` label when Watchtower runs with
label filtering.

Credentials on the runner: a job that logs in to the registry does so into a job-local
docker config (`docker-config.sh setup`, `DOCKER_CONFIG` under the job's temp dir) whose
credentials its last step removes (`docker-config.sh cleanup`, `if: always()`); a token
reaches curl as a config on stdin (`lib/curl-auth.sh` `curl_auth`), never in argv.

Known gaps: Gitea has no environments or OIDC, so the registry token is readable
by any of the owner's workflows (the boundary is who can push a branch); a PR's
own `ci.yml` defines its gate; pruned `tree-` images / `hlctrl-priv-tree`
helpers (newest 10 / 20 kept) make old commits fall back or unreleasable.

Runner boundary: no job reaches the host's Docker daemon. Each runner has its own
rootless dind (`DOCKER_HOST`, no socket mounted), so a job can still reach the other
jobs, images and `ci-workspace-*` caches of its own runner's daemon (a job can poison
a later job's cache there). The dind runs with seccomp, AppArmor and system paths
unconfined, so a container escape lands as the dind's unprivileged mapped user on the
host, not root. Jobs keep the host's network egress, and the VM suites still reach
the host's libvirt over SSH.

### This deployment

Notes that hold only for the upstream repository; a copy sets its own values in
the variables above.

- The owner (`RELEASE_SENDERS`, and the merge-gate and claude-review logins) is `stonefish`;
  the CI bot is `ci-bot` (also the roll PR's default commit name in
  `open-roll-pr.sh`); `courier-bot` and `claude-reviewer` are named in `merge-gate.yml`
  and `claude-review.yml`.
- The repo supersedes the owner's older shell-based `homelab-admin` repo.
- The `pr-manual-release` pattern is described in the owner's knowledge base
  (`dev/tools/repo-workflow-patterns.md`, mechanics in
  `dev/tools/merge-train-pattern.md`); its source of truth is the Gitea template
  repo `stonefish/template-pr-manual-release`.
