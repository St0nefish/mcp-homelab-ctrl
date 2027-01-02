# AGENTS.md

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
  JSON-RPC ops. Spec: `docs/node-privileged-helper.md`. `hlctrl-core`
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
  `kube` is the k3s side of the read tools (its results are never a Docker `ServiceMatch`, so
  no Docker tool can resolve to a pod), and `kube::write` the k3s operations that change
  something (`hlctrl k3s`, `homelab_k3s_*`). Each takes a `kube::Scope`: admin, or the
  namespaces a grant's `namespace` rules name (`hlctrl-mcp`'s `k3s::scope`, the one place they
  are read).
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
  k3s surface: `hlctrl k3s <create|diff|apply|remove|restart|stop|start|scale|exec|copy-in|check|pull|build|job-start|job-status|job-remove|secret-list|secret-set|secret-generate|secret-copy|secret-delete>`.
  Compose surface: `hlctrl compose <up|down|pull|start|restart|stop|kill|rebuild|rm|rmi|check|standards>`,
  with single-service / `--node` / `--all-nodes` targeting and
  TUI (default) / `--json` (NDJSON) / `--no-tui` rendering. Other subcommands mirror
  the MCP tools (`nodes`, `which`, `status`, `logs`, `compose-read`, `file-list`,
  `file-read`, the file, secret, dataset, snapshot, docker, lock, sanoid and
  infra-issue commands, `storage`, `node-stats`, `usage`, `changelog`, `compose-baseline`, `compose-baseline-set|add|remove`); each tool's *CLI* paragraph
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
  `.github/scripts/tests/mcp-entrypoint-test.sh`) starts as root, refuses id 0
  or an invalid id or a PUID another image user holds (a PGID another group
  holds becomes the user's primary group), chowns only the image-owned dirs, and
  `su-exec`s the server; under `user:` it execs the server unchanged. The
  entrypoint files are re-included by `docker/mcp/Dockerfile.dockerignore`. The smoke test (`.github/scripts/smoke-test-image.sh`)
  asserts the default, `PUID`/`PGID`, `PUID=0` and `--user` starts.
- `integration/` — canonical KVM/QEMU VM integration-test harness (2-disk
  Ubuntu guest with Docker, ZFS, btrfs), for the VM suites of the node helper and
  the other crates. `integration/scripts/provision-helper.sh` installs the static
  helper, the `packaging/` units and sshd block, the suite policy
  (`integration/helper/policy.yaml`) and fixtures in the guest; the helper suite
  itself is `crates/hlctrl-core/tests/integration/helper_*.rs`. The slow tier of CI
  runs the suites against a fresh guest on the VM host through
  `.github/scripts/vm-suite.sh` (see **Workflow**); `integration/ci-test-image/` is
  the container they run in and `integration/packer/` builds the guest's base image.
  See `integration/README.md` for the full boot/test/teardown sequence and config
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
rumdl check .                               # markdown lint (config: .rumdl.toml; not run by CI)
.github/scripts/cargo-test.sh                  # unit tests the way CI runs them (see below)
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

`.github/scripts/cargo-test.sh` is what CI runs in place of a bare `cargo test --workspace`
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
when `nix` is on PATH and otherwise in a pinned `nixos/nix` container, which is how
CI's `flake` job runs it on the runner's docker daemon (`NIX_DIRECT=0` or `1` forces one).
`git add` new files first; flakes only see tracked files:

```bash
docker/dev/nix-check.sh                      # nix flake check (builds hlctrl-priv)
docker/dev/nix-check.sh module-policy-modes  # one check; this one is eval-only
```

VM-backed integration tests are `#[ignore]`d and require a live QEMU VM (see
`integration/README.md`). CI runs them in the slow tier on the owner's KVM host
(`vm` job of `checks.yml`; see **Workflow**). Run them yourself where you have a KVM host
(needs `integration/vm.conf.local` and the `x86_64-unknown-linux-musl` target):

```bash
./integration/vm-local-test.sh            # boot, provision the helper, run every VM suite, tear down
./integration/vm-local-test.sh helper_    # only tests whose name matches the filter
./integration/vm-local-test.sh --shell    # boot and provision, then keep the VM up
```

## Conventions

- Rust edition 2024; the toolchain version is written in exactly one place,
  `channel` in `rust-toolchain.toml`. Bumping it means
  editing that line and nothing else: the workflows read it with
  `.github/scripts/rust-version.sh` and pass it to `dtolnay/rust-toolchain`
  (`toolchain:`), and the image jobs pass it to the Dockerfile as the
  `RUST_VERSION` build arg (image-build `build-args`; the arg has no default, so a
  build without it fails at `FROM`; the image's COPY list excludes the file).
  `.github/scripts/check-rust-pin.sh` runs in CI and fails on any other file
  that hard-codes a Rust version, so never write one in a workflow,
  Dockerfile or doc. To build an image by hand:
  `docker build --build-arg RUST_VERSION="$(.github/scripts/rust-version.sh)" -f docker/mcp/Dockerfile .`
- `rustfmt.toml` only pins `edition = "2024"`; otherwise default rustfmt
  style.
- Commit messages follow Conventional Commits style: `type(scope): summary`
  (e.g. `fix(ci): give each test VM a unique bridge MAC`,
  `feat(mcp): read secrets from *_FILE so docker secrets work`,
  `chore(docker): build release images on the same Rust CI validates`).
  Scope is usually a crate area (`mcp`, `priv`, `ssh`, `tui`, `ci`,
  `docker`) or omitted for cross-cutting changes.
- Workspace crates are not published to any registry: every member crate sets
  `publish = false`, so `cargo publish` can never run.

### Dependencies stay current

- **The policy.** The workspace tracks the latest release of every dependency, major
  versions included. Falling behind is a defect: we went from rmcp 1.8 to 3.x without
  noticing, and a security advisory (RUSTSEC-2026-0462) only surfaced through another
  project.
- **When to update.** Any PR that touches dependencies, and any session that finds an
  outdated crate, updates it. A major bump is done in its own commit, with the breaking
  changes handled, not deferred.
- **How to check.** `cargo deny check advisories` (RustSec; `deny.toml`) and
  `.github/scripts/check-outdated.sh` (every direct dependency against its newest stable
  crates.io release, majors included; it reads `cargo metadata --locked`, because
  `cargo outdated` skips `workspace = true` dependencies). CI enforces both: `ci-fast`'s
  `checks` job (the `advisories` job of `checks.yml`) runs the advisory check on every PR that
  changes code (`.github/scripts/check-advisories.sh`, a pinned, checksum-verified cargo-deny), and
  `.github/workflows/deps-weekly.yml` runs both every Monday and on dispatch. That run fails
  on any finding and keeps one open issue, "deps: outdated or advised dependencies", in step
  with the result. The advisory check is a PR gate; the outdated check is not (a release
  elsewhere must not fail an unrelated PR), so a PR that touches dependencies runs
  `check-outdated.sh` itself.
- **Exceptions.** An exception (staying behind deliberately) is recorded in the PR, with
  the reason and an issue to clear it. A deliberately outdated direct dependency is listed in
  `.github/outdated-exceptions.txt` (crate, reason, issue); an advisory ignore in `deny.toml`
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

GitHub repository `St0nefish/mcp-homelab-ctrl`; use the `gh` CLI for PRs, issues and CI.
The pipeline is the owner's `pr-manual-release` pattern (the template repo
`St0nefish/template-pr-manual-release`), adapted to this workspace. Every job runs
on the owner's self-hosted runners (**CI infrastructure**, below), never on a GitHub-hosted
Linux runner; `ci-fast`'s `no-hosted-linux` step fails a workflow that names one.

- PR open -> `ci-fast` (`.github/workflows/ci-fast.yml`): `changes` (did the PR touch a code
  path? `.github/scripts/code-paths.sh`, the one definition), `lint` (shellcheck, actionlint,
  script tests, the Rust-version pin, the workspace version rules in
  `.github/scripts/check-workspace-version.sh`), `flake` (the flake's `module-policy-modes`
  check) and `checks` (`checks.yml`, fast tier: fmt, clippy, workspace tests via
  `.github/scripts/cargo-test.sh`, RustSec advisories). `flake` and `checks` run only when a code
  path changed, so a docs-only PR still gets `ci-fast`. The fan-in job `ci-fast` is a required
  check.
- **Required checks: exactly `ci-fast`, `ci-slow` and `pr-gate/approval`**, the first two
  pinned to GitHub Actions, the third to the pr-gate App.
- **Merge approval.** pr-gate (a service outside this repo, `St0nefish/pr-gate`) posts
  `pr-gate/approval`:
  - **Owner PRs** pass at once. The owner (or the owner's agent) arms them with
    `gh pr merge <n> --auto --merge`; nothing arms them on open.
  - **Other PRs** need the owner's APPROVE review, or an arm by the owner after the last push.
  - **Bot PRs** (`st0nefish-hermes[bot]`, `dependabot[bot]`) pass on the reviewer App's APPROVE
    of the head, requested by the `agent-review` label.
  - **Automation PRs** from the CI App (`release/roll-v*`) pass on their own and arm themselves.

  Dependabot PRs carry `agent-review`; `.github/workflows/dependabot-arm.yml` arms them every 15
  minutes as `st0nefish-ci`, so each merges once the reviewer approves and CI is green.
- Arming for auto-merge starts the slow tier. Arm without `--subject`/`--body`; arming an
  outside or fork PR is the owner's approval to run the slow tier on it. `slow-trigger.yml`
  (on arming, and when `CI fast` finishes on an armed PR's head; it only dispatches) runs
  `slow.yml` on master, which:
  requires `ci-fast` to have finished on the PR head (else it returns, and the end of `CI fast` dispatches it again), merges the head onto master
  (`.github/scripts/merge-tree.sh`) and posts `ci-slow` pending; then, when a code path
  changed, runs the slow tier of `checks.yml` on that merge (workspace tests, every test
  target compiled, and the `vm` job below) and `build-image.yml` (the `hlctrl-mcp` image,
  smoke-tested, as `ghcr.io/st0nefish/mcp-homelab-ctrl:tree-<tree>`); and posts the `ci-slow`
  commit status (required; a status rather than a job check, so only
  master's copy of `slow.yml` can satisfy it). Re-test a head by hand:
  `gh workflow run slow.yml --ref master -f pr=<n>`. Merge commits only; never push to master.
- **The `vm` job** builds the static node helper (`.github/scripts/build-priv-binary.sh`:
  fresh cargo home and target directory, checked static, smoke-tested), boots a fresh test
  VM on the VM host, installs that helper in it and runs the VM suites (core with the helper
  suite, mcp, compose, cli) in the `ci-test` container (`.github/scripts/vm-suite.sh`). The
  VM host's ssh key reaches only master's copy of the tooling (`.ci-tooling`), in the boot
  step (before any of the tree's code runs) and the separate `vm-stop` job; the guest steps
  run the tree's own `integration/` scripts without it (`integration/README.md`, *CI model*).
  The helper it tested is kept as the artifact `hlctrl-priv-<tree>` (90 days) for the
  release; `master.yml` pins that artifact's id in `verified` after checking where it came
  from (`.github/scripts/tested-helper.sh`: this repository's own `slow.yml` or `master.yml`
  on master, never a fork's run), and the release signs only that artifact.
- **Minimize the number of PRs: one PR per working session or task.** CI is long-running;
  barely related changes go in as separate commits of the one PR.
- A merge to master (`master.yml`) attaches the tested artifacts to the commit and proves its
  tree was tested: it retags the tested image `:sha-<commit>` and `:x.y.z-dev.N`, moves `:dev`
  while the commit is master's tip, and posts the `verified` status. A tree nobody tested
  (master moved after `ci-slow`, or the gate was bypassed) runs both tiers first; a commit with
  no code change inherits its parent's artifacts; a version-only commit (the roll PR, a hand
  bump) gets none, so it cannot be released. The same workflow rebuilds the `ci-test` image
  (`:latest`) when `integration/ci-test-image/` changed, builds the next VM base image on the
  VM host when `integration/packer/` changed, and closes roll PRs a hand bump made obsolete
  (only a roll PR from this repository opened by the CI App, `app/st0nefish-ci`; a fork's
  same-named branch is never touched). It ships nothing else.
- Release is MANUAL, owner-only:
  `gh release create vX.Y.Z --target <full verified master sha> --title vX.Y.Z --generate-notes`.
  The tag must equal `[workspace.package] version` in the root `Cargo.toml`, which on master
  always holds the NEXT version. `release.yml` builds nothing. After `check` (sender, tag,
  commit on master, highest tag, tested image, `verified` status) it runs:
  - `image`: promotes the tested digest to `:vX.Y.Z` and `:latest`;
  - `binaries`: fetches the `hlctrl-priv` the VM suite tested for that image's tree (the
    slow-tier artifact that `verified` pins, re-checked by `tested-helper.sh`, never rebuilt;
    it fails closed when there is none or it fails the check), signs it
    (`HLCTRL_SIGNING_KEY`, Ed25519) and uploads it with its `.sha256`, `.sig` and
    `hlctrl-priv-release-key.pub`;
  - `nixbump` (optional): when the variable `NIX_CONFIG_REPO` is set, opens a PR on that flake
    repo moving its `homelab-ctrl` input to the tag (`.github/scripts/open-nix-config-bump.sh`;
    uses a CI App token scoped to that repo). Not a deliverable: `roll` does not wait for it
    and its failure blocks nothing;
  - `deploy`: after `image` and `binaries`, pokes Watchtower and gates on the deployed
    `/healthz` reporting this release's version and tree
    (`.github/scripts/deploy-watchtower.sh`; without `WATCHTOWER_URL` and `WATCHTOWER_TOKEN`
    it warns and skips, without `DEPLOY_HEALTHZ_URL` it warns that the rollout is
    unverified). The new server then updates the nodes' helpers at its startup;
  - `notes`: fills an empty release body;
  - `roll`: only after everything above shipped, opens the PR that moves master to the next
    patch (GitHub App `APP_ID` / `APP_PRIVATE_KEY`, so the roll PR gets CI, and arms it). It reuses an
    open roll PR only when it is from this repository and opened by the App.
- Minor/major bumps are made by hand in the PR that warrants them:
  `cargo release version minor --execute --no-confirm`.
- `deps-weekly.yml` runs the advisory and outdated-dependency checks every Monday and keeps
  one issue, "deps: outdated or advised dependencies", in step.

**Settings** (repository): merge commits only, delete branch on merge; branch protection on
`master` requiring `ci-fast`, `ci-slow` and `pr-gate/approval`; tag ruleset on `v*`; environment `release` (the
`image` and `binaries` jobs run in it). The names below are what the workflows read; set the
values in the repository, never in a file.

The repository is public, so every run log is public. A variable is printed unmasked in
a step's env block; a secret is masked. Anything that names the owner's infrastructure (a
host, a path, a URL, an address) is therefore a secret even when it is not a credential.

- Secrets: `HLCTRL_SIGNING_KEY` (release signing key), `VM_HOST_SSH_KEY`
  (the private key of the VM host login); for the VM suites `VM_HOST_ADDR`, `VM_HOST_USER`,
  `VM_HOST_KNOWN_HOSTS` (required: the VM host's known_hosts lines, which the jobs pin; keys
  scanned during a job would trust whatever answers), `VM_IMAGE_DIR`, `VM_RUN_DIR`,
  `VM_BRIDGE`, `VM_GUEST_SUFFIX` (the LAN domain with its leading dot, which completes the
  guest's DHCP-registered hostname) and optionally `VM_EXTRA_SSH_KEY`; optionally
  `CI_COMMIT_EMAIL` (nixbump), and `WATCHTOWER_URL`, `WATCHTOWER_TOKEN` and
  `DEPLOY_HEALTHZ_URL` (deploy).
- The `release` environment (deployments only from `master` and `v*` tags) holds
  `HLCTRL_SIGNING_KEY`, `WATCHTOWER_TOKEN` and `APP_PRIVATE_KEY`, which exist only there, not
  as repository secrets. Every job that mints an App token or uses a
  release secret runs in it (`release.yml` `binaries`, `nixbump`, `deploy`, `roll`;
  `dependabot-arm.yml`).
- Variables: `APP_ID`; optionally `NIX_CONFIG_REPO` (nixbump) and `DEPLOY_CONTAINER`
  (deploy).

**CI infrastructure.** What the workflows need besides those settings:

- **Runners.** Self-hosted, x86_64 Ubuntu with a passwordless `sudo` (the jobs install build
  packages with apt and the pinned toolchain with `.github/actions/rust`, so the image needs
  no Rust), a docker CLI with buildx and a docker daemon (the runner's own, or a dind one
  through `DOCKER_HOST`), and the network to reach GitHub, GHCR, crates.io, the VM host and
  its guests on the LAN, and, for `deploy`, Watchtower and the deployed server. A job keeps its
  registry login in a job-local docker config (`.github/scripts/docker-config.sh`) and removes
  it at the end.
- **VM host.** A KVM host the runner can ssh to as `VM_HOST_USER`, set up as
  `integration/README.md` describes (*Host prerequisites*), whose LAN bridge the guests join.
  The newest `base-ubuntu-zfs-ctrl-*.qcow2` in `VM_IMAGE_DIR` is the guest's base image;
  `master.yml` builds the next one with packer over ssh when `integration/packer/` changes and
  never replaces an existing image. The ssh material is written to a job temp directory and
  removed afterwards (`.github/scripts/vm-host-ssh.sh`); nothing goes to `~/.ssh`.
  On the VM host, `VM_HOST_SSH_KEY` has a forced command, no forwarding and no pty. The
  command allows only the connectivity probe and `bash -s` scripts whose every line matches
  the commands `integration/vm-test.sh` sends to boot and stop a VM (`run_on_host`), with the
  host's paths, bridge and names pinned. It refuses anything else and logs to syslog. So a
  change to a host-side command in `vm-test.sh` fails the VM tier until the owner updates
  that allowlist on the host. The `master.yml` packer build (scp plus `packer build`) is not
  allowed either: rebuild the base image by hand.
- **Forks.** The repository is public. A fork's PR must never run its own steps on a
  self-hosted runner, and its code reaches the slow tier only when the owner arms it. Two
  layers:
  - *In the workflows.* Every job a PR event can reach on a self-hosted runner carries the
    job-level guard `github.event.pull_request.head.repo.full_name == github.repository`
    (the jobs of `ci-fast.yml`). `slow-trigger.yml` checks
    nothing out and only dispatches `slow.yml` on master, which refuses a fork head unless
    `auto_merge.enabled_by.login` is `St0nefish` (before any checkout), then runs the fast
    tier and posts `ci-fast` for it. Arming a fork's PR is the owner's approval to run it,
    but starts nothing by itself: dispatch it with
    `gh workflow run slow.yml --ref master -f pr=<n>`. GitHub blocks `pull_request_target`
    in public repositories by default, so no workflow uses it. `ci-fast.yml` runs
    on `pull_request` (a PR tests its own CI changes), so a fork can edit its own copy of it.
  - *In the repository settings.* Fork pull request workflows need approval for every
    outside contributor (`PUT repos/<repo>/actions/permissions/fork-pr-contributor-approval`
    with `approval_policy: all_external_contributors`; set at the flip to public,
    since a private repository cannot hold it). No fork run is ever approved: a fork's
    `pull_request` run would execute the fork's own copy of `ci-fast.yml`, guards included,
    so this setting is the control for it. The fork's code is tested only by `slow.yml`
    (master's workflows), and only after the owner arms the PR.

Recovery: re-run failed jobs (all idempotent). A broken release is not repaired:
`gh release delete vX.Y.Z --cleanup-tag`, merge the fix (master still names X.Y.Z), release
again.
