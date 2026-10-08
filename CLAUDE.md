# CLAUDE.md

Rust workspace implementing the control plane for the homelab: SSH-driven
Docker Compose operations, service discovery, a changelog subsystem, and an
MCP server that lets agents drive homelab ops. It supersedes the older
shell-based `homelab-admin` repo.

## Structure

- `crates/hlctrl-priv` (lib + bin `hlctrl-priv`) — the node-side privileged
  helper: runs as root, socket-activated, and serves a closed set of typed
  JSON-RPC ops. Spec: `docs/decisions/node-privileged-helper.md`. `hlctrl-core`
  depends on its lib, which owns `line` and the path newtypes.
- `crates/hlctrl-core` (lib) — shared logic: inventory, SSH dispatch, service
  discovery, compose-file reads, changelog, the helper client (`priv_client`),
  and the filesystem layer (`fs`: path guard, ZFS/btrfs handles, dataset
  destroy).
- `crates/hlctrl-compose` (lib) — parallel compose engine on top of
  `hlctrl-core`: SSH-first dispatch (`docker compose --progress json -f
  <remote> <op>`), `RunEvent` streaming, two-level concurrency (global +
  per-node semaphores), dependency-ordered scheduling, image-staleness
  checking. Modules: `event`, `model`, `dispatch`, `deps`, `discovery`,
  `filter`, `scheduler`, `checker`.
- `crates/hlctrl-tui` (lib) — ratatui TUI driven by `hlctrl-compose`'s
  `RunEvent` stream.
- `crates/hlctrl-cli` (bin `hlctrl`) — thin CLI over the libraries above.
  Compose surface: `hlctrl compose <up|down|pull|restart|stop|rebuild|rm|rmi|check>`,
  with single-service / `--node` / `--all-nodes` targeting and
  TUI (default) / `--json` (NDJSON) / `--no-tui` rendering. `hlctrl privileges
  --check [--node X | --all-nodes]` calls `meta.hello` on each node's helper.
- `crates/hlctrl-mcp` (bin `hlctrl-mcp`) — MCP server exposing homelab ops
  (inventory, discovery, deploys, changelog) to agents. See `docs/TOOLS.md`
  for the tool inventory (naming, auth tiers, error model).
- `archive/hlctrl-deploy` — archived: the former deploy/lifecycle tooling. Not a
  workspace member; not built, tested or released. See
  `archive/hlctrl-deploy/ARCHIVED.md`.
- `crates/hlctrl-test-harness` — shared integration-test harness used by the
  other crates' test suites.
- `docker/mcp/` — Dockerfile for the
  `hlctrl-mcp` release image (built `FROM rust:<pinned>-alpine3.21`, explicit
  `COPY` list rather than full build context).
- `integration/` — canonical KVM/QEMU VM integration-test harness (2-disk
  Ubuntu guest with Docker, ZFS, btrfs), for the VM suites of the node helper and
  the other crates. `integration/scripts/provision-helper.sh` installs the static
  helper, the `packaging/` units and sshd block, the suite policy
  (`integration/helper/policy.toml`) and fixtures in the guest; the helper suite
  itself is `crates/hlctrl-core/tests/integration/helper_*.rs`. See
  `integration/README.md` for the full boot/test/teardown sequence and config
  reference.
- `docs/DESIGN.md` — architecture, auth model, build phasing (source of
  truth for how the pieces fit together). `docs/TOOLS.md` — MCP tool
  inventory/spec. Other `docs/*.md` files are point-in-time design/review
  docs (migration plans, code-review writeups).

## Commands

```bash
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                        # unit tests
cargo test --workspace --all-targets --no-run # compile-check integration suites, no VM
```

VM-backed integration tests are `#[ignore]`d and require a live QEMU VM (see
`integration/README.md`); they do not run in PR CI. The release pipeline runs
them (`release.yaml`'s `integration-tests` job). Locally (needs
`integration/vm.conf.local` and the `x86_64-unknown-linux-musl` target):

```bash
./integration/vm-local-test.sh            # boot, provision the helper, run every VM suite, tear down
./integration/vm-local-test.sh helper_    # only tests whose name matches the filter
./integration/vm-local-test.sh --shell    # boot and provision, then keep the VM up
```

## Conventions

- Rust edition 2024; the toolchain version is written in exactly one place,
  `channel` in `rust-toolchain.toml` (currently 1.98.0). Bumping it means
  editing that line and nothing else: the workflows read it with
  `.gitea/scripts/rust-version.sh` and pass it to `dtolnay/rust-toolchain`
  (`toolchain:`), and `.gitea/scripts/build-image.sh` passes it to the
  Dockerfile as `--build-arg RUST_VERSION=` (the arg has no default, so a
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
  Scope is usually a crate area (`mcp`, `deploy`, `ssh`, `tui`, `ci`,
  `docker`) or omitted for cross-cutting changes.
- Workspace crates publish to a private Gitea cargo registry
  (`.cargo/config.toml`, registry `gitea`); every member crate sets
  `publish = ["gitea"]` so `cargo publish` can never reach crates.io.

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
not hypothetical: four private `trim_row` helpers, one per backend file, each
stripping *all* trailing `\r` rather than one, disagreed with the transport on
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

**4. The danger is silence, not failure.** A row with a trailing space used to
fail name validation and raise a loud parse error. Now that ZFS dataset names
and btrfs subvolume names legitimately admit spaces, the same row parses — so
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
- **`docs/TOOLS.md`** — the MCP tool contract. Update in the same commit as any
  change to a tool's name, arguments, response shape, auth tier, or error codes.
  Spec it from the code, never from a neighbouring entry.
- **`docs/operation-safety-architecture.md`** — the safety contract: layering,
  the operation catalogue, reversibility, approval, the path guard. Update when
  any of those change. Its *Implementation status* table must reflect reality.
- **`docs/filesystem-privileges.md`** — what privileges the tooling needs on a
  node, and why. Update when a helper op's privilege needs change.

Two rules for how, not just whether:

1. **Specs describe what the system is — never how it got there.** No rejected
   alternatives, no evolution narratives, no "previously this said X", no
   document-history sections. Git holds the history. A reader hunting the actual
   contract should not have to skip past what was considered and discarded.
2. **A doc that has rotted is worse than a missing one**, because it is trusted.
   If a claim cannot be verified against the code, either verify and fix it, or
   mark it explicitly as unverified. Point-in-time records — completed migration
   plans, review write-ups, campaign trackers — belong in `docs/decisions/`,
   not alongside the living specs.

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
supplies typed params. There is no "run this command" op, and none may be
added. An op's destructive variants are separate ops, not a flag on a read op.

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
through the helper. Their only callers are the VM integration tests
(`hlctrl-core/tests/integration/connect_errors.rs`,
`hlctrl-compose/tests/integration/smoke.rs`) and a unit test of the
`FakeHelper` fake; every other mention is an `SshRunner` impl or test double.
`RemoteCmd` shell-quotes every runtime value passed to `.arg()` / `.args()`,
takes structure only as a `Frag` (`frag!("...")`, a `&'static str`, which fails
the build if it names `sudo`), and rejects a runtime `sudo` in command
position.

## Workflow

This is a **Gitea** repository — use the `tea` CLI for remote operations
(issues, PRs, CI). `gh` talks only to GitHub and will not work against this
host.

**Workflow: `pr-manual-release` (CI-gated; a merged version bump is the
release).** `master` is protected and takes no direct pushes for code changes.
All work goes on a branch and lands through a PR. A merge publishes only dev
images unless it changes `[workspace.package] version`; that merge is the
release (see Releasing).

Gitea Actions CI (`.gitea/workflows/ci.yaml`) gates each PR with a single
`ci-pass` job:

- **Always:** workflow YAML lint, actionlint (pinned, checksum-verified release
  binary; config and its narrow suppressions in `.gitea/actionlint.yaml`), and
  shellcheck of `.gitea/scripts/`. These make docs-only PRs still produce a status.
- **Rust checks** — `cargo fmt --check`, clippy, `cargo test --workspace`, and an
  integration-test compile-check — run when the diff touches `crates/`,
  `Cargo.toml`/`Cargo.lock`, `docker/`, `integration/`, `rustfmt.toml`,
  `rust-toolchain.toml` or `.gitea/`, ignoring `*.md` files: a diff of
  documentation alone runs none of them.
- **Image dry-run** — when the diff touches `.gitea/` or `docker/`, the image
  is built locally (`.gitea/scripts/build-image.sh load`, the same script
  dev.yaml pushes with) and it is smoke-tested with
  `.gitea/scripts/smoke-test-image.sh`. Nothing is pushed; the registry
  `:buildcache` is read only when `PACKAGE_REGISTRY_TOKEN` is available.
- If the changed files cannot be determined, every gated step runs.

`ci-pass` is the single required status check,
`CI / ci-pass (pull_request)`; on green, the `auto-merge` job merge-commits
the PR via the Gitea API. `auto-merge` also carries an author gate
(`github.event.pull_request.user.login == 'stonefish'`): only the repo
owner's PRs auto-merge, everyone else's requires manual review and merge.

Merges are **merge commits** titled `<PR title> (#<number>)` (rebase merge stays
forbidden; read history with `git log --first-parent`), and the source
branch is deleted automatically.

PR branches do **not** need to be up to date with `master`
(`block_on_outdated_branch: false`). Concurrent PRs opened from the same base
commit land in any order without being rebased — **do not rebase a PR branch
just because `master` moved, and do not add a bot that force-pushes open
PRs.** Refresh a branch only when the workflow file itself changed on `master`
(Gitea reads the workflow from the PR branch HEAD) or to resolve a real
conflict.

After a merge:

- `dev.yaml` is path-filtered to the PR gate's Rust-check paths (`crates/`,
  `Cargo.toml`, `Cargo.lock`, `docker/`, `integration/`, `rustfmt.toml`,
  `rust-toolchain.toml`, `.gitea/`) minus `*.md`, so a docs-only merge runs
  nothing. The exclusion is a trailing `!**/*.md` in `on.push.paths` (the last
  matching pattern wins per file; the run starts if any changed file survives).
  Its `verify` job re-runs fmt/clippy/test on `master`, catching the semantic
  conflicts that non-strict merging permits; only `release-on-bump` waits for
  it, so the image jobs run in parallel. It also builds the
  `hlctrl-mcp` image, smoke-tests it
  (`.gitea/scripts/smoke-test-image.sh`), and only
  then tags it `:sha-<full commit sha>` and `:<x.y.z>-dev.<n>`; `:dev`
  follows master's tip. It never touches `:latest` and publishes no crates. It
  also rebuilds the `ci-test` image and the VM base image when their sources
  change. Its `priv-binary` job builds the node helper `hlctrl-priv` for
  `x86_64-unknown-linux-musl` (`.gitea/scripts/build-priv-binary.sh`), checks that it is
  static, smoke-tests `--version` and `check-policy packaging/policy.example.toml`, and
  uploads it as a build artifact; `release-on-bump` waits for it. It publishes the release of a commit that bumped the version (see
  Releasing).

**Releasing.** The version lives once, in the root `Cargo.toml`
`[workspace.package] version`; every crate inherits it with
`version.workspace = true`. The internal `hlctrl-*` entries in
`[workspace.dependencies]` also carry `version = "X.Y.Z"` (cargo requires it to
publish to a registry) and must equal the workspace version.

A merge to `master` that changes `[workspace.package] version` **is** the
release; the tag is derived from the manifest, never typed:

1. On a branch, bump with cargo-release (`cargo install cargo-release`), never
   by hand:

   ```bash
   cargo release version patch --execute --no-confirm   # or minor / major / X.Y.Z
   ```

   It sets the five version strings together — `[workspace.package] version`
   and the `version` of each published internal crate in
   `[workspace.dependencies]` (`hlctrl-priv`, `hlctrl-core`, `hlctrl-compose`, `hlctrl-tui`) —
   and updates `Cargo.lock`. It does not commit, tag or publish. The pins exist
   because a published crate carries no `path`: `cargo package` refuses an
   internal dependency without a registry version requirement, and a
   dependency cannot inherit `[workspace.package] version`. Open a PR with the
   result.
2. Merge it. `dev.yaml` builds and tags that commit's images; when `verify` and every build
   job has succeeded, its `release-on-bump` job
   (`.gitea/scripts/release-on-bump.sh`) publishes the Gitea release `vX.Y.Z`
   at that commit through the API, authenticated as `ci-bot` with `GIT_PUSH_TOKEN`. It
   publishes only when the version differs from the parent commit's, no
   `vX.Y.Z` tag exists, and `vX.Y.Z` would be the highest stable tag;
   otherwise it logs why and passes. Without that secret it warns and
   publishes nothing. The token must belong to a user account (Gitea starts no
   workflow for an event done by the Actions user), listed in `release.yaml`'s
   `RELEASE_SENDERS` and allowed to create `v*` tags by the tag protection rule.

The owner can still publish a release by hand (e.g. to retry), subject to the
same checks: `tea releases create --tag vX.Y.Z --target <sha of bump commit> --title vX.Y.Z`.

`release.yaml` runs on the published release (`release: types: [published]`)
and nothing else. It fails closed unless the release was published by an
account in `RELEASE_SENDERS` (`stonefish`, `ci-bot`), is neither a draft
nor a prerelease, the tag is `vX.Y.Z` equal to
the `[workspace.package]` version at the tagged commit (a missing or non-semver
version, or a crate not inheriting it, also fails), that commit is on `master`, and the
tag is the highest stable `v*` tag. Its VM-backed `integration-tests` job runs the
VM suites at that commit, and `publish` (with `deploy` after it) waits for
it to pass (fmt/clippy/tests are not re-run:
the PR gate and dev.yaml's `verify` already ran them on that commit). It resolves the image's
`:sha-<commit>` digest (a release promotes dev.yaml's build, never builds), adds
`:latest` and `:vX.Y.Z` to that digest, publishes the crates, and (job
`publish-priv-binary`, which also waits for `integration-tests`) rebuilds `hlctrl-priv` at the tagged
commit and uploads `hlctrl-priv-x86_64-unknown-linux-musl` and its `.sha256` to the Gitea
generic package registry (`.../api/packages/stonefish/generic/hlctrl-priv/<X.Y.Z>/`) with
`PACKAGE_REGISTRY_TOKEN`; a version already published is kept, and its `.sha256` comes from
the published binary (`.gitea/scripts/publish-priv-binary.sh`). It fills an empty
release body with the commit subjects since the previous release, and redeploys
through Watchtower. Release and deploy configuration (repository
variables/secrets):

| Name | Kind | Purpose |
|------|------|---------|
| `GIT_PUSH_TOKEN` | secret | `ci-bot` API token (`write:repository`); also used by `auto-merge`, and the token `dev.yaml` publishes the release of a version-bump commit with; unset, no release is published automatically |
| `WATCHTOWER_ALPHA_URL` | variable (user-level, shared with other repos) | Full URL of Watchtower's `/v1/update` endpoint |
| `WATCHTOWER_ALPHA_TOKEN` | secret | Watchtower HTTP API token |
| `DEPLOY_CONTAINER` | variable | Container to update (optional; matched as the anchored regex `^name$`; default: whatever runs `hlctrl-mcp:latest`) |
| `DEPLOY_HEALTHZ_URL` | variable | Deployed `/healthz`; the deploy gate: it must report the release's sha and version |

Without `WATCHTOWER_ALPHA_URL` and `WATCHTOWER_ALPHA_TOKEN` the deploy job warns and skips
the redeploy. Watchtower is poked asynchronously (`async=true`, HTTP 202); a 401/403 fails
the job, any other answer only warns, and the `/healthz` poll (5s interval, one re-poke at
120s, 300s deadline) decides. Without `DEPLOY_HEALTHZ_URL` the job warns that the rollout
is unverified and passes. The target container needs the
`com.centurylinklabs.watchtower.enable=true` label when Watchtower runs with
label filtering.

See the knowledge base: `dev/tools/repo-workflow-patterns.md`.
