# Homelab unification plan

> Point-in-time record. Not a specification: see [DESIGN.md](../DESIGN.md) and [TOOLS.md](../TOOLS.md) for the current contract.

**Status:** P0–P4 complete (verified against the current tree — see Phases below).
P5 (config/inventory convergence) has not been started; it remains a live commitment,
not a completed step of this plan.

## Goal

Collapse three intertwined Rust projects into **one workspace rooted at `homelab-ctrl`**,
the parent project for managing homelabs built on the "docker nodes hosting compose
services" pattern. Agentic-first, with CLI/TUI ergonomics. One workspace, three shipped
outputs:

- **`hlctrl`** — CLI + TUI for humans
- **`hlctrl-mcp`** — MCP server for agentic control (→ container image)
- **`hlctrl-deploy`** — CI deploy-on-push tool (→ container image)

`docker-compose-controller` is **absorbed** (its parallel-compose engine + TUI lifted into
shared crates, then retired). `homelab-deployer` becomes an **output** of this repo
(async, parallel, sharing the core). `md-kb-rag` is **out of scope** — it's an adjacent
docs store, not part of this stack.

Single remote model: **SSH-first** (run `docker compose` *on the node*). This drops the
"controller must mirror node paths" / equivalent-local-bind-mount constraint that both
deploy and mcp would otherwise inherit from Docker contexts.

## Target layout

```text
homelab-ctrl/                 # repo + cargo workspace
├── crates/
│   ├── hlctrl-core/     (lib)        ssh (buffered + streaming), gitea, inventory,
│   │                               discovery, lock, config, error, types
│   ├── hlctrl-compose/ (lib)        two-level-concurrency, dep-aware scheduler + RunEvent
│   ├── hlctrl-tui/     (lib)        ratatui UI, driven by RunEvent
│   ├── hlctrl-deploy/  (lib + bin)  deploy orchestration (lib, reusable by mcp) + `hlctrl-deploy`
│   ├── hlctrl-mcp/     (bin)        MCP server → `hlctrl-mcp`
│   └── hlctrl-cli/     (bin)        CLI + TUI → `hlctrl`
├── docker/
│   ├── deploy/                     image build context, packages hlctrl-deploy
│   └── mcp/                        image build context, packages hlctrl-mcp
└── Cargo.toml
```

### Naming rules

- **Crates** are `hlctrl-*` (flat crates.io namespace has no group coordinate; the prefix
  *is* the groupId, and avoids shadowing std `core`). Directory name matches crate name.
- **Binaries** are `hlctrl`, `hlctrl-mcp`, `hlctrl-deploy` (consistent with crates).
- **`docker/`** holds image build contexts only — not crates, so short names; the parent
  dir carries the "docker" sense. Only the two imaged binaries appear here (`hlctrl` ships
  as a plain binary, no image).

### Phase 0 renames (current → target)

| Current crate / dir | Target crate / dir | Binary |
|---|---|---|
| `crates/hl-core` (`hl-core`) | `crates/hlctrl-core` (`hlctrl-core`) | — |
| `crates/hl` (`hl`) | `crates/hlctrl-cli` (`hlctrl-cli`) | `hlctrl` |
| `crates/homelab-ctrl-mcp` (`homelab-ctrl-mcp`) | `crates/hlctrl-mcp` (`hlctrl-mcp`) | `hlctrl-mcp` |

## Data plane (living state)

The workspace holds **code**; the *living* homelab data lives in a separate git repo,
`homelab-admin` (`HL_DATA_REPO`, default `~/homelab-admin`). `hlctrl-core::config` already
enforces this split — it stores "pointers and policy, never homelab data". Gitea's
`homelab-admin` is the **single source of truth**; every local clone is a cache.

| Data | Shape | Write class |
|---|---|---|
| **Inventory** (nodes) | sharded `inventory/nodes/<node>.yaml` | mutable state |
| **Deploy config** (projects/services) | sharded `<node>/<project>/deploy.json` (folded in at P5) | mutable state |
| **Changelog / deploy history** | append-only `changes/<date-hms-slug>.md` | append-only |

Two write classes, opposite conflict behavior:

- **Append-only log** — unique-named files, never edited in place → **conflict-free by
  construction**. The changelog write path (`hlctrl-core::changelog`) works this way: sync
  the local clone, derive a unique filename, commit, then push directly to the base branch
  (default `master`), rebasing and retrying on a non-fast-forward conflict. There is
  deliberately no branch/PR/merge step in the landing path: entries are append-only and
  uniquely named, so a review gate has nothing to catch that `git log` does not already
  record.
- **Mutable shared state** — `nodes.yaml` / `deploy.json`. **Sharded one file per entity**
  so edits to different nodes/projects never touch the same file → conflict-free in
  practice; a genuine collision surfaces at PR time, never as silent corruption.

### Authority + propagation

The consequential edits are *physical-world acts the tools can't perform* (rack a node,
re-cable, decommission). So the **human at the CLI is the authoritative editor** — not the
deployed server.

| Actor | edits data (inventory/config) | writes the world (compose/deploy) | appends log |
|---|---|---|---|
| **CLI** (laptop, local clone) | ✅ authoritative; pushes to Gitea | ✅ human-driven | ✅ |
| **MCP** (prod, read-only clone) | ❌ read-only | ✅ approval + lock-gated | ✅ append-only |
| **Deployer** (CI) | ❌ reads its checkout | ✅ on push | ✅ |

**Propagation is the rendezvous, not a sync step.** Laptop edit → `hlctrl node add` writes
the sharded file + a changelog entry → push to Gitea (auto-merged PR, for CI-validate +
audit, non-blocking). Gitea fires a **push-webhook** → the MCP `git pull`s its clone → the
change is live in prod within seconds. The deployer (CI) reads its Actions checkout,
current as of trigger. There is no "operate only through prod" and no manual sync.

The CLI works on a **local clone**, so inventory/changelog edits work **offline** (commit
in the basement, push when back online; prod catches up on the next pull).

**"MCP write path" (issue #5) ≠ editing data.** The MCP writes to the *running system*
(compose up/down, deploy) over SSH — gated by client-enforced approval + the deploy
lock — and appends a
deploy-history entry. It never edits `nodes.yaml` / `deploy.json`.

Webhook wiring is cheap (we already hold a Gitea **write** token for changelog landing, so
reads are free): one repo-settings entry, received on `hlctrl-mcp`'s **existing** HTTP
listener (it is already MCP-over-streamable-HTTP). Two must-dos: **verify the webhook HMAC
secret** (so a stray POST can't trigger pulls), and **guard the pull against in-flight
reads** (an `RwLock` around the clone, or pull-into-fresh + atomic swap).

## Phases (dependency-ordered; each independently shippable)

**P0 — Scaffold & vendor-in (no behavior change).** Rename the three existing crates
(table above): dirs, `[package] name`, workspace `members`, inter-crate deps, all
`use hl_core::` → `use hlctrl_core::`, bin names. Vendor `homelab-deployer` and
`docker-compose-controller` into the workspace via `git subtree` (history preserved),
under staging paths, not yet wired. Workspace compiles; CI builds all members.
*Risk: low (mechanical).*
**Status: Done.** The `hlctrl-core`/`hlctrl-cli`/`hlctrl-mcp` crates exist under their
target names; the vendored `staging/` copies have since been fully absorbed and removed.

**P1 — Streaming SSH in `hlctrl-core`.** Add `run_remote_streaming` beside the buffered
`run_remote`: spawn `ssh`, surface stdout/stderr as a live line stream (the substrate the
TUI + live progress ride on). Get cancellation / EOF / channel-close correct.
*Risk: medium — the one genuinely new capability.*
**Status: Done.** `SshRunner::run_remote_streaming` exists in `crates/hlctrl-core/src/ssh.rs`
alongside buffered `run_remote`.

**P2 — Absorb dcc → `hlctrl-compose` + `hlctrl-tui`; wire into `hlctrl`.** Lift dcc's
`runner`/`docker`/`deps` into `hlctrl-compose` (scheduler, `ComposeCmd` vocab, `RunEvent`
protocol); swap dispatch from `docker --context` to P1 streaming SSH; add **two-level
concurrency** (global cap + per-node cap, acquired global-then-node) and the **unified
dependency graph** (compose `depends_on` + explicit priority/`after`, every path routed
through it). Lift `tui/` into `hlctrl-tui`, fixing the upward `notify` coupling. Wire both
into `hlctrl-cli`. Retire dcc.
*Risk: medium — dispatch rewiring + TUI decoupling.*
**Status: Done.** `crates/hlctrl-compose` (scheduler, deps, dispatch, event, model) and
`crates/hlctrl-tui` both exist and are wired into `hlctrl-cli`; `docker-compose-controller`
is retired.

**P3 — Absorb the deployer → `hlctrl-deploy` (async + parallel).** Bring `homelab-deployer`
in as `hlctrl-deploy` (lib+bin). Migrate it to **tokio** and onto `hlctrl-core` (SSH, gitea,
lock). Refactor multi-project node deploys onto `hlctrl-compose`'s scheduler so deploys run
**parallel**, not linear. The deploy lock collapses into the single `hlctrl-core` module
(the old cross-repo lock issue dissolves). Build `docker/deploy`.
*Risk: highest — async migration touches the deployer's load-bearing code; staged last
among absorptions, after the engine it rides on is proven in `hlctrl`.*
**Status: Done.** `crates/hlctrl-deploy` is async throughout (`deployment.rs`'s 14-step
pipeline, `storage/` ZFS/btrfs/directory backends, `node_deployment.rs`'s per-node
concurrency); the canonical lock lives in `hlctrl-core::lock` (`deploy_lock_path`,
`LockMeta`); `docker/deploy` exists. See `docs/decisions/p3-deploy-migration-design.md`
for the design record.

**P4 — MCP write path + image.** Implement the compose **write** tool in `hlctrl-mcp`
driving `hlctrl-compose`; let the server trigger deploys in-process via the `hlctrl-deploy`
lib. The server's writes are to the **running system** (compose/deploy, **approval +
deploy-lock gated**) plus append-only deploy history — it never edits inventory/config (see **Data
plane**). It holds a **read-only `homelab-admin` clone**, refreshed via a Gitea push-webhook
(HMAC-verified) on its existing HTTP listener. Build `docker/mcp`.
*Risk: medium.*
**Status: Done, with one deferred sub-piece.** The `homelab_compose` write tool and the
HMAC-verified webhook puller (`crates/hlctrl-mcp/src/webhook.rs`) are implemented;
`docker/mcp` exists. The write gate is client-enforced approval, not a server-side
credential — see `decisions/service-account-secrets-and-client-approval.md`.
Triggering deploys **in-process via the `hlctrl-deploy` lib** was explicitly descoped as a
separate follow-on during P4's own design (see
`docs/decisions/p4-mcp-write-path-design.md`) and has not been picked up since — `hlctrl-mcp`
does not depend on or call into `hlctrl-deploy`. This remains open.

**P5 — Convergence cleanup.** Converge the deployer's per-directory config and the
inventory models into **`homelab-admin`** under the **sharded layout** (per-node,
per-project files — see **Data plane**) so all living data has one home and edits are
conflict-free. Add CLI write commands (`hlctrl node add/edit`, deploy-config edits) that land
via Gitea (auto-merged PR, reusing the changelog machinery). Drop local-bind-mount-path
assumptions; dedupe gitea client scopes; delete `deploy-lock.md` (now an internal module,
not a cross-repo contract); archive the old repos.
**Status: Not started.** `hlctrl-core::inventory` still loads a single `inventory/nodes.yaml`
(`crates/hlctrl-core/src/config.rs`, `crates/hlctrl-core/src/inventory.rs`), not the
sharded per-node layout described above; `hlctrl-deploy` still carries its own
`node.json`/`deploy.json`/`global.json` config model unconverged with inventory
(`crates/hlctrl-deploy/src/config.rs`); `hlctrl-cli` has no `node add`/`node edit`/deploy-config
write commands (`crates/hlctrl-cli/src/main.rs` and `compose_ops.rs` are its only source
files). This is the one open phase of this plan.
*Risk: low-medium — mostly deletion + consolidation.*

### Critical path

`P1 (streaming SSH) → P2 (engine) → {P3 deployer, P4 mcp write}`. P1→P2 is the spine; the
scary async deployer migration (P3) is deliberately after P2, riding a proven engine.

## Execution process

This migration is run **orchestrator + delegated agents**. The main session plans,
decides, briefs agents, and verifies; agents do the searching, mechanical edits, ports,
and reviews. Verify every phase with `git diff` + `cargo build --workspace` /
`cargo test` before declaring it done — delegation hides errors behind confident summaries.

### Model tiering (per task, set `model` explicitly)

- **Haiku** — mechanical, well-specified, low-judgement: bulk renames, `use`-path
  rewrites, file moves, applying a clear diff, format fixes, "find files matching X".
- **Sonnet** (default) — general dev work: porting a module, wiring the scheduler,
  decoupling the TUI, writing tests, bounded debugging, scoped refactors.
- **Opus** — reasoning-heavy / correctness-critical: streaming-SSH design (async EOF/
  cancel), the two-level concurrency + dependency-graph design, the deployer async
  migration, lock unification, and senior review passes over any of the above.

### Per-phase agent/model map

| Phase | Mechanical (haiku) | Implementation (sonnet) | Hard / review (opus) |
|---|---|---|---|
| P0 renames | dir moves, `use` rewrites | Cargo.toml graph + bin-name fixes, verify build | — |
| P0 subtree | — | — | orchestrator runs git ops (confirm before merge) |
| P1 streaming SSH | — | tests, mock streaming runner | design + impl + review |
| P2 engine + TUI | file moves into crates | port runner/docker/deps, decouple TUI, wire CLI | two-level concurrency + dep-graph design + review |
| P3 deployer | mechanical sync→async swaps | port modules, onto hlctrl-core, image context | async migration strategy, lock unify, review |
| P4 mcp write | — | write-tool handler, in-proc deploy wiring, `homelab-admin` read-only clone + webhook puller | correctness review of write path (approval + lock gate) |
| P5 cleanup | deletions, doc removal | shard config/inventory into `homelab-admin`, CLI write commands (PR-land) | review the converged data model |

Parallelize independent agents in a single dispatch; sequence only on real dependencies.
Briefs are self-contained (full context, since agents don't see this conversation) and
return concise summaries with `file:line` citations — large artifacts go to a file, path
reported back.
