# Homelab unification plan

## Goal

Collapse three intertwined Rust projects into **one workspace rooted at `homelab-ctl`**,
the parent project for managing homelabs built on the "docker nodes hosting compose
services" pattern. Agentic-first, with CLI/TUI ergonomics. One workspace, three shipped
outputs:

- **`hlctl`** — CLI + TUI for humans
- **`hlctl-mcp`** — MCP server for agentic control (→ container image)
- **`hlctl-deploy`** — CI deploy-on-push tool (→ container image)

`docker-compose-controller` is **absorbed** (its parallel-compose engine + TUI lifted into
shared crates, then retired). `homelab-deployer` becomes an **output** of this repo
(async, parallel, sharing the core). `md-kb-rag` is **out of scope** — it's an adjacent
docs store, not part of this stack.

Single remote model: **SSH-first** (run `docker compose` *on the node*). This drops the
"controller must mirror node paths" / equivalent-local-bind-mount constraint that both
deploy and mcp would otherwise inherit from Docker contexts.

## Target layout

```text
homelab-ctl/                 # repo + cargo workspace
├── crates/
│   ├── hlctl-core/     (lib)        ssh (buffered + streaming), gitea, inventory,
│   │                               discovery, lock, config, error, types
│   ├── hlctl-compose/ (lib)        two-level-concurrency, dep-aware scheduler + RunEvent
│   ├── hlctl-tui/     (lib)        ratatui UI, driven by RunEvent
│   ├── hlctl-deploy/  (lib + bin)  deploy orchestration (lib, reusable by mcp) + `hlctl-deploy`
│   ├── hlctl-mcp/     (bin)        MCP server → `hlctl-mcp`
│   └── hlctl-cli/     (bin)        CLI + TUI → `hlctl`
├── docker/
│   ├── deploy/                     image build context, packages hlctl-deploy
│   └── mcp/                        image build context, packages hlctl-mcp
└── Cargo.toml
```

### Naming rules

- **Crates** are `hlctl-*` (flat crates.io namespace has no group coordinate; the prefix
  *is* the groupId, and avoids shadowing std `core`). Directory name matches crate name.
- **Binaries** are `hlctl`, `hlctl-mcp`, `hlctl-deploy` (consistent with crates).
- **`docker/`** holds image build contexts only — not crates, so short names; the parent
  dir carries the "docker" sense. Only the two imaged binaries appear here (`hlctl` ships
  as a plain binary, no image).

### Phase 0 renames (current → target)

| Current crate / dir | Target crate / dir | Binary |
|---|---|---|
| `crates/hl-core` (`hl-core`) | `crates/hlctl-core` (`hlctl-core`) | — |
| `crates/hl` (`hl`) | `crates/hlctl-cli` (`hlctl-cli`) | `hlctl` |
| `crates/homelab-ctl-mcp` (`homelab-ctl-mcp`) | `crates/hlctl-mcp` (`hlctl-mcp`) | `hlctl-mcp` |

## Phases (dependency-ordered; each independently shippable)

**P0 — Scaffold & vendor-in (no behavior change).** Rename the three existing crates
(table above): dirs, `[package] name`, workspace `members`, inter-crate deps, all
`use hl_core::` → `use hlctl_core::`, bin names. Vendor `homelab-deployer` and
`docker-compose-controller` into the workspace via `git subtree` (history preserved),
under staging paths, not yet wired. Workspace compiles; CI builds all members.
*Risk: low (mechanical).*

**P1 — Streaming SSH in `hlctl-core`.** Add `run_remote_streaming` beside the buffered
`run_remote`: spawn `ssh`, surface stdout/stderr as a live line stream (the substrate the
TUI + live progress ride on). Get cancellation / EOF / channel-close correct.
*Risk: medium — the one genuinely new capability.*

**P2 — Absorb dcc → `hlctl-compose` + `hlctl-tui`; wire into `hlctl`.** Lift dcc's
`runner`/`docker`/`deps` into `hlctl-compose` (scheduler, `ComposeCmd` vocab, `RunEvent`
protocol); swap dispatch from `docker --context` to P1 streaming SSH; add **two-level
concurrency** (global cap + per-node cap, acquired global-then-node) and the **unified
dependency graph** (compose `depends_on` + explicit priority/`after`, every path routed
through it). Lift `tui/` into `hlctl-tui`, fixing the upward `notify` coupling. Wire both
into `hlctl-cli`. Retire dcc.
*Risk: medium — dispatch rewiring + TUI decoupling.*

**P3 — Absorb the deployer → `hlctl-deploy` (async + parallel).** Bring `homelab-deployer`
in as `hlctl-deploy` (lib+bin). Migrate it to **tokio** and onto `hlctl-core` (SSH, gitea,
lock). Refactor multi-project node deploys onto `hlctl-compose`'s scheduler so deploys run
**parallel**, not linear. The deploy lock collapses into the single `hlctl-core` module
(the old cross-repo lock issue dissolves). Build `docker/deploy`.
*Risk: highest — async migration touches the deployer's load-bearing code; staged last
among absorptions, after the engine it rides on is proven in `hlctl`.*

**P4 — MCP write path + image.** Implement the compose **write** tool in `hlctl-mcp`
driving `hlctl-compose`; let the server trigger deploys in-process via the `hlctl-deploy`
lib. Build `docker/mcp`.
*Risk: medium.*

**P5 — Convergence cleanup.** Unify the three config/inventory models onto `hlctl-core`'s
`nodes.yaml` source of truth; drop local-bind-mount-path assumptions; dedupe gitea client
scopes; delete `deploy-lock.md` (now an internal module, not a cross-repo contract);
archive the old repos.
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
| P3 deployer | mechanical sync→async swaps | port modules, onto hlctl-core, image context | async migration strategy, lock unify, review |
| P4 mcp write | — | write-tool handler, in-proc deploy wiring | correctness review of write path |
| P5 cleanup | deletions, doc removal | config/inventory unification | review the converged config model |

Parallelize independent agents in a single dispatch; sequence only on real dependencies.
Briefs are self-contained (full context, since agents don't see this conversation) and
return concise summaries with `file:line` citations — large artifacts go to a file, path
reported back.
