# homelab-ctl — Design

**Status:** v1 implemented · containerization pending
**Last updated:** 2026-06-02
**Scope:** the `hl` CLI and the MCP server(s) — the homelab control plane.
**Supersedes:** the shell-based `homelab-admin` repo (`hl` scripts + skills),
slated for retirement once this lands (§10).
**Related (separate) project:** the `devbox` dev host — a container on charlie
that is *where* Claude Code runs and a *consumer* of this control plane. Out of
scope here; tracked in `infra-tracker#144`.

---

## 1. Overview & motivation

`homelab-admin` is really a **control plane**, not just a repo. It holds the
knowledge and capabilities agents in *other* projects need to do basic ops
("fix the config and deploy the latest version to alpha"): node inventory,
service discovery, deploy conventions, and the changelog. Today that's locked
inside one repo's `CLAUDE.md` + shell tooling, so a foreign project's agent
can't consume it without cloning the whole repo (context bloat + drift). Its
1Password/`op` dependency also ties it to workstations.

**`homelab-ctl`** replaces that with a Rust control plane exposed two ways from
one codebase:

- **`hl`** — a CLI for humans and scripts.
- **the MCP server** — usable by agents in any project, on any machine.

The MCP becomes the primary cross-repo control surface; `homelab-admin`'s
CLI/skills retire behind it.

(This surfaced while building out the `devbox` dev host — that work exposed how
much other projects need homelab-admin's capabilities. devbox itself is a
separate project; it appears here only as a consumer.)

---

## 2. Architecture — shared library, two thin entrypoints

The defining structural decision: a **core library with two thin binary
entrypoints that call its functions directly.** No binary invokes another; there
is no `rust → shell → rust` subprocessing.

- **`hl-core`** (library crate) — all logic: inventory, discovery, changelog,
  node ops. The single source of truth for behavior.
- **`hl`** (binary crate, CLI) — thin: arg parsing → `hl-core` calls.
- **`homelab-ctl-mcp`** (binary crate, MCP server) — thin: MCP protocol /
  transport → the *same* `hl-core` calls.

Both binaries depend on `hl-core`; neither depends on the other.

**Why two separate binaries (not one with an `hl mcp` subcommand):** keeping the
server its own entrypoint means it's impossible to accidentally spin up an MCP
server from the CLI tool. Two entrypoints over a shared core — not one binary
with a mode flag, and not one binary shelling out to the other.

---

## 3. Deployment

Runs as a **Docker container on alpha** (the `control-plane`-role node) — a
flat compose service like everything else, **not** a bare-host process. Own ZFS
dataset `store/docker/data/homelab-ctl-mcp`; the deployment `compose.yaml` lives
on alpha's share (the deployed state), per the homelab model.

- **Network:** internal-only **Streamable HTTP** (SSE is deprecated), **never
  internet-exposed** — behind alpha's Traefik under an internal name (e.g.
  `mcp.alpha.example.org`, HAProxy-fronted, internal DNS only; tailnet/LAN
  reachable).
- **Packaging:** the `homelab-ctl` repo holds the source + Dockerfile; CI builds
  and pushes the image to the Gitea registry; alpha's compose pulls it.

### 3.1 How it reaches nodes — SSH-first, as `deployer`

The container uses **no docker contexts and no path-equivalent bind mounts**. It
runs ops **on the node over SSH** — `ssh deployer@<node> 'docker compose -f
<path> <op>'` — reading the compose file where it already lives on the node.
This mirrors homelab-deployer, needs no local copy of the file (so no mounts),
and lifecycle verbs (`restart`/`start`/`stop`) don't even need the file (they
act by container name).

`hl-core` connects as the **per-node `ssh_user`** from `nodes.yaml` by default.
This is overridable for all nodes via the `HL_SSH_USER` env var — the deployed
container sets `HL_SSH_USER=deployer`. Host-key checking policy is
`KnownHosts::Add` (accept-new: pins on first connect, rejects changed keys).

What the container holds (the standing credentials of §6.5):

- the shared **`deployer` SSH key** (§3.2) — its standing node access;
- a **scoped git push credential** for changelog landing (§7);
- **server-side secrets:** the base-auth token and the **TOTP shared secret**
  (held to *verify* codes — the same seed 1Password generates from);
- **policy config:** the per-op `auth_policy`/`require_reason` table and window
  timers (TOOLS.md §Configuration).

No NFS mounts, no docker contexts, no socket bind — just SSH out as `deployer`.

### 3.2 Remote node identity — reuse homelab-deployer's `deployer`

homelab-ctl authenticates to nodes as the **`deployer` user** already
provisioned by **homelab-deployer** (Ansible; in the `docker` group, so
`docker compose` needs no sudo), using the **same `homelab-deploy` SSH key**.
No new account or key — host comes from inventory (`nodes.yaml` `ssh_host`),
user is the per-node `ssh_user` (defaulting to `deployer` in the container via
`HL_SSH_USER=deployer`).

- **Single shared key** today (matching the deployer). **Cert-per-node** stays a
  future option for both tools at no code cost — a per-node `IdentityFile` in the
  container's `ssh_config` plus N keys; the tool only runs `ssh deployer@<node> …`
  and lets ssh select the identity.
- The key mounts as a container secret (the §6.5 standing credential).
  Provisioning is already handled by the deployer's Ansible (pubkey in
  `~deployer/.ssh/authorized_keys`).

### 3.3 Relationship to homelab-deployer

Complementary, not overlapping — **producer and consumer** of the same compose
file at the node path:

- **homelab-deployer (producer)** — authors the compose file in its repo, rsyncs
  it to the node's path, runs the initial deploy. The "change the file / ship a
  new version" path.
- **homelab-ctl (consumer)** — reads that in-place file and runs compose /
  lifecycle ops against it; **never edits it**. The "operate / observe / log"
  path.

File changes flow through the deployer; image-refresh, lifecycle, observation,
and changelog flow through homelab-ctl. They share the `deployer` identity
(§3.2) and coordinate via a **colocated lock mutex** at `<docker_root>/<service>/`
that both acquire/respect (homelab-ctl folds the check into the same SSH call) —
reworked from the deployer's `/tmp` lock; tracked in `infra-tracker#145`.

Building/deploying this container is itself changelog-worthy (new service +
expands agent operational reach over the homelab).

---

## 4. Knowledge distribution — three layers

| Layer | What | Mechanism |
| --- | --- | --- |
| Durable knowledge | architecture, conventions, deploy patterns | **kb-search** MCP (already global) |
| Live operational reads | inventory, discovery, status | `homelab-ctl` MCP read tools |
| Changelog writes | record homelab changes | `homelab-ctl` MCP changelog tool (git-backed) |

---

## 5. Tool surface

Full verbs, args, and return shapes are in [`TOOLS.md`](TOOLS.md); this section
is just the classification and the auth tier each falls into.

### 5.1 Base-auth tier (connect + read + changelog)

Gated only by base server auth (§6.1). No OTP.

- `which <service>` — locate a service across nodes (internal fixed
  `docker ps`-class read; **no generic docker passthrough**).
- `status` — multi-node container listing.
- `nodes` — static inventory (from `nodes.yaml`).
- `logs` — tail a service's container logs (hard-capped line count).
- `compose_read` — read a service's compose file or a targeted block/line range;
  **refuses `.env` and `*.env` files**; `compose_path` is derived from the
  container's `com.docker.compose.project.config_files` label (authoritative).
- `changelog_list` — read/filter the changelog.
- `changelog_add` — **a git write, not an infra mutation** → low-risk, so it
  lives in the base tier. Schema-enforced by the tool, append-only,
  git-tracked, revertible (§7).

### 5.2 Infra-write tier (OTP-gated)

A single tool — `homelab_compose` — with a bounded `operation` enum
(`up | down | start | stop | restart`); "redeploy" is `up` with `pull`/`build`.
No per-container verbs, no generic passthrough — the enum is the allowlist, args
are bounded values (never shell-interpolated). Each operation has a configurable
`auth_policy` (§6.2) and an optional `reason` that auto-writes a changelog entry
(§7). Full spec in [`TOOLS.md`](TOOLS.md).

---

## 6. Authentication & authorization

### 6.1 Base auth (whole server)

The entire MCP server is authed. Base credential is a **launch-time connection
header** (resolved from `op` via `op run -- claude` on workstations, or a config
token), present on every authorized machine. Gates connect + reads + changelog
writes. Never per-call, never in the transcript.

### 6.2 Infra-write auth — single-use TOTP

An **additional** gate for mutating verbs, on top of base auth.

- **Seed lives in 1Password**; the agent **never sees the seed**, only the
  current 6-digit code via `op item get … --otp`.
- **Properties achieved:**
  - *Seed-protection* — agent can't mint codes offline or exfiltrate the seed.
  - *Replay-resistance* — code valid ~60s; the **server enforces single-use**
    (consume on first use), so a code that lands in a transcript is inert.
  - *Presence* — strength depends on where the code comes from (below).
- **Workstations (soft presence):** the agent self-serves codes via `op` during
  1Password's unlock window. The desired "one TouchID buys a few minutes, then
  re-lock if I've wandered off" behavior comes **for free** from setting
  **1Password auto-lock to ~10 min of inactivity** — a config knob, not code.
- **No-`op` consumer hosts (hard presence):** a host without `op` (e.g. the
  `devbox` dev container) **cannot produce a code**. Every infra write requires
  the *human* to paste a code into the session → provable human presence. Write
  tools stay available there; the OTP requirement is the single gate everywhere.

### 6.3 Write window (sudo-style)

There is **no separate unlock verb**: a valid OTP **on a write call** opens a
**sliding write window** for that session; subsequent writes pass an empty `otp`
to ride it, and each successful write **refreshes** the window. Two configurable
timers bound it — a sliding **idle TTL** (default ~5 min) and an **absolute cap**
(default ~30 min from the opening code, regardless of activity). Whichever fires
first re-locks; the next write then needs a fresh code (you). So one code
authorizes a chain, but the chain can't run forever.

- On workstations: largely redundant with the `op`-unlock window.
- **On no-`op` hosts: the key ergonomic** — paste one code with the first write,
  get a burst instead of pasting per `restart`.
- Server-side state: `{session → window-expiry}`.

**Per-operation policy.** Not every write rides the window. Each operation has a
configurable `auth_policy`: `window`-class ops (default: `up`/`start`/`stop`/
`restart`) behave as above; `fresh`-class ops (default: `down`) require a **new
valid OTP on every call** and never ride an open window — so the most
destructive verbs get per-call human auth even mid-chain (on a no-`op` host,
that's a human paste per `down`). A valid code on a `fresh` op still refreshes
the window for `window`-class ops. Policy table in TOOLS.md §Configuration.

### 6.4 The read/write endpoint split is optional

Because the OTP gates writes *everywhere*, splitting into `homelab-read` /
`homelab-write` endpoints is no longer the security boundary — just optional
polish (hiding write tools from machines that won't use them). Write tools stay
available on no-`op` hosts so paste-to-write works.

### 6.5 Threat model & accepted residual

- Internal-only, tailnet/LAN, **never internet-exposed**; whole server is
  authed.
- The **MCP container** holds standing write-capable docker access to all nodes
  (the shared `deployer` SSH key, required to *execute* writes), plus the
  base-auth token and the TOTP verifier seed. The auth layer gates *callers*,
  not the container's own capability — so a compromise of the container **from
  inside the tailnet** yields that access (and the seed to mint OTPs, though by
  then the attacker already has direct daemon access, making the OTP moot).
  **Accepted** as a homelab risk given the internal-only posture.
- A read-only docker-socket-proxy was considered for defense-in-depth and
  **rejected** — write verbs (restart/deploy) are required and a read-only
  enforcement layer fights that.

---

## 7. Changelog subsystem

- Carried over from `homelab-admin`'s model: **file-per-entry**, YAML
  frontmatter (`date`, `summary`, optional `nodes`/`tags`/`issues`), optional
  body. No monolithic `CHANGELOG.md`. Logic lives in `hl-core`, shared by the
  CLI and the MCP server.
- **v1 is write-only:** `changelog_add` validates schema + node names, then
  writes the entry file to disk — it does **not** commit or push. Commits are
  the user's call; the established convention is that `changelog_add` produces
  the file, the human (or a subsequent step) commits. Returns
  `{ "file": "...", "landed": false, "via": "write-only" }`.
- **Deferred (v2+):** PR+auto-merge landing (branch → PR → auto-merge, respects
  branch protection, ~45s to land) vs direct-to-`master` with a scoped bot key.
  A scoped git credential on the alpha host will be needed when that lands.

---

## 8. Build phasing

1. **v1** — `hl-core` + the read tools + `changelog_*` (base-auth only).
   **Done.** Built in three phases: walking skeleton → tool implementation →
   live validation + adversarial review + hardening. 102 tests. No shim —
   `hl-core` was built first (§9).
2. **Containerization / CI** — Dockerfile, Gitea CI, alpha `compose.yaml` deploy.
   Next phase.
3. **v2 (fast-follow)** — the OTP-gated `homelab_compose` write tool (bounded
   `operation` enum, per-op `auth_policy`, sliding window, `reason`
   auto-changelog).

All phases deploy as the **alpha container** (§3) — image built by CI to the
Gitea registry, pulled by alpha's `compose.yaml`.

---

## 9. Decisions & rejected alternatives (log)

Scoped to `homelab-ctl`. (Dev-host/transport decisions live in the `devbox` doc.)

| Decision | Chosen | Rejected (why) |
| --- | --- | --- |
| Code structure | shared `hl-core` lib + two thin entrypoints (`hl`, MCP) | one binary w/ `hl mcp` subcommand (accidental server start); MCP-binary shelling out to CLI binary (`rust→shell→rust`) |
| Write credential | single-use TOTP via `op` + lease | static bearer in transcript (reusable → bypass); server-resident write token (standing access); seed-on-box (full-account exposure) |
| Presence model | soft on workstations (op + auto-lock), hard on no-`op` hosts (paste) | per-write TouchID everywhere (friction; not enforceable via op caching anyway) |
| Read hardening | none (verbs fixed, no passthrough) | read-only socket proxy (blocks required write verbs) |
| Write surface | one `homelab_compose` w/ bounded `operation` enum | per-verb tools (bloat); generic docker/compose passthrough (unsafe) |
| Per-op auth | configurable `auth_policy` — `window` vs `fresh` (`down`=`fresh`) | one gate for all writes (under-gates `down`, over-gates `restart`) |
| Changelog coupling | optional `reason` on a write auto-logs it | separate mandatory `changelog_add` step (the cross-machine seam) |
| Window shape | sliding (idle TTL) + absolute cap, both configurable | fixed window (interrupts legit chains); pure sliding (runs forever) |
| Node connection | SSH-exec as per-node `ssh_user` (default `deployer` in container via `HL_SSH_USER`); no mounts, no contexts | docker contexts + path-equivalence bind mounts (extra container config; reimplements what the deployer already does) |
| Deployer integration | producer/consumer of the in-place file; shared `deployer` user + colocated lock mutex (#145) | duplicate deploy paths; competing source-of-truth |
| `compose_path` source | Compose project label (`com.docker.compose.project.config_files`) | `<docker_root>/<service>/compose.yaml` dir+name convention (wrong for real multi-container projects) |
| Changelog v1 write | write-only — validates + writes entry file; does NOT commit/push (commits are the user's call) | auto-commit/push (commits are the user's call; landing deferred to v2+) |
| SSH host-key policy | `KnownHosts::Add` — accept-new: pin on first connect, reject changed keys | `KnownHosts::Accept` (accept any key on every connect — no MITM protection) |
| MCP auth | constant-time token comparison; binds `0.0.0.0` only when `HOMELAB_MCP_TOKEN` is set, else loopback + error-log (fail closed) | static bearer without constant-time compare (timing oracle); open bind without token |
| MCP transport | Streamable HTTP (rmcp 1.7) | SSE (deprecated) |
| v1 implementation | built `hl-core` first — no shim | temporary non-Rust shim over existing shell `hl` (throwaway bridge) |

---

## 10. Open questions

- Tool inventory in [`TOOLS.md`](TOOLS.md); remaining per-tool choices tracked
  in its "Open choices" section.
- ~~v1 interim: Rust `hl-core` first vs non-Rust shim~~ — **resolved:** built
  `hl-core` first, no shim (§9).
- ~~Changelog write path: PR+auto-merge vs direct~~ — **resolved for v1:**
  write-only; PR+auto-merge landing deferred to v2+ (§9).
- ~~Transport: SSE vs Streamable HTTP~~ — **resolved:** Streamable HTTP (§9).
- Scoped git credential for the MCP host (Gitea user key vs deploy keys) —
  needed when changelog auto-landing lands in v2+.
- 1Password auto-lock timeout value (~10 min) and whether to enforce as policy.
- Whether to ship the read/write endpoint split as polish (hiding write tools
  from machines that won't use them) — deferred, not a security boundary (§6.4).

---

## 11. Retirement of `homelab-admin`

`homelab-admin` (shell `hl`, skills, `changes/`, `inventory/nodes.yaml`) is the
predecessor. Migration plan (TBD, own doc):

- **Inventory** (`nodes.yaml`) → consumed by `hl-core` (move or read in place).
- **Changelog** (`changes/`) → owned by the `changelog_*` tools; history
  preserved.
- **Durable conventions** (TLS, ZFS, deploy patterns) → already belong in the
  **knowledge-base**; ensure captured there, not duplicated.
- **Skills** (n8n, pfsense, discovery, changelog) → re-expressed as MCP tools or
  retired.
- Decide cutover point and whether `homelab-admin` is archived or deleted.
