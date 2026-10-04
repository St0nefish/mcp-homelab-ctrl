# homelab-ctrl — Design

**Status:** Active implementation
**Last updated:** 2026-09-09
**Scope:** the `hlctrl` CLI, the MCP server(s), and `hlctrl-deploy` — the
homelab control plane.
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

**`homelab-ctrl`** replaces that with a Rust control plane exposed two ways from
one codebase:

- **`hlctrl`** — a CLI for humans and scripts.
- **the MCP server** — usable by agents in any project, on any machine.

The MCP becomes the primary cross-repo control surface; `homelab-admin`'s
CLI/skills retire behind it.

(This surfaced while building out the `devbox` dev host — that work exposed how
much other projects need homelab-admin's capabilities. devbox itself is a
separate project; it appears here only as a consumer.)

---

## 2. Architecture — shared libraries, three thin binary entrypoints

The defining structural decision: **shared library crates with thin binary
entrypoints that call them directly.** No binary invokes another; there is no
`rust → shell → rust` subprocessing.

- **`hlctrl-core`** (library crate) — all foundational logic: inventory,
  SSH execution (`SshRunner`), service discovery, compose-file reads, changelog,
  deploy-lock primitives. The single source of truth for shared behavior.
- **`hlctrl-compose`** (library crate) — parallel compose engine over
  `hlctrl-core`. SSH-first dispatch: runs
  `docker compose --progress json -f <remote-path> <op>` over `SshRunner` (no
  docker contexts, no bind mounts). Streams `RunEvent`s for live progress.
  Two-level concurrency: a global semaphore (across all nodes) + per-node
  semaphores, always acquired global-then-node to prevent deadlock. A
  dependency graph orders ops (forward for `up`/`restart`, reverse for `down`;
  no gating for `pull`/`rm`/`rmi`). Per-service deploy-lock acquired via SSH
  before each op. Image-staleness checker (`check` op). Modules: `event`,
  `model`, `dispatch`, `deps`, `discovery`, `filter`, `scheduler`, `checker`.
- **`hlctrl-tui`** (library crate) — ratatui TUI driven by the `RunEvent`
  channel from `hlctrl-compose`. Decoupled from the engine; the CLI wires them.
- **`hlctrl`** / **`hlctrl-cli`** (binary crate, CLI) — thin: arg parsing →
  `hlctrl-core` / `hlctrl-compose` / `hlctrl-tui` calls. Compose surface covered
  in §5.1.
- **`hlctrl-mcp`** (binary crate, MCP server) — thin: MCP protocol /
  transport → the *same* `hlctrl-core` calls.
- **`hlctrl-deploy`** (library + binary crate, CI deploy tool) — the CI-triggered
  deploy-on-push engine, absorbed from the legacy `homelab-deployer` project
  (see `docs/p3-deploy-migration-design.md`). Authors and rsyncs a project's
  compose file + `.env` to its node path, runs the initial deploy, and owns
  storage-backend (ZFS/btrfs/directory) and rollback logic. Built on
  `hlctrl-core` (SSH, git, the deploy-lock) and `hlctrl-compose` (its scheduler
  drives `hlctrl-deploy`'s multi-project parallelism; `docker compose pull`/`up`
  reuse `hlctrl-compose::dispatch`).

All three binaries depend on `hlctrl-core`; none depends on another. `hlctrl-cli`
and `hlctrl-deploy` additionally depend on `hlctrl-compose`; `hlctrl-cli` alone
also depends on `hlctrl-tui`.

**Why the MCP server and the CLI are separate binaries (not one with an
`hlctrl mcp` subcommand):** keeping the server its own entrypoint means it's
impossible to accidentally spin up an MCP server from the CLI tool. Separate
entrypoints over a shared core — not one binary with a mode flag, and not one
binary shelling out to the other. `hlctrl-deploy` is a third binary for an
unrelated reason: it's a one-shot CI job invoked by a deploy pipeline, not a
long-running server or an interactive tool, so it was never a candidate for
folding into either of the other two.

---

## 3. Deployment

Runs as a **Docker container on alpha** (the `control-plane`-role node) — a
flat compose service like everything else, **not** a bare-host process. Own ZFS
dataset `store/docker/data/homelab-ctrl-mcp`; the deployment `compose.yaml` lives
on alpha's share (the deployed state), per the homelab model.

- **Network:** internal-only HTTP/SSE, **never internet-exposed** — behind
  alpha's Traefik at `homelab-ctrl.alpha.example.org` (HAProxy-fronted,
  internal DNS only; tailnet/LAN reachable). The name is the *service*, not the
  protocol — alpha may host other MCP servers later, so a generic `mcp.` name
  would not stay unambiguous. No DNS or HAProxy work is needed: the existing
  `*.alpha.example.org` wildcard and its TLS cert already cover it, and
  HAProxy forwards unmatched hosts to alpha's Traefik.
- **Packaging:** the `homelab-ctrl` repo holds the source + `docker/mcp/Dockerfile`
  (`docker/deploy/Dockerfile` builds the `hlctrl-deploy` image); CI builds and
  pushes both to the Gitea registry on every source change to `master`
  (`:dev`, `:sha-<commit>`) and moves `:latest` only when a release is
  published; alpha's compose pulls them.
- **Health:** the image ships a Docker `HEALTHCHECK` against the unauthenticated
  `GET /healthz` route (§6.1, TOOLS.md's Configuration section). The same
  route is the target for a Traefik backend health check; that wiring lives
  in alpha's compose, not in this repo.

### 3.1 How it reaches nodes — SSH-first, as `deployer`

The container uses **no docker contexts and no path-equivalent bind mounts**. It
runs ops **on the node over SSH** — `ssh deployer@<node> 'docker compose -f <path>
<op>'` — reading the compose file where it already lives on the node. This
mirrors `hlctrl-deploy`'s own SSH model (§3.3), needs no local copy of the file
(so no mounts), and lifecycle verbs (`restart`/`start`/`stop`) don't even need
the file (they act by container name).

The connection user is a **single global value** — `Config::deploy_user`, from
`HL_SSH_USER` (default `deployer`). It is deliberately *not* taken from
`nodes.yaml`'s per-node `ssh_user`, which records the **human** login for that
host and never reaches an ssh invocation.

What the container holds (the standing credentials of §6.5):

- the shared **`deployer` SSH key** (§3.2) — its standing node access;
- a **scoped git push credential** for changelog landing (§7);
- **server-side secrets:** the base-auth token, a **1Password service-account
  token** (`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`, `read_items` on the
  `homelab` vault — §6.5) used to resolve `op://` references for
  `homelab_secret_set`, and a **webhook HMAC secret**
  (`HL_DATA_WEBHOOK_SECRET`) that authenticates incoming Gitea push
  notifications;
- **policy:** the per-op `require_reason` table has built-in defaults
  (`crates/hlctrl-mcp/src/policy.rs`) but is operator-configurable via a
  policy file (`HOMELAB_MCP_POLICY_FILE`), with global and per-project
  overrides; every write tool, including `homelab_compose` and
  `homelab_changelog_add`, resolves its gate through this policy engine.
  Approval (whether a write prompts the human before it runs) is a separate,
  client-enforced mechanism and is not part of this policy file (§6.2).

No NFS mounts, no docker contexts, no socket bind — just SSH out as `deployer`.

The container's local clone of the data repo (`data_root`: inventory +
changelog) is kept current by a Gitea push-webhook: `POST /webhook/gitea`
verifies the `X-Gitea-Signature` HMAC, then runs `git pull --ff-only` under
the lock that guards reads. That pull is the **only** thing that writes to the
local clone's working tree: changelog landing (§7) builds its commit out of
tree and never touches HEAD, the index, or a checked-out file. The route is mounted
unconditionally but fails closed — every request 503s until
`HL_DATA_WEBHOOK_SECRET` is set. Delivery UUIDs are deduplicated in memory for
5 minutes so a retried delivery doesn't double-pull, and the pull itself is
bounded by a 30s timeout so a stalled fetch can't wedge the read side.

### 3.2 Remote node identity — the `deployer` user

homelab-ctrl authenticates to nodes as a dedicated **`deployer` user**, in the
`docker` group on every node so `docker compose` needs no sudo. The account
exists and is provisioned this way on all three nodes reached today (alpha,
delta, charlie): a single shared key authenticates to each with working docker
access. The host comes from inventory (`nodes.yaml` `ssh_host`); the user
comes from `HL_SSH_USER` (default, and current value everywhere, `deployer`).
Provisioning the account on a node is an out-of-band, one-time operator step —
not part of this codebase's runtime — so it is not covered further here.

- **Single shared key.** Note this is necessarily a *file-based* key: the rest
  of the homelab authenticates through the 1Password SSH agent, which a
  container cannot use. The `deployer` key is therefore a standing on-disk
  credential and should be scoped and rotated accordingly.
- **Cert-per-node** stays a future option for both tools at no code cost — a
  per-node `IdentityFile` in the container's `ssh_config` plus N keys; the tool
  only runs `ssh deployer@<node> …` and lets ssh select the identity.
- The key mounts as a container secret (the §6.5 standing credential).
- **Registry pull auth is the node's, not the tool's.** Every `docker`
  command runs as `deployer` on the node, so docker reads registry
  credentials from `~deployer/.docker/config.json` there. That file carries
  an auth entry for the Gitea registry (`git.example.org`): a
  `read:package`-only token owned by `stonefish` (package namespaces are
  per-owner), named `registry-pull (deployer on docker nodes)` in Gitea and
  held in 1Password `vault/registry-user` as `registry-pull-token`. It is
  separate from CI's image-push token, so rotating one never touches the
  other. It is written, merged into any existing auths, and rotated by
  `hl secret registry-auth <node>…|--all` in homelab-admin, as part of
  provisioning a node's `deployer` account. hlctrl never handles the
  credential: it neither sets `DOCKER_CONFIG` nor runs `docker login`.

### 3.3 Relationship between `hlctrl-deploy` and the operational tools

Complementary, not overlapping — **producer and consumer** of the same compose
file at the node path. `hlctrl-deploy` is its own crate/binary in this
workspace (absorbed from the legacy `homelab-deployer` project — §2), so this
is now a relationship between two sibling crates, not two separate repos:

- **`hlctrl-deploy` (producer)** — authors the compose file, rsyncs it to the
  node's path, runs the initial deploy. The "change the file / ship a new
  version" CI path.
- **`hlctrl-mcp` / `hlctrl-cli` (consumer)** — reads that in-place file and runs
  compose / lifecycle ops against it. The "operate / observe / log" path. It
  also **edits** files under the node's `docker_root` through the guarded file
  tools (`homelab_file_*`, see TOOLS.md and `file-management-design.md`): a
  compose file a deploy owns is still authored by `hlctrl-deploy`, but an
  operator-managed config file — Traefik's file provider, homepage — is edited
  in place here.

The rsync is **additive**: it adds and updates files and never passes
`--delete`. A node's project directory holds runtime state git does not track
(databases, uploads, generated files), so removing a file from the source tree
does not remove it from the node; stale files are pruned by hand.

File changes flow through `hlctrl-deploy`; image-refresh, lifecycle,
observation, and changelog flow through the MCP/CLI. They share the
`deployer` identity (§3.2) and coordinate via a lock mutex both sides acquire
over the same SSH call: `<docker_root>/.deployer/locks/<project>.lock`, with
structured `LockMeta` JSON (CI provenance, a per-acquire nonce, a TTL), a
remote TTL watchdog that reclaims an orphaned lock without ever evicting a
live holder, and a `hlctrl-deploy clear-lock` command that validates a stranded
lock's recorded CI run against the forge before clearing it.

Building/deploying this container is itself changelog-worthy (new service +
expands agent operational reach over the homelab).

---

## 4. Knowledge distribution — three layers

| Layer | What | Mechanism |
| --- | --- | --- |
| Durable knowledge | architecture, conventions, deploy patterns | **kb-search** MCP (already global) |
| Live operational reads | inventory, discovery, status | `homelab-ctrl` MCP read tools |
| Changelog writes | record homelab changes | `homelab-ctrl` MCP changelog tool (git-backed) |

---

## 5. Tool surface

Full MCP verbs, args, and return shapes are in [`TOOLS.md`](TOOLS.md); this
section covers the classification, auth tiers, and the `hlctrl` CLI compose
surface.

### 5.1 `hlctrl compose` CLI

The CLI binary exposes a `compose` subcommand backed by `hlctrl-compose`:

```text
hlctrl compose <op> [<SERVICE> | --node <NODE> | --all-nodes]
              [--include <glob>]... [--exclude <glob>]...
              [--concurrency <N>] [--node-concurrency <N>]
              [--json | --no-tui]
```

- **Operations (`op`):** `up | down | pull | restart | stop | rebuild | rm | rmi | check`
- **Target selection (exactly one):** named `<SERVICE>` (resolved via `which`),
  `--node <NODE>` (all projects on that node), `--all-nodes` (all enabled nodes
  with a `docker_root`). `--include`/`--exclude` glob filters apply on top.
- **Concurrency:** `--concurrency` (global cap, default 4) and
  `--node-concurrency` (per-node cap, default 2). The scheduler always acquires
  the global semaphore before the per-node one.
- **Rendering:**
  - Default (stdout is a tty): interactive ratatui TUI fed by `RunEvent` stream.
  - `--json`: emit each `RunEvent` as a single NDJSON line (implies `--no-tui`).
  - `--no-tui` (or non-tty stdout): headless plain-text event lines + summary.
- **`check` op:** queries image digests (container vs local vs registry) and
  reports staleness; does not use the scheduler or TUI.

### 5.2 MCP read surface

Gated only by base server auth (§6.1). No approval prompt.

- `which <service>` — locate a service across nodes (internal fixed
  `docker ps`-class read; **no generic docker passthrough**).
- `status` — multi-node container listing.
- `nodes` — static inventory (from `nodes.yaml`).
- `check` — image-staleness check (container vs local vs registry digest) for
  one service. Read-only, and deliberately its own tool rather than a
  `homelab_compose` operation: folding it in would force an approval prompt
  just to look at whether an update is pending.
- `logs` — recent log lines from a service's container over SSH.
- `dataset_list` — enumerate ZFS datasets or btrfs subvolumes on one node.
- `privileges` — ask each node's sudo (`sudo -n -l`, which runs nothing)
  whether every command the tooling runs elevated is granted to the SSH user.
- `file_list` / `file_read` — list a service's directory, or read one file
  under it (compose file, `.env`, or an arbitrary relative path), over SSH.
- `secret_list` — names, sizes and timestamps of a service's docker secrets;
  never content.
- `changelog_list` — read/filter the changelog.
- `changelog_show` — return one changelog entry's raw Markdown.

### 5.3 MCP write surface

Every mutating tool is server-gated by `require_reason` where configured
(§6.1's policy engine) and, for two of them, by a client-enforced approval
prompt (§6.2):

- `homelab_compose` — a bounded `operation` enum (`up | start | stop |
  restart`). No per-container verbs, no generic passthrough — the enum is the
  allowlist, args are bounded values (never shell-interpolated). `up` requires
  a `reason` that auto-writes a changelog entry (§7).
- `homelab_compose_down` — `docker compose down` on a service, split out from
  `homelab_compose` so it can carry the approval flag independently (§6.2).
  Requires a `reason`.
- `homelab_file_edit` / `homelab_file_write` / `homelab_file_attrs` — guarded
  edit of an existing file, whole-file write or create, and owner/group/mode
  change under a node's `docker_root`. Writes are in place and keep the file's
  owner, group and mode unless explicitly changed; requested attributes are
  validated types, never raw strings.
- `homelab_secret_set` — write a docker secret by `op://` reference, resolved
  by the server's own 1Password service account. Carries the approval flag.
- `homelab_dataset_destroy` — `zfs destroy -r` of a dataset, its snapshots and
  descendants, after a fresh preflight and the caller's named remediations
  (held snapshots, NFSv4 clients, NFS shares). Paired with the read-only
  `homelab_dataset_destroy_preflight`. Carries the approval flag. See
  `operation-safety-architecture.md` §9.4.
- `homelab_changelog_add` — a git write (direct push to the changelog branch)
  rather than an infra mutation. No approval flag: entries are append-only,
  git-tracked and revertible, so a bad one is corrected rather than gated.

`homelab_compose_down`, `homelab_secret_set`, `homelab_file_externalize_secret`,
`homelab_file_set_secret` and `homelab_dataset_destroy` are the only tools that
carry `_meta["anthropic/requiresUserInteraction"]`; see §6.2.

Full spec for both surfaces in [`TOOLS.md`](TOOLS.md).

---

## 6. Authentication & authorization

### 6.1 Base auth (whole server)

Every route is authed **except three deliberate exceptions**: `GET /healthz`
(an unauthenticated liveness probe — TOOLS.md's Configuration section),
`POST /webhook/gitea` (authenticates by HMAC signature instead — §3.1), and,
only when OAuth is configured, the RFC 9728
`/.well-known/oauth-protected-resource` metadata routes, plus a second path
derived from `HOMELAB_MCP_OAUTH_RESOURCE`'s path, e.g. `.../mcp` (a client fetches
these to discover how to authenticate, so they cannot themselves require a
credential). Everything else is gated: connect, all reads (§5.2), and every
write (§5.3). The credential is an OAuth access token issued by the identity provider (Authelia) and
sent as `Authorization: Bearer` (or, transitionally, the static token); the
write surface additionally carries the client-enforced approval prompt of §6.2
for two of its tools. Never per-call, never in the transcript.

**OAuth 2.1 is the primary mechanism; the static token is transitional.**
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

**Break-glass.** The `hlctrl` CLI dispatches to nodes over SSH and never
touches the MCP server, so it works when OAuth, the identity provider or
`hlctrl-mcp` itself is down.

**Accepted residual risk.** Any client holds a token that can call every
write tool.

- A leaked OAuth access token grants full control-plane write until it expires
  or is revoked.
- `requiresUserInteraction` (§6.2) is a vendor `_meta` flag honoured by Claude
  Code; curl and custom clients ignore it.
- There is no per-tool scope enforcement, by decision: every client is issued a
  write-capable token, so the scopes would gate nothing.
- Mitigations: a single operator, tailnet-only reachability, short-lived
  access tokens (lifetime configured on the identity provider's client; not verified
  here), and central revocation at the identity provider.

### 6.2 Approval — client-enforced

Mutating tools carry no server-side approval gate. Instead, exactly five tools
— `homelab_compose_down`, `homelab_secret_set`, `homelab_file_externalize_secret`,
`homelab_file_set_secret` and `homelab_dataset_destroy` — set
`_meta["anthropic/requiresUserInteraction"]: true` in the `tools/list`
response (`crates/hlctrl-mcp/src/main.rs`, `requires_user_interaction()`).
`require_reason` (`policy.rs`, TOOLS.md §Configuration) is unaffected and
stays server-enforced: it is a separate mechanism that a call fails before
anything runs, independent of whether the tool is approval-flagged.

**What the flag guarantees in Claude Code:**

- The tool's permission prompt appears on **every** call, including in
  `acceptEdits`, `auto` and `bypassPermissions` modes.
- No "don't ask again" option is offered.
- Allow rules matching the tool do not skip the prompt.
- In `dontAsk` mode the call is denied rather than prompted.
- Under `--permission-prompt-tool`, an `allow` result is converted to a deny.

It requires Claude Code **v2.1.199 or later**; an older client ignores the
flag and applies its standard permission flow.

**What it does not guarantee.** The flag is honoured by Claude Code's client
logic, not enforced by the server, so it protects against nothing outside
that one client:

- A different MCP client that doesn't read `_meta["anthropic/…"]` at all.
- A direct HTTP request carrying the bearer token, bypassing any MCP client.
- A Claude Code older than v2.1.199.

The server cannot detect or enforce a caller's client version, so none of
these are distinguishable from a legitimate, approved call. MCP's own
`readOnlyHint` / `destructiveHint` annotations buy nothing here either —
Claude Code does not read them for this purpose.

`homelab_compose`'s `down` operation is split into its own tool
(`homelab_compose_down`) specifically because Claude Code's permission rules
match on tool name only, with no argument-pattern form — `down` and `restart`
sharing one tool would mean they could not carry different approval
treatments.

### 6.5 Threat model & accepted residual

- Internal-only, tailnet/LAN, **never internet-exposed**; whole server is
  authed.
- The **MCP container** holds standing write-capable docker access to all
  nodes (the shared `deployer` SSH key, required to *execute* writes), plus
  the base-auth token, a **1Password service-account token** with
  `read_items` on the existing `homelab` vault (used to resolve `op://`
  references for `homelab_secret_set`), a git push credential for the
  changelog, and the webhook HMAC secret. The auth layer gates *callers*, not
  the container's own capability — so a compromise of the container **from
  inside the tailnet** yields that access. **Accepted** as a homelab risk
  given the internal-only posture.
  - The `homelab` vault is the operator's general-purpose 1Password vault, so
    the token can read **every credential in it** — not only the secrets this
    server pushes to nodes. This widens the container's blast radius relative
    to holding no 1Password credential at all. Mitigations that apply without
    narrowing the grant: the token is `read_items` only, so it cannot write,
    delete or share items; revocation is immediate and independent of the
    operator's own credentials; and rotation through the 1Password web UI
    preserves permissions. Whether individual reads are attributable to this
    service account in the activity log is **unverified** — establish this
    before relying on the log for incident response.
  - Each node's `deployer` account additionally holds the Gitea registry
    token (§3.2) on disk. It is outside the container, but anything that can
    run commands as `deployer` — including this container, through the
    shared key — can read it. The token is `read:package` only, so that
    reach is limited to reading the owner's images and packages; it cannot
    push.
  - Approval is not server-enforced (§6.2): a caller holding the bearer
    token can drive every write tool with no gate at all through a client, or
    a client version, that does not honour the approval flag.
- A read-only docker-socket-proxy was considered for defense-in-depth and
  **rejected** — write verbs (restart/deploy) are required and a read-only
  enforcement layer fights that.

### 6.6 SSH host-key trust

Caller auth (§6.1-§6.2) gates who may ask for work. This section covers the
other direction: how the control plane decides the node it reached is the
node it meant to reach.

- **Policy is accept-new (TOFU) by default.** `SSH_STRICT_HOST_CHECKING`
  defaults to `false`, which maps to `StrictHostKeyChecking=accept-new`: an
  unknown host is pinned on first contact, and a *changed* key is refused.
  Set it to `true` to require the pin to exist up front. See the §9 log.
- **The pin is only worth as much as the store that holds it.** accept-new
  buys nothing if the trust store is discarded between connections — every
  node is then "unknown" again and re-pinned without complaint, which is
  indistinguishable from an attacker substituting a key.
- **Where the store lives.** By default OpenSSH resolves
  `$HOME/.ssh/known_hosts`; in both release images that is `/root/.ssh`,
  which is **container-writable-layer state**. `SSH_KNOWN_HOSTS_FILE`
  overrides the path for the session pool, the standalone rsync transport,
  and `hlctrl-deploy setup-ssh` alike.
- **What happens on container replacement.** A restart preserves the writable
  layer, so pins survive. A `compose up` that recreates the container, or any
  image pull, does **not** — without a mount, every node silently re-TOFUs on
  the next connect. Both images therefore declare `VOLUME /root/.ssh`, but a
  `VOLUME` alone is a signpost, not a guarantee: an anonymous volume dies with
  `docker rm -v`, `compose down -v`, or a prune. **A durable deployment must
  bind-mount a host path (or a named volume) at `/root/.ssh`, or point
  `SSH_KNOWN_HOSTS_FILE` at a persistent path.**
- ControlMaster sockets live under `/tmp/homelab-ctrl-mux-<pid>`, not in
  `~/.ssh`, so that directory carries only `known_hosts` and the mounted key
  and is safe to mount wholesale.
- **Recovery.** When re-establishing a store, carry existing pins over rather
  than re-TOFUing, verifying each against an independent source (the host's
  own `/etc/ssh/ssh_host_ed25519_key.pub`, or a pin already held elsewhere).
  `ssh -o StrictHostKeyChecking=yes` from inside the container refuses to
  TOFU, so a successful connection proves the pin was already trusted.

---

## 7. Changelog subsystem

- Carried over from `homelab-admin`'s model: **file-per-entry**, YAML
  frontmatter (`date`, `summary`, optional `nodes`/`tags`/`issues`), optional
  body. No monolithic `CHANGELOG.md`.
- `changelog_add` validates and normalises the entry before writing (logic lives
  in `hlctrl-core`, shared by the CLI and the MCP), then **direct-pushes** it to
  the changelog branch (`HL_CHANGELOG_BRANCH`, default `master`) — append-only
  and git-tracked, so a bad entry is revertible rather than gate-reviewed. The
  changelog repo enforces correctness with a **server-side pre-receive hook**
  (markdown validation); a hook rejection surfaces to the caller as a schema
  error (distinguished from a retryable non-fast-forward).
- **Validation has two axes, handled differently on purpose** (`changelog::validate`
  and `changelog::mdfix`):
  - **Frontmatter schema** — date format, summary presence, node names against
    inventory. A **hard gate**: rejected, never repaired, because a wrong value
    cannot be inferred. This runs before any git operation, so an invalid entry
    never reaches the remote hook.
  - **Markdown body formatting** — **auto-fixed** rather than rejected, using
    `rumdl` as a library with the same rule set the data repo lints with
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
  reformat a body, never alter frontmatter. That guard is currently unreachable
  (MD072, the only rule that would reorder keys, is off by rumdl default) and is
  kept as insurance — enabling it would break byte-compatibility with
  `hl-changelog.sh`'s fixed `date, summary, nodes, tags, issues` key order across
  the entire corpus. The `rumdl` dependency is pinned to an exact version for the
  same reason: its fix behaviour defines the bytes we store.
- `ChangelogAddResult.rules_applied` reports which markdown rules changed the
  submitted body (omitted when none did), so a caller can tell that the stored
  entry differs from what it sent.
- **Landing is an out-of-tree direct push to `master`.** Entries are
  file-per-entry and purely additive, so concurrent writers never conflict on
  content. The commit is assembled from git objects and a scratch index and
  pushed straight to the branch; **the local checkout is never touched** — not
  HEAD, not `.git/index`, not a working-tree file. `data_root` is routinely a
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
- **User-visible consequence: a landed entry is on the remote, not in the local
  checkout.** It appears there when that clone next pulls — via the push-webhook
  (§3.1) on the MCP host, or a manual `git pull` for a CLI user. `changelog_list`
  and `changelog_show` read the working tree, so they will not report a
  just-added entry until then.
- Needs only **push access** to the changelog repo on the alpha MCP host — a
  git push credential (deploy key or push token), **not** a Gitea API token (the
  PR/auto-merge path was dropped).

---

## 8. Build phasing

1. **v1 (shipped)** — `hlctrl-core` + the read tools + `changelog_list`/`_show`
   (base-auth only). Immediately useful cross-repo.
2. **v2 (shipped)** — `hlctrl-compose` parallel compose engine + `hlctrl-tui`
   ratatui TUI + `hlctrl compose` CLI surface, plus the MCP write path:
   `homelab_compose` (bounded `operation` enum, `reason` auto-changelog on
   `up`), `homelab_compose_down`, and `homelab_changelog_add` — the write
   surface of §5.3, gated by `require_reason` and, for the two flagged tools,
   client-enforced approval (§6.2). SSH-first dispatch, two-level concurrency,
   dep-ordered scheduling, per-service deploy-lock, image-staleness checker
   (`homelab_check`).
3. **`hlctrl-deploy` (shipped)** — the CI deploy-on-push engine, absorbed from
   the legacy `homelab-deployer` project (§2, §3.3), built as its own image
   from `docker/deploy/Dockerfile`.

The MCP server and CLI deploy as the **alpha container** (§3) — image built
by CI to the Gitea registry, pulled by alpha's `compose.yaml`. `hlctrl-deploy`
ships as a separate CI-job image, invoked per deploy rather than run as a
standing service.

---

## 9. Decisions & rejected alternatives (log)

Scoped to `homelab-ctrl`. (Dev-host/transport decisions live in the `devbox` doc.)

| Decision | Chosen | Rejected (why) |
| --- | --- | --- |
| Code structure | `hlctrl-core` lib → `hlctrl-compose` engine → `hlctrl-tui` → `hlctrl-cli` binary; separate `hlctrl-mcp` and `hlctrl-deploy` binaries | one binary w/ `hlctrl mcp` subcommand (accidental server start); any binary shelling out to another (`rust→shell→rust`) |
| Compose engine home | dedicated `hlctrl-compose` crate (absorbed from the legacy `docker-compose-controller`) | in `hlctrl-core` (would bloat the core shared by MCP); separate standalone binary (friction + IPC overhead) |
| Compose dispatch | SSH-first: `docker compose --progress json -f <remote> <op>` over `SshRunner` | docker contexts + path-equivalence bind mounts (extra container config; reimplements what the deployer already does) |
| Compose concurrency | two-level semaphores (global + per-node), always acquired global-then-node | single global cap (starves small-node runs); per-node only (no global bound) |
| Compose dep ordering | forward graph for `up`/`restart`, reverse for `down`, no gating for `pull`/`rm`/`rmi` | no ordering (breaks start order); uniform direction (wrong for teardown) |
| Approval mechanism | client-enforced, via per-tool `_meta["anthropic/requiresUserInteraction"]` on `homelab_compose_down`, `homelab_secret_set`, `homelab_file_externalize_secret`, `homelab_file_set_secret` and `homelab_dataset_destroy` | server-enforced single-use TOTP (would close the reusable-code and offline-mint risks the flag cannot, but costs a per-call operator code; reserved for if an exec-shaped tool is introduced) |
| Read hardening | none (verbs fixed, no passthrough) | read-only socket proxy (blocks required write verbs) |
| MCP write surface | `homelab_compose` w/ bounded `operation` enum (`up`/`start`/`stop`/`restart`), `down` split into its own tool | one tool covering all five ops (Claude Code's permission rules match tool names only, so `down` and `restart` could not carry different approval treatments in one tool); per-verb tools for everything (bloat); generic docker/compose passthrough (unsafe) |
| `require_reason` policy | per-op, config-file-overridable, 4-level precedence (`policy.rs`) | a single hardcoded gate (under-gates `down`, over-gates `restart`) |
| Changelog coupling | optional `reason` on a write auto-logs it | separate mandatory `changelog_add` step (the cross-machine seam) |
| Secret resolution | server-resident 1Password service-account token, `op` CLI run as a subprocess | reverse-SSH tunnel to the operator's `secrets-agent` daemon (workstation dependency, protocol handshake, per-item cache) |
| Node connection | SSH-exec as the shared `deployer` user (no mounts, no contexts) | docker contexts + path-equivalence bind mounts |
| Host-key policy | accept-new (TOFU) by default, `SSH_STRICT_HOST_CHECKING=true` to harden; trust store path overridable via `SSH_KNOWN_HOSTS_FILE` (§6.6) | strict-by-default (every new node needs an out-of-band pin before first contact); `StrictHostKeyChecking=no` (accepts changed keys — no MITM protection at all) |
| Deployer integration | `hlctrl-deploy` (producer) / `hlctrl-mcp`+`hlctrl-cli` (consumer) of the in-place file; shared `deployer` user + canonical `<docker_root>/.deployer/locks/<project>.lock` mutex (§3.3) | duplicate deploy paths; competing source-of-truth |

---

## 10. Open questions

- Tool inventory drafted in [`TOOLS.md`](TOOLS.md); remaining per-tool choices
  tracked in its "Open choices" section.
- Transport specifics: SSE vs streamable HTTP; internal hostname; TLS wiring.

---

## 11. Retirement of `homelab-admin`

`homelab-admin` (shell `hl`, skills, `changes/`, `inventory/nodes.yaml`) is the
predecessor. Migration plan (TBD, own doc):

- **Inventory** (`nodes.yaml`) → consumed by `hlctrl-core` (move or read in place).
- **Changelog** (`changes/`) → owned by the `changelog_*` tools; history
  preserved.
- **Durable conventions** (TLS, ZFS, deploy patterns) → already belong in the
  **knowledge-base**; ensure captured there, not duplicated.
- **Skills** (n8n, pfsense, discovery, changelog) → re-expressed as MCP tools or
  retired.
- Decide cutover point and whether `homelab-admin` is archived or deleted.

<!-- verify-merge-a: inert doc comment for concurrent-PR verification test -->
