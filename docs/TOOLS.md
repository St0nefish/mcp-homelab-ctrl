# homelab-ctl — MCP tool inventory

**Status:** v1 implemented · containerization pending
**Companion to:** [`DESIGN.md`](DESIGN.md) (esp. §5 tool surface, §6 auth)

The agent-facing tools exposed by the `homelab-ctl-mcp` server. Each is a thin
entrypoint over an `hl-core` function; the same functions back the `hl` CLI.

---

## Conventions

- **Naming:** tools are prefixed `homelab_` so they're unambiguous in an agent's
  tool set alongside other MCPs. (Open choice — see §"Open choices".)
- **Auth tiers** (see DESIGN.md §6):
  - **base** — every call requires the base server auth header. All read tools
    and changelog writes.
  - **write** — additionally requires a single-use **OTP**, per the operation's
    `auth_policy` (§Configuration): `window`-class ops can ride an open sliding
    window; `fresh`-class ops require a new code every call. Infra mutation only.
- **Return format:** structured JSON (MCP structured output). Shapes below are
  illustrative.
- **Target resolution:** `service` is resolved across nodes via the same logic
  as `homelab_which`. Read tools return *all* matches; **write ops require an
  unambiguous target** — if a service matches on multiple nodes, the call errors
  with `ambiguous` + candidates and must be re-issued with `node`.
- **Error model:** failures return `{ "error": "<code>", "message": "...", ... }`.
  Notable codes: `not_found`, `ambiguous` (+`candidates`), `unreachable`
  (+`node`), `write_locked` (no OTP/window), `invalid_otp`, `reason_required`,
  `schema` (changelog validation).
- **No generic passthrough:** there is no "run arbitrary docker/compose" verb.
  Only the specific verbs/operations below; args are bounded values, never
  shell-spliced.

---

## Read tools — tier: base — phase: v1

### `homelab_which`

Locate a service across nodes.

- **Args:** `service` (string, required — name or substring), `node` (string,
  optional — restrict to one node).
- **Returns:**

  ```json
  {
    "query": "jellyfin",
    "matches": [
      {
        "service": "jellyfin", "node": "charlie",
        "container": "jellyfin", "state": "running",
        "status": "Up 3 days (healthy)",
        "image": "jellyfin/jellyfin:10.9.6",
        "compose_path": "/fast/docker/data/jellyfin/compose.yaml",
        "ports": ["8096/tcp"]
      }
    ]
  }
  ```

- `compose_path` is derived from the container's
  `com.docker.compose.project.config_files` Docker Compose label (authoritative),
  ready to hand to `homelab_compose`.

### `homelab_status`

Multi-node container listing (`docker ps` on each node over SSH as the per-node
`ssh_user`, overridable via `HL_SSH_USER`).

- **Args:** `node` (string, optional), `match` (string, optional — name
  filter), `all` (bool, default false — include stopped).
- **Returns:**

  ```json
  {
    "nodes": [
      { "node": "charlie", "reachable": true,
        "containers": [
          { "name": "jellyfin", "image": "...", "state": "running",
            "status": "Up 3 days", "ports": ["8096/tcp"] }
        ] },
      { "node": "delta", "reachable": false, "error": "ssh: timeout" }
    ]
  }
  ```

### `homelab_nodes`

Static inventory from `nodes.yaml`. No node access required (pure data).

- **Args:** `node` (string, optional), `enabled_only` (bool, default false).
- **Returns:**

  ```json
  {
    "nodes": [
      { "name": "charlie", "context": "charlie", "ssh_host": "charlie",
        "ssh_user": "stonefish", "ssh_aliases": [],
        "docker_root": "/fast/docker/data", "zfs": true,
        "roles": ["media", "ai-inference", "..."], "enabled": true }
    ]
  }
  ```

### `homelab_logs`

Tail a service's container logs.

- **Args:** `service` (required), `node` (optional), `tail` (int, default 200,
  hard-capped), `since` (string, optional — e.g. `10m`, `2h`).
- **Returns:** `{ "service": "...", "node": "...", "lines": ["..."] }`.
- **Note:** logs are runtime output and *can* contain secrets if an image logs
  them — an **accepted gap** (that's the image's sec-ops failure, not ours).
  `tail` is hard-capped to bound transcript size.

### `homelab_compose_read`

Read a compose file, optionally targeting part of it. **Compose YAML only** —
**refuses `.env` and `*.env` files** (secrets live there, by convention).
`compose_path` is derived from the container's
`com.docker.compose.project.config_files` label (authoritative).

- **Args:** `service` (required — or explicit `path`), `node` (optional), and
  at most one target:
  - `service_block` (string) — the `services.<name>` block,
  - `network` / `volume` (string) — that block,
  - `block` (string) — a top-level key (`services`/`networks`/`volumes`/`x-*`),
  - `lines` (string, e.g. `40-60`) — a raw line range.
  With no target, returns the whole compose file. All selectors (`network`,
  `volume`, `service_block`, `block`, `lines`) are supported.
- **Returns:** `{ "service": "...", "node": "...", "path": "...",
  "target": "service:daedalus", "content": "..." }`.

---

## Changelog tools — tier: base — phase: v1

Changelog writes are **git** writes, not infra mutations → base tier (no OTP).
Schema-enforced, append-only, git-tracked, revertible.

### `homelab_changelog_list`

- **Args:** `node`, `tag`, `issue`, `since` (date), `match` (text), `limit`
  (int) — all optional filters.
- **Returns:**

  ```json
  {
    "count": 2,
    "entries": [
      { "file": "changes/2026-05-30-foo.md", "date": "2026-05-30",
        "summary": "...", "nodes": ["alpha"], "tags": ["docker"],
        "issues": [124] }
    ]
  }
  ```

### `homelab_changelog_show`

- **Args:** `file` (string, required — or an entry id).
- **Returns:** the full entry incl. `body`.

### `homelab_changelog_add`

Validate and write an entry. (Also invoked internally by `homelab_compose` when
a `reason` is supplied — see below.)

- **Args:** `summary` (string, required), `nodes` (string[], optional — validated
  against inventory), `tags` (string[], optional), `issues` (int[], optional),
  `body` (string markdown, optional), `date` (string, optional — default today).
- **Behavior (v1 — write-only):** schema + node-name validation in `hl-core`;
  on success writes the entry file to disk. Does **not** commit or push — commits
  are the user's call. PR+auto-merge landing is deferred to v2+.
- **Returns:**

  ```json
  { "file": "changes/2026-06-02-153000-build-devbox.md",
    "landed": false, "via": "write-only" }
  ```

- **Errors:** `schema` (with field detail), `unknown_node`.
- **Future (v2+):** PR+auto-merge landing (branch → PR → auto-merge, respects
  branch protection) or direct-to-`master` with a scoped bot key — decided at
  that phase.

---

## Write tool — tier: write — phase: v2

All infra mutation goes through **one** tool with a bounded `operation` enum —
no per-container verbs, no passthrough.

### `homelab_compose`

Run a compose operation against a service's stack
(`ssh deployer@<node> 'docker compose -f <compose_path> <op>'`).

- **Args:**
  - `operation` (enum, required) — `up | down | start | stop | restart`.
  - `service` (required — or explicit `path`), `node` (optional — required if
    ambiguous).
  - `pull` (bool, default true on `up`) / `build` (bool, default false) — `up`
    flags; `up` with `pull`/`build` is the "deploy the latest version" path.
  - `otp` (string, optional) — see auth below.
  - `reason` (string, optional unless `require_reason` is set for the op) —
    when present, auto-writes a changelog entry (below).
- **Auth (per-operation `auth_policy`, §Configuration):**
  - **`window`-class op** — a valid `otp` opens/refreshes the sliding window;
    omit/empty `otp` rides an open window (`write_locked` if none).
  - **`fresh`-class op** (e.g. `down`) — requires a **new valid `otp` on every
    call**; an open window never satisfies it. A valid code here still refreshes
    the window for `window`-class ops.
  - non-empty invalid `otp` → `invalid_otp` (never silently downgraded).
- **Auto-changelog:** if `reason` is supplied, after a *successful* op the tool
  writes a changelog entry (`operation`, `service`, `node`, image before/after,
  `reason` as summary) via the `homelab_changelog_add` path. A changelog failure
  does **not** fail the op (it already happened) — it's reported in the result.
- **Returns:**

  ```json
  { "operation": "up", "service": "daedalus", "node": "alpha",
    "pulled": true, "built": false,
    "image_before": "git.example.org/.../daedalus:abc123",
    "image_after":  "git.example.org/.../daedalus:def456",
    "ok": true, "window_expires_at": "2026-06-02T11:35:00Z",
    "changelog": { "logged": true, "file": "changes/2026-06-02-....md",
                   "url": "https://git.example.org/.../pulls/146" } }
  ```

- **Errors:** `write_locked`, `invalid_otp`, `reason_required`, `ambiguous`
  (+`candidates`), `unreachable`.

---

## Configuration

Operator-set policy; all overridable.

### Per-operation policy

| operation | `auth_policy` | `require_reason` |
| --- | --- | --- |
| `up` | `window` | yes (structural → changelog-worthy) |
| `down` | **`fresh`** | yes |
| `restart` | `window` | no |
| `start` | `window` | no |
| `stop` | `window` | no |

- **`auth_policy`** — `window` (sliding-window eligible) or `fresh` (new OTP
  every call). Move any op between classes.
- **`require_reason`** — when true the op must carry `reason` (→ auto-changelog),
  else `reason_required`.

### Window timers (govern the `window` class)

- **`idle_ttl`** — sliding re-lock after this much write inactivity
  (default ~5 min).
- **`absolute_cap`** — hard expiry this long after the opening OTP regardless of
  activity (default ~30 min). Whichever fires first re-locks.
- **Scope:** per MCP connection/session.

---

## Deferred / candidate tools

- `homelab_inspect` — `docker inspect` (config/mounts/env). Deferred: env often
  holds secrets; would need field filtering before it's safe to surface.
- `homelab_conventions` — **not built**; durable conventions live in the
  **kb-search** MCP (DESIGN.md §4). Agents query that, not homelab-ctl.
- Compose **editing** — out of MCP scope. Edits happen on the filesystem where
  path-equivalence exists (devbox/workstations); `homelab_compose_read` is
  inspection only.

---

## Open choices

- **Tool prefix:** `homelab_*` vs bare names (MCP server already namespaces).
- ~~**Changelog landing:** PR+auto-merge vs direct-to-`master`~~ — **resolved
  for v1:** write-only (no commit/push); PR+auto-merge or direct-push deferred
  to v2+ (DESIGN.md §7, §9).
- **Image provenance:** how `image_before/after` is determined for `up`
  (registry digest vs tag) so the diff is meaningful.
