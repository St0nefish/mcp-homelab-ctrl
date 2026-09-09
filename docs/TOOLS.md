# homelab-ctl — MCP tool inventory

**Status:** Draft · iterate before implementation
**Companion to:** [`DESIGN.md`](DESIGN.md) (esp. §5 tool surface, §6 auth)

The agent-facing tools exposed by the `hlctl-mcp` server. Each is a thin
entrypoint over an `hlctl-core` / `hlctl-compose` function; the same functions
back the `hlctl` CLI (see DESIGN.md §5.1 for the `hlctl compose` CLI surface).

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
  - `unreachable` vs `ssh`: these split on whether the remote command ever ran.
    A transport or timeout failure — the node was not reached, so nothing
    executed — is `unreachable` and always names the `node`. A command that ran
    and failed (non-zero exit, killed by a signal) is `ssh`, and its `message`
    carries the remote exit code and stderr. Treat `unreachable` as "check the
    host/network"; treat `ssh` as "the operation itself failed".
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

- `compose_path` is derived from the node's `docker_root` + service, so it's
  ready to hand to `homelab_compose`.

### `homelab_status`

Multi-node container listing (`docker ps` on each node over SSH as `deploy`).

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
**refuses sibling `.env` files** (secrets live there, by convention).

- **Args:** `service` (required — or explicit `path`), `node` (optional), and
  at most one target:
  - `service_block` (string) — the `services.<name>` block,
  - `network` / `volume` (string) — that block,
  - `block` (string) — a top-level key (`services`/`networks`/`volumes`/`x-*`),
  - `lines` (string, e.g. `40-60`) — a raw line range.
  With no target, returns the whole compose file.
- **Returns:** `{ "service": "...", "node": "...", "path": "...",
  "target": "service:daedalus", "content": "..." }`.

### `homelab_check`

Image-staleness check for a service. **Read-only** — starts, stops, and pulls
nothing; issues only `docker compose ps`, `docker inspect`, and (when
`registry` is set) `docker manifest inspect`.

Deliberately its own tool rather than a `homelab_compose` operation: that tool
sits behind the TOTP write-window, and a read has no business forcing an OTP
prompt just to *look* at whether an update is pending.

- **Args:** `service` (required), `node` (optional), `registry` (bool, default
  `false` — when true, also queries each non-pinned image's registry, costing
  one `docker manifest inspect` per unique image).
- **Returns:** `{ "checks": [ ... ], "errors": [ ... ] }`, one check per running
  container with `key`, `node`, `project`, `service`, `container_name`,
  `container_digest`, `local_digest`, `is_stale`, `registry_digest`,
  `update_available`, `registry_checked`.
- **`is_stale`** — the container is running an older image than the one now
  present locally; `docker compose up -d` would adopt it.
- **`update_available`** — the registry holds a newer image than the local one;
  `docker compose pull` would fetch it. Only meaningful when
  `registry_checked` is true.
- **Note:** unlike the write path this does **not** reject an ambiguous service
  name — checking every node a service runs on is a sensible read, and each
  result carries its own `node`/`key`. Always read `registry_checked` before
  trusting `update_available`: when it is `false` the registry was never
  consulted, which is not the same as "nothing newer".

---

## Changelog tools — tier: base (reads) / write (adds) — phase: v1

Reads (`_list`, `_show`) are base tier. `homelab_changelog_add` is a **git**
write rather than an infra mutation, but it still mutates a shared checkout and
pushes, so it is OTP-gated at `OtpClass::Fresh` — a new code on every call, no
window-riding. Entries are schema-enforced, append-only, git-tracked and
revertible.

> Earlier revisions of this document described the whole group as "base tier
> (no OTP)". That has not matched the implementation since `homelab_changelog_add`
> was gated; see the rationale comment in `crates/hlctl-mcp/src/main.rs`.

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

Validate, write, commit, and land an entry. (Also invoked internally by
`homelab_compose` when a `reason` is supplied — see below.)

- **Args:** `summary` (string, required), `nodes` (string[], optional — validated
  against inventory), `tags` (string[], optional), `issues` (int[], optional),
  `body` (string markdown, optional), `date` (string, optional — default today).
- **Behavior:** two validation axes run before anything is written, both in
  `hlctl-core`:
  1. **Frontmatter schema** (`date` format, `summary` present and single-line,
     every `node` known to inventory) is a **hard gate** — an invalid entry is
     rejected, never repaired. Values cannot be guessed safely.
  2. **Markdown body formatting** is **auto-fixed**, not rejected, using the
     same `rumdl` rule set the data repo lints with (standard flavor, `MD013`
     disabled). Fixing is idempotent and provably leaves frontmatter untouched;
     if a fix ever altered frontmatter, the write is refused rather than
     landed.

  On success it syncs to the remote tip, writes the normalised entry file
  (high-entropy filename suffix so concurrent writers never collide), commits,
  and **direct-pushes to the changelog branch** (`master`), rebasing-and-retrying
  on non-fast-forward (entries are additive, so concurrent adds always merge).
  See DESIGN.md §7.
- **Returns:**

  ```json
  { "file": "changes/2026-06-02-120000-build-devbox-a1b2c3.md",
    "landed": true, "via": "push", "rules_applied": ["MD009", "MD032"] }
  ```

  `rules_applied` lists the markdown rules that changed the submitted body, and
  is **omitted entirely** when nothing needed fixing. Read it: a non-empty list
  means the stored entry differs from what you sent.
- **Errors:** `schema` — covers an invalid frontmatter field, a body whose
  auto-fix fails to converge, and a **server-side pre-receive hook rejection**
  (distinct from a retryable non-fast-forward) — plus `unknown_node`,
  `write_locked` and `invalid_otp` from the write gate.

---

## Write tool — tier: write — phase: v2

All infra mutation goes through **one** tool with a bounded `operation` enum —
no per-container verbs, no passthrough. Backed by `hlctl-compose`'s SSH-first
dispatch engine (the same engine powering `hlctl compose`).

### `homelab_compose`

Run a compose operation against a service's stack via SSH
(`docker compose --progress json -f <compose_path> <op>` on the target node).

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
- **Lock-phase failures** are reported separately from compose-command failures,
  because they mean the operation never ran at all:
  - `locked` — the deploy mutex is held by another operation; `message` names
    the holder and how long it has been held.
  - `lock_acquire_failed` (+`message`) — acquisition failed for infrastructure
    reasons: the node was not reached, or the acquire command ran and failed.
    `message` carries the underlying error verbatim (transport error, or the
    remote command's exit code and stderr) rather than a guessed cause.
    Compose-command output remains redacted to the server log; this does not.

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
- ~~**Changelog landing:** PR+auto-merge vs direct-to-`master`~~ — **resolved:**
  direct-push to `master` (DESIGN.md §7).
- **Image provenance:** how `image_before/after` is determined for `up`
  (registry digest vs tag) so the diff is meaningful.

<!-- verify-merge-b: inert doc comment for concurrent-PR verification test -->
