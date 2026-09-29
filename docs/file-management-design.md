# File Management — Design

**Status:** Implemented. The file and secret tools, the path guard
integration, the secret backend, the approval policy, and the §5 step 6
pre-operation snapshot are built and tested. `homelab_secret_set` resolves
`op://` references itself, through a 1Password service-account token held by
the server — no workstation or client-side component is involved. Everything
below is decided unless marked **Open**.
**Builds on:** `operation-safety-architecture.md` (path guard, operation
catalogue, approval, reversibility), which lands with the
filesystem-backend-abstraction rework.
**Related:** [`mcp-oauth-design.md`](mcp-oauth-design.md),
[`decisions/homelab-ctrl-consolidation-plan.md`](decisions/homelab-ctrl-consolidation-plan.md).

MCP tools — the primary surface; CLI parity is optional — to list, read, and edit
files under each node's `docker_root`: compose files, `.env`, and config that
services expect to be managed by file edits (Traefik file provider, homepage).
Docker secrets are writable by reference and never readable.

---

## 1. Scope

In scope: any file under a node's `docker_root` that the path guard admits.

Out of scope:

- **Services deployed by `hlctrl-deploy` from git.** An on-node edit to one is
  overwritten by the next deploy. Nothing detects or guards this.
- Anything outside `docker_root`.

---

## 2. Confinement

- **Path guard.** Every path passes `PathGuard` (`operation-safety-architecture.md`
  §8) before a command is built: component-wise matching, `..` rejected, floor
  deny → config deny → allow-list → default deny, config narrows only.
- **Allow-list:** `<docker_root>/**` for each node, from inventory.
- **Config deny list:** operator-configured paths and globs under `docker_root`
  that tools must not touch. Narrows only.
- **Real-path check.** Before any read or write, the tool resolves the path on
  the node (`realpath -e`) and evaluates the guard against the resolved path. A
  target outside the allowed set is refused; a target inside it is operated on
  directly — editing through a symlink edits the file it points to. The window
  between resolution and use is accepted.
- **Size cap and binary rejection.** Reads and writes above the cap are refused;
  content containing NUL bytes or invalid UTF-8 is refused as binary.
- **Denial semantics** follow §8 of the safety architecture: a listing hides denied
  entries and reports how many were hidden; a read or write of a denied path is an
  error.

---

## 3. Secrets

### 3.1 Storage pattern

Docker secrets live at a fixed per-service path under `docker_root`, are declared
in compose under top-level `secrets:`, and reach the container at
`/run/secrets/<name>`, consumed through `*_FILE` variables. `.env` holds ordinary
configuration only.

### 3.2 Deny rules

Compiled into the guard's floor; they apply to every tool and every operation
except the secret tools' own entry points (`homelab_secret_list`,
`homelab_secret_set`):

- the per-service secrets path
- `/run/secrets/**`
- a filename floor for well-known secret material, initially `acme.json`,
  `*.key`, `*.pem`, `id_rsa*`, `id_ed25519*`, `.htpasswd`

Deriving additional deny paths from each compose file's top-level
`secrets: { <name>: { file: … } }` entries is a later addition.

### 3.3 Drift lint

A lint flags `.env` and config keys matching `PASSWORD|TOKEN|SECRET|KEY|_PW`, or
values with high entropy. It reports key names and file paths only, never values.

### 3.4 Rollout

`.env` is readable from the start — it is ordinary configuration, and gating
reads on a per-node lint result would document a control the tools do not
enforce. What the lint does is report *where* secrets still sit in `.env`, so
they can be moved to the storage pattern above; performing that migration is
operational work tracked outside this repository, not a precondition the
server checks. `homelab_secret_set` is the tool that migration uses.

---

## 4. Tools

Names use the current `homelab_` prefix and follow the project rename.

### `homelab_file_list`

List a service directory or a subdirectory of it.

- **Args:** `service` (string, required), `node` (string, optional —
  disambiguates), `path` (string, optional — relative to the service directory),
  `depth` (int, optional).
- **Returns:** `{ node, entries: [{ path, type, size, mtime, owner, group, mode }], hidden_count }`

### `homelab_file_read`

Read one file. Replaces `homelab_compose_read`.

- **Args:** `service` (required), `node` (optional), and exactly one of `path`
  (relative to the service directory) or `target` (keyword). With
  `target: "compose"`, an optional `select` carries over `homelab_compose_read`'s
  extraction modes (`service_block`, `network`, `volume`, `block`, `lines`).
- **Keywords:**
  - `compose` — the service's compose file, resolved from its containers'
    `com.docker.compose.project.config_files` label, so the file name
    (`compose.yaml`, `docker-compose.yml`, …) never matters. When no container
    exists, falls back to Docker Compose's own file-name lookup order in the
    service directory.
  - `env` — the `.env` beside the compose file.
- **Returns:** `{ node, path, content, sha256, size, owner, group, mode }` —
  `path` is the resolved real path.

### `homelab_file_edit`

Exact search/replace.

- **Args:** `service`, `node?`, `path` or `target`, `edits: [{ old, new }]`,
  `read_sha256` (required), `reason?`
- **Matching:** each `old` must occur exactly once in the current content. Zero
  matches or more than one is an error. There is no whitespace-tolerant or fuzzy
  fallback. Edits apply in order to an in-memory copy; all succeed or nothing is
  written.
- **Read check:** `read_sha256` is the hash returned by the caller's last read of
  the file. If the file's current hash differs, the edit is refused and the caller
  must re-read. An edit to a file the caller has not read is therefore not
  expressible.
- **Returns:** `{ node, path, diff, sha256 }` — a unified diff and the new hash.

### `homelab_file_write`

Create a file, or replace an existing file wholesale.

- **Args:** `service`, `node?`, `path`, `content`, `read_sha256` (required when
  the file exists, rejected when it does not), `owner?`, `group?`, `mode?`,
  `reason?`
- **New files:** owner and group default to those of the parent directory;
  explicit arguments override.
- **Returns:** `{ node, path, diff, sha256, owner, group, mode }`

### `homelab_file_attrs`

Change the owner, group, or mode of an existing file.

- **Args:** `service`, `node?`, `path`, `owner?`, `group?`, `mode?`, `reason?`

### `homelab_secret_list`

- **Args:** `service`, `node?`
- **Returns:** `{ node, secrets: [{ name, exists, size, mtime }] }` — no content
  and no hash; a hash of a low-entropy secret reveals it.

### `homelab_secret_set`

Write a Docker secret by reference. Carries
`_meta["anthropic/requiresUserInteraction"]: true` (§7).

- **Args:** `service`, `node?`, `name`, `op_ref` (`op://vault/item/field`),
  `reason?`
- The server resolves `op_ref` itself, through its own 1Password service
  account (§6), and writes the value to the secret path. The value never
  appears in responses, logs, errors, or changelog entries. There is no read
  counterpart.
- **Errors:** `secret_backend_unavailable` — no service-account token is
  configured, or `op` rejected it; `secret_backend_timeout` — the CLI did not
  answer within its timeout; `secret_backend_failed` — the CLI exited nonzero
  for any other reason (`op` does not distinguish a missing vault grant from a
  missing item in its exit status, so these are not split further).
- **Returns:** `{ node, path, size, mtime }`

---

## 5. Write mechanics

Every write tool runs these steps in order:

1. Resolve the target (discovery, then real path) and evaluate the guard.
2. Check `require_reason` for the operation and reject a missing `reason` before
   anything else runs; this is server-enforced (policy.rs). Approval for the
   operations that need it (§7) is enforced by the MCP client, not the server.
   `homelab_secret_set` additionally checks its 1Password backend is configured
   before touching a node.
3. Take the project's deploy lock, `<docker_root>/.deployer/locks/<project>.lock`.
4. Re-verify `read_sha256` against the file's current content.
5. Validate the new content: YAML, TOML, or JSON parse by extension; for a compose
   file, additionally `docker compose config -q` against the candidate; `.env`
   syntax.
6. Take a pre-edit snapshot of the service's dataset (`pre-` naming, §9.3 of the
   safety architecture), using the machinery shared with pre-operation compose
   snapshots (#70).
7. Write in place: truncate the existing file and rewrite it from SSH stdin
   through a fixed-shape `RemoteCmd`, elevated where file ownership requires.
   Writing in place keeps the inode, owner, group, mode, ACLs, and single-file
   bind mounts intact.
8. Record a changelog entry — path and diffstat, never secret content — when
   `reason` is supplied or policy requires one.

**Atomicity.** An in-place write is not atomic: an interrupted write can leave a
truncated file, and a file watcher such as Traefik's file provider can observe a
partial file. This is accepted — the files are small, most changes take effect
only after a compose operation, and the pre-edit snapshot is the recovery path.
If it proves to be a problem, the alternative is a staging workspace outside the
service datasets (for example in hlctrl-mcp's own dataset, so staged copies are
never snapshotted with the service): an `edit_start` copies the file there and
records its owner and mode, edits happen in the copy, and an `edit_apply` moves it
back atomically with the recorded attributes.

**Privileges.** Files under `docker_root` are owned by container UIDs and root;
reading and writing them as `deployer` needs elevation. The implementation adds
the required entries to `filesystem-privileges.md`.

---

## 6. Secret resolution — the 1Password service account

hlctrl-mcp resolves `op://` references itself. It holds a 1Password
**service-account** token, scoped to `read_items` on the `homelab` vault, and
runs the `op` CLI as a subprocess to read each reference. No workstation, no
tunnel, no operator session is involved.

### 6.1 Mechanism

- **The token** arrives as `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` or its `_FILE`
  form (a Docker secret), read through the existing `secret_from_env` helper.
  It is passed to the `op` child process with `Command::env` and never enters
  hlctrl-mcp's own process environment, so it cannot appear in
  `/proc/self/environ`, a crash dump, or a future environment-dump surface.
  `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` are cleared on the child, because
  when set the CLI prefers a Connect server over the service-account token.
- **argv, never a shell string.** The resolver execs `op read --no-newline --
  <op_ref>` directly with no `sh -c`; there is no shell to escape from, and the
  reference cannot be read as a flag because `--` ends option parsing.
- **`--no-newline`, and nothing is stripped.** `op read` appends a newline by
  default; with `--no-newline` the child's stdout is the value verbatim.
  Stripping a line ending on top of that would delete a byte the secret owns —
  every PEM key and certificate ends with a newline — so the flag and a strip
  are never combined. This is the project's first local subprocess, and the
  whitespace rule (`CLAUDE.md`) covers local subprocess output exactly as it
  covers SSH output: a secret's trailing byte is data, not framing.
- **Timeout:** 15 seconds by default (`HOMELAB_MCP_OP_TIMEOUT_SECS`). A service
  account never prompts a human, so there is nothing to wait on.

### 6.2 Error model

`op` communicates failure by exit status and stderr; stderr is classified,
never forwarded verbatim, because it can echo the reference back.

| Condition | Error |
|---|---|
| `op` binary absent, token unset or rejected | `secret_backend_unavailable` |
| Subprocess exceeded the timeout | `secret_backend_timeout` |
| `op` exited nonzero for any other reason | `secret_backend_failed` |
| Malformed `op://` reference | existing `OpRef::parse` error, unchanged |

`op` exits `1` for every failure, so a vault the service account was not
granted and an item or field that does not exist are not distinguished from
each other — both fall under `secret_backend_failed`.

---

## 7. Approval — client-enforced

Approval is enforced by the MCP client, not the server, through the per-tool
`_meta["anthropic/requiresUserInteraction"]` flag, set on exactly
`homelab_compose_down` and `homelab_secret_set`.

- **Claude Code v2.1.199+** prompts for a flagged tool on every call, in every
  permission mode including `bypassPermissions`, offers no "don't ask again",
  and honours no allow rule that would suppress it.
- **The server cannot detect or enforce this.** A different MCP client, a
  direct HTTP call carrying the bearer token, or a Claude Code older than
  v2.1.199 is not prompted at all and drives the flagged tools with no gate.
- **`require_reason` is unaffected and stays server-enforced.** `compose.up`
  and `compose.down` still require a `reason`, checked before anything else
  runs, independently of the client-side prompt.
- **The server originates no one-time codes.** It does not mint, fetch or
  verify them. Any future server-side code is resolver-only: the server
  resolves a code the operator supplies and never originates one.
- **Every other write tool is unflagged** — an ordinary permission prompt, or
  no prompt at all where the operator has allowlisted the tool.

---

## 8. Open decisions

- **`file_read` keywords** beyond `compose` and `env`.
- **Size cap** value, and the default **mode** for new files.
- **Secret storage layout** — the exact per-service path — and the **owner and
  mode of secret files**, which must be readable by the container's user through
  the bind mount.
- **Default `require_reason` table** for every tool.
- **Snapshot granularity** — one per edit, or one per approval window.
