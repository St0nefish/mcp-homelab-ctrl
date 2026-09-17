# File Management — Design

**Status:** Implemented. The file and secret tools, the path guard
integration, the resolver client, the approval policy, and the §5 step 6
pre-operation snapshot are built and tested. The client-side half — the
`secret expose` tunnel command in `secrets-agent`
([secrets-agent#12](https://git.example.org/stonefish/secrets-agent/issues/12)),
the `homelab` plugin in agent-toolkit, and the `resolver` account on the MCP
host — is separate work in other repositories, and until it exists
`homelab_secret_set` always answers `resolver_not_connected`. Everything below
is decided unless marked **Open**.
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
server checks. Once `homelab_secret_set` has a resolver to reach, the
migration can use it.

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
  `read_sha256` (required), `reason?`, `otp?`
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
  `reason?`, `otp?`
- **New files:** owner and group default to those of the parent directory;
  explicit arguments override.
- **Returns:** `{ node, path, diff, sha256, owner, group, mode }`

### `homelab_file_attrs`

Change the owner, group, or mode of an existing file.

- **Args:** `service`, `node?`, `path`, `owner?`, `group?`, `mode?`, `reason?`,
  `otp?`

### `homelab_secret_list`

- **Args:** `service`, `node?`
- **Returns:** `{ node, secrets: [{ name, exists, size, mtime }] }` — no content
  and no hash; a hash of a low-entropy secret reveals it.

### `homelab_secret_set`

Write a Docker secret by reference.

- **Args:** `service`, `node?`, `name`, `op_ref` (`op://vault/item/field`),
  `reason?`, `otp?`
- The server resolves `op_ref` through the resolver (§6) and writes the value to
  the secret path. The value never appears in responses, logs, errors, or
  changelog entries. There is no read counterpart.
- **Returns:** `{ node, path, size, mtime }`

---

## 5. Write mechanics

Every write tool runs these steps in order:

1. Resolve the target (discovery, then real path) and evaluate the guard.
2. Apply the approval gate configured for the operation (§7). A tool that needs
   the resolver checks it is connected before consuming an OTP.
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

## 6. Secret resolution — the resolver tunnel

Resolving `op://` references and fetching OTP codes both require the operator's
1Password session, which exists only on their workstation. hlctrl-mcp reaches it
through a reverse tunnel the client opens, into `secrets-agent` on that
workstation.

### 6.1 Flow

1. A tool that needs the resolver finds none connected and returns
   `resolver_not_connected` with `{ host, token, expires_at }`.
2. The agent runs the connect skill from the `homelab` Claude Code plugin, which
   runs `secret expose`: it starts the local `secrets-agent` helper if needed,
   then opens
   `ssh -N -R /run/hlctrl/resolvers/<token>.sock:<secrets-agentd socket> resolver@<mcp-host>`.
3. hlctrl-mcp dials the forwarded socket with the `secrets_agent` client library
   and sends the request. `secrets-agent` resolves it — prompting through
   1Password on a cache miss — and the value returns to hlctrl-mcp only.
4. The tunnel closes itself once idle.

### 6.2 Properties

- **One active resolver.** A new tunnel evicts the previous one. The system has a
  single operator who uses one machine at a time.
- **Target socket: the `secrets-agent` daemon.** Whether a request is served from
  cache or prompts is governed by `secrets-agent`'s per-field cache
  configuration. OTP fields are never cached.
- **What the server can request** is bounded by `secrets-agent`'s registry
  allowlist (vault or item), configured on the client.
- **Idle timeout by OpenSSH.** On the MCP host, a `Match User resolver` block
  sets `UnusedConnectionTimeout` (a connection with no open channels is closed;
  `-R` listeners are not channels, and each dial is a channel only for its
  duration), `ChannelTimeout` for hung requests, `AllowStreamLocalForwarding
  remote`, `AllowTcpForwarding no`, and `PermitTTY no`. The tunnel stays up while
  requests keep arriving and closes after the idle period. The client connects
  with `-N`; a session channel would hold the connection open.
- **Socket access.** `StreamLocalBindMask` and a shared group let the container
  user connect; the resolvers directory is bind-mounted into the container.
- **Errors:** `resolver_not_connected`, `resolver_unreachable` (socket present,
  dial failed), `resolver_denied` (allowlist refused the reference),
  `resolver_timeout` (the 1Password prompt was not approved in time).

---

## 7. Approval — OTP

The OTP keeps the operator in the loop for the operations they choose. It is not
a defence against a hostile agent.

- **Server-fetched codes.** When an operation requires an OTP, hlctrl-mcp fetches
  the current code from the operator's 1Password through the resolver
  (`op://…?attribute=otp`, reference configured server-side), the operator
  approves the 1Password prompt, and the server verifies the code against its
  seed. Nothing is copied or pasted. 1Password's CLI authorization persists for
  10 minutes of inactivity after an approval, so approvals inside that window may
  not prompt; the OTP's own lifetime bounds what one approval covers.
- **The `otp` argument remains** for supplying a code directly.
- **Everything is gateable.** Every operation, reads included, takes an
  `auth_policy` from configuration — `none`, `window`, or `fresh` — extending the
  per-operation table in `TOOLS.md` §Configuration from compose operations to
  every tool, with per-project overrides.
- **Per-project overrides.** Compose files are writable, and a compose write
  followed by `compose up` can mount any host path. hlctrl-mcp's own project is
  therefore configured to require `fresh` approval for every edit, which keeps its
  OTP seed out of reach of an unapproved change.

---

## 8. Open decisions

- **`file_read` keywords** beyond `compose` and `env`.
- **Size cap** value, and the default **mode** for new files.
- **Secret storage layout** — the exact per-service path — and the **owner and
  mode of secret files**, which must be readable by the container's user through
  the bind mount.
- **Default `auth_policy` table** for every tool.
- **Snapshot granularity** — one per edit, or one per approval window.
- **Resolver token.** With single-resolver eviction, whether the per-request
  token is still needed or a fixed socket name suffices.
