# homelab-ctrl — MCP tool inventory

**Companion to:** [`DESIGN.md`](DESIGN.md) (esp. §5 tool surface, §6 auth)

The agent-facing tools exposed by the `hlctrl-mcp` server. Each is a thin
entrypoint over an `hlctrl-core` / `hlctrl-compose` function; the same functions
back the `hlctrl` CLI (see DESIGN.md §5.1 for the `hlctrl compose` CLI surface).

---

## Conventions

- **Naming:** tools are prefixed `homelab_` so they're unambiguous in an agent's
  tool set alongside other MCPs. (Open choice — see §"Open choices".)
- **Auth tiers** (see DESIGN.md §6):
  - **base** — every call requires the base server auth header. All read tools.
  - **write** — same base auth, plus `require_reason` where the policy table
    (§Configuration) sets it for that operation. Three write tools,
    `homelab_compose_down`, `homelab_secret_set` and
    `homelab_dataset_destroy`, additionally carry
    `_meta["anthropic/requiresUserInteraction"]: true`, which makes Claude
    Code prompt for approval on every call — see DESIGN.md §6.2 for exactly
    what that does and does not guarantee. No other tool carries this flag.
    `homelab_changelog_add` is write-tier too — it is a **git** write rather
    than an infra mutation, mutating a shared checkout and pushing — but
    carries no approval flag; its entries are append-only, git-tracked and
    revertible.
- **Return format:** structured JSON (MCP structured output). Shapes below are
  illustrative.
- **Target resolution:** `service` is resolved across nodes via the same logic
  as `homelab_which`, which returns one match per **container** — every
  container of a multi-service compose project, not just a representative one.
  `homelab_which` and `homelab_status` return *all* matches as-is. Every other
  tool that targets one service — the `homelab_file_*` and `homelab_secret_*`
  tools and the write tools `homelab_compose` / `homelab_compose_down` —
  resolves those matches down to one **location**: a `(node, compose_path)`
  pair, i.e. one compose project on one node. Every container belonging to
  the same project shares a location
  and collapses into a single target; the call errors `ambiguous` +
  `candidates` (each `{node, project, compose_path}`) only when the query
  matches **two or more distinct locations** — this can happen even when
  `node` is given, if that node alone still resolves to more than one project.
  `homelab_logs` targets a **container**, not a project, and resolves
  differently — see its own section. `homelab_check` is a deliberate exception
  to location collapsing (see its own section): it checks every location a
  match runs on instead of requiring disambiguation.
- **Error model:** failures return `{ "error": "<code>", "message": "...", ... }`.
  Codes emitted by the error mapper (`err_json`):
  - `not_found` — no match for the given service/query.
  - `ambiguous` (+`candidates`) — service matched multiple distinct locations
    (or, for `homelab_logs`, multiple containers with no single one named by
    the query); re-issue with `node`, or a more specific query.
  - `unreachable` (+`node`) — the node was never reached (transport/timeout).
    For a connection failure `message` carries the underlying ssh cause after
    the transport text (e.g. `failed to connect to the remote host: Could not
    resolve hostname charlie: Name or service not known`), so resolution,
    refusal, key rejection and connect timeout are distinguishable. The cause
    is ssh's own stderr, so it can name the resolved address, port and key
    path.
  - `reason_required` — the operation requires `reason` and none was given.
  - `schema` (+`field`) — changelog frontmatter/body validation failure (see
    `homelab_changelog_add`).
  - `unknown_node` (+`node`) — a node name isn't in the inventory (e.g. a
    changelog entry's `nodes` list).
  - `locked` — the deploy mutex is held by another operation
    (`homelab_compose` / `homelab_compose_down` only); `message` names the
    holder and how long it has been held.
  - `self_target` — the service resolves to the MCP server's own compose project
    (`homelab_compose` / `homelab_compose_down` only). Refused before any lock or
    SSH mutation; `message` names the supported path (a published release, or the
    `hlctrl` CLI from a workstation).
  - `git` — a git command outside the retryable changelog push path failed to
    spawn or exited non-zero.
  - `config` — malformed or incomplete node/compose configuration (e.g. a node
    missing `docker_root`, or a compose file that fails to parse) —
    surfaced by the file tools and the compose tools.
  - `ssh` — a remote command ran and failed (non-zero exit or killed by a
    signal); `message` carries the exit code and stderr. See the
    `unreachable` vs `ssh` split below. **Quirk:** an invalid `service`
    identifier (empty, >64 chars, leading `-`, or a character outside
    `[A-Za-z0-9._-]`) is rejected locally, before any SSH command runs, but
    also comes back as `ssh` (wrapping `SshError::Quote`) rather than
    `invalid_input` — despite nothing having executed remotely.
  - `denied` — the path guard refused the target: it is outside the node's
    `docker_root`, a secret path, or something the node's `fs_rules` block.
    `message` carries the guard's own reason. A mutation of a path no
    `fs_rules` entry allows is refused this way too — writes are default-deny.
  - `stale_read` (+`expected`, `actual`) — the `read_sha256` supplied with an
    edit or overwrite does not match the file's current content, or the file
    changed between that check and the write (re-checked under the deploy
    lock). `expected`/`actual` are the two content hashes (freshness tokens
    for a redacted file); for a file that appeared or disappeared in between
    they are `absent`/`present`, and for a path that now resolves elsewhere
    the two real paths. Re-read and re-issue; nothing was written.
  - `validation_failed` — candidate content failed its format check (YAML,
    TOML or JSON parse, `.env` syntax, or `docker compose config` for a
    compose file). The file is unchanged.
  - `secret_backend_unavailable` — the 1Password CLI (`op`) is not installed,
    the service-account token is unset, or `op` rejected it. Also returned
    up front, before any node is touched, when
    `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` is unconfigured.
  - `secret_backend_timeout` — the `op read` subprocess did not finish within
    `HOMELAB_MCP_OP_TIMEOUT_SECS` (default 15s).
  - `secret_backend_failed` — `op` exited non-zero for any reason other than
    the authentication failure classified as `secret_backend_unavailable`.
    `op` exits `1` for every failure and its stderr echoes the reference back,
    so stderr is never forwarded and no finer classification is attempted:
    "vault not granted" and "no such item" both land here, indistinguishably.
  - `io` — an underlying filesystem operation failed (e.g. reading the
    changelog directory).
  - `compose` — an internal `hlctrl-compose` dependency-graph or image-check
    error. Not currently reachable through this envelope from any MCP tool:
    `homelab_check`'s own per-target failures are returned as plain strings in
    its `errors[]` array instead (see `homelab_check`).
  - `unreadable` (+`node`, `user`, `path`) — a remote command ran and failed
    because the SSH user could not open `path` for reading (`open <path>:
    permission denied`). `message` names the user and file and carries the
    underlying command failure (exit code and stderr). Raised for
    `docker compose` project reads; fix the file's permissions on the node,
    retrying without that change fails the same way. Not currently reachable
    through this envelope from any MCP tool: `homelab_check` returns it as a
    plain string in `errors[]` (see `homelab_check`).
  - `fs` — an `hlctrl_core::fs` (ZFS/btrfs backend) error that isn't one of the
    more specific codes above: a parse failure on backend command output, a
    path-guard denial, or (for `homelab_dataset_list`) a live SSH/command
    failure on the one node it targeted, flattened to its display text in
    `message`. When the backend attached context to a failure ("Failed to
    create dataset tank/app"), `message` carries the context **and** the cause
    it was attached to, joined as `ZFS: <context>: <cause>`; when several items
    of one operation failed (snapshot cleanup, multi-dataset rollback),
    `message` is a summary line followed by one indented line per failed item,
    each naming what it concerned and why. Never a count without the detail.
  - `invalid_input` — input that was rejected before it could reach a shell
    command or git ref (e.g. a `homelab_changelog_show` `file` argument
    containing a path-traversal segment, or a malformed `op://` reference on
    `homelab_secret_set` — missing scheme, wrong segment count, `..`, a
    control byte, a glob character, or a query string, or an `owner`, `group`
    or `mode` outside the forms in the File tools section).
  - `gitea` — reserved for Gitea API failures; defined in the error type but
    not currently raised by any tool handler.
  - `unreachable` vs `ssh`: these split on whether the remote command ever ran.
    A transport or timeout failure — the node was not reached, so nothing
    executed — is `unreachable` and always names the `node`. A command that ran
    and failed (non-zero exit, killed by a signal) is `ssh`, and its `message`
    carries the remote exit code and stderr. Treat `unreachable` as "check the
    host/network"; treat `ssh` as "the operation itself failed". Whichever code
    a connection failure surfaces under, its `message` includes the underlying
    cause chain, not only the transport's outer text.
  - **The code follows the cause, not the wrapper.** A filesystem-layer failure
    that names the object it concerned still classifies on the transport error
    underneath it: a `zfs create` that never reached the node comes back as
    `unreachable` (with the dataset named in `message`), not as `fs`. An agent
    branching on `unreachable` to skip a down node therefore does not have to
    know which layer produced the failure, or parse `message` to find out.
- **No generic passthrough:** there is no "run arbitrary docker/compose" verb.
  Only the specific verbs/operations below; args are bounded values, never
  shell-spliced.

---

## Read tools — tier: base — phase: v1

### `homelab_which`

Locate a service across nodes.

- **Args:** `service` (string, required — name or substring), `node` (string,
  optional — restrict to one node).
- **Returns one match per container.** Querying a project name on a
  multi-service compose project returns every container in it:

  ```json
  {
    "query": "traefik",
    "matches": [
      {
        "project": "traefik", "service": "traefik", "node": "alpha",
        "container": "traefik", "state": "running",
        "status": "Up 3 days (healthy)",
        "image": "traefik:v3.1",
        "compose_path": "/fast/docker/data/traefik/compose.yaml",
        "ports": ["80/tcp", "443/tcp"]
      },
      {
        "project": "traefik", "service": "whoami", "node": "alpha",
        "container": "traefik-whoami-1", "state": "running",
        "status": "Up 3 days",
        "image": "traefik/whoami:latest",
        "compose_path": "/fast/docker/data/traefik/compose.yaml",
        "ports": []
      },
      {
        "project": "traefik", "service": "socket-proxy", "node": "alpha",
        "container": "traefik-socket-proxy-1", "state": "running",
        "status": "Up 3 days",
        "image": "tecnativa/docker-socket-proxy:latest",
        "compose_path": "/fast/docker/data/traefik/compose.yaml",
        "ports": []
      }
    ]
  }
  ```

- `project` is the `com.docker.compose.project` label — every container of a
  project carries the same value. `service` (the `com.docker.compose.service`
  label) distinguishes containers within that project. For a container not
  started by compose, which carries no project label, `project` falls back to
  the same value as `service`.
- `compose_path` is the container's own `com.docker.compose.project.config_files`
  label, so every container of a project reports the same path. Containers
  carrying no such label fall back to the node's `docker_root` + project. It's
  informational — the same path `homelab_file_read` and `homelab_compose`
  resolve internally from `service` (+`node`); there is no argument on either
  tool to pass a path back in directly (see Deferred / candidate tools).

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
      { "node": "delta", "reachable": false,
        "error": "connection failed (node delta.lan): failed to connect to the remote host: connect to host delta.lan port 22: Connection timed out" }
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
        "filesystem": "zfs",
        "roles": ["media", "ai-inference", "..."], "enabled": true,
        "fs_rules": {
          "allow_datasets": ["fast/docker/data"],
          "allow_paths": ["/fast/docker/data"],
          "block_datasets_count": 1,
          "block_paths_count": 0
        } }
    ]
  }
  ```

- **`fs_rules`:** the node's filesystem allow/block configuration, or `null`
  when the node declares none (it then runs under the unconfigured guard:
  reads broad, every mutating operation refused).

  The **allow** lists are returned as written. They describe the surface the
  node's operations may reach — the same surface `homelab_dataset_list` and
  `homelab_subvolume_list` enumerate — so they disclose nothing those tools
  withhold, and they are what an operator needs to see to explain a refusal.

  The **block** lists are returned as counts (`block_datasets_count`,
  `block_paths_count`), never as their entries. This is the same rule the
  enumeration tools follow: a denial reports a count, not identities. An
  operator who blocks a dataset to keep it out of `homelab_dataset_list` gets
  the same treatment here, so the two tools cannot contradict each other about
  the same policy. That *something* is blocked, and how much, is still
  reported; what is blocked is not.

### `homelab_logs`

Tail a service's container logs.

- **Args:** `service` (required), `node` (optional), `tail` (int, default 200,
  hard-capped), `since` (string, optional — e.g. `10m`, `2h`).
- **Returns:** `{ "service": "...", "node": "...", "lines": ["..."] }`.
- **Target resolution is per container, not per project** — logs belong to one
  container, so a multi-service project cannot collapse to a single target the
  way the location-based tools do (§Conventions). When the query matches
  several containers, the tool prefers the one whose service name equals the
  query: `homelab_logs` on `traefik` tails the `traefik` container in project
  `traefik`, not `whoami` or `socket-proxy`. If no single matched container's
  service name equals the query, the call errors `ambiguous` with
  `candidates` as `{node, service, container}` objects — name the exact
  service to disambiguate.
- **Note:** logs are runtime output and *can* contain secrets if an image logs
  them — an **accepted gap** (that's the image's sec-ops failure, not ours).
  `tail` is hard-capped to bound transcript size.

## File tools — tier: base (reads) / write (edits) — phase: v3

Guarded read and edit of files under a node's `docker_root`: compose files,
`.env`, and the config files services expect to be managed by file edits.
Confinement, the secret floor and the approval gate are described in
`file-management-design.md`; the guard itself in
`operation-safety-architecture.md` §8.

Whether an operation needs a `reason` is **configuration** (§Configuration).
None of the file tools carries the client-enforced approval flag; the write
tools that do are `homelab_compose_down`, `homelab_secret_set` and
`homelab_dataset_destroy` (see the Conventions section above).

**Owner, group and mode.** Wherever a tool takes them, they are checked before
anything touches a node, and anything else is `invalid_input`:

- `owner` / `group`: a name of 1–32 characters from `[A-Za-z0-9._-]`, not
  starting with `-` or `.` — no colon (give `owner` and `group` separately),
  whitespace or wildcard, and not a numeric id (digits alone): a write
  compares the requested value with the name the file reports.
- `mode`: three or four octal digits, at most `0777` (`644`, `0640`). Symbolic
  modes (`u+s`), flags (`-R`) and the setuid, setgid and sticky bits (`4755`)
  are refused.

**Writes keep attributes.** Every content write (`homelab_file_edit`,
`homelab_file_write`) rewrites an existing file in place, so its inode,
owner, group, mode and ACLs survive and a single-file bind mount into a
container keeps working. Under the project's deploy lock, before writing, the
file is checked again: same real path, still present (or still absent for a
create), same content as the edit was computed from — otherwise `stale_read`
and nothing is written. The content is read and compared byte for byte: a
final newline (`\n` or `\r\n`), several of them, or none are part of the
content, and an edit keeps them. After writing, an attribute that changed
although nobody asked is restored, and a requested one is set where it
differs. Ownership is restored by numeric uid/gid, so an owner or group the
node has no name for (`stat` reports it as `UNKNOWN`, e.g. a container's
`PUID` on a bind mount) is restored too; a requested owner or group is
compared by name and always applied over an `UNKNOWN` one. Those tools
return `created` (bool), `attrs` and `attr_warnings`:

- `attrs`: `{ "before": { "owner", "group", "mode" } | null, "after": { … } |
  null, "applied": ["owner" | "group" | "mode", …], "restored": [ … ] }` —
  `before` is `null` and `applied` lists every attribute set for a created
  file; `after` is `null` when the file could not be `stat`ed after the
  write.
- `attr_warnings`: `[{ "attrs": ["owner" | "group" | "mode", …], "error": {
  "error": "<code>", … } }]`, empty when the attributes are what they should
  be. Once the content is written the call has succeeded — the response
  carries the `diff`, `sha256` and `changelog` of the write — and an
  attribute step after it that fails is reported here, never as the call's
  error: the `stat` after the write (every attribute unverified), a mode
  `stat` reported that does not parse, a `chown` or `chmod` that
  failed, or the `stat` confirming them. `error` is the standard error object
  (`ssh`, `unreachable`, `fs`, …). An attribute listed here is not in
  `applied` or `restored`. Fix it with `homelab_file_attrs`; do not repeat the
  write, whose `read_sha256` no longer matches.

### `homelab_file_list`

List a service's directory under the node's `docker_root`.

- **Args:** `service` (required), `node` (optional), `path` (string, optional —
  relative to the service directory; defaults to it), `depth` (int, optional —
  defaults to 1, capped).
- **Returns:** `{ "node": "...", "path": "...", "entries": [{ "path": "...",
  "kind": "file", "size": 412, "mtime": 1757900000, "owner": "root",
  "group": "docker", "mode": "0644" }], "hidden_count": 0 }`.
- An entry matching an `fs_rules.redact` rule reports `"size": null` and
  `"redacted": true` (the real length would be a secret-length oracle); the file
  is served masked by `homelab_file_read`. `redacted` is omitted otherwise.
- Entries the guard or the secret floor denies are **hidden and counted**, never
  named: naming what was hidden leaks it. The floor includes every path with a
  `.zfs` or `.snapshots` component (snapshot directories), which every other
  file tool refuses too. A symlink entry carries `link_target`.

### `homelab_file_read`

Read one file under a service's directory.

- **Args:** `service` (required), `node` (optional), exactly one of `path`
  (relative to the service directory) or `target` (`compose` | `env`), plus the
  optional compose extractors `service_block` / `network` / `volume` / `block` /
  `lines`.
- `target: "compose"` resolves the compose file from the container's
  `com.docker.compose.project.config_files` label, so its actual name
  (`compose.yaml`, `docker-compose.yml`, …) never has to be known; with no
  container it falls back to Compose's own file-name search order.
  `target: "env"` is the `.env` beside it.
- **Returns:** `{ "node": "...", "path": "...", "content": "...",
  "sha256": "...", "size": 412, "owner": "root", "group": "docker",
  "mode": "0644" }`. `path` is the **resolved real path**.
- `sha256` always covers the **whole file**, including when an extractor
  narrowed `content` — it is what an edit is checked against, and an edit
  applies to the whole file.
- For a redacted YAML file, `block` returns the top-level key's text verbatim
  (its line through the line before the next top-level key), masked as a whole
  read is, rather than re-serialized, so bare `{{ secret … }}` templates
  survive.
- Refuses a file over the 1 MiB cap (before transferring it) and one containing
  NUL bytes, as `invalid_input`.
- **Redacted files.** A file matching a node's `fs_rules.redact` rule is
  served with every secret value replaced by `<redacted>` (a block scalar
  collapses to `key: <redacted>`); extractors run on the masked text.
  `sha256` is **not** the file's hash but an opaque freshness token (HMAC of
  the resolved real path and the real content under a per-process random
  key, so it is valid for that file only) and `size` is the masked
  size — the real hash or size would let a caller test guessed secrets. Present
  the token as `read_sha256` as usual; it is invalidated by a server restart
  (`stale_read`; read again). A redacted file that does not parse, or cannot
  be masked verifiably, is refused (`denied`) — never served raw. The
  `hlctrl file-read` / `compose-read` CLI commands serve redacted files the
  same way; there is no raw mode.

### `homelab_file_edit`

Edit an existing file — exact search/replace, or its whole content — keeping
its owner, group and mode.

- **Args:** `service`, `node?`, one of `path` / `target`, exactly one of
  `edits` (array of `{ old, new, replace_all? }`, applied in order) or
  `content` (the complete new file), `read_sha256` (**required**), `owner?`,
  `group?`, `mode?`, `reason?`. Neither or both of `edits`/`content` is
  `invalid_input`.
- Each `old` must occur **exactly once** at the point it is applied: zero
  matches and several matches are both errors (`invalid_input`), and there is
  no whitespace-tolerant or fuzzy fallback. With `replace_all: true` every
  occurrence is replaced, and only zero matches is an error. All edits succeed
  or nothing is written.
- `read_sha256` is the hash from your last read. A mismatch is `stale_read`
  (+`expected`, `actual`) and nothing is written — an edit to a file you have
  not read is not expressible. The file is checked again under the deploy
  lock just before the write (see **Writes keep attributes** above).
- The file keeps its owner, group and mode; `owner`, `group` and `mode` change
  them, applied only where the file differs.
- **Returns:** `{ "node", "path", "diff", "sha256", "size", "created",
  "attrs", "attr_warnings", "replacements", "snapshot", "changelog" }`.
  `replacements` is how many replacements `edits` made, `null` for `content`.
  `created` is always `false` here, and `attrs` and `attr_warnings` are
  described above. `snapshot` is the
  pre-operation snapshot id, or `null` when the node's backend supports none.
  `changelog` is `{"logged": true, "file": "..."}`, `{"logged": false,
  "error": "..."}`, or `{"logged": false, "reason": "no reason"}` when
  `reason` was omitted/blank — the same shape `homelab_compose` uses.
- **Redacted files.** `old` is matched against the **masked** text a read
  returned, never the real one, and the match is mapped back onto the file.
  Every masked value and every alias to one (`*a`, `<<: *a`) is protected:
  an `old` whose match overlaps or touches one is refused (`denied`, naming
  its document path) — so an entry holding an inline secret cannot be deleted
  by an edit. After each edit every protected node must
  still sit, verbatim, at its shifted offset under the same keys (sequence
  indices may shift), still masked, with the same anchor, tag and alias
  target; otherwise `denied` (paths only). The check is structural and never
  depends on a secret's value. Also refused: a `new` containing `<redacted>`
  (`invalid_input`); edits after which the file no longer parses; under
  `inline_secrets: deny`, any new masked value (add a `{{ secret "…" }}`
  reference instead); any new alias to a masked value or reference; a value
  holding a template that pulls external data (`{{` plus `secret`,
  `fileContent`, `env`, `mustEnv`, `expandenv`, `readFile`, `glob`, `walk`)
  at a path whose keys do not name a secret slot, unless that exact text was
  already at that path; such a template outside any value (a comment, a key)
  that was not already there; and any result containing the text
  `<redacted>` (all `denied`); `content` (`denied`) and `replace_all`
  (`invalid_input`). Only `{{ secret|fileContent "<path>" }}` and
  `{{ env|mustEnv "NAME" }}`, optionally piped through formatters (`mindent`,
  `msquote`, `mquote`, `squote`, `quote`, `trim`, `nindent`, `indent`), are
  shown as references; other templates are ordinary values for masking.
  `read_sha256` and the returned `sha256` are freshness tokens and `size` is
  masked, as for a read. `diff` is computed between the masked
  renderings (`null` if either cannot be masked), and a validation failure's
  details are withheld. Error messages carry document paths, never values.

### `homelab_file_write`

Write a file in full, creating it if needed.

- **Args:** `service`, `node?`, `path`, `content`, `read_sha256`
  (**required when the file exists, rejected when it does not**), `owner?`,
  `group?`, `mode?`, `reason?`.
- An existing file is rewritten **in place** and keeps its owner, group and
  mode unless `owner`/`group`/`mode` change them (see **Writes keep
  attributes** above). A new file is created mode `0600`, written, then given
  its parent directory's owner and group and mode `0644`, unless overridden.
- A redacted file (existing or not) is refused as `denied`: use
  `homelab_file_edit`.
- **Returns:** as `homelab_file_edit`, without `replacements`; `created` is
  `true` for a new file.

### `homelab_file_attrs`

Change owner, group or mode of an existing file. At least one must be given.

- **Args:** `service`, `node?`, `path`, `owner?`, `group?`, `mode?`,
  `reason?` — in the forms given at the top of this section (no setuid,
  setgid or sticky bit).
- **Returns:** `{ "node", "path", "owner", "group", "mode", "changelog" }`.

### `homelab_secret_list`

Names of a service's docker secrets.

- **Args:** `service`, `node?`.
- **Returns:** `{ "node", "service", "path", "secrets": [{ "name": "...",
  "exists": true, "size": 44, "mtime": 1757900000 }] }`.
- An env file (a name ending `.env`) also carries `keys`: the variable names
  it assigns, in file order, a repeated key once per assignment. Names only,
  never a value. When the keys cannot be listed (a read failure, a quoted
  value that never closes, a path outside the secret directory) the entry
  carries `keys_error` with the reason instead, and no `keys`; the reason
  never contains file content. Other secrets carry neither field.
- Never secret content, and deliberately **never a hash** — hashing a
  low-entropy secret is a guessing oracle. A service with no secret directory
  lists empty.

### `homelab_secret_set`

Write a docker secret **by reference**, so the plaintext never enters agent
context. Carries `_meta["anthropic/requiresUserInteraction"]: true` — see the
Conventions section and DESIGN.md §6.2.

- **Args:** `service`, `node?`, `name` (one file name — separators, traversal,
  a leading `-` and control characters are refused), `key?` (see below),
  `op_ref` (`op://vault/item/field`), `transform?` (`none` | `argon2id`),
  `owner?`, `group?` (in the forms given in the File tools section),
  `reason?`.
- The secret file is mode `0400`. A new one takes the secret directory's owner
  and group unless `owner`/`group` are given; an existing one keeps its own
  unless they are. An existing secret is replaced in place without being read.
- `transform: argon2id` stores an Argon2id PHC string
  (`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`, 16-byte random salt,
  32-byte output) instead of the value — for consumers that verify a digest,
  such as an Authelia OIDC client secret.
- **`key`** (an environment variable name, `[A-Za-z_][A-Za-z0-9_]*`) sets one
  key of an env file instead of replacing a whole secret file; `name` must
  then end `.env` (else `invalid_input`). Conversely, a `name` ending `.env`
  **requires** `key`: a call without it is refused as `invalid_input` (a
  `.env` secret file is changed one key at a time, never replaced whole),
  before any node is contacted and before the 1Password reference is
  resolved. A `name` not ending `.env` is a file-per-secret and takes no
  `key`. The key's line is replaced with
  `KEY='value'`, or the line is appended when the key is absent. Text after
  the old value on that line, such as a trailing `# comment`, is dropped;
  every other line, comment and blank line is left as it is. A missing file is
  created, mode `0600`, owned by the deploy user; an existing file keeps its
  owner, group and mode unless `owner`/`group` are given. The value is
  refused as `invalid_input` when it is empty or contains `'`, `\`, NUL, CR
  or LF (a single-quoted value holds every other byte literally, `$`
  included). The file is refused as `invalid_input`, to be edited on the node,
  when it has a quoted value that never closes, assigns any key more than once
  (the target included), sets the target with `KEY: value` syntax, the
  target's current value spans several lines, or it holds bytes that are not
  valid UTF-8 (a rewrite would corrupt them). If the file changes between the
  read and the write the call fails `stale_read`, and the content digests it
  carries read `withheld`: a digest of a secret file is a guessing oracle.
  The changelog subject is `<path> (key K)`.
- The server resolves `op_ref` itself, running the `op` CLI as a subprocess
  authenticated by its own 1Password **service-account** token
  (`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`), and writes the value straight to
  the node. The value never appears in the response, logs, errors, or the
  changelog; the changelog records only that a secret at a path was set.
- With no service-account token configured the call returns
  **`secret_backend_unavailable`** before touching any node. See the
  `secret_backend_*` error codes above for the rest of the failure modes;
  only the authentication failure is distinguished from a generic backend
  failure — "vault not granted" and "no such item" are not.
- **Returns:** `{ "node", "service", "name", "key"?, "path", "size", "mtime",
  "attr_warnings", "changelog" }`. `key` is present only when a key was set;
  `size` is then that of the whole file. `mtime` is `null` when the secret could not
  be `stat`ed after the write; `attr_warnings` is as for the file tools'
  writes (**Writes keep attributes**): the secret is written, and a failed
  `chown`/`chmod` or `stat` after it is reported there rather than as an
  error. There is no read counterpart.

## Read tools (continued) — tier: base — phase: v1

### `homelab_check`

Image-staleness check for a service. **Read-only** — starts, stops, and pulls
nothing; issues only `docker compose ps`, `docker inspect`, and (when
`registry` is set) `docker manifest inspect`.

Deliberately its own tool rather than a `homelab_compose` operation: that tool
is on the write surface, and a read has no business being gated as a write
just to *look* at whether an update is pending.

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
  name — checking every location a service runs on is a sensible read, and each
  result carries its own `node`/`key`. Always read `registry_checked` before
  trusting `update_available`: when it is `false` the registry was never
  consulted, which is not the same as "nothing newer".
- **File access:** every command runs as the SSH (deploy) user with no
  elevation, and `docker compose ps` opens the project's compose file, its
  `.env` (when present) and every `env_file` entry. The SSH user must be able
  to read all of them. An existing file it cannot read is never skipped —
  compose would interpolate empty values and report on a different project
  than the one deployed — so that project fails.
- **Errors:** each `errors[]` entry is one failed project, as a string. A
  project whose files the SSH user cannot read reports `unreadable: SSH user
  '<user>' cannot read <path> on <node>: <cause>`, naming the file and keeping
  compose's own failure (exit code and stderr) as `<cause>`. A project whose
  node was never reached (SSH connection failure or timeout on `docker compose
  ps`) reports as `unreachable: <node>: <cause>`. Any other `docker compose
  ps` failure reports as `ssh: <cause>` (e.g. `ssh: remote command failed on
  <node> (exit <n>): <stderr>`). A project that fails is absent from
  `checks`; the other projects are still checked. A connection failure or
  timeout on a later per-container `docker inspect` does not fail the
  project: that container is skipped and the rest are still returned.

### `homelab_dataset_list`

List ZFS datasets or btrfs subvolumes on one node. **Read-only** — issues only
`zpool list` / `zfs list` (ZFS) or `btrfs filesystem show` / `btrfs filesystem
usage` / `btrfs subvolume list` (btrfs); nothing is created, destroyed,
snapshotted, or mounted. It exercises the `hlctrl-core` pool→node resolution
path (`fs::resolve::resolve_node_for_pool`) — like `homelab_check`, it carries
no approval flag and needs no `reason`. The destructive dataset tool,
`homelab_dataset_destroy`, resolves its node with the related
`fs::resolve::resolve_pool_on_node`.

Internally this is a thin wrapper: it resolves the target node (directly from
`node`, or by looking up `pool`), then delegates the actual enumeration to the
same `fs::report::build_storage_report` builder `hlctrl storage` uses, and — if
`pool` was given — narrows the result down to that one pool.

- **Args:**
  - `node` (string, optional if `pool` resolves to exactly one node).
  - `pool` (string, optional if `node` is given) — a ZFS pool name. When
    `node` is omitted, `pool` is resolved to its hosting node first (this is
    the `resolve_node_for_pool` path: `ambiguous` if two or more enabled
    ZFS-backed nodes report a pool with this name, `not_found` if none do).
    When `node` **is** given, `pool` instead filters that node's own pool
    list down to the match (`not_found` if that specific node doesn't have
    it). `pool` is a lookup key, matched against pool names this call itself
    discovers via `zpool list` — never spliced into a command — and a
    wildcard (`*`, `?`, `[`) is rejected before any SSH call is made, never
    expanded.
  - `depth` (int, optional, default `1`) — `zfs list -d <depth>` recursion
    depth. Ignored on a btrfs-backed node, which has no depth-limited
    subvolume listing.
  - At least one of `node`/`pool` is required (`invalid_input` if both are
    omitted).
- **Backend dispatch:** the target node's backend is read from inventory
  (`filesystem: "zfs"|"btrfs"`, falling back to the legacy `zfs: true` boolean
  when `filesystem` is unset). `pool` has no meaning on a btrfs-backed node —
  btrfs has no pool concept — so supplying it together with a btrfs `node` is
  `invalid_input` rather than being silently ignored.
- **btrfs's mount limitation:** btrfs has no whole-node "list every
  mountpoint" primitive, so the only mount this tool knows about is the
  node's inventory `docker_root`. A btrfs node **without** a configured
  `docker_root` returns its device-level filesystem list only, with no
  `mount`/subvolume data — not an error, just an absent `mount` key.
- **Returns**, ZFS (`status: "zfs"`):

  ```json
  {
    "node": "charlie", "backend": "zfs", "status": "zfs",
    "pools": [
      { "name": "tank", "size": 4000787030016, "alloc": 1000196757504,
        "free": 3000590272512, "capacity": 25, "health": "ONLINE",
        "datasets": [
          { "name": "tank/docker", "used": 1073741824, "avail": 500000000,
            "mountpoint": "/tank/docker" }
        ],
        "hidden_datasets": 0 }
    ],
    "hidden_pools": 0
  }
  ```

  `pools` lists every pool on the node, unless `pool` was supplied — then it
  is narrowed to that single entry. `capacity`/`avail` are `null` (never `0`)
  when ZFS itself reports them as not applicable (`-`).

  `hidden_pools` (per node) and `hidden_datasets` (per pool) are the ZFS
  counterparts of btrfs's `hidden_subvolumes` below: a pool or dataset the
  node's `fs_rules` block is dropped from the rows and **counted** here, so a
  partial listing never reads as a complete one. They are always present and
  are `0` when nothing was withheld. They are counts and nothing more — the
  identities of hidden entries are deliberately not disclosed, which is the
  same policy `homelab_nodes` applies to `fs_rules.block_*` (returned as
  `block_datasets_count` / `block_paths_count`). `hidden_pools` describes the
  node's full pool listing and is **not** rewritten when `pool` narrows the
  result to one entry.
- **Returns**, btrfs (`status: "btrfs"`):

  ```json
  {
    "node": "desk", "backend": "btrfs", "status": "btrfs",
    "filesystems": [
      { "label": "mypool", "uuid": "1a2b3c4d-...", "total_devices": 1,
        "fs_bytes_used": 5368709120, "device_size_total": 10737418240 },
      { "label": null, "uuid": "deadbeef-...", "total_devices": 2,
        "fs_bytes_used": 5368709120, "device_size_total": null }
    ],
    "mount": {
      "mount": "/mnt/data", "device_size": 10737418240, "used": 5368709120,
      "free_estimated": 4294967296,
      "subvolumes": [
        { "id": 258, "path": "docker", "used": null, "avail": null }
      ],
      "hidden_subvolumes": 0
    }
  }
  ```

  `mount` is omitted entirely when the node has no `docker_root` configured.
  A subvolume's `used`/`avail` are **always** `null`, never `0` — btrfs cannot
  report per-subvolume space without qgroups, which this project never
  auto-enables.

  A filesystem's `total_devices` and `fs_bytes_used` are `null` (never `0`)
  when `btrfs filesystem show`'s `Total devices N FS bytes used M` line could
  not be read — a truncated or reformatted line yields "unknown", not a
  fabricated zero. The filesystem entry itself is still returned: dropping it
  would make a whole filesystem vanish from the listing, which is worse than
  reporting one unreadable field.

  `device_size_total` is the sum of every device's `size`, and is `null`
  (never `0`) whenever that sum is provably incomplete: a `devid` row printed
  in a shape the parser does not model is dropped, and a `Total devices N`
  that disagrees with the number of rows actually present means the output
  itself is short a device. A filesystem that genuinely reports no devices
  still returns `0`, because that zero was read rather than assumed.

  `hidden_subvolumes` counts the direct-child subvolumes the node's
  `fs_rules` hid from `subvolumes`, on the same count-not-identities policy as
  ZFS's `hidden_pools`/`hidden_datasets` above.
- **Errors:** `invalid_input` (missing `node`+`pool`, a wildcard in either, or
  `pool` on a btrfs node), `unknown_node` (`node` absent from inventory or
  disabled), `not_found` (a `pool`-only lookup matches no node, or a `pool`
  given alongside `node` doesn't exist on that node), `ambiguous`
  (+`candidates`, each `{"node": ..., "pool": ...}` — a `pool`-only lookup
  matches two or more nodes), plus `unreachable`/`fs` for a live SSH/command
  failure on the resolved node.

### `homelab_dataset_destroy_preflight`

Report everything that stands between a ZFS dataset and `zfs destroy -r`.
**Read-only** — it lists, reads `/proc`, and runs `zfs destroy -r -nv`, which
changes nothing. Carries no approval flag and needs no `reason`. Run it before
`homelab_dataset_destroy`; the destroy re-runs it.

- **Args:**
  - `dataset` (string, required) — e.g. `tank/app`; the pool is its first path
    component. A name that is empty, holds a wildcard (`*`, `?`, `[`) or is not
    a plain dataset name (a leading `/`, a `..` component, a component starting
    with `-`, a snapshot `@name`) is `invalid_input`, before any SSH call.
  - `node` (string, optional) — the inventory node hosting the dataset. When
    omitted, it is found from the pool: every enabled ZFS node is asked
    (`zpool list`) and each must answer — a node that cannot be asked fails the
    call with its own error (`unreachable`, the message naming the node, for one
    that could not be reached) rather than being skipped — and exactly one must
    host the pool (`not_found` for none, `ambiguous` for several). When given,
    it must be an enabled, ZFS-backed inventory node whose own `zpool list`
    shows the pool among those its `fs_rules` let the caller see (a pool they
    hide counts as absent); any such pool qualifies, not only the node's
    `docker_root` pool. Naming the node skips the search.
- **Returns:**

  ```json
  {
    "node": "charlie", "dataset": "bulk/backup/syncoid/app",
    "datasets": [
      { "name": "bulk/backup/syncoid/app", "kind": "filesystem",
        "mountpoint": "/bulk/backup/syncoid/app", "mounted": true,
        "sharenfs": "on", "origin": null }
    ],
    "snapshots": [
      { "name": "bulk/backup/syncoid/app@s1", "userrefs": 1, "clones": [] }
    ],
    "holds": [
      { "snapshot": "bulk/backup/syncoid/app@s1", "tag": "keep",
        "timestamp": "Tue Jun  2 10:00 2026" }
    ],
    "dry_run": { "ok": true,
                 "would_destroy": ["bulk/backup/syncoid/app@s1", "bulk/backup/syncoid/app"],
                 "would_reclaim": "4M", "error": null },
    "mounts": [
      { "source": "bulk/backup/syncoid/app",
        "mount_point": "/bulk/backup/syncoid/app", "dev": "0:217",
        "covered": false }
    ],
    "nfs": {
      "available": true,
      "holders": [
        { "client_id": 5, "clientid": "0xe013b96a71f21bdd",
          "name": "Linux NFSv4.2 bravo", "address": "10.0.0.5:812",
          "held":  [ { "stateid": "0x…", "kind": "deleg", "access": "r",
                       "superblock": "00:d9:80", "dev": "0:217",
                       "filename": "/.env" } ],
          "other": [ ] }
      ]
    },
    "holders": {
      "holders": [
        { "class": "container", "pid": 4242, "mnt_ns": 4026532600,
          "host_namespace": false,
          "container": { "name": "backup", "id": "…" },
          "independent_mount": true, "open_reference": false,
          "mount_points": ["/data"] }
      ],
      "containers_known": true
    },
    "blockers": [
      { "kind": "hold", "snapshot": "bulk/backup/syncoid/app@s1", "tag": "keep" },
      { "kind": "nfs_delegation_holder", "client_id": 5,
        "name": "Linux NFSv4.2 bravo", "address": "10.0.0.5:812",
        "held": 1, "other": 0 },
      { "kind": "container_holder", "container": "backup", "container_id": "…",
        "pid": 4242, "mnt_ns": 4026532600,
        "independent_mount": true, "open_reference": false }
    ]
  }
  ```

  `node` is the inventory node the call resolved to; every other key is the
  report.

  - `datasets` — the dataset first, then each descendant the guard lets this
    caller see. `kind` is `filesystem` or `volume`; `mountpoint` and `sharenfs`
    are as `zfs list` prints them (`-` for a volume); `origin` is the snapshot a
    clone was made from, else `null`.
  - `snapshots` — every snapshot in the hierarchy (those of descendants the
    guard hides are omitted), with `userrefs` (its number of user holds) and
    `clones` (the datasets cloned from it).
  - `holds` — one entry per user hold; `timestamp` is as `zfs holds` prints it.
  - `dry_run` — `ok` is whether `zfs destroy -r -nv` ran and exited 0;
    `would_destroy` is its `would destroy` rows in order; `would_reclaim` its
    `would reclaim` value, else `null`; `error` its stderr, or why it was not
    run. `ok` is `false` (with `error`) when the dry run failed or was not run
    because the guard would not allow the destroy.
  - `mounts` — ZFS mounts, in the host's mount namespace, of the dataset, its
    descendants, or snapshots of either; `dev` is decimal `major:minor`;
    `covered` is `true` when another mount, on the same mount point or on a
    directory above it, is stacked over this one, so that the path resolves to
    that other mount.
  - `nfs.available` is `false` when nfsd is not running on the node.
    `nfs.holders` lists each NFSv4 client with state on the mounts' devices:
    `client_id` is the id the tool takes (the nfsd `clients/<id>` directory);
    `clientid` is nfsd's own boot-unique `0x…` value from the client's `info`
    (`null` when `info` lacks it); `held` is its state there, `other`
    everything else it holds on the server
    (expiring the client drops both). A state is `stateid`, `kind`, `access`,
    `superblock` (as nfsd prints it: the device in hex `major:minor`, then the
    inode), `dev` (the same device, decimal `major:minor`) and `filename`; each
    but `stateid` is `null` when its row lacks it.
  - `holders.holders` lists each mount namespace other than the host's that
    mounts the hierarchy, and each host process holding a reference to it.
    `class` is `container`, `open_proc` or `ns_only`; `container` is
    `{ name, id }` for a container's namespace, else `null`; `host_namespace`
    marks the namespace `zfs unmount` acts on; `mount_points` are the dataset's
    mount points as that namespace sees them. `independent_mount` means the
    namespace has a mount of the dataset that does not look like a copy the
    host's unmount will remove (it has no `master:N` tag); `open_reference`
    means a process in it has its working directory, root or executable on the
    dataset. `containers_known` is `false` when Docker could not be queried, so
    no namespace could be attributed to a container. Open file descriptors and
    memory maps are not inspected.
  - A dataset name the guard hides appears nowhere in the report. A hidden
    member of the hierarchy is left out of `datasets` and `snapshots` and only
    counted, in a single `guard_denied` blocker; a mount, dry-run row or holder
    that would name one is left out; a snapshot's `clones` entry or a dataset's
    `origin` that names one reads `(hidden by the guard)`.
- **`blockers`** — everything the destroy would refuse over unless a
  remediation covers it. Each has a `kind`:

  | `kind` | Fields | Meaning |
  |---|---|---|
  | `guard_denied` | `dataset`, `count`, `reason` | The guard refuses to destroy `dataset` (`count` is 1). With no `dataset` key — omitted, not `null` — `count` descendants are hidden from this caller and only counted; `zfs destroy -r` would destroy them too. |
  | `pool_root` | `dataset` | The target is a pool's root dataset: `zfs destroy -r` would destroy everything under it and leave the root. A pool is destroyed with `zpool destroy`. |
  | `hold` | `snapshot`, `tag` | A user hold on a snapshot in the hierarchy. Cleared by `release_holds`. |
  | `clone` | `snapshot`, `clone` | A snapshot in the hierarchy has a clone outside it (`-R` is never emitted). `clone` reads `(hidden by the guard)` when the guard hides that dataset. |
  | `legacy_mount` | `dataset` | A mounted filesystem has `mountpoint=legacy`, which `zfs unmount` refuses. Unmount it with `umount(8)`. |
  | `host_mount` | `source`, `mount_point` | A ZFS mount of the hierarchy in the host's mount namespace that `zfs unmount` of the dataset would not remove: a second (bind) mount of a dataset, or a snapshot mounted by hand. ZFS's own `.zfs/snapshot` automounts are not counted. Unmount it with `umount(8)`. |
  | `container_holder` | `container`, `container_id`, `pid`, `mnt_ns`, `independent_mount`, `open_reference` | A running container holds the dataset. Stop it. |
  | `namespace_holder` | `class` (`open_proc` or `ns_only`), `pid`, `mnt_ns`, `host_namespace`, `independent_mount`, `open_reference` | A process, or a mount namespace that is not a container's, holds the dataset. |
  | `nfs_delegation_holder` | `client_id`, `name`, `address`, `held`, `other` | An NFSv4 client holds state on the dataset; `held` and `other` count its states on and off the dataset's devices. Cleared by `expire_nfs_clients`, or provisionally by `unshare_nfs` (see `homelab_dataset_destroy`). |
  | `mount_covered` | `dataset`, `mount_point` | A filesystem NFS clients hold state on is mounted, every one of its mounts has another mount stacked over it, so nfsd's `unlock_filesystem` (which takes a path) would act on the covering filesystem. Never cleared by a remediation: unmount what is stacked over it. |
  | `dry_run_failed` | `error` | `zfs destroy -r -nv` failed; `error` is its stderr. |

  `container_holder` and `namespace_holder` are reported only for a holder whose
  `independent_mount` or `open_reference` is true; the other entries of
  `holders.holders` are informational.

  The destroy call clears exactly two kinds: `hold` with `release_holds` and
  `nfs_delegation_holder` with `expire_nfs_clients` or, provisionally,
  `unshare_nfs` (the run unshares, releases nfsd's state on the filesystem and
  re-scans; a client still holding state that was not named in
  `expire_nfs_clients` then fails the call before anything is unmounted).
  Every other kind, `mount_covered` included, is cleared on the node, and the
  preflight run again.

  In the preflight, a destroy the path guard would refuse is a `guard_denied`
  blocker, not an error: the mutation of a dataset that no `fs_rules`
  `allow_datasets` entry covers is denied by default.
- **Errors:** `invalid_input` (a bad `dataset` or `node`, as above; a node that
  is disabled or not ZFS-backed), `unknown_node` (`node` is not in the
  inventory), `not_found` (the dataset does not exist, or no node — the named
  one, or any enabled ZFS node when none is named — has a visible pool of that
  name), `ambiguous` (+`candidates`, each `{"node": ..., "pool": ...}`: no
  `node` was given and several nodes host the pool), `denied` (the guard will
  not let the dataset be named: the node's `fs_rules` block it, or it is one of
  dockerd's own `docker/system` datasets), `unreachable` (+`node`: the named
  node, or one that had to be asked about the pool, could not be reached),
  `config`/`io` (the inventory cannot be loaded, or the `fs_rules` of a node
  that had to be consulted are malformed), and `fs` for a failed command or
  output that does not parse. A fault is classified exactly as
  `homelab_dataset_destroy` classifies it.
- **Verified on charlie** (Ubuntu 24.04, kernel 7.0.0-34-generic, NFSv4.2
  client; `filesystem-privileges.md` §5): the nfsd `states` row shapes
  (delegation and open rows, including rows with no superblock),
  `/proc/fs/nfsd/clients` being root-only, `unlock_filesystem` being present
  with an unprivileged `test -e`, and that the unlock releases a delegation
  only once the dataset is unshared. The node's sudo must grant `grep`,
  `stat` and `tee` besides `zfs` (the host mount table is read with an
  unprivileged `cat`), or the preflight fails closed with `fs`
  (`sudo: a password is required`).
- **Unverified against a live node** (the one list, shared with
  `filesystem-privileges.md` §5 and `operation-safety-architecture.md` §12):
  the `layout`/`lock` row shapes; the reading of a mount tagged `master:N` as
  following the host's unmount (only a container bind mount was verified);
  `grep`'s exit codes as the "nfsd not running" signal; that NFS state keeps a
  superblock busy for `zfs unmount`; the hex `superblock` versus decimal
  mountinfo device equivalence (the charlie preflight attributed a delegation to
  the right dataset, but no capture of the two spellings was kept);
  that an expiry drops all of a client's state; what `unlock_filesystem`
  releases on other kernels; expiry timing; that a holder the scan misses makes
  `zfs unmount` fail; how `mount_covered` behaves (false positives and
  negatives) on a real host mount table; whether the `tee` to `ctl` fails for a
  client whose lease has lapsed; and that OpenZFS's "not currently mounted"
  stderr is the single line the tolerance matches. A `states` row that
  mentions a superblock and does not parse fails the preflight (`fs`) rather
  than being skipped.
- **CLI:** `hlctrl dataset-destroy <dataset> --dry-run [--node <name>]` prints
  the same preflight (`-o json` emits this shape, `node` included, plus an
  `unresolved` array) and exits 1 only when blockers remain that the requested
  remediation flags do not cover; the remediation flags and the rest of the
  command are under `homelab_dataset_destroy`.

### `homelab_privileges`

Check whether each node grants the SSH user every command the tooling runs
under `sudo`. **Read-only** — for each registered elevated pattern (the table
in `filesystem-privileges.md` §2.6) in scope for the node's filesystem backend
it runs, as the SSH user,
`sudo -n -l <program> <fixed words> <one placeholder per value argument>`.
`sudo -l` with a command only reports whether the policy permits it and
executes nothing; `-n` makes it fail instead of prompting. A node's probes run
in one remote command. No approval flag, no `reason`.

The program is named bare, as the tooling's own `sudo` invocations name it, so
`resolved` shows the absolute path sudo will match at run time. Each
placeholder is shaped like the real values in its position (a snapshot is
`pool/hlctrl-probe@deploy-probe`, a path is absolute; table in
`filesystem-privileges.md` §2.7), so a rule that scopes only the operand's
shape, such as `zfs destroy *@deploy-*`, reports `granted`; a rule narrower
than the placeholder (a specific dataset, directory or flags) reports
`not_granted` even where the operands the tooling passes are permitted.

- **Args:** `node` (string, optional) — check only this node. A lookup key:
  it must name an **enabled** inventory node, and the probe goes to that
  entry's `ssh_host`. A wildcard (`*`, `?`, `[`) is rejected. Omitted, every
  enabled node is checked, concurrently.
- **Returns:**

  ```json
  {
    "user": "deployer",
    "nodes": [
      { "node": "charlie", "host": "charlie.lan", "backend": "zfs",
        "status": "checked",
        "granted": 22, "not_granted": 1, "skipped": 6, "failed": 0,
        "patterns": [
          { "id": "BTRFS_FILESYSTEM_SHOW", "command": "btrfs filesystem show --raw",
            "scope": "btrfs", "status": "skipped" },
          { "id": "CAT", "command": "cat", "scope": "any",
            "status": "not_granted", "stderr": "sudo: a password is required" },
          { "id": "ZFS_DESTROY", "command": "zfs destroy", "scope": "zfs",
            "status": "granted",
            "resolved": "/usr/sbin/zfs destroy pool/hlctrl-probe@deploy-probe" }
        ] },
      { "node": "delta", "host": "delta.lan", "backend": "btrfs",
        "status": "unreachable",
        "error": { "error": "unreachable", "node": "delta.lan",
                   "message": "connection refused" } }
    ]
  }
  ```

  `user` is the SSH user probed (`HL_SSH_USER`). Per node, `backend` is the
  inventory's filesystem backend (`zfs`, `btrfs`, or `null` for neither), and
  `status` is `checked`; `unreachable` when the node could not be reached
  (transport failure or timeout); or `error` when the probe command failed
  some other way. For `unreachable` and `error`, `error` carries the standard
  error envelope instead of `patterns`. Every registered pattern is listed, in
  id order, with its `scope` (`any`, `zfs`, `btrfs`) and a `status`:
  - `granted` — sudo exited 0; `resolved` is its output: the absolute path it
    matched and the probe's arguments.
  - `not_granted` — sudo exited 1: no rule permits the command, listing it
    would need a password, or the program is not installed on the node (sudo
    reports `<program>: command not found`). `stderr` is sudo's own message,
    possibly empty.
  - `skipped` — not probed: the pattern's scope is the other filesystem
    backend, or the node has neither and the scope is not `any`. The node
    runs no such command and needs no grant for it.
  - `failed` — the probe ran and failed otherwise (sudo not installed, exit
    127; another unexpected exit code): `error` is the standard envelope, code
    `ssh`. When the batched output holds no result for the pattern, `detail`
    says so instead.

  `granted` / `not_granted` / `skipped` / `failed` count the patterns in each
  state.
- **Errors:** `invalid_input` (empty or wildcard `node`), `unknown_node`
  (`node` absent from the inventory or disabled), `config`/`io` (the
  inventory cannot be loaded). A node-level or pattern-level failure is
  reported inside `nodes`, never as a top-level error.
- **CLI:** `hlctrl privileges --check [--node <name>]` runs the same probe
  (`-o json` emits this shape with each `error` as its message string) and
  exits 1 unless at least one node was checked and every pattern in scope is
  granted on every node checked; `skipped` patterns do not fail the check.

---

## Changelog tools — tier: base (reads) / write (adds) — phase: v1

Reads (`_list`, `_show`) are base tier. `homelab_changelog_add` is a **git**
write rather than an infra mutation — it pushes a commit to the changelog
remote without touching the local checkout — but carries no client-enforced
approval flag: entries are schema-enforced, append-only, git-tracked and
revertible, so a bad one is corrected rather than gated.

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

- **Args:** `file` (string, required — slug/stem or substring of the entry
  filename).
- **Returns:** `{ "content": "..." }` — the raw Markdown file content
  (YAML frontmatter and body together, unparsed).

### `homelab_changelog_add`

Validate an entry and land it on the changelog branch. The same underlying
`changelog_add` function is invoked directly — not through this tool, so no
separate approval or reason is needed — when `homelab_compose` or
`homelab_compose_down` runs with a `reason`, and when a file tool's `reason`
is supplied (see their sections above).

- **Args:** `summary` (string, required), `nodes` (string[], optional — validated
  against inventory), `tags` (string[], optional), `issues` (int[], optional),
  `body` (string markdown, optional), `date` (string, optional — default today).
- **Behavior:** two validation axes run before anything is written, both in
  `hlctrl-core`:
  1. **Frontmatter schema** (`date` format, `summary` present and single-line,
     every `node` known to inventory) is a **hard gate** — an invalid entry is
     rejected, never repaired. Values cannot be guessed safely.
  2. **Markdown body formatting** is **auto-fixed**, not rejected, using the
     same `rumdl` rule set the data repo lints with (standard flavor, `MD013`
     disabled). Fixing is idempotent and provably leaves frontmatter untouched;
     if a fix ever altered frontmatter, the write is refused rather than
     landed.

  On success it builds the commit **out of tree** — from git objects and a
  scratch index, against a freshly fetched `origin/<base>` — and
  **direct-pushes it to the changelog branch** (`cfg.changelog_branch`, default
  `master`, overridable via `HL_CHANGELOG_BRANCH`). The filename is derived
  from the remote tip's `changes/` listing plus a high-entropy suffix, so
  concurrent writers never collide. A non-fast-forward rejection rebuilds the
  commit against the new tip and retries (entries are additive, so concurrent
  adds always merge).

  **The local checkout is never modified** — not HEAD, not the index, not a
  working-tree file. A landed entry therefore lives on the remote and does not
  appear on disk until that clone next pulls, so a `homelab_changelog_list`
  immediately afterwards will not show it. See DESIGN.md §7.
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
  (distinct from a retryable non-fast-forward) — plus `unknown_node`.

---

## Write tools — tier: write — phase: v2

Compose mutation goes through two tools, both backed by `hlctrl-compose`'s
SSH-first dispatch engine (the same engine powering `hlctrl compose`) and
both fixed-shape: a bounded `operation` (or, for the down tool, a fixed verb)
— no per-container verbs, no passthrough. `down` is split into its own tool,
`homelab_compose_down`, so it alone can carry the client-enforced approval
flag — Claude Code's permission rules match tool names only, so `down` and
`restart` sharing one tool would have meant sharing one approval treatment.

### `homelab_compose`

Run a compose lifecycle operation against a service's stack via SSH
(`docker compose --progress json -f <compose_path> <op>` on the target node).

- **Args:**
  - `operation` (enum, required) — `up | start | stop | restart`. `hlctrl
    compose` exposes more ops (`pull`, `rebuild`, `rm`, `rmi`, `check`, and
    `down`) at the CLI, but none of those besides `down` are wired into any
    MCP tool; `down` has its own tool, below. `up` always runs `docker
    compose up -d` — there is no `pull` or `build` flag on this tool.
  - `service` (required), `node` (optional — required if ambiguous).
  - `reason` (string, optional unless `require_reason` is set for the op —
    `up` requires one by default) — when present, auto-writes a changelog
    entry (below).
- **Reason gate:** resolved through the policy engine (§Configuration) before
  the op ever runs; `reason_required` if missing and required.
- **Auto-changelog:** if `reason` is supplied and non-blank, after a
  *successful* op the tool calls the same `changelog_add` core function
  `homelab_changelog_add` uses with `summary: reason`, `nodes: [node]`,
  `tags: ["docker", <operation>]`, and no body. A changelog failure does
  **not** fail the op (it already happened) — it's reported in the `changelog`
  field of the result.
- **Returns** (on success — `result.success` true):

  ```json
  { "ok": true, "operation": "up", "service": "daedalus", "node": "alpha",
    "exit_code": 0, "stdout": "...",
    "containers_affected": 1, "duration_ms": 4213,
    "changelog": { "logged": true, "file": "changes/2026-06-02-....md" } }
  ```

  `changelog` is one of: `{"logged": true, "file": "..."}` on a successful
  auto-changelog write, `{"logged": false, "error": "..."}` if it failed, or
  `{"logged": false, "reason": "no reason"}` when `reason` was omitted/blank.
  There is no `pulled`, `built`, `image_before`, `image_after`, or changelog
  `url` field — none of these exist in the implementation.
- **Gate errors** (standard `{ "error": "<code>", ... }` envelope, before the
  op ever runs): `reason_required`.
- **Target-resolution errors** (same envelope, before the op runs):
  `not_found`, `ambiguous` (+`candidates`), `unknown_node`, `unreachable`
  (querying a node to locate the service failed), and — for a malformed
  `service` string — `ssh` (see the quirk noted in the Conventions error list
  above).
- **Self-target refusal** — `self_target`, same envelope, raised after discovery
  and before any lock is taken, when any discovered match is the project named
  by `HLCTRL_MCP_SELF_PROJECT` on `HLCTRL_MCP_SELF_NODE` (see *Self identity*).
  Applies to every `operation`, including `down` via `homelab_compose_down`.
- **Lock-phase failures** mean the operation never ran at all, and split by
  shape:
  - `locked` — the deploy mutex is held by another operation; goes through the
    standard error envelope: `{ "error": "locked", "message": "..." }`, where
    `message` names the holder and how long it has been held.
  - `lock_acquire_failed` — acquisition failed for infrastructure reasons (the
    node was not reached, or the acquire command ran and failed). This does
    **not** use the standard error envelope: it is a normal (`ok: false`)
    tool result carrying `operation`, `service`, `node`, `exit_code`,
    `duration_ms`, `error: "lock_acquire_failed"`, and `message` (the
    underlying error verbatim — transport error with the ssh cause behind it,
    or the remote command's exit code and stderr — rather than a guessed
    cause). Compose-command output
    remains redacted to the server log; this does not.
- **Compose-command failure** (the op ran but `docker compose` exited
  non-zero or was killed): also an `ok: false` tool result, not the standard
  error envelope: `{ "ok": false, "operation", "service", "node", "exit_code",
  "duration_ms", "error": "compose operation failed; check server logs for
  details" }`. That `error` value is a fixed human-readable message, not a
  stable code — `stdout`/`stderr` from the compose command are deliberately
  **not** returned to the client (they may contain internal hostnames, paths,
  or registry URLs); the real detail is logged server-side at `warn` level.

### `homelab_compose_down`

Run `docker compose down` against a service's stack via SSH, stopping and
removing its containers and networks. Shares its implementation with
`homelab_compose` (same target resolution, lock handling, auto-changelog, and
error shapes above) except for its fixed verb and its approval flag.

- **Args:** `service` (required), `node` (optional — required if ambiguous),
  `reason` (string, schema-optional but required by the default policy —
  `compose.down`'s `require_reason` defaults to `true`, same as `compose.up`).
- Carries `_meta["anthropic/requiresUserInteraction"]: true` — see the
  Conventions section and DESIGN.md §6.2. Claude Code prompts for it on every
  call, in every permission mode, and no allow rule suppresses that.
- **Returns, gate errors, target-resolution errors, lock-phase failures and
  compose-command failure:** identical in shape to `homelab_compose` above,
  with `"operation": "down"`.

### `homelab_dataset_destroy`

Destroy a ZFS dataset with its snapshots and descendants (`zfs destroy -r`).
**IRREVERSIBLE**, and no pre-operation snapshot is taken (it would be destroyed
with the dataset). Re-runs `homelab_dataset_destroy_preflight` and refuses
while any blocker is not covered by a remediation the call names. `-R` is never
emitted.

- **Args:**
  - `dataset` (string, required) and `node` (string, optional) — as for the
    preflight tool.
  - `release_holds` (array of `{ "snapshot": "pool/ds@snap", "tag": "…" }`,
    default empty) — user holds to release, exactly as the preflight's `holds`
    listed them; they are released just before the destroy, after the unmount.
    A hold the fresh preflight does not find refuses the call.
  - `unshare_nfs` (bool, default `false`) — `zfs unshare` every mounted
    filesystem of the hierarchy whose `sharenfs` is neither `off` nor `-`, as
    the first change, so an expired client cannot re-acquire state. The
    `sharenfs` property is not changed. On its own it clears NFS holder
    blockers provisionally: after the unshare the run releases nfsd's state on
    the filesystem (sequence step 5) and re-scans, and if a client not named in
    `expire_nfs_clients` still holds state the call fails with `fs` before
    anything is expired or unmounted, naming the client(s) to expire. Naming
    clients in `expire_nfs_clients` also unshares.
  - `expire_nfs_clients` (array of integers, default empty) — NFSv4 client ids
    from the preflight's `nfs.holders` to expire (by writing `expire` to the
    client's nfsd `ctl` file). Expiring drops **all** of a client's state on the
    server, not only the part on this dataset. Naming a client also unshares
    the hierarchy's exports first, exactly as `unshare_nfs` does. A named
    client is expired only if it still holds state on the dataset after the
    unlock (sequence step 5).
    An id the fresh preflight does not report as holding state on the dataset
    refuses the call; ids are re-read on every run. An id that the run's
    re-scan maps to a different `clientid`, name or address than the call's
    preflight showed refuses the call as stale, with nothing expired.

  Either NFS argument also turns on the unlock: when the preflight found NFS
  state, the mount point of each filesystem carrying it is written to nfsd's
  `/proc/fs/nfsd/unlock_filesystem`, which releases nfsd's state on that
  filesystem only — narrower than an expiry. There is no separate argument for
  it. Either argument starts the unshare and then the unlock, because while the
  dataset is still exported the write does not release a read delegation
  (verified on charlie). The unlock writes one mount point of each filesystem
  that no other mount covers; a filesystem all of whose mounts are covered is
  the `mount_covered` blocker.
  - `reason` (string, optional unless the `dataset.destroy` / `nfs.expire`
    policy requires it) — the changelog summary of a successful destroy (see
    **Auto-changelog**).
- Carries `_meta["anthropic/requiresUserInteraction"]: true` — see the
  Conventions section and DESIGN.md §6.2.
- **Policy:** `dataset.destroy` always; `nfs.expire` additionally when
  `expire_nfs_clients` is non-empty (§Configuration). `reason_required`
  before any SSH call.
- **Auto-changelog:** if `reason` is supplied and non-blank, after a
  *successful* destroy the tool calls the same `changelog_add` core function
  `homelab_changelog_add` uses with `summary: reason`, `nodes: [node]`,
  `tags: ["zfs", "dataset.destroy"]` and the dataset, in backticks, as the
  body. A failed destroy writes no entry. A changelog failure does **not** fail
  the destroy (it already happened) — it is reported in the `changelog` field of
  the result.
- **Guard:** the node's `fs_rules` must let the caller name the dataset and
  allow `Destroy` on it and on every descendant. Mutations are default-deny, so
  a node needs an `allow_datasets` entry covering the target; an entry admits the
  dataset it names and everything under it (e.g. `bulk/backup/syncoid` for a
  replica hierarchy). A dataset the guard will not let be named, or will not let
  be destroyed, fails the call `denied`: after the pool has been resolved (a
  read-only `zpool list`), before the preflight reads anything, and before
  anything is changed. A *descendant* the guard refuses or hides is a
  `guard_denied` blocker no remediation covers, so the call is refused with `fs`
  and that blocker.
- **Sequence** (the order of `steps`; the server logs the request, each step as
  it runs and the outcome at `info` level, a failure at `warn`):
  1. The guard is asked for `Destroy` on the dataset (`denied` if it refuses);
     no command is issued by this step. A pool's root dataset the guard allows is
     refused here (`invalid_input`): `zfs destroy -r <pool>` would destroy
     everything under the root and leave the root in place, and a pool is
     destroyed with `zpool destroy`.
  2. A fresh preflight. A requested hold or NFS client it did not find is
     refused as stale, and any blocker not covered by `release_holds` /
     `expire_nfs_clients` / `unshare_nfs` refuses the call, returning those
     blockers.
  3. Every command that changes anything is built, and every guard evaluation
     made, before the first of them runs. Each value in them is one the
     preflight enumerated, never the request's own: the request only selects
     among them.
  4. `unshare_nfs` or a non-empty `expire_nfs_clients`: `zfs unshare` each
     mounted NFS-shared filesystem
     (`unshared_nfs`). One an earlier unshare already withdrew is not an error
     and is not listed in `steps`; it is recognised only by `zfs` exiting 1
     with exactly the one line `cannot unshare '<dataset>': not currently
     shared`, and any other failure is an error carrying the real stderr.
  5. NFS state, when `unshare_nfs` or `expire_nfs_clients` was given and the
     preflight found any: write the mount point of each filesystem carrying
     state to `/proc/fs/nfsd/unlock_filesystem` (`unlocked_nfs`, one per
     filesystem) and always re-scan nfsd. A node whose nfsd has no such file
     skips the write (`nfs_unlock_unavailable`); any other failure of it aborts
     the run with nothing destroyed. A named client whose id now belongs to a
     different client refuses the run as stale. If any client still holding
     state was not named in `expire_nfs_clients`, the run stops with `fs`
     before anything is expired or unmounted; the message lists the clients,
     says whether the unlock was written or skipped, and names the client(s) to
     expire. Otherwise expire each named client that still holds state
     (`expired_nfs_client`; a client whose record is gone on a re-scan after a
     failed write counts as expired) and re-scan again. Refuse to go on if any
     client still holds state on the dataset.
  6. `zfs unmount` every mounted filesystem of the hierarchy, each by name,
     deepest mount point first, ties by dataset name (`unmounted`, one per
     command). One an earlier unmount already took down is not an error and is
     not listed in `steps`; it is recognised only by `zfs` exiting 1 with
     exactly the one line `cannot unmount '<dataset or mount point>': not
     currently mounted`. Any other failure aborts the run here with nothing
     destroyed.
  7. Re-read the host's mount table and the mount-namespace and container scan.
     Anything of the hierarchy still mounted, in the host namespace or another
     (ZFS's own `.zfs/snapshot` automounts aside), aborts the run here with
     nothing destroyed, and the survivors are returned as `blockers`.
  8. Release the named holds (`released_hold`).
  9. `zfs destroy -r` (`destroyed`).
  10. Verify the dataset is gone (`verified_gone`).
- **Not transactional.** The steps before the destroy are not undone when a
  later one fails: an unmounted hierarchy stays unmounted, a withdrawn share
  stays withdrawn (`zfs share <dataset>` restores it), a released hold stays
  released, and nfsd state released by the unlock or an expiry stays dropped. `completed_steps` on the
  error lists what was done.
- **Limits:**
  - A ZFS volume held open — a VM disk, an iSCSI LUN, swap, a filesystem mounted
    from `/dev/zdN` — is not detected: no ZFS mount and no process reference
    names it. `zfs destroy -r` destroys each dataset's snapshots before it tries
    the dataset, and carries on past a busy one, so an open volume costs the
    hierarchy's snapshots (and the datasets visited after it) before `zfs`
    reports it busy. Volumes are listed in the preflight's `datasets`
    (`kind: "volume"`); stop whatever uses them first.
  - Open file descriptors and memory maps are not inspected. A host process
    holding one is found by the unmount, after the requested remediations have
    run; the unmount then fails and nothing is destroyed (unverified against a
    live node, `filesystem-privileges.md` §5).
  - The hierarchy is not listed again between the fresh preflight and
    `zfs destroy -r`: anything created in that window (a dataset, a hold) is not
    seen by the run.
  - A dataset can stay busy with no visible holder (no process, mount, hold,
    clone, nfsd client state or export-cache entry; a kernel reference held by
    nfsd is suspected, unverified). The run then fails at `zfs destroy -r`,
    after the unmount, with snapshots possibly gone. Restart `nfs-server` or
    reboot the node and call again: a retry is safe, the fresh preflight
    proceeds from the current state.
  - An NFS client's mount of the share (e.g. on bravo) must be unmounted on the
    client first: a plain mount with no open state is invisible to the
    server-side scan.
  - Listing one client in `sharenfs` by both IP address and hostname produces
    duplicate-export warnings that make unsharing unreliable; use one.
  - A syncoid replica is not pruned with its source. Destroy it with a second
    call against the replica's node and pool (an `fs_rules` `allow_datasets`
    entry is needed there).
  - After destroying a dataset that had a `zfs-mount-generator` systemd mount
    unit, run `systemctl daemon-reload` on the node; the tool does not.
  - A dataset reported orphaned may still be bind-mounted by another compose
    project by absolute path. Compose files are not scanned; check before
    destroying.
- **Returns:**

  After the container in the preflight example's `holders` has been stopped, a
  call with `release_holds` for the `keep` hold, `unshare_nfs: true`,
  `expire_nfs_clients: [5]` and a `reason`, on a node where the unlock left
  client 5 holding state, returns:

  ```json
  { "node": "charlie", "dataset": "bulk/backup/syncoid/app",
    "steps": [
      { "step": "unshared_nfs", "dataset": "bulk/backup/syncoid/app", "sharenfs": "on" },
      { "step": "unlocked_nfs", "source": "bulk/backup/syncoid/app", "mount_point": "/bulk/backup/syncoid/app" },
      { "step": "expired_nfs_client", "client_id": 5 },
      { "step": "unmounted", "dataset": "bulk/backup/syncoid/app" },
      { "step": "released_hold", "snapshot": "bulk/backup/syncoid/app@s1", "tag": "keep" },
      { "step": "destroyed", "dataset": "bulk/backup/syncoid/app" },
      { "step": "verified_gone", "dataset": "bulk/backup/syncoid/app" }
    ],
    "destroyed": ["bulk/backup/syncoid/app@s1", "bulk/backup/syncoid/app"],
    "changelog": { "logged": true, "file": "changes/2026-06-02-....md" } }
  ```

  `node` is the inventory node. `steps` lists the steps that ran, in the order
  they ran: `unshared_nfs` (`dataset`; `sharenfs`, the property's value, which
  the unshare leaves unchanged), `unlocked_nfs` (`source`, the dataset or
  snapshot mounted there; `mount_point`, the path written to
  `unlock_filesystem`), `nfs_unlock_unavailable` (no fields: the node's nfsd has
  no `unlock_filesystem`, so the unlock was skipped), `expired_nfs_client`
  (`client_id`), `unmounted`
  (`dataset`: the `zfs unmount` of it), `released_hold` (`snapshot`, `tag`), `destroyed` (`dataset`) and
  `verified_gone` (`dataset`). `destroyed` is what the preflight's dry run said
  would be destroyed, not a post-hoc listing; a name the guard hides is not in
  it. `changelog` is the shape `homelab_compose` uses:
  `{"logged": true, "file": "..."}` on success,
  `{"logged": false, "error": "..."}` if the entry failed, or
  `{"logged": false, "reason": "no reason"}` when `reason` was omitted/blank.
- **Errors:** the standard envelope. Two extra keys can accompany it:
  - `completed_steps` — the `steps` objects above for the changes made before
    the failure; omitted when nothing changed.
  - `blockers` — in the preflight's shape; present on two failures only. A
    refusal over blockers carries the unresolved ones. An unmount step that
    succeeded but left part of the hierarchy mounted carries what is still
    mounted: `host_mount`, `container_holder` and `namespace_holder` entries for
    every namespace that still mounts the hierarchy, whether or not the
    preflight judged it blocking. A surviving mount of a dataset the guard hides
    reads `(hidden by the guard)` in both `source` and `mount_point`.

  | Code | When | Anything changed? |
  |---|---|---|
  | `reason_required` | the `dataset.destroy` policy, or `nfs.expire` when `expire_nfs_clients` is non-empty, requires a `reason` and none was given | no |
  | `invalid_input`, `unknown_node`, `not_found`, `ambiguous`, `unreachable`, `config`/`io` | the target cannot be resolved or read, as for the preflight tool (a missing dataset is `not_found`); `invalid_input` also for a pool's root dataset the guard would allow destroying | no |
  | `denied` | the guard will not let the dataset be named, or refuses `Destroy` on it | no |
  | `fs` | refused for unresolved blockers (`message` lists them, `blockers` carries them; a descendant the guard refuses or hides is one), or a requested hold or NFS client the fresh preflight did not find | no |
  | `fs` | a step before the destroy failed — an unshare, the check for `unlock_filesystem` or a write to it, an NFS client expiry, an nfsd re-scan after either, `zfs unmount`, the re-read of the host's mount table or of the mount namespaces that follows it, or a hold release — or an NFS client still holds state after the unlock (and, for named clients, the expiry): the message names who, whether the unlock was written or skipped, which clients were expired, and the clients to name in `expire_nfs_clients` | the steps already done are in `completed_steps`; **nothing was destroyed** |
  | `fs` | the unmount step succeeded but part of the hierarchy is still mounted | `completed_steps` lists the unmount; **nothing was destroyed**; `blockers` carries what is still mounted |
  | `fs` | `zfs destroy -r` failed after the pre-destroy checks passed | snapshots or descendants **may already be gone**; `message` says to check `zfs list -t all -r <dataset>` before retrying |
  | `fs` | the dataset is still listed after `zfs destroy -r` succeeded, or the check that it is gone could not be made | the destroy ran; check by hand |

  A connection or timeout cause underneath any of these still surfaces as
  `unreachable` (+`node`), with the full message and `completed_steps` kept.
- **CLI:**

  ```text
  hlctrl dataset-destroy <dataset> [--node <name>] [--dry-run] [--yes]
                         [--release-holds] [--unshare-nfs] [--expire-nfs]
  ```

  The command runs the same target resolution, preflight and destroy, and
  always prints the preflight first. `--dry-run` stops there and exits 1 when
  blockers remain that the requested remediation flags do not cover, so its
  exit status says whether the same flags without `--dry-run` would proceed.
  A dry run that reports blockers the flags do cover exits 0.
  Otherwise the dataset name must be retyped to confirm, unless `--yes` (`-y`);
  a stdin that is not a terminal is refused without `--yes`. Each remediation
  flag applies to everything the preflight lists of that kind
  (`--release-holds` every hold, `--expire-nfs` every client, `--unshare-nfs`
  every NFS-shared filesystem), and the destroy re-checks each against its
  fresh preflight.

  Step narration always goes to stderr. With the global `-o json` flag the
  preflight printed ahead of the confirmation does too, so stdout stays a single
  document: the preflight (with `node`, and `unresolved`: the blockers, in the shape of
  `blockers`, that the requested remediation flags leave) under `--dry-run`, otherwise the outcome
  (with `node`, and no `changelog`: the CLI writes no entry). A destroy that
  fails prints `{ "error": "<message>", "completed_steps": [...] }` — plus
  `blockers` for the two refusals that carry them — and exits 1; `error` is the
  message text, not a code. Failures before the destroy starts (target
  resolution, the preflight, a declined confirmation) are ordinary CLI errors in
  either format.

---

## Configuration

### Per-operation policy

Operations are keyed `<category>.<action>`. Defaults:

| operation | `require_reason` |
| --- | --- |
| `compose.up` | yes (structural → changelog-worthy) |
| `compose.down` | yes |
| `compose.restart` / `.start` / `.stop` | no |
| `changelog.add` | no |
| `file.edit` | no |
| `file.write` | no |
| `file.attrs` | no |
| `secret.set` | no |
| `dataset.destroy` | no |
| `nfs.expire` | no |
| everything else (`file.read`, `file.list`, `secret.list`, unknown keys) | no |

- **`require_reason`** — when true the op must carry `reason` (→ auto-changelog),
  else `reason_required`. This is the only thing the policy engine governs;
  approval (whether a human is prompted before a write runs) is a separate,
  client-enforced mechanism on three specific tools and is not configurable
  through this file — see the Conventions section and DESIGN.md §6.2.
- **Every operation is gateable, reads included**, except
  `homelab_dataset_destroy_preflight`, which is read-only and ungated. The
  table above is the default, not the boundary: a config file at
  `HOMELAB_MCP_POLICY_FILE` can set `require_reason` on any op, including
  `file.read`.
- **Per-project overrides.** Resolution walks
  `projects[<service>].ops[<op>]` → `projects[<service>].default` →
  `ops[<op>]` → global `default`, each field independently. A whole project can
  therefore be raised at once — which is how hlctrl-mcp's own project is set to
  require a reason on every edit, since a compose write plus `compose up`
  can mount any host path.
- `dataset.destroy` gates `homelab_dataset_destroy`; `nfs.expire` gates the
  same call when `expire_nfs_clients` is non-empty, so an operator can require
  a reason only for the more disruptive remediation. Both are evaluated before
  any SSH call. Neither has a project, so only the global `ops` overrides
  apply. A successful destroy with a non-blank `reason` writes a changelog
  entry, whether or not either key requires one. The preflight tool is ungated.
- `file.attrs` is gated like the other writes: changing a file's owner or mode
  is a mutation, and one that can make a service's config unreadable to the
  container that needs it.
- **Unknown keys are ignored, not parse errors** — `PolicyConfig` denies no
  unknown fields, so a policy file carrying keys this version does not read
  loads normally.

### Self identity

Environment variables read once at startup (`crates/hlctrl-mcp/src/main.rs`,
`main()`) that tell the server which compose project hosts it, so
`homelab_compose` / `homelab_compose_down` can refuse to act on it:

- **`HLCTRL_MCP_SELF_PROJECT`** — the compose project name (the
  `com.docker.compose.project` label) this server runs in, e.g. `mcp-hl-ctrl`.
- **`HLCTRL_MCP_SELF_NODE`** — the inventory name of the node it runs on.

Set both or neither; setting one alone aborts startup. Surrounding whitespace
is trimmed and a blank value counts as unset. With neither set the guard is off
and startup logs a warning. The match is on both project and node: the same
project name on another node is not refused.

### Secret backend

Environment variables read once at startup
(`crates/hlctrl-mcp/src/main.rs`, `main()`) that configure how
`homelab_secret_set` resolves `op://` references:

- **`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`** (or `_FILE`) — the 1Password
  service-account token the server passes to the `op` CLI subprocess. Unset
  means `homelab_secret_set` reports `secret_backend_unavailable` on every
  call; every other tool works normally.
- **`HOMELAB_MCP_OP_TIMEOUT_SECS`** (default `15`) — wall-clock bound on one
  `op read` subprocess; a slower response is `secret_backend_timeout`.

### OAuth

OAuth 2.1 resource-server support is the primary bearer mechanism; the static
bearer token (`HOMELAB_MCP_TOKEN`, DESIGN.md §6.1) is a transitional second
mechanism. A request is admitted if **either** a valid OAuth access token
**or** the static token validates. Token validation, JWKS handling, the RFC 9728
metadata and the `WWW-Authenticate` challenges are provided by the
[`oauth-resource-server`](https://crates.io/crates/oauth-resource-server) crate
(0.4); this server supplies the configuration below and the static-token path.

`HOMELAB_MCP_OAUTH_*` environment variables, read once at startup. **Every one
also accepts a `_FILE` form** (`HOMELAB_MCP_OAUTH_ISSUER_FILE`, and so on)
naming a file to read the value from; setting both forms of one variable is a
startup error. Values are trimmed. The file must be a regular file of at most
64 KiB (a directory, FIFO, device or larger file is a startup error); the same
rule applies to the `_FILE` form of `HOMELAB_MCP_TOKEN`,
`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` and `HL_DATA_WEBHOOK_SECRET`.

| variable | required | meaning |
| --- | --- | --- |
| `HOMELAB_MCP_OAUTH_ISSUER` | yes | Authorization server's issuer identifier. Compared byte-exactly against each token's `iss` claim — copy it from the AS's discovery document including any trailing slash (Authelia's issuer has none). |
| `HOMELAB_MCP_OAUTH_JWKS_URI` | no | Where to fetch the signing keys (JWKS). When unset, discovered from the issuer. |
| `HOMELAB_MCP_OAUTH_AUDIENCE` | yes (or `AUDIENCES`) | The value each token's `aud` claim must contain: whatever the identity provider actually stamps into `aud`. For the deployed Authelia client `mcp-hl-ctrl` that is the resource URL (`https://hl-ctrl.alpha.example.org/mcp`, the same value as `RESOURCE`), set through the client's `audience` list with `requested_audience_mode: implicit`. Providers that put the OAuth client ID in `aud` and ignore RFC 8707 resource indicators (e.g. Authentik, Keycloak) need `AUDIENCE` set to the client ID and a dedicated client per server, so one server's tokens are not valid at another. `aud` may be a string or an array; a match on any element is accepted. |
| `HOMELAB_MCP_OAUTH_RESOURCE` | yes | This resource server's canonical identifier, published verbatim as `resource` in the RFC 9728 metadata and used to derive the metadata URL advertised in `WWW-Authenticate`. |
| `HOMELAB_MCP_OAUTH_REQUIRED_SCOPE` | no | The scope every token must carry; gates every authenticated route (all routes except `/healthz`, `/webhook/gitea` and the RFC 9728 metadata). A valid token missing it is rejected (403, `insufficient_scope`). A required scope is always in force: when neither this nor `REQUIRED_SCOPES` is set the server uses `mcp:read`. Does **not** provide per-tool granularity, by decision (DESIGN.md §6.1). |
| `HOMELAB_MCP_OAUTH_SCOPES_SUPPORTED` | no | Whitespace-separated. Declarative only: advertised in the metadata document's `scopes_supported` and the 401 challenge. Defaults to the required scope. If set without the required scope the server still starts but logs a warning, and clients requesting exactly the advertised scopes get 403 `insufficient_scope`. |
| `HOMELAB_MCP_OAUTH_ENABLED` | no | `true` forces OAuth on, `false` forces it off; unset infers it (below). |
| `HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER` | no | Default `true`. `false` makes `HOMELAB_MCP_TOKEN` ignored: only OAuth access tokens are accepted. |

Further settings of the `oauth-resource-server` crate are read under the same
prefix with the crate's defaults: `REQUIRED_SCOPES`, `ALGORITHMS`,
`LEEWAY_SECS` (default 60, capped at 300), `SCOPE_CLAIMS`, `PRINCIPAL_CLAIMS`,
`REQUIRE_AT_JWT`, `ALLOW_UNSCOPED_TOKENS`, `ALLOW_INSECURE_HTTP`.

With Authelia, set `HOMELAB_MCP_OAUTH_REQUIRE_AT_JWT=true` (accept only
`at+jwt` access tokens). The Authelia client must set
`access_token_signed_response_alg: RS256` (otherwise its access tokens are
opaque and refused), grant the required scope (`mcp:read` by default) and
`offline_access` (refresh tokens). Authelia delivers scopes in the `scp` claim,
which the crate's default `SCOPE_CLAIMS` reads. Provider detail:
[`mcp-oauth-design.md`](mcp-oauth-design.md) §2.

`ISSUER`, `RESOURCE` and `JWKS_URI` must be `https` unless the host is loopback
or `HOMELAB_MCP_OAUTH_ALLOW_INSECURE_HTTP=true`.

- **Enablement is inferred.** OAuth is on when any of `ISSUER`, `JWKS_URI`,
  `AUDIENCE`, `AUDIENCES` or `RESOURCE` is set. `ISSUER`, `RESOURCE` and
  `AUDIENCE` or `AUDIENCES` are required. When on, anything missing or invalid stops
  the server at startup, with every problem reported at once; it never
  silently runs with OAuth off. With none set, OAuth is off and only the static
  token applies. `HOMELAB_MCP_OAUTH_ENABLED=false` forces it off; `=true`
  forces it on.
- **Restart required.** OAuth settings are read once at startup.
- **JWKS loads in the background.** The server starts even if the authorization
  server is unreachable; until the signing keys have loaded, OAuth tokens are
  refused (401). Keys are re-read hourly, and an unknown `kid` triggers at most
  one refetch per minute. Validation is offline against the cached keys.
- **Algorithms.** The default is the asymmetric set (RS256/384/512,
  PS256/384/512, ES256/384, EdDSA), narrowable via `ALGORITHMS`; HMAC and
  `none` are always refused.
- **Static token alongside OAuth.** `HOMELAB_MCP_TOKEN` (or `_FILE`) is still
  accepted, as `Authorization: Bearer <token>` or `X-Homelab-Token: <token>`,
  unless `HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false`.
- **RFC 9728 metadata** is served, outside the auth layer (no credential
  required), at `/.well-known/oauth-protected-resource` and at a second path
  derived from the path of `HOMELAB_MCP_OAUTH_RESOURCE`
  (`/.well-known/oauth-protected-resource/mcp` for a resource ending in
  `/mcp`). It is served only when OAuth is configured; otherwise both paths
  answer 404. `resource` and `authorization_servers` echo
  `HOMELAB_MCP_OAUTH_RESOURCE` and `HOMELAB_MCP_OAUTH_ISSUER`.
- **`WWW-Authenticate`.** With OAuth on, every 401 and 403 carries a challenge
  with `resource_metadata` and `scope` parameters. With OAuth off, a 401
  carries none. Refusal bodies are empty.

### Health

`GET /healthz` is served unauthenticated (see DESIGN.md §6.1) and always
returns HTTP 200 while the process is serving — it is a liveness probe, not a
readiness gate, so degraded configuration is reported in the body rather than
the status code. Any other method gets axum's 405. Body:

```json
{"status": "ok"|"degraded",
 "version": "X.Y.Z",           // env!("CARGO_PKG_VERSION")
 "sha": "abc1234"|null,        // HLCTRL_MCP_GIT_SHA
 "checks": {"data_repo": "ok"|"missing"|"not_a_git_repo"|"unreadable",
            "secret_backend": "configured"|"absent"}}
```

- **`sha`** is `HLCTRL_MCP_GIT_SHA`, read from the environment at startup. The
  image's runtime stage sets it from a build-arg (`dev.yaml` passes the 7-char
  short commit SHA); unset, empty, and the Dockerfile's `unknown` default all
  serialize as `null`.
- **`checks.data_repo`** is evaluated per request against `HL_DATA_REPO` — a
  filesystem stat only, no subprocess — as `missing` (not a directory),
  `not_a_git_repo` (no `.git`), `unreadable` (a stat failed for any reason
  other than absence, e.g. permission denied or a stale mount), or `ok`. The
  path itself and any error detail are never returned.
- **`checks.secret_backend`** is `configured` iff
  `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` (or `_FILE`) is set. `absent` is
  informational only — running without a secret backend is a legitimate
  configuration and does not affect `status`.
- **`status`** is `degraded` iff `data_repo != ok`.
- The image's Docker `HEALTHCHECK` probes this route at
  `http://127.0.0.1:8080/healthz`; a deployment that changes `MCP_BIND`'s port
  or address must override the healthcheck in its compose file.

---

## Deferred / candidate tools

None of the following exist in the implementation. They're kept separate from
the sections above so the shipped tool contract stays unambiguous.

- `homelab_inspect` — `docker inspect` (config/mounts/env). Deferred: env often
  holds secrets; would need field filtering before it's safe to surface.
- `homelab_conventions` — **not built**; durable conventions live in the
  **kb-search** MCP (DESIGN.md §4). Agents query that, not homelab-ctrl.
- Targeting a file by an **absolute** path (bypassing service discovery) — not
  implemented, and deliberately so. The file tools take `path` only as a
  location *relative to the service directory*, which is itself resolved
  through `service` (+`node`); the resolved path is then confined to the node's
  `docker_root` by the guard. `homelab_which` and `homelab_compose` take no
  path at all. Handing a tool an absolute path would move the confinement
  decision from the server to the caller.
- Rolling a file write **back** from its snapshot through a tool. The write
  tools take a pre-operation snapshot and return its id, but restoring one is
  still `zfs rollback` / `btrfs subvolume snapshot` by hand on the node —
  there is no `homelab_file_rollback`. Rollback is an irreversible operation
  in its own right (`operation-safety-architecture.md` §5) and would need the
  approval gate that §6 describes.
- Image provenance on `homelab_compose` (an `image_before`/`image_after` pair
  for `up`) — not implemented; the response has no such fields today (see its
  Returns section). Open question if it's ever built: registry digest vs. tag
  for the diff.

---

## Open choices

- **Tool prefix:** `homelab_*` vs bare names (MCP server already namespaces).

<!-- verify-merge-b: inert doc comment for concurrent-PR verification test -->
