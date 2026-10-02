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
    (§Configuration) sets it for that operation. Four write tools,
    `homelab_compose_down`, `homelab_secret_set`,
    `homelab_file_externalize_secret` and `homelab_file_set_secret`, additionally carry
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
Of the file tools only `homelab_file_externalize_secret` and
`homelab_file_set_secret` carry the client-enforced approval flag, as do
`homelab_compose_down` and `homelab_secret_set` (see the Conventions
section above).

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
`homelab_file_write`, `homelab_file_externalize_secret`,
`homelab_file_set_secret`) rewrites an existing file in place, so its inode,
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
  by an edit; externalize it first. After each edit every protected node must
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
  `homelab_file_edit`, `homelab_file_set_secret` or
  `homelab_file_externalize_secret`.
- **Returns:** as `homelab_file_edit`, without `replacements`; `created` is
  `true` for a new file.

### `homelab_file_externalize_secret`

Move a masked value out of a redacted file into a new docker secret. Carries
`_meta["anthropic/requiresUserInteraction"]: true`.

- **Args:** `service`, `node?`, one of `path` / `target`, `key_path` (document
  path, e.g. `identity_providers.oidc.clients[3].client_secret` or
  `auths["ghcr.io"].auth`), `secret_name` (letters, digits, `.`, `_`, `-`),
  `read_sha256` (**required**), `reason?`.
- Requires a redacted file whose rule sets `reference` (else `invalid_input`),
  and a masked value at `key_path` (`not_found` / `invalid_input`).
- Writes the value to `secrets/<secret_name>` — created mode `0400`, owner and
  group of the secret directory; an existing secret of that name is refused
  (`invalid_input`) — **then** replaces the value in the file with the rule's
  `reference`, `{name}` substituted, through the same validate/snapshot/lock/
  write path as `homelab_file_edit`. If the config write fails, the error
  carries `secret_written` (the orphaned, unreferenced secret's path).
- **Returns:** as `homelab_file_edit` without `replacements` (masked `diff`),
  plus `secret: { name, path, attr_warnings, changelog }` and `reference` (the
  text written). `secret.attr_warnings` is the secret file's own, as above.
  The value is never returned, nor is its length.

### `homelab_file_set_secret`

Replace a masked value inside a redacted file with a value resolved from
1Password. Carries `_meta["anthropic/requiresUserInteraction"]: true`.

- **Args:** `service`, `node?`, one of `path` / `target`, `key_path`,
  `op_ref` (`op://vault/item/field`), `transform?` (`none` | `argon2id`),
  `read_sha256` (**required**), `reason?`.
- Only for rules with `inline_secrets: allow`; under `deny` it is `denied`
  (store the value with `homelab_secret_set` and reference it). The target
  must be a masked value. The value is written as a double-quoted string
  (valid YAML and JSON) and must still be masked afterwards, else `denied`.
- `secret_backend_unavailable` with no service-account token, as
  `homelab_secret_set`.
- **Returns:** as `homelab_file_edit` without `replacements`, with a masked
  `diff`.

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
- Never content, and deliberately **never a hash** — hashing a low-entropy
  secret is a guessing oracle. A service with no secret directory lists empty.

### `homelab_secret_set`

Write a docker secret **by reference**, so the plaintext never enters agent
context. Carries `_meta["anthropic/requiresUserInteraction"]: true` — see the
Conventions section and DESIGN.md §6.2.

- **Args:** `service`, `node?`, `name` (one file name — separators, traversal,
  a leading `-` and control characters are refused), `op_ref`
  (`op://vault/item/field`), `transform?` (`none` | `argon2id`), `owner?`,
  `group?` (in the forms given in the File tools section), `reason?`.
- The secret file is mode `0400`. A new one takes the secret directory's owner
  and group unless `owner`/`group` are given; an existing one keeps its own
  unless they are. An existing secret is replaced in place without being read.
- `transform: argon2id` stores an Argon2id PHC string
  (`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`, 16-byte random salt,
  32-byte output) instead of the value — for consumers that verify a digest,
  such as an Authelia OIDC client secret.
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
- **Returns:** `{ "node", "service", "name", "path", "size", "mtime",
  "attr_warnings", "changelog" }`. `mtime` is `null` when the secret could not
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
  compose's own failure (exit code and stderr) as `<cause>`. Any other
  `docker compose ps` failure, including a transport failure, reports as
  `ssh: <cause>` (e.g. `ssh: remote command failed on <node> (exit <n>):
  <stderr>`). A project that fails is absent from `checks`; the other projects
  are still checked.

### `homelab_dataset_list`

List ZFS datasets or btrfs subvolumes on one node. **Read-only** — issues only
`zpool list` / `zfs list` (ZFS) or `btrfs filesystem show` / `btrfs filesystem
usage` / `btrfs subvolume list` (btrfs); nothing is created, destroyed,
snapshotted, or mounted. Deliberately the first tool exercising the
`hlctrl-core` pool→node resolution path (`fs::resolve::resolve_node_for_pool`),
ahead of any destructive dataset tooling — like `homelab_check`, it carries no
approval flag and needs no `reason`.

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
        "granted": 18, "not_granted": 1, "skipped": 6, "failed": 0,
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

Infra mutation goes through two tools, both backed by `hlctrl-compose`'s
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
| `file.externalize_secret` | no |
| `file.set_secret` | no |
| `secret.set` | no |
| everything else (`file.read`, `file.list`, `secret.list`, unknown keys) | no |

- **`require_reason`** — when true the op must carry `reason` (→ auto-changelog),
  else `reason_required`. This is the only thing the policy engine governs;
  approval (whether a human is prompted before a write runs) is a separate,
  client-enforced mechanism on four specific tools and is not configurable
  through this file — see the Conventions section and DESIGN.md §6.2.
- **Every operation is gateable, reads included.** The table above is the
  default, not the boundary: a config file at `HOMELAB_MCP_POLICY_FILE` can
  set `require_reason` on any op, including `file.read`.
- **Per-project overrides.** Resolution walks
  `projects[<service>].ops[<op>]` → `projects[<service>].default` →
  `ops[<op>]` → global `default`, each field independently. A whole project can
  therefore be raised at once — which is how hlctrl-mcp's own project is set to
  require a reason on every edit, since a compose write plus `compose up`
  can mount any host path.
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
(0.1); this server supplies the configuration below and the static-token path.

`HOMELAB_MCP_OAUTH_*` environment variables, read once at startup. **Every one
also accepts a `_FILE` form** (`HOMELAB_MCP_OAUTH_ISSUER_FILE`, and so on)
naming a file to read the value from; setting both forms of one variable is a
startup error. Values are trimmed.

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
