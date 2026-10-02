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
Docker secrets are writable by reference and never readable. Config files that
mix settings with inline secrets are served **masked** instead of denied (§3.5).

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
  that tools must not touch. Narrows only. Deny entries may glob inside a
  component (`/**/*.env`, `/**/.env.*`, `/**/*.sqlite*`), still matched one
  component at a time; allow entries match whole components only.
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
- **Redaction is not a guard verdict.** A node's `fs_rules.redact` entries change
  what a *permitted* read returns; they never permit anything the guard or the
  §3.2 floor denies (§3.5).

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
- any path with a `.zfs` or `.snapshots` component (ZFS snapshot directory,
  btrfs/snapper snapshots), matched case-insensitively. A file reached through
  a snapshot is a past copy of a live file under a different path, so every
  per-path rule written for the live file — a block, a redaction — would miss
  it. This one also applies in the secret tools' own entry points, and a
  listing hides such entries.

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

### 3.5 Redacted files

Some services keep settings and credentials in one file that cannot be split
(Authelia's `configuration.yml`, Seerr's `settings.json`, a Docker
`config.json`). Denying the file hides the settings the agent needs; serving it
raw puts the secrets in the transcript. A file matched by a node's
`fs_rules.redact` rule is instead **served masked**: every secret value is
replaced by `<redacted>`, and everything else is byte-identical.
Design record: [`decisions/redacted-files-masked-read-edit.md`](decisions/redacted-files-masked-read-edit.md).

**Precedence.** Redaction sits behind the path guard and the §3.2 floor
(`read_denied`): a redact rule on a path under `secrets/` or matching the
filename floor is inert, because `check_path` refuses the path before any
redaction is computed. A rule can only narrow what a permitted read shows.

**Config.** `redact` is a list under a node's `fs_rules:` in `nodes.yaml`. Each
entry (`deny_unknown_fields`, like the rest of `fs_rules`):

| Field | Meaning |
|---|---|
| `path` | Path pattern, same syntax as `allow_paths` (wildcards match whole components only; an in-component `*` is a parse error), matched against the file **exactly** — no implicit subtree; a directory of files needs `**`. ASCII case-insensitive. First matching entry wins. |
| `mask_keys` | Key globs to mask, additive to the built-in key test; matched against the leaf key and every ancestor key. |
| `mask_paths` | Dotted-path globs to mask, e.g. `radarr[*].apiKey`. |
| `unmask_keys` | Key globs whose built-in key-test match is ignored, as leaf or ancestor. Never lifts the value test, `mask_keys` or `mask_paths`. |
| `unmask_paths` | Dotted-path globs (syntax as `mask_paths`) naming **subtrees** the built-in key test skips: a node at or under a match is not masked for its keys, e.g. `authentication_backend.file.password` for Authelia's hashing parameters. Never lifts the value test, `mask_keys` or `mask_paths`. |
| `inline_secrets` | `allow` (default) or `deny` — whether the file may hold inline secret values (below). |
| `reference` | Template for the text that replaces an externalized secret; must contain `{name}` exactly once, e.g. `{{ secret "/run/secrets/{name}" }}`. Required by `homelab_file_externalize_secret`. |

A malformed glob, a `reference` without exactly one `{name}`, or a `reference`
that is not itself of the reference form below fails the inventory load. Key and path matching is ASCII case-insensitive, so a case
variant cannot evade a configured key.

**Formats.** `.yml`, `.yaml` and `.json`, chosen by extension. Anything else
(`.toml`, no extension) is refused as `denied`, as is a file that does not
parse, holds more than one YAML document, has duplicate keys, a complex or
alias mapping key, or uses a construct the scanner cannot place exactly. A
redacted file is masked or refused, never served raw. Masking works on value
nodes with exact source spans (saphyr's YAML parser, for JSON too), so comments,
quoting style and layout of unmasked text survive untouched.

**Classification.** Each scalar value is judged by the keys on its path — its
leaf key **and every ancestor key** — and by its own shape. A value is masked
when either test hits, subject to the exemptions below.

- **Template reference.** A bare `{{ … }}` value, or a quoted or block scalar,
  whose whole value is exactly one template action of this form is a reference
  to a secret held elsewhere, shown as written:
  `{{ secret "<path>" }}`, `{{ fileContent "<path>" }}`, `{{ env "NAME" }}` or
  `{{ mustEnv "NAME" }}`, optionally piped through formatters from a fixed
  list — `mindent <int> "<|or>>[+-]"`, `msquote`, `mquote`, `squote`, `quote`,
  `trim`, `nindent <int>`, `indent <int>` — with `{{-`/`-}}` trim markers
  allowed. Strings carry no escapes, and the path argument must not itself
  look like a secret. Anything else holding `{{` — a string literal
  (`{{ "x" }}`), `default "…"`, any other function, a template mixed with other
  text — is **not** a reference and is judged by the tests below, so under a
  secret-named key it is masked. A value containing `-----BEGIN` or a
  password-hash prefix is never a reference.
- **Key test.** A *suffix* test on a key's last word, applied to the leaf key
  and to every ancestor key, so `token_endpoint_auth_method` is visible and
  `access_token`, `password: {value: x}`, `secrets: {jwt: x}` and
  `api_keys: [x]` are not. The key is
  split into words at `_`, `-`, `.`, spaces and camelCase boundaries (`apiKey`,
  `APIKey`), and a plural is reduced to its singular (`tokens`, `ssh_keys`). The
  last word masks if it is exactly `key`, `pw` or `private`, or ends in
  `secret`, `password`, `passwd`, `passphrase`, `token`, `credential(s)` or
  `apikey` (so `clientsecret` and `accesstoken` match; `monkey` and `rsvp` do
  not). `mask_keys` (on any key of the path) and `mask_paths` add to this;
  `unmask_keys` and `unmask_paths` lift built-in suffix hits (above).
- **Value-shape test**, independent of the key: a password-hash prefix
  (`$argon2`, `$pbkdf2`, `$scrypt`, `$2a$`/`$2b$`/`$2y$`, `$5$`, `$6$`), a PEM
  header (`-----BEGIN`), a URL with a password in its userinfo
  (`scheme://user:pass@host`, `scheme://:pass@host`), an Authorization-style
  value (`Bearer …`, `Basic …`, `Token …`, `Bot …`, any case), or the drift
  lint's "looks random" test
  (`value_looks_random`: at least 20 characters, no whitespace, not a URL or
  path, and at least 3.5 bits of Shannon entropy per character). The entropy
  test alone is waived for structural shapes: a DNS hostname or wildcard
  (`^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$`,
  so `fa-mcp.charlie.example.test` and `*.example.test`) and an anchored regex
  (starts with `^`, ends with `$`). Every other shape test and every key test
  still applies: a hostname under `password:` is masked.
- **Key-hit exemption.** A key-test or `mask_paths` hit does *not* mask a plain
  (unquoted) `null`, `~`, empty value, boolean, or a decimal number of at most
  six characters — `secret: false` and `token_ttl: 3600` stay visible, while a
  quoted value, or a longer number such as a numeric password, is masked. The
  value-shape test has no such exemption.
- An empty block scalar has nothing to hide and is visible.
- **Aliases.** An alias (`*name`) whose anchor is on a masked value or a
  reference, or on a collection holding one, stands for that secret: it is
  analysed as a masked reference (never a place a value can be surfaced). Its
  own text — the anchor name — is shown.

Both tests lean toward masking. Public material is masked with private
(`public_key`, certificates), and so is Authelia's `lifespans.access_token: 1h`
and, through the ancestor rule, the hashing parameters under its
`authentication_backend.file.password` block (`algorithm: argon2`).
`unmask_keys` and `unmask_paths` are the opt-outs for over-masking; neither
lifts the value test.

**Masked read.** `homelab_file_read` returns the masked text. A quoted scalar
loses its quotes; a block scalar (header, header-line comment and body)
collapses to `key: <redacted>`. Extraction modes run on the masked text.

Neither the real SHA-256 nor the real size is returned: with the masked text
in hand, either lets a caller test guessed secrets offline. `sha256` is
instead an **opaque freshness token** — hex HMAC-SHA256 of the real content
under a 32-byte key drawn at random once per server process, bound to the file
by MACing the resolved real path (length-prefixed) before the content, so a
token is valid for that file only — and `size` is
the masked text's size. The token still changes with any change to the file,
secrets included, so the read-then-edit check works as before: an edit, an
externalize or a set-secret must present it, and is checked against the
token of the current real content (a `stale_read` carries tokens, never a
hash). The same holds for the `sha256`/`size` every write of a redacted file
returns. A server restart draws a new key, so tokens from before it fail as
`stale_read` and the file must be read again.

**Every surface.** The masking, token and size rules live in one core
function (`files::read::serve`) that the MCP server and the `hlctrl` CLI both
use: `hlctrl file-read` of a redacted file prints the masked text, and
`hlctrl compose-read` masks a redacted compose file (and applies the §3.2
floor) before extracting. The CLI has no raw-read flag, and no file
edit/write commands.

**Masked edit.** `homelab_file_edit` matches each `old` against the masked view
a read returned — never the real text, so an agent cannot confirm a guessed
secret by whether its `old` was found — and maps the single match back onto
the real file. Uniqueness, in-order application and all-or-nothing are as in §4.

**Structural invariant.** The accept/refuse decision never depends on a
secret's value: any decision that did would be an oracle for it. Every masked
value of the original, and every alias token that stands for one (`*a`, the
`*a` of `<<: *a`), is **protected**. An edit may not overlap or touch a
protected node, so each survives verbatim, at an offset computed through the
edits. After **each** edit (not only the last — the next edit is matched
against that state's masked view), every protected node must still be there:
a node whose region is exactly the shifted range, still masked (an alias still
to a masked value), under the same keys — sequence indices ignored, since
inserting or removing a sibling item shifts them — with the same secret-slot
verdict of the key test, the same anchor presence and tag, an alias with the
same anchor target path, and, for a block scalar with an explicit indentation
indicator (`|2`), the same text before its header on the header line.
Otherwise the edit is refused, naming the protected node's original path.
Renaming a secret's key, moving a secret or an alias to one, swapping two
secrets between keys, and tagging or anchoring one are all refused this way,
whatever the value is.

Refused:

- an `old` that overlaps or touches a protected node: `denied`, naming the
  document path (`session.secret`), never the value;
- a `new` containing `<redacted>`: `invalid_input`;
- an edit after which the document no longer parses as a redacted document,
  or after which a protected node moved or was reclassified (above): `denied`;
- under `inline_secrets: deny`, a result holding any masked value that is not
  a protected one — new, whatever its value, so nothing is compared with an
  existing secret: `denied`, pointing to `homelab_secret_set` plus a
  `{{ … }}` reference. Under `allow`, new masked values are accepted;
- a result holding a new alias to a masked value or a reference
  (`theme: *a` after `jwt_secret: &a …`): `denied`, under both settings;
- a **template-bearing** value — one whose text holds `{{` and any of
  `secret`, `fileContent`, `env`, `mustEnv`, `expandenv`, `readFile`, `glob`,
  `walk` (substrings, case-sensitive), i.e. anything that can pull in outside
  data — at a path whose keys do not name a secret slot (key test on leaf or
  ancestor, `mask_keys`, `mask_paths`; never the value test), unless the
  original held that exact text at that path (indices aside): `denied`, under
  both settings. This is separate from classification: the strict reference
  grammar still decides *Reference* versus *Masked*, but any template that
  reads a secret, file or variable renders it wherever it is placed, and at
  `theme:` that is wherever the application echoes its theme;
- a template-bearing action (`{{` to the next `}}`) outside any single value
  — in a comment, a key, or straddling values — that the original did not
  hold: `denied`. The template filter renders the raw file, comments
  included;
- a result whose real text contains `<redacted>` anywhere: `denied`. An edit
  can assemble the token around a gap (`motd: <redac` + `ted>`), which would
  make the masked view ambiguous.

**Deleting an inline secret.** Because a protected node cannot be overlapped,
an edit cannot delete a line holding an inline masked secret (or an alias to
one), nor the entry around it — removing an OIDC client with an inline
`client_secret` is refused. Externalize the secret first
(`homelab_file_externalize_secret`); the entry then holds a reference, which is
not protected, and can be deleted by an edit. Otherwise the deletion is an
out-of-band edit by the operator.

`inline_secrets: deny` therefore makes the file reference-only: existing inline
secrets stay (masked, untouched) until externalized, and none can be added.

The diff is computed between the two *masked* renderings (`null` when either
cannot be masked). When validation of the candidate fails, its details are
withheld, since an edit can make a secret's own text decide where a parse
fails. Error messages carry document paths and edit indices, never values.

**Whole-file write.** `homelab_file_write` to a redacted path, existing or new,
is refused (`denied`): a full rewrite would have to carry every secret the
agent cannot see.

**Changing a secret.** Two tools, each flagged for client approval (§7), take a
`key_path` (`clients[3].client_secret`, `auths["ghcr.io"].auth`) and a
`read_sha256`:

- `homelab_file_externalize_secret` moves the masked value into a new docker
  secret and replaces it in the file with the rule's `reference`. The rewritten
  config is computed before anything is written, so a reference that cannot be
  placed leaves no orphan. The secret is then written first and the config
  second, so a failed config write leaves an unreferenced secret (reported as
  `secret_written`) rather than a reference to nothing. An existing secret of
  that name is refused.
- `homelab_file_set_secret` resolves an `op://` reference with the server's own
  service account (§6), optionally hashes it (`transform: argon2id`, §6.3) and
  splices it into the file as a double-quoted string (valid YAML and JSON). Only
  for `inline_secrets: allow`. The new value must classify as masked under its
  key afterwards; otherwise it would appear in the next read and the write is
  refused (`denied`, pointing to `mask_keys`/`mask_paths`).

Neither returns the value; both return a masked diff.

**Known limits.**

- Detection is by key name and value shape. A secret in a **comment**, in a
  mapping **key**, or in a short, plain value under an innocuously named key is
  not detected. The operator covers the last case with `mask_keys` / `mask_paths`.
- Over-masking (a duration under `access_token`, a public key, hashing
  parameters under a `password:` block) is resolved by `unmask_keys` /
  `unmask_paths`, not by loosening the classifier.
- A template that is not of the reference form is an ordinary value: under an
  innocuous key (`theme: {{ env "T" | default "dark" }}`) it is shown in full,
  and it stays only where it already was — a new one at a visible key is
  refused (above).
- Only `.yml` / `.yaml` / `.json`; multi-document YAML is refused.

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
- **Redacted files** (§3.5): `content` is the masked text; `sha256` is an
  opaque per-process freshness token (not the file's hash; invalid after a
  server restart) and `size` is the masked size. A redacted file that cannot
  be masked is refused.

### `homelab_file_edit`

Edit an existing file: exact search/replace, or its whole content.

- **Args:** `service`, `node?`, `path` or `target`, exactly one of
  `edits: [{ old, new, replace_all? }]` or `content`, `read_sha256` (required),
  `owner?`, `group?`, `mode?`, `reason?`
- **Matching:** each `old` must occur exactly once in the current content, or at
  least once with `replace_all` (every occurrence is replaced). Zero matches, or
  more than one without `replace_all`, is an error. There is no
  whitespace-tolerant or fuzzy fallback. Edits apply in order to an in-memory
  copy; all succeed or nothing is written.
- **Read check:** `read_sha256` is the hash returned by the caller's last read of
  the file. If the file's current hash differs, the edit is refused and the caller
  must re-read. An edit to a file the caller has not read is therefore not
  expressible. The file is checked again under the deploy lock (§5).
- **Attributes:** the file keeps its owner, group and mode. `owner`, `group` and
  `mode` change them explicitly; each is validated before anything runs (§5).
- **Returns:** `{ node, path, diff, sha256, size, created, attrs, replacements,
  snapshot, changelog }` — a unified diff, the new hash, the attributes before
  and after the write, and how many replacements were made (`null` for
  `content`).
- **Redacted files** (§3.5): `old` is matched against the masked text, must not
  touch a `<redacted>` value or an alias to one, and `new` must not contain
  `<redacted>`; every protected node must survive in place (the structural
  invariant), and new masked values, new aliases to them, template placement
  and the token are checked on the result; `read_sha256` and the returned `sha256` are freshness
  tokens, `size` is masked; `diff` is between masked renderings. `content` and
  `replace_all` are refused.

### `homelab_file_write`

Create a file, or replace an existing file wholesale.

- **Args:** `service`, `node?`, `path`, `content`, `read_sha256` (required when
  the file exists, rejected when it does not), `owner?`, `group?`, `mode?`,
  `reason?`
- **New files:** owner and group default to those of the parent directory and
  mode to `0644`; explicit arguments override. **Existing files** keep their
  owner, group and mode unless the arguments change them.
- **Returns:** as `homelab_file_edit`, without `replacements`.
- A redacted file (§3.5) is refused as `denied`; use `homelab_file_edit` or the
  two tools below.

### `homelab_file_externalize_secret`

Move a masked value out of a redacted file into a new docker secret. Carries
`_meta["anthropic/requiresUserInteraction"]: true` (§7).

- **Args:** `service`, `node?`, `path` or `target`, `key_path` (document path),
  `secret_name`, `read_sha256` (required), `reason?`
- Requires a redacted file whose rule sets `reference`. Writes the value to
  `secrets/<secret_name>` (mode `0400`, never overwrites), then replaces the
  value in the file with the reference, through the `homelab_file_edit` write
  path (§5).
- **Returns:** as `homelab_file_edit` (masked `diff`), plus `secret`
  (`name`, `path`, `changelog` — not its size, which is the value's length)
  and `reference`. The value is never returned.

### `homelab_file_set_secret`

Replace a masked value inside a redacted file with a value resolved from
1Password. Carries `_meta["anthropic/requiresUserInteraction"]: true` (§7).

- **Args:** `service`, `node?`, `path` or `target`, `key_path`, `op_ref`,
  `transform?` (`none` | `argon2id`), `read_sha256` (required), `reason?`
- Only for rules with `inline_secrets: allow`. Errors as `homelab_secret_set`
  for the backend.
- **Returns:** as `homelab_file_edit` (masked `diff`).

### `homelab_file_attrs`

Change the owner, group, or mode of an existing file.

- **Args:** `service`, `node?`, `path`, `owner?`, `group?`, `mode?`, `reason?` —
  validated as in §5 step 1 (no setuid, setgid or sticky mode).

### `homelab_secret_list`

- **Args:** `service`, `node?`
- **Returns:** `{ node, secrets: [{ name, exists, size, mtime }] }` — no content
  and no hash; a hash of a low-entropy secret reveals it.

### `homelab_secret_set`

Write a Docker secret by reference. Carries
`_meta["anthropic/requiresUserInteraction"]: true` (§7).

- **Args:** `service`, `node?`, `name`, `op_ref` (`op://vault/item/field`),
  `transform?` (`none` | `argon2id`, §6.3), `reason?`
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

Every content-writing tool runs these steps in order
(`hlctrl_core::files::apply` holds steps 3 and 7–9, so every tool writes through
the same code):

1. Check `require_reason` for the operation and reject a missing `reason` before
   anything else runs; this is server-enforced (policy.rs). Approval for the
   operations that need it (§7) is enforced by the MCP client, not the server.
   Arguments become typed values here: `owner` and `group` must be 1–32
   characters of `[A-Za-z0-9._-]` not starting with `-` or `.` (a name, never a
   numeric id; no colon, whitespace or wildcard), and `mode` three or four octal
   digits no higher than `0777` — no setuid, setgid or sticky bit, no symbolic
   mode. A bad value is `invalid_input` before any node is touched; no other
   string reaches `chown` or `chmod`. `homelab_secret_set` additionally checks
   its 1Password backend is configured before touching a node.
2. Resolve the target (discovery, then real path) and evaluate the guard.
3. Read the file, check `read_sha256` against it, and apply the edit in memory.
   The read is byte-exact: the transfer prints an end marker after the file's
   bytes, so the transport's strip of one trailing line ending never reaches
   the file's own final newline.
4. Validate the new content: YAML, TOML, or JSON parse by extension; for a compose
   file, additionally `docker compose config -q` against the candidate; `.env`
   syntax.
5. Take the project's deploy lock, `<docker_root>/.deployer/locks/<project>.lock`.
6. Take a pre-edit snapshot of the service's dataset (`pre-` naming, §9.3 of the
   safety architecture), using the machinery shared with pre-operation compose
   snapshots (#70).
7. Re-check under the lock: the path still resolves to the same real path, an
   existing file still exists and holds exactly the content step 3 read, a new
   file still does not exist. Otherwise `stale_read`, and nothing is written.
8. Write in place: truncate the existing file and rewrite it from SSH stdin
   through a fixed-shape `RemoteCmd`, elevated where file ownership requires.
   Writing in place keeps the inode, owner, group, mode, ACLs, and single-file
   bind mounts intact. A new file is created mode `0600` first and written
   through the same path.
9. `stat` the file. An attribute the write changed that nobody asked to change is
   put back to its value from before the write; an attribute the caller asked
   for is set where it differs. A new file takes the requested attributes,
   defaulting to the parent directory's owner and group and mode `0644`.
   Restored and defaulted ownership is the numeric uid/gid `stat` reports
   (`%u`/`%g`), never the name, so an id with no passwd or group entry
   (reported as `UNKNOWN`) is handled like any other; a requested owner or
   group is a name, compared with the reported name, and always applied over
   `UNKNOWN`. The response's `attrs` reports before, after, and which
   attributes were applied or restored. The content is written by then, so a
   failure in this step — the `stat`, a mode `stat` reported that does not
   parse, a `chown` or `chmod` — does not fail the write: it is reported in
   `attr_warnings` with its typed error, and step 10 still runs.
10. Release the lock, and record a changelog entry — path and diffstat, never
    secret content — when `reason` is supplied or policy requires one.

A secret file — written by `homelab_secret_set`, or created by
`homelab_file_externalize_secret` — goes through the same step 7–9 code without
the lock, snapshot or content check: an existing secret is replaced without
being read (only its path and existence are re-checked), and its mode is set to
`0400`.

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

### 6.3 Transforms

`transform: argon2id` (on `homelab_secret_set` and `homelab_file_set_secret`)
stores an Argon2id PHC string instead of the fetched value, for consumers that
verify a digest — an Authelia OIDC client secret is stored hashed while the
relying party holds the plaintext. Parameters: `m=65536,t=3,p=4`, 16-byte
random salt, 32-byte output
(`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`). Hashing runs in-process on the
`SecretValue` the resolver returned, so the plaintext never leaves the
zeroizing buffer; the operator keeps one 1Password item. A hashing failure is
`secret_backend_failed`, naming the transform and never the value.

---

## 7. Approval — client-enforced

Approval is enforced by the MCP client, not the server, through the per-tool
`_meta["anthropic/requiresUserInteraction"]` flag, set on exactly
`homelab_compose_down`, `homelab_secret_set`,
`homelab_file_externalize_secret` and `homelab_file_set_secret`.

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
