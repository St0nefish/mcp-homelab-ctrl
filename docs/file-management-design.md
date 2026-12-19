# File Management — Design

**Builds on:** [`operation-safety-architecture.md`](operation-safety-architecture.md)
(path guard, operation catalogue, approval, reversibility) and
[`decisions/node-privileged-helper.md`](decisions/node-privileged-helper.md)
(the node-side helper every file operation goes through).
**Related:** [`mcp-oauth-design.md`](mcp-oauth-design.md), [`TOOLS.md`](TOOLS.md)
(the tool contract).

The file and secret tools are MCP tools (`homelab_file_read`, `homelab_file_edit`,
`homelab_file_write`, `homelab_file_attrs`, `homelab_file_remove`,
`homelab_file_rename`, `homelab_secret_list`, `homelab_secret_set`,
`homelab_secret_check`, `homelab_secret_generate`, `homelab_secret_copy`,
`homelab_secret_delete`, `homelab_secret_wire`) with `hlctrl` commands over the
same core functions (`file-list`, `file-read`, `file-edit`, `file-write`,
`file-attrs`, `file-remove`, `file-rename`, `dir-create`, `dir-remove`,
`secret-list`, `secret-set`, `secret-check`, `secret-generate`, `secret-copy`,
`secret-delete`, `secret-wire`; [`TOOLS.md`](TOOLS.md) names each tool's
command; listing a directory is `homelab_file_read`, and creating or removing
one is `homelab_file_write` or `homelab_file_remove` with `kind: dir`). They list, read and edit files under each project's root on a node (a
`projects: true` root of its policy): compose files, `.env`, and config that
services expect to be managed by file edits (a Traefik file provider, a
dashboard's settings). Docker secrets are writable by reference and never
readable. Config files that mix settings with inline secrets are served
**masked** instead of denied (§3.5).

The two callers are the admin (an operator session or the CLI) and the tenant
(a grant token). A rule below names the caller it binds; the floor of §3.2
binds both.

---

## 1. Scope

In scope: any file under a root of the node policy that the path guard admits,
and, for an admin, a host file outside the roots, named one of three ways:

- **By service.** `service` (+`node?`) and a path relative to the service's
  project directory, found by discovery and `compose.locate`.
- **By root.** `root` + `node` and a path relative to that policy root,
  wherever in it the path lies: nested directories no compose project holds
  (a test corpus, a run's output, configuration a sibling stack reads) are
  reachable this way. The root name is a lookup key into the policy the
  node's helper reports; the `compose` and `env` keywords need a service.
- **By absolute path (admin only).** `node` alone and an absolute path in
  its one spelling (`hlctrl_priv::proto::types::FsAbsPath`; the wire form
  `{"abs"}`). A grant is refused before anything is resolved, and the
  helper refuses a tenant's (`abs_path`). A path at or beneath a policy root
  is resolved as that root's path, with everything the root form implies.
  Any other path is a host file: an admin reads and lists it outright; every
  change asks approval first (trigger `write_unlisted_path`, §7), takes no
  lock, and takes no pre-write snapshot (`snapshot: null`), since no dataset
  the policy knows holds it. Its change is recorded in the changelog like
  any other.

Under the first two a path is relative; an absolute path is `invalid_input`
there. A
root-addressed path in a projects root belongs to the compose project whose
directory holds it (`compose.discover`, the deepest such directory), and is
locked, validated and granted as that project's; a path in no project has no
project: under a projects root it is locked by its top-level directory (the
key the helper takes there), in a root that holds no projects it takes no
lock, and a compose file name there is refused for writes (`denied`, rule
`unvalidated_compose`). The root itself is read-only for a tenant
(`root_itself`); an admin may change its owner, group or mode
(`homelab_file_attrs`, behind approval, trigger `root_itself`, §7), and no
caller creates, renames or removes it.

Out of scope:

- **Services whose files an external git-driven deploy overwrites.** An on-node
  edit to one is lost at the next deploy. Nothing detects or guards this.
- Anything outside the node policy's roots, for a tenant.
- `/proc`, `/sys` and `/dev`, for every caller (`pseudo_fs`).
- Changes to the helper's own files (binary, policy, state, units, sshd drop-in, `authorized_keys`), for every caller (`helper_integrity`).

---

## 2. Confinement

- **Path guard.** Every path passes `PathGuard` ([`operation-safety-architecture.md`](operation-safety-architecture.md)
  §8) before a command is built: component-wise matching, `..` rejected, floor
  deny → config deny → allow-list → default deny, config narrows only.
- **Allow-list:** the root the project lives in, as the helper reports it (a node can have
  several), or the root a root-addressed call names, narrowed by the node
  policy's `fs` mapping (`allow_paths`). A tenant's reads and writes inside the roots
  need an `allow_paths` entry. An admin needs none, for a read or a write, inside the
  roots or outside them: a read anywhere `block_paths` and the floor leave open is
  admitted outright, and a file tool's change of a path no entry covers (a host file
  outside every root, or a file in a root the entries leave out, such as a
  `projects: false` data root) asks approval, which stands in for the entry (§7,
  `write_unlisted_path`). `block_paths`, the floor and the project rules bind it
  everywhere. `homelab_secret_wire` and the secret tools ask no such approval, so their
  writes need an `allow_paths` entry for an admin too.
- **Config deny list:** the node policy's `block_paths` (`/etc/hlctrl/policy.yaml`, read from the node's helper): operator-configured paths and globs under the project's policy root
  that tools must not touch. Narrows only. Deny entries may glob inside a
  component (`/**/*.env`, `/**/.env.*`, `/**/*.sqlite*`), still matched one
  component at a time; allow entries match whole components only.
- **Helper enforcement.** The controller evaluates the guard first, for an early
  error. The node's helper (`hlctrl-priv`) re-checks every path against its own
  policy and floor and is authoritative. It reaches a target from a policy root
  without following symlinks, so a symlink anywhere in a path is refused, never
  followed. Before any read or write the tool asks the helper to resolve the path
  (`path.resolve`), which reports whether it exists and what it is.
- **Size cap and binary rejection.** Reads and writes above the cap are refused;
  content containing NUL bytes or invalid UTF-8 is refused as binary.
- **Denial semantics** follow §8 of [`operation-safety-architecture.md`](operation-safety-architecture.md): a listing hides denied
  entries and reports how many were hidden; a read or write of a denied path is an
  error.
- **Redaction is not a guard verdict.** A node policy's `fs.redact` entries change
  what a *permitted* read returns; they never permit anything the guard or the
  §3.2 floor denies (§3.5).

---

## 3. Secrets

### 3.1 Storage pattern

Docker secrets live at a fixed per-service path under the project's directory, are declared
in compose under top-level `secrets:`, and reach the container at
`/run/secrets/<name>`, consumed through `*_FILE` variables. `.env` holds ordinary
configuration only.

`homelab_secret_wire` writes that delivery into a compose file for both
callers (a tenant inside its grant's projects): `env_file: ./secrets/<name>`
for an env secret, or the service's `secrets: [<name>]`, the top-level
`secrets.<name>.file` and `<VAR>_FILE: /run/secrets/<name>` for a whole one.
It is a textual edit of block-style YAML (comments and layout kept; flow
style, anchors and aliases as the parser reads them (a `*` or `&` in a comment or scalar is data) and several documents refused, and an edit that would add, drop or move
a custom tag such as `!reset` or `!override`), checked by parsing the result
against the original plus the additions, with the tags compared on the text, by rendering the project before and
after (no new compose item), and written through the compose-file write
path of §5 with its content gate (§7).

### 3.2 Deny rules

Compiled into the guard's floor; they apply to every tool, every operation and
every caller role alike, admin and tenant, except the secret tools' own entry
points (the `homelab_secret_*` tools, which reach `secrets/` through the helper's
`secret.*` ops). The floor is the one place the roles meet: nothing below it is lifted for
the admin, and the admin's other relaxations (§1, §7) never reach it. The controller applies
the path rules with the helper's own functions (`hlctrl_priv::floor`), so the
two match on case and depth; content is the helper's alone to judge:

- the per-service secrets path
- `/run/secrets/**`
- a filename floor (`secret_name`) for credential stores a sniff cannot tell
  from public material: `.htpasswd`, `acme.json` (the ACME account key, as
  JSON), and the key formats no sniff reads: `*.key` (DER as often as PEM),
  PuTTY's `*.ppk`, the Java stores `*.jks` and `*.keystore`, the binary
  PKCS#12 stores `*.p12` and `*.pfx`, and an SSH identity `id_*` other than
  its `id_*.pub`; any case
- a content floor (`secret_content`), judged by the helper on the file's
  bytes: a file holding a PEM private-key block (`-----BEGIN … PRIVATE
  KEY-----`: plain, `RSA`, `EC`, `DSA`, `OPENSSH`, `ENCRYPTED`, PGP's
  `PRIVATE KEY BLOCK`), an RFC 4716 one (`---- BEGIN SSH2 ENCRYPTED PRIVATE
  KEY ----`) or a PuTTY key (`PuTTY-User-Key-File-`), whatever it is called
  and wherever it sits. The sniff
  reads at most 1 MiB, the largest file any op returns whole. `file.read`
  refuses such a file; `file.write` will not replace it (a comparison against
  it would be a content oracle); `file.remove` takes it only without a read
  token (`expect.any`); `file.rename` refuses to move it. A listing does not
  sniff, so it shows the file's metadata. Public material is readable: a
  `.pem` or `.crt` holding only `CERTIFICATE` blocks, a `PUBLIC KEY`, an
  `id_*.pub`.
- any path with a `.zfs` or `.snapshots` component (ZFS snapshot directory,
  btrfs/snapper snapshots), matched case-insensitively (`snapshot_dir`). A
  file reached through a snapshot is a past copy of a live file under a
  different path, so every per-path rule written for the live file — a block,
  a redaction — would miss it. This one also applies in the secret tools' own
  entry points.
- dockerd's own tree, `/**/docker/system/**` (`docker_system`).
- the kernel's pseudo-filesystems and device nodes, `/proc/**`, `/sys/**` and `/dev/**`
  (`pseudo_fs`): a read there can have side effects or block the helper. Refused for
  every op and every caller.
- the helper's own files (`helper_integrity`): its binary and install directory, the node
  policy and its directory, the policy clone, `/var/lib/hlctrl-priv`, the packaged units,
  socket, tmpfiles entry and sshd drop-in, the `hlctrl` login's `authorized_keys` and the
  helper's credentials, and any directory above them. They change only through the state
  repo and `helper.update`.

The snapshot, `docker/system` and `helper_integrity` rules are split by role, unlike the
rest: **writes are refused for every caller** (a `mkdir`/`rmdir` under `.zfs/snapshot`
creates or destroys a snapshot; `docker/system` is dockerd's live layer store; the
helper's files decide what the helper may do), whatever approved the call, and **reads
are refused for a tenant only**. An admin reads, stats and lists inside a snapshot
directory, `docker/system` and the helper's own files (its credentials excepted, which
are write-only for an admin as a secret by name); a tenant's listing hides such
entries. Every other rule still judges an admin's read there: a file under
`.zfs/snapshot/<s>/<project>/secrets/` is `secret_dir`, a `.htpasswd` is
`secret_name`, a private key is `secret_content`, and a `block_paths` entry
that covers a live path covers its snapshot copies as well
(`<dir>/.zfs/snapshot/<s>/<rest>` and `<dir>/.snapshots/<s>/<rest>` are held
to `<dir>/<rest>`; `hlctrl_priv::floor::snapshot_live_paths`). `/run/secrets/**`
and the secret rules above bind every caller in every direction.

### 3.3 Drift lint

`hlctrl_core::files::secrets::lint_content` is the lint for secrets that sit
in `.env` and other readable config. It flags keys containing `PASSWORD`,
`PASSWD`, `SECRET`, `TOKEN`, `APIKEY`, `API_KEY`, `CREDENTIAL`, `PRIVATE_KEY`,
`_PW` or `PASSPHRASE`, or values with high entropy, and reports key names and
file paths only, never values. No MCP tool or `hlctrl` command exposes it
(`homelab_drift` has no check for it).

### 3.4 Readable configuration

`.env` is ordinary configuration and is readable; no read is gated on a lint
result, and the server does not check where secrets sit. The tools for moving a
secret to the storage pattern above are `homelab_secret_set` (with `key`, one
variable of an env file) and `homelab_secret_list` (which keys an env file
under `secrets/` assigns).

### 3.5 Redacted files

Some services keep settings and credentials in one file that cannot be split
(Authelia's `configuration.yml`, Seerr's `settings.json`, a Docker
`config.json`). Denying the file hides the settings the agent needs; serving it
raw puts the secrets in the transcript. A file matched by a node's
`fs.redact` rule is instead **served masked**: every secret value is
replaced by `<redacted>`, and everything else is byte-identical.
Design record: [`decisions/redacted-files-masked-read-edit.md`](decisions/redacted-files-masked-read-edit.md).

**Roles.** Redaction binds the admin and the tenant alike: the masked view is the only
view of a redacted file that any tool returns, in every addressing form (service, root
and an admin's absolute path), and the CLI has no raw-read flag. The roles differ in
which files they reach, not in what they see of a redacted one. A tenant reaches a file
only inside its grant's projects and where `allow_paths` admits a read (§2); an admin
reads anywhere inside the roots, a snapshot copy of the file included (§3.2). The rules
themselves are node policy (`fs.redact`, changed by the owner in the state repo), and
no tool, for either role, adds or changes one. Both roles edit through the masked view
under the same refusals (below); a tenant's edit also needs its grant to cover the
project and a `reason`, while an admin's asks nothing for a redacted file as such (the
file tools' triggers of §7 still apply).

**Precedence.** Redaction sits behind the path guard and the §3.2 path floor
(`read_denied`): a redact rule on a path under `secrets/` or matching the
filename floor is inert, because `check_path` refuses the path before any
redaction is computed. A rule can only narrow what a permitted read shows.
A rule written for a live path also masks its snapshot copies, which an
admin may read (§3.2): `PathGuard::redaction_for` tries the live paths a
snapshot path may copy (`hlctrl_priv::floor::snapshot_live_paths`) when the
path itself matches no rule, in the read, the edit and a listing's size.
The content floor (`secret_content`) is the one exception: a file a redact
rule covers is exempt from it, for `file.read` and `file.write`, because an
inline private key in a service config is what redaction exists for and the
controller masks the key before anything is shown. `file.remove` and
`file.rename` of such a file still sniff it. This holds for every role.

**Config.** `redact` is the list of `fs.redact` entries in the node policy,
`/etc/hlctrl/policy.yaml`; the helper stores and validates the rule and the
controller evaluates the globs. Each entry (`deny_unknown_fields`, like the rest
of the policy):

| Field | Meaning |
|---|---|
| `path` | Path pattern, same syntax as `allow_paths` (wildcards match whole components only; an in-component `*` is a parse error), matched against the file **exactly** — no implicit subtree; a directory of files needs `**`. ASCII case-insensitive. First matching entry wins. |
| `mask_keys` | Key globs to mask, additive to the built-in key test; matched against the leaf key and every ancestor key. |
| `mask_paths` | Dotted-path globs to mask, e.g. `radarr[*].apiKey`. |
| `unmask_keys` | Key globs whose built-in key-test match is ignored, as leaf or ancestor. Never lifts the value test, `mask_keys` or `mask_paths`. |
| `unmask_paths` | Dotted-path globs (syntax as `mask_paths`) naming **subtrees** the built-in key test skips: a node at or under a match is not masked for its keys, e.g. `authentication_backend.file.password` for Authelia's hashing parameters. Never lifts the value test, `mask_keys` or `mask_paths`. |
| `inline_secrets` | `allow` (default) or `deny` — whether the file may hold inline secret values (below). |

A malformed glob is refused when the node policy is loaded. Key and path matching is ASCII
case-insensitive, so a case variant cannot evade a configured key.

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
  last word masks if it is exactly `key`, `pw`, `pass`, `pwd` or `private`, or ends in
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
  so `app.host.example.test` and `*.example.test`); an anchored regex (starts
  with `^`, contains regex syntax (`.*`, `(?`, `\`, `[` or `$`) and ends with
  a regex terminator (`$`, `)`, `*`, `+`, `?` or `]`), so
  `^/books/slug/.*(?i)` and `^…$` both count, while `^` in front of random
  text does not, with or without a stray `$`, `[` or `\` in its middle: random
  text ends in a letter or digit); and a subject identifier (one of the
  prefixes `user:`, `group:` or `oauth2:client:` followed by exactly one
  segment of `[A-Za-z0-9._@-]` that does not itself look random, so
  `oauth2:client:app-admin` but not `user:<24 random characters>`; a closed
  list, not a general `word:word` shape, so `foo:<random>` is still tested). Every other
  shape test and every key test still applies: a hostname under `password:`
  is masked. The value test has no in-file opt-out (a comment marker would
  be writable by the agent it constrains).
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
secrets included, so the read-then-edit check works as before: an edit must
present it, and is checked against the
token of the current real content (a `stale_read` carries tokens, never a
hash). The same holds for the `sha256`/`size` every write of a redacted file
returns. A server restart draws a new key, so tokens from before it fail as
`stale_read` and the file must be read again.

**Every surface.** The masking, token and size rules live in one core
function (`files::read::serve`) that the MCP server and the `hlctrl` CLI both
use: `hlctrl file-read` of a redacted file prints the masked text, and
`hlctrl compose-read` masks a redacted compose file (and applies the §3.2
floor) before extracting. The CLI has no raw-read flag: `hlctrl file-read`,
`file-edit` and `file-write` apply the same masking and refusals as the tools.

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
  `{{ … }}` reference. The message names the test that fired, never the
  value: `(matched: the key name marks a secret)`, or for a value test
  `(matched: value looks random; the key name is not involved)` (also:
  password-hash prefix, PEM, URL with a password, authorization header). The
  text carries no length or entropy: the node named is the first new masked
  one, which can be an existing secret the edit only moved, and its
  measure is not the caller's to learn. `data.rule` stays `redacted` and `data.detail` is
  `key_name`, `hash_prefix`, `pem`, `url_password`, `auth_header` or
  `high_entropy`. Under `allow`, new masked values are accepted;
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
`client_secret` is refused. An entry that holds a reference instead is not
protected and can be deleted by an edit; deleting one that holds an inline
secret is an out-of-band edit by the operator.

`inline_secrets: deny` therefore makes the file reference-only for new values:
existing inline secrets stay (masked, untouched), and none can be added.

The diff is computed between the two *masked* renderings (`null` when either
cannot be masked). When validation of the candidate fails, its details are
withheld, since an edit can make a secret's own text decide where a parse
fails. Error messages carry document paths and edit indices, never values.

**Whole-file write.** `homelab_file_write` to a redacted path, existing or new,
is refused (`denied`): a full rewrite would have to carry every secret the
agent cannot see.

**Changing a secret.** No tool writes a secret value into a redacted file: a
masked value changes only by an out-of-band edit by the operator. A value the
service reads from a docker secret is written with `homelab_secret_set` (§6)
and referenced from the file with a `{{ … }}` reference through
`homelab_file_edit`.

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

### 3.6 Scrubbed reads

No tool returns a secret value, for any role, and `file.read` is no
exception: the helper replaces every value it knows is secret by `<redacted>`
before the content leaves the node (`hlctrl_priv::ops::scrub`, the one set
every tool output is scrubbed with). The set of a path is that of the project
directories it lies in (every directory from the top-level project directory
down to the file's own, so a nested project's `secrets/` count), or every
project's when the path is in none: each file under their `secrets/` trees,
and each value their dotenv files there assign, as compose reads it.

- **The file-read view.** A value shorter than 16 bytes
  (`hlctrl_priv::exec::scrub::FILE_READ_MIN_LEN`) stays in the view only when it looks
  random (`hlctrl_priv::secret_shape::value_looks_random`, the controller's
  heuristic). A short plain value (`postgres`) would otherwise scrub every
  mention of the word and lock every compose file that names the database.
  Logs, exec and compose output scrub the whole set.
- **A scrubbed read is no write base.** An edit or a whole write is computed
  from content the controller read (`files::apply::read_fresh`), and a CAS
  write compares against it: from a scrubbed read it would put the
  placeholder over the secret. So the helper reports `redactions` and
  `sha256` of what it sent (never the real file's hash), the controller
  carries `ReadResult::redactions`, and every read a write is computed from
  goes through `files::read::read_write_base`, which refuses a scrubbed one
  (`denied`, rule `scrubbed_file`, hinting at `homelab_secret_wire`): the
  edit, the whole write and the secret wiring. The helper's own CAS would
  refuse the placeholder's hash anyway; the controller's refusal says why. A
  rename moves the file on the node and writes no content, so it is not
  refused.
- **Fail closed in a project.** A set the helper cannot establish for the
  project directories the path lies in (an entry directly in a `secrets`
  directory it cannot read, more than 16 MiB of values) refuses the read.
- **Outside every project.** The node-wide set is used, the admin's only (a
  tenant is `denied`, `tenant_scope`). It is built leniently: a project or an
  entry it cannot read is skipped with a warning in the helper's log, and the
  result carries `scrub_incomplete: true` (`ReadResult::scrub_incomplete`).
- **Best effort.** The match is exact and on bytes, each value also in its
  JSON-escaped forms: a value stored otherwise encoded (base64, URL-escaped)
  is not recognized, and a value no longer in a `secrets/` file (rotated,
  deleted) is no longer scrubbed. The guarantee is the floor (§3.2): no tool
  has a read path for a file under `secrets/`.

## 4. Tools

`homelab_file_remove`, `homelab_file_rename` and `homelab_file_write` with
`kind: dir` follow the same resolution, guard, lock and pre-write snapshot steps
(§5); their arguments are in [`TOOLS.md`](TOOLS.md). Every file tool takes `service`
(+`node?`) or `root` + `node` (§1), exactly one; below, `service` stands for
either, and a path is relative to the service directory or the root.

### `homelab_file_read` as a listing

`homelab_file_read` lists a directory instead of reading a file when the
arguments say so: no `path` and no `target`, a `path` of `.` or ending in `/`,
or a `depth`. Its grant op is `file.list` (the node's helper serves it as
`dir.list`).

- **Args:** `service` (+`node?`) or `root` + `node`, `path` (optional, relative
  to the service directory or root), `depth` (int, optional).
- **Returns:** `{ node, path, entries: [{ path, kind, size, mtime, owner, group,
  mode }], hidden_count, truncated? }`. `truncated` is present, `true`, when the
  helper stopped at its entry limit.

### `homelab_file_read`

Read one file.

- **Args:** `service` (+`node?`) or `root` + `node`, and at most one of `path`
  (relative to the service directory or root) or `target` (keyword; service
  only). The optional compose extractors `service_block`, `network`, `volume`,
  `block` and `lines` return a part of the file as `content`.
- **Keywords** (`target` takes only these two):
  - `compose` — the service's compose file, resolved by the helper's
    `compose.locate` from its containers'
    `com.docker.compose.project.config_files` label, so the file name
    (`compose.yaml`, `docker-compose.yml`, …) never matters. When no container
    exists, falls back to Docker Compose's own file-name lookup order in the
    service directory.
  - `env` — the `.env` beside the compose file.
- **Returns:** `{ node, path, content, sha256, size, owner, group, mode,
  redactions?, scrub_incomplete? }` — `path` is the resolved real path.
- **Scrubbed reads** (§3.6): `content` has every value of the secret set's
  file-read view replaced by `<redacted>`, counted in `redactions`; `sha256`
  and `size` are the scrubbed content's. Such a file is not writable through
  the file tools.
- **Redacted files** (§3.5): `content` is the masked text; `sha256` is an
  opaque per-process freshness token (not the file's hash; invalid after a
  server restart) and `size` is the masked size. A redacted file that cannot
  be masked is refused.

### `homelab_file_edit`

Edit an existing file: exact search/replace, or its whole content.

- **Args:** `service` (+`node?`) or `root` + `node`, `path` or `target`, exactly
  one of `edits: [{ old, new, replace_all? }]` or `content`, `read_sha256`
  (required), `owner?`, `group?`, `mode?`, `reason?`, `changelog?`
- **Matching:** each `old` must occur exactly once in the current content, or at
  least once with `replace_all` (every occurrence is replaced). Zero matches, or
  more than one without `replace_all`, is an error. There is no
  whitespace-tolerant or fuzzy fallback. Edits apply in order to an in-memory
  copy; all succeed or nothing is written.
- **Read check:** `read_sha256` is the hash returned by the caller's last read of
  the file. If the file's current hash differs, the edit is refused and the caller
  must re-read. An edit to a file the caller has not read is therefore not
  expressible. The file is checked again under the project lock (§5).
- **Attributes:** the file keeps its owner, group and mode. `owner`, `group` and
  `mode` change them explicitly; each is validated before anything runs (§5).
  A `server.yaml` `file_rules` rule that enforces attributes for the path sets
  them after the write (§5 step 9).
- **Returns:** `{ node, path, diff, sha256, size, created, attrs, replacements,
  snapshot, changelog }` — a unified diff, the new hash, the attributes before
  and after the write, and how many replacements were made (`null` for
  `content`) — and `file_rule_notices` when an admin's explicit value overrode
  an enforcing file rule.
- **Redacted files** (§3.5): `old` is matched against the masked text, must not
  touch a `<redacted>` value or an alias to one, and `new` must not contain
  `<redacted>`; every protected node must survive in place (the structural
  invariant), and new masked values, new aliases to them, template placement
  and the token are checked on the result; `read_sha256` and the returned `sha256` are freshness
  tokens, `size` is masked; `diff` is between masked renderings. `content` and
  `replace_all` are refused.

### `homelab_file_write`

Create a file, or replace an existing file wholesale.

- **Args:** `service` (+`node?`) or `root` + `node`, `path`, `kind?` (`file`,
  the default, or `dir`), `content`, `read_sha256` (required when the file
  exists, rejected when it does not), `owner?`, `group?`, `mode?`, `reason?`,
  `changelog?`. Kind `dir` creates one directory level (op `dir.create`) and
  refuses `content` and `read_sha256`; the rest of this entry is kind `file`.
- **New files:** owner and group default to those of the parent directory and
  mode to the parent directory's permission bits without execute bits
  (`mode & 0666`); explicit arguments override. **Existing files** keep their
  owner, group and mode unless the arguments change them. An enforcing
  `file_rules` rule that covers the path supplies the attributes it names in
  place of the parent's, for a new file, and is applied to an existing one (§5
  step 9).
- **Missing parents:** a new file whose parent directory does not exist gets
  its missing directories first, from the helper's `dir.create` with
  `parents` (each component checked against the policy and the floor, each
  taking its parent's owner and group and the default directory mode), in the
  write's session and lock, after the `pre-` snapshot of the deepest existing
  directory's dataset and before the file. The path resolves for the write
  (`path.resolve`'s `not_found` for the missing parent is kept apart from
  every other `not_found` by its `data.target` being the requested path), so
  a grant (tenant) or an OAuth client restricted by `principals` is judged
  on the file's path like any write, and the outermost directory the write
  creates is authorized for `file.write` too before anything is created, so
  every created directory lies within its rules' coverage; an unrestricted
  admin is not scoped; the secret area and the floor bind every caller. A
  read or a listing of such a path stays `not_found`, and so does a
  directory create (one level per call). Creating parents is an explicit
  choice of the caller (`hlctrl_core::files::apply::MissingParents`): only
  `homelab_file_write` and `hlctrl file-write` make it; an edit and every
  lifecycle or secret write refuse the missing parent as `not_found`.
  Directories created before a failed write stay, empty.
- **Returns:** as `homelab_file_edit`, without `replacements`, plus
  `created_dirs` when the write created directories.
- A redacted file (§3.5) is refused as `denied`; use `homelab_file_edit`.

### `homelab_file_attrs`

Change the owner, group, or mode of an existing file.

- **Args:** `service` (+`node?`) or `root` + `node`, `path`, `owner?`, `group?`,
  `mode?` (at least one), `reason?`, `changelog?` — validated as in §5 step 1
  (no setuid or sticky mode).
- **The root itself** (`root` + `node`, `path: "."`): a tenant is refused
  (`root_itself`); an admin is asked first (trigger `root_itself`, §7).

### `homelab_secret_list`

Every caller, each in its scope (a tenant lists only its grant's projects).

- **Args:** `service`, `node?`
- **Returns:** `{ node, service, path, secrets: [{ name, exists, kind, size, mtime,
  owner, group, mode, value_len?, keys?, key_lengths?, keys_error? }] }` from one
  helper `secret.list`, which reads each file (up to 1 MiB) inside the helper
  only to judge it. `kind` is `env` (a name ending `.env`), `file`,
  `private_key` (a private-key file, judged by content as `secret_content` is or
  by name as `secret_name` is) or `other` (not a regular file, or one not read
  whole). `value_len` is a file's length less one trailing
  line ending. An env file carries `keys`, the variable names it assigns in
  file order (a repeated key once per assignment), and `key_lengths`, each
  value's bytes after the `=` less one pair of enclosing quotes (absent for a
  value spanning lines), or `keys_error` with the reason they could not be
  listed.
- No content and no hash or fingerprint, salted or not; a hash of a
  low-entropy secret reveals it.

### `homelab_secret_delete`

Delete a whole secret file, or one key of an env file (`secret.delete`, a
separate op from every read). Admin: mode `dynamic`, and every delete asks
(trigger `secret_delete`, §7). Tenant: grantable on a project or root rule,
never a node rule; it runs unasked inside the grant's projects.

- **Args:** `service`, `node?`, `name`, `key?`, `preflight?`, `reason?`,
  `changelog?`. With `preflight: true` the call reports what a delete would do
  (`secret.delete_preflight`) and changes nothing: no approval, no lock, no
  snapshot, no changelog entry.
- The secret (and the key) must exist, checked before the lock: `not_found`
  otherwise, with no snapshot taken. Then the write mechanics of §5: the
  project lock, the `pre-` snapshot anchored on the secret, the delete.
- Whole file: unlinked only when it is a regular file with one link (a symlink,
  a directory or a hardlinked file is refused). One key: the env file is
  rewritten in place without that assignment's line, every other byte kept;
  a file the env grammar does not parse, a repeated key or a multi-line value is
  `invalid_input`.
- **Returns:** `{ node, service, name, key?, path, size_before, size?, snapshot,
  warnings?, changelog }`; never a value or a hash.

### `homelab_secret_set`

Write a Docker secret by reference. Admin sessions only (`secret.set` is not
grantable, so a tenant has no tool that resolves a 1Password reference). An
`always` tool: it asks for approval (§7).

- **Args:** `service`, `node?`, `name`, `key?`, `op_ref`
  (`op://vault/item/field`), `transform?` (`none` | `argon2id`, §6.3), `owner?`,
  `group?`, `reason?`, `changelog?`
- The server resolves `op_ref` itself, through its own 1Password service
  account (§6), and writes the value to the secret path. The CLI's
  `hlctrl secret-set` resolves it the same way, from the same token variable. The value never
  appears in responses, logs, errors, or changelog entries. There is no read
  counterpart.
- **Errors:** `secret_backend_unavailable` — no service-account token is
  configured, or `op` rejected it; `secret_backend_timeout` — the CLI did not
  answer within its timeout; `secret_backend_failed` — the CLI exited nonzero
  for any other reason (`op` does not distinguish a missing vault grant from a
  missing item in its exit status, so these are not split further).
- **`key`** (`[A-Za-z_][A-Za-z0-9_]*`) sets one variable of the env file `name`
  (which must end `.env`, else `invalid_input`) instead of replacing a whole
  secret. A `name` ending `.env` requires `key`: without it the call is refused
  as `invalid_input`, before any SSH call and before the 1Password fetch,
  because a `.env` secret file is changed one key at a time, never replaced
  whole. Core `secret_set` enforces the same pairing, not only the MCP handler.
  The key's line becomes `KEY='value'`, or is appended when the key is
  absent. Text after the old value on that line, such as a trailing `# comment`,
  is dropped; every other line is left as it is. A missing file is created mode
  `0600`, owned by the secret directory's owner and group; an existing one keeps its owner, group and
  mode. Refused as `invalid_input`: an empty value, or one containing `'`, `\`,
  NUL, CR or LF; a file with a quoted value that never closes, a key assigned
  more than once, the target set with `KEY: value` syntax, the target's
  value spanning several lines, or bytes that are not valid UTF-8.
- **Returns:** `{ node, service, name, key?, path, size, mtime, attr_warnings,
  changelog }` (`size` is the whole file's when `key` is set)

### `homelab_secret_check`

The dry run of `homelab_secret_set`: admin sessions only, not grantable
(`secret.check`), mode `never` (§7).

- **Args:** `op_ref`, `key?`, `transform?` (as for `homelab_secret_set`).
- Resolves `op_ref` through the same resolver (§6) and applies the same
  `transform` and, with `key`, the same single-quoted-value check, then drops
  the value. It reaches no node, takes no lock and writes no changelog entry.
- **Returns:** `{ resolved, length, single_line }`: the value's byte length and
  whether it holds no CR or LF. Never the value, a hash or a prefix. An
  unresolvable reference is the resolver's error (§6.2), an unusable value
  `invalid_input`, and a grant principal is refused `forbidden_by_grant`.
- An admin session checks, then sets, then delivers the secret to the
  container through the service's compose file.

### `homelab_secret_generate` and `homelab_secret_copy`

Two ways to create a secret value that never reaches the server or the agent.
Mode `dynamic`; grantable (`secret.generate` on a project, root or node rule;
`secret.copy` on a project or root rule only), and a grant's call needs a
`reason`.

- **`homelab_secret_generate`** — the node's helper draws random bytes from the
  kernel and writes them (`secret.generate`), as a whole secret file or, with
  `key`, one variable of an env file. Args: `service`, `node?`, `name`, `key?`,
  `bytes?` (16 to 64, default 32), `alphabet?` (`hex` or `base64url`),
  `replace?`, `reason?`, `changelog?`. An existing secret or key is refused
  unless `replace` is true.
- **`homelab_secret_copy`** — the helper copies a secret's value from one
  service's `secrets/` to another's on the same node (`secret.copy`): a whole
  file to a whole file, or an env key to an env key. Args: `from_service`,
  `from_name`, `from_key?`, `to_service`, `to_name`, `to_key?`, `node?`,
  `replace?`, `reason?`, `changelog?`. A grant needs a rule covering both
  projects.
- Both write as `homelab_secret_set` does (§5): project lock, `pre-` snapshot,
  the same modes. Neither returns a value or a hash.

### `homelab_secret_wire`

Deliver an existing secret to a compose service with no value in the compose file
(§3.1). Mode `dynamic`; grantable on a project or root rule, never a node rule.

- **Args:** `service`, `node?`, `compose_service?` (optional when the file defines one
  service), `file?` (one of the project's compose files; default the main one), and
  either `env_file` (`NAME.env`) or `file_var` with `name`; `reason?`, `changelog?`.
- The secret must exist (`not_found`). A repeat call changes nothing
  (`changed: false`). Anything the textual edit cannot do alone (flow style, anchors,
  several documents, a custom tag it would add, drop or move, a variable the service
  also sets directly) is `invalid_input`.
- It writes through §5 as `homelab_file_edit` does, with the content gate and approval of
  §7: an admin is asked only when the project already renders something new that nothing
  established, or is the server's own; a tenant is refused as any compose write is when
  the render holds an item its grant does not admit. A file whose read was scrubbed is
  no base for it (`scrubbed_file`, §3.6).

---

## 5. Write mechanics

Every content-writing tool runs these steps in order
(`hlctrl_core::files::apply` holds steps 3 and 7–9, so every tool writes through
the same code):

1. Check `require_reason` for the operation and reject a missing `reason` before
   anything else runs; this is server-enforced (`hlctrl-mcp`'s `policy`). Approval for the
   operations that need it (§7) is asked by the server, for an admin only, once the call
   has resolved its target and, for a compose file, rendered the candidate, and before
   the lock is taken or anything is written; a grant is never asked. Arguments become typed values here: `owner` and `group` must be 1–32
   characters of `[A-Za-z0-9._-]` not starting with `-` or `.` (no colon,
   whitespace or wildcard) or a numeric id that fits a `u32`, and `mode` three or
   four octal digits no higher than `2777` — setgid allowed (the helper refuses
   it on a non-directory), no setuid or sticky bit, no symbolic mode. A bad value is `invalid_input` before any node is touched; no other
   string reaches `chown` or `chmod`. `homelab_secret_set` additionally checks
   its 1Password backend is configured before touching a node.
2. Resolve the target (discovery and `compose.locate`, or for a root-addressed
   path the policy's root and `compose.discover` for the enclosing project, then
   `path.resolve`) and evaluate the guard.
3. Read the file (the helper's `file.read`, capped at 1 MiB), check `read_sha256`
   against it, and apply the edit in memory. The read is byte-exact: no line
   ending is stripped from the file's content.
4. Validate the new content: YAML, TOML, or JSON parse by extension; for a compose
   file, additionally `compose.config` against the candidate on the node; `.env`
   syntax.
5. Open a session holding the project's lock (exclusive; an advisory `flock` held
   by the helper). A lock not acquired within 5 seconds is `locked`. A path in
   no project holds its top-level directory's lock under a projects root; in a
   root that holds no projects there is no project lock to hold, and each of the steps
   below is one helper call on its own connection; step 8 then relies on the file's own lock.
6. Take a pre-write snapshot of the dataset or subvolume that owns the path (`pre-`
   naming, §9.3 of [`operation-safety-architecture.md`](operation-safety-architecture.md)). A failed snapshot fails the call;
   a path no snapshot-capable volume owns proceeds without one.
7. For a compose file, validate the candidate again under the lock.
8. Write with `file.write` under compare-and-swap: the file must still hold
   exactly the content step 3 read (its SHA-256), or still not exist for a new
   file. Otherwise `stale_read`, and nothing is written. The helper holds an
   exclusive `flock` on the file itself across the comparison and the write
   (up to 10 seconds of waiting, then `conflict`, reason `file_locked`), so under
   any root two writers with the same expected hash cannot both win: the second
   waits, then compares against what the first left and reads `stale_read`.
   `file.remove` with an expected hash takes the same lock across its comparison
   and the unlink. The helper rewrites an
   existing file in place, keeping its inode, owner, group, mode, ACLs, and
   single-file bind mounts. A new file appears complete with its final owner,
   group and mode, or not at all.
9. An attribute the caller asked to change is set with `file.attrs` where it differs
   from the file's. A new file takes the requested attributes, defaulting to the
   parent directory's owner and group and its permission bits without execute
   bits. A `server.yaml` `file_rules` rule with `enforce: true` that covers the path
   (first rule that names the node and matches; `hlctrl_core::file_rules`) is
   merged into the request first (`write_validated`): for each of owner, group and
   mode it sets, the rule's value stands in for the parent's default and for an
   existing file's current value, and an explicit value equal to it changes nothing.
   An explicit value that differs is the admin's to give (it wins, and the response
   carries `file_rule_notices`; the CLI prints it as a warning) and a tenant's to be
   refused (`denied`, rule `file_rule`, before anything is written). The rule's
   values are not a tenant's request, so they need no `file.attrs` allowance. A
   rule with `enforce: false` changes nothing here; the `file_rules` drift check
   reports it. The rules bind this path (the tools and the CLI), not a client that
   calls the helper directly. The content is written by then, so a failure in this step does not
   fail the write: it is reported in `attr_warnings` with its typed error. The
   response's `attrs` reports before, after, and which attributes were applied.
10. Release the lock, and record a changelog entry — path and diffstat, never
    secret content — when `reason` is supplied or policy requires one, unless
    the call's `changelog: false` (operators only) or the owner's `server.yaml`
    `changelog` setting for the op withholds it ([`TOOLS.md`](TOOLS.md)
    Conventions, *The automatic changelog entry*).

A secret written by `homelab_secret_set` resolves its `op://` reference first,
outside any lock, so the lock is never held across a 1Password round trip. It
then takes the same lock session and pre-write snapshot and writes with the
helper's `secret.set` (or, with `key`, `secret.env_set`). A whole secret is
always mode `0400`, created so or set back to it with `file.attrs`. Setting one
key of an env file edits only that key's assignment; a concurrent change is
`stale_read` (its digests withheld); the file keeps its mode, or is created
`0600`.

`homelab_secret_delete` takes the same lock session and pre-write snapshot,
anchored on the secret, after checking (outside the lock) that the secret and
the key exist, then calls the helper's `secret.delete`: an unlink of the whole
file, or an in-place rewrite of the env file without the key's line.

**Atomicity.** An in-place write of an existing file is not atomic: an interrupted
write can leave a truncated file, and a file watcher such as Traefik's file
provider can observe a partial file. This is accepted — the files are small, most
changes take effect only after a compose operation, and the pre-write snapshot
is the recovery path.

**Privileges.** Files under a project's root are owned by container UIDs and root. The
helper runs as root and performs every read and write; the controller reaches it
only as the `hlctrl` SSH account, whose sole command is `hlctrl-priv relay`.
What the helper will touch is bounded by the node policy
(`/etc/hlctrl/policy.yaml`), described in [`filesystem-privileges.md`](filesystem-privileges.md).

---

## 6. Secret resolution — the 1Password service account

hlctrl-mcp resolves `op://` references itself. It holds a 1Password
**service-account** token, which the owner scopes to read access on the vault
that holds the referenced items, and runs the `op` CLI as a subprocess to read
each reference. The `hlctrl secret-set` and `secret-check` commands resolve
through the same resolver, from the same variables.

### 6.1 Mechanism

- **The token** arrives as `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` or its `_FILE`
  form (a Docker secret), read through `secret_from_env`. It is passed to the
  `op` child process with `Command::env` and is never copied into
  hlctrl-mcp's own process environment, so with the `_FILE` form it cannot
  appear in `/proc/self/environ`, a crash dump, or any environment-dump surface.
  The child's environment is cleared: it receives only `PATH`, `HOME`, the
  token and the proxy and CA variables (`HTTPS_PROXY`, `SSL_CERT_FILE`, …), so
  `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`, which make the CLI prefer a Connect
  server over the service-account token, are never inherited.
- **argv, never a shell string.** The resolver execs `op read --no-newline --
  <op_ref>` directly with no `sh -c`; there is no shell to escape from, and the
  reference cannot be read as a flag because `--` ends option parsing.
- **`--no-newline`, and nothing is stripped.** `op read` appends a newline by
  default; with `--no-newline` the child's stdout is the value verbatim.
  Stripping a line ending on top of that would delete a byte the secret owns —
  every PEM key and certificate ends with a newline — so the flag and a strip
  are never combined. A secret's trailing byte is data, not framing: the
  whitespace rule ([`AGENTS.md`](../AGENTS.md)) covers local subprocess output exactly as it
  covers SSH output.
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
| Malformed `op://` reference | the `OpRef::parse` error |

`op` exits `1` for every failure, so a vault the service account was not
granted and an item or field that does not exist are not distinguished from
each other — both fall under `secret_backend_failed`.

### 6.3 Transforms

`transform: argon2id` (on `homelab_secret_set`)
stores an Argon2id PHC string instead of the fetched value, for consumers that
verify a digest — an Authelia OIDC client secret is stored hashed while the
relying party holds the plaintext. Parameters: `m=65536,t=3,p=4`, 16-byte
random salt, 32-byte output
(`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`). Hashing runs in-process on the
`SecretValue` the resolver returned, so the plaintext never leaves the
zeroizing buffer; the operator keeps one 1Password item. A hashing failure is
`secret_backend_failed`, naming the transform and never the value.

---

## 7. Approval

Approval of an admin (operator) call is decided by the server and asked
through the client's gate; a grant is never asked ([`DESIGN.md`](DESIGN.md) §6.2,
[`TOOLS.md`](TOOLS.md) Conventions, *Approval*). Each tool has a mode from
`server.yaml` `approval.tools`, over the compiled-in table
(`approval::DEFAULT_MODES`, which is authoritative): `always` (by default `homelab_compose_remove`,
`homelab_secret_set`, `homelab_file_remove`, the dataset set, share, destroy and
rollback, snapshot destroy and sanoid changes, `homelab_docker_image_prune`,
`homelab_helper_update` and the mutating grant administration tools), `dynamic` (the
file writes, edits, attribute changes and renames, compose and its one-shots, exec,
dataset create and the secret generate, copy, delete and wire, which ask when a trigger
fires) or `never` (the reads, `homelab_secret_list` and `homelab_secret_check`
among them). The gate that asks (form elicitation, `homelab_approve`, or none)
is chosen per request and, for a client that honours the flag, per ask
([`TOOLS.md`](TOOLS.md) Conventions, *Approval*).

- **The flag.** An `always` tool that has no trigger of its own (the dataset,
  snapshot and sanoid changes, image prune, helper update and the grant tools)
  carries `_meta["anthropic/requiresUserInteraction"]: true`, and is not gated by
  the server, for a client that asks on it (interactive Claude Code);
  elsewhere the server asks itself, by form elicitation or by
  `approval_required` and `homelab_approve`. A tool whose call can find a reason
  of its own (`homelab_file_remove` and `homelab_secret_set` among them) never
  carries the flag: the server asks once, its `always` reason and the triggers
  together, so the client's prompt never comes beside the server's.
- **Trusted automation.** An authenticated operator client (client credentials, or the
  static token) whose gate the owner set to `none` is an admin that is asked nothing:
  every call that would ask runs, with an audit row `approved_upstream`, and the compose
  items it adds join the baseline as approved. It is never selected by the client's
  self-declared name or by a grant.
- **`root_itself`.** `homelab_file_attrs` on a policy root itself asks an
  admin (trigger `root_itself`; `never` lets it run unasked): a root's owner
  and mode decide who reaches everything under it. A tenant is refused it.
- **`write_unlisted_path`.** A change of a path no `fs.allow_paths` entry
  covers, by any address (a host file outside every root, or a file in a root
  the entries leave out), asks an admin: a write, edit, attrs, remove,
  directory create or remove, or rename, once per call for every such path
  (`never` lets it run unasked). A read or listing never asks, and neither
  does a change under an `allow_paths` entry. The CLI asks nothing, as for
  every approval. A tenant's such change is refused (`allow_paths`, or
  `abs_path` for the absolute form, §1).
- **What the question shows.** A write's or edit's question lists the target, the reasons it asks
  and, in its detail (and the gist), the `owner`, `group` and `mode` passed with the write
  as `chown [owner][:group]` and `chmod <mode>` lines, each only when set, so the
  approval covers the attribute change as well as the content.
- **`self_target`.** A file change inside this server's own compose project asks an admin
  (trigger `self_target`: its files decide what the server runs with); a grant is refused
  (`self_target`). Its `secrets/` is read by no one (`self_target`).
- **`secret_delete`.** Every `homelab_secret_delete` asks an admin (`never`
  lets it run unasked): the value is gone once deleted, and only the `pre-`
  snapshot brings it back. A tenant deletes within its grant unasked; the CLI
  asks nothing.
- **The file tools' triggers.** A write or edit of one of the project's
  compose files renders the candidate first (`compose.config`, every profile,
  the server's `shared` set as `report_shared`); the compose-content triggers
  (`new_network`, `new_bind`, `elevated`, `other`) fire for its new items and
  the write asks once before the lock is taken. The candidate renders again
  under the lock and must add nothing that was not let through
  (`approval_stale`); once written, the approved items join the project's
  baseline (`compose.baseline_add`, the response's `baseline`). A tenant's
  write is refused by the render's `refusals` (`bind_denied`) instead. Other
  files compose reads (`.env`, `env_file`, `include`, `extends`) are not
  rendered at write time; the next `up` asks about them. `homelab_secret_wire` writes
  through the same path and the same triggers (§3.1).
- **`require_reason` is separate and server-enforced.** No op requires a
  `reason` from an admin by default; an op `server.yaml` opts in does, and a
  grant's change always does, checked before anything else runs,
  independently of approval.
- **No one-time codes.** An `approve_tool` approval is a random id the server
  holds for a short time, bound to the caller and to the gate that made it, and used once;
  the user approves the summary the server built, never a code.
