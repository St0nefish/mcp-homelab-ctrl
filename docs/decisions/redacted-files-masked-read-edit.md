# Redacted Files: Masked Read/Edit Instead of Deny

**Status:** Implemented. Point-in-time record, kept for the reasoning — the
living specs (`../file-management-design.md` §3.5, `../TOOLS.md`,
`../operation-safety-architecture.md` §7–§8) are the contract.

**Superseded in part:** the `homelab_file_externalize_secret` and
`homelab_file_set_secret` tools, the `reference` field of a redact rule and the
splice machinery behind them were later removed. A masked value now changes only
by an out-of-band edit, and a docker secret is written with
`homelab_secret_set`. Sections below that describe those tools are historical.

---

## 1. Context

The file tools deny secret material outright: the per-service `secrets/`
directory, `/run/secrets/**`, and a filename floor (`acme.json`, `*.key`,
`*.pem`, …), all through `read_denied` (`file-management-design.md` §3.2). That
works when secrets live in their own files.

Some services cannot be configured that way. Authelia keeps its whole
configuration — settings, OIDC clients, session secrets, hashed client secrets,
storage and SMTP credentials — in a single `configuration.yml`. Seerr's
`settings.json` and a Docker `config.json` mix settings and credentials the same
way. For these files the two available behaviors were both wrong:

- **Serve raw.** A read puts every inline secret into the agent transcript,
  which is retained and sent to the model provider.
- **Deny.** The agent then cannot see or change the settings it is asked to
  manage (a redirect URI, a session lifetime, an access-control rule), and the
  operator falls back to editing by hand.

## 2. Decision

**D1. A redacted file class, configured through `fs_rules.redact`.** A node's
`fs_rules` gains a `redact` list (`path`, `mask_keys`, `mask_paths`,
`unmask_keys`, `inline_secrets`, `reference`). A matching file is served with
secret values replaced by `<redacted>`. Redaction sits behind the guard and the
`read_denied` floor and never lifts either: it changes what a permitted read
returns, not whether it is permitted.

**D2. A masking engine on saphyr source spans.** The engine scans a `.yml`,
`.yaml` or `.json` document with `saphyr-parser` to get every scalar with exact
byte spans, classifies each (key-suffix test with word splitting and plural
stripping, value-shape test, exemption for plain numbers/booleans/null, template
references shown as written), and renders or splices by span. Comments, quoting
and layout of unmasked text survive byte-for-byte. Every stage fails closed: a
file that does not parse, is multi-document, or uses a construct the scanner
cannot place exactly is refused, never served raw. Edits are matched against the
masked view, cannot touch or write `<redacted>`, and must satisfy a structural
invariant (D4b) that never depends on a secret's value.

**D3. Reference-only policy for Authelia.** Its rule sets `inline_secrets: deny`
and a `reference` of `{{ secret "/run/secrets/{name}" }}`. Existing inline
secrets stay masked until moved out with `homelab_file_externalize_secret`; a
new one can only be added as a `{{ secret … }}` reference to a docker secret
written by `homelab_secret_set`. `homelab_file_set_secret` (inline write from
1Password) exists for rules with `inline_secrets: allow`, such as Seerr.

**D4. Argon2id in-process.** Authelia stores an OIDC client secret hashed. The
`transform: argon2id` option on `homelab_secret_set` and
`homelab_file_set_secret` hashes the value inside hlctrl-mcp (`argon2` crate,
`m=65536,t=3,p=4`, 16-byte salt) on the `SecretValue` the resolver returned, so
one 1Password item holds the plaintext and the file holds the digest.

**D4a. Hardening after security review.** A review found ways for an agent to
learn masked bytes; the fixes are part of the design:

- the floor refuses any path with a `.zfs` or `.snapshots` component, since a
  snapshot copy of a redacted file is a different path no rule matches;
- a read returns an opaque freshness token (HMAC-SHA256 of the resolved real
  path, length-prefixed, and the real content, per-process random key — so a
  token is valid for one file only) instead of the SHA-256, and the masked size instead
  of the real one — both real values were offline guessing oracles; a server
  restart invalidates tokens (`stale_read`);
- the key test covers ancestor keys (`password: {value: x}`); `unmask_paths`
  opts subtrees out; the value test adds userinfo passwords in URLs and
  `Bearer`/`Basic`/`Token`/`Bot` values; `unmask_keys`/`unmask_paths` never
  lift the value test;
- a reference is only `{{ secret|fileContent "<path>" }}` or
  `{{ env|mustEnv "NAME" }}` with an allowlisted formatter pipeline, and a
  new reference is refused outside a secret-named slot;
- redacted edits refuse adding aliases to masked values or references, and
  any result containing `<redacted>`;
- the `hlctrl` CLI serves reads through the same masking function as the MCP
  server, with no raw mode.

**D4b. Structural edit invariant (second review).** The first edit checks
compared masked values as a multiset and masked aliases as a count, bound to
no path. A second review turned that into an equality oracle (rename
`password:` away, add `password: GUESS` elsewhere — accepted iff the guess was
right, leaving the secret visible under the renamed key), and showed aliases to
secrets could be moved to visible keys, secrets swapped between secret keys by
renaming, and templates outside the strict reference grammar
(`'{{ secret "…" | trim }}x'`, `{{ secret "…" | b64enc }}`) placed at any key.
The value checks are replaced by one that reads no value:

- every masked value and every alias to one is **protected**: an edit may not
  overlap or touch it, so it survives verbatim at an offset tracked through
  the edits;
- after each edit, each protected node must still be at that exact shifted
  region, masked, under the same keys (sequence indices ignored), with the same
  key-test verdict, anchor presence, tag and alias target — otherwise refused,
  naming its original path;
- under `inline_secrets: deny` any masked value that is not a protected one is
  refused, whatever its value; a new alias to a masked value is always
  refused;
- a template-bearing value (`{{` plus `secret`, `fileContent`, `env`,
  `mustEnv`, `expandenv`, `readFile`, `glob` or `walk`) must sit at a
  secret-named path (key test, `mask_keys`, `mask_paths`) or be byte-identical,
  at the same path, to one the file already had; one outside any value (a
  comment, a key) must already have been there. This placement check is
  separate from the strict grammar, which still decides Reference versus
  Masked.

**D5. Approval.** `homelab_file_externalize_secret` and
`homelab_file_set_secret` carry `requiresUserInteraction`, like
`homelab_secret_set`: they create or replace credentials. `homelab_file_edit` is
unchanged; it cannot touch a masked value.

## 3. Alternatives rejected

| Alternative | Why not |
|---|---|
| **Client-side masking scripts (`yq` or python) in an internal infra repository** | Every client machine needs the same tool at a compatible version, and `yq` has several incompatible variants that are hard to pin on macOS. A client-side script also can't stop the raw file being read through hl-ctrl's own file tools. Masking belongs in the server that already gates file access. |
| **A lossless YAML editor crate (e.g. `yaml-edit`)** to edit the tree | Solves round-tripping, but not the problem here: the masked view, exact-span mapping of an `old` match back onto the real text, and the "every masked value survives" check are ours either way. A span scanner over a mature, widely used parser (`saphyr-parser`) is smaller, and doesn't depend on a young 0.x editing crate, than adopting an editing model and then bolting the masking layer on top of it. |
| **Deny-only** (extend the filename floor to these configs) | Hides the settings the agent needs, which was the status quo. |
| **`docker exec` into the Authelia container for `authelia crypto hash generate`** | Needs `homelab_docker_exec`, whose output is scrubbed only of the values the helper knows (`docker-exec-without-plan-binding.md`), puts the plaintext on a process command line or stdin inside a container, and ties the operation to the service being up. |

## 4. Consequences

- **Detection is heuristic.** Masking is by key name and value shape. A secret in
  a comment or in a mapping key is not detected, and a short plain value under
  an innocuous key is shown unless the operator adds `mask_keys` / `mask_paths`.
  The classifier leans toward masking; over-masking (public keys, a duration
  under `access_token`, hashing parameters under a `password:` block) is
  resolved per rule with `unmask_keys` / `unmask_paths`.
- **Edits are structural, not value-based.** Whether an edit is accepted never
  depends on a secret's value, so there is no oracle (the earlier one-bit
  "looks random" oracle on key renames is gone with it: a key rename that
  moves a masked value is refused outright). The price: an edit cannot delete
  a line holding an inline masked secret, or an alias to one — the overlap is
  refused. Deleting such an entry needs the secret externalized first (it is
  then a reference, which is deletable) or an out-of-band edit by the operator.
- **Compose-file and log exfiltration is out of scope.** Mounting a redacted
  file into a container through its compose file and reading the container's
  logs reaches the real content; the redaction model governs the file tools,
  not what a service does with a file it is given.
- **Scope of formats.** `.yml`/`.yaml`/`.json` only; multi-document YAML and
  other formats are refused, not served.
- **Whole-file writes are gone for these files.** `homelab_file_write` refuses a
  redacted path; changes go through `homelab_file_edit` or the two secret tools.
- **`sha256` is an opaque token for redacted files.** It is an HMAC of the
  file's real path and content under a per-process key, so the read-then-edit
  check still detects out-of-band changes to a secret, but it cannot be used
  to test a guess, nor carried over to another file with the same content.
  Tokens do not survive a server restart; the edit then fails as `stale_read`.
- **An externalize can leave an orphan secret** if the config write fails after
  the secret is created; the error carries `secret_written`.
- **The floor is unchanged.** A redact rule on a `secrets/` or floor-matched
  path has no effect.
- **New dependencies** in `hlctrl-core`: `saphyr-parser`, `argon2`, `hmac`
  and `getrandom`.
