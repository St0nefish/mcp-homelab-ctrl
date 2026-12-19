# Service-Account Secrets and Client-Enforced Approval

**Status:** Implemented. Point-in-time record, kept for the reasoning — the
living specs (`../DESIGN.md`, `../TOOLS.md`, `../file-management-design.md`,
`../operation-safety-architecture.md`) are the contract and were updated with
the code. Two operational items in §8 remain open and need 1Password admin
access to close.

Two subsystems are removed and replaced:

- **Secret resolution** stops going through a reverse SSH tunnel to
  `secrets-agent` on the operator's workstation. hlctrl-mcp resolves `op://`
  references itself, with a 1Password **service account** token.
- **Approval** stops being a server-enforced single-use TOTP. The human is kept
  in the loop by the MCP client, through the per-tool
  `_meta["anthropic/requiresUserInteraction"]` flag and by splitting tools so
  that flag can land on the operations that need it.

---

## 1. Decisions

| # | Decision |
|---|---|
| D1 | The service account is granted `read_items` on the **existing `homelab` vault**. No new vault, no item migration. |
| D2 | The `op` CLI is installed into the `hlctrl-mcp` runtime image and invoked as a subprocess. There is no Rust SDK to use instead. |
| D3 | The token is delivered as `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN_FILE` (Docker secret), read with the existing `secret_from_env` helper, and passed to the child process explicitly — never placed in hlctrl-mcp's own environment. |
| D4 | Approval is client-enforced only. No server-side gate replaces the OTP. The two-step preflight/`PlanHash` binding of `operation-safety-architecture.md` §6 is **not** built as part of this work. |
| D5 | `homelab_compose`'s `down` operation is split into its own tool so it can carry the approval flag independently. |
| D6 | hlctrl-mcp's own project gets no special treatment. Its compose file is editable like any other service's, gated only by the approval prompt. |
| D7 | The OTP is removed entirely, including the `otp` argument on every tool, the write window, and the `auth_policy` field. `require_reason` is unaffected and stays server-enforced. |
| D8 | `changelog.add` loses its always-prompt treatment. It was `fresh` only because the OTP was the sole gate available; the entries are append-only, git-tracked and revertible, and direct-push landing is already settled (#89). |

---

## 2. Secret resolution — 1Password service account

### 2.1 What stays

`OpRef::parse` and `SecretValue` in `hlctrl-core/src/resolver/` are kept
unchanged. `OpRef::parse` already rejects a wrong scheme, missing or empty
segments, `..` as a substring, ASCII control bytes and the glob characters
`* ? [ ]` — which is the validation the MCP boundary rules require, and it is
independent of who resolves the reference. `SecretValue` stays a `Zeroizing`
newtype with a redacting `Debug` and no `Serialize`/`Display`.

`homelab_secret_set` keeps its shape: the agent supplies an `op://` pointer,
never a value, and there is no read counterpart. Write-by-reference is the
property the whole secret surface rests on and it is unaffected by this change.

### 2.2 What replaces the tunnel

`resolver::client::fetch` — which dialled a forwarded unix socket — is replaced
by a backend that runs the `op` CLI:

- **argv, never a shell string.** `Command::new("op")` with `read`,
  `--no-newline`, `--` and `op_ref.to_uri()` as separate arguments. Tokio's
  `Command` execs directly with no `sh -c`, so the remote-command-construction
  rules do not apply here; there is no shell to escape from. A future change
  that builds a shell string reintroduces the entire class, so this stays argv.
  `to_uri` always yields a leading `op://`, so a reference cannot be read as a
  flag; the `--` makes that independent of `to_uri`'s behaviour.

- **The token is scoped to the child.** `OP_SERVICE_ACCOUNT_TOKEN` is set with
  `Command::env` on the child alone. hlctrl-mcp's own process environment never
  holds it, so it does not appear in `/proc/self/environ`, a crash dump, or any
  environment dump a future debug surface might produce.

- **`OP_CONNECT_HOST` / `OP_CONNECT_TOKEN` must be cleared** on the child. When
  those are set, the CLI prefers Connect over the service-account token, which
  would silently change which credential authenticates the read.

- **`--no-newline`, and nothing is stripped.** `op read` appends a newline by
  default; `-n` / `--no-newline` ("Do not print a new line after the secret")
  suppresses it, verified present in a current `op` at the time of writing (re-check on upgrades). With that flag the child's
  stdout *is* the value, byte for byte, and there is no framing to remove.

  These two are mutually exclusive and **must not be combined**. Stripping one
  line ending from `--no-newline` output deletes a byte the secret owns — every
  PEM key and certificate ends with a newline, so combining them corrupts
  exactly the secrets most likely to be stored. Passing neither and stripping
  one is also lossless, but it infers the framing rather than being told it, and
  its failure mode if a future `op` stops appending is to silently delete a
  meaningful final byte. `--no-newline`'s failure mode is to silently *add* one.
  Whitespace rule §3 decides between them: an over-trim below the parser is
  unrecoverable, and a caller can always trim more than it was given. So the
  option that never discards wins.

  This is the project's first local subprocess, and the whitespace rule covers
  local subprocess output as much as SSH output. `.trim()` is wrong here under
  any variant: a secret whose last byte is a space or tab is legitimate.

- **Timeout drops from 120s to ~15s.** `SECRET_FETCH_TIMEOUT` was 120 seconds
  because a human had to approve a 1Password prompt on a workstation. A service
  account never prompts, so a two-minute wait now only delays the report of a
  failure.

### 2.3 Residual: plaintext in a buffer we do not own

`Output.stdout` is a plain `Vec<u8>`; it is not zeroized on drop. The value is
copied into a `Zeroizing` buffer immediately and the `Output` dropped, but the
original allocation is not scrubbed. This is a real, accepted limitation and is
strictly better than the alternative of `op read --out-file`, which would put
the plaintext on a filesystem. The existing property — the value never reaches a
response, a log, an error or the changelog — is unchanged.

### 2.4 Error model

The four `resolver_*` variants are replaced. `op` communicates failure by exit
status and stderr; stderr is **classified, never forwarded verbatim**, because
it can echo the reference back.

| Condition | Error |
|---|---|
| `op` binary absent, token unset, malformed or rejected | `secret_backend_unavailable` |
| Subprocess exceeded the timeout | `secret_backend_timeout` |
| Any other `op` failure | `secret_backend_failed` |
| Malformed `op://` reference | existing `OpRef::parse` error, unchanged |

Per the project's error rules these are typed variants carrying the cause, not
formatted strings; the MCP envelope is where they become text.

**The taxonomy is deliberately coarse.** `op` exits `1` for every failure, so
the exit status carries no information and classification has to key on stderr
wording. Only the authentication failure is matched, because it is the only one
reproducible without a live service account. Splitting out "vault not granted"
and "no such item" needs a real account to capture their wording first; until
then they arrive as `secret_backend_failed` rather than as a guess that reads
like a fact.

Two properties are verified by test rather than asserted:

- **stderr never reaches the caller.** `op` echoes the reference back in its
  error text — `could not read secret 'op://v/i/f': …` — so the classified
  message is fixed text and the raw stderr is discarded.
- **argv is not a shell.** A reference carrying `; touch /tmp/pwned` reaches
  the child as one argument and nothing executes.

### 2.5 Image and infrastructure

- `docker/mcp/Dockerfile` adds the documented 1Password Alpine repository and
  `apk add 1password-cli`. Verified against `alpine:3.21`: the repository
  resolves, the current `1password-cli` package installs cleanly, and the result is a
  working `op`. **The repository is x86_64 only**, which constrains the image to
  that arch; box1 is x86_64 (Ubuntu 24.04), so this binds nothing today but
  would block an arm64 node from running the image.
- **The `op` binary is 41 MB**, against a current runtime image of roughly 48 MB
  total. This close to doubles the image. Accepted: it is the only supported
  integration path, and the alternative (a Connect server) adds two containers
  and a second credential model.
- Adding a third-party apk repository to the runtime image is a supply-chain
  addition. The key is fetched from `downloads.1password.com` and pinned into
  `/etc/apk/keys` at build time.
- **Deleted infrastructure:** the `resolver` unix account on box1, its `sshd`
  `Match User resolver` block (`UnusedConnectionTimeout`, `ChannelTimeout`,
  `AllowStreamLocalForwarding remote`, `StreamLocalBindMask`), and the
  `/run/hlctrl/resolvers` socket directory and its bind mount. None of it was
  built; it is removed from the plan rather than decommissioned.

---

## 3. Approval — client-enforced

### 3.1 The mechanism, and exactly what it guarantees

`_meta["anthropic/requiresUserInteraction"]: true` is set per tool in the
`tools/list` response. For Claude Code specifically this is stronger than an
advisory hint:

- The tool's permission prompt appears on **every** call, including in
  `acceptEdits`, `auto` and `bypassPermissions` modes.
- No "don't ask again" option is offered.
- **Allow rules matching the tool do not skip it.**
- In `dontAsk` mode the call is denied rather than prompted.
- Under `--permission-prompt-tool`, an `allow` result is converted to a deny.
- One-tap approval is withheld on Remote Control; the full prompt must be
  answered.

It requires Claude Code **v2.1.199 or later**; earlier versions ignore it and
apply the standard permission flow. The server cannot detect or enforce the
client's version.

MCP's own `readOnlyHint` / `destructiveHint` annotations buy nothing here —
Claude Code does not read them, and the request to have the permission engine do
so is closed as not planned. They may still be set for correctness toward other
clients, but no control may depend on them.

### 3.2 Translating the policy table

The existing three-tier gradation survives intact, which is the reason this
replacement is faithful rather than merely smaller:

| Old `auth_policy` | Meaning | New |
|---|---|---|
| `fresh` | New code every call, never rides a window | `requiresUserInteraction: true` — always prompts, un-suppressable |
| `window` | One code opens a sliding window; a burst rides it | Unflagged — ordinary prompt, and "don't ask again" is the session-scoped equivalent of the window |
| `none` | No gate | Unflagged, allowlistable via `mcp__homelab__<tool>` |

Resulting per-tool state:

| Tool | Flag |
|---|---|
| `homelab_which`, `homelab_status`, `homelab_nodes`, `homelab_check`, `homelab_dataset_list`, `homelab_logs`, `homelab_file_list`, `homelab_file_read`, `homelab_secret_list`, `homelab_changelog_list`, `homelab_changelog_show` | none |
| `homelab_file_edit`, `homelab_file_write`, `homelab_file_attrs` | none |
| `homelab_compose` (`up`/`start`/`stop`/`restart`) | none |
| `homelab_changelog_add` | none (D8) |
| **`homelab_compose_down`** | `requiresUserInteraction: true` |
| **`homelab_secret_set`** | `requiresUserInteraction: true` |

`require_reason` is unchanged and remains server-enforced: `compose.up` and
`compose.down` still require a `reason`, still checked before anything else
happens.

### 3.3 Why `down` becomes its own tool

Claude Code's permission rules match on tool name only — `mcp__server__tool` or
`mcp__server__*`. There is no argument-pattern form;
`mcp__homelab__homelab_compose(operation: restart)` is not expressible. So while
`down` and `restart` share one tool, they necessarily share one approval
treatment, and the old table's distinction between them cannot be expressed at
all.

Splitting `down` out is what restores it. The remaining enum
(`up | start | stop | restart`) keeps the bounded-verb property intact: the
operation is still a Rust enum, `service` is still resolved through
`discovery::which`, and `homelab_compose_down` is a fixed command shape with the
same typed holes. This is the one place where the client's permission model
dictates the server's tool surface, and it is worth the extra tool.

### 3.4 Implementation constraint — rmcp must be bumped to 1.8

`rmcp::model::Tool` carries `meta: Option<Meta>`, serialized as `_meta`, in both
1.7 and 1.8. **The macro that sets it does not exist in 1.7.** In
`rmcp-macros-1.7.0`, `#[tool(...)]` accepts only `name`, `description`,
`input_schema` and `annotations`; there is no per-tool `meta` field, and the
`meta` that `#[tool_handler]` accepts is the `ListToolsResult`-level `_meta`,
not the per-tool one. `rmcp-macros-1.8.0` adds `meta: Option<Expr>` to its
`ToolAttribute` and emits `.with_meta(#m)` into the generated tool.

The workspace was on `rmcp = "1.7"`; the bump to 1.8 is **done** and required no
source changes at all — fmt, clippy `-D warnings` and the full workspace test
run are green against it. The fallback of hand-writing `list_tools` to inject
`meta` is therefore not needed and is not taken.

### 3.5 What is genuinely lost

Stated plainly because the threat-model documents must be accurate:

- **Approval is no longer server-enforced.** A caller holding the bearer token
  can drive every write tool with no gate at all: a different MCP client, a
  direct HTTP request, or a Claude Code older than v2.1.199. The OTP could not
  be talked around; this can.
- **Provable human presence is gone.** The "no-`op` consumer host" property of
  `DESIGN.md` §6.2 — a host that cannot mint a code, so a human must paste one —
  has no equivalent.
- **Replay-resistance and single-use are gone**, along with the brute-force
  lockout, the cross-session escalation ceiling and the consumed-code set.

Against that, the prompt is better in one respect that matters for the actual
threat model: `operation-safety-architecture.md` §1 designs against "a capable,
well-intentioned agent that can be wrong", and a prompt showing the resolved
tool and its arguments tells the operator *what* they are authorizing. A TOTP
code proves presence and conveys nothing.

**Scope of client-enforced approval.** It is sufficient for a caller whose client
honours `requiresUserInteraction`, an interactive Claude Code session. A caller
that is not one (a grant principal driven unattended) is gated only by its
grant's `approval` map, and `homelab_docker_exec` reaches any container such a
caller may target (it is unflagged by default and its output is scrubbed of known
secret values; see `docker-exec-without-plan-binding.md`).
`operation-safety-architecture.md` §6 states the reach and the
guards; the two-step `PlanHash` binding is not built.

---

## 4. Threat-model changes

`DESIGN.md` §6.5 currently lists what a compromise of the MCP container yields.
Two entries change:

- **Removed:** the TOTP verifier seed.
- **Added:** a 1Password service-account token with `read_items` on the
  `homelab` vault. Per D1 that vault is the operator's general-purpose one, so
  the token reads **every credential in it** — the Gitea bot tokens, the NordVPN
  service token and everything else stored there — not only the secrets the
  server pushes to nodes. This widens the blast radius of a container compromise
  beyond what the tunnel design accepted, where no 1Password credential existed
  on the host at all.

Mitigations that apply without changing D1: the grant is `read_items` only, so
the token cannot write, delete or share items; revocation is immediate and
independent of the operator's own credentials; and rotation through the web UI
preserves permissions and offers a grace period on the old token. Whether
individual reads are attributable to this service account in the activity log is
**unverified** (§7) and should be established before relying on the log for
incident response.

The invariant in `operation-safety-architecture.md` §6 changes target: it read
"the OTP seed must be unreachable", and becomes the same statement about the
service-account token — unreachable through file reads, compose-file reads and
log tails. The token is delivered as a Docker secret, so `/run/secrets/**` being
denied for every operation covers those reads; `homelab_docker_exec` into the
server's own container is not covered by that rule (see
`operation-safety-architecture.md` §6).

---

## 5. What is deleted

| Path | Lines | Disposition |
|---|---|---|
| `crates/hlctrl-mcp/src/otp.rs` | 2134 | Deleted (≈745 impl + 33 unit tests) |
| `crates/hlctrl-core/src/resolver/proto.rs` | 454 | Deleted — vendored `secrets-agent` wire types, no longer spoken |
| `crates/hlctrl-core/src/resolver/registry.rs` | 297 | Deleted — token issuance, single-active-resolver eviction |
| `crates/hlctrl-core/src/resolver/client.rs` | 239 | Replaced by the `op` backend |
| `crates/hlctrl-core/src/resolver/mod.rs` | 280 | Kept; `Attribute::Otp` and the `?attribute=otp` parse path deleted with the OTP |

Also removed: `AuthPolicy` and `otp_class` from `policy.rs` (`OpPolicy` keeps
`require_reason`); `HlError::{ResolverNotConnected, ResolverUnreachable,
ResolverDenied, ResolverTimeout, InvalidOtp, WriteLocked}`; the `otp` argument
on all six write tools; the `window_expires_at` response field; the OTP
integration tests and the `mint_otp` / `TEST_OTP_SECRET` helpers in
`tests/integration/common/mcp.rs`.

Net: roughly 3,100 lines removed against a few hundred added.

### Environment variables

| Variable | Change |
|---|---|
| `HOMELAB_MCP_OTP_SECRET` / `_FILE` | removed |
| `HOMELAB_MCP_WRITE_IDLE_TTL_SECS` | removed |
| `HOMELAB_MCP_WRITE_ABSOLUTE_CAP_SECS` | removed |
| `HOMELAB_MCP_RESOLVER_DIR` | removed |
| `HOMELAB_MCP_RESOLVER_HOST` | removed |
| `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` / `_FILE` | **new** |
| `HOMELAB_MCP_OP_TIMEOUT_SECS` | **new**, default 15 |
| policy file | `config/server.yaml` in the state clone — governs `require_reason` and its per-project overrides only |

---

## 6. Sequencing

Items at the same level are independent. Each step lands with its own doc
updates per §9, not as a follow-up.

1. **Bump rmcp 1.7 → 1.8** (§3.4) — **done**. Manifest and lockfile only; no
   source changes were needed. Gates step 4.
2. **Service-account backend** — **done**. `op` is in the runtime image, the
   `op_cli` backend replaces the socket client, and `proto.rs` and
   `registry.rs` are deleted. `homelab_secret_set` stops answering
   `resolver_not_connected` and starts working — which it never has.
3. **Delete the OTP** — **done**. `otp.rs`, the `otp` argument, the window
   timers, `AuthPolicy` / `otp_class`, `window_expires_at` and the
   `mcp-session-id` plumbing are gone. `require_reason` and the policy file's
   per-project overrides stay.
4. **Tool split and approval flags** — **done**. `homelab_compose_down` is its
   own tool; it and `homelab_secret_set` carry the flag, asserted against the
   generated `tools/list` rather than trusted to the attribute.
5. **Operational, not code** — outstanding:
   - Create the service account and grant `read_items` on `homelab` (§1 D1).
   - Deliver its token to box1 as a Docker secret and set
     `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN_FILE` in the compose file. Until
     this is done `homelab_secret_set` reports `secret_backend_unavailable`
     and every other tool is unaffected.
   - Allowlist the read tools in the `homelab` plugin's settings so the
     unflagged surface stops prompting, and confirm the flagged two prompt in
     `auto` mode.

---

## 7. Effect on the consolidation plan

`homelab-ctrl-consolidation-plan.md` changes as follows:

- **`secrets-agent` stops being a dependency of homelab-ctrl.** It is not
  necessarily retired as a project — the `homelab` plugin's setup skill still
  reads client IDs and hostnames from 1Password on the *workstation*, and the
  operator's own `secret` client is unaffected. What goes away is hlctrl-mcp's
  dependence on it, and with it the `secret expose` tunnel command
  (an internal issue), the per-item cache configuration, the OTP retrieval
  enhancement, and the protocol version handshake — all four of the listed
  "secrets-agent enhancements" existed only to serve this server.
- **The `infrastructure` row is deleted** (the `resolver` account, its `sshd`
  `Match` block, the resolvers socket directory).
- **The plugin's resolver connect skill is deleted.** MCP registration and OAuth
  setup are unaffected.
- **Sequencing:** step 1 disappears entirely. Step 5 loses "resolver,
  server-fetched OTP, gating configuration" and gains "service-account backend,
  tool split, approval flags". Step 6's "connect skill follows steps 1 and 5"
  becomes unconditional.

---

## 8. Open and unverified

Carried forward deliberately; none blocks the design.

- **Default token expiry** when `--expires-in` is omitted at creation is not
  stated in the documentation that could be reached. Establish it before
  creating the production token, or set `--expires-in` explicitly so the answer
  does not matter.
- **Attribution of service-account reads** in the activity log / Events API is
  unconfirmed. Test empirically: create a test account, read an item, inspect
  the log.
- Unchanged from `file-management-design.md` §8: the size cap value, the default
  mode for new files, the secret storage layout, and snapshot granularity. The
  "resolver token" open decision is closed by deletion.

---

## 9. Sections superseded

These are rewritten as the implementation lands, not before:

| Document | Sections |
|---|---|
| `../DESIGN.md` | §5.2, §5.3 (tier naming), §6.2, §6.3, §6.4 (replaced), §6.5 (§4 above), §9, §10 |
| `../TOOLS.md` | Per-operation policy table, Window timers (deleted), the `otp` argument on six tools, the new `homelab_compose_down` entry |
| `../file-management-design.md` | Status header, §4 tool args, §5 step 2, §6 (replaced), §7 (replaced), §8 |
| `../operation-safety-architecture.md` | §6 (approval mechanism and the invariant's target), §7, §12 rows "Approval" and "Secrets separation" |
| `./homelab-ctrl-consolidation-plan.md` | §1 table, "secrets-agent enhancements", §4 sequencing |
| `../../docker/mcp/Dockerfile` | Runtime env-var header block, runtime package set |
