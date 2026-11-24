# Two caller roles: admin and tenant

> Image pinning described below was removed per the owner's image policy (CLAUDE.md, Image Tags).

Status: **implemented; open points marked.** Written 2026-11-07 against the master of that day
(`9863c21`), and brought in line with the code afterwards. The release it was written against
was never cut; this work ships in the next release instead. Three callers appear in it:
the **admin** (the owner's interactive OAuth sessions and the `hlctrl` CLI), the
**tenant** (grant tokens, `hlg_`) and **trusted automation** (an authenticated operator
client or the static token whose approval gate is `none`, such as agent-sandbox's `dbm`).
The code is the truth where this record and it differ. The per-rule table is in
[`two-caller-roles-disposition.md`](two-caller-roles-disposition.md), where "R" rows are
helper rules and "S" rows are server rules.

## Why

The earlier security review treated every caller as an untrusted agent. It put per-project
allowlists (networks, binds, capabilities, external volumes, images) into node policy
(`nodes/<host>/policy.yaml`). That file is hard to edit, and the helper reading it can't
tell callers apart. The result:

- the owner's own sessions were refused for ordinary sysadmin work;
- every fix needed a config-repo commit;
- the tool was unusable for the owner's stack.

A refused owner falls back to ssh as root, where nothing is checked.

An audit of all the code (not only #339) confirmed three facts:

- **The helper can't tell callers apart.** A request is `{id, method, params}`, with no
  caller identity, and every caller shares one SSH identity.
- **Content allowances exist only in node policy.** Grants cannot express networks, binds,
  capabilities, volumes or images.
- **No approval can lift a node-policy refusal.**

The model this record implements is stated in `CLAUDE.md`, "Who This Tool Serves".

## Roles

Each helper request that judges or touches content carries a `role`, which the
controller asserts:

- **`admin`**: OAuth operator sessions, and the `hlctrl` CLI (always admin). Trusted
  automation (a headless operator client whose gate is `none`, below) is an operator
  session too and carries this role.
  - The helper applies only the floor (below).
  - Everything else is allowed: some of it outright, the risky part behind an approval
    (below). The CLI asks nothing: a human typed the command.
  - The relaxations are **compiled in**. Node policy has no per-role section.
    *(Decision D6: compiled-in, not per-role node-policy sections.)*
- **`tenant`**: grant tokens (`hlg_`). *(Decision D5: name `tenant`; `worker` also
  acceptable.)*
  - The request also carries the grant's resolved allowance: the grant fields merged with
    `server.yaml` `shared`.
  - It carries the grant's project set too, so the helper also refuses exec, logs and
    `secret.*` outside it. That is a second check behind the server's.
  - Inside its project a tenant may do anything: edit, deploy, update, restart, rebuild.
  - Outside it, it is limited to its allowance plus the baseline (the ceiling).

The helper trusts the asserted role. Whoever holds the controller's SSH key is already
root-equivalent on the node, so this moves a compromised controller's ceiling from
"what node policy admits" to "the floor". This is an accepted trade, since ssh as root is
the comparison point. It is a protocol change (`PROTOCOL` bump, schema digests): the new
field goes on the compose run/build/oneshot/config params, the exec params and the
fs/secret params.

## The floor (refused for every role)

These hold even for the owner, because each protects the host or the helper rather than
policing a caller:

1. **Escaping the filesystem:** writes through a symlink or hard link that escapes, and a
   dataset mountpoint outside the policy roots.
2. **Reads and writes of `/proc`, `/sys` and `/dev`** (rule `pseudo_fs`): a read has side
   effects or blocks the helper; a write reconfigures the kernel.
3. **Writes under `.zfs` / `.snapshots`:** a `mkdir`/`rmdir` there creates or destroys a
   snapshot, around the destroy checks.
4. **Mutations of `**/docker/system/**`:** dockerd's live layer store. Pruning has its own op.
5. **Creating or destroying a pool root.**
6. **Set-id bits:** a setuid bit is never set, and setgid and sticky only on a directory;
   writing a setuid or setgid file in place is refused too (a write would keep the bit).
   The weakest entry. It may become an admin approval instead (open).
7. **Helper integrity:** the peer uid, the update signature and staging, config-clone trust
   and sanoid directory trust; and the helper's own files, which no file op changes for any
   caller, the admin's absolute form included (rule `helper_integrity`, `ops::integrity`): its
   binary and install directory (the `helper.update` staging area), the policy file and
   directory (the `update.public_key` with it), the node's pinned `allowed_signers` file
   (`/etc/hlctrl/allowed_signers`, against which `policy.sync` verifies signed commits), the
   config clone, `/var/lib/hlctrl-priv`,
   the packaged units, socket, tmpfiles entry and sshd drop-in, the `hlctrl` login's
   `authorized_keys`, and the helper's credentials, plus any directory above them. Reads stay
   allowed except the credentials. The config repo and `helper.update` are the channels.

**Admin writes outside the project roots and `fs.allow_paths`** (for example `/etc/nginx`)
are **allowed behind approval** (trigger `write_outside_roots`), not floor, excluding the
paths in floor items 2–4 and 7. *(Decision D7.)* Admin reads outside the roots, `/etc`
included, are allowed outright, except the floor's. A tenant has no absolute-path form.

**Reads, by role.** An admin reads inside a `.zfs`/`.snapshots` tree and dockerd's
`docker/system` tree and reads the helper's own files (not its credentials); a tenant
never does. Secret content is write-only for every caller (the secrets floor:
`secret_dir`, `secret_name`, `secret_content`, and `run_secrets` for file paths); see
*Secrets*. `hlctrl_priv::floor::refuses` is the one table of which rule binds
which role and direction.

## Node policy after the change

**Removed:**

- `exec_into_privileged`
- `bind.allow`, `bind.classes`, `bind.profiles`, `bind.global_profiles`, `bind.grants`,
  `bind.write_proxies`
- `compose.grants`
- `compose.networks`

Their content moves to data roots (`bind.allow`, below), grant fields and `server.yaml`
`shared`. There is no compatibility
window: a policy that still sets one fails to load, with an error naming where its content
goes, so the keys are removed from every node policy before the release (the upgrade
record, section 1.5).

**Kept (node facts and the shared floor):**

- `version`, `peer_uid`
- `roots`
- `fs.*`
- `update.*`
- `snapshots.pre_ttl`
- `sanoid`
- `btrfs.subvolumes`

**Data locations are roots.** A location containers bind that is not a project (media,
documents, model stores) is declared as a root with `projects: false`. The elevated set
(`baseline::item::elevated`) counts a bind outside every policy root as reaching the host,
and the roots it reads (`HostRoots`, from `ops::compose::host_roots`) are every root of the
policy, `projects` or not. So a bind inside a data root is an ordinary item for both roles:
the admin is not asked about it as elevated, a tenant's first run seeds it from the running
containers, and it is not pinned to the service's definition. A data root changes nothing
else: it gives no tenant a project or a path (file access still needs an `fs.allow_paths`
entry and, for a tenant, a grant path target), and the file tools write nothing in it
without an `fs.allow_paths` entry. Roots may not nest (`PolicyError::RootsOverlap`), so a
data location above an existing root is merged with it or split around it. The retired
`bind.allow` entries are exactly such locations, and become data roots, not grant binds.

The full mapping is in section 1 of the disposition file. The grant and `server.yaml`
schema as built is in `TOOLS.md` (`homelab_grant_schema`, Configuration); the disposition
file's section 2 is the shape as first proposed.

## Tenant allowances and the ceiling

A tenant's out-of-scope items are allowed when they appear in the grant's allowance or in
the project's **baseline**:

- **What the baseline is:** the **ceiling** the admin set for each service: the
  out-of-scope items a tenant may work up to, never beyond.
- **Admin runs record it.** The helper keeps it as root-owned state on the node, per project.
  It lives on the node because the CLI never goes through the server.
- **It is seeded once** from the running containers when no record exists, by the first
  tenant run that records what it deploys (a one-shot, `start` or `restart` judges with
  the seed and writes none; the seed is written whole). Anything the
  owner built by ssh counts as the status quo, but for its elevated items: the seed
  admits only non-elevated ones (owner decision D12), because a container does not show
  the definition it was started from. For an elevated item the status quo is what an
  admin `up` recorded; it reaches the baseline only through an admin run or
  the admin's `compose.baseline_add` or `_set`.
- **A tenant run never changes it.** A tenant reads the baseline against its render
  (`baseline::ceiling`) and writes nothing: a one-shot, `start`, `restart`, `up` and
  `rebuild` leave the record as it was. A tenant may run with less than the ceiling (drop
  a bind, a device, a capability, `privileged`) and put the item back in a later run,
  up to the ceiling and with no more than it holds; a writable mount made read-only may
  be made writable again. The elevated items still pin to the service's definition
  (D9): an elevated item is admitted only while the definition, the image ignored
  entirely (tag and digest), is the one the admin approved, so restoring it in that
  definition passes and restoring it with another definition field changed is refused
  until the field is back too.
- **Only an admin changes it,** and only on purpose or for what the owner approved:
  an admin `up` of named services replaces the entries of those services (and what they
  depend on) with the render's items (D33: an approved admin `up` adds its new items), and
  leaves every other entry as it was; a `start` or `restart` and a one-shot record
  nothing of their own. Three admin-only ops change the record and report a structured
  `BaselineChange` (project, service, what was added and removed, whether the definition
  pin moved) each, with a `dry_run` the server shows the owner before asking once:
  `compose.baseline_set` (the service's current rendered definition becomes its ceiling),
  `compose.baseline_add` (an item joins it; also what the server sends after an approval)
  and `compose.baseline_remove` (an item leaves it). The tools are
  `homelab_compose_baseline_set`, `_add` and `_remove`, operator-only (never grantable).
- **A read op exposes the baseline**, for visibility.

Granularity:

- **Per service:** everything a service carries. That covers binds (resolved source + rw),
  volume mounts (name + rw) and network attachments (name). It also covers capabilities,
  namespace modes, security options, devices, the log driver, and unknown keys (key path +
  value).
- **Per project:** project-level objects. That means network and volume definitions and their
  drivers, top-level secrets/configs, and include/extends paths.
- **Why per service:** with per-project granularity, a tenant could add a new service to the
  admin's traefik network or give it the admin's `NET_ADMIN`.
- **The shared-network case is a grant default instead:** a new service behind traefik is
  covered by `server.yaml` `shared.nodes.<node>.networks`. For example,
  `[net-traefik, net-internet]`.
- **Renaming a service leaves it without a baseline.** The new name has no entry, so the
  tenant is refused until an admin run or a grant field gives it one; the old name's entry
  stays, unused, until an admin run drops it.

**Elevated items** are everything root-equivalent or host-reaching, and nothing more, one
compiled-in definition (`baseline::item::elevated`). An elevated item asks the admin when
it is new and is lost to a tenant when the service's definition changes, so an over-broad
set costs usability:

- `privileged`; an unconfined `security_opt`;
- a `cap_add` of `ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_PTRACE`, `SYS_BOOT`,
  `SYS_TIME`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF`, `PERFMON`, `MAC_ADMIN`,
  `MAC_OVERRIDE`, `SYSLOG`, `MKNOD`, `LINUX_IMMUTABLE` or `SYS_RESOURCE`; and of `NET_ADMIN`
  or `NET_RAW` when the service shares the host's network (`network_mode` `host`, another
  container's, or a `service:` chain ending at one). In the container's own network
  namespace (a WireGuard, Tailscale or VPN client) those two are contained. Any other
  capability is not elevated, but is still an out-of-scope item: a tenant needs an
  allowance or a baseline for it, and an admin is asked through `triggers.other`;
- every host namespace: `pid`, `ipc`, `uts`, `userns`, `cgroup`, and network `host`,
  another container's network, or a `network_mode: service:` chain ending at one of those
  (a share of a sibling with a network of its own is no item);
- `devices` and `device_cgroup_rules`;
- any docker socket bind, in any mode;
- any bind whose source is one of `/`, `/etc`, `/root`, `/boot`, `/usr`, `/var/lib/docker`,
  `/run`, `/proc`, `/sys`, `/dev`, in any mode, or is outside the node's policy roots (every
  root, so `fs.allow_paths`, whose entries lie beneath a root, is inside them). A
  read-only bind of `/etc/localtime`, `/etc/timezone`, `/usr/share/zoneinfo`,
  `/etc/ssl/certs`, `/etc/ca-certificates`, `/etc/pki/ca-trust`, `/etc/hostname` or
  `/etc/machine-id` (or beneath one) is not elevated: public, non-secret data a container
  reads to agree with its host. A writable bind of one is;
- a writable `docker/system` bind, a socket proxy's docker socket (either tier, any
  image), block or overlay volumes,
  `use_api_socket`, `build.privileged`, shared propagation and writable recursive binds.

The server's `shared` section refuses an elevated key by this same definition
(`baseline::item::elevated_allowance`, in the helper's library).

The server sends a tenant's allowance as one entry per grant rule (and one for the server's
`shared` set), each with the rule's own `services`, never merged (`hlctrl-mcp`
`role::resolve_allowance`). The helper judges each entry on its own: an item is admitted by
one entry that applies to its service and admits it, whatever image the service runs, and
an entry's `secret_mounts` widens only that entry's own binds (`compose/decide/tenant.rs`
`Fields::secret_bind`). No allowance field names an image.

Per role:

- **Tenant:** a baseline elevated item is pinned by the service's definition (minus the
  image tag and digest) and holds only while the service builds nothing (nor runs an image
  another service of the project builds). The image's content is never checked: nothing is
  pulled, inspected or compared to a digest, so the service takes whatever its tag names
  after the next `pull`; changing its repository is a definition change. A writable bind over the
  project's own compose files or the `.env`/`env_file`s compose reads is never admitted,
  by the baseline or an allowance. Nor does the baseline admit a path that reaches
  another project's `secrets/` (`floor:secret_dir`, `floor:foreign_secret`,
  `floor:scan_limit`) or a writable mount above another mount's source
  (`writable_contains_mount`): those take a grant's `binds` with `secret_mounts` in the same allowance entry.
- **Admin:** the pin doesn't apply. An admin's change to a service with an elevated item
  (an env var, a `build:` service) leaves that item established and asks nothing, and the
  admin's run records the new definition.

## Approval

Approval is decided by the server per call, from the content, not per tool. The server
renders the project before and after the change (`docker compose config`) and computes
what is new against `shared` + baseline.

- **Nothing new out of scope:** the call runs, with no prompt (for example, adding an env var,
  on a service with an elevated item too).
- **`start` and `restart`** run the containers that exist and deploy nothing new: they ask
  nothing and record nothing.
- **Named services:** an `up web` asks about, and records, only the services it deploys
  (`web` and what it depends on) and the project's items; a whole-project `up` covers
  every service. A one-shot asks about its own service only, and the helper records
  nothing for it: only the items the admin approved reach the baseline.
- **New item, admin:** asks for approval. On approval the item joins the baseline, so later
  runs don't ask again.
- **New item, tenant:** refused, unless the allowance covers it. A tenant never prompts.

This applies to file edits and to compose ops (an `up` after a change made some other way).

The other admin approvals are listed in section 3 of the disposition file, including:

- elevated compose content;
- exec into a privileged container;
- operating on the server's own project (self-target, trigger `self_target`): a lifecycle
  verb that would stop or recreate the server's own service
  (`HLCTRL_MCP_SELF_SERVICE`) stays refused, with a pointer to `hlctrl compose`, because
  the helper kills compose when the server's channel drops; `pull`, the other verbs on
  other services of the project, and file, exec and secret mutations ask;
- `dataset_share`;
- `file_attrs` on a root;
- non-`pre-*` rollback/destroy.

### How the server asks

It picks one gate per request, from what the client declared: at `initialize` (up to
2025-11-25) or in the request's own `_meta` (2026-07-28). The admin role's auth configuration
can force or forbid a gate.

1. **Form elicitation,** when the client declares `elicitation`. This is Claude Code. In a
   session it is one call that waits for the answer; on 2026-07-28 the call returns the form
   and the client retries it with the answer. A `cancel`, a `decline` and (in a session) no
   answer all count as not approved. A declined or cancelled reply carries no `content`.
2. **A `homelab_approve {approval_id}` tool flagged `anthropic/requiresUserInteraction`,** for
   a client that honours the flag. The unflagged call returns `approval_required` with the
   id and a summary of what's new, built by the server. The server holds the pending call
   briefly.
3. **An approval link** for every other client, including Claude Desktop and claude.ai
   connectors, where neither 1 nor 2 is documented. The result would carry a URL to the
   server's own approval page, where the owner approves under an OAuth login the server
   checks itself. **Not built:** the server has no approval page and no OIDC client, so
   `link` is a gate name the configuration accepts and a session on it has no usable gate
   (see *No usable gate* below). Whether to build it is open.

Measured on a current Claude Code at the time of writing (devbox test with a stub MCP server; re-check on upgrades):

| Situation | Elicitation | Approval flag |
|---|---|---|
| Interactive | real dialog, waits for the human | prompts even when the tool is allow-listed |
| Interactive bypass mode | not tested | not tested |
| Headless `-p`, every mode (default, acceptEdits, auto, `bypassPermissions`, `--dangerously-skip-permissions`, dontAsk, `--permission-prompts none`) | cancelled in about 8 ms | denied; the call never reached the server |

- **Headless operator clients.** Headless Claude Code declares elicitation and cancels it,
  so under `auto` it can never approve, and `approve_tool` cannot help it either: the
  flagged `homelab_approve` call is denied before it reaches the server, because the
  prompt needs an interactive human. Interactive and headless sessions share the OAuth
  `client_id` and `clientInfo.name` unless the headless one gets its own client. A
  headless client that is trusted automation (dbm) maps to `none` (D19, below); an
  untrusted one has no gate that can ask, and `unavailable` decides.
- **Declared capabilities:** `elicitation: {form, url}` for directly configured servers. The
  docs say form only through a claude.ai connector.
- **The one documented bypass:** a user's own `Elicitation` hook can answer silently. For
  the admin role that is the owner's own config, and it is accepted.

Spec churn:

- **MCP 2026-07-28** has no `initialize`, no session and no server-to-client request, so a
  server cannot send `elicitation/create` to it. A call that needs the human returns an
  `InputRequiredResult` (`inputRequests`, `requestState`) and the client retries the same
  call with `inputResponses`. The server serves it (see *MCP protocol version*).
- **Claude Code negotiated 2025-11-25** in the test of the session design.
- **rmcp (the server's SDK)** serves every revision it knows, 2024-11-05 through 2026-07-28, and
  supports both ways to ask:
  - `Peer<RoleServer>::create_elicitation` and the typed `elicit` / `elicit_url`, behind
    cargo feature `elicitation`, for a session;
  - `InputRequiredResult`, with `Peer::supported_elicitation_modes()` reporting the modes a
    session's client declared (a 2026-07-28 request declares them in its `_meta`).
- **Waiting is safe in a session.** Nothing times out a tool call that waits on an
  elicitation, and the in-flight keep-alive (15 s pings) keeps the session alive. A proxy in
  front may still cut a long request; this is unverified. On 2026-07-28 nothing waits on the
  server: the held call is retried by the client.

### Choosing the gate

The server decides per request, in this order:

1. **`approval.gate.clients[<oauth client_id>]`**, if set. The OAuth `client_id` is the only
   client identity the server can trust, since Authelia issues it. For the static token,
   **`approval.gate.static_token`**, if set.
2. **`approval.gate.default`**, if not `auto`.
3. **`auto`:**
   - `elicitation`, if the client declared form elicitation (`elicitation.form`, or the
     empty `elicitation: {}`; `url` alone does not count), at `initialize` or, on 2026-07-28,
     in the request's `_meta`;
   - otherwise `approve_tool`, if the client's self-declared `clientInfo.name` is in
     `honours_flag`;
   - otherwise `link`.

   The self-declared name only selects among gates. It never skips one, and it never
   selects `none`.

- **Per-call choice when `auto` offers both** (owner decision D20). When `auto` picks
  elicitation for a client whose name is in `honours_flag` (interactive Claude Code), the
  session can use both elicitation and `approve_tool`, and each ask chooses between them:
  elicitation when the whole summary fits the client's dialog, at most
  `approval.gate.elicitation_max_lines` lines (default 3), none wider than 76 columns (an
  80-column terminal less the dialog's border, a non-ASCII character counted as two);
  otherwise `approve_tool`. Measured on a current Claude Code at the time of writing (re-check on upgrades), the elicitation dialog shows
  only the first three lines of a message, cuts each at the terminal width and cannot be
  expanded, while the `homelab_approve` prompt shows its whole `summary` input, wrapped.
  A summary whose detail the dialog would hide is never sent to elicitation. A gate forced
  by `clients`, `static_token` or `default` stays forced, and a call still asks once.

Further rules:

- **`homelab_approve` is listed only in sessions that can use `approve_tool`:** its gate,
  or the per-call choice above (D20). The F7 rule for `always` tools is unchanged: in a
  per-call session they keep the flag and get no server gate.
- **A mismatched summary can be retried** (D20). An agent copies the summary byte for
  byte, and a model was measured miscounting a long run of repeated characters, so a
  real approval was rejected. When `homelab_approve`'s summary differs (same caller),
  `approval_mismatch` carries the stored summary in its `data` and the call
  stays held, for at most two mismatches; the third discards it (`approval_stale`). An
  altered summary is never accepted. This cannot show the owner different text: the owner
  approves on the `homelab_approve` call's own client prompt, which shows what the agent
  sent, and the server runs the call only when that is the stored text, so a retry with
  the returned text shows the owner exactly what runs. A caller mismatch
  returns no summary and does not count. The caller is the OAuth subject and client, not an
  MCP session: any session of the same caller can answer.
- **No fallthrough:** a decline or cancel is final, and it never falls through to another
  gate.
- **Changing a client's gate is config only.** If elicitation misbehaves in practice,
  switching that client to `approve_tool` needs no release.
- **One call, one prompt.** A call gathers every reason it needs (the tool's `always`
  mode, `self_target`, `exec_privileged`, `write_outside_roots`, `root_itself`, new
  compose items) and asks once, listing them all, before it acts. The approval covers
  exactly what it listed, and every listed item joins the baseline. The summary is
  capped (6144 bytes in all, 256 bytes an item line, 2560 bytes for the new-items section;
  a file write's diff gets at most 40 lines and 2560 bytes: `approval/summary.rs`
  `SUMMARY_MAX`, `ITEM_MAX`, `ITEMS_MAX`, `DIFF_LINES`, `DIFF_MAX`): a new item it cannot show in full is left out of the
  request, stays unapproved and is asked about again next time, and the summary says how
  many were left out. Elevated items are listed first; if one of them would be left
  out, the call is refused (`approval_unavailable`, reason `too_many_items`) and the
  change has to be split, so no elevated item is approved unseen. A tool whose call can
  find a reason of its own is never advertised with the approval flag, so the client's
  flag prompt never comes beside the server's; the flag stands for the server's gate only
  on the `always` tools that have no other reason. Flagging depends on the tool and the
  client's declared gate, never on the call, so `tools/list` stays consistent.
- **No usable gate** (`link` selected, which is not served, or `link` without an OAuth
  subject, as for the static token): `approval.gate.unavailable` decides, by why the
  call asks (owner decisions D13 and D17). `dynamic` decides a call that asks only
  because a trigger fired, `always` one whose reasons include its tool's `always` mode.
  `allow` runs the call unasked with an audit row `no_gate_available` listing the
  reasons and an `approval_warning` in the result naming the key; `refuse` answers
  `approval_unavailable`. The defaults are `dynamic: allow` (D13) and `always: refuse`
  (D17): a session with no usable gate also loses the client flag, so an irreversible
  `always` tool (dataset destroy and rollback, snapshot destroy, grant create, helper
  update) would otherwise run with nobody asked. `unavailable` is written only as the
  map; the scalar form `unavailable: allow` or `unavailable: refuse` that D13 wrote is
  refused at load, as is any other retired form in `server.yaml` (a former tool name as
  an `approval.tools` key included).
- **`none`: trusted automation approved upstream** (owner decision D19). agent-sandbox's
  `dbm` mints, updates, revokes, shows and validates devbox grants as an operator, with a
  client-credentials OAuth token and no elicitation (the grant and audit tools need an
  operator signed in with OAuth, `admin_caller`; the static bearer is refused them, so
  `static_token: none` matters only for the non-administration tools); the human
  approves the devbox at its creation, upstream of these calls. With the grant tools
  `always` and `unavailable.always: refuse` (D17), its calls would be refused
  `approval_unavailable`. The gate `none` asks nothing for any reason (an `always` tool,
  a trigger, new compose items): the call runs, writes an audit row `approved_upstream`
  naming the client, and its content items join the baseline as approved, since the
  upstream approval stands for them. Only an authenticated identity selects it:
  `approval.gate.clients.<client_id>: none` or `approval.gate.static_token: none`.
  `default: none` is refused at load (it would run every unlisted session unasked), a
  grant never has it (tenants never prompt), and `clientInfo.name` cannot select it. A
  `none` session lists no `homelab_approve` and advertises no `requiresUserInteraction`.
  A headless operator client is `none` or has no gate that can ask; mapping it to
  `approve_tool` would only get its flagged call denied. The `clients` key is matched
  against the client id the server reads from the verified access token: the `client_id`
  claim, else `azp` (`oauth-resource-server`, `token.rs` `client_id_of`). That dbm's
  Authelia client-credentials token carries it under the key written in `server.yaml` is
  **unverified: not yet done** (upgrade record, 1.9).

### MCP protocol version

The server serves every revision rmcp knows, 2024-11-05 through 2026-07-28
(`HomelabServer` does not override `supported_protocol_versions`). The approval design
holds on both kinds of revision, for the admin (operator) path:

- **Up to 2025-11-25** a client opens a session with `initialize`. The gate is chosen from
  that `initialize`; elicitation and the keep-alive are server-initiated requests; a
  session's peer receives `tools/list_changed`.
- **2026-07-28** has no `initialize`, no session id and no server-to-client request. Each
  request carries `io.modelcontextprotocol/protocolVersion`, `/clientInfo` and
  `/clientCapabilities` in its `_meta` (rmcp refuses one that omits them, `-32602`) and
  `server/discover` is answered. The gate is chosen from that `_meta`. The elicitation
  gate holds the call in the pending store and returns an `InputRequiredResult`
  (`inputRequests: {"approve": <the form>}`, `requestState` the held call's id); the
  client retries the same tool with the same arguments, `requestState` and
  `inputResponses.approve`. The retry takes the held entry once, only for the caller that
  was asked, and only for the same tool and arguments; it runs on `accept` with
  `approve: true`, and a decline, a cancel or an accept that does not approve is final
  (`approval_declined`). An unknown, expired, used or restart-lost state is
  `approval_expired`, another caller's state or a different call `approval_mismatch`, and a
  call whose effect changed since it was asked `approval_stale`. The held entry lives
  `pending_ttl`; a caller holds at most 64 (`too_many_pending`). There is no keep-alive
  (nothing is in flight while the client decides) and so no timeout outcome.
  `tools/list_changed` reaches a 2026-07-28 client through `subscriptions/listen` (only the
  `toolsListChanged` filter is accepted), whose open request is recorded like a session,
  bounded the same way.

The pending store is bound to the caller (OAuth subject plus client_id), not to a session;
the static token and the unauthenticated mode each share one caller key. A grant (tenant)
is never asked by a server gate on any revision; the notification channel above is the only
thing that differs for it. The two paths are tested against rmcp's own client and over HTTP;
neither has been run against a real MCP client, and the owner will test live.

### Approval configuration (`server.yaml`)

The defaults below are the ones the code ships (`approval/config.rs`, test
`defaults_are_the_documented_ones`); an absent section gives exactly these. Owner decisions
settled the `unavailable` split (D13, D17), the `none` gate (D19) and the per-call choice and
`elicitation_max_lines` (D20). The remaining defaults (the trigger table, the `tools` table,
the TTLs) are the implementation's; the owner's explicit agreement to them is not recorded
(open, below).

```yaml
approval:
  gate:
    default: auto              # auto | elicitation | approve_tool | link (never none)
    honours_flag: [claude-code]
    clients: {}                # oauth client_id -> elicitation | approve_tool | link | none (D19)
    static_token:              # the static token's gate, `none` included (D19); unset: default
    pending_ttl: 5m            # 30s..1h
    link_ttl: 10m              # not shorter than pending_ttl
    unavailable:               # a call no gate can ask for (D13, D17); a map only
      dynamic: allow           # allow | refuse: a call a trigger made ask
      always: refuse           # allow | refuse: a call of an `always` tool
    elicitation_max_lines: 3   # lines the elicitation dialog shows (D20)
  tools: {}                    # tool -> always | dynamic | never; overrides approval::DEFAULT_MODES
  triggers:                    # what `dynamic` asks about (admin; for a tenant these are refusals)
    new_network: unshared      # unshared | any | never: a network not in `shared` and not in the baseline
    new_bind: outside_project  # outside_project | any | never: once per new bind source
    elevated: ask              # ask | never: privileged, root-equivalent caps, host namespaces, docker.sock, devices, binds outside the roots
    write_outside_roots: ask
    exec_privileged: ask
    self_target: ask
    root_itself: ask           # homelab_file_attrs on a policy root itself
    secret_delete: ask
    dataset_props: ask         # homelab_dataset_create with a property a tenant could not set
    other: ask                 # every other new out-of-scope compose item
shared:                        # one "typically allowed" set: the admin isn't asked; tenants may attach
  nodes:
    nas: {networks: [net-traefik, net-internet]}
```

The compiled-in `tools` modes (`approval::DEFAULT_MODES`, held to the registered tools by
a test):

- **`always`:** `homelab_compose_remove`, `homelab_file_remove`, `homelab_secret_set`,
  `homelab_dataset_destroy`, `homelab_dataset_set`, `homelab_dataset_share`,
  `homelab_dataset_rollback`, `homelab_snapshot_destroy`, `homelab_sanoid_set`,
  `homelab_sanoid_remove`, `homelab_docker_image_prune`, `homelab_helper_update` and the
  four grant-changing tools (`homelab_grant_create`, `_revoke`, `_extend`, `_update`).
- **`dynamic`:** `homelab_compose`, `homelab_compose_run`, `homelab_docker_exec`,
  `homelab_file_write`, `homelab_file_edit`, `homelab_file_attrs`, `homelab_file_rename`,
  `homelab_secret_generate`, `homelab_secret_copy`, `homelab_secret_delete`,
  `homelab_secret_wire`, `homelab_dataset_create`.
- **`never`:** everything else, `homelab_approve` included (its handling is fixed and not
  configurable).

Per mode:

- **`always`** advertises `requiresUserInteraction` on the tool for a session whose client
  asks by that flag, and otherwise routes every call through the session's gate (the F7
  rule above). A trusted-automation (`none`) session is asked nothing.
- **`dynamic`** asks only when a trigger fires.
- **`never`** doesn't ask.
- **Each approved item joins the baseline,** so it asks once. An item the summary could not
  show is not approved and is asked about again.
- **`shared` is the one set both roles read:** the admin is not asked about what it
  holds, and a tenant may attach it. It refuses an elevated key by the helper's own
  definition (`elevated_allowance`), so a slip there cannot hand every grant host root.
- **A `homelab_file_write` summary** (the write's path and the compose items it adds) lists
  an owner, group or mode change passed with the write as a `chown <owner>:<group>` /
  `chmod <mode>` line in its detail, so the owner approves the attributes as well as the
  content.

## Secrets

The rule for every role: **no tool returns a secret value.** The admin does full secret
administration without seeing one. Public material is readable. Commits C9 to C12 and
S13 of the server plan (`two-caller-roles-server-plan.md`) built this; today:

- **One exact-match scrub over every tool output (C9):** the helper's `ops/scrub.rs`
  `Secrets` builds the set in one place and applies it to logs (Docker logs as they
  stream, and Loki lines through the `secret.scrub` op, with the container they came
  from), exec and one-shot output, compose run and build output, the `compose.config`
  errors and `host_paths`, the baseline view, inspect and file reads; each value is also
  matched in its JSON-escaped forms. Its values are the content of every file under a
  project's `secrets/`, the value of every assignment in a `secrets/` file that parses as
  dotenv, and a container's own values of the env names those files assign. Which set:
  - an op on a project uses that project's set. The admin's compose ops add, in full,
    every env file its compose files name in another directory's `secrets/`; a tenant's
    add only what the project's containers hold of those files, since a tenant writes its
    own compose files and naming a file must not test a guess against it;
  - an op on a container uses its project's set, plus what the admin wired into it from
    another directory's `secrets/` (its mounts, and of its env files the values it holds);
  - an op outside every project (a host journal, a container in no project) uses the
    node-wide set, the admin's only; a tenant is refused (`tenant_scope`).
  A project's own set that cannot be built refuses the op rather than answer
  unscrubbed. The node-wide set and what a container gets from beyond its project are
  lenient: what cannot be read is skipped with a warning and the result says
  `scrub_incomplete`. The scrub is best effort against re-encoded output, and a rotated
  value is no longer scrubbed from history; the guarantee is that no tool has a read path
  for a value. A scrubbed read cannot be the base of a write (`scrubbed_file`).
- **Interpolation from the project's own `secrets/` is allowed (C10):** an `include`
  `env_file` or `--env-file` directly in it is rule `secrets_source`, for both roles,
  since the scrub covers the values it supplies. Interpolating from another directory's
  `secrets/`, or from a subdirectory of the project's own (which the scrub reads only
  best-effort), stays refused for every caller (`secrets_interpolation`).
- **Private keys are found by content (C11):** a file holding a `PRIVATE KEY` block is
  refused `secret_content`; certificates (`*.pem` without a key) and `id_*.pub` are
  readable. The name floor keeps `acme.json`, `.htpasswd`, `*.key`, `*.ppk`, `*.jks`,
  `*.keystore`, `*.p12`, `*.pfx` and `id_*` other than `.pub`. The helper's
  `hlctrl_priv::floor` is the one list, case-insensitive, and the controller calls it.
- **Secret admin without values (C12, S13):**
  - `homelab_secret_list` returns kind, size, mode, owner, group and value lengths
    (per key for an env file), never content.
  - `homelab_secret_delete` deletes a whole file or one env key, after a `pre-`
    snapshot (trigger `secret_delete` for an admin).
  - `homelab_secret_check` resolves an `op://` reference and reports what it is, without
    writing: the dry run before `homelab_secret_set`.
  - `homelab_secret_wire` writes an `X_FILE` or `env_file` entry into a service, so a
    value is never interpolated into a compose file.

## Tenant exec into a privileged container

Grant field `exec_privileged`:

- **Default `false`, settable `true`,** since some containers need it.
- **Why that's acceptable:** the ratchet and the grant scope keep the container itself from
  gaining new host reach (binds such as `/etc`, new capabilities), so a privileged
  container stays confined to what the admin set up.
- **Migration:** today's node default (`exec_into_privileged: true`) changes for tenants, so
  the upgrade record lists the grants that need the field.

## Compose standards

The owner's compose standards (KB `docker-best-practices.md`, *Homelab compose
standards*; `docker-network-isolation.md`) are enforced by the server, keyed on
the caller's role, never on node policy:

- **Tenant:** an error finding refuses the compose-file write, the secret wiring
  or the `up`/`rebuild` (`denied`, rule `standards`), unless an exception in
  `server.yaml` `standards.exceptions` covers it.
- **Admin:** every finding is a warning in the response; nothing is refused, so
  a migration can pass through non-compliant states. Findings appear in an
  approval prompt the call raises anyway and never raise one.

The checks need what only the helper reads (raw compose files, the
`${PROJECT_BASE_PATH}` an included file sees), so `compose.config` reports them
additively; the judging is one function in `hlctrl-core` that the MCP server
and the CLI share. Configuration is a `standards` section of `server.yaml`, with
no node-policy keys. Contract: operation-safety §8.9, TOOLS.md *Compose
standards*, `homelab_usage` `standards`.

## Docs that carry the contract

These describe the result; each changes in the same commit as the code it describes:

- `crates/hlctrl-core/docs/service-usage.md`: split by role. For an admin a refusal is the
  floor and anything else asks; for a tenant a refusal is final and the owner grants an
  allowance.
- `docs/operation-safety-architecture.md` §1, §6 and §8: tenant rules plus the floor, and
  the approval contract.
- `DESIGN.md` §5.4, §6.2, §6.3 and §6.5.
- `node-privileged-helper.md` §2.2 and §10.
- `file-management-design.md` §3.5.
- `setup.md`: the policy schema, the `approval` and `shared` sections, the gate per client.
- `TOOLS.md`: the approval mechanism, the error codes and the grant fields.

## Open

- **The approval defaults** (the trigger table, the compiled-in `tools` modes, the TTLs)
  are the implementation's; the owner's explicit agreement to them is not recorded here.
  D13, D17, D19 and D20 are settled.
- **The `link` gate** (an approval page behind an OIDC login) is not built. A session on
  it has no usable gate and `approval.gate.unavailable` decides. Whether to build it, or to
  retire the gate name, is undecided.
- **Setuid/setgid** as a floor entry or an admin approval (floor item 6).
- **A hash prefix or fingerprint in `homelab_secret_list`.** Not provided.
- **The release that preceded this work was abandoned** and never cut. This work lands in the
  next release; the upgrade record for the combined change is `two-caller-roles-upgrade.md`.

Settled with the owner:

- **D5:** the tenant role is named `tenant`. **D6:** the admin relaxations are compiled in.
  **D7:** admin writes outside the roots ask. **D12:** the baseline seed admits no elevated
  item. **D13, D17:** `approval.gate.unavailable` is a map, `dynamic: allow`,
  `always: refuse`. **D19:** the `none` gate. **D20:** the per-call gate choice and the
  retry of a mismatched summary.
- **Q5:** secret values stay hidden for both roles, and public keys and certs are readable.
- **Q7:** `exec_privileged` defaults to false and can be allowed.
- **Q11:** values are scrubbed instead of refused.
- **Elicitation:** both gates are built, and the owner chooses in practice.

Checked against the live stack (read-only audit, 2026-11-09; the per-node facts are the
upgrade record's Appendix A):

- **Compose keys:** every top-level and service-level key the owner's projects use is one
  `compose::keys` knows, so the `unjudged_key` rule refuses no key in use today. Closed.
- **dbm's token claim:** Authelia's client-credentials token for dbm is a JWT (`RS256`,
  `at+jwt`) with `client_id: dbm-manager` and no `azp`; the server reads `client_id` first
  (`oauth-resource-server` `client_id_of`), so the gate key is `dbm-manager`. Its scopes are
  an `scp` array, which the server reads by default. Closed.
- **Data roots:** the nodes' `bind.allow` paths are shared data locations behind about 25
  projects' binds. Declared as `projects: false` roots, their binds are not elevated;
  undeclared, each would be. This is node layout, recorded above under *Node policy after
  the change*.
- **The elevated set** in use: the docker socket (proxies, runners, watchtower, a devbox),
  devices (`/dev/dri`, `/dev/kfd`, `/dev/kvm`, a serial adapter), `SYS_ADMIN` on one
  service, and a few binds outside any data location (`/var/lib/gha-*`, a directory at the
  filesystem root, `/var/log/journal:ro`). No `privileged` and no host namespace anywhere.
