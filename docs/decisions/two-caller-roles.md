# Two caller roles: admin and tenant

Status: **design agreed in direction; open points marked.** Written 2026-11-07,
against master 0.4.0 (`9863c21`). 0.4.0 is not released, and it will not be released
until this lands. The per-rule table is in
[`two-caller-roles-disposition.md`](two-caller-roles-disposition.md), where "R" rows are
helper rules and "S" rows are server rules.

## Why

The 0.4.0 security review treated every caller as an untrusted agent. It put per-project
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

- **`admin`**: OAuth operator sessions, and the `hlctrl` CLI (always admin).
  - The helper applies only the floor (below).
  - Everything else is allowed: some of it outright, the risky part behind an approval
    (below).
  - The relaxations are **compiled in**. Node policy has no per-role section.
    *(Decision D6: compiled-in, not per-role node-policy sections.)*
- **`tenant`**: grant tokens (`hlg_`). *(Decision D5: name `tenant`; `worker` also
  acceptable.)*
  - The request also carries the grant's resolved allowance: the grant fields merged with
    `server.yaml` `grant_defaults`.
  - It carries the grant's project set too, so the helper also refuses exec, logs and
    `secret.*` outside it. That is a second check behind the server's.
  - Inside its project a tenant may do anything: edit, deploy, update, restart, rebuild.
  - Outside it, it is limited to its allowance plus the baseline (the ratchet).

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
2. **Reads of `/proc`, `/sys` and `/dev`:** read side effects, or a read that blocks the
   helper.
3. **Writes under `.zfs` / `.snapshots`:** a `mkdir`/`rmdir` there creates or destroys a
   snapshot, around the destroy checks.
4. **Mutations of `**/docker/system/**`:** dockerd's live layer store. Pruning has its own op.
5. **Creating or destroying a pool root.**
6. **Setting setuid/setgid bits:** the weakest entry. It may become an admin approval instead.
7. **Helper integrity:** the peer uid, the update signature and staging, config-clone trust
   and sanoid directory trust.

**Admin writes outside the project roots and `fs.allow_paths`** (for example `/etc/nginx`)
are **allowed behind approval**, not floor, excluding the paths in floor items 2–4.
*(Decision D7. The disposition draft had kept them as floor, under Q6.)* Admin reads
outside the roots, `/etc` included, are allowed outright.

## Node policy after the change

**Removed:**

- `exec_into_privileged`
- `bind.allow`, `bind.classes`, `bind.profiles`, `bind.global_profiles`, `bind.grants`,
  `bind.write_proxies`
- `compose.grants`
- `compose.networks`

Their content moves to grant fields and `server.yaml` `grant_defaults`.

**Kept (node facts and the shared floor):**

- `version`, `peer_uid`
- `roots`
- `fs.*`
- `compose.pull_budget_secs`
- `update.*`
- `snapshots.pre_ttl`
- `sanoid`
- `btrfs.subvolumes`

The full mapping and the proposed grant and `server.yaml` schema are in sections 1–2 of
the disposition file.

## Tenant allowances and the ratchet

A tenant's out-of-scope items are allowed when they appear in the grant's allowance or in
the project's **baseline**:

- **What the baseline is:** the set of out-of-scope items an admin established.
- **Admin runs record it.** The helper keeps it as root-owned state on the node, per project.
  It lives on the node because the CLI never goes through the server.
- **It is seeded once** from the running containers when no record exists. Anything the
  owner built by ssh counts as the status quo.
- **It only shrinks for tenants.** Every tenant run intersects the baseline with the current
  render and writes the smaller set back. A tenant may remove an item, but once removed it
  never comes back for a tenant. It may not add a new one.
- **Only an admin run grows it.**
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
  covered by `server.yaml` `grant_defaults.nodes.<node>.networks`. For example,
  `[net-traefik, net-internet]`.
- **Renaming a service drops its baseline.** The tenant is then refused until an admin run
  or a grant field restores it.

Root-equivalent baseline items pin the **image repository** (not the tag), so a tenant
can update the image but can't swap a different image into the admin's `privileged`
service.

## Approval

Approval is decided by the server per call, from the content, not per tool. The server
renders the project before and after the change (`docker compose config`) and computes
what is new against `grant_defaults` + baseline.

- **Nothing new out of scope:** the call runs, with no prompt (for example, adding an env var).
- **New item, admin:** asks for approval. On approval the item joins the baseline, so later
  runs don't ask again.
- **New item, tenant:** refused, unless the allowance covers it. A tenant never prompts.

This applies to file edits and to compose ops (an `up` after a change made some other way).

The other admin approvals are listed in section 3 of the disposition file, including:

- elevated compose content;
- exec into a privileged container;
- operating on the server's own project (self-target, today a refusal pointing at ssh);
- `dataset_share`;
- `file_attrs` on a root;
- non-`pre-*` rollback/destroy.

Separately, `server.yaml` gains an `operator_approval` override per tool.

### How the server asks

It picks one gate per connection, from what the client declared at connect time. The admin
role's auth configuration can force or forbid a gate.

1. **Form elicitation,** when the client declares `elicitation`. This is Claude Code: one call
   that waits for the answer. A `cancel`, a `decline` and no answer all count as not
   approved. A declined or cancelled reply carries no `content`.
2. **A `homelab_approve {approval_id}` tool flagged `anthropic/requiresUserInteraction`,** for
   a client that honours the flag. The unflagged call returns `approval_required` with the
   id and a summary of what's new, built by the server. The server holds the pending call
   briefly.
3. **An approval link** for every other client, including Claude Desktop and claude.ai
   connectors, where neither 1 nor 2 is documented. The result carries a URL to the server's
   own approval page. The owner approves there under OAuth, which the server checks itself,
   and the agent retries with the id. This is the strongest gate, and it works in any
   client.

Measured on Claude Code 2.1.319 (devbox test with a stub MCP server):

| Situation | Elicitation | Approval flag |
|---|---|---|
| Interactive | real dialog, waits for the human | prompts even when the tool is allow-listed |
| Interactive bypass mode | not tested | not tested |
| Headless `-p`, every mode (default, acceptEdits, auto, `bypassPermissions`, `--dangerously-skip-permissions`, dontAsk, `--permission-prompts none`) | cancelled in about 8 ms | denied; the call never reached the server |

- **Declared capabilities:** `elicitation: {form, url}` for directly configured servers. The
  docs say form only through a claude.ai connector.
- **The one documented bypass:** a user's own `Elicitation` hook can answer silently. For
  the admin role that is the owner's own config, and it is accepted.

Spec churn:

- **The current MCP revision (2026-07-28)** replaces server-initiated `elicitation/create`
  with a multi-round-trip retry.
- **Claude Code negotiated 2025-11-25** in the test.
- **rmcp 1.8.0 (the server's SDK):** support for either form is **unverified**.

## Docs to change with the code

- `crates/hlctrl-core/docs/service-usage.md`: the intro currently tells every caller that
  a refusal is final and not to ask for relaxation. Split it by role: for admin, a
  refusal is the floor and anything else asks; for a tenant, the current wording stands.
- `docs/operation-safety-architecture.md` §1 and §8: the default-deny rules become
  tenant rules plus the floor.
- `DESIGN.md` §5.4, §6.3 and §6.5.
- `node-privileged-helper.md` §2.2 and §10.
- `file-management-design.md` §3.5.
- `setup.md`: the policy schema.
- `TOOLS.md`: the approval mechanism, the error codes and the new grant fields.

## Open

- **Q5, secret values in admin transcripts.** Proposed: keep values out of transcripts for
  both roles; narrow the filename rule so that public certs and `.pub` files are readable.
- **Q7, exec into a privileged container.** The grant field `exec_privileged` would default to
  `false`. Today `exec_into_privileged` defaults to `true` for everyone, so existing grants
  that rely on it break until the field is set.
- **Q11, a tenant running a project whose compose interpolates from `secrets/.env`.**
  Proposed: scrub the values from the returned render instead of refusing.
- **The live-stack audit is pending** (`/home/user/handoff-live-stack-audit.md`): what the
  real nodes use, to check the floor, `grant_defaults` and the elevated set.
- **rmcp elicitation support**, and which protocol revision the server negotiates.
- **The 0.4.0 upgrade record** (`security-review-upgrade-steps.md`) and the handoff are
  superseded for the node-policy parts once this lands. Rewrite them then.
