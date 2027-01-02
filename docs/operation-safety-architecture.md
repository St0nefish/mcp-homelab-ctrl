# Operation Safety Architecture

**Status:** Contract. Extends `DESIGN.md`.

Defines how `hlctrl` exposes operations to an AI agent over MCP: the layering, the
operation catalogue, and the controls on command construction, secrets, host
paths and irreversible actions. The node side (the privileged helper, its wire
protocol, its policy file) is specified in
`docs/node-privileged-helper.md`; this document is the safety contract
those pieces implement.

---

## 1. Threat model

There are two callers, and the controls differ by caller (the model is stated in
`AGENTS.md`, *Who This Tool Serves*; the design record is
`docs/decisions/two-caller-roles.md`):

- **Admin** (first-class): the owner's interactive OAuth operator sessions and
  the `hlctrl` CLI (always admin). The tool exists to give the owner better
  sysadmin control than ssh does, so the baseline is ssh as root: an admin is
  refused only the **floor** (§7.1, §8.2, §8.5 class Keep), the host-safety
  rules that bind every caller. Everything else is allowed; the risky part of
  it asks the owner once (§6) and is then remembered in the project baseline
  (§8.7).
- **Tenant**: a grant token (`hlg_`, described below), for a headless agent
  (for example one in a sandboxed dev environment such as agent-devbox's devboxes) working one project
  unsupervised. Inside its projects it may do
  anything. Outside them it is contained by its grant's allowance plus the
  server's `shared` set and the project's baseline (the ceiling the admin set: what
  the admin set up stays usable, the tenant may run with less and put an item back
  up to the ceiling, nothing new is added beyond the grant). A tenant is never asked: a refusal is final.
- **Trusted automation**: an authenticated operator OAuth client or the static
  token whose approval gate is `none` (§6, *Gates*), such as agent-devbox's `dbm`, a devbox manager
  that mints grants for headless agents. It is an admin that asks nothing; every would-be ask is audited
  `approved_upstream` and its content items join the baseline.

The actor the controls are designed against, for a tenant and for an admin's
session alike, is a **capable, well-intentioned agent that can be wrong**: it
misreads an instruction and targets the wrong object, takes a destructive action
to verify a code path, or is steered by content it read. The tenant's
containment rules (§8.5, §8.6, §8.7) exist for that caller and never apply to the
admin.

A deliberately hostile agent is **out of scope**. Controls whose only purpose is
to stop a hostile insider are not built; controls that stop mistakes becoming
permanent are the priority. The operator stays in the loop: the tools whose
effect cannot be undone or that write secrets ask the owner's approval
(§6), through the client's gate or the client's own flag. Where this document
says a rule refuses, it names the caller it refuses: `admin`, `tenant`, or the
floor that binds both.

**The boundary is the closed operation set.** Every operation on a node is a
typed request to the node helper (`hlctrl-priv`, §2) with a fixed shape. No
operation runs a caller-chosen program or takes a caller-chosen flag, so a
mistake lands on a typed refusal rather than an arbitrary root command. The
helper runs as root and holds the node's privilege; the controller holds none.
There is no sudo grant, no shell session and no port forward between the
controller and a node.

**Client-side approval prompts are not a boundary the server can rely on in
general.** The server cannot observe whether one occurred, and a prompt
displays the agent's arguments rather than resolved consequences. Approval
(§6) is decided by the server and, for most clients, asked by it; for a
client that asks on the approval flag, the flag stands for the
server's gate on the `always` tools. Every other control in this document is
enforced server-side (controller or helper) and assumes no prompt occurred.

**Grant principals narrow the caller, not the operation set.** A grant token
(`/mcp/grant`, DESIGN.md §6.1) restricts a caller to the operations and
resolved targets its spec lists, and nothing outside its rules is
discoverable to it: a call is first checked on the names it gives, before
any node is asked, and every refusal, by name or after resolution, is the
same `forbidden_by_grant` whether the target is out of scope or does not
exist. The check runs on the controller, after a tool resolved its
arguments and before it acts, and every grantable action takes the
authorization's witness (`authz::Authorized`); a grant name is matched
exactly, a path component-wise after the helper resolved it and the path
guard cleared it, and a dataset component-wise (descendants included) after
the node's helper listed it under exactly that name. A name acts on
everything it denotes: every match must be in scope, and a match set is
never narrowed to the part the grant covers; `homelab_docker_exec` and
`homelab_docker_copy_in`, which act on one running container, require only the
container the name resolves to, and every candidate of an ambiguity, to be in
scope. The dataset, snapshot
and file operations, the destructive ones included, can each be granted on a
single dataset (and its descendants) or path rather than a whole node. A rule
may also list an op class (`@read`: every grantable op that changes nothing,
resolved at each call), and a spec may carry `deny` rules (an op list, or
every op, on a node, project, root, container, path or dataset) that are
evaluated after the allow rules and always win: a deny only narrows what the
grant may do, and its refusal is the same uniform `forbidden_by_grant`
(DESIGN.md §6.1, TOOLS.md *Grant enforcement*). The
compose lifecycle operations and log reads on a compose project or on
single containers (a container rule allows compose only on named services
whose containers, and for `up`/`start` whose dependencies' containers, it
covers; `down` needs a project or root rule); a node
rule grants one on everything on the node, and only explicitly, except
`docker.exec` and `docker.copy_in`, which a node rule never grants (only a
container, a project or a root rule), and `compose.oneshot`, `compose.job`,
`job.read` and `job.remove`,
which only a
project or a root rule grants. A grant's calls run as a tenant: every helper request carries a
`tenant` role with the call's projects and the allowance the controller
resolved from the authorization (DESIGN.md §6.1): the `compose` allowance of
each of the grant's rules covering the project, narrowed by its `services`,
plus `server.yaml` `shared` for the node, and `exec_privileged` from an exec
rule that sets it. `shared` refuses every elevated item at load, so it
cannot widen every grant to host root, and a grant's bind at or above a
projects root is refused when the grant is written unless it sets
`secret_mounts`. Grants are minted, revoked and updated
only by an operator signed in with OAuth (each mutating call asking for approval), every
tool call (operator or grant) leaves an audit row with its resolved target and
decision, and a grant's spec can switch the §6 approval flag off or on per tool
for that grant (in the spec or in a rule; never per target).

**Two callers, judged by role.** Every helper request that judges or touches
content carries the caller's `role`, which the controller asserts and the
helper trusts (whoever holds the controller's SSH key is already
root-equivalent on the node). An **admin** (OAuth operator sessions and the
`hlctrl` CLI: the owner as sysadmin) is refused only the floor: the
host-safety floors of §7.1 and §8.2 and the compose findings no caller gets
past (§8.5, class Keep); every other compose rule admits an admin, and the
risky part of what it admits is the server's to ask about (§6). The floor, which
binds both callers, is: writes that escape through a symlink or hard link, and a
dataset mountpoint outside the policy roots; any operation on `/proc`, `/sys`
and `/dev`; writes under `.zfs` and `.snapshots`; mutations of
`**/docker/system/**`; creating or destroying a pool root; the setuid bit (and
setgid or sticky on a non-directory); and the helper's own integrity
(`helper_integrity`: its binary, policy, policy signers file, state, units and
credentials, and the update signature, peer-uid, config-clone, node-policy
signature and sanoid-directory trust checks).
An admin's write to a path no `fs.allow_paths` entry covers (outside every
policy root, for example `/etc/nginx`, or in a root the entries leave out) is
not floor: it asks the owner (trigger `write_unlisted_path`, §6), and an admin's read outside the roots is allowed except where the floor
refuses it. A **tenant**
(a grant token) is contained to its projects: the compose rules refuse
whatever its project reaches outside its own directory, secrets, networks and
volumes unless its allowance admits the item, and what the helper cannot vouch
for between check and verb (class Strict) is refused to it whatever it holds.
Node policy holds no per-caller rule.

**Not defended against:**

- What an admin's compose content does: the owner may mount any host path and
  run elevated services (§8.5, §8.6); the server's approval (§6) is the only
  check on it beyond the floor.
- What a tenant's service does with its allowance. For a tenant the bind
  policy (§8.5) stops a host-path escape, such as binding `/etc`, and the
  compose capability check (§8.6) refuses `privileged: true`, `cap_add`, host
  namespaces, unconfined `security_opt`, `device_cgroup_rules`, `group_add` and
  GPU device requests unless its grant's allowance admits them. The compose
  file is writable through the file tools, so a tenant can change the command
  or image of a service its allowance admits items for and use them: nothing
  limits the image or the command beyond the allowance itself (no image is
  pinned: AGENTS.md, "Image Tags"). An admin-approved elevated item in the
  baseline is held to the service's definition, image repository included,
  but not to the image's content (§8.7). Images, environment and commands
  are not otherwise judged.
- A secret deliberately given to a container (`env_file`, compose `secrets:`,
  always from that project's own `secrets/` or an ancestor project's, §8.5 rule 3):
  it can be revealed through `homelab_docker_exec` (whose output scrub covers those
  `secrets/` files and controller-named env values, best-effort),
  `homelab_compose_run` (the same `secrets/` files, and the service's values of
  the variables they assign) or the container's own logs. The
  secrets floor (§7) keeps secret values out of what the helper returns; it does
  not reach into a container.
- **Secrets logged by an application to its own stdout** surface through the
  logs tool, from `docker.logs` or from Loki's history of it. Not filtered.
  Loki also holds each node's host journal, which `homelab_logs` returns the
  same way, unfiltered, to a caller holding `logs.host_read` on the node.

---

## 2. Layering

Each layer knows only about the one below it.

```text
MCP tool / CLI command          crates/hlctrl-mcp, crates/hlctrl-cli
  -> core logic                 crates/hlctrl-core (files, fs, discovery, locks), crates/hlctrl-compose
    -> helper client            hlctrl_core::priv_client (PrivClient, PrivSession)
      -> SSH relay channel      one session channel per connection, as the `hlctrl` account
        -> relay                `hlctrl-priv relay`: bytes to /run/hlctrl-priv.sock
          -> helper             `hlctrl-priv serve`, root, one process per connection
            -> typed op         JSON-RPC method with typed params (closed set)
              -> exec / syscall fixed argv, or native openat2/getdents/flock
```

| Layer | Responsibility | Key types |
|---|---|---|
| **Surface** | MCP tools and CLI commands; request validation at the handler boundary | `HomelabServer` tools, `hlctrl` subcommands |
| **Core** | Compose the op sequence for a tool (sessions, snapshots, validation); controller-side early checks; redaction | `files::apply`, `files::remove`, `files::secrets`, `fs::*` managers, `NodePolicy` |
| **Client** | Typed calls to a node's helper; session and lock handling; error classification | `PrivClient`, `PrivSession`, `Op` |
| **Transport** | A pooled SSH session as the `hlctrl` account; each connection is one relay channel | `SshRunner`, `SessionPool`, `SshError` |
| **Relay** | Copies bytes between the channel and the helper socket; parses nothing | `hlctrl-priv relay` |
| **Helper** | Peer check, node policy, path resolution, floor, locks, bind check, exec | `hlctrl-priv serve` |
| **Audit** | Durable record of what ran and why | changelog (controller), helper journal log, structured logs |

The `hlctrl` account's only command is the forced command `hlctrl-priv relay`
(sshd `ForceCommand`); forwarding of every kind is off for it, and its key
carries `restrict,from="<ranges>"`. The helper accepts a connection only from
the policy's `peer_uid` or root (`SO_PEERCRED`). No controller code path runs a
command of its choosing on a node: `SshRunner::run_remote*` is not used by the
ctrl surface.

**The wire surface is a closed enum.** The helper's method set is the `Method`
enum in `crates/hlctrl-priv/src/proto/method.rs`; an unknown method is
`unsupported_operation`. A tool cannot reach a node operation that is not in
that enum, and an operation in that enum cannot take a verb, flag or program
from its caller.

---

## 3. Command construction

The helper builds every child process from fixed argv fragments and typed
values (`exec::Cmd`): static `&'static str` fragments, plus validated newtypes
that each become exactly one argv element. There is no shell. An element that
would start with `-` is refused unless it follows a `--` the builder emitted,
and every caller-derived operand follows `--` where the program honours it.
Program paths are compiled in per platform, never taken from `PATH` or policy.
Children run with a cleared environment and no inherited descriptors beyond the
ones named in their argv.

Distinct escapes are closed, and closing one does nothing for the others:

1. **Shell metacharacters** (`.; rm -rf /`) — there is no shell between the
   helper and the program, and no ctrl-surface code builds a remote command
   string.
2. **Flag injection** (a value read as an option) — `--` before operands, and a
   refusal of any element that would start with `-`.
3. **The target program's argument semantics** — `zfs destroy 'a@b%c'` ranges,
   `docker` references, `systemctl status 'foo*'`-style globbing. Closed only by
   per-operation knowledge: each operation has its own newtype (`DatasetName`,
   `SnapshotName`, `ContainerRef`, `Since`, `ImageRef`, …) whose grammar is
   matched to the target program.

Fixed argv shapes also make destructiveness a property of the operation, not of
its argument. No operation can emit `zfs destroy -R`, `-f`, `create -p` or
`snapshot -r`; only `zfs.destroy` and `zfs.rollback` emit `-r` on a mutating
verb, each with its own preconditions (§9.4). A clippy ban on path-taking
`std::fs` calls and on process spawning outside one module keeps the helper's
own code on this discipline (`docs/node-privileged-helper.md` §6.4).

`SshRunner::run_remote*` still takes a `&RemoteCmd` (`hlctrl_core::remote_cmd`),
so a `format!`-built string does not compile; the ctrl surface has no production
caller of it, and `AGENTS.md` (*Node Operations*, *The raw SSH transport*) governs any
code that adds one. `RemoteCmd` has no sudo support: `frag!` rejects a `sudo` token at
compile time.

---

## 4. The operation catalogue

An operation is a helper method with typed params and result. An MCP tool is
a controller-side composition of one or more operations. Each operation
declares, in `docs/node-privileged-helper.md` §11:

- its params (validated newtypes and enums; closed value sets are Rust enums);
- the lock keys it takes (§9.3 of the same document);
- whether it streams content;
- its safety notes (what it refuses).

### 4.1 Mutation class

Every operation falls in one class. The class is a property of the verb:

| Class | Meaning | Operations |
|---|---|---|
| Read-only | Changes nothing | `kube.{list,pod,logs,stats,diff,job_list}`, `meta.*`, `helper.update_status`, `lock.session`, `lock.status`, `sanoid.get`, `path.*`, `dir.list`, `file.read`, `secret.{env_keys,list,scrub}`, `zfs.{pools,list,snapshots,holds,diff,get,resolve_path,destroy_keys,rename_keys}`, `btrfs.{filesystems,usage,subvolumes,subvolume_show,snapshots,destroy_preflight}`, `proc.*`, `nfsd.clients`, `docker.{ps,container_inspect,container_detail,image_inspect,logs,image_ls,df,networks,volumes,container_labels}`, `compose.{discover,locate,config,ps,baseline,drift,networks}`, `host.ref_scan`, `storage.identify`, `system.stats` |
| Reversible | A pre-operation snapshot can undo it (§5) | `file.write`, `file.attrs`, `file.remove`, `file.rename`, `dir.create`, `dir.remove`, `dir.remove_tree` (admin only; on a node with no snapshot backend nothing undoes it, and the response says so), `secret.set`, `secret.env_set`, `secret.generate`, `secret.copy`, `secret.delete` (the file and secret tools take the snapshot); `zfs.rename` (renaming back undoes it; session-only, admin only); `dir.rename` (a project directory or btrfs subvolume renamed in its projects root; renaming back undoes it; admin only, refused while anything holds it) |
| Recoverable by hand | Changes configuration or running state; not snapshotted | `zfs.create`, `btrfs.subvolume_create`, `zfs.set`, `zfs.inherit`, `zfs.share`, `zfs.snapshot` (with or without a hold on the new snapshot), `zfs.hold` (`zfs.release_hold` removes it), `sanoid.set`, `sanoid.remove` (the file is replaced atomically; the result and changelog entry carry the before/after section), `kube.apply` (the earlier manifests applied again undo it, but for what `prune` deleted), `kube.scale`, `compose.run` (all verbs), `compose.build`, `compose.baseline_add`, `compose.baseline_set` and `compose.baseline_remove` (admin only; each changes the record, which an admin run or the tenant ratchet rewrites), `compose.baseline_forget` (admin only; deletes the record of a project that no longer exists, and the next admin run records one anew), `docker.network_remove` (only a network nothing is attached to; `compose up` of its project recreates it), `secret.dir_ensure` (creates an empty `secrets/` only when missing), `policy.sync`, `helper.update` (Debian: the previous binary is kept as `<binary>.prev` and the new one is synced to disk and renamed over the old atomically; the downloaded file is signature-verified before it runs. NixOS: starts `nixos-upgrade.service`, whose previous system generation stays bootable) |
| Irreversible | Nothing undoes it | `zfs.destroy`, `zfs.rollback`, `zfs.destroy_snapshot`, `btrfs.subvolume_delete`, `btrfs.snapshot_delete`, `zfs.release`, `zfs.release_hold` (the tag can be placed again, but an unheld snapshot is open to the snapshot reaper and to a destroy as soon as the hold is gone), `zfs.unshare`, `zfs.unmount`, `nfsd.unlock_filesystem`, `docker.image_prune`, `docker.volume_remove` (the volume's data), `kube.remove` (the application can be applied again; its PersistentVolumeClaims are kept), `kube.job_remove`, `kube.exec` and `kube.job_start`, `docker.exec` and `compose.oneshot` (the command's effects in the container, and through its mounts, are unknown to the server), `compose.job_start` (the same, and the container is left behind); `docker.copy_in` (the file it replaces is gone from the container, and what the container does with it is unknown to the server); `compose.run` `down`/`rm`/`rmi` remove containers or images; `docker.container_remove` kind `job` (the job's logs and exit status go with the container, and nothing restores them; its volumes stay) |

`btrfs.snapshot` takes a read-only snapshot and is recoverable by hand.
Classify by whether an action can be undone, not by whether it deletes bytes:
outbound effects such as pushing to a remote or rotating a credential are
irreversible. An outbound request that only reads (the Loki query of
`homelab_logs`, the wiki search of `homelab_changelog_search`) changes nothing
on either side and is read-only. The wiki search sends the wiki only the
query and the filters, validated first, and its bearer token.

`zfs.unshare`, `zfs.unmount`, `zfs.release` and `nfsd.unlock_filesystem` are
session-only: they run only inside a `lock.session` that holds the destroy
hierarchy (§9.4), so they are reachable only as steps of the dataset destroy,
or of a rename: `zfs.rename` is session-only too, and its set (`zfs.rename_keys`)
holds the source's whole destroy set.
`zfs.release_hold` releases one hold outside a session, under EX on the
snapshot's dataset; the dataset policy must allow a destroy there, and the
tool that reaches it (`homelab_snapshot_destroy` with `release_hold`) carries
the destroy's approval flag.
The helper serves no op that expires an NFS client.

`policy.sync` is the one op in which the helper runs `git`: a fixed argv (`fetch`, `rev-parse
FETCH_HEAD^{commit}` once to pin the fetched commit, `merge-base --is-ancestor` so that only a
fast-forward of the installed commit is applied, `cat-file blob <commit>:<policy path>` to
validate the fetched policy, then, only if it passed and names the running policy's
`peer_uid`, `reset --hard <commit>` and a read-back of the live file that must match the
validated blob, else a reset to the installed commit; on a node with
`/etc/hlctrl/allowed_signers`, a signature check by `ssh-keygen -Y` sits between the
ancestry check and everything else) in the node's own clone of the state
repo (`homelab-state`), under
an exclusive `flock` on its `.git`, the remote taken from the clone's config and never from
the request, with the credentials file read by a get-only helper passed per command. When
no clone exists and the unit's `HLCTRL_CONFIG_URL` names the repository, the same op first
makes the clone (`git clone --depth 1 --filter=blob:none --sparse`, `sparse-checkout set
--no-cone /nodes/<host>/`, the repository URL a validated `https://`, `ssh://` or `file://`
value from the unit's environment and the host read from the configured policy path), and
removes nothing but an empty directory. The
helper validates syntax and host facts; authorship it checks only on a node that pins
signing keys. There the fetched `nodes/<host>/` tree must equal the installed one or the
tree of a non-merge commit in `installed..fetched` that touches `nodes/<host>/` and
carries an SSH signature from a pinned key, else the sync is refused and nothing changes
(`validation_failed`, reason `commit_signature`; a signers file that is empty or unsafe, or
below an unsafe directory, is `denied`, rule `config_signers`). It is a floor of the helper (helper integrity) and binds
both roles; an admin gets past it by signing a commit that touches `nodes/<host>/` with a
pinned key, or by redeploying `allowed_signers` through the node's provisioning, never by
a node-policy edit. A node with no signers file does not verify
(`docs/decisions/signed-node-policy.md`). Only the human admin writes the
configuration in the state repo (`nodes/<host>/policy.yaml` among it), and the controller
never does: the server's token (`HL_STATE_TOKEN`) can push to the repo, so what keeps the
controller off the configuration is the write guard every controller commit passes
(`GitRepo::land_tool_commit`: only `changes/`, `baseline/` and `proposals/`, else `write_refused`;
`docs/filesystem-privileges.md`, clone mode). The nodes' tokens are read-only. It takes no
parameters and is served even when the node policy is broken.

`helper.update` is the one op in which the helper replaces its own binary, and the one that
fetches over the network. Its request carries a version (`X.Y.Z`) and nothing else: the
releases URL, asset name, key and binary path are the node's, and the op exists only when
the node's policy opts in with an `update` section. On Debian a fixed `curl` argv (`https`
only, curl follows no redirect and expands no URL pattern, a size cap, no `.curlrc`, the
download token, if any, from a root-only file passed on a pipe) fetches the release asset
and its raw Ed25519 signature. The one redirect followed is GitHub's, from `github.com` to
its asset storage host: the helper checks the target against a compiled-in host list and
fetches it once more, without the token; any other redirect is refused; the signature must
verify against the policy's pinned public key before the downloaded file is executed; the
staged file then runs through the same ownership checks as any program, as `--version` and
`check-policy` on the node's own policy; only then is the current binary copied to
`<binary>.prev` and the new file renamed over it. Any failure removes the staged files and
leaves the installed binary. A downgrade is refused. The pinned key is in the node policy, so
it is as protected as write access to the configuration in the state repo (and, on a node
that pins signing keys, as the keys in its `allowed_signers`). On NixOS the op runs `systemctl reset-failed nixos-upgrade.service` and `systemctl start
--no-block nixos-upgrade.service`, and nothing from the request reaches either command.

### 4.2 Data-flow class

| Class | Meaning |
|---|---|
| Read | Content returns to the agent (after controller-side redaction, §7) |
| Write | The agent supplies the content |
| Write by reference | The agent supplies a pointer; the server resolves it |

`homelab_secret_set` is write by reference: the tool takes an
`op://vault/item/field` reference, the server resolves it through the
1Password CLI with its own service-account token, and the value never enters the
agent's context. The value is resolved before the lock session opens, held in a
zeroizing buffer, and streamed to the helper (`secret.set` / `secret.env_set`);
the helper never returns it.

`homelab_secret_check` is the dry run of that write (admin sessions only, not
grantable, mode `never`): it resolves the reference the same way, applies the
same transform and env-value check, and returns the value's length and whether
it is a single line, with no node call, no lock and no write. The value is
dropped inside the shared function and appears in no response, log, error or
audit row.

`homelab_secret_generate` and `homelab_secret_copy` take no value at all: the
helper draws a random value (`secret.generate`, from `getrandom`) or reads one
project's secret and writes it to another's on the same node (`secret.copy`),
and returns stats only. No value, and no digest of one, crosses the wire.
`homelab_secret_list` reports kinds, attributes and value lengths from the
helper's `secret.list`, and `homelab_secret_delete` removes a secret or one env
key (`secret.delete`); neither reads a value out.

### 4.3 Parameter contract

- **Closed value sets are Rust enums.** No value outside the set is expressible.
- **Named objects are resolved against an enumeration** wherever one exists, and
  the supplied string is a lookup key: the value reaching the helper's command
  is the one the helper discovered. A hostile string fails to match and yields
  not-found.
  - Compose projects resolve against the helper's own project enumeration
    (`compose.discover`); services against the project's rendered services;
    containers against `docker ps -a`; datasets and snapshots against `zfs list`.
  - The MCP tools resolve a service or container through discovery on the
    controller (`homelab_which`) before calling the helper.
  - Wildcards (`*`, `?`, `[`) are rejected, never expanded.
- **Where no enumeration exists** (an arbitrary path), the path grammar and the
  path policy (§8) carry it.
- **Values become validated newtypes at the handler boundary.** A raw `String`
  from a request travels no further than a few lines before it is a parsed type
  or an error.
- **Fail closed; never sanitize.** Reject a bad parameter rather than stripping
  characters and continuing.

### 4.4 Tools and operations

The MCP tools (`crates/hlctrl-mcp/src/main.rs`; arguments, responses and error
codes are in `TOOLS.md`) and the helper operations each is built from. "Session"
means the tool opens a `lock.session` and holds it across the operations listed.

| Tool | Helper operations | Class |
|---|---|---|
| `homelab_nodes` | none (inventory) | read |
| `homelab_which`, `homelab_status` | `docker.ps`; a project with no container `compose.locate` and `meta.policy_get` (the root's path); `homelab_which` with detail per project also `docker.ps` (its containers' compose labels), `compose.locate`, `compose.config`, `compose.drift` (as the caller's role), `meta.policy_get` only to make a located directory absolute (a tenant's, or a project without a labelled container), and `storage.identify` for the project directory and its `.env` (no policy, no role); a path query `compose.discover`, the operator's `docker.ps` of every container (the labelled project directories), those per project in scope, and `storage.identify` for the path (no policy, no role; a tenant's only inside its project directories, its answer kept only when the canonical path stays inside) | read |
| `homelab_describe` | as `homelab_which` detail for the project, and `file.read` (the `.env`, for its keys), `compose.baseline`, `secret.scrub` (a service definition); `docker.networks` or `docker.volume_ls` (an operator's network or volume), `docker.volumes` (a tenant's); `zfs.get`, `zfs.snapshots`, `compose.discover` (a dataset) | read |
| `homelab_check` | `compose.ps`, `docker.container_inspect`, `docker.image_inspect`; registry manifests are fetched by the controller | read |
| `homelab_logs` | container logs from `docker.ps` (resolution) and `docker.logs`; or, for history and filtered reads, `docker.ps` and then a controller-side read of Loki. Host journals (no service) are read from Loki alone. Loki is queried by the controller over HTTP, read-only, from typed selectors; it involves no helper op | read |
| `homelab_inspect` | `docker.ps` (resolution), `docker.container_detail`, `meta.policy_get` (the env's redaction rule, only when a value is shown whole) | read |
| `homelab_dataset_list` | `zfs.pools`, `zfs.list` (the whole subtree of the pool or `parent`, for `child_count`), `zfs.get`, `btrfs.*` reads, `meta.policy_get` | read |
| `homelab_dataset_for_path` | `meta.policy_get`, `zfs.resolve_path` (judged as the caller's role) | read |
| `homelab_file_read` | `path.resolve`, `file.read`; a directory listing `dir.list`; addressed by `root` in a projects root, `compose.discover` for the enclosing project | read |
| `homelab_file_edit`, `homelab_file_write` | read: `path.resolve`, `file.read`; for a compose file `compose.locate`, `compose.config{candidate}`. Write, in a session on the project: `zfs.resolve_path`, `zfs.snapshot` (or `btrfs.subvolume_show`, `btrfs.snapshot`), `compose.config{candidate}` again, `file.write`, `file.attrs` for differing attributes | reversible |
| `homelab_file_attrs` | session: snapshot as above, `file.attrs` | reversible |
| `homelab_file_write` with `kind: dir` | session: snapshot, `dir.create` (one level; `parents` is never sent) | reversible |
| `homelab_file_remove` | session: snapshot, `file.remove`; with `kind: dir`, `dir.remove` (empty directories only); with `kind: dir` and `recursive` (admin only, never grantable), first `dir.remove_tree` as a dry run outside the session (its entry count and size go into the approval prompt), then in the session the snapshot and `dir.remove_tree`, which judges every entry (path policy, every floor rule, the helper's own files, nested mounts, hard links, policy roots, the entry and depth bounds) before it removes any, and removes nothing when one is refused; symlinks are removed as links; after the removal `path.stat` reads the path back (`exists`; still there is `verify_failed`) | reversible (through the `pre-` snapshot; none on a node without a snapshot backend); approval |
| `homelab_file_remove` with `preflight: true` | `path.resolve`, `path.stat`; plus `dir.list` for an empty-directory removal and `dir.remove_tree` with `dry_run` for a tree. No session, no snapshot, no changelog entry: it is the removal's reads and nothing else, and a refusal the removal would make comes back as `would_refuse` in an `ok` result | read |
| `homelab_file_rename` | session: snapshot, `file.rename` | reversible |
| `homelab_secret_list` | `secret.list` | read |
| `homelab_secret_set` | session: snapshot, `secret.set` or `secret.env_set`, `file.attrs` | reversible; approval |
| `homelab_secret_check` | none (the controller resolves the `op://` reference; admin sessions only, §4.2) | read |
| `homelab_secret_generate` | session: snapshot, `secret.generate`, `file.attrs` | reversible |
| `homelab_secret_copy` | session holding both projects: snapshot of the destination, `secret.copy`, `file.attrs` | reversible |
| `homelab_secret_wire` | `compose.locate`, `path.resolve` (the secret exists), `file.read`, `compose.config` of the file as it is and as edited (no new item); then as `homelab_file_edit`: `compose.config{candidate}`, session: snapshot, `compose.config{candidate}` again, `file.write` | reversible |
| `homelab_secret_delete` | `path.resolve` and, for one key, `secret.env_keys` (it must exist); session: snapshot anchored on the secret, `secret.delete`; then `secret.list` reads the key or file back (still there is `verify_failed`) | reversible (by the snapshot); approval (admin, trigger `secret_delete`) |
| `homelab_secret_*` with `app` | `kube.secret_list` (scope and directory); snapshot of the dataset that holds the manifests, when the policy knows it; `kube.secret_{set,generate,copy,delete}` | reversible (by the snapshot), or recoverable by hand without one; a delete asks the admin |
| `homelab_secret_delete` with `preflight: true` | `path.stat` and, for one key, `secret.env_keys` only. No session, no snapshot, no changelog entry, no `secret.delete`: it is the delete's reads and nothing else, so it asks the admin nothing. A refusal the delete would make (`symlink`, `kind`, `hardlinked`) comes back as `would_refuse` in an `ok` result, and a secret or key that is not there as `would: nothing`; the answer is path, kind, size and key names, never a value | read |
| `homelab_dataset_create` | `zfs.create`; on btrfs `btrfs.subvolume_create` | recoverable by hand; approval (admin, trigger `dataset_props`, only when the create gives an admin-only property) |
| `homelab_project_route` | `docker.networks`, `compose.config` (dry runs), `file.read`, `file.write` (traefik's compose, under its lock with a `pre-` snapshot), `compose.run` `up` of traefik's service, `docker.ps` and `docker.container_detail` of each container that is not running (the approval and the journal name one that needs the network; the removal goes ahead), `docker.network_remove` | recoverable by hand (the edit is snapshotted; the network is recreated by `up`); approval (admin, trigger `rp_change`); not grantable |
| `homelab_project_create` | by the node's filesystem: ZFS `zfs.resolve_path`, `dir.list`, `zfs.create`, `sanoid.get`/`sanoid.set`; btrfs `path.resolve`, `btrfs.subvolume_show`, `dir.list`, `btrfs.subvolume_create`, `file.attrs`; directory `path.resolve`, `dir.list`, `dir.create`; then `file.write` (`.env`, `compose.yaml`), `secret.dir_ensure`, the route ops, `compose.config` | recoverable by hand (an empty dataset, subvolume or directory and files the call wrote); approval (admin, triggers `write_unlisted_dataset`, `dataset_props`, `rp_change`); grantable on a root or project rule, no route |
| `homelab_service_create` | `compose.locate`, `file.read`, `compose.config` of the project and of the candidate file (as the caller); by the node's filesystem and each `data` entry: `zfs.resolve_path`, `zfs.create`, `sanoid.get`/`sanoid.set`, `btrfs.subvolume_create` or `dir.create`; `file.write` (seeded files, with `fragment` the `<service>.compose.yaml` write, then the compose file under the project lock with a `pre-` snapshot, compare-and-swap); with `start` `compose.run` `up` of the service; `compose.config` and `docker.ps` to verify | recoverable by hand (the compose write is snapshotted; the data it made is empty or seeded); approval (admin, triggers `new_items`, `write_unlisted_dataset`, `self_target`; otherwise unasked); grantable on a rule covering the project, never a node rule; a tenant is refused `bind_denied`, a standards error finding and a dataset or subvolume no `dataset.create` rule covers |
| `homelab_service_update` | `compose.locate`, `file.read`, `compose.config` of the project and of the candidate file (as the caller); then `file.write` of the one compose file that defines the service (project lock, `pre-` snapshot, compare-and-swap, the standards); with `apply` `compose.run` `up` of the service, whether or not anything was written; `compose.config` and `docker.ps` to verify | recoverable by hand (the compose write is snapshotted, and the change is one service's keys); approval (admin, triggers `new_items`, `self_target`; otherwise unasked, and the same ask applies to an `apply: false` call); grantable on a rule covering the project, never a node rule; a tenant is refused `bind_denied` and a standards error finding |
| `homelab_service_remove` | `compose.locate`, `file.read`, `compose.config` of the project and of the candidate file (as the caller), `docker.ps`, `docker.networks`, `docker.container_detail` of each container that is not running when a network would go (the admin: the node's; a tenant: its project's), `path.resolve`, `zfs.resolve_path` or `btrfs.subvolume_show` per bind directory, `dataset_destroy_preflight` or `btrfs.destroy_preflight` per child dataset or subvolume, `dir.remove_tree` (dry run) or `dir.list`; then `compose.run` `stop` and `rm` of the service, `dir.remove_tree` (admin), `dir.remove` or `file.remove` per path (each in a lock session after a `pre-` snapshot), `docker.volume_remove`, `docker.network_remove`, the dataset destroy sequence (§9.4) and `sanoid.remove`, or the subvolume delete, `file.write` of each compose file (project lock, `pre-` snapshot, compare-and-swap), `file.remove` of an emptied fragment, `file.write` of `.env`; `compose.config`, `docker.ps`, `docker.volume_ls`, `docker.networks` to verify. A service the render no longer defines, whose containers still carry its labels, is instead `docker.container_detail` per orphan and `docker.ps`; for the admin `docker.volume_ls`, `docker.networks` and `docker.container_detail` of each container that is not running, and, when a volume or network is left to remove, `compose.discover` and `compose.config` of every other project (one that declares it keeps it); then `docker.container_remove` (kind `orphan`, `stop` for a running one) per container, and `docker.volume_remove` and `docker.network_remove` of what only the orphan used; no file is read for edit or written | irreversible (`always`): a volume, a child dataset with its snapshots and a subvolume have no undo; the paths and compose files are restorable from their `pre-` snapshots on ZFS and btrfs and have no undo on a directory node, and the prompt says which; a container is removed with `docker rm` without `-v`, so its anonymous volumes stay; grantable on a rule covering the project, never a node rule, never asked; a tenant removes files and empty directories only, and volumes, trees and datasets are left for the owner |
| `homelab_service_list` | the reads of `homelab_describe` of a project, then per bind beneath the project directory `storage.identify` (no policy, no role) | read |
| `homelab_project_teardown` | the dependents scan (`host.ref_scan`, `sanoid.get`, `docker.networks`, `docker.container_labels`, `docker.ps` and `docker.container_detail` of each container that is not running (the approval and the journal name one of another project that needs a network; the teardown goes ahead), `docker.volumes`, `compose.config`, `meta.policy_get`), `compose.run` `rmi` (`down --rmi all`, not forced: an image another project's container uses is kept), `docker.network_remove`, the route ops (every `net-rp-*` of the project in one traefik edit), then by the node's filesystem: ZFS `dataset_destroy_preflight`, the dataset destroy sequence (§9.4), `sanoid.remove`, the replica's destroy; btrfs `btrfs.destroy_preflight` (again, before anything is removed), `file.remove` of the compose files, `btrfs.snapshots`, `btrfs.snapshot_delete` of each `pre-` snapshot (oldest first), `btrfs.subvolume_delete`; directory `proc.mounts`, `dir.list` (the tree), then in one lock session `file.remove` of every file and `dir.remove` of every directory, deepest first | irreversible (`always`; preflight blockers bind every caller). ZFS: the replica survives with `keep_replica`; btrfs: the subvolume's snapshots live in it and go with it; directory: no snapshot exists. Nothing can be restored from the node on btrfs or a directory node, and the prompt says so; not grantable |
| `homelab_project_rename` | the dependents scan, `compose.run` `stop`/`rm`/`up`, then by the node's filesystem: ZFS `zfs.rename_keys`, `zfs.snapshots` (guid), `lock.session` with `zfs.unshare`, `nfsd.unlock_filesystem`, `zfs.rename` (source and replica), `sanoid.get`/`remove`/`set`; btrfs `btrfs.subvolume_show` (the UUID before and after), `dir.rename`; directory `path.resolve`, `dir.rename`; then `file.read`/`file.write` (`.env`, and the compose and `.env` files `fix_references` rewrites, each through the validated write path with its content gate), `host.ref_scan` | reversible (rename back; `always`; a rewritten reference is undone by the same rename back, or from its `pre-` snapshot); not grantable |
| `homelab_drift` | `compose.discover`, `meta.policy_get`, `path.stat`, `docker.networks`, `docker.container_labels`, `docker.ps` (every container, stopped too, for `orphan_containers`), `compose.drift`, `compose.config`, `docker.container_detail` (endpoint drift) | read |
| `homelab_dataset_set` | `zfs.set`, or `zfs.inherit` with `inherit: true` | recoverable by hand; approval |
| `homelab_dataset_share` | `zfs.share` | recoverable by hand; approval |
| `homelab_sanoid_get` | `zfs.list` (resolution), `sanoid.get` | read |
| `homelab_sanoid_set`, `homelab_sanoid_remove` | `zfs.list` (resolution), `sanoid.set` / `sanoid.remove`: under the helper's `.sanoid` lock, a compare-and-swap on the file's sha256, a check of the candidate by sanoid itself, an atomic replace; no pre-operation snapshot, no backup file | recoverable by hand (the result and the changelog entry carry the section before and after); approval |
| `homelab_snapshot_create` | `zfs.snapshot` (a `pre-` snapshot of one dataset, with `hold` also `zfs hold` of it, with `ttl` stamped with that TTL in the node's TTL property; a pool root is refused by the tool); with `snapshot`: `zfs.snapshots`, `zfs.hold`; on btrfs `btrfs.snapshot` | recoverable by hand |
| `homelab_dataset_rollback` | session: `zfs.snapshots`, `zfs.rollback` | irreversible; approval |
| `homelab_snapshot_destroy` | `zfs.snapshots`, `zfs.holds`, `zfs.destroy_snapshot`; with `release_hold`: `zfs.snapshots`, `zfs.release_hold` (which reads `zfs.holds` itself); on btrfs `btrfs.snapshot_delete`; then `zfs.snapshots` (or the btrfs listing) reads the snapshot back, and one still listed is `verify_failed` | irreversible; approval |
| `homelab_dataset_destroy_preflight` | `zfs.list`, `zfs.snapshots`, `zfs.holds`, `zfs.destroy{dry_run}`, `proc.mounts`, `nfsd.clients`, `proc.mount_holders`, `meta.policy_get`; on btrfs `btrfs.destroy_preflight` | read |
| `homelab_snapshot_list` | `zfs.list` (with `recursive`), `zfs.snapshots`, `zfs.holds`; on btrfs `btrfs.snapshots` | read |
| `homelab_dataset_diff` | `zfs.snapshots`, `zfs.diff` (two listed snapshots of one dataset; never the live filesystem) | read |
| `homelab_dataset_destroy` | session on `zfs.destroy_keys`; the preflight again; `zfs.unshare`, `nfsd.unlock_filesystem`, `nfsd.clients`, `zfs.unmount`, `zfs.release`, `zfs.destroy`, `zfs.list{names}`; on btrfs `btrfs.destroy_preflight`, then `btrfs.subvolume_delete`, which re-checks under its lock | irreversible; approval |
| `homelab_compose` | `compose.discover`; for an operator's `up` and `rebuild` the dry run `compose.config` (and `compose.locate` when a bind needs the project directory); `compose.run` (`up`, `rebuild`, `start`, `stop`, `restart`, `pull`, `kill` of named services with one signal of a closed set) and, before a `rebuild` with `no_cache`/`pull`, `compose.build`; after an approval `compose.baseline_add`; for an operator's `up` and `rebuild`, then the history copy (`compose.baseline`, `secret.scrub`, and a commit to the state repo) | recoverable by hand |
| `homelab_compose_baseline` | `compose.discover`, `compose.baseline` | read |
| `homelab_compose_baseline_set`, `_add`, `_remove` | `compose.discover`, the preview `compose.baseline_set{dry_run}` / `compose.baseline_add{dry_run}` / `compose.baseline_remove{dry_run}`, then the same op without `dry_run` and with the preview's `plan` as `expect`; then the history copy (`compose.baseline`, `secret.scrub`, and a commit to the state repo) | recoverable by hand (`add`/`set` the other way); approval, always |
| `homelab_compose_baseline_remove` without `item`, for a project that no longer exists | `compose.discover` (the project is found nowhere), `compose.baseline_forget` (the helper proves it absent), then the history copy removed (a commit to the state repo) | not restorable (the record is gone; the next admin run records one anew); operators only |
| `homelab_compose_standards` | `compose.discover`, the dry run `compose.config` per project (and of an owner project for a missing external network), `docker.ps` and `docker.container_detail` per running container (drift) | read |
| `homelab_compose_remove` | `compose.discover`, `compose.run` (`down`, `rm`, `rmi`); before an admin's `down` or `rmi`, `compose.networks`, `docker.ps` of the node, `docker.networks` and `docker.container_detail` of its stopped containers | irreversible (`rmi` removes images, those of services behind a profile included; they return by pull or rebuild); approval. `rm` of a name that denoted one service or one container runs narrowed to that service, never on the whole project; every answer echoes `target` (the project, how the name matched, what `rm` narrowed to). `down` and `rmi` report the stopped containers that need a network they remove (`stopped_users`) and go ahead: an admin's approval and answer name them, a tenant's answer says that other projects' were not checked and names none; a failed read is `not_checked` and stops nothing |
| `homelab_compose_remove` with `preflight: true` | `docker.ps` of the project (stopped containers included) and, for an admin's `down` and `rmi`, `compose.networks` and the reads of `stopped_users` (`docker.ps` of the node, `docker.networks`, `docker.container_detail`). No session, no snapshot, no changelog entry, no `compose.run`: it is the removal's reads and nothing else, so it asks the admin nothing. A refusal the removal would make (`self_target`, `self_network`, an `rm` narrowed to services with no container) comes back as `would_refuse` in an `ok` result; the networks it names are the admin's, and a grant's answer says `networks_omitted` instead, and in `stopped_users` that other projects' stopped containers were not checked | read |
| `homelab_docker_usage` | `docker.image_ls` or `docker.df` | read |
| `homelab_docker_image_prune` | `docker.image_prune` | irreversible; approval |
| `homelab_docker_volumes` | `docker.volume_ls` | read; operator only |
| `homelab_docker_volume_remove` | `docker.volume_ls` (the post-state read-back), `docker.volume_remove` | irreversible (the volume's data); approval; operator only, not grantable |
| `homelab_docker_volume_remove` with `preflight: true` | `docker.volume_ls` only (the listing the removal resolves the name from). No `docker.volume_remove`, no lock, no changelog entry: it is the removal's read and nothing else, and a refusal the removal would make (`in_use`, `project_mismatch`) comes back as `would_refuse` in an `ok` result | read |
| `homelab_node_stats` | `system.stats` (the process list is the admin's) | read |
| `homelab_helper_status` | `meta.hello` (fetched fresh), `helper.update_status` | read |
| `homelab_helper_update` | `meta.hello` (fetched fresh; only a helper behind the version is sent the update), `helper.update`; on a started (NixOS) update, polls `meta.hello` and `helper.update_status` until the helper reports the version and the unit has finished | recoverable by hand (`<binary>.prev`); approval |
| `homelab_docker_exec` | `docker.ps` (resolution), `docker.container_detail` (env names for the scrub), `docker.exec` | not undoable; output scrubbed |
| `homelab_docker_copy_in` | `docker.ps` (resolution), `docker.container_inspect` (the privileged judgement for approval), `docker.copy_in` (its own input stream carries the bytes) | not undoable |
| `homelab_compose_run` | `docker.ps`, `compose.locate` (resolution), `compose.oneshot`: under the project's EX lock, the render and the bind and capability checks of `up`, then `docker compose run --rm`; after a killed run `docker rm -f` of its container | not undoable; output scrubbed |
| `homelab_job_start` | `docker.ps`, `compose.locate` (resolution), `compose.job_start`: under the project's EX lock, the project's job count, the render and the bind and capability checks of `up`, then `docker compose run -d` and `docker ps` by the helper's own name to confirm the container | not undoable; the container is left behind and removed only by a later call |
| `homelab_job_status` | `docker.ps` (resolution, then the project's job containers), `docker.container_detail` per job | read |
| `homelab_job_remove` | `docker.ps` (resolution, then the project's job containers, which is where the container name comes from), `docker.container_remove` kind `job` under the project's lock, `docker.ps` again to read the container back | irreversible (the container's logs and exit status go with it; its volumes stay); approval |
| `homelab_k3s_diff` | `kube.diff` | read |
| `homelab_k3s_apply` | `kube.diff` (the plan the approval shows), `kube.apply` with its digest, `kube.list` until the pods settle | recoverable by hand, but for the claims a StatefulSet deletes; approval for new items, for pruning, for lost claims and beside a running compose project |
| `homelab_k3s_scale` | `kube.list` (resolution), `kube.scale`, `kube.list` | recoverable by hand; approval for a start beside a running compose project and when a StatefulSet's claims would be deleted |
| `homelab_k3s_remove` | `kube.remove` as a dry run, then with its digest | irreversible; approval |
| `homelab_k3s_exec` | `kube.list` (resolution), `kube.exec` | not undoable; output scrubbed |
| `homelab_k3s_create` | `kube.create` | remove the directory; nothing is applied |
| `homelab_k3s_copy_in` | `kube.list` (resolution), `kube.copy_in` | not undoable; gone with the pod unless on a volume |
| `homelab_k3s_pull` | `kube.list` (resolution), `kube.pull` | the tag's old image stays until k3s collects it; nothing restarts |
| `homelab_k3s_build` | `kube.list` (resolution), `compose.build`, `kube.image_load` | as a pull, after the gates of a compose `rebuild` (the render becomes the project's baseline); the compose project is not started. A tenant builds only `localhost/<project>/` tags, and none that a pod reaching out runs without `exec_privileged` |
| `homelab_k3s_job_start` | `kube.list` (resolution), `kube.job_start` | not undoable; the job is left behind |
| `homelab_k3s_job_status` | `kube.job_list` | read |
| `homelab_k3s_job_remove` | `kube.job_list` (resolution), `kube.job_remove` | irreversible; approval |
| `homelab_lock_status` | `lock.status` | read |
| `homelab_changelog_list` | none (controller-local) | read |
| `homelab_changelog_search` | none (wiki HTTP API, outbound) | read |
| `homelab_changelog_add` | none (controller-local) | write |
| `homelab_usage` | none for the compiled-in text; with the compose standards on, `docker.networks` per helper node (as the admin) for section `standards` | read |
| `homelab_infra_issue_search` | none (Gitea API) | read |
| `homelab_infra_issue_file` | none (Gitea API: issue and label create) | write |
| `homelab_report_status` | none (controller-local; grant callers only) | write |
| `homelab_propose`, `homelab_proposal_*` | none (controller-local state; listed only with `proposals` configured; `homelab_propose`, `_sync` and `_resolve` serve grant callers only, the list, get and search reads serve a grant its own proposals and an operator every one). A step is captured by running the real tool in capture mode, which stops before its first node mutation (§6) | write |
| `homelab_approve` | none (replays a held call, §6; listed only for a client that can use `approve_tool`) | not a node action |
| `homelab_grant_create`, `_list`, `_show`, `_revoke`, `_extend`, `_update`, `_schema`, `_validate`, `homelab_audit_list` | none (controller-local state; operator sessions only) | the mutating grant tools are `always` |

The CLI mirrors these (`hlctrl compose`, `file-*`, `dataset-destroy`,
`lock-status`, `privileges --check`, …) through the same core
functions. No MCP tool or CLI command exposes `nfsd.*` or `proc.*` directly.
`docker.exec` has two surfaces, `homelab_docker_exec` and `hlctrl docker-exec`,
and `compose.oneshot` two, `homelab_compose_run` and `hlctrl compose-run`; each
pair runs one core implementation (`node_ops::run_recorded_exec`) with the same
argument rules, and the CLI takes the argv after `--` and has no more reach than
the tool (no shell string, TTY, stdin, `--privileged`, detach or environment
flag). `compose.job_start`, the one-shot's detached form, is the same pair again:
`homelab_job_start` and `hlctrl job-start` over `node_ops::run_recorded_job`,
with the same argument rules and no detach flag either — detaching is the op
itself, never a caller's choice. So are the two that finish a job's life:
`homelab_job_status`/`hlctrl job-status` and
`homelab_job_remove`/`hlctrl job-remove` over `node_ops::job_status` and
`node_ops::run_recorded_job_removal`, both addressing the job by its project
and the 16 hex the start returned, and neither taking a container name from the
caller.

**Two exec-shaped tools: `homelab_docker_exec` and `homelab_compose_run`.** No
tool takes a command to run on a node's host. `homelab_docker_exec` takes an argv to run inside a container:
the container is a lookup key resolved by the controller, matched exactly (a
project label, service label or container name, never a substring, whoever
calls) to one compose service and then to that service's running container
(`discovery::resolve_exec_container`: a stopped service is not found, never
exchanged for a running sibling; a stopped container of the same service
neither is chosen nor makes the name ambiguous), and the
helper is sent the name discovery returned, never the caller's string, which
the helper resolves again against `docker ps -a` and execs by full id; the
command is an argv array, never a shell string, run after the id so an element
that looks like an option is the command's argument; no TTY, stdin,
`--privileged`, detach or environment flag is representable, and the tool
refuses an argument it does not take rather than ignoring it; the helper bounds
the run with a timeout (default 60 s, at most 3600 s) and an output cap on
stdout and stderr together (default 1 MiB, at most 16 MiB). At either bound the
helper kills the process group of the `docker exec` client, not the command
dockerd started in the container, which may keep running. The helper execs
into a privileged container (root on the host) for an admin, and for a tenant
only when its allowance carries `exec_privileged` (§8). A tenant reaches only
a container whose compose project label names one of its projects (`denied`,
rule `tenant_scope`); so do `docker.logs` and the container inspects. An
operator's call into a privileged container asks for approval (§6); a
grant's call requires `reason`, an operator's only where `server.yaml` asks.
The audit row (local to the
server) records the container, the argv (cut to 1 KiB), the exit code, the
duration and the stdout and stderr sizes. An exec is a routine op: its
changelog entry (git-tracked) is written only when the call asks for it
(`changelog: true`, `--changelog`) or the owner's `server.yaml` sets
`changelog: record` for `docker.exec`, for either caller; it
records the container and the program, `argv[0]`, only, as `<withheld>` when
it holds a backtick, whitespace or a control character
(`node_ops::exec_changelog_program`), and is written, marked outcome unknown,
for a call that failed after the command may have started. The helper scrubs
known secret values from stdout and stderr before they leave the node,
replacing each occurrence with `<redacted>` and reporting the count as
`redactions`: the content of the regular files anywhere under a `secrets`
directory of the container's compose project directory (whole trimmed content,
each line, and for a `*.env` file the unquoted text after the first `=` of each
line; `scan_project_secrets`), the container's own values of every env var a
dotenv file under `secrets/` assigns (whatever its name), and the values of the
container env vars whose names the controller sends in `scrub_env` (names
only; chosen with the
`homelab_inspect` judgement, `inspect::secret_env_names`). A `secrets`
directory that cannot be listed, or an entry directly in it that cannot be
read (a symlink, a special file, a file over 1 MiB), refuses the exec before
the child starts; the same kind of entry in a subdirectory, or past the depth
(16) or file (4096) caps, is skipped with a warning and not scrubbed. Candidate values of 6 bytes or more may hold 16 MiB in all (`SCRUB_VALUES_MAX`); more refuses the exec (`limit_exceeded`) instead of scrubbing part of them. Matching is literal on bytes, longest value
first, and values under 6 bytes (`SCRUB_MIN_LEN`) are never scrubbed. The
scrub is best-effort: it does not catch output the command transformed
(base64, hex, reversed, hashed), a secret held only in a file outside the
project's `secrets/` directory, or an env var the controller did not name. Argv
is not matched against an allowlist, so a command can still return a secret
the scrub does not know. A container of the server's own compose
project is refused for a tenant (`self_target`) before the helper is asked, and
asks an admin's approval (§4.5; §6, *Reach of `homelab_docker_exec`*). A grant may carry `docker.exec` on a container, a
project or a root rule, never a node rule.

`homelab_compose_run` takes an argv to run inside a new container of one compose
service (`compose.oneshot`). The project is a lookup key resolved by the
controller, matched exactly whoever calls (a project with no container is found
through its helper's `compose.locate`), and the helper is sent the project name
discovery returned; the compose service is a lookup key the helper resolves
against the project's own rendered services, every profile enabled, so a
service behind a profile is addressable and its profiles are enabled for the
run. Under the project's EX lock the helper runs the pre-check and renders the
project as this run would, and the bind check (§8.5) and the compose
capability check (§8.6) judge it exactly as for `up`: any violation is
`bind_denied` and nothing runs. For a tenant whose allowance lacks
`exec_privileged` the rendered service is judged as `docker.exec` judges a
container (§8) and a privileged one is refused; an admin's is not judged. Then it runs `docker compose run --rm --no-deps -T
--pull never --name <its own> [-u <user>] [-w <workdir>] -- <service>
<argv…>`: every flag is static or a typed value; no volume, port, env,
entrypoint, label, build, detach, TTY or privilege flag is representable, so
the container is the service exactly as its definition renders it; the name is
the helper's own (`<project>-<service>-oneshot-<16 hex>`), never a caller's.
Compose pulls no image and starts no dependency, and neither does the helper:
the one-shot runs the image the node has for the service's tag. Bounds, the
output scrub, the audit row (with the compose service) and the changelog entry
(`<project>/<service>: <program>`) are `docker.exec`'s, except that the
one-shot is not routine: its entry is written whenever a `reason` is given,
unless the call or the owner's `server.yaml` withholds it; the scrub covers the
project's `secrets/` files and the service's rendered values of every variable a
dotenv file under `secrets/` assigns, and no controller-named variable (there is
no container to read before the run). At a bound the helper kills the
`docker compose run` client and then removes the one-off container by its name;
when that removal fails the result says `container_left`. A project that is the
server's own is refused for a tenant (`self_target`) before the helper is asked,
and asks an admin's approval (§4.5). A grant may
carry `compose.oneshot` on a project or a root rule only: a container rule does
not cover the new container, and a node rule is refused.

`homelab_job_start` is that tool's detached form (`compose.job_start`): the same
argv, the same resolution, the same lock, the same render and the same checks,
with `run -d` where the one-shot has `run --rm`. What differs is only what
happens to the container. The one-shot's is removed when its command exits, and
its output is the call's; the job's is left behind, its output is read
afterwards with `docker.logs`, and the call ends once the container has started.
Because a job is not bounded by its call it is the tool for work that outlives
one, and because it is not removed automatically it is capped: at most 16 job
containers per project, counted under the same EX lock, past which the start is
`conflict` (`too_many_jobs`) and nothing runs. The same grant targets apply
(project or root rule only), the same self-target rule, and the same tenant
`exec_privileged` judgement of the rendered service.

**A job's end: `homelab_job_status` and `homelab_job_remove`.** The container a
job leaves is read and removed by two tools of its own, and both address it by
its project and the 16 hex the start returned — never by a container name the
caller supplies. Each first lists the project's containers (`docker.ps`) and
keeps the ones the node calls jobs: the project label, a name that parses
`<project>-<service>-job-<16 hex>`, a service label that agrees with the name,
and for the status docker's own one-off label. A status read is
`docker.container_detail` on each of those, so a look-alike container that
carries the name and is not a one-off drops out of the answer. The removal sends
the helper the name that enumeration produced, and the helper judges it again
under the project's EX lock (the job name of its own labels, the one-off label,
and for a tenant the project it holds) before `docker rm`, never `-v` and never
forced; a running job is `conflict` (`running`) unless the call says `stop`.
After it the project is listed again, and a container still there is
`verify_failed`. What is lost is the container's logs and exit status; the job's
volumes are not touched. `job.read` is a read and asks nobody; `job.remove` is
`always`, like every other removal, and a grant is bounded by its rule instead
of being asked.

### 4.5 Self-targeting

The calls that act on the compose project the MCP server runs in are guarded.
Identity comes from server configuration (`HLCTRL_MCP_SELF_PROJECT`,
`HLCTRL_MCP_SELF_NODE` and the optional `HLCTRL_MCP_SELF_SERVICE`), never from a
request. The `hlctrl` CLI is not guarded: it is not the server.

**Tenant.** Every guarded call is refused with `self_target` before the helper is
asked. The compose tools, `homelab_compose_run` and the secret writes compare
every discovered match's project and node to the identity before resolving a
single target, so an ambiguous result containing the server's own project is
refused rather than disambiguated into it. `homelab_docker_exec` and
`homelab_docker_copy_in` are refused when the container they resolved belongs to
the project; the file tools when the path they resolved lies in it.

**Admin.** A guarded call resolved to the project asks for approval through the
client's gate (trigger `approval.triggers.self_target`; §6), with one carve-out:

- A lifecycle verb (`up`, `start`, `stop`, `restart`, `rebuild`, `kill`, `rm`,
  and `down` and `rmi`, which act on the whole project) that touches the server's
  own service is refused for every caller, approved or not. Stopping or
  recreating the server's container kills the process carrying out the call; the
  SSH channel then drops, and the helper kills the compose child when its peer
  goes away (`ExecError::PeerGone`), which can leave the container removed. What
  a verb touches is the services it names and, for `up`, `start` and `rebuild`,
  their dependencies, read from the project's compose file (a file that cannot be
  read refuses); no `services` means the whole project. Without
  `HLCTRL_MCP_SELF_SERVICE` every lifecycle verb on the project is refused.
  Redeploys go through a published release or `hlctrl compose` from a
  workstation.
- `pull`, and lifecycle verbs on the project's other services, ask.
- `docker.exec` into one of its containers, `docker.copy_in` into one of them
  and `compose.oneshot` or `compose.job_start` in one of its services ask (one request with
  `exec_privileged` when that fires too): the command runs with the server's
  credentials and secrets, and a file written into the container is one the
  server reads with them.
- `secret.generate`, `secret.set`, `secret.delete` and either side of
  `secret.copy` ask: the server's `secrets/` hold its credentials.
  `homelab_secret_list` (metadata only) is not guarded.
- Every mutating file op (`file.edit`, `file.write`, `file.attrs`,
  `file.remove`, `file.rename` on either side, `dir.create`, `dir.remove`,
  `dir.remove_tree`) on a path in the project asks, however the path was addressed: the project's
  compose file, `.env` and `secrets/` decide what the server runs with.

**Both roles.** A read (`file.read`, `file.list`) inside the project's `secrets/`
is refused (which the path guard refuses for every project as well); other reads
are not guarded. A mutating file op on a root-addressed path on the server's own
node fails closed when the node could not say which project encloses the path
(`compose.discover` answered `unavailable`): the server's own project cannot be
ruled out and an approval could not say what it approves, so the call is refused
with the helper's `unavailable` error, naming the path and the cause, and may be
retried once discovery works. It fails closed the same way (`self_target`) when
several projects claim the path's directory equally and one of them is the
server's own.

---

## 5. Reversibility

An administered node declares in the inventory what its project roots live on:
`filesystem: zfs | btrfs | directory` (§9). A `directory` node (ext4, xfs, or
any filesystem whose snapshots are not used) has no rollback net: its writes
take no `pre-` snapshot and its irreversible operations are only the file
writes themselves. macOS is not an administered target.
Reversibility is a **static property of the verb** (§4.1).

| Backend | Irreversible operations |
|---|---|
| **ZFS** | `zfs.destroy` (dataset), `zfs.destroy_snapshot`, `zfs.rollback` |
| **btrfs** | `btrfs.subvolume_delete` (one subvolume, never recursive), `btrfs.snapshot_delete` (one `pre-` snapshot) |

A lifecycle tool that runs one of these (`homelab_project_teardown`,
`homelab_service_remove`) is an `always` tool, and its prompt flags each
such step (IRREVERSIBLE, "no undo"). `homelab_service_remove` also removes
docker volumes (`docker.volume_remove`, §4.1), which no snapshot holds, and
on a directory node the paths it removes have no undo either.

Everything else is snapshot-recoverable or recoverable by hand and proceeds
without per-call approval. `zfs.rollback` is irreversible because it destroys
every snapshot newer than its target (the caller must name them, §9.4).

**A dataset destroy takes no pre-operation snapshot.** A snapshot of a dataset
is destroyed with it, so it could not be a recovery path. The protections are
ordering, locking and verification (§9.4): the destroy re-runs the preflight
under the lock, unmounts as a step of its own, and aborts before `zfs destroy
-r` if the unmount fails, so a busy dataset costs an aborted run rather than a
half-destroyed hierarchy. The one failure that can still follow a loss is `zfs
destroy -r` itself failing after the pre-destroy checks passed; ZFS removes
snapshots and descendants before the dataset, so some may already be gone, and
the error says so. `-R` is never emitted; a clone outside the hierarchy is a
refusal.

### 5.1 Pre-write snapshots

Every file-tree mutation tool takes a snapshot of the volume that owns the
target path before it changes anything, inside the same lock session as the
change (`hlctrl_core::files::snapshot::capture_pre_write`). A path addressed
by policy root that lies in no project is locked by its top-level directory
under a projects root; in a root that holds no projects nothing is locked, so
the snapshot and the change are separate helper calls
(`hlctrl_core::priv_client::WriteConn`):

- **Covered:** `homelab_file_edit`, `_file_write`, `_file_attrs`,
  `_file_remove`, `_dir_remove`, `_file_rename`, `_secret_set`,
  `_secret_generate`, `_secret_copy` (the destination) and `_secret_delete`.
- **ZFS:** `zfs.resolve_path` finds the dataset mounted where the file lives
  (matched by device, so a nested dataset is found), then `zfs.snapshot` takes
  `<dataset>@pre-<slug>-<YYYYmmddTHHMMSS>`. The helper composes the name; the
  snapshot is never recursive.
- **btrfs:** `btrfs.subvolume_show` on the project directory (for a path in no
  project: its top-level directory under a projects root, or the root itself),
  then `btrfs.snapshot`, a read-only snapshot at `<subvolume>/.snapshots/pre-<slug>-<ts>`.
  A directory that is not a subvolume cannot be snapshotted, and the write is
  refused.
- **Who it is judged for:** each lookup and snapshot carries the write's role,
  and its path is judged as that caller's, so an admin's write to a path no
  `fs.allow_paths` entry covers is snapshotted like any other, and a tenant's
  lookup there is refused as its write would be.
- **Not covered:** dataset operations (`homelab_dataset_create`, `_set`,
  `_share`), `homelab_compose` and `homelab_compose_remove`. They act
  on datasets or running state, not on files. Only the file tools and the
  secret write tools take a pre-operation snapshot.

There are exactly three outcomes, uniform across every covered operation, with
no proceed-with-warning and no per-operation exception:

- Snapshot succeeded: proceed.
- Snapshot attempted and failed: the tool call fails; the write does not run. A
  failed snapshot is not "irreversible, so ask a human".
- No snapshot capability (a node declared `filesystem: directory`, or a path no
  ZFS dataset owns): skipped, reported as `"snapshot": null`. There is nothing
  to snapshot, so this is not a failure. On a `directory` node the response
  also carries the `no_snapshot_backend` warning, so the caller is told the
  change has no rollback point. An unknown `filesystem` value fails the
  inventory load rather than reading as `directory`, so a typo cannot turn
  snapshots off.

This is enforced in `capture_pre_write`: it returns `Ok(None)` only for "nothing
to snapshot", and any attempted snapshot that fails is an `Err` that aborts the
caller. No type-level `RecoveryProof` exists; the guarantee is the function's
contract and its tests.

**Recovery is bounded by the snapshot TTL.** A snapshot reaper on the node
(not part of this project) destroys `pre-`-prefixed snapshots whose retention
TTL has passed, reading it from a ZFS user property: the TTL property, which the
node policy names (`snapshots.ttl_property`, `dredge:ttl` by default). A
`homelab_snapshot_create` / `hlctrl snapshot-create` call may name a `ttl`
(`zfs.snapshot`'s `ttl` param, the grammar of `snapshots.pre_ttl`): the helper
then stamps it on the snapshot (`zfs snapshot -o <ttl_property>=<ttl>`) whatever
the dataset has, and reads nothing first. Otherwise, and always for the file
tools' pre-write snapshots, before each ZFS pre-op snapshot the helper reads
the dataset's TTL property (`zfs get`). When
the dataset sets or inherits one, that is the operator's override: the snapshot
is created without a stamp and inherits it. When it has none, the helper stamps
the snapshot with its own (`zfs snapshot -o <ttl_property>=<ttl>`): the node
policy's `snapshots.pre_ttl`, or `14d` when the policy sets none. A failed read
stamps too, so the snapshot never goes without an expiry and the read never
fails it. No dataset property is needed for a `pre-` snapshot to expire. The stamp takes effect only if
the reaper reads the per-snapshot property rather than only the dataset's:
that is the reaper's contract, not verified here, as is the TTL grammar. Beyond
that window the operation is no longer reversible. A user hold pins a snapshot
against expiry and against every destroy: `homelab_snapshot_create` places one
(`hold`, on a new snapshot or a named existing one; `zfs.snapshot` with `hold`,
`zfs.hold`), and `homelab_snapshot_destroy` with `release_hold` removes one
(`zfs.release_hold`); a held snapshot is never reaped, whatever its TTL, until
the hold is released. The TTL property's namespace (the text up to and
including its first `:`, `dredge:` by default) is
reserved: `zfs.create`, `zfs.set` and `zfs.inherit` refuse every property in it for a
tenant (`denied`, `reserved_property`), so a
grant cannot shorten a TTL; the owner sets one through `homelab_dataset_set`, which
asks approval, or with `homelab_dataset_create`, which asks approval when the create
gives one (trigger `dataset_props`; the server learns the node's TTL property from
`meta.policy_get`); the helper requires a value of the TTL property itself to be a TTL.

---

## 6. Approval

Approval is **server-decided, for admin calls only** (DESIGN.md §6.2,
`crates/hlctrl-mcp/src/approval/`). A tenant (grant) call is never asked: it
is confined by its spec and the helper instead, and what its allowance does not
admit is refused. An admin's risky call asks the owner once, never refuses
(short of the floor); the `hlctrl` CLI is admin and does not go through the
server's gate. Trusted automation (gate `none`) is an admin session that asks
nothing, with each would-be ask audited `approved_upstream`. For an operator, each tool has
a mode from `server.yaml` `approval.tools` over the compiled-in table
(`approval::DEFAULT_MODES`, held to the registered tools by a test):

- **`always`** asks on every call. By default the tools below, pinned by
  the test `only_the_destructive_tools_require_user_interaction`
  (`crates/hlctrl-mcp/src/main.rs`), which asserts the flag on the served tool
  list of an interactive Claude Code session.
- **`dynamic`** asks when a trigger fires: `exec_privileged`, a
  `homelab_docker_exec` or `homelab_docker_copy_in` into a container the helper
  judges privileged (`docker.container_inspect`, §8), and `self_target`, a call
  on the server's own compose project (§4.5; it asks on an `always` tool too), `root_itself`,
  `homelab_file_attrs` on a policy root itself, `write_unlisted_path`, a
  file tool's change of a path no `fs.allow_paths` entry covers, outside
  every policy root or in a root the entries leave out (the
  floor of §7.1 and `fs.block_paths` still refuse what they refuse; a read
  never asks), `secret_delete`, every `homelab_secret_delete` (the value is
  gone once deleted; the `pre-` snapshot is the way back) except its own
  `preflight: true` call, which changes nothing and asks nothing, `dataset_props`, an
  admin's `homelab_dataset_create` that gives a property a tenant could not set
  (one in the node's reserved retention namespace, an admin-only native property, a
  wider `sharenfs`), and the
  compose-content triggers below. `exec_privileged` also
  asks before a `homelab_compose_run` of a service whose rendered items hold
  `privileged`.
- **`never`** never asks.

**Proposals (a tenant's op the owner approves).** A grant given an op as
`approval: propose` is refused it as `propose_only` and proposes it instead
(`homelab_propose`; tenant only, an admin is never held to it). This is a
durable gate, not an ask of the call: capture runs the call as the grant to its
first approval settle point and stops before it acts, the owner approves on the
proposals dashboard (never through a tool), and the replay is the grant's own
call, re-resolved and re-authorized against the grant's rules and the nodes as
they are, stopped as `stale` if its digest no longer matches. The helper judges
a replayed step as a tenant request, so the floor and the tenant rules apply as
to any grant call. The digest does not cover compose file content (DESIGN.md
§6.2, a known limit). Detail: DESIGN.md §6.2, §6.5; TOOLS.md *Proposals*.

**Content approval.** An admin's compose change asks only for what it adds
that nothing established yet, read from the helper's dry run (§8.8):

- **When.** Before `homelab_file_write` / `homelab_file_edit` of one of the
  project's compose files (the candidate rendered in place of the file), and
  before `homelab_compose` `up`, `rebuild` and `homelab_compose_run` (the
  project as it stands). An op asks about the project's items and those of
  the services it deploys: every service for a whole-project op, the named
  ones and every service they depend on (the report's `depends_on`) for one
  naming `services`, the one-shot's own service for `homelab_compose_run`.
  `start` and `restart` run the containers that exist
  and deploy nothing new: they ask nothing and record nothing. Every profile is
  enabled, and the server's `shared` set for the node goes as
  `report_shared`, which only marks items `in_shared`.
- **What asks.** Of the items with status `new` (neither in the baseline nor
  in `shared`), `approval.triggers` picks: `new_network` (`unshared`: a
  network `shared` does not name; `any`: shared ones too; `never`),
  `new_bind` (`outside_project`: a source outside the project directory, by
  path component; `any`; `never`), `elevated` (the helper's `elevated` flag,
  the one definition; it wins over the item's kind) and `other` (every other
  new item). One request lists exactly those items in the server's summary
  (quoted, escaped, capped), beside any other reason of the call
  (`self_target`, `exec_privileged`). Decided in
  `crates/hlctrl-mcp/src/approval/triggers.rs` and `approval/content.rs`.
- **After approval.** The call runs, then the approved items go to
  `compose.baseline_add` (admin only, EX project lock), so the same change
  never asks again. The response's `baseline` carries the op's structured
  `changes`; a failure there is `baseline.error` and does not fail the call. An admin `up` or `rebuild` records its own render
  of the services it deploys as well (§8.7); the added items cover what that
  render did not enable (a profile). A one-shot's are recorded only this way.
- **Declined or cancelled:** nothing runs and nothing is written
  (`approval_declined`).
- **The write's re-check.** A write renders the candidate again under the
  project lock; a new item outside what was let through is `approval_stale`
  (`hlctrl_core::approval_gate::ContentGate::Approved`). An op has no such
  re-check (`compose.run` takes no gate): a change landing between the dry
  run and the run deploys unasked. This is an accepted residual for the
  admin.
- **Not dry-run at write time:** a write to the root `.env`, an `env_file`,
  an `include` or `extends` source, and a rename onto a compose file. The
  next `up`'s dry run asks about what they changed.
- **On the server's own project** the `self_target` approval asked first
  covers the call, its new items included.
- **Tenants** are never asked. A tenant's compose-file write is refused when
  the dry run's `refusals` are non-empty (`ContentGate::Tenant`, the helper's
  `bind_denied` shape with each `item` and `lift`, so the hint names the
  allowance field and the caller can tell a floor from a liftable item); its
  compose ops are refused by the helper's run, which judges the same way. A
  tenant's refusal also says which allowance entries the call consulted, by
  field names and counts only (`data.allowance`,
  `hlctrl_core::consulted`).

| Tool | Why |
|---|---|
| `homelab_compose_remove` | removes containers (and networks), or containers, networks and images. A `preflight: true` call asks nothing: it is the removal's reads and nothing else |
| `homelab_secret_set` | writes a secret |
| `homelab_dataset_destroy` | irreversible |
| `homelab_dataset_rollback` | irreversible |
| `homelab_snapshot_destroy` | irreversible; with `release_hold`, removes a snapshot's protection against destroy and expiry |
| `homelab_docker_image_prune` | irreversible |
| `homelab_docker_volume_remove` | irreversible: the volume's data is gone and no snapshot covers it. A `preflight: true` call asks nothing: it is the node's own listing and nothing else |
| `homelab_helper_update` | replaces the root helper's own binary on a node |
| `homelab_file_remove` | removes a file or a directory (with `recursive`, a directory and everything in it; the prompt shows how many entries and bytes). A `preflight: true` call asks nothing: it is the removal's reads and nothing else |
| `homelab_dataset_set` | changes dataset properties, NFS exports included |
| `homelab_dataset_share` | exports a dataset over NFS |
| `homelab_sanoid_set` | changes whether and how a dataset is snapshotted and pruned |
| `homelab_sanoid_remove` | removes a dataset's snapshot and prune policy |
| `homelab_grant_create` | mints a credential |
| `homelab_grant_revoke` | ends a credential |
| `homelab_grant_extend` | prolongs a credential |
| `homelab_grant_update` | changes what a credential allows |
| `homelab_compose_baseline_set`, `_add`, `_remove` | change the ceiling a tenant may run up to (§8.7) |
| `homelab_project_teardown` | irreversible; removes a project's containers, networks, images, files and storage |
| `homelab_project_rename` | renames a project's directory or dataset and rewrites references to it |
| `homelab_service_remove` | irreversible for volumes, child datasets and directory-node paths; removes a service and what only it used (an orphan: its containers, and for the admin the volumes and networks only they used) |
| `homelab_job_remove` | irreversible: the job container's logs and exit status go with it; its volumes stay |
| `homelab_k3s_remove` | deletes an application's objects from k3s; its manifests stay, and its PersistentVolumeClaims but for those a StatefulSet's retention policy deletes |
| `homelab_k3s_job_remove` | irreversible: the job's log and exit status go with its pod |

**Gates.** The server holds no MCP session and serves only the revisions without an
`initialize` (2026-07-28 and later). The client's gate is chosen per request from what the
client declared in the request's own `_meta`: `approval.gate.clients[<OAuth client_id>]`
(the static token: `approval.gate.static_token`),
else `approval.gate.default`, else `auto`: form elicitation when the client
declared it, else `approve_tool` when its self-declared `clientInfo.name` is in
`honours_flag`, else `link`. A grant is never asked. The server cannot send the client a
request, so no gate waits on a peer. The elicitation gate holds the call (in memory,
`pending_ttl`, used once, for the caller asked and for this gate) and answers with the form
as an `InputRequiredResult` whose `requestState` is the held call's id; the client retries
the same call with the answer, and the retry runs only when the call is the one asked about
and the answer is an approval (TOOLS.md, *Approval*). A decline, a cancel or an accept that
does not approve refuses the call, finally; an ask nobody answers expires, and is never
handed to `approve_tool`.
`approve_tool` holds the call (in memory, bound to the caller and to this gate, never to an
MCP session, `pending_ttl`, used once) and answers `approval_required`; the
flagged `homelab_approve {approval_id, summary}` replays it when the summary
matches byte for byte, and the replay must ask exactly what was approved
(`approval_stale` otherwise). A differing summary is `approval_mismatch`,
which hands back the stored text for a verbatim retry; the third discards the
held call (`approval_stale`), and an altered summary is never accepted. Where
`auto` chose elicitation for a client in `honours_flag`, each ask uses
elicitation only when the whole summary fits the client's dialog
(`approval.gate.elicitation_max_lines`, default 3 lines), else `approve_tool`;
a forced gate is never changed per call. `link` is not built: a client on it has no
usable gate, and `approval.gate.unavailable` decides, `dynamic` for a call
only a trigger made ask (default `allow`: the call runs unasked, audited
`no_gate_available`, with an `approval_warning` in the result) and `always`
for a call of an `always` tool (default `refuse`: `approval_unavailable`). A call asks once, for every
reason it gathered. `none` (trusted automation approved upstream, such
as agent-devbox's `dbm`, a devbox manager that mints grants) asks nothing: the call runs, audited
`approved_upstream` with the client, and only `clients.<client_id>` or
`static_token` can select it, never `default`, a grant or the self-declared
`clientInfo.name`. The summary is the server's, built from what the call
resolved to, with every value quoted and escaped. Every outcome is an audit
row (op `approval`).

**What the summary shows (`approval/summary.rs`).** The approval covers exactly
the text the owner saw. New compose items are shown one line each (cut at
`ITEM_MAX` bytes) within a section cap (`ITEMS_MAX`); items that do not fit,
non-elevated ones first, leave the request, stay unapproved and are counted in
a closing line, and an elevated item that cannot be shown refuses the call
(`approval_unavailable`, reason `too_many_items`) so the change is split. A
target, command or rule set that would push the whole summary past
`SUMMARY_MAX` refuses it (`too_large_to_show`). A `homelab_file_write`'s diff is
cut at `DIFF_LINES` lines or `DIFF_MAX` bytes with the cut stated, and the
digest covers the whole diff. The owner, group and mode passed with a
`homelab_file_write` are listed in the summary's detail as a
`chown <owner>:<group>` and a `chmod <mode>` line. The first three lines carry
the decision (headline, why it asks, gist), because an elicitation dialog shows
no more.

**The flag.** An `always` tool carries
`_meta["anthropic/requiresUserInteraction"]: true`, and the server does not
gate it, for a client whose gate is `approve_tool` or is elicitation chosen
by `auto` for a client in `honours_flag` (interactive Claude Code): there the
client's prompt is the gate. For every other client the flag is not
advertised and the server gates the call before the tool runs. A caller can
declare itself `claude-code` (`clientInfo.name` is self-declared) to get the
flag in place of the server's gate; mapping its OAuth `client_id` in
`approval.gate.clients` takes that choice away.

**Per-grant overrides.** For a grant the mode is the base of an advertised
flag (flagged when `always`). The list served to a grant applies the grant
spec's `approval` map and the `approval` map of each allow rule: `required`
adds the flag to a tool, `not_required` removes it (DESIGN.md §6.2, TOOLS.md
*Routes and principals*). The operator chooses the maps when minting the
grant (`homelab_grant_create`, itself `always`) or replaces the spec
(`homelab_grant_update`, `always` too); the grant-level keys must be tools the
grant can call, and a rule's keys must be op keys the rule lists or tools one
of its ops belongs to.

The flag is one per tool, so it cannot differ by target, project or node. A
tool's value is resolved per op that some rule lists (and that takes effect):
the rule's entry for the op key, else its entry for the tool name, else the
grant-level entry, else the mode's default; the tool is flagged when any op's
value is `required` (`GrantSpec::advertises_approval`), so across rules the
stricter setting wins. A tool no rule lists takes the grant-level entry, else
the default.

A grant has no interactive client, so for a grant caller the `approval` maps
are advertised metadata only: the flag its tool list carries gates nothing
unless the caller's own client honours it, and the server never asks a
tenant. A grant call of a flagged tool therefore runs with no approval,
bounded by the grant's spec and the server- and helper-side controls.

`homelab_compose` does not accept `down`, `rm` or `rmi`; those verbs have their
own tool so it can carry the flag on its own. In Claude Code the flag prompts on every
call, in every permission mode including `bypassPermissions`, with no "don't ask
again" and no allow rule that suppresses it (verified against a current Claude
Code at the time of writing; re-check on upgrades). A different MCP client, a direct
HTTP call carrying the bearer token, or a Claude Code that does not honour the
flag is not prompted at all; for the clients where the flag stands for the gate, the server cannot
detect or enforce the client's behaviour. `require_reason` (`crates/hlctrl-mcp/src/policy.rs`,
per-operation, configurable) is server-enforced independently of the flag.

Some operations are neither `always` nor snapshot-covered and change running
state, among them `homelab_compose` (every verb but `down`, `rm`, `rmi`),
`homelab_dataset_create` and `homelab_snapshot_create`. They are
recoverable by hand (§4.1).

**Preflight and re-verification (dataset destroy).** The read-only preflight
(`homelab_dataset_destroy_preflight`) resolves the target and returns facts the
helper discovered: per dataset in the hierarchy, `mountpoint`, `mounted`,
`sharenfs` and `origin`; every snapshot with its hold count and clones; each user
hold; the `zfs destroy -r -nv` dry run; the host's mounts of the hierarchy;
and mount-namespace and container holders — plus the `blockers` derived from
them (§9.4). NFSv4 client state on the mounts' devices is counted but not
reported: the destroy releases it itself. `homelab_dataset_destroy` re-runs
the preflight under the destroy lock and refuses unless every blocker is
covered by a remediation the caller named.

**No `PlanHash`.** Where the flag stands for the gate, the server verifies
nothing about the client's prompt. A held `approve_tool` call is bound to its
digest of what was asked, not to the destroy preflight's plan: a single-use
credential bound to the preflight's plan is not built
(`docs/decisions/docker-exec-without-plan-binding.md`).

**Invariant — the 1Password service-account token must be unreachable.** The
model holds exactly as long as the token hlctrl-mcp uses to resolve `op://`
references (`docs/decisions/service-account-secrets-and-client-approval.md`)
cannot be read through any path (file reads, compose-file reads, log tails).
The token is delivered as a Docker secret, so the `run_secrets` floor rule (§7)
covers file reads and compose-file reads of it.

**Reach of `homelab_docker_exec`.** Exec reaches any container a caller is
allowed to target. The `hlctrl-mcp` container mounts the token secret: a
command run there could print it, and neither the floor rule nor the exec
output scrub (which knows only the project's `secrets/` files and the env values
the controller names) can be relied on to cover it. So a `docker.exec` whose
resolved container belongs to the server's own compose project
(`HLCTRL_MCP_SELF_PROJECT` on `HLCTRL_MCP_SELF_NODE`) is refused for a tenant
with `self_target` before the helper is asked, and asks an admin's approval
(trigger `self_target`, §4.5). The guard holds only when that self identity
is configured; without it nothing distinguishes the server's
container from any other, and startup logs a warning saying so. Exec also
reaches a privileged container (privileged mode, host namespaces, a listed
capability, a device, the docker socket or a writable bind of a sensitive host
directory, §8), which is root on the node, for an operator session (admin) and
for a grant whose allowance carries `exec_privileged`. An operator's exec into
such a container asks for approval (trigger `exec_privileged`, §6); the other
controls on exec are `require_reason`, exact-name resolution, the self-target
refusal, the tenant's `exec_privileged` and project confinement
(`tenant_scope`), the grant's scope and the output scrub (§4.4). A grant is
never asked. A grant reaches exec only through
a container, a project or a root rule; a node rule listing `docker.exec` is refused
when a spec is created or replaced, and one a stored grant carries authorizes
nothing.

**Reach of `homelab_docker_copy_in`.** A copy reaches one running container the
caller may target, and writes one file it may then read: a config file, a
script, a key. That is the same reach as a command run in it, so it is guarded
the same way. Written into the server's own container, the file lands beside the
token secret the server reads with, so a `docker.copy_in` whose resolved
container belongs to `HLCTRL_MCP_SELF_PROJECT` on `HLCTRL_MCP_SELF_NODE` is
refused for a tenant with `self_target` before the helper is asked, and asks an
admin's approval (trigger `self_target`, §4.5). Written into a privileged
container (§8) it is a file root in the container can act on, so an operator's
copy into one asks for approval (trigger `exec_privileged`), and a tenant whose
allowance lacks `exec_privileged` is refused by the helper. The other controls
are `require_reason`, exact-name resolution, the tenant's project confinement
(`tenant_scope`), the grant's scope, and the helper's own rules on the write: it
probes the target first, never replaces a directory or a link, keeps the mode
and owner of the file it replaces unless the call names its own, and reports a
write it cannot read back as `verify_failed` rather than a success; the
changelog records that write too, marked `UNVERIFIED`. Nothing
comes back out of the container but the path, size and digest the call already
named, so there is no output to scrub. A grant is never asked. A grant reaches
it only through a container, a project or a root rule; a node rule listing
`docker.copy_in` is refused when a spec is created or replaced, and one a stored
grant carries authorizes nothing.

**Reach of `homelab_compose_run`.** A one-shot reaches a new container of any
compose service of a project the caller may target, as that service's
definition renders it: its mounts, secrets, env and capabilities, which the bind
and capability checks have already admitted for `up`. Its controls are those of
exec: `require_reason`, exact-name resolution, the self-target guard (the
server's own project, whose services mount the token secret: refused for a
tenant, asked for an admin),
a tenant's `exec_privileged` applied to the rendered service, the grant's scope (a
project or a root rule, never a container or a node rule) and the output scrub.
A caller who may write the project's compose file can already
change what `up` runs; the one-shot adds no flag that widens the service.

**Reach of `homelab_job_start`.** The same reach as a one-shot, on the same
controls, with one addition the caller cannot decline: the container is left
behind. Its logs and any secret in them stay on the node until something removes
the container, and they are read afterwards through `docker.logs`, which scrubs
the project's secrets as the one-shot's own output does. The per-project cap of
16 job containers is what bounds that accumulation; past it a start runs nothing.
`homelab_job_status` is how that accumulation is seen, and `homelab_job_remove`
how it is cleared: the removal is `always`-approved, removes only a container the
node itself calls a job of the named project, and takes the container's logs out
of reach with it, which is why reading them first is the documented order.

**Approval model.** Server-side `require_reason` plus the server-decided
approval of §6, with no plan-hash binding, is what gates an admin's
destructive call. For a client that asks on the flag it assumes that
client honours it; for every other client the server asks itself, and a
client with no usable gate (`link`, not built) runs a trigger's call
unasked with a warning under `approval.gate.unavailable.dynamic: allow` (the
default) and refuses an `always` tool's call (`approval_unavailable`) under
`always: refuse` (the default); either key may be set to the other value. For a grant caller the `approval` maps are
advertised metadata only and the server never asks, so a grant's flagged call
is gated by its spec. Shipping
`docker.exec` without plan-hash binding is recorded in
`docs/decisions/docker-exec-without-plan-binding.md`.

---

## 7. Secrets

**Secrets live in Docker secrets; `.env` is ordinary configuration.** This is a
separation of concerns, not a cryptographic boundary: a compose secret is a
host file bind-mounted to `/run/secrets/<name>`, so enforcement is a path rule
either way. Its value is that the rule is unambiguous — secrets occupy
identifiable locations, so denial needs no heuristics.

### 7.1 The secrets floor

The floor is compiled into the helper (`crates/hlctrl-priv/src/floor.rs`); no
policy, profile or grant relaxes it. It is checked after path resolution, on
the real path. Names fold case.

| Rule id | Match | Effect |
|---|---|---|
| `secret_dir` | `<root>/<dir>/…/secrets/**` under a root with `projects = true`: a `secrets` directory at any depth below a top-level directory; and a `secrets` directory at any depth in the directory of `kubernetes.manifests` | **Write-only.** `file.read` refuses; `dir.list` shows name, kind, size and mtime only. Writes go through `secret.set`, `secret.env_set`, `secret.generate`, `secret.copy`, `secret.delete`, `file.remove`, `file.attrs`, `dir.create`; `secret.list` shows metadata and value lengths; `file.write` refuses. `secret.copy` reads a source here, and its value never leaves the helper |
| `secret_name` | `.htpasswd`, `acme.json`; extensions `key`, `ppk`, `jks`, `keystore`, `p12`, `pfx` (key formats a sniff does not parse); `id_*` other than the public half `id_*.pub` (`floor::is_secret_file_name`) | `file.read` refuses; `dir.list` shows metadata only. `file.write` accepts `expect.absent` only; a sha256 expectation is `denied` (it would be a content oracle) |
| `secret_content` | a regular file whose bytes hold a PEM private-key block: a `-----BEGIN <label>-----` line whose label contains `PRIVATE KEY` (plain, `RSA`, `EC`, `DSA`, `OPENSSH`, `ENCRYPTED`, PGP's `PRIVATE KEY BLOCK`), any case, at any offset, whatever the name. Sniffed by the op on at most 1 MiB (`floor::SNIFF_MAX_BYTES`, the largest file any op returns whole) | `file.read` refuses; `file.write` over it is `denied` whatever `expect` says; `file.remove` with a sha256 expectation is `denied`, with `expect.any` it removes; `file.rename` of it is `denied` (a larger file is renamed unjudged: no op returns it). `dir.list` does not sniff and shows full metadata. A file an `fs.redact` rule covers is exempt for `file.read` and `file.write`: the controller masks it before anything is shown |
| `snapshot_dir` | any component `.zfs` or `.snapshots` | every mutating path operation refuses, for every caller; a read or listing refuses for a tenant only, so an admin reads inside a snapshot (`btrfs.subvolume_show` is the one exception for a tenant, for inspecting a pre-op snapshot) |
| `docker_system` | `/**/docker/system/**`; datasets `**/docker/system/**` | every mutating operation refuses, for every caller; a path read or listing refuses for a tenant only (the bind check's docker-state exception, §8.5, is the one exception for a tenant: a read-only mount of image or container state by one granted service) |
| `run_secrets` | `/run/secrets/**` | every operation refuses |
| `pseudo_fs` | `/proc`, `/sys`, `/dev` and everything beneath them | every path operation refuses, for every caller, metadata included: a read there can have side effects or block the helper. No root lies there; only the admin's absolute path form can name one |
| `helper_integrity` | the helper's own files: its binary and install directory, the policy file and its directory (the policy signers file `/etc/hlctrl/allowed_signers` among them), the policy clone, `/var/lib/hlctrl-priv`, `/run/hlctrl-priv`, the socket, units, tmpfiles entry, sysctl file and sshd drop-in the packaging installs, the `hlctrl` login's `authorized_keys.d/hlctrl`, and the registry and git credentials (`ops::integrity`) | every mutating path operation refuses, for every caller, through the root form and the absolute form alike, on a protected path, beneath a protected directory, and on a directory above one (a rename, removal or re-owning would move it; `dir.create` of an existing directory is let through); a read or listing refuses for a tenant only, and for the two credentials it is write-only (`secret_name`) for an admin too. The set depends on where the process runs from, so the helper alone decides it |

`file.rename` refuses when either side matches `secret_dir` or `secret_name`,
or when its source holds a private key (`secret_content`). Which rule binds
which caller, in which direction, is one const table
(`hlctrl_priv::floor::refuses`): every rule binds every caller role alike
except the reads of `snapshot_dir`, `docker_system` and `helper_integrity`,
which bind a tenant only. A rule lifted for an admin gives way to the next that matches, so a
secret inside a snapshot is still `secret_dir`. An admin's read inside the
policy roots also needs no `fs.allow_paths` entry (`block_paths` and
`/run/secrets` still refuse it; `guard::RuleSet::evaluate_read_admin`; an
admin's storage identity lookup is held to `/run/secrets` and the floor only,
§8), and a
`block_paths` entry covering a live path covers its snapshot copies too
(`floor::snapshot_live_paths`), and so does every other rule of the live path:
the helper judges a snapshot path's floor (`secret_dir` with the live path's own
projects root, `secret_name`, `helper_integrity`) and its `fs.redact` exemption on
each live path it may be a copy of (`ops::path_floor`, `Policy::redacts`), above
the roots as inside them. A certificate (`CERTIFICATE` blocks only), a
`PUBLIC KEY` and an `id_*.pub` are not on the floor. The controller applies the
path rules (`secret_dir`, `secret_name`, `snapshot_dir`) with the helper's own
functions and role table (`hlctrl_core::files::secrets::read_denied` over
`hlctrl_priv::floor`), and an admin's read with the helper's own evaluation
(`PathGuard::evaluate_for` over `RuleSet::evaluate_read_admin`), so the two
sides agree on case, depth and role. A snapshot copy also takes its live
path's `fs.redact` rule on the controller (`PathGuard::redaction_for`).
`<project>/.env` is not on the floor: it is readable, writable through
`file.write`, and masked by redaction when a rule covers it.

### 7.2 Secret operations

- **`secret.set`** writes a whole file under `<project>/secrets/`. The value is
  streamed in (at most 1 MiB), compared-and-swapped on `expect`, and never read
  back, hashed to the caller or logged. The one place a hash can surface is
  `stale_read.actual`, which the controller maps to `"withheld"`.
- **`secret.env_keys`** returns the key names an `*.env` secret assigns, never
  values.
- **`secret.list`** returns each entry of a project's `secrets/` with its stat
  (size, mtime, owner, group, mode), a kind (`env` by name, `private_key` by
  `holds_private_key` on the content, `file`, `other` for anything not a
  regular file read whole) and lengths: a file's length less one trailing line
  ending, and for an env file each key with its value's length as written.
  Never a byte of content and never a digest; `homelab_secret_list` serves it.
- **`secret.delete`** unlinks a whole secret file, or rewrites an env file in
  place without one key's line (`hlctrl_priv::env::remove_env_key`), under the
  project lock, after the controller's `pre-` snapshot in the same session. It
  is its own op, never a flag of a read. The target must be a regular file with
  one link; a symlink, a directory and a hardlinked file are refused. A tenant
  is confined to its projects; an admin's delete asks first (trigger
  `secret_delete`, §6).
- **`secret.env_set`** splices one `KEY='value'` into an env file on the node
  and leaves every other byte unchanged; the value never leaves the helper. A
  value that is empty or contains `'`, `\`, NUL, CR or LF is refused, and
  messages never carry it.
- **`secret.generate`** writes `bytes` (16..=64) random bytes from `getrandom`,
  as hex or unpadded base64url, to a whole secret (created `0400`) or one env
  key; an existing value is `conflict` `exists` unless `replace`.
- **`secret.copy`** reads a whole secret or one env key of one project's
  `secrets/` and writes it to another project's (or the same project's) on
  the same node, under a lock holding both projects. Both sides have the same
  shape; an env value is read only in an unambiguous form
  (`hlctrl_priv::env::env_value`). Results are stats only: no value and no
  digest.
- **By reference.** `homelab_secret_set` resolves an `op://` pointer on the
  controller (§4.2); plaintext lives only between the `op` child process and the
  helper's stdin stream.

### 7.3 Redaction and drift

**Mixed config files can be served masked.** The node policy's `fs.redact` entry
serves a config file with its inline secret values replaced by `<redacted>`
(`file-management-design.md`). Redaction runs on the controller, on raw content
the helper returned; the rules reach the controller through `meta.policy_get`
and are not returned by any tool. It is a heuristic (key name and value shape;
a `homelab_file_edit` refusal names which test fired, never the value),
not the path-based separation above, and it never overrides it: the floor and the
path policy are evaluated first, so a redact rule on a floored path is inert.
Compose's stderr is redacted in the helper (a dotenv parse error naming a file
under `secrets/` is replaced; an echoed assignment has its value masked).
A container's env, returned by `docker.container_detail`, is filtered in the
helper too: a value whose name a dotenv file anywhere under the `secrets`
directory (any letter case, any depth) of the container's
compose project assigns is withheld, and every value is when those names
cannot be established (a `*.env` file that is not UTF-8, does not parse or
cannot be read, an unlistable directory, or the depth or file cap exceeded). A
file under `secrets/` whose name does not end `.env` and that does not parse
as dotenv (a certificate, a raw password file) contributes no names; its content is
still scrubbed from every output (§7.4). The result reports the number
withheld as `env_withheld`. Only the remaining values reach the controller,
which masks them with the `fs.redact` heuristic.

**No scan for secrets in config.** Nothing reports `.env` or config keys whose
values look like secrets, so the separation rests on operator discipline.

### 7.4 The output scrub

**No tool returns a secret value, for any role.** The admin administers
secrets without seeing one; the floor (§7.1) is the guarantee, since no op
has a read path for a file under `secrets/`. On top of it the helper replaces
every value it knows is secret by `<redacted>` in everything it returns, with
one set built in one place (`hlctrl_priv::ops::scrub::Secrets`):

- **Values.** The content of every regular file under a project's `secrets/`
  trees, and under those of its ancestor projects (a known project whose
  directory is a strict ancestor of its own beneath the same top-level
  directory, `compose::project::ancestors`, whose `secrets/` the bind check
  admits a delivery from; read as strictly as the project's own, and held
  together to the one byte cap) (whole, per line, and for a `*.env` file the text after each `=`), the
  value of every assignment in a file there that parses as dotenv, as compose
  reads it (`env::assignment_values`: what compose interpolates from
  `secrets/.env` or an `env_file` held there), and, for an op on one
  container, its own values of the env names those files assign.
- **Which set.** An op on a project: that project's, and for the admin every
  `env_file` its compose files name in another directory's `secrets/`
  (`Secrets::compose_read`); for a tenant, of each such file its raw compose
  files name, what the project's containers hold (`Secrets::compose_delivered`,
  the env-file half of `Secrets::delivered`: a second line, since the
  tenant's pre-check refuses such a file before compose reads it). An op on a container: its compose project's,
  with what the container gets from another directory's `secrets/` that an
  admin wired in (`Secrets::delivered`: everything its mounts reach, a
  `secrets:` or `configs:` `file:` among them; of each `env_file` its
  compose files name there, the container's own values of the names the
  file assigns and the file's values the container holds, never a value it
  does not, so naming a file is no oracle). `compose.oneshot`: the project's,
  and what the render the bind check passed delivers. A container in no
  project, or in a project outside every projects root, and a `file.read`
  outside every project: the node-wide set (every probed project's), the
  admin's only; a tenant is `denied` (`tenant_scope`).
- **Encoded forms.** Each value is also matched in its JSON string escape,
  once and twice (`exec::scrub::encoded_variants`), so a value the baseline
  store keeps as `canonical_json` is matched in `compose.baseline`.
- **Where.** `docker.logs` and the `compose.run`, `compose.build`,
  `docker.exec` and `compose.oneshot` streams as they pass (exact match on
  bytes, a value split across reads still caught); `compose.config`'s
  `error`, host paths, refusals and items, and every error the compose ops
  return (identifier fields such as `rule` and `reason` excepted);
  `docker.container_detail`'s env values, health output, label values and
  mount sources; `compose.baseline`'s items; `file.read` content. Results
  report `redactions`.
- **Loki.** History is read by the controller, not through a helper op, and
  is not scrubbed there: only what the deployment's log shipper redacts before
  it ships a line to Loki is removed, so the lines are returned as Loki holds
  them, and a node that is down does not stop the read. A `grep`
  query fetches up to 4999 lines of the window (`loki::GREP_FETCH_MAX`;
  `limit` never widens it), and the controller matches the substring on the
  fetched lines, then cuts to `limit` (`LokiLines::grep`); `truncated` says the
  window held more than the fetch or more than `limit` matched.
- **`file.read`'s view.** It keeps a value shorter than 16 bytes only when it
  looks random (`secret_shape::value_looks_random`), so a short plain value
  does not lock every file that mentions it; a read that scrubbed anything is
  refused as a write base (`scrubbed_file`, file-management-design.md §3.6).
- **Fail closed for a project.** A project's own set that cannot be
  established (an entry directly in a `secrets` directory unreadable, more
  than 16 MiB of values, `SCRUB_VALUES_MAX`) refuses the op before anything
  runs or is sent; `docker.container_detail` alone still answers, with every
  env value, probe output, label value and mount source withheld. The
  compose ops and `compose.oneshot` hold what they add from beyond the
  project to the same rule.
- **Lenient for the node and for deliveries.** The node-wide set skips a
  root, a project or an entry it cannot read, or a project that would take
  it past the cap, with a warning in the helper's log; so does what a
  container gets from another directory. The result then carries
  `scrub_incomplete: true` (`docker.logs`, `docker.exec`,
  `docker.container_detail`, `file.read`, `secret.scrub`): one bad
  `secrets/` entry does not break every admin read on the node, and the
  caller is told the scrub may have missed a value.
- **Best effort.** Values under 6 bytes are never scrubbed, and output a
  program re-encodes (base64, hex, split, reversed) is not recognized. A
  secret kept outside `secrets/` is unknown to the set. The set holds the
  values the `secrets/` files hold now: a rotated or deleted value is no
  longer scrubbed, and log history (Loki, docker's own log files) can
  return it.

---

## 8. Path guard and host-path policy

### 8.1 Layers

Three layers decide whether a path or dataset may be touched. The helper is
authoritative; the controller's copy is an early error only.

1. **Node policy** (`/etc/hlctrl/policy.yaml`, owned by root, written by Nix or
   Ansible and unreachable from the helper's own roots): `roots`, the `fs`
   allow/block lists for paths and datasets, `fs.redact`, and the node's
   other facts (`update`, `snapshots`, `sanoid`, `btrfs`). It holds no compose content rule and nothing per caller. Any
   unknown key fails the load; the per-project allowlist keys
   (`exec_into_privileged`, `bind`, `compose.grants`, `compose.networks`)
   are refused with an error naming where their content goes. The
   helper loads it per connection and refuses to serve on a bad file. The controller fetches it with `meta.policy_get` and builds its
   `PathGuard` from the `fs` table (`hlctrl_core::node_policy::NodePolicy`).
2. **Resolution** (`openat2`): every `PathRef {root, rel}` is resolved from a
   root directory fd opened at startup with `RESOLVE_BENEATH |
   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`. Symlinks are refused, never
   followed; hardlinked files (`nlink > 1`) are never mutated, nor read by
   `file.read` (a second name would read a floored file past its floor); a policy root
   itself is never created, renamed or removed, and a tenant never changes it
   (`root_itself`; an admin may set its owner, group or mode). The path the policy
   checks is `root.path + "/" + rel`, which, because no symlink was followed, is
   the real path. A path outside every root is expressed only by the
   `path.*`/`dir.*`/`file.*` ops' absolute form (`{abs}`), which only an admin
   may use (a tenant is `denied`, rule `abs_path`). An absolute path inside a
   root is judged as that root's path; any other is resolved from the host's
   `/` with the same flags, so the symlink and hardlink rules hold unchanged.
3. **The compiled-in floor** (§7.1), checked on the resolved path.

A path is permitted only when it lies beneath a root, is allowed by
`fs.allow_paths` (an admin's op excepted), is not covered by
`fs.block_paths`, and clears the floor rules that bind the caller (§7.1). For
a tenant, reads and writes use the same rule: root ownership of a file does
not stop a read, and a read of an unlisted path is refused. An admin's read
needs no `fs.allow_paths` entry: anywhere beneath a root, outside
`fs.block_paths` and the floor, it is permitted. An admin's storage identity
lookup (`zfs.resolve_path`, `btrfs.subvolume_show`, `path.stat`,
`path.resolve`: which dataset or subvolume a path is on, its mountpoint, its
kind, size and mode, never its content) is not refused by `fs.block_paths`
either, nor by `fs.block_datasets` for the dataset it names: only the floor
binds it (`pseudo_fs`, `run_secrets`), so the admin is
never told a path's storage wrongly
(`guard::RuleSet::evaluate_identity_admin`, reached only through
`ops::check_identity`, which is sealed to those four ops). A tenant's lookup
is judged as its read. Those four serve the write paths (the lifecycles, the
file tools' snapshots); the discovery and definition reads take storage
identity from `storage.identify` instead, and consult no policy for it.

`storage.identify` is the storage identity read that takes no node policy at
all, for any caller. Given an absolute, normalised path (`FsAbsPath`; the
params carry no `role`), it follows every symlink and answers, in one call,
whether the path exists, its canonical path, its kind (`dir`, `file`,
`other`), and the ZFS dataset (with the snapshot, the dataset's mountpoint and
whether the path is the dataset's own root) or the btrfs subvolume facts. No
root, `fs.allow_paths`, `fs.block_paths`, `fs.block_datasets` entry or floor
rule decides or hides its answer: by the owner's rule, policy governs writes
and content reads, and the storage of every path on the node is visible. That
is structural: the handler (`ops::storage`) is given only the program table,
`/proc` and an `fstatfs` probe, never the policy, a caller or the path guard.
What it cannot do is what keeps it safe: it opens the path `O_PATH` only
(`fsops::resolve::open_following`, `RESOLVE_IN_ROOT` from `/`, magic links
refused), never reads, lists or re-opens it, runs only `btrfs subvolume show`
on a btrfs directory, and returns only the typed `StorageIdentity`. Which
caller may ask about which path is the controller's decision, made before it
sends the op: an admin may ask about any path, and a tenant's scope is
enforced by the server, never by the helper: the discovery and definition
reads (`homelab_which`, `homelab_describe`, `homelab_service_list` and their
CLI commands) send it for every storage answer and consult no node policy
for one, and identify a tenant's path only when it is inside one of the
tenant's project directories, keeping the answer only when the path exists
and its canonical path (the op follows symlinks) is still inside that
directory, and never showing a tenant the canonical path. The policy-bound identity lookups
above remain the write paths'. A missing path is `exists:
false`; the filesystem type comes from the inode's own `f_type`, so a path on
neither ZFS nor btrfs is the definitive plain answer; a ZFS inode the mount
table cannot name one dataset for, or an unreadable mount table, is
`internal`, never a default. An admin's write needs no
entry either, beneath a root or outside every root (the absolute form, admin
only): it is refused by `fs.block_paths`, the compiled-in blocks and the floor
(`pseudo_fs`, `snapshot_dir`, `docker_system`, `run_secrets`,
`helper_integrity`, the secret rules), on the real path
(`guard::RuleSet::evaluate_admin`), and the server asks the owner before a
file tool's write of a path no entry covers (`write_unlisted_path`, §6). With
no `fs` mapping nothing is writable by a tenant, and nothing is readable by
one; every admin write asks. Dataset operations use the
dataset lists (§8.2).

### 8.2 Evaluation rules

A pure module — no I/O, no async — evaluated before any operation runs. The
grammar, matcher and evaluation live in `hlctrl_priv::guard` and are shared by
the helper and the controller, so a pattern means one thing everywhere.

**Whom the default-deny binds.** The closed fallthrough below (a target no
allow entry covers is refused) is a **tenant** rule for paths, reads and writes
alike. An admin's read and write, beneath a root or outside every root, need
no allow entry (a file tool's write of a path no entry covers asks the owner,
`write_unlisted_path`, §6); the block lists, the compiled-in blocks and the
floor (§7.1) still apply to them (`RuleSet::evaluate_admin`,
`evaluate_read_admin`). `homelab_secret_wire` and the secret tools ask no such
question, so the controller keeps the allow entry required for their writes. The dataset
lists follow the same split. A **tenant**'s dataset mutation outside
`allow_datasets` is refused. An **admin**'s is admitted by the helper
(`ops::zfs::dataset_check_for`, `RuleSet::evaluate_admin`) and by the
controller's guard (`PathGuard::apply_for`): create, set, inherit, share,
rollback, snapshot destroy, hold release and destroy. Each of those tools asks
the owner: `homelab_dataset_create` by the trigger `write_unlisted_dataset`,
the others as `always` tools. A snapshot or a hold still needs an entry for
every caller (`homelab_snapshot_create` asks nothing). `block_datasets`, the
`docker/system` floor, the pool-root refusal, `helper_integrity`, the destroy
preflight's blockers and a tenant's `pre-` rule bind every caller.

**Default-deny, an allow-list that inherits, a block-list that overrides it.**
Reachability is a property of configuration, not of shape. There is no depth
rule: a pool root is not special, and `<pool>/<app>` needs no exception.

- An **allow** entry admits the object it names *and every descendant of it, at
  any depth*. Allowing `pool1/docker/data` admits
  `pool1/docker/data/hl-ctrl/db/wal`.
- A **block** entry refuses the object it names and every descendant.
- **Any block covering the target denies it**, whatever allow entries also
  cover it and whatever shape either entry was written in. A block is not
  outranked by a deeper allow, and a `**` segment does not weaken it:
  `block_datasets: ["**/secrets"]` refuses `pool1/apps/secrets` under
  `allow_datasets: ["pool1/apps"]`. The price is that an allowed exception
  cannot be carved *inside* a blocked subtree; to reach one object under a
  block, narrow the block.
- **Specificity settles nothing but which block is named in a denial.** Every
  allow covering a target says the same thing, so there is no allow-vs-allow
  contest. Resolution is over the *set* of covering entries, never insertion
  order.

**Datasets: reads are broad, mutations are default-deny.** The resolution is
identical for every operation. Only the fallthrough, what happens when no entry
matches, differs:

| Operation class | Dataset matches no entry |
|---|---|
| `Enumerate`, `Read` | Permitted |
| `Snapshot`, `Mutate`, `Destroy` | Refused |

Enumeration surfaces (`homelab_dataset_list`) exist to answer *what is out
there* across the whole fleet, including datasets nobody has written a rule
about; default-deny reads would report an empty fleet until every dataset had
been listed in configuration. A read is also recoverable in a way a `zfs
destroy` is not. Rows for blocked datasets are hidden and counted, never named.
**Paths are closed in both directions for a tenant** (`RuleSet::evaluate_closed`):
a path matching no `allow_paths` entry is refused for reads as well. An admin's
read is open (`evaluate_read_admin`).

**An entry is written in one of two languages, and the caller says which.**
`*`, `**`, `?` and `[` are either syntax or data, and nothing decides that
implicitly.

| Constructor | Input is | `*` and `**` |
|---|---|---|
| `allow_literal` / `block_literal` | a **value** — a mountpoint, a dataset name | ordinary characters, matching only themselves |
| `allow_pattern` / `block_pattern` | a **component-glob expression** — a policy file entry, the compiled-in table | wildcards: one whole component, and zero or more |

Every entry in `policy.yaml` is a pattern. A literal entry is split and
validated by the same `NormPath` / `DatasetName` parsers every *target* goes
through. The split exists because the glob grammar has no escape for a literal
`*`: a value routed through the pattern constructor, such as a mountpoint `/**`,
would become an allow entry over every path on the node.

**Block patterns also match inside a component.** In a block entry
(`block_paths`, `block_datasets`) a segment other than a bare `*` that contains
`*` or `?` is an in-component glob: `*` matches any run of characters,
including none and including a leading `.`; `?` matches exactly one character.
`block_paths: ["/**/*.env"]` refuses `db.env`, `.env` and `._.env` at any depth.
There is no escape for a literal `*` or `?` in a block pattern. `**` is valid
only as a whole segment. Allow and redact patterns do not get in-component
globs: an in-component `*` there is a parse error, because an allow that matches
more widens what may be mutated (the fail-open direction), while a block that
matches more only refuses more.

**Other invariants:**

- **Component-wise matching**, never string-prefix: `/tank` does not match
  `/tankX`. Inheritance is one implicit trailing `**`. No wildcard crosses a
  `/`.
- **Two namespaces**, `Path` and `Dataset`, evaluated independently. An entry
  written in one never matches a target in the other.
- **Normalization rejects `..` outright** rather than resolving it.
- **Case folding follows the safe direction.** Block entries fold ASCII case
  (matching more is safe); allow entries do not.
- **A malformed entry is an error, never a dropped rule.** A dropped allow fails
  closed; a dropped block fails open and is noticed by nobody. An entry that
  parses but could never match (`block_datasets: ["tank/data@nightly"]`) is
  refused for the same reason. `policy.yaml` is parsed with
  `deny_unknown_fields` on every table, so a misspelled key fails the load.
- **The root is not a rule target.** An entry of `/` would mean every path on
  the node; it is refused, and the refusal names narrowing as the remedy.

**Compiled in, liftable by no configuration.** `ALWAYS_BLOCKED` is consulted
first: `**/docker/system/**` in both namespaces (dockerd's own datasets, whose
snapshots are live clone origins for image layers) and `/run/secrets/**`.
Forbidden roots (`/`, `/etc`, `/usr`, `/boot`, `/root`, `/run`, `/proc`, `/sys`,
`/dev`, and their ancestors and descendants) are refused at policy load, which
keeps `/etc/hlctrl/` and `/run/hlctrl-priv/` unreachable from every root.

**Denial semantics per operation.** Each requires its own test:

| Operation | On denial |
|---|---|
| `Enumerate` | Skip silently; count hidden entries. One denied entry must not fail a listing, and naming what was hidden leaks it. |
| `Read` | Error. The caller named a specific object; silently returning nothing is a lie. |
| `Snapshot` | Error. A non-ZFS node is a *capability* question, not a guard denial. |
| `Mutate` | Error. |
| `Destroy` | Error, recorded in the preflight's blocking reasons so it is visible before approval is requested. |

### 8.3 Controller-side guard and redaction

`hlctrl_core::fs::guard::PathGuard` wraps the shared `RuleSet`, built from the
node policy's `fs` table, and adds the `fs.redact` entries. `redact` entries do
not take part in the allow/block decision: they are looked up by
`PathGuard::redaction_for` (first match wins, exact-file match, ASCII
case-insensitive) only after a read or mutation has been permitted. Redaction
changes what a permitted read returns, never whether it is permitted; the floor
is checked first. `NodePolicy` also maps an absolute path to its `PathRef`
(the root it lies strictly beneath, and the rest as `rel`); a path that is a root
itself or lies under none is `denied` on the controller before any call.

Block lists never reach an agent: `homelab_nodes` carries no policy table, and
no tool returns `meta.policy_get`'s result.

### 8.4 Locks

All mutual exclusion is the helper's `flock`:

- A path mutation inside a project directory, `compose.run`, `compose.build`,
  `compose.baseline_add`, `compose.baseline_set`, `compose.baseline_remove` and `file.attrs` take EX on the project key (`compose.baseline_forget` on its `dir`'s, or the project's name); `compose.config` takes SH.
- Dataset operations take EX or SH on the dataset key and SH on every proper
  ancestor. Rollback and destroy also take EX on every project whose directory
  lives on the dataset (and, for destroy, every descendant), recomputed after the
  keys are acquired.
- Keys are acquired in one global order (projects before datasets, then by name
  bytes), polled with `LOCK_NB` every 50 ms up to `wait_ms` (at most 30 s). A
  timeout releases everything taken and answers `locked` with the holders.
- A `lock.session` takes its keys up front and holds them until the connection
  ends; every tool that sequences several operations (file write, secret set,
  dataset destroy, rollback) runs them in one. The kernel releases a flock when
  its holder dies, so there is no TTL, watchdog or stale lock.
- `lock.status` reads `/proc/locks` and never probes by taking a lock; it backs
  `homelab_lock_status` and `hlctrl lock-status`.
- A compose op takes its lock inside the helper; a `locked` answer completes the
  scheduler's target as lock-busy.

### 8.5 Bind policy

Every compose invocation is preceded by a **pre-check** of what compose itself
reads (each `-f` file, `.env`, and the files they `include`, `extend`,
`env_file` and `label_file`), judged as host paths. `compose.run` and `compose.build` then run the
full bind check for the verbs that create or start containers (`up`, `rebuild`, `start`,
`restart`) and for every build;
`compose.config` runs the same steps and only reports (§8.8). Any refusal is
`bind_denied` with the full violation list, and compose is not run. The verb then
runs on the same real files, under the same project lock.

**The rules are compiled into the helper and judged per caller.** Node policy
holds none of them (a policy that sets `bind`, `compose.grants`,
`compose.networks` or `exec_into_privileged` fails to load, §8.1).
The judge (`compose::judge`) gives every finding one class, from one
exhaustive match per rule (`judge::class_of`, `judge::floor_class`), and the
deciders (`compose::decide`) turn the classes into verdicts for the caller
the request's `role` names:

| Class | Rules | Admin (operator sessions, the CLI) | Tenant (grant token) |
|---|---|---|---|
| Keep | `invalid_path`, `io`, `secrets_interpolation` (from another directory's `secrets/`), a `network_mode: service:` chain that names no service or loops (§8.6) | refused | refused |
| Strict | `symlink`, `remote_include`, `interpolated`, `not_regular_file` | admitted (`admin`) | refused, whatever the allowance holds |
| OutOfScope | every other bind, capability, volume, network, network-driver, unjudged-key and volume-driver rule | admitted (`admin`) | refused unless the project's baseline holds the item (`baseline`, §8.7), the grant's allowance admits it (`allowance:<field>`), or, in a trusted project, it is a tree-placement rule on a path of the project's own tree (`trusted`, §8.5 *Trusted mode*) |
| InScope | `project_local`, `secrets_delivery` | admitted (its own rule) | admitted (its own rule) |

Keep is the floor: what the helper cannot judge at all. Strict is what the
helper cannot vouch for between the check and the verb; it is refused to a
tenant because nothing it holds could make it judgeable. OutOfScope is what
a project reaches beyond its own directory, secrets, networks and volumes:
normal sysadmin work for the owner, and grant-scope containment for a
tenant. Whether the owner is asked before an elevated admin change runs is
the server's decision (§6), never the helper's. An OutOfScope finding names
its **item** (`baseline::item::Item`: the resolved bind source and mode, the
capability, the volume or network name, ...); a tenant's refusal carries it
in the violation's `item`, so the refusal can name the allowance field that
would admit it. The allowance arrives in the request's `tenant` role,
resolved by the server from the grant's fields merged with `server.yaml`
`shared` (DESIGN.md §6.1); the helper only validates and matches it.

The check collects every host path a container would receive (bind volumes,
volume `driver_opts`, existing bind volumes, secret and config files, env and
label files, build contexts, devices, `volumes_from` container refs), resolves
each by walking from `/` one component at a time with `openat2`, and judges it by
these rules, in order. Each rule names a finding, not whom it refuses; every
finding a path crosses is recorded, so an out-of-scope finding never hides a
later Strict one:

0. **Container refs.** `volumes_from: container:<name>` is `container_ref`.
1. **Floor paths.** A `docker/system` path (`floor:docker_system`) or one
   beneath `/run/secrets` (`floor:run_secrets`). A `.zfs`/`.snapshots` path
   has no bind rule of its own: a snapshot is read-only, so its source is
   judged like any other (the path guard's snapshot floor for the file
   tools, §8.2, is unchanged).
2. **The project directory.** A mount equal to the project directory or an
   ancestor of it (`floor:project_dir`), or a **writable** mount of a `-f`
   file or `.env` (`floor:project_file`). A read-only mount of one cannot
   change the next render and is the project's own.
3. **Secrets and other projects.** A path inside a `secrets/` directory is
   in scope only as `env_file`, `secret_file` or `config_file` (secret
   delivery, `secrets_delivery`), only from the project's own `secrets/` or
   an ancestor project's, and only for a regular file reached with no
   symlink. An ancestor project is a known project whose directory is a
   strict ancestor of the project's own beneath the same top-level directory
   (`compose::project::ancestors`; the top-level directory itself when it is
   a project): a delivery may come from the project's own top-level
   `secrets/` or from the `secrets/` directly in an ancestor project's
   directory, and the project's scrub set reads exactly those directories,
   strictly (an unreadable entry directly in one, or their values together
   past the byte cap, fails the set and every op that needs it). Delivery
   from any other `secrets/` directory (a sibling's, a sub-project's,
   another top-level project's, or one nested in a directory that is no
   project) is `floor:foreign_secret`: a tenant is refused it, an admin is
   admitted it as out of scope. A file compose interpolates from
   (`include[].env_file`, `.env`) is admitted on the same terms, but only
   directly in the project's own `secrets/` (`secrets_source`): the values it
   supplies are in the project's scrub set, which every output passes through
   (§7.4), and the scan reads every entry there strictly. From any other
   `secrets/` directory, or from a subdirectory of the project's own (which the
   scan skips when it cannot read it or passes its depth or file cap), it is
   `secrets_interpolation`, for every caller: those values are not sure to be in
   that set and could be rendered into a host path, which the helper returns. Any other kind is `floor:secret_dir`, and so is a path that contains a
   known project's `secrets/` directory that exists (binding a whole sibling
   project that has one; a sibling with none may be bound). For a tenant the
   existence is judged per mount at each check (every `up`): a directory
   bound while it held no `secrets/` stays mounted in the running
   container, so a `secrets/` created in it later is readable through that
   mount until the container is recreated or stopped (the next check
   refuses the run). Another project's
   directory, its compose files and its `.env` are `floor:other_project`. A
   path at or above a projects root is scanned: `floor:secret_dir` if it
   contains a `secrets/` directory, `floor:scan_limit` if the scan cannot
   finish.
4. **Build context** equal to a project directory that has a `secrets/`
   entry (`floor:secret_dir`).
5. **Compose-read files** outside the project directory (`outside_project`),
   or reached through a symlink (`symlink`), or not regular files
   (`not_regular_file`). An `include` or `extends` that is not a plain local
   path is `remote_include`: a URL of any scheme (`oci://`, `https://`,
   `ssh://`), `github.com/...`, or any value with a `:` or `@` in its first
   component (an scp-like git ref `user@host:path`, whatever the user).
   Compose would fetch it, and nothing it names could be pre-checked.
6. **Scope.** In scope: strictly beneath the project directory
   (`project_local`). The docker socket mounted by a socket proxy is the
   elevated `socket_proxy` item (root on the host at either tier):
   `socket_proxy_not_allowed` for the read tier,
   `socket_proxy_write_not_allowed` for the write tier (no allowance field
   admits it: only the baseline does); any other path is
   `not_allowed`.
7. **Tenant allowance.** For a tenant the decider admits an out-of-scope
   path by its allowance: `binds` (the source and everything beneath it, as
   written, by its real path or by the entry's own real path; mode `ro` or
   `rw`, `rw` subsuming `ro`), `bind_classes` (below), `devices` (a device
   node by path). The host-path secret checks
   (`floor:secret_dir`, `floor:scan_limit`, `floor:project_dir`,
   `writable_contains_mount`) are never lifted by the item alone (only
   `secret_mounts` gets past them); `floor:docker_system` is lifted only by
   the `docker_state` class; `floor:run_secrets`, `container_ref`,
   `floor:foreign_secret` and `outside_project` have no allowance field at
   all; a writable mount over a file compose reads (a writable
   `floor:project_file`, `writable_contains_compose_file`) is refused to a
   tenant whatever it holds, `secret_mounts` and the baseline included; and
   the baseline never admits `floor:secret_dir`, `floor:foreign_secret`,
   `floor:scan_limit` or `writable_contains_mount` (`strict_for_tenant`), so
   an admin's mount of a projects root does not pass to a tenant's image.
8. **Across paths.** A path rules 0 to 7 admit is still refused (to a
   tenant) when it is a
   writable mount whose source is or contains a file compose reads (a `-f`
   file, `.env`, and every `include`, `extends`, `env_file`, `label_file` and
   include `env_file` the pre-check found or the render names), in any service:
   `writable_contains_compose_file`; or whose source strictly contains another
   mount source of the project (a bind, a bound volume, or a
   `secrets:`/`configs:` file, which compose bind-mounts), in any service:
   `writable_contains_mount`. Two mounts of the same source are not refused.
   A mount `secret_mounts` admits skips the second check, never the first.

**Trusted mode (tenant only).** The owner can put a dev/test project in
trusted mode in the controller's `server.yaml` (`trusted_projects`: node,
project, a required `reason`, an optional `until`); the tenant role's
allowance then carries `trusted`, which no grant can set. The judge marks a
host path that lies in the project's own tree (`Origin::Bind`'s `own_tree`:
its lexical and real paths both strictly beneath the project directory, or
both the directory itself when it holds no `secrets/`), and the tenant
decider admits such a path (rule `trusted`) where only its place refused it:
`floor:project_dir` and the `not_allowed` that ends a mount of the directory
itself (`trusted_rule`). Everything a path inside
the tree already got stays as it was (`project_local`, `secrets_delivery`),
and every other finding is judged as without the flag, its `lift`
unchanged: the secret checks (`floor:secret_dir`, including a directory that
holds another project's `secrets/` and a sub-project's `secrets/` bound
whole, `floor:foreign_secret`, `floor:scan_limit`, `secrets_interpolation`);
rule 8 (`writable_contains_compose_file`, `writable_contains_mount`, which a
container that can write above another source could use to swap that source
for a link out of the tree before the next start); `floor:project_file`;
`floor:docker_system` and `floor:run_secrets`; every `Strict` and `Keep`
finding; another project's directory and every path outside the project the
allowance does not list (`/etc`, `/root`, `/var/lib/docker`, the docker
socket, ...); and every content item, which names no path (`privileged`,
capabilities, devices, groups, host namespaces, `security_opt`, networks,
volumes). The project's scrub set is unchanged, so no `secrets/` the scrub
set does not read becomes deliverable. The compose standards are a separate
check and are unaffected. An admin is not affected.

**Named volumes.** A named volume is judged by its driver and options, as
rendered for one compose creates and as `docker volume inspect` reports for one
that exists (`compose::extract::volume_opts`). The `local` driver passes
`type`, `o` and `device` to mount(2) on the host as root, so only three shapes
are admitted: no options; a bind (`type` absent, `none` or `bind`, `o` of
`bind`, `rbind`, `ro`, `rw` only, a `device`), whose `device` is then judged
by the rules above as a `volume_driver_opts` or `volume_existing` host path;
and a `tmpfs` (`device` absent or `tmpfs`, `o` of mount flags and sizes). A
driver other than `local`, any other `type` (a block-device filesystem,
`overlay`, `nfs`, `cifs`, ...), any other option or `o` token, or options that
are not strings are `volume_driver` (admitted for an admin; for a tenant
admitted only by `volume_drivers`, which names `nfs` or `cifs` for a `local`
volume of that type); a declared volume no service mounts is judged at
project level, since compose creates it too. A named volume is also judged by owner: one that exists
labelled (`com.docker.compose.project`) with another project is
`other_project_volume`; one that exists with no such label, or is `external`
and does not exist, is `unowned_volume`. Both are admitted for an admin; for a tenant, only by
its allowance's `volumes` listing the volume's docker name in a mode that
admits the mount (§8.6). A volume this project's compose created, or one it
will create, is the project's own.

**Networks.** Every network a service attaches to (its docker name, as
compose resolves it; `host`, judged as host networking by §8.6, and `none`
aside) that already exists is inspected (`docker network inspect`, in
`compose::full_check`, `compose::existing_networks`). One whose driver is not
`bridge`, or whose options are not the harmless bridge ones (MTU,
inter-container communication, IP masquerade, IPv4/IPv6 enablement; not
`com.docker.network.bridge.name`, which names a host bridge), is
`network_driver`: an admin-made `macvlan` or a bridge on a LAN interface
would put the container on that segment. One labelled with another compose
project is `other_project_network`; one with no such label, or an `external`
one that does not exist, is `unowned_network`. All three are a `capability`
report with path `network:<name>` (and `:<what>` for a driver refusal).
All three are admitted for an admin. For a tenant they are admitted by its
allowance's `networks` naming the network's docker name (reported
`allowance:networks`), which the server builds from the grant's own
`networks` and the node's `shared` networks (a shared network such as a
reverse proxy's or an internet-access one). That waives the three refusals
and nothing else: `host` never reaches this judgement, so it never admits
host networking. A network this project's compose created, or one it will
create, is the project's own.

**Unjudged keys.** The rendered config is read against an explicit list of
the keys the checks judge or know to set nothing beyond what they see
(`compose::keys`): the top-level `name`, `services`, `volumes`, `networks`,
`secrets`, `configs` and `x-*` extensions; the ordinary service keys (image,
build, ports, environment, volumes, networks, healthcheck, logging, deploy
resources, ulimits, and the rest of the compose service keys the content check
judges or that only shape the container); and, below them, the sub-keys that
carry host reach: `build` (not `privileged`, `entitlements` or `isolation`; a
`network` other than `default`, `none` or `bridge`; a `cache_from` or
`cache_to` entry other than an image reference, `type=registry` or
`type=inline`: a `type=local` cache reads or writes a host directory the bind
check never sees. An entry is read as buildx reads it — keys lowercased,
nothing trimmed, a later `type` winning — and refused on any key given twice
in any case, any non-ASCII key, and any key other than `type` and, for
`type=registry`, `ref`, `mode`, `compression`, `compression-level`,
`force-compression`, `oci-mediatypes`, `image-manifest` and `ignore-error`;
`compose::keys::registry_cache`), `deploy.resources`
(`limits`, and `reservations` of `cpus`, `memory`, `devices`), lifecycle hooks
(`command`, `user`, `privileged`, `working_dir`, `environment`), a service's
network attachment (no `driver_opts`), a long-form mount (types `bind`,
`volume`, `tmpfs` and `image` only; an `image` mount, with `image.subpath`,
mounts another image's files read-only, names no host path, and is no
baseline item, for either role; bind `propagation` of `private`, `rprivate`, `slave`,
`rslave` only; bind `recursive` other than `writable`), a top-level volume
(`name`, `external`, `driver`, `driver_opts`, `labels`), a top-level network
(`ipam` driver `default` only; a string `driver` and string `driver_opts` are
judged as the network's definition instead (§8.6): anything but driver
`bridge` with `driver_opts` of `com.docker.network.driver.mtu`,
`com.docker.network.bridge.enable_icc`,
`com.docker.network.bridge.enable_ip_masquerade`,
`com.docker.network.enable_ipv4` and `com.docker.network.enable_ipv6` is a
`network_driver` project item, since a bridge `name` reuses an existing host
bridge, a LAN one included, and the gateway-mode and trusted-interface
options change what the host routes), and a top-level secret or
config (`file`, `environment`, `content`, `name`, `labels`). An `x-*`
extension is admitted in every one of those maps, as compose allows: it sets
nothing. Any other key set to a non-empty value, or a judged key holding a value outside those, is a
`capability` report, `unjudged_key`: admitted for an admin, and refused to a
tenant whatever its allowance holds, since the check fails closed on what it
does not read for the caller it contains. `provider`, `use_api_socket`,
`cgroup_parent` and `models` are among the keys refused so.

**Bind classes and socket proxies.** Most services that reach outside their
project directory do so by convention: a GPU, host metrics, the journal, a
docker-socket proxy. An admin's are admitted like any other host path; for a
tenant they are named in the allowance rather than path by path:

- `bind_classes` admits compiled-in classes (`policy::classes::BindClass`):
  `gpu` (the device nodes `/dev/dri/**`, `/dev/kfd` and the nvidia nodes;
  devices only), `host_metrics` (exactly `/proc`, `/sys`, `/sys/fs/cgroup`,
  `/run/udev`, `/etc/os-release`, `/etc/machine-id`,
  `/var/lib/node_exporter/textfile`), `host_logs` (exactly
  `/var/log/journal`) and `docker_state` (below); the non-device classes
  admit read-only, non-device mounts only. The paths are matched component
  by component in code; no class names a raw block device or the docker
  socket.
- A **socket proxy** is a service that is not privileged, with no added
  capabilities, devices, host namespaces, unconfined security options,
  `group_add`, device requests, `annotations`, `volumes_from` or lifecycle
  hooks, whose only host mount is the docker socket, whatever image it runs.
  No image is recognized, vetted or pinned (AGENTS.md, "Image Tags"): an
  image-based check is not a control, so the socket is contained as an item
  instead. Its tier is read from its rendered environment and command (`POST`
  unset or false, no non-empty `SP_ALLOW_<write method>`, no `-allow<write
  method>` flag with a value, no replaced `entrypoint`, a `command` of flags
  only); undetermined is `write`. The tier is what the definition asks for,
  not something the helper vouches the image honours, so both tiers are
  elevated: a tenant has it only from a baseline that holds the item under
  the service's recorded definition (no allowance field admits the docker
  socket, root on the node: the baseline is definition-pinned, an allowance
  has no pin); an admin is admitted, and asked once as for any elevated
  item. The tier is reported and tells the read item from the write one in
  the baseline; it admits nothing. Every other service mounting the socket is judged by
  rule 6 like any path (`not_allowed`, admitted to a tenant by `binds`).
  No verb pulls an image or rewrites one: every run names the project's own
  files.

Classes and the proxy rule are allowances at rule 7: every Strict finding
still wins over them for a tenant.

**Docker state (tenant).** The `docker_system` floor keeps docker's own data
root out of a tenant's containers. `docker_state` in the allowance's
`bind_classes` sets that one floor aside for a read-only, non-device mount
whose lexical and real paths both lie in docker's image or container state
(`policy::is_docker_state_path`: every `docker/system` pair followed by
`image` or `containers`). Everything else under `docker/system` (volumes,
overlay2, buildkit, network, plugins, swarm, tmp) stays refused to a tenant,
and every other rule still applies. It exists for a log collector (alloy)
tailing the per-container log files under `containers/`, and for a
container-metrics collector reading image and container metadata there on
the ZFS graph driver; both only read.

**Secret mounts (tenant).** A mount (not a device) one entry of a tenant's
allowance (one grant rule's, for the services it names or every service) admits
by its own `binds`, with
`secret_mounts` set in that same entry, is judged by its wide trail (one entry's `secret_mounts` never widens
another entry's bind), which skips these checks: the ancestor half of rule 2 (it
may contain the project directory, though not be it or one of its files),
the scan of rule 3, the check against other projects' `secrets/` directories
beneath a directory of this project, and the mount half of rule 8 (it may
contain other mounts' sources). It cannot reach into a `secrets/` directory,
another project's files or the project's own files, a writable one cannot
cover a file this project's compose reads (`writable_contains_compose_file`),
and the rest of the floor still applies. A backup service reading `/pool1` read-only is the intended use of
a `ro` entry. An `rw` entry lets that service write anywhere under the
covered path, other projects' directories and the `secrets/` directories
inside it included, so it is for a service whose handling of secrets has
been reviewed (a box manager writing the directories of the projects it
creates). The server refuses a grant whose bind sits at or above a projects
root without `secret_mounts` when the grant is written.

A symlink component is a finding (`symlink`, Strict) unless only root could
have made it (the link is root-owned and every directory above it is
root-owned and not group- or other-writable), in which case it is followed
and the real path is judged. A path compose reads before it renders
written with variables is resolved from the project's own `.env` and judged
as the resolved path; one that cannot be resolved the way compose would is
`interpolated` (Strict). Both Strict findings are refused to a tenant and
admitted for an admin.

**Exec into a privileged container.** The caller's role decides. For an admin,
`docker.exec` runs in a privileged container like any other, and a command
there is root on the host. For a tenant whose allowance lacks
`exec_privileged`, `docker.exec` into a privileged container, or into one with
a mount whose reach to the docker socket cannot be judged, is refused
(`denied`, rule `exec_into_privileged`); with `exec_privileged` it runs. The
same judgement guards `docker.copy_in`, which puts a file in a container the
container may then read: a tenant without the allowance is refused a privileged
or unjudgeable container, an admin is not. Node
policy has no say (a policy that sets `exec_into_privileged` fails to load). The helper judges a container privileged
(`docker::parse::container_inspect_with`, from `docker inspect`) when any of
these holds:

- `HostConfig.Privileged`;
- `HostConfig.PidMode` is `host`, or `HostConfig.NetworkMode` is `host`;
- `HostConfig.CapAdd` holds `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`,
  `SYS_RAWIO`, `SYS_BOOT`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF` or `ALL`,
  with or without the `CAP_` prefix, in any case (mounts and namespaces,
  tracing processes, loading kernel modules, raw device and I/O-port access,
  rebooting or loading a kernel, reading any host file by handle, ignoring
  file permissions, kernel BPF programs);
- `HostConfig.Devices` maps any device;
- a mount, writable or not, is a docker socket (`/var/run/docker.sock`,
  `/run/docker.sock`) or a directory holding one, as written or through a
  root-owned symlink on the host;
- a writable bind mount (`RW` true, or not reported; any `Type` but `volume`,
  a missing `Type` included) has as its source, as written,
  one of `/etc`, `/root`, `/var/run`, `/run`, `/proc`, `/sys`, `/dev`,
  `/boot`, `/usr` and `/var/lib/docker`, a path beneath one
  (`/etc/ssl/certs`, `/etc/cron.d`, `/root/.ssh`) or a directory above one
  (`/`, `/var`, `/var/lib`); or a path with a `.ssh` component; or `/home` or
  a home directory directly beneath it (`/home/alice`, which holds a `.ssh`).
  A read-only bind of any of these, and a writable bind beneath a home
  directory outside its `.ssh` (`/home/alice/media`), do not count, nor does
  a docker volume, whose source docker reports as
  `/var/lib/docker/volumes/<name>/_data`.

Other added capabilities (`NET_ADMIN`, `NET_RAW` and `SYS_CHROOT` among them),
`ipc: host`, `userns: host` and GPU device requests are not judged privileged.
The judgement is a denylist (the listed capabilities, host namespaces, devices,
the socket, and writable binds at, beneath or above the listed host
directories, judged by the source path as written, without following
symlinks), so against whoever creates the container it is a speed bump, not
a boundary; the control on exec is not granting `docker.exec` broadly.

For a tenant without `exec_privileged`, `compose.oneshot` and `compose.job_start` judge the service they would create the same way
before anything runs (`ops::compose::refuse_privileged_service`), from the
rendered config: `privileged` (or a `post_start`/`pre_stop` hook with
`privileged: true`), `pid` or `network_mode` `host` (or an attachment to the
`host` network), a listed `cap_add` entry, `devices` or
`device_cgroup_rules`, a mount (bind or bound named volume) that reaches a
docker socket, or a writable one of a listed host directory; a mount whose
reach cannot be judged, a named volume with an unjudged driver or options
included, is refused as `unjudgeable_mount`.

This judgement is the node helper's: a node keeps the rule of the `hlctrl-priv` it runs until that helper is updated (`packaging/ansible/update-binary.sh`), and `hlctrl privileges --check` does not report a helper whose rule differs, since the rule changes no request schema.

**The race.** `config` and the verb read the files separately: compose reads
every `-f` file, `.env`, `include`, `extends`, `env_file` and `label_file` again
for the verb. Writers through the helper are excluded by the project lock. A
container is excluded by rule 8: no writable mount may be or contain any of
those files, and no remote `include` or `extends` (which compose would fetch
again) is accepted (rule 5). A root shell on the node, or a writer outside every
container of this project (another project sharing a host path admitted
outside both projects, with an `env_file` in it), could still change a file
between the two reads; that race is accepted.

**Bind sources at every start.** Docker records a bind source as a path and
resolves it again at each container start, following host symlinks then. The
helper judges the sources before every verb that creates or starts containers
(`up`, `rebuild`, `start`, `restart`) and before a one-shot, but docker itself
also starts containers with no helper call: its restart policy after a crash,
a daemon restart or a reboot. Those starts cannot be gated. What covers them is
rule 8: no container may write above another mount's source, so no container
can replace a source between the check and a later start. A source replaced by
someone outside every container (a root shell, another project sharing a
host path outside both projects) is outside the check.

**What `start` and `restart` judge.** Both start containers that already
exist, as they were created, while the check judges the current file. For an
admin they run what exists. For a tenant, a stale container could hold an item
the tenant may not bring back, so before either runs, the helper compares each existing container of the
project (one-offs aside) with the render it judged: compose's
`com.docker.compose.config-hash` label, which it records on every container it
creates, against `docker compose config --hash <service>` (one call per service) of the same render
(`compose::stale_containers`). A container whose hash differs, created from an
older file or under an older helper, is refused to the tenant as
`stale_container` (kind `capability`, path `container:<name>`), and nothing
starts: `up` recreates it from the judged config. Only containers of services
in the render are compared (compose starts no other); with `services`, for
`start` those of the named services and of every service they depend on in
the render, transitively and `required: false` edges included (compose
starts those too, `compose::dependency_closure`), and for `restart`, which
runs `--no-deps`, only the named services'. The render compared is the
one judged, the project's own files as every run renders them, so a
container an admin's `up` created from the current file is not stale. The hash covers the service definition compose renders, not the
allowance: a container created under a wider allowance from the same file has
the same hash and is not caught, so an allowance that narrows what is admitted
takes effect on running containers only at their next `up`. Compose's hash
function can change between compose releases; after such an upgrade every
`start` and `restart` is `stale_container` until the next `up`.

### 8.6 Compose capabilities

The same rendered config the bind check reads is judged for what each service
sets that widens the container itself (`compose::content::check`, run in
`compose::full_check` right after the bind check, so `compose.run up`/`rebuild`
and `compose.config` give one verdict). Each capability is a report of kind
`capability` in the same list as the bind verdicts, and a refusal is
`bind_denied`. Every capability is OutOfScope (§8.5) but one: an **admin** is
refused only the broken `service:` chain, and every other row is admitted
(rule `admin`); a **tenant** is refused each row unless its allowance names it
in the field given, from one allowance entry that applies to the service (a
grant rule for every service or naming it, or the `shared` set):

| Service sets | Refused as | Tenant allowance field |
|---|---|---|
| `privileged: true` | `capability:privileged` | `privileged` |
| a `post_start` or `pre_stop` hook with `privileged: true` (path `<hook>[<i>].privileged`) | `capability:privileged` | `privileged` |
| a `cap_add` entry | `capability:cap_add` | that name in `cap_add` (bare; any case, with or without `CAP_`; `ALL` cannot be named) |
| `network_mode`: `host`, `container:<name>`, `service:<name>` whose `service:` chain ends at either; an attachment (`networks:`) to a network whose docker name is `host` (an external network `name: host`) | `capability:host_network` | `host_network` (the sharing service's own) |
| `network_mode`: `service:<name>` naming no service of the rendered project, or a chain that loops | `capability:host_network` | none: Keep, refused for every caller |
| `pid`, `ipc`, `uts`, `cgroup`, `userns_mode`: `host`, `container:<name>`, `service:<name>` | `capability:host_namespace` | the namespace in `host_namespaces` (the sharing service's own) |
| a `security_opt` entry other than `no-new-privileges` (`[:=]true`/`false`), `seccomp=builtin` or `apparmor=docker-default` (either separator): any `label=`, a seccomp profile file, a named AppArmor profile, `systempaths=unconfined`, ... | `capability:unconfined` | that entry in `security_opt` |
| a `device_cgroup_rules` entry | `capability:device_cgroup_rules` | that rule in `device_cgroup_rules` |
| a `gpus` or `deploy.resources.reservations.devices` entry asking for any device (`count`, no `device_ids`, another driver, `options`), a `runtime` other than `runc` | `capability:gpu` | `gpu` |
| a device a request names (`device_ids` with driver `cdi`, `nvidia` or none, no `count`), or a CDI name in `devices` | `capability:devices` | that name in `devices`, or `gpu` |
| a `group_add` entry | `capability:group_add` | that entry in `group_add` |
| an `annotations` entry (path `annotations:<key>`): OCI annotations, which a runtime other than runc acts on (CDI device injection, crun's `run.oci.*`) | `capability:annotations` | `annotations` |
| a `logging` driver other than `json-file`, `local`, `journald` or `none` (path `logging.driver:<d>`: dockerd, as root, would connect to an address or socket), or an option outside its driver's harmless ones (path `logging.options.<key>`: `max-size`, `max-file`, `compress` for `json-file` and `local`; `tag`, `labels`, `labels-regex`, `env`, `env-regex` for `json-file` and `journald`; `mode`, `max-buffer-size` for any; no driver is judged as `json-file`) | `capability:logging` | the driver in `log_drivers` (an option of the default driver: any `log_drivers` entry) |
| a negative `oom_score_adj`, or `oom_kill_disable: true`: the OOM killer spares the container and kills host processes first | `capability:oom` | `oom` |

A `network_mode: service:<name>` whose chain ends at a service with a network
of its own is no capability and is not reported.

The elevated items (`baseline::item::elevated`, the one definition, judged
against every root of the node's policy, which holds `fs.allow_paths`, and
against the item's service: everything root-equivalent or reaching the host,
and no more, since an elevated item asks the owner when new and is lost to a
tenant when the definition changes) are `privileged`; an unconfining
`security_opt`; any host namespace (`pid`, `ipc`, `uts`, `userns`, `cgroup`
or `network_mode` of `host` or of another container, or a `service:` chain of
the same key ending at one of those: the content check follows it, and a
namespace item names the chain's end); a `cap_add` of `ALL`, `SYS_ADMIN`,
`SYS_MODULE`, `SYS_RAWIO`, `SYS_PTRACE`, `SYS_BOOT`, `SYS_TIME`,
`DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF`, `PERFMON`, `MAC_ADMIN`,
`MAC_OVERRIDE`, `SYSLOG`, `MKNOD`, `LINUX_IMMUTABLE` or `SYS_RESOURCE`, and of
`NET_ADMIN` or `NET_RAW` in a network namespace that may be the host's
(`network_mode` `host`, another container's, or a `service:` chain ending at
one; in the container's own namespace, the VPN-client case, they are
contained); a device (`devices`, a host node or a CDI name) and a
`device_cgroup_rules` entry; a bind, in any mode, of the docker socket, of
`/`, `/etc`, `/root`, `/boot`, `/usr`, `/var/lib/docker`, `/run`, `/proc`,
`/sys` or `/dev`, or of any source outside the policy roots but for a
read-only bind at or beneath `/etc/localtime`, `/etc/timezone`,
`/usr/share/zoneinfo`, `/etc/ssl/certs`, `/etc/ca-certificates`,
`/etc/pki/ca-trust`, `/etc/hostname` or `/etc/machine-id` (public host data;
a writable bind of one is elevated); a writable bind of `docker/system`; a socket proxy's docker socket (either tier); a
block-device or overlay volume; `use_api_socket`, `build.privileged`,
`shared`/`rshared` propagation and `recursive: writable`. They are what the
server may ask the owner about before an admin change runs (§6); the helper
admits them for an admin like every other OutOfScope item. Any other
capability is an OutOfScope item but not elevated: a tenant needs an allowance
or a baseline for it, and the owner is asked through `triggers.other`.

For a tenant, the allowance admits exactly what it lists: `NET_ADMIN` does not
admit `SYS_ADMIN`, and a service entry covers that service only. No
allowance field names an image: an entry admits its items whatever image the
service runs, and no run pulls, pins or compares one (AGENTS.md, "Image
Tags"). A tag is a name another service's `build` or a `docker tag` on the
node can give to any image; that is not contained by an image check but by
the items themselves, and by the baseline's definition pin (§8.7), which
counts a build of the service's image (or of its repository elsewhere in the
project) as a change of definition.

The allowance's `volumes` lists, by docker name and mode, the named volumes
a service may mount that are not its project's own (§8.5 "Named volumes");
its `networks` lists, the same way, the existing networks a service may
attach to although they are not its project's own plain bridges, which also
admits the network's driver (§8.5 "Networks"); `volume_drivers` (`nfs`,
`cifs`) admits a `local` volume of that type. The server's `shared` set adds
the same fields for every grant on a node (shared networks such as a reverse
proxy's); it refuses every elevated key at load, judged by the same definition
(`baseline::item::elevated_allowance`: the items each key admits, a bind grant
without the node's roots, which the server does not know), and
`secret_mounts`. The allowance is resolved
by the server, which no tool argument can widen. Residual risk: the compose
file is writable through the file tools, so a tenant can change what a
service its allowance admits items for runs (§1), within what the allowance
admits.

Keys the check does not judge are `unjudged_key` (§8.5 "Unjudged keys"):
admitted for an admin; for a tenant no allowance field admits them, only the
baseline (§8.7).

A top-level network whose driver is not `bridge`, or whose `driver_opts` name
a key outside the harmless bridge ones, is one project item (`NetworkDef`,
`network_driver`): the allowance's `network_drivers` (`macvlan`, `ipvlan`)
admits it, and an attachment to the network docker created for the project
from that definition is not judged again.

### 8.7 The baseline ceiling

The baseline is the ceiling an admin set for each service: a tenant may work up
to it (run with less, put an item back later), never beyond it, and never changes it.
The helper keeps each project's **baseline** on the node
(`/var/lib/hlctrl-priv/baseline/<project>.json`, root 0700, a record of the
out-of-scope items per service and per project), because the CLI never goes
through the server. The contract (`docs/node-privileged-helper.md`
§10.11):

- **An admin run records it.** Every run that deploys the render (`up`,
  `rebuild`, `compose.build`) replaces the record with the render's items and
  each elevated service's definition digest once the check admits the run,
  before the verb runs. A run naming services replaces only the entries of the
  services it deploys, the named ones and what they depend on; every other
  service keeps its entry as recorded, so an item the owner was not asked about
  is never recorded by it. `start` and `restart` run what exists and record
  nothing; nor does `compose.oneshot`, whose container does not outlast its
  command, or `compose.job_start`, which deploys no new content either: the
  server records the items the owner approved for either
  (`compose.baseline_add`). Only an admin changes it (below).
- **A tenant run never changes it.** The record is read against the tenant's
  render, per service and per project (`baseline::ceiling`), and the run is
  decided with what it admits. An item the render drops stays in the record and
  may be put back by a later run; a writable mount the render makes read-only
  may be made writable again; a renamed service has no entry and starts with
  nothing (the old name's entry stays, unused, until an admin run).
- **Seeded once.** With no record, a tenant's first run seeds one from the
  project's running containers (whatever the owner built by hand is the
  status quo for every item that is not elevated). Only
  a run that records what it deploys (`up`, `rebuild`, `compose.build`)
  writes the seed (whole, not narrowed by the run's render); a one-shot, `start` and `restart` record nothing, so with
  no record they are judged with the seed and leave none.
  Seeding sees only what containers show: no project item (network and volume
  definitions, top-level keys, includes) and no unknown key. It records no
  elevated item: a container does not show the definition it was started
  from, so a seed could only pin the tenant's own. For an elevated item the
  status quo is what an admin `up` (or `compose.baseline_add`) recorded.
- **Elevated items are pinned by definition (tenant).** An elevated item is
  kept for a tenant only while the service's definition, minus its image tag
  and digest, is the one recorded, and the service builds no image (nor runs
  one another service of the project builds): changing `command`,
  `entrypoint`, `user`, `environment` or the image repository on the admin's
  privileged service, or building its image, is refused the item until the
  definition is the approved one again (the record still holds it, so dropping
  the item and restoring it in the approved definition passes; restoring it with
  another field changed is refused). An allowance that names the item itself
  admits it anyway. The pin is the definition's,
  never the image's: nothing is pulled, inspected or compared to a digest,
  so a new image under the same tag (the next `pull`) keeps the item.
- **A writable mount over a file compose reads is never admitted** to a
  tenant, though the record holds it (§8.5 rules 2 and 8).
- **No pin for the admin.** An admin's dry run judges the baseline without
  the definition pin (§8.8), so an admin's change to an established service
  (an env var, a built image) asks nothing, and the admin's run records the
  new digest.
- **An admin changes it on purpose.** `compose.baseline_set` makes a service's
  current rendered definition its ceiling (the render is judged for the admin; the
  service's entry is replaced, with its definition digest when it holds an elevated
  item), and `compose.baseline_remove` drops exactly one item the record holds
  (`not_found` otherwise; nothing is rendered or seeded). `compose.baseline_forget`
  deletes a whole record when its project no longer exists: the last step of an
  operator's project teardown, and the item-less form of
  `homelab_compose_baseline_remove` for an orphan, which the helper only does for a
  project it finds nowhere. Both are admin only (a
  tenant is `denied`, rule `admin_only`), take the project's EX lock, accept
  `dry_run` (the changes they would make, nothing written, which the server shows
  the owner before asking once) and report their changes as structured
  `BaselineChange`s (project, service, items added and removed with their
  `elevated` mark, whether the service's definition digest moved). A dry run also
  reports a `plan`, a digest of everything the call writes (the changes and the
  items and definition pins of the record they leave); the server's change then
  carries it as `expect`, and the helper recomputes the plan under the EX lock and
  writes only if it is the same (`conflict`, reason `changed`, nothing written,
  when a compose file or the record changed since the owner approved). When the
  call creates the record, the seed taken from the running containers is reported
  first as additions marked `seeded`, in the dry run and the change alike, so the
  owner is shown it: it becomes the ceiling. They are served
  as `homelab_compose_baseline_set`, `_add` and `_remove`, operator-only, always
  asked.
- **An admin approval adds to it.** `compose.baseline_add` (admin only; a
  tenant is `denied`, rule `admin_only`) unions items into the record under the
  project's EX lock, so a run after an approved change does not ask again
  (§8.8). With no record it seeds one from the containers first and records it
  as `admin_run`; an item the record already admits is skipped, a wider one
  replaces the narrower; a service gaining an elevated item is pinned by
  its definition as rendered by the call only when every elevated item it then holds was approved
  in the call or is already valid under that definition (otherwise its
  recorded digest stays). At most 256 items per call, each checked before
  anything is opened.
- **Reversible and visible.** `compose.config` writes nothing; `compose.baseline`
  reads the record (or a seed preview). Removing the record (as root) makes
  the next tenant run seed again; an admin run rewrites it.
- **Kept in git, never trusted from there.** The server and the CLI copy each
  record to `baseline/<node>/<project>.json` of the state repo after a change
  (`hlctrl_core::baseline_history`), one commit per change with the call's
  reason, so the owner can read how a ceiling came to be. The copy is history
  and nothing else: the helper enforces the node's record, never the repo's
  file, and a node never pushes. The writer is best effort (a failed commit
  never fails the change; `history: pending`) and a reconcile catches up (run
  in the background while a `pending` is outstanding). The
  only write is `GitRepo::land_tool_commit` under `ToolArea::Baseline`, so a
  path outside `baseline/` is `write_refused`. The text read through
  `compose.baseline` is already scrubbed of the project's secret values by the
  helper; it passes `secret.scrub` again and the controller masks the free-form
  item values (an unjudged key's value, a network definition's options) by
  name and shape before it is written, and commits nothing if the scrub fails.

Residual risk: the record is trusted state on the node. Root on the node can
edit it, as root can edit anything; the helper refuses a record directory that
is not root-owned or that is reached through a symlink, so no other user can.

### 8.8 The dry run (`compose.config`)

`compose.config` is the judge-only dry run the approval gate reads. It takes
the project's SH lock and writes nothing. Of the rendered config it returns
only the cut the compose standards read (`standards`, below), never the
environment.

- **What it renders.** The project with every profile it declares enabled
  (`config --profiles`, then one render with all of them), so a service behind
  a profile is judged as the run that enables it would be. With a `candidate`
  the `-f` files are the helper's private copies, the candidate's content in
  place of its file. Only the project's own compose files can be candidates:
  a write to `.env`, an `include`d file, an `env_file` or an `extends` source
  is not dry-run at write time, and the next run's own check judges it.
- **How it judges.** The pre-check and the full check as a run makes them,
  decided for the request's role with the project's baseline: its record, or
  with none one seeded from the running containers in memory, intersected
  with the render. For a tenant an elevated item counts only while its
  definition pin holds; for an admin the pin does not apply. The admin's verdicts are its own (only `Keep`
  findings refused); the baseline only sets its items' statuses.
- **What it reports.** `host_paths` (every entry's verdict); `refusals`, what a
  run by this role would refuse, as `bind_denied` carries them (each tenant
  refusal with its `item` and its `lift`: `floor`, `allowance:<field>`,
  `baseline` or `listed`); `baseline`: `recorded`, `seeded` or `none` (the
  pre-check refused before a render); and `items`, every out-of-scope item of
  the render once per service, each with `elevated` (the one compiled-in
  definition, `baseline::item::elevated`), the rule that names it and its
  `status`: `in_baseline`, `in_allowance` (a tenant's allowance admits it),
  `in_shared` or `new`; and `depends_on`, each rendered service's
  dependencies, from which the server's approval of an op naming services
  takes the services it deploys. The server's content approval (§6) reads the `new`
  items for an admin and the `refusals` for a tenant's write.
- **`report_shared`.** The request may carry the server's `shared` allowance
  fields. They are matched exactly as a tenant allowance is (bind subsumption,
  modes, classes) and mark an item `in_shared`; they admit nothing, for either
  role: the refusals and verdicts are unchanged.
- **`standards`.** A rendered report also carries the compose standards'
  sources (`StandardsSources`, §8.9): every raw compose file compose reads
  (the `-f` files, the candidate in its file's place, each `include` and
  `extends` file inside the project directory), each with
  `${PROJECT_BASE_PATH}` resolved as compose resolves it there
  (`compose::interp`, the bind check's resolution: an included file sees the
  including project's value), and the render cut to the keys the standards
  read (no `environment`). Known secret values are scrubbed from both. The
  helper judges nothing here. At most 4 MiB of raw text; files past it are
  named in `omitted`.

### 8.9 Compose standards

The homelab compose standards (absolute `${PROJECT_BASE_PATH}` paths, `net-*`
networks declared with `name:`, no implicit `default` network, internal inner
networks, egress and reverse-proxy networks and their owners, each
attachment's `gw_priority` as its network expects (the network's
`standards.gw_priority_label` label, else `-1` for a non-internal bridge;
internal and non-bridge networks unchecked), pinned addressing inside the
node's range, every service that mounts the docker socket hardened as a
socket proxy (whatever its image), images on `latest` (a commented major tag
only for a key service such as a database, never a digest), published
ports on a named interface (the node's inventory `lan_ip`), an explicit
`no-new-privileges`, a reason on every `cap_add` entry, an opt-out of the
healthcheck only for a throwaway test endpoint (a commented `disable: true`
is still a warning, with a real check suggested from what the image's
files hold), a healthcheck of each
service's own) are a server-side
policy, not a floor: `hlctrl_core::standards::check` judges a dry run's
sources (§8.8) with `server.yaml` `standards` and the render items' baseline
statuses (nothing new joins `net-traefik`). The network definitions the
`gw_priority` rule reads come from the dry run (`StandardsSources.networks`,
the live networks the render names, readable for a tenant's own project),
or, for an external network that does not exist yet, from its owner
project's render, which the server reads as the admin and takes only that
network's driver, `internal` and labels from. The verdict is the caller's role:

- **Tenant:** an error finding no exception covers refuses the call (`denied`,
  rule `standards`, the findings in `data.findings`): a compose-file write
  (checked out of the lock and again under it), `homelab_secret_wire`, and
  `up`/`rebuild` (a dry run for the tenant's role before the run).
- **Admin:** never refused. The findings are warnings in the response, in the
  approval summary when the call asks for another reason, and on the CLI's
  stderr; they never make a call ask.

No node policy key exists for them, and the helper's floor and bind policy
are unchanged. An exception (`standards.exceptions`) reports a finding
`excepted` with its reason. `homelab_compose_standards` / `hlctrl compose
standards` read the findings of existing projects and refuse no one.

A k3s application's manifests are judged by the rules that say something of a pod
(`hlctrl_core::standards::manifests`), on what `kube.diff` reports of the rendered
containers and of the lines that name an image or an added capability. The roles and
the exceptions are the same: `homelab_k3s_apply` refuses a tenant an error finding
before anything is applied, and `homelab_k3s_diff` shows them.

---

## 9. Filesystem backends

**ZFS is the reference model; btrfs implements what it can.** btrfs serves hosts
running a kernel where ZFS DKMS is risky — desktops, not servers. The capability
asymmetry is intended: the controller's trait family follows ZFS's model, and
btrfs reports what it has and returns absent for what it does not.

### 9.1 Command surface

Native tools only, run by the helper with fixed argv; the controller never
builds these commands. `df` and `findmnt` are not used for space accounting:
`df` misreports on ZFS and on btrfs. The helper also reads `/proc/self/mountinfo`
and `/proc` natively, never through a child program.

**ZFS** — `-p` throughout, for exact bytes:

```text
zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation
zfs   list -Hp -t filesystem,volume {-d N|-r} -o <cols> -- <dataset>
zfs   list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg ...
zfs   get  -Hp -o property,value,source -- <props> <dataset>
zfs   holds -H -- <snapshot>...
```

**btrfs** — `--raw`, for exact bytes: `filesystem show`, `filesystem usage`,
`subvolume show`, `subvolume list`. Path arguments are passed as
`/proc/self/fd/N` of a descriptor the helper resolved itself.

Path→volume resolution is native: `fstat(fd).st_dev` is matched against the ZFS
sources in `/proc/self/mountinfo` (`zfs.resolve_path`), so a nested dataset is
found by device, not by mountpoint prefix. btrfs uses `btrfs subvolume show`.

### 9.2 Capability gaps

- **btrfs has no per-subvolume space accounting without qgroups**, normally
  disabled for their performance cost. Per-subvolume `used`/`avail` are not
  offered. **Qgroups are never auto-enabled.**
- btrfs has no user properties, no holds and no dry-run destroy.
  The retention TTL and hold-based pinning are ZFS-only: a btrfs pre-op snapshot
  carries no TTL stamp, and `ttl`/`hold` are refused on a btrfs snapshot.
- **The btrfs delete is checked, not dry-run.** `btrfs.destroy_preflight`
  reports the blockers (top level, default subvolume, nested subvolumes,
  mounts of it or beneath it, overlays, other mount namespaces, processes
  with a cwd, root or executable on it, a project directory, a cut-short
  process scan); `btrfs.subvolume_delete` takes the id the preflight read,
  recomputes the blockers under the helper's lock, and refuses while any
  stands. A process holding an open file descriptor on the subvolume (but
  no cwd, root or executable there) is not looked for; what the kernel does
  with a delete under an open file is not verified here.
  Creation and deletion are bounded by the policy's `btrfs.subvolumes`.
- **No btrfs quotas, rollback, diff, share or retention.** Qgroups do not
  sit well with a snapshot on every write and are filesystem-wide to turn
  on; a btrfs rollback is a delete-and-resnapshot that changes the
  subvolume's id and needs its users stopped. The reasons are in
  `docs/filesystem-capabilities.md`.
- Snapshot identity differs structurally: ZFS `dataset@name` versus a btrfs
  path under `.snapshots/`. On the helper's wire a ZFS snapshot is a
  `SnapshotName` and a btrfs one a `PathRef`; on the controller an opaque
  `SnapshotId` carries the backend tag so nothing parses `@`.
- **btrfs enumeration is scoped to a mount**: `btrfs.usage` and
  `btrfs.subvolumes` take a `PathRef` beneath a policy root, and the controller's
  storage report asks only for the mount known from inventory (`docker_root`). A
  btrfs node holding data on another filesystem will not show those subvolumes,
  though `btrfs.filesystems` lists the filesystem itself. A mount or subvolume
  the controller's guard denies, that lies under no policy root, or that the
  helper refuses is skipped and counted as hidden, never an error.
- **Depth is ZFS-only.** `zfs.list` takes a depth; `btrfs.subvolumes` lists the
  whole filesystem.
- **Pool is a ZFS concept.** Surfaces accepting a `pool` argument reject it for a
  btrfs target; btrfs targets are addressed by node.
- **A `directory` node has no backend at all**: no snapshot, no dataset, no
  storage report. Absence is the honest encoding here too.

What each filesystem serves is one exhaustive table, `Filesystem::supports`
(`hlctrl_core::fs::capability`; the table is in
`docs/filesystem-capabilities.md`). A storage tool needs one
capability; it is not served when no enabled node has it, and a call naming a
node without it is `unsupported` before the node is asked. btrfs serves the
pre-write snapshot, the storage report, subvolume create/destroy (and its
preflight), and snapshot list/create/destroy, addressing a subvolume by its
absolute path.

These follow from the stated posture — **ZFS first-class, btrfs fallback** — and
are accepted boundaries, not defects. A btrfs backend that reported a
plausible-looking number where it has none would be worse than one that
reports nothing.

### 9.3 Snapshot naming

The helper composes every pre-operation snapshot name:
`pre-<slug>-<YYYYmmddTHHMMSS>`; `slug` is
a `PreOpSlug`, which fails closed rather than being rewritten. The timestamp
makes the name collision-safe: `zfs snapshot` fails on an existing name.

The `pre-` prefix is a **contract with the node's snapshot reaper**, whose
allow-list is anchored on it: the reaper destroys nothing it does not recognise,
so a snapshot named outside
the convention is never reaped and becomes permanent debris. The helper's
destructive snapshot operations (`zfs.rollback`, `zfs.destroy_snapshot`) accept
`pre-*` names only from a tenant, so a grant can neither roll back to nor destroy a
snapshot taken by anything else (`zfs-auto-snapshot`, an operator, a replication
tool). The owner may name any snapshot, behind the approval
`homelab_dataset_rollback` and `homelab_snapshot_destroy` ask.

**What hlctrl emits is narrower than what it accepts.** A snapshot on a managed
dataset may have been created by anything, so the accepted `SnapshotName` is the
set the backends themselves permit: the dataset-component characters
(`[A-Za-z0-9_.:-]` plus space, no leading `-`), with no `@`, `#`, `%`, `,` or
`/`, and `.` and `..` refused as whole names. A name hlctrl refuses but the
backend produced would make an enumeration of its owner hard-fail.

**Every ZFS `pre-` snapshot has a retention TTL**, in the TTL property the node
policy names (`snapshots.ttl_property`, `dredge:ttl` by default). One taken by
`homelab_snapshot_create` with a `ttl` is stamped with it. Any other whose
dataset sets or inherits the property inherits it; the rest are stamped at
creation from the node policy (`snapshots.pre_ttl`, default `14d`), so no `pre-` snapshot depends
on its dataset having the property set. The helper does both; the controller
neither reads nor sets the TTL property on a snapshot or dataset (it reads only
the property's name, with the node policy). The stamp expires a snapshot only if
the reaper reads the per-snapshot property (its contract, not verified here).

**No operation emits `zfs snapshot -r`.** Recursive snapshots near a pool root
fan out across every descendant dataset. The prohibition is enforced by the
absence of a recursive code path and by a source test on the argv builders.
`homelab_snapshot_create` additionally refuses a pool root, so a caller-chosen
snapshot is never taken at the top of a pool. Likewise no operation emits
`zfs hold -r` or `zfs release -r`: `zfs.hold`, `zfs.release_hold` and
`zfs.release` each act on one snapshot and one tag.

### 9.4 Dataset destroy

`ZfsManager::dataset_destroy_preflight` and `ZfsManager::destroy_dataset`
(`crates/hlctrl-core/src/fs/destroy.rs`) back the
`homelab_dataset_destroy_preflight` and `homelab_dataset_destroy` tools and
`hlctrl dataset-destroy`. ZFS only. The controller sequences helper operations;
every command runs in the helper.

**Why the ordering matters.** `zfs destroy -r` on a busy dataset does not fail
cleanly: it destroys snapshots as it works through the hierarchy and then fails
"dataset is busy" on the filesystem. Everything below is arranged so that
nothing is irreversibly gone before the checks that could have predicted the
failure have passed.

**Preflight** (read-only). It reports the dataset and every descendant,
snapshots, holds, clones, the `zfs destroy -r -nv` dry run, host mounts and
holders, and derives `blockers`. It reads NFSv4 client state on the mounts'
devices (`nfsd.clients`, a count per client) without reporting it: NFS state is
not a blocker, because the destroy releases it (step 3).

| Blocker | Meaning | Remediable by |
|---|---|---|
| `guard_denied` | The path guard refuses `Destroy` on a dataset in the hierarchy, or hides descendants from this caller. The set `-r` destroys is the node's, not the policy-filtered one, so a hidden child refuses the destroy. | nothing (change the node policy) |
| `pool_root` | The target is a pool's root dataset. | nothing (a pool is destroyed with `zpool destroy`) |
| `hold` | A user hold on a snapshot in the hierarchy. | `release_holds` |
| `clone` | A snapshot has a clone outside the hierarchy (`-R` is never emitted). | nothing |
| `legacy_mount` | A mounted filesystem has `mountpoint=legacy`, which `zfs unmount` refuses. | nothing (unmount it with `umount(8)`) |
| `host_mount` | A ZFS mount of the hierarchy that unmounting the dataset would not remove: a bind mount, or a snapshot mounted by hand, that no systemd mount unit is declared for. | nothing |
| `systemd_mount_unit` | A systemd mount unit file is declared for a mount point of the hierarchy (a NixOS `fileSystems` or disko entry, an fstab line, a unit file), so the unit holds the mount and, while it is active, `zfs unmount` is refused busy. Reported for a dataset's own mount too; every caller. | nothing (remove the declaration, then reload/rebuild; stopping or masking the unit does not clear it) |
| `container_holder` | A running container holds the dataset. | not remediable by the tool |
| `namespace_holder` | A process or non-container mount namespace holds the dataset. Carries each mount's propagation (`mounts`) and the host's peer mounts (`host_peers`) it was judged against. | nothing (stop the namespace's owner or unmount inside the namespace) |
| `overlay_mount` | An overlay mount (in the host namespace or another) has its `upperdir`, `workdir` or a lower layer on the hierarchy; overlayfs keeps its own reference, so the dataset stays busy after its own mounts are gone. Names the containers that have the overlay mounted. | nothing (stop them, unmount the overlay) |
| `uninspected_process` | The kernel refused the helper an entry of a process (`EACCES`), so it may hold the dataset. | `accept_uninspected`, the admin only (a tenant setting it is `denied`, `admin_only`) |
| `holder_scan_truncated` | The holder scan stopped at its pid limit, so a holder may be missing. | nothing |
| `mount_covered` | A filesystem NFS clients hold state on has another mount stacked over every one of its mounts, so the unlock the destroy uses would act on the covering mount. | nothing (unmount what covers it) |
| `dry_run_failed` | `zfs destroy -r -nv` failed. | nothing |

A namespace's mount is independent of the host's, and blocks, unless it is a
slave (`master:N`) or a peer of one of the host's own mounts of the hierarchy:
at that mount's mount point and root, with its PARENT mount in the same
`shared:N` group as the host mount's parent and the parent at the same mount
point and root (the helper's `host_peers` and each mount's `parent_shared`,
`parent_mount_point` and `parent_root`). The kernel propagates an unmount by the
parent's peer group at the mountpoint dentry, so the preflight assumes only such a copy goes with the host's unmount.
A private mount, a shared mount at another mount point or root, and one whose
parent is outside the host parent's group, or is a bind of another subtree
(another root), do not: that includes
`-v /tank/app:/tank/app:rshared` (the container's mount is in the host mount's
own group at the same path and root, under the container's rootfs) and a bind
made inside the namespace from the peer copy. The assumption is not a
guarantee: the post-unmount re-read of the holders decides, and refuses to
destroy while a namespace still mounts the hierarchy. Missing propagation, a
shared mount without a reported mount point, root or parent (group, mount point
or root), or a helper that reported no host peers, fails closed: a mount or host
peer missing any one of those values is treated as independent.
A locked mount (`MNT_LOCKED`, copied into a less-privileged user namespace such
as rootless podman or unprivileged LXC) is not unmounted by the host's unmount,
and mountinfo does not show the lock, so the preflight cannot see it; the
post-unmount re-read is what catches such a survivor before anything is destroyed.
The kernel likewise does not unmount a propagated copy that has submounts of its
own (a container that mounted a tmpfs on a directory inside its copy, for
example). The scan sees only mounts of the dataset, so such a copy is classified
as following the host; the post-unmount re-read then stops the destroy before
`zfs destroy`, leaving the dataset unmounted.

The NFS and holder reads cover only what they can see: open file descriptors are
not inspected, and neither is a mount namespace with no process in it (one kept
alive by an nsfs bind mount). Overlays are placed by the paths their mount
options show, against where the hierarchy is mounted and where its `mountpoint`
properties put it; an overlay reaching the dataset by another path (a symlink, a
mount the helper does not attribute to the dataset) is not seen. A dataset held
only by such a namespace or such an overlay is the case where the host's
unmount and the re-check pass and `zfs destroy -r` still fails busy after
snapshots are gone; the failure's message names those suspects. `proc.mount_holders` reports
`truncated: true` when it stops at its pid limit, and a truncated answer stops
the destroy.

**Destroy.** In order, inside one `lock.session` opened on exactly the keys
`zfs.destroy_keys` returns (EX on the projects living on the subtree, EX on the
dataset and every descendant, SH on ancestors):

1. The preflight, re-run under the lock. Every hold the caller names must match
   one that preflight found (by `snapshot` and `tag`) or the request is refused
   as stale. Every blocker must be covered by a named remediation, or the
   destroy is refused with the unresolved blockers.
2. `zfs.unshare` for each mounted NFS-shared filesystem, always (the `sharenfs`
   property is not changed).
3. `nfsd.clients` on the hierarchy's devices, read after the unshare. This
   reading, not the preflight's, decides whether to unlock, so state a client
   took between the preflight and the unshare is not missed. When it finds
   state: `nfsd.unlock_filesystem` on the root (one call unlocks every mounted
   dataset of the tree), then `nfsd.clients` on those devices again. The
   unshare precedes the unlock because the unlock does not release a read
   delegation while the dataset is still exported. State still held stops the
   run with `NfsStillHeld` (counts only) before anything is unmounted. No client
   is expired: an expiry drops all of a client's state on the server, not only
   the part on this dataset.
4. `zfs.unmount` for every mounted filesystem of the hierarchy, deepest mount
   point first, each as its own step. A dataset already unmounted ("not
   currently mounted", matched whole) is not an error; any other failure stops
   here with nothing destroyed.
5. Re-read the mount table and re-run the holder scan; anything still mounted,
   or a process that cannot be inspected unless the admin accepted that, stops
   the run with nothing destroyed.
6. `zfs.release` for each named hold.
7. `zfs.destroy`. The helper refuses a pool root and any dataset of the tree not
   allowed by policy, checks every snapshot of the tree for a clone outside it,
   refuses a snapshot with `userrefs > 0` and any dataset still in the host
   mount table, then runs `-n -v` as a tripwire against the names it checked
   before `zfs destroy -r`. A snapshot taken since the check is `conflict`
   (`tree_changed`) and the caller re-runs the preflight.
8. `zfs.list{names}` to verify the dataset is gone: `not_found` is the answer
   that confirms it.

Each completed step is recorded and carried by every error after the first
mutation, so a partial run is reportable.

**Operator limits.** What the destroy cannot see or does not do:

- **Busy with no visible holder.** A dataset can stay busy with no process,
  mount, hold, clone, nfsd client state or export-cache entry naming it (a kernel
  reference held by nfsd is suspected; **unverified**). The run fails at `zfs
  destroy -r` after the unmount, with snapshots possibly already gone. Restart
  `nfs-server` or reboot the node, then run the destroy again: a retry is safe,
  because a fresh preflight proceeds from what is left.
- **An accepted uninspected process.** `accept_uninspected` adds no force: if
  the process does hold the dataset, `zfs destroy -r` fails busy after it may
  have destroyed snapshots. A btrfs delete has no such acceptance: the helper
  refuses it for every caller while a process cannot be inspected, and a
  project teardown therefore checks again before it removes anything.
- **NFS client mounts.** A client that mounted the share must unmount it on the
  client first. A plain client mount with no open state leaves nothing in nfsd's
  client table, so the server-side scan cannot see it.
- **Duplicate exports.** Do not list one client in `sharenfs` by both its IP
  address and its hostname: the duplicate-export warnings make unsharing
  unreliable.
- **Replicas.** Deleting a syncoid source does not prune its replica. Destroy the
  replica separately, on the node and pool that hold it; that pool's dataset
  needs an `allow_datasets` entry in that node's policy for a grant; an admin
  needs none (the destroy asks).
- **systemd mount units.** After destroying a dataset that had a
  `zfs-mount-generator` mount unit, run `systemctl daemon-reload` on the node;
  the destroy does not.
- **Compose bind mounts.** A dataset reported orphaned may still be bind-mounted
  by another compose project by absolute path. The destroy does not read compose
  files; a project that is down holds no mount and is invisible to the holder
  scan. Check before destroying.

---

## 10. Node privileges

Full record in `docs/filesystem-privileges.md`.

**There are no sudo grants.** The ctrl surface holds no privilege on a node. The
helper runs as root under socket activation and serves the closed operation set
(§2); the controller's identity on a node (`hlctrl`) is a relay-only account in
no `docker`, `sudo` or `wheel` group. Privilege is therefore a property of the
operation set and the node policy, not of a grant the controller must keep in
step with its code.

**Read-only and mutating operations are served by the same root helper.** What
bounds them is the policy (§8), the floor (§7.1), the fixed argv (§3) and the
locks (§8.4), not the identity that runs them. Root-only reads — NFSv4 client
state under `/proc/fs/nfsd/clients`, every process's `ns/mnt`, `cwd`, `root` and
`exe` links, `/proc/locks` — are native reads inside the helper.

**What the helper requires of a node**, and how `hlctrl privileges --check`
verifies it (`meta.hello`: reachability, helper and protocol version, platform,
features, policy digest, ops the controller uses that the helper lacks, ops whose
params or result schema digests differ from the controller's), is in
`docs/filesystem-privileges.md`.

---

## 11. Gating and interop

- **CI gating for destructive code.** `ci-slow` merges the PR head onto master,
  runs the workspace tests on that merge, compiles every integration test target,
  runs the VM suites (the helper against real ZFS and btrfs in a fresh guest, on
  a KVM host) and builds and smoke-tests the server image before the PR can merge.
  A release publishes the helper binary those suites tested. Run the suites
  yourself with `integration/vm-local-test.sh` (`integration/README.md`).

---

## 12. Implementation status

Normative above; implementation status here. A row not marked unverified
describes what the code does.

| Item | Status |
|---|---|
| Node helper (`hlctrl-priv`) | Done. Socket-activated root helper serving the `Method` enum (`crates/hlctrl-priv/src/proto/method.rs`): `meta`, `policy`, `helper`, `lock`, `path`, `dir`, `file`, `secret`, `zfs`, `btrfs`, `proc`, `nfsd`, `docker`, `compose`, `sanoid`, `host`, `storage`, `system`, `kube`. Peer check on `SO_PEERCRED`; policy loaded per connection. |
| k3s nodes | Done in code. The reads behind `homelab_which`, `_status`, `_logs`, `_inspect` and `_node_stats`; `kube.{diff,apply,remove,scale,exec,job_start,job_list,job_remove}` behind the `homelab_k3s_*` tools; their CLI twins. For the admin, and for a tenant in the namespaces of its `namespace` rules, judged at the server and again by the helper. Exercised against a real k3s by the NixOS VM test `packaging/tests/k3s-node.nix`, which CI does not run. Not built: copying a file into a pod, scaffolding, the secret tools on manifests, image staleness. |
| Relay transport | Done. Forced-command `hlctrl-priv relay`, one SSH session channel per connection through a pooled session, no forwarding (`hlctrl_core::priv_client`, `ssh_pool`). |
| Controller-side remote shell | None on the ctrl surface: no production code path calls `SshRunner::run_remote*` (only trait definitions and test mocks reference `RemoteCmd`). The trait keeps its `&RemoteCmd` signature, and `frag!` rejects `sudo`. |
| Node policy | Done. `/etc/hlctrl/policy.yaml` (`roots`, `fs`, `fs.redact`, `update`, `snapshots`, `sanoid`, `kubernetes`, `btrfs`; any other key, `exec_into_privileged`, `bind`, `compose.grants`, `compose.networks` and `compose.pull_budget_secs` included, fails the load), fetched with `meta.policy_get` (digest, `peer_uid`, `roots`, `fs`), controller `PathGuard` built from it (`hlctrl_core::node_policy`). A `nodes.yaml` that carries `fs_rules` (or the boolean `zfs`) fails to load. |
| Policy propagation (`policy.sync` + reconcile) | Done in code. The helper op `policy.sync` creates the node's shallow, sparse clone of the state repo when it is missing (given `HLCTRL_CONFIG_URL`), fetches it, on a node that pins signing keys (`/etc/hlctrl/allowed_signers`) requires a pinned key's SSH signature on the `nodes/<host>/` content it would install, validates the fetched node policy and only then updates the work tree; the server's change-aware webhook (one push hook on the state repo) requests it for `nodes/<host>/**` pushes (a push whose changed paths are all tool-owned, `changes/`, `baseline/` and `proposals/`, only pulls the server's clone and applies nothing) and reconciles node policy digests (`meta.hello`'s `policy_digest` against the file in the clone) at startup and, for the helper nodes the push did not already sync, after a push that changed `inventory/**` (there a node with no policy file in the clone is `skipped`, not `failed`: that is its normal state); a webhook contacts the nodes whose own `nodes/<host>/` changed plus those whose sync failed in the previous apply that reached its node phase (a failed diff reconciles every node); there is no reconcile on a node reconnect. `server.yaml` is reloaded after any applied push that changes its digest; the server pulls its clone through a read-only view (`ReadOnlyClone`) and writes it only through the write guard (`GitRepo::land_tool_commit`: `changes/`, `baseline/` and `proposals/`). **Unverified** against live nodes. |
| Helper self-update (`helper.update`, `helper.update_status`) | Done in code; **no VM or live-node test**. Debian: signed release asset downloaded with `curl` from the policy's `update.releases_url` (GitHub's one redirect to its asset storage host followed by the helper, no other), Ed25519 verified against the policy's `update.public_key` before anything runs, staged file's `--version` and `check-policy` run, `.prev` kept, atomic rename (`crates/hlctrl-priv/src/ops/update.rs`). NixOS: starts `nixos-upgrade.service`. Opt-in per node by the `update` policy section. Controller: `hlctrl privileges --update`, `hlctrl privileges --status`, `homelab_helper_update`, `homelab_helper_status`, and the server's startup auto-reconcile of helpers older than the server (`Propagator::update_helpers`). Release signing (`HLCTRL_SIGNING_KEY`) is in `release.yml`. Release signing also publishes the public key (`hlctrl-priv-release-key.pub`). **Unverified:** a full update against a live GitHub release (the redirect host and the `curl` write-out were checked against github.com by hand, the op itself only against a fake `curl`); the `Bearer` token header against a server that requires one; the NixOS path on a node. |
| Path guard | Done. Shared grammar and evaluation in `hlctrl_priv::guard`; helper policy is closed for paths, broad-read for datasets; compiled-in `ALWAYS_BLOCKED`. An admin's storage identity lookup (`zfs.resolve_path`, `btrfs.subvolume_show`, `path.stat`, `path.resolve`) is judged by `RuleSet::evaluate_identity_admin` through `ops::check_identity`, sealed to those ops' params: no configured block refuses it, the floor binds it. Unit-tested over a tempdir and fake `zfs`/`btrfs`; no VM test exercises it. |
| Path resolution | Done. `openat2` beneath root fds, no symlinks, no hardlink mutation, a clippy ban on path-taking `std::fs` calls. The one lookup that follows symlinks is `storage.identify`'s (`fsops::resolve::open_following`), which yields an `O_PATH` fd only. |
| Storage identity (`storage.identify`) | Helper op done (`ops::storage`, `proto::storage_ops`). The controller's discovery and definition reads use it for every storage answer (`hlctrl_core::explore::identify`: `homelab_which`, `homelab_describe`, `homelab_service_list`, `hlctrl which`, `describe`, `service-list`); a helper without it is reported per answer (`storage_error` or a note naming `hlctrl privileges --update`), never answered by the policy-bound ops. Takes no node policy and no role (§8). Unit-tested over a tempdir with a fixture mount table, an injected `f_type` probe and a fake `btrfs`; no VM test yet, so real ZFS (including whether the `O_PATH` open mounts a `.zfs/snapshot/<s>` automount) and real btrfs are unverified. |
| Node statistics (`system.stats`) | Helper op done (`ops::system`, `proto::system_ops`). Unit-tested against fixture `/proc` and sysfs trees; the VM suite covers CPU, memory, the ARC and container names (the guest has no GPU). The amdgpu figures and sensors were read from real cards by the sampler run outside the helper unit. Not run on real hardware: per-process GPU memory (amdkfd, fdinfo) and `nvidia-smi`, including under the helper unit's `SystemCallFilter`. |
| File tools by policy root | Done. Every file tool and `hlctrl` file command takes `service`, `root` + `node`, or (an admin's) `node` alone with an absolute path (`hlctrl_core::files::target::FileAddress`, `resolve_absolute_file`: a path inside a root resolves as the root's; one outside every root goes to the helper's `{abs}` form, `ops::check_fs`, with no lock and no snapshot, its writes behind `write_unlisted_path`; a grant is refused before resolution); a root-addressed path is relative (absolute and `..` refused), its root a lookup key into the helper-reported policy, resolved by `files::target::resolve_root_file` with the same guard, secret floor and symlink refusal; the enclosing project from `compose.discover` gives its lock, compose validation and grant target, a path in no project is `OpTarget::Path` without `project` (covered by `root`, unscoped `path` and `node` rules only), a compose file name in no project is refused (`unvalidated_compose`), the root itself is read-only. Unit-tested against the real helper ops over a tempdir and a canned helper; no VM test exercises it. |
| Secrets floor | Done. `crates/hlctrl-priv/src/floor.rs`; write-only `secrets/`; private keys by content (`holds_private_key`, sniffed in `ops/file.rs`), credential stores by name, the controller's path floor on the helper's functions; `secret.set`/`env_keys`/`env_set`/`generate`/`copy`/`list`/`delete`; `homelab_secret_list` returns names, kinds, sizes, times, owner, group, mode, value lengths and env key names with their value lengths, never content or a hash; `homelab_secret_delete` (`hlctrl secret-delete`) removes a secret or one env key after a `pre-` snapshot, asking an admin first. Unit-tested against the real helper ops over a tempdir and a canned helper; VM suite case `helper_secret_list_and_delete`. `homelab_secret_wire` (`hlctrl secret-wire`, `hlctrl_core::files::wire`) writes a secret's delivery into a compose file (`env_file`, or `secrets:` with a `*_FILE` variable) as a comment-keeping textual edit, verified by a parse against the intended additions and a render before and after, through the compose-file write path; unit-tested on golden YAML, against the real helper file ops with a canned render, and on both edges; no VM test exercises it. |
| Baseline history in git | Done in code (`hlctrl_core::baseline_history`; not run against a live node or the real state repo's hook). Best-effort copy of a project's record to `baseline/<node>/<project>.json` after a baseline change (the baseline tools, an approved write that recorded items, an operator's `up`/`rebuild`, the CLI's equivalents), a reconcile at server start and `hlctrl state sync-baselines`; the only write is `land_tool_commit` under `ToolArea::Baseline`. |
| Output scrub (§7.4) | Done in code. One set per op (`hlctrl_priv::ops::scrub::Secrets`) over `docker.logs`, `docker.container_detail`, `docker.exec`, the `compose.run`, `compose.build` and `compose.oneshot` streams, `compose.config` reports and every compose op's errors, and `file.read` (its 16-byte view); `scrubbed_file` refuses a write computed from a scrubbed read (`files::read::read_write_base`). Unit-tested against the real helper ops over a tempdir with a fake `docker`, and on the controller against canned helpers; no VM test exercises it. |
| By-reference secret write | Done. `homelab_secret_set` resolves `op://` with the `op` CLI under its own service-account token; plaintext only in a zeroizing buffer and the helper's stdin stream. |
| Helper-side secret values | Done. `homelab_secret_generate` and `homelab_secret_copy` (`hlctrl secret-generate`, `secret-copy`) over `secret.generate` and `secret.copy`: the value is drawn or copied inside the helper and never reaches the controller; grantable (a copy on project or root rules covering both projects, never a node rule); pre-write snapshot of the destination. Unit-tested against the real helper ops over a tempdir; VM suite cases `helper_secret_generate_and_copy` and `helper_secret_copy_and_generate_stay_in_secrets`. |
| Caller roles | Done. Every helper request that judges or touches content carries a `role` (`hlctrl_priv::proto::role::Role`: `admin`, or `tenant` with its projects and `Allowance`), asserted by the controller (`hlctrl_core::caller::CallerRole`, no default): `admin` for operator sessions and the CLI, `tenant` with the grant's resolved allowance for grant tokens. The helper trusts it. The floor is one table of rule, direction and role (`hlctrl_priv::floor::refuses`); compose findings are classed and decided per role (§8.5); the baseline is per project on the node (§8.7). Node policy holds no per-role rule. |
| Bind policy | Done. `compose::bind::check` judges every host path into classed findings (`compose::judge`, `class_of`) with no node policy and no caller; `compose::decide` gives the verdicts per role: an admin is refused only Keep findings (`invalid_path`, `io`, `secrets_interpolation`) and reports the rest `admin`; a tenant is refused Strict findings and every out-of-scope one its allowance (`binds`, `bind_classes` incl. `docker_state`, `devices`, `socket_proxy`, `secret_mounts`) does not admit, reported `allowance:<field>`, a refusal carrying its `item`; in a project the owner lists in `server.yaml` `trusted_projects`, a tenant is also admitted a tree-placement finding on a path of the project's own tree (`trusted`, §8.5 *Trusted mode*; unit tests in `compose::bind` and `compose::decide`, not run against a live node). A socket proxy (any image) is the elevated `socket_proxy` item at either tier (`compose::proxy`); no image is pulled, pinned or vetted. A tenant's out-of-scope items are admitted by its allowance or by the project's baseline (§8.7: recorded by admin runs, seeded from the running containers without elevated items, intersected by tenant runs, elevated items pinned for a tenant by the service definition alone, judged without the pin for an admin (`baseline::admin_baseline`); a writable mount over a compose-read file never admitted to a tenant, nor by the baseline a path reaching another project's `secrets/` or a writable mount above another mount's source; `baseline::store`, `ops::compose::prepare`; read op `compose.baseline`, served as `homelab_compose_baseline` and `hlctrl compose-baseline` (`hlctrl_core::compose_baseline::baseline`), grantable on a project; admin-only `compose.baseline_add`). The dry run `compose.config` (§8.8) renders every profile and reports each out-of-scope item with `elevated` and its status, and the refusals a run by the role would meet; the server's content approval (§6) reads them. |
| Compose capabilities | Done. `compose::content::check` names `privileged`, `cap_add`, host namespaces, unconfined `security_opt`, `device_cgroup_rules`, `group_add`, device requests (each `gpus` or reservation entry, CDI names in `devices`), `annotations`, an off-node `logging` driver or option and an OOM exemption as out-of-scope items; `content::volumes` and `content::networks` the existing volumes and networks that are not the project's own. An admin is admitted all of them but a broken `network_mode: service:` chain; a tenant only what its allowance names, whatever image the service runs. A tenant's `start`/`restart` refuses a `stale_container`. Covered by unit tests and the VM suite (`helper_judges_compose_capabilities`). |
| Compose standards (§8.9) | Done in code. `hlctrl_core::standards` (`config`, `yaml` on `saphyr-parser`, `rules`) over the `compose.config` report's additive `standards` sources; `server.yaml` `standards` (MCP and CLI read the same section); a tenant refused on compose-file writes, `homelab_secret_wire` and `up`/`rebuild`, the admin warned; `homelab_compose_standards` and `hlctrl compose standards`, which add `drift` findings (a running container's live `GwPriority`, from `docker.container_detail`); the live per-node `gw_priority` table in `homelab_usage` and `hlctrl usage` (`docker.networks`, read as the admin); further rules (published ports against the inventory's `lan_ip`, `no-new-privileges`, `cap_add` reasons, `privileged` named, a healthcheck of each service's own with the image's HEALTHCHECK as the suggestion, a comment on every non-`latest` tag), the healthcheck opt-out (`healthcheck_disabled`, a warning, a real check suggested from the image's files: the helper reads the image's overlay2 layers with `fsops::layers`, existence only, no symlink followed, whiteouts and opaque directories honoured; any other store gives no suggestion), image mounts admitted and their sources held to the image tag rules, and health drift (an `unhealthy` container, or one with no health that is not a commented opt-out), line comments read from the raw file through anchors and merge keys. Golden unit tests per rule, the role verdicts on each edge against canned helpers; no VM test exercises it. Partly checked: `extends` from a file outside the project and anchors are judged from the render but located only at the nearest raw key; an IPv6 subnet is not range-checked; an external network that does not exist and has no configured owner gets no `gw_priority` check; a cross-project network's single owner is checked only as "no project declares a reserved name". |
| Compose build and limits | Done. `compose.build` (`docker compose build [--no-cache] [--pull] [--with-dependencies -- <service>…]`, Compose 2.24.0 or newer when services are named) is its own op with the pre-check, bind check and EX project lock of `compose.run`; `homelab_compose`/`hlctrl compose rebuild` with `no_cache`/`pull` call it before the `rebuild` in one lock session that holds the project lock across both steps (30 s wait, `locked` when busy) and report which `stage` failed. A helper without the op is answered with a hint to update it. Every streamed compose child is killed after 2 hours (`build`, `up`, `pull`, `rebuild`) or 1 hour (every other verb), or 64 MiB of output (`limit_exceeded`), and the controller keeps the last 2000 lines of each stream. |
| Compose one-shot | Done in code; VM suite cases `helper_compose_oneshot_runs_reports_and_leaves_no_container` and `helper_compose_oneshot_runs_nothing_the_checks_refuse` (run by CI's slow tier). `compose.oneshot` (`ops::compose::oneshot`) under the EX project lock, after the pre-check, render and bind and capability checks of `up` and, for a tenant without `exec_privileged`, the privileged judgement of the rendered service; `docker compose run --rm --no-deps -T --pull never --name <helper's own>`, bounded and scrubbed as `docker.exec`, a killed run's container removed by name (`container_left` when that fails). `homelab_compose_run` and `hlctrl compose-run` over `node_ops::compose_oneshot` and `run_recorded_exec`; grantable on project and root rules only. A node needs a helper that serves `compose.oneshot` (`hlctrl privileges --update`). |
| Detached jobs | Done in code; no VM suite case. `compose.job_start` (`ops::compose::job_start`) is `compose.oneshot`'s detached form: the same EX project lock, pre-check, render, bind and capability checks and tenant privileged judgement, then `docker compose run -d --no-deps -T --pull never --name <project>-<service>-job-<16 hex>` with no `--rm`, so the container and its logs outlive the call. The project's job containers are counted under that lock first and 16 of them is `conflict` (`too_many_jobs`). Nothing is streamed and nothing is scrubbed: the reply is the job's identity, and its output is read afterwards with `docker.logs`. The container is removed only by a later call. `homelab_job_start` and `hlctrl job-start` over `node_ops::job_start` and `run_recorded_job`; grantable on project and root rules only, like `compose.oneshot`. A node needs a helper that serves `compose.job_start` (`hlctrl privileges --update`). Reading and clearing them is done too: `job.read` and `job.remove` (`node_ops::job_status`, `node_ops::job_remove` and `run_recorded_job_removal`), served as `homelab_job_status`/`hlctrl job-status` and `homelab_job_remove`/`hlctrl job-remove`. A job is recognised from the node's own `docker.ps` rows (project label, the job name of its service, and for a status read docker's one-off label), so the container a removal sends is the one this code enumerated; the removal is `docker.container_remove` kind `job`, never `-v`, and is read back with `docker.ps` again. A status read that fails for a reason other than the container being gone — the node down, the call refused, the lock held — is the call's error, not a shorter list. Grantable on project and root rules only, and `job.remove` is `always`-approved. |
| Locks | Done. Helper `flock` keys, global order, `lock.session`, implied keys, destroy set, `lock.status`; the controller holds no lock of its own. |
| Pre-operation snapshots | Done for the file tools and the secret write tools (`homelab_secret_set`, `_generate`, `_copy`; `files::snapshot::capture_pre_write`): fail-closed, `Ok(None)` only when there is nothing to snapshot. Not taken for dataset operations, `homelab_compose` or `homelab_compose_remove`. No `RecoveryProof` type exists. Each ZFS `pre-` snapshot inherits the TTL property (`snapshots.ttl_property`, `dredge:ttl` by default) its dataset sets or inherits, and is otherwise created with its own (`snapshots.pre_ttl`, default `14d`; btrfs snapshots carry none); one taken by `homelab_snapshot_create` / `hlctrl snapshot-create` with `ttl` is stamped with that instead (unit-tested with a fake `zfs`, the default and a non-default TTL property; the VM suite checks the stamp on real ZFS under a non-default property). The snapshot reaper is not part of this project; whether it reads the per-snapshot property is not verified here. |
| Filesystem capabilities | Done for `zfs` and `directory`; `btrfs` serves the pre-write snapshot, the storage report, subvolume create/destroy/preflight and snapshot list/create/destroy (unit-tested against fixture `btrfs` output, not captured from a live system; VM suite case: `btrfs_node` in `crates/hlctrl-mcp/tests/integration`), and not properties, quotas, rollback, diff, share or retention. Each node declares `filesystem: zfs \| btrfs \| directory` (absent means `directory`; the boolean `zfs` key and unknown values fail the load); `Filesystem::supports` maps it to capabilities, shown by `homelab_nodes`. Storage tools are hidden when no enabled node supports their capability (recomputed at startup and on an applied push) and answer `unsupported` for a node that lacks it; file writes on a `directory` node carry `snapshot: null` and a `no_snapshot_backend` warning. `meta.hello` features that disagree with the declaration are a warning only. No storage report for `directory` nodes (it would need a new helper op). Unit-tested; VM suite case: `directory_node` in `crates/hlctrl-mcp/tests/integration`. |
| Operation catalogue | Helper side: done, a closed enum with typed params and results. Tools are hand-written over the catalogue (§4.4); there is no generated surface and no type for the mutation and data-flow classes of §4.1, which are documentation (the grant op classes such as `@read` are a separate, enforced concept: `ops::OpClass`). `homelab_compose` resolves `service` through discovery and takes `operation` as an enum. |
| Attribute validation | Done. Owner, group and mode are validated types (`Account`, `ModeBits`); setuid is refused on every kind, setgid and sticky on non-directories; numeric ids and names are accepted. |
| Approval | Server-decided for admin calls (`crates/hlctrl-mcp/src/approval/`): per-tool modes from `server.yaml` `approval` over `DEFAULT_MODES` (the `always` tools, pinned by a test); gate per request (`clients`, `static_token`, `default`, `auto`); form elicitation (the ask returned as an `InputRequiredResult` and answered by a retry of the call) and `approve_tool` + `homelab_approve` (held calls in memory, bound to caller and to the gate that held them, single use, summary compared byte for byte with at most two recoverable mismatches, digest-checked replay) built and tested against an rmcp client; per-call choice between the two for a `honours_flag` client when `auto` chose elicitation (`gate::fits_dialog`); gate `none` for trusted automation (`clients.<client_id>` or `static_token` only, audited `approved_upstream`); `link` not built (no usable gate: `approval.gate.unavailable`, split `dynamic` (default allow, with an audit row and a result warning) and `always` (default refuse)); one prompt per call (reasons gathered in `approval::CallCtx`); the flag stands for the gate on `always` tools for flag-honouring clients, except the `HANDLER_GATED` tools; trigger `exec_privileged` for `homelab_docker_exec` and `homelab_docker_copy_in` (via `docker.container_inspect`); trigger `self_target` (§4.5); triggers `root_itself` and `write_unlisted_path` (an admin's change of a path no `fs.allow_paths` entry covers, in a root or outside them) for the file tools; compose-content triggers (`new_network`, `new_bind`, `elevated`, `other`) on compose-file writes and on `up`/`rebuild`/`homelab_compose_run` from the `compose.config` dry run (not on `start`/`restart`, which deploy nothing new), approved items recorded by `compose.baseline_add`, a write re-checked under the lock (`approval_stale`), `homelab_compose_run`'s `exec_privileged` from the service's rendered `privileged` item (`approval/content.rs`, `approval/triggers.rs`, `hlctrl_core::approval_gate`; tests `content_approval` in `crates/hlctrl-mcp/src/main.rs`); an audit row per outcome. Tenants are never asked: a grant's `approval` maps, and its rules', override the advertised flag per tool (`advertise_approval`, `GrantSpec::advertises_approval`). `require_reason` is server-enforced (`policy.rs`). `PlanHash` binding is not implemented. |
| Proposals | Done in code (`crates/hlctrl-mcp/src/proposals.rs` and `proposals/`; `server.yaml` `proposals`): the store, the capture/replay dispatcher (`approval::ProposalMode`), the executor, the Matrix and signed-callback notifier, the dashboard on its own listener and the wiki index (`proposals/index.rs`: each final proposal queued in its own transaction and written best effort to `proposals/<id>.md` through the write guard; `homelab_proposal_search` ranks through the wiki, resolves hits by id against the store, and falls back to FTS5), with grant op `approval: propose`. **Unverified:** the wiki index against a live mcp-md-wiki (the request and response shape is the changelog search's, tested against the in-process fake), the reverse-proxy setup of `docs/setup.md` Stage 5.4 against a live proxy, and the dashboard in a real browser. Known gap: a step's digest does not cover compose file content (`docs/decisions/triage-proposals.md`). |
| OAuth client policy | Done (`crates/hlctrl-mcp/src/principals.rs`, `server.yaml` `principals`): an OAuth operator is `owner` or restricted to a grant-shaped `allow` list (with op classes) and optional `deny` rules, unlisted clients are refused once any is listed, enforced at `tool_visibility_in` and `authz::permits` (tests `principals_*`, `a_restricted_client_is_limited_by_permits`). Binds OAuth operators only, never a grant, the static token or the CLI. |
| Dataset destroy | Done for ZFS: preflight (the blocker kinds of §9.4), re-verification under a destroy-set lock session, `-R` never emitted, no pre-operation snapshot. Helper behaviour covered by the VM suite (`integration/`); **unverified against live nodes**: NFS state keeps a superblock busy for `zfs unmount`; what `unlock_filesystem` releases on other kernels; `mount_covered` false-positive behaviour on a real host mount table; overlay detection against a real overlay's mountinfo options (fixtures only); that OpenZFS's "not currently mounted" stderr wording is the line the tolerance matches. |
| Sanoid configuration | Done in code, covered by unit tests over a fake `sanoid` and a VM-suite case against the guest's real sanoid (`helper_sanoid_get_set_remove_and_refusal`). `sanoid.get`, `sanoid.set`, `sanoid.remove` are off unless the node policy has `sanoid.config`, and refused on NixOS. They edit one dataset's section over a closed key set (`use_template`, `autosnap`, `autoprune`, `recursive`, `process_children_only`) behind a sha256 compare-and-swap and a check of the candidate by sanoid (`--readonly` with no action flag in a private directory: a parse and check of the configuration that lists no snapshot; sanoid has no check-only flag), and replace the file atomically. `homelab_sanoid_get`, `_set`, `_remove` and `hlctrl sanoid` (`get`, `set`, `remove`); grantable on a dataset rule, a grant may set `use_template`, `autosnap` and `autoprune` only, and not on a section that already carries `recursive` or `process_children_only`. The mutations need sanoid 2.1.0 or newer. |
| Copy into a container | Done in code; **no VM suite case**. `docker.copy_in` (`ops::docker`): the file arrives on the op's own input stream (`proto::stream`), hashed as it is read, so a short stream or a digest that is not the declared one is `conflict` (`checksum_mismatch`) before any docker call; the container is resolved before and again after the project's EX lock, and only the full id it found reaches `docker cp`; the target is probed by reading it back, so a regular file already there is `conflict` (`exists`) unless `overwrite`, a directory or a link is `conflict` (`not_a_file`) and never replaced, and a probe docker refuses for another reason is that error rather than an absent path (only docker's own path-level refusals — `Could not find the file … in container …`, `No such container:path: …` — say absent, and a stat failure that does not name the path does not); the write is a one-entry tar the helper builds (`docker/tar.rs`) that carries the mode and owner of the file it replaces unless the request names its own (an inherited mode loses setuid and sticky), unpacked into the target's parent directory with no `-a`/`-L`, and the file is read back and hashed, a mismatch being `verify_failed`, not a success, recorded in the changelog marked `UNVERIFIED`. A tenant meets the container rules of `docker.exec` (`tenant_scope`, and `exec_into_privileged` without `exec_privileged`). `homelab_docker_copy_in` and `hlctrl docker-copy-in` over `node_ops::copy_in_request`, `node_ops::docker_copy_in` and `run_recorded_copy_in`; the 16 MiB limit and a declared `sha256` are checked on the controller before anything is sent; grantable on container, project and root rules only; helper behaviour covered by unit tests over a fake `docker` (`ops::docker::tests`). A node needs a helper that serves `docker.copy_in` (`hlctrl privileges --update`). |
| Node-helper mutations | Done. `homelab_file_remove` (files, empty directories and, admin only, a whole tree with `recursive`: `dir.remove_tree`, tested over a tempdir in `hlctrl-priv`'s `tests/fs_ops.rs`, its nested-mount refusal as root only; no VM suite case yet), its `preflight` on both edges (the removal's own reads and nothing else, through `hlctrl_core::files::remove::preflight`: unit-tested there and exercised as the MCP tool and the CLI command over a tempdir), `homelab_file_write` with `kind: dir`, `homelab_file_rename`, `homelab_dataset_create`, `_set` (set and inherit), `_share`, `_rollback`, `homelab_snapshot_create`, `homelab_snapshot_destroy`, `homelab_compose` `kill` (one signal of a closed set to named services; nothing removed; VM suite case in `helper_compose_up_down`), `homelab_docker_image_prune`, `homelab_docker_exec` (argv in a running container resolved through exact-name discovery; helper-side timeout and output cap; output scrubbed of known secret values (the project's `secrets/` files and controller-named env values), best-effort; no argv allowlist; an operator's exec into a privileged container asks for approval (§6); changelog names the program only; grantable on container, project and root rules only; no `PlanHash` binding, `docs/decisions/docker-exec-without-plan-binding.md`), `homelab_docker_copy_in` (one file into a running container — see *Copy into a container* above), plus read-only `homelab_snapshot_list`, `homelab_dataset_diff` (`zfs.diff` between two snapshots of one dataset, never against the live filesystem; changed paths the path policy does not show are counted, not named; bounded by `limit`, with the child stopped and `truncated` set past it; helper behaviour covered by unit tests with a fake `zfs`, no VM test runs `zfs diff` against real ZFS), `homelab_docker_usage`, `homelab_docker_volumes`, `homelab_lock_status`. Dataset properties are limited to the helper's settable set (`sharenfs` included, with a closed option grammar; grants cannot set it); the owner's `homelab_dataset_set` also takes the node's reserved retention namespace (that of `snapshots.ttl_property`), `mountpoint` (beneath a policy root), `readonly`, `canmount`, `snapdir`, `copies`, `sync`, `primarycache`, `volsize` and a wider `sharenfs` grammar, and its rollback and snapshot destroy any snapshot; `encryption` is settable by no one. A rollback, destroy, unmount, or change of `mountpoint`, `canmount`, `readonly` or `sharenfs`, of a dataset mounted where the helper's own files are is refused (`helper_integrity`); a tuning property is not (`ops::zfs` `changes_mount`). |
| Container inspect | Done. `homelab_inspect` and `hlctrl inspect` (`hlctrl_core::inspect`) over the helper op `docker.container_detail`, which resolves the container through `docker ps -a` and returns a bounded subset of `docker inspect` (state, health, env, mounts, networks, compose labels, restart policy). The helper withholds (empty value, `withheld: true`) every env value whose name a dotenv file anywhere under the `secrets` directory (any letter case, any depth) of the container's compose project assigns, and reports how many as `env_withheld`; names are best-effort for a file whose name does not end `.env`: one that does not parse as dotenv contributes no names, and one that cannot be read is skipped; when it cannot establish those names (no compose project label, the project does not resolve, a secrets directory cannot be listed, or a `*.env` file in the tree cannot be read or parsed) it withholds every env value and still answers. The other values reach the controller unmasked, and it masks them with `files::redact::mask_env` under the node policy's `fs.redact` rule for `<working_dir>/.env` from the container's compose labels (the built-in tests when none matches or the labels are absent); a value the helper cut is masked whole. That masking is a name and value-shape heuristic. Health-probe `output` is free text the helper scrubs only for known values; the controller then masks it for every caller with `files::redact::mask_text` (a secret-named key's value, a `Bearer`/`Basic` credential, a URL password, PEM, a credential-shaped token) under the same `fs.redact` rule as the env (the node policy is fetched when an env value or probe output is shown whole), replaces a cut output whole and adds each replacement to `redactions`. Op key `container.inspect`, grantable on `container` and `project` rules. Covered by unit tests against a canned helper and by the VM test `helper_docker_container_detail_withholds_secret_env`, which runs `docker.container_detail` against a real docker. |
| Hold-based pinning | Done for explicit holds. `zfs.holds` is read (by `homelab_snapshot_list` too); `homelab_snapshot_create` / `hlctrl snapshot-create` place a hold on a new snapshot in the same helper call (`zfs.snapshot` with `hold`) or on an existing one (`zfs.hold`, op `snapshot.hold`); `homelab_snapshot_destroy` / `hlctrl snapshot-destroy` with `release_hold` release one (`zfs.release_hold`, op `snapshot.release`, approval-flagged); `zfs.release` is issued by the dataset destroy for a hold the caller named. No hold expires on its own, and the pre-operation snapshots of the file tools are not held. Helper behaviour covered by unit tests with a fake `zfs`; no VM test runs `zfs hold` against real ZFS. |
| Grant principals | Done (enforcement and administration). `/mcp/grant` admits only active grant tokens. `tools/list` and `tools/call` (hand-written `ServerHandler` for `HomelabServer`) hide and refuse the tools a grant has no operation for. Every tool (`crates/hlctrl-mcp/src/authz.rs`) checks the names a grant's call gives against the spec before any node is asked, asks only the nodes the grant has a rule for the op on, then authorizes its RESOLVED target (`hlctrl_core::op_target::OpTarget`) through `HomelabServer::authorize`, which returns the `Authorized<T>` witness every grantable action requires; a refusal, and any failure before authorization that would reveal existence (`HomelabServer::conceal`), is the uniform `HlError::ForbiddenByGrant` carrying only the op, the real reason and target going to the audit row. A table-driven test calls every grantable tool of `ops::TOOL_OPS` as a deny-all grant and checks the uniform refusal and that the helper is asked nothing; a source test checks `main.rs` reaches no node action except through `authz.rs`. Grant names resolve exactly (`discovery::NameMatch::Exact`), and an action tool authorizes every match of the name, never a filtered subset (`HomelabServer::require_in_scope`; an ambiguity then reaches the grant with the operator's in-scope candidates; `homelab_docker_exec` and `homelab_docker_copy_in` alone authorize the container the name resolves to, or every candidate of an ambiguity, `HomelabServer::exec_target`); list tools filter per item through a `ListGate` that audits the shown and filtered counts. A `project` rule covers the project's containers, services and paths; a `root` rule covers the same for every project whose policy root, as the node's helper reports it, is the named one (projects created later included; no dataset), the root being asked of the node only for a grant with such a rule listing the op there; a `container` rule only that container. `homelab_compose`'s lifecycle ops may be granted on `container` rules (`ops::container_scopable`): such a call must name `services`, and every container of them, and for `up`/`start`/`rebuild` of their transitive dependencies from the project's single compose file (`compose_read::ServiceGraph`; `include`, `extends` or several compose files refuse), must be covered (`HomelabServer::compose_target`); the run names exactly the authorized services, and the audit row lists the services, dependencies and containers. `compose.down`, `compose.rm` and `compose.rmi` on a `container` rule are refused as granting nothing. `docker.exec` and `docker.copy_in` are grantable on `container`, `project` and `root` rules only; a grant's `approval` maps are advertised metadata only, so nothing gates a grant's exec call beyond its rules, `require_reason` and the helper's controls (§6). A spec being created or replaced whose rule lists an op no tool performs, one its target kind can never cover, or `docker.exec` or `docker.copy_in` on a `node` rule is refused (`InvalidGrant::UnknownOp`, `OpTargetMismatch`, `NodeRuleRefused`); a stored grant with `docker.exec` or `docker.copy_in` on a `node` rule still loads (`GrantSpec::from_stored`, which also reads a target whose type field is spelled `kind`), and that rule authorizes no exec call and does not show the tool (`GrantSpec::rules_for`). A grant's `homelab_dataset_create` may name a mountpoint only under a `path` rule and, like `homelab_dataset_set`, set only the grant-settable properties. Dataset and snapshot tools resolve the dataset against the node's own listing (`fs::resolve::lookup_dataset`) before authorizing it, so a `dataset` rule (component-wise prefix, descendants included) scopes every dataset op, destroy included; `homelab_dataset_list` filters per dataset and shows a dataset-rule-only grant no pool aggregates or hidden counts. A rule's op may be a class (`ops::OpClass`, `@read`), expanded at each check and never containing an op a grant may not carry, and a spec may carry `deny` rules (`grants::DenyRule`); `GrantSpec::decide` evaluates the allow rules and then the deny rules, a deny always wins and only narrows, and `authz.rs` applies it at `permits`, to the entries of a file listing and a dataset listing (`denied_by_rule`, `deny_gate`, `path_denied`), with the uniform refusal and the reason `denied by deny rule` in the audit row. A restricted `principals` client takes the same `deny` rules and classes. Stated limits: a node-scoped op is refused only by a `node` deny, a global op by no deny, a project-level read only by a `project` deny, and a `path` deny names a path as a string (another hard link or bind mount of the same bytes is not covered). `homelab_grant_list` names corrupt stored grants (`corrupt`) beside the valid ones. `homelab_grant_create`, `_list`, `_show`, `_revoke`, `_extend`, `_update`, `_schema`, `_validate` (`crates/hlctrl-mcp/src/admin.rs`) are served only to an operator signed in with OAuth, whatever its scopes (`ToolOps::admin`), the mutating ones as `always` tools; create checks every node, project, container and dataset of the spec exists, and that a `root` rule's root is a `projects: true` root of its node's policy, and returns the token once; update replaces an active grant's spec (a whole spec, or a patch the server applies to the stored spec, `GrantSpec::patched`, which refuses a removal matching nothing) after the same checks, compare-and-swap on the stored spec's SHA-256 in one conditional `UPDATE`, audited with the spec before and after; schema serves the spec schema built from the validating code (`grants::schema`); validate runs a create or update draft through the same checks (the update path is `update_draft`, shared with update) and writes nothing. A grant has an expiry (`ttl_minutes`, at most 7 days, extendable) or none (`no_expiry`, lasting until revoked; extend refuses it with `no_expiry`). Covered by unit tests and the in-process MCP service; no VM test exercises a grant against a real node. |
| Sandbox-sidecar contract | Done on the controller side; **unverified against a real sidecar**. `GET /mcp/grant/sandbox-agent/liveness` (`crates/hlctrl-mcp/src/liveness.rs`) answers `{live, expires_at}` for an active, revoked or expired grant (`reason` when not live), 401 for no, two different, malformed or unknown grant tokens, 503 on a store failure, `Cache-Control: no-store`, not audited; mounted beside the grant route's 401-on-inactive middleware. `POST /mcp/grant/sandbox-agent/log` ingests the forge log (Audit log, below). `homelab_report_status` (`crates/hlctrl-mcp/src/grant_report.rs`): grant principals only (`ToolOps::grant_only`), op `report.status` on the global target, always the caller's own grant; at most 200 reports kept per grant; shown by `homelab_grant_list` (latest) and `_show` (last 20). Covered by unit tests and the in-process MCP service. |
| Tool-list change notifications | Done; **unverified against a real MCP client** (Claude Code's handling of `notifications/tools/list_changed`, and of a `subscriptions/listen` stream, has not been observed). `get_info` advertises `tools.listChanged`. The server holds no MCP session: a client's open `subscriptions/listen` request (`HomelabServer::listen`; only `toolsListChanged` is accepted) records its sink under the grant for a grant principal, or among the operators' entries (`OperatorSessions`, at most 64) for an operator, and is removed when the request ends (`crates/hlctrl-mcp/src/sessions.rs`, `GrantSessions`: at most 16 per grant, the oldest dropped). Operators are notified for a change of the `approval` or `principals` section of `server.yaml`. `homelab_grant_update` and `_revoke` notify that grant's subscriptions only after their write commits, each send bounded by a 2-second timeout; a sink that misses it is reported `failed` and stays recorded until its request ends; revoke then forgets them (an open listen stream of a revoked grant stays open and is sent nothing more). A change in the fleet's storage capabilities notifies every grant's subscriptions. The lock is never held across a send. Enforcement does not depend on it. Covered by tests against the MCP library's own client and over HTTP (notification seen by the updated grant's subscription and by no other grant's or operator's, the bound, revoke then 401); it has not been run against a real MCP client. |
| Operator prompts | Done. `sandbox_plan`, `sandbox_launch`, `sandbox_manage` (`crates/hlctrl-mcp/src/prompts.rs`, `#[prompt_router]`), listed and served only to an operator with `HOMELAB_MCP_STATE_DIR` set by the hand-written `list_prompts` / `get_prompt`; a grant gets none and "prompt not found". `sandbox_plan` with a `spec` validates it as a `GrantSpec` (errors are the prompt's) and embeds `grants::describe`, rendered from the spec. A prompt calls no tool. `sandbox_launch` names the sandbox manager's create command with `--grant-token -`; **unverified against a real sandbox manager CLI**. |
| Audit log | Done. One row per `tools/call` for every principal, written by `call_tool` from the decisions `authorize` noted, with the real reason of a refusal (`crates/hlctrl-mcp/src/audit.rs`); one per sidecar forge-request line (`POST /mcp/grant/sandbox-agent/log`). Read with `homelab_audit_list`. A failed write is logged with a running count and does not fail the call. Bounded by `AuditLimits`: retention age and row cap pruned hourly and on writes crossing a 1000-row stride; a grant's refused calls past a per-minute cap coalesced into one `audit/suppressed` row; a grant's forge-log lines past a per-minute allowance refused with 429. The state store recovers a lock poisoned by a panic (rolling back an open transaction, reconnecting if the connection is unusable). Covered by unit tests with an injected clock. Requires `HOMELAB_MCP_STATE_DIR`; without it nothing is audited. |
| Infra-issue tools | Done. `homelab_infra_issue_file` and `_search` (`crates/hlctrl-mcp/src/infra_issue.rs`) over a Gitea REST client that follows no redirect; listed only with `HOMELAB_MCP_GITEA_URL`, `HOMELAB_MCP_GITEA_TOKEN` and `HOMELAB_MCP_INFRA_ISSUE_REPO` set. Grantable (`issue.infra_file`, `issue.infra_search`, global target), authorized before any request. Back-links are parsed against the configured instance, refused before any request unless they name the infra-issue repository or one of `HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS`, and fetched before use; a grant labels only nodes its rules name; labels are matched exactly and created when missing. Covered by unit tests against an in-process fake Gitea; **unverified against a live Gitea** (API behaviour of keyword search, label conflicts and token scopes). |
| Changelog search | Done in code. `homelab_changelog_search` and `hlctrl changelog search` (`crates/hlctrl-core/src/changelog/search.rs`) post one stateless JSON-RPC `tools/call` to a private mcp-md-wiki instance (`HOMELAB_MCP_WIKI_URL`, `HOMELAB_MCP_WIKI_TOKEN`), through a client that follows no redirect, with bounded time and body size, and whose errors carry neither the URL nor the token. Always listed; unconfigured, or when the wiki cannot embed the query, fails or does not answer, it answers from a keyword match over the controller's own clone, marked `degraded`. Grantable (`changelog.search`, global target), authorized before any request; approval mode `never`; it never consults `require_reason`. Every value is validated before a request (wildcards refused, not expanded). A hit's metadata is read from the controller's clone, and a passage for a file the clone does not hold is dropped. Covered by unit tests against an in-process fake wiki; **unverified against a live wiki** (the response shape is taken from the wiki's source, and the filters need the wiki's `.schema.yaml` to index `date`, `nodes` and `tags`; `since` also needs the wiki to accept a date string as a range bound on `date`, else `bad_query`). |
| Changelog recording rules | Done in code. One decision for every writer (`hlctrl_core::changelog::EntryMode`, used by `log_change`, `log_compose` and `log_lifecycle`): a call's `changelog: false` (operators only), the owner's `server.yaml` `changelog` setting (`record`, `on_request`, `never`; `hlctrl-mcp` `policy`, resolved per op and project for both callers), a missing reason, then the routine ops (`ROUTINE_OPS`: exec and compose `stop`, `restart`, `start`, `pull`, `rm`, `rmi`) that record only with `changelog: true` / `--changelog`. The CLI reads no `server.yaml` and applies the built-in defaults. Compose entries carry the run's outcome as their body (`hlctrl_compose::outcome::changelog_body`). A lifecycle entry opens with the run id and records the steps, the failed steps' errors, the warnings, what was removed and kept, the baseline history outcome and what is left (`lifecycle_entry`); `changelog_show` finds it by the run id (the caller's way back to a run whose response was lost, for a call that wrote an entry). An entry the state repo could not take (unreachable, 5xx) is queued in the clone's outbox (`changelog::outbox`) and pushed later by the server's retry loop (`state_retry`) or the next successful add; the call's `changelog` says `queued`. Unit tests cover the order of the rules, the policy resolution, the outbox and each edge (MCP tool and CLI command); not run against the real state repo. |
| Changelog prune | Done in code; CLI only (`hlctrl changelog prune`, `hlctrl_core::changelog::prune`), for the admin. Only auto entries (tags exactly a pair of `AUTO_OPS`, no issue) can be selected; dry run by default, `--apply` removes the selection in one `land_tool_commit` under `ToolArea::Changelog`, built on the fetched tip and never forced. No MCP tool exists, so no grant or agent session can delete changelog history. Tested over fixture clones (`changelog::prune` unit tests, the CLI's `state_clone` test); **not run against the real state repo**. |
| Policy keyed on the resolved project | Done. `require_reason` per-project overrides are looked up under the project discovery or the helper resolved, never the caller's `service` string, in every tool including `run_compose`. |
| Compose removal scope | Done. `homelab_compose_remove` `rm` narrows to the service the caller's name denoted (`discovery::matched_as`, `discovery::narrow_rm_services`), on both edges: the tool and `hlctrl compose rm`. A name that is the project's own, and an explicit `services` list, keep the whole-project run; `down` and `rmi` never narrow. Every answer that resolved a target echoes `target` (`project`, `matched_as`, `narrowed_to`), and a narrowed `rm` the helper answers `not_found` to — a service the compose file does not define — says so and names `homelab_service_remove`. Unit tests cover the match and the narrowing; the MCP edge and the CLI each assert the `compose.run` the canned helper recorded. |
| Removal preflight | Done for `homelab_file_remove` (`file.remove_preflight`, `dir.remove_preflight`, `dir.remove_tree_preflight`), for `homelab_compose_remove` (`compose.remove_preflight`) and for `homelab_docker_volume_remove` (`docker.volume_remove_preflight`) and `homelab_secret_delete` (`secret.delete_preflight`): `preflight: true` answers what the removal would do from the reads it does first, and none of the removal — no lock session, no snapshot, no changelog entry, no `compose.run`, `file.remove`, `docker.volume_remove` or `secret.delete`, and the admin is asked nothing because the call returns before its approvals settle (the volume tool is handler-gated, so its `always` ask is settled on the apply path only). The target is resolved and judged exactly as the removal judges it, so a refusal the removal would make is `would_refuse` in an `ok` result; a failure of the reading, or a refusal of the call itself, stays an error. A path of the kind the call did not ask for is the file removal's own `conflict` (`reason: kind`), worded as the helper words it, rather than a `would: remove` the call would refuse. The compose preflight's networks come from `compose.networks` and are the admin's: a grant's answer carries `networks_omitted` instead. The tree removal's preflight is not grantable, like the tree itself, and neither is the volume one; the secret preflight is grantable under the delete's own rules (a project or root rule), since it names the same file and no value. Unit tests cover each core and both edges, and assert the helper ops a preflight asked for. |
| Self-target guard | Done (§4.5). Tenant: `HlError::SelfTarget` before any helper call, from `HomelabServer::compose_target`, `oneshot_target` and `secret_project_target` (any discovered match), `docker_exec_on` and `copy_in_on` (the resolved container) and `self_file_gate` (the resolved path: mutating ops anywhere in the project). Admin: the same calls ask through `approve_self_target`, `approve_exec`, `approve_copy_in` and `approve_oneshot` (`Reason::SelfTarget`); `HomelabServer::self_compose_gate` refuses a lifecycle verb touching `HLCTRL_MCP_SELF_SERVICE` (every lifecycle verb while it is unset). Both: reads inside its `secrets/`. Inert until `HLCTRL_MCP_SELF_PROJECT` and `HLCTRL_MCP_SELF_NODE` are set (startup then warns that compose and exec are unguarded, and does not refuse); the `hlctrl` CLI is not guarded. |
| Project lifecycle tools | Done in code; **not run against a live node or the VM end to end**. `homelab_project_create`, `_route`, `_teardown`, `_rename` and `homelab_drift` (`hlctrl project-create`, `project-route`, `project-teardown`, `project-rename`, `drift`) over `hlctrl_core::lifecycle`: plan, then steps journaled by `Run`, a failure `HlError::Lifecycle` (`lifecycle_incomplete`). Every tool is tested on each edge (core, MCP, CLI) over a lab node (`lifecycle::lab`: the helper's file ops from a real helper runtime over a tempdir, its ZFS, sanoid, docker and compose ops canned over one state): steps in order with the changelog entry, the approval and a decline, the refusals before anything runs, a run that stops part-way, rename's `left_for_you`, teardown's sanoid sections and drift's grant scoping; unit tests cover the traefik edit (`rp`) and the scaffold against the compose standards; the VM suite (`helper_lifecycle.rs`) covers the helper ops (`zfs.rename` in a session and the snapshot `guid`, `docker.network_remove`'s endpoint refusal, `host.ref_scan`), not a whole lifecycle. Create, teardown and rename serve every inventory filesystem (`zfs`, `btrfs`, `directory`) through one dispatch (`lifecycle::storage::Storage`), each tested on all three over the lab (`Lab::with`: btrfs canned, a directory node on the helper's real `dir.*`, `file.*` and `dir.rename` over the tempdir); the VM suite covers `dir.rename` of a plain directory and of a btrfs subvolume, and a project subvolume's delete in the teardown's order. Rename rewrites references in compose and `.env` files beneath a root (`fix_references`), leaving host files and policy entries to the owner; teardown removes every reverse-proxy network the project owns, in one traefik edit. |
| Service lifecycle tools | Done in code; **not run against a live node or the VM end to end**. `homelab_service_create`, `homelab_service_update`, `homelab_service_list` and `homelab_service_remove` (`hlctrl service-create`, `service-update`, `service-list`, `service-remove`) over `hlctrl_core::lifecycle::service`, `lifecycle::service_update` and `explore::Explore::service_list`, tested on each edge over the lab node: the full create on ZFS (seeded directory, child dataset with its sanoid section, the textual compose edit keeping the file's comments, `up`, `verify`), the same into an include fragment (`fragment: true`: the fragment and the `include:` entry written, a re-run skipped, a differing fragment and a flow-style include refused, the round trip through the removal), btrfs and directory nodes, the preflight and its digest, a run that stops at `up` and its re-run, every plan refusal, the admin's new items asked and declined, a tenant's `bind_denied` and standards refusal, a grant's dataset data without a `dataset.create` rule, and the list's `temporary` and data storage. The update (`lifecycle::service_update`: `plan_update`, `run_update`) is tested the same way: each key on its own line with the file's comments kept, the two maps in either spelling and the section taken away when its last entry goes, a change the file already says writing nothing, `apply: false` running no compose verb, a stale `plan_digest` refused, a service two files define and a section the editor cannot read back refused, the admin's new items asked and declined, a grant inside its project only, and a tenant refused a project whose render holds a standards error. The removal (`lifecycle::service::plan_remove`, `run_remove`, tracing through `references`) is tested the same way: what only the service used removed and what it shares kept, a bind and an external network outside the project left for the owner, the comment above a removed key kept with a warning, a stale `plan_digest` refused, the last service and a depended-on service refused, `remove_data: false`, an emptied included fragment deleted with its `include` entry and a flow-style include refused, a child dataset destroyed with its sanoid section (a subvolume on btrfs, a directory with no undo on a directory node), a run stopped at a volume still in use and its re-run, a residual reported, `no_matching_containers` skipped, a tenant leaving volumes and trees, and at the MCP edge the elicitation and the held `approval_required` / `homelab_approve` path. An orphan service (the render lacks it, its containers still carry its labels) is planned as one `docker.container_remove` step per container and tested the same way: the steps, items and `left_for_you` of the plan, a running container stopped then removed, job containers left out with a warning, a name nothing carries refused `not_found`, a changed container set refused `lifecycle:plan_changed`, a run whose containers went away skipping every step, and at the MCP edge the operator's approval and a grant inside and outside its project. |
| Program paths on live nodes | **Unverified** on live nodes: the compiled-in candidate paths and the docker compose plugin location for root. The VM suite verifies them on an Ubuntu guest only. |
