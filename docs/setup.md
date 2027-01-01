# Setting up your own homelab-ctrl

A runbook for standing up a working instance: one controller (the `hlctrl-mcp` server and the
`hlctrl` CLI) managing one or more Docker hosts ("nodes"). It is written to be executed by a
coding agent with a human at the keyboard for the steps that need one, and it reads just as
well top to bottom for a person.

## Who uses the controller

The controller serves three kinds of caller. Each step below says which one it sets up.

- **Admin** (first-class): the owner's interactive Claude Code sessions, signed in with an
  OAuth client of the identity provider (or the static `HOMELAB_MCP_TOKEN`), and the `hlctrl`
  CLI, which is always admin. An admin may do everything except the host-safety floor (writes
  that escape through links, `/proc` `/sys` `/dev`, `.zfs`/`.snapshots`, dockerd's own
  storage, pool roots, the helper's integrity). A risky change asks the owner once, the server
  deciding from what the change adds, and what was approved is remembered in the project's
  baseline on the node. The CLI asks nothing of the server's gates; it has its own typed
  confirmations for destructive commands. Set up in Stage 4.
- **Tenant**: a grant token (`hlg_...`) handed to a headless agent, usually one running in a
  sandboxed devbox. Full freedom inside the grant's projects; outside them, only what its
  grant's allowances and `server.yaml` `shared` admit. What the admin set up in a project stays
  usable, an item the tenant removes cannot be brought back, and nothing new is added beyond
  the grant. A tenant is never asked anything: what would ask an admin is refused. Set up in
  Stage 5.
- **Trusted automation**: an OAuth client (client credentials) whose approval happens
  upstream, such as a devbox manager that mints grants once a human approved the devbox (the
  `dbm` of agent-devbox, a sibling project that
  runs agents in sandboxed containers, is one). `server.yaml` gives its `client_id` the gate `none`: it is asked nothing, and every call that
  would have asked is audited `approved_upstream`. Set up in Stage 5.

## Owner docs

This is a setup guide, not the specification. Where a rule has an owner doc, this runbook
links to it instead of copying it:

| Topic | Owner doc |
|---|---|
| Architecture, auth model, deployment shape, the state repo | [`DESIGN.md`](DESIGN.md) |
| Every server setting, route, auth tier and tool | [`TOOLS.md`](TOOLS.md), [`configuration.md`](configuration.md) |
| The artifacts (server image, node helper, CLI) | [`deployment.md`](deployment.md) |
| OAuth resource-server behaviour | [`mcp-oauth-design.md`](mcp-oauth-design.md) |
| Signing node policy, day to day | [`signed-policy-practices.md`](signed-policy-practices.md) |
| What the node helper may do, and the safety layering | [`operation-safety-architecture.md`](operation-safety-architecture.md), [`filesystem-privileges.md`](filesystem-privileges.md) |
| Node packaging (NixOS module, Ansible role, units) | [`../packaging/README.md`](../packaging/README.md) |
| Compose layout, bind, secrets and file-editing rules agents follow | `crates/hlctrl-core/docs/service-usage.md` (served by `homelab_usage` / `hlctrl usage`) |

## What you are building

```text
 agent (Claude Code, ...)
        |  MCP over HTTPS  (/mcp)
        v
 hlctrl-mcp  ----- git ----->  state repo (homelab-state):
 (container)                    inventory, server.yaml, node policies  (the admin writes, the server reads)
                                changes/, baseline/, proposals/        (the server writes)
        |  SSH, one shared key, user `hlctrl`, forced command `hlctrl-priv relay`
        v
 node: sshd -> hlctrl-priv relay -> /run/hlctrl-priv.sock -> hlctrl-priv serve (root)
                                                              -> docker / compose / files
```

Every operation on a node is a typed request to the `hlctrl-priv` helper, which runs as root
and enforces a per-node policy file. The controller holds no `sudo` grant and builds no shell
commands for a node. See [`DESIGN.md`](DESIGN.md) and
[`operation-safety-architecture.md`](operation-safety-architecture.md).

## Rules for the agent running this runbook

1. Every step is tagged **AGENT** (run it) or **HUMAN** (the operator does it: anything needing
   `sudo` or root on a node, creating tokens, DNS, firewall, entering a secret, a browser
   login). Hand a HUMAN step to the operator with the exact command or text, and wait.
2. Every step ends with a **Gate**: a command and its expected result. A failed gate stops the
   run. Report the output; do not work around it.
3. Never read, print or log a secret value. Refer to keys and tokens by file path. The operator
   creates them.
4. Do not change anything on a node except through the steps below.
5. Keep what you decided (answers, paths, host names) in a progress note outside any git tree,
   so a later session can resume at the first unpassed gate.
6. A step marked **Untested** was assembled from the code and docs and has not been run
   end to end by the project. Say so to the operator before running it.

## Choose your shape

Ask the operator these and record the answers. Defaults are the simplest working path.

| # | Question | Default | Why it matters |
|---|---|---|---|
| 1 | Where does the state repo live? Any git remote works for cloning; live reload needs a Gitea webhook (see [Limits](#limits-and-sharp-edges)). | One Gitea or Forgejo instance, one private repo | Stage 1, Stage 3 |
| 2 | How does the admin authenticate to the server? | Static bearer token (`HOMELAB_MCP_TOKEN`) for a first run; an OAuth client (Stage 4.2) for daily use | OAuth needs an identity provider; the grant tools and so tenants and automation (Stage 5) need OAuth |
| 3 | Node OS: Ubuntu/Debian, or NixOS? | Ubuntu, manual install | Stage 2 |
| 4 | Node filesystem: plain directories, ZFS or btrfs? | Plain directories (`filesystem: directory`) | Plain directories mean no pre-write snapshot safety net |
| 5 | Where does the server container run, and what hostname and TLS front end does it get? | Any Docker host behind a reverse proxy | Stage 3 |
| 6 | Will sandboxed agents (tenants) and agent-devbox's `dbm` (trusted automation) use it? | No | Stage 5 |

## Stage 0: what you need, and what you do not

You need:

- A controller host with Docker and a Rust toolchain (or a machine that can build the image).
- At least one **x86_64 Linux** node with systemd, sshd, Docker with the compose plugin, and
  kernel 5.11 or newer. The node helper is built for `x86_64-unknown-linux-musl` only.
- One git repository you can push to: the state repo. Create the empty repo now. Name used
  below: `homelab-state`.
- An SSH keypair for the controller (one key serves every node). **HUMAN** creates it:
  `ssh-keygen -t ed25519 -f hlctrl_key -N ''`; the private half stays on the controller.

You do **not** need the project's CI and release machinery: GitHub Actions (including the
RustSec check in `ci-fast` and the weekly `deps-weekly.yml` dependency check, which needs no
setting in a fork), the KVM integration host, or a signing key. Optional
features that are off until configured: 1Password (`homelab_secret_set` and
`homelab_secret_check` only), the infra-issue
tools (need a Gitea API token), Loki log queries, changelog search (needs an
[mcp-md-wiki](https://github.com/St0nefish/mcp-md-wiki) instance indexing the state repo), and
helper self-update.

Gate: on each node, `uname -m` prints `x86_64`, `uname -r` is 5.11 or newer,
`/usr/bin/docker compose version` works (Debian/Ubuntu), and `systemctl --version` works.

Docker must be the distribution's package: the helper runs only programs at compiled-in
absolute paths (`/usr/bin/docker` on Debian and Ubuntu, `/run/current-system/sw/bin/docker` on
NixOS), root-owned. A snap or `/usr/local/bin` Docker is not found.

## Stage 1: the state repo

**AGENT.** Work in a scratch clone of `homelab-state`. Its root holds:

| Path | Written by | Holds |
|---|---|---|
| `inventory/nodes.yaml` | people | the nodes (below) |
| `server.yaml` | people | the server's policy (below) |
| `nodes/<host>/policy.yaml` | people | each node's helper policy (below) |
| `hlctrl_key.pub`, `ansible/inventory/` | people | the controller's public key and the Ansible inventory of `packaging/` |
| `changes/` | the tools | the changelog |
| `baseline/` | the tools | the history of every compose project's baseline record: `baseline/<node>/<project>.json`, one commit per change (below) |

The configuration (everything but the last two rows) is written only by people, by hand and a
push. The server and the CLI hold clones and commit only under `changes/` and `baseline/`
(and the server under `proposals/`, the proposal index): every commit they make passes a write
guard that refuses (`write_refused`) a change to any other path, so they never commit a
configuration file and never rewrite or revert a human commit.

`inventory/nodes.yaml`: a top-level `nodes:` map, one entry per node. Fields are parsed by
`NodeEntry` in `crates/hlctrl-core/src/inventory.rs`.

```yaml
nodes:
  node1:
    ssh_host: 192.168.1.20      # required: address the controller connects to
    ssh_user: hlctrl            # required, but not used to connect: the login is HL_SSH_USER
    filesystem: directory       # directory (default) | zfs | btrfs
    lan_ip: 192.168.1.20        # optional: the LAN address published ports should bind
    # kubernetes: true          # optional: the node runs k3s, beside Docker or alone
    # context, ssh_aliases, docker_root, roles: optional
    # enabled: false            # skip the node
    # helper: false             # node without the helper (e.g. a firewall)
```

The file is read as plain YAML for every caller (it is the admin's configuration, read by the
controller and the CLI): a repeated node name is refused (it does not keep the last), a `<<` merge
key is refused, a null for a string field (`ssh_host: ~`, an empty `ssh_user:`) is refused, and a
bare `nodes:` or `nodes: ~` is an empty inventory, and a bare `ssh_aliases:` or `roles:` is an empty list. A quoted boolean or number is accepted where
the field is a boolean or an integer (`enabled: "false"`).

`ssh_host` and `ssh_user` are checked when the inventory loads, and an entry that fails is a
configuration error naming the field (the file does not load; nothing is stripped). Each must be
non-empty, must not start with `-`, and must not contain whitespace, control characters, `@`,
`/` (so no `://`). A host is a name, an IP address (`:` and `%` allowed, so IPv6 works) or an
`~/.ssh/config` alias; the user and port are never part of it, since ssh would let them
override the configured ones. A login additionally may not contain `:`.

`lan_ip` (optional, no default) is the node's LAN address. The compose standards
(`standards:port_bind_address`) expect a published port to bind it, and their fix names it.
It must parse as an IPv4 or IPv6 address, or the inventory does not load. Absent, a port's
address is not compared with anything; a port on every interface is still a finding. A
`homelab_project_create` scaffold publishes its ports on it, and refuses `publish` without it.

`kubernetes` (default `false`) makes the read tools ask the node's k3s as well as its Docker,
and the `homelab_k3s_*` tools act on it, for the admin and for a grant with a `namespace` rule.
Set it last: the helper needs its credentials and the policy's
`kubernetes` section first ([`../packaging/README.md`](../packaging/README.md), *k3s nodes*).
Until then the k3s part of each answer is an error beside the Docker part, which stands.

`nodes/<node>/policy.yaml`: the node's helper policy, keyed by the same node name. Minimal
working policy (it must be valid against the schema in
`crates/hlctrl-priv/src/policy/schema.rs`; unknown keys are rejected; no YAML anchors or
aliases; no `<<` merge keys; a table or list key with no value is empty):

```yaml
version: 1
peer_uid: 990        # must equal the uid of the node's `hlctrl` account (Stage 2)
roots:
  srv: {path: /srv, projects: true}   # compose projects live in /srv/<project>/
  # media: {path: /tank/media, projects: false}   # a data location containers bind
fs:
  allow_paths: ["/srv/**"]            # where writes inside the roots land unasked
```

**Declare every data location your containers bind as a root with `projects: false`**:
media libraries, document stores, model directories, ingest folders, anything outside the
project directories that services mount. A bind whose source lies outside every root is
*elevated* (it reaches the host), whatever its mode; a bind inside any root, a
`projects: false` one included, is not.

- **Admin** (operator sessions, the CLI): a bind of an undeclared location is listed as
  elevated in the approval of every `up` that adds it; inside a data root it is an ordinary
  item, asked about only when new (trigger `new_bind`), and not at all once recorded.
- **Tenant** (grant tokens): a bind of an undeclared location is never seeded from the
  running containers, needs an admin `up` (or an allowance naming it) before a grant can
  run the project, and is lost when the tenant changes the service's definition. Inside a
  data root it is seeded at the tenant's first run and survives such a change; a new one
  still needs the grant's `binds` allowance.

A data root gives nothing else: it is no project and it gives no tenant a path. The file
tools write in it unasked where `fs.allow_paths` covers it; an admin's write anywhere else
in it asks for approval (trigger `write_unlisted_path`), and a tenant's is refused. Roots
may not overlap: a data location
that contains an existing root (or lies inside one) is refused at load
(`PolicyError::RootsOverlap`), so merge the two into one root or declare the data
location's other subdirectories as separate roots.

`fs.allow_paths` (each entry at or beneath a root) is default-deny for a tenant's writes
and reads inside the roots. An admin needs no entry: a read inside a root is refused only
by `fs.block_paths` and the floor, and a write of a path no entry covers, inside a root (a
data root with no entry, say) or outside every root, asks for approval (trigger
`write_unlisted_path`), refused only by the floor, `fs.block_paths` and the project rules.
A write under an entry does not ask. `homelab_secret_wire` and the secret tools ask no
such question, so they need an entry for an admin too. A tenant never reaches a path
outside the roots.

`fs.block_paths` and `fs.block_datasets` bind mutations and content reads (`file.read`,
`dir.list`, a dataset's own reads), for both callers. An admin's storage identity lookup is
never refused by them: which dataset or subvolume a path is on, its mountpoint, and
whether it exists, its kind, size and mode (`zfs.resolve_path`, `btrfs.subvolume_show`,
`path.stat`, `path.resolve`). Those answer what a path is, never what it holds, and a
refusal there would make the controller report storage wrongly. The floor still binds
them (`pseudo_fs`, `run_secrets`). A tenant's lookup is held to every block, as any of
its reads is.

No node policy key applies to `storage.identify`, the helper's policy-free storage
identity read: `roots`, `fs.allow_paths`, `fs.block_paths` and `fs.block_datasets` never
change or refuse its answer, for any caller. There is nothing to configure for it on a
node; which caller may ask about which path is the server's decision (no server path
calls the op yet).

Node policy holds the node's own facts and the floor every caller shares, nothing per
caller or per project. Its keys (`PolicyFile` in `crates/hlctrl-priv/src/policy/schema.rs`):

| Key | What |
|---|---|
| `version` | must be `1` |
| `peer_uid` | the `hlctrl` account's uid; not 0 |
| `roots.<name>` | `path`, and `projects: true` for a root compose projects live in; `projects: false` (the default) for a data location containers bind. A node may have several `projects: true` roots (they may not overlap); a project create names one with `root`, or takes the one holding the inventory `docker_root` when exactly one does |
| `fs` | `allow_paths`, `block_paths`, `allow_datasets`, `block_datasets`, `redact`; absent or empty, a tenant writes and reads nothing in a root and every admin write there asks; a tenant changes no dataset outside `allow_datasets`, while an admin's `homelab_dataset_create` there asks (`write_unlisted_dataset`; `block_datasets` binds both) |
| `update` | `releases_url` (the GitHub releases download base, `https://github.com/<owner>/<repo>/releases/download`), `public_key` (the pinned release key, the content of the release asset `hlctrl-priv-release-key.pub`), `channel` (default `release`); absent, `helper.update` is unavailable. A policy that still sets the retired `registry_url` fails to load, naming `releases_url` |
| `snapshots.pre_ttl` | the retention TTL of pre-op ZFS snapshots; absent, the built-in default |
| `snapshots.ttl_property` | the ZFS user property (`ns:name`) the node's snapshot reaper reads that TTL from, whose namespace is reserved to the admin; absent, `dredge:ttl` |
| `sanoid.config` | where the node's `sanoid.conf` lives; absent, every `sanoid.*` op is refused |
| `btrfs.subvolumes` | where the btrfs subvolume ops may create and delete; absent, those ops are refused. On a `filesystem: btrfs` node it must cover the projects root for `homelab_project_create` and `homelab_project_teardown` to create and delete a project's subvolume |

All are documented in [`../packaging/policy.example.yaml`](../packaging/policy.example.yaml). The compose content
rules (binds, capabilities, networks, volumes) are compiled into the helper and judged per
caller: an operator session or the CLI (admin) is refused only the floor, and a grant token
(tenant) is held to its project plus its grant's allowance, which the server resolves from
the grant's own fields and `server.yaml` `shared` (below).

Every unknown key fails the load. The per-project allowlist keys
`exec_into_privileged`, `bind`, `compose.grants` and `compose.networks` are unknown keys
too: a policy that sets one is refused (`hlctrl-priv check-policy`, the helper's start and
`policy.sync` alike), with an error naming the key and where its content goes: a grant's
compose allowance (`binds`, `networks`, `privileged`, ...), a grant rule's
`exec_privileged`, or the `server.yaml` `shared` section. An admin needs none of them.
Keep them out of every `nodes/<host>/policy.yaml`.

Optional `server.yaml`: absent, built-in defaults apply. Its top-level keys are `default`,
`ops` and `projects` (`require_reason` and `changelog` per op or project), `loki` (`url`), `shared`,
`trusted_projects`, `approval`, `principals` (Stage 4.2), `standards`, `file_rules` and `proposals` (Stage 5.4); every key at every level is optional. A bare section key (`approval:`,
`shared:`, `shared.all:`, `approval.gate.default:`), or one set to `~`, is that section's default, and a bare list
or map key inside one (`approval.gate.clients:`, `approval.gate.honours_flag:`, `standards.exceptions:`) is
empty. A grant-shaped entry's own allowance lists (`shared.all.networks`, `shared.nodes.<node>.binds`, ...) must
be given a value when written, and so must each entry of a map: `projects: {p: }` and `shared.nodes: {n1: }`
are refused. An unknown key, a repeated key, a `<<` merge key, a null for a string
value or a YAML anchor is a parse error ([`TOOLS.md`](TOOLS.md), Configuration). An invalid file stops the server at
startup and, at a reload, leaves the previous policy in force.

`shared` (tenant only) is what every grant may use outside its projects without its spec
naming it, on every node (`all`) or on one (`nodes.<node>`). Absent, it admits nothing. Put
there the networks a new service behind the reverse proxy needs:

```yaml
shared:
  all: {}                                   # allowance fields for every node
  nodes:
    node1: {networks: [net-traefik, net-internet]}
```

Each entry takes the allowance fields of a grant rule's `compose` (`AllowanceFields` in
`crates/hlctrl-priv/src/proto/role.rs`; `homelab_grant_schema` lists them as
`compose_fields`). An elevated item refuses the whole file: `privileged`, `host_network`,
`host_namespaces`, `security_opt`, `device_cgroup_rules`, `devices`, a root-equivalent `cap_add`, a bind (or bind class) of the docker socket or a host
directory, a writable bind of a host path, and `secret_mounts`. Grant such an item in the one grant
that needs it. A node name not in the inventory is logged at `warn` at each load, not refused.
The admin (operator sessions and the CLI) is not limited by `shared`: it needs neither
`shared` nor a grant. For the admin, `shared` only narrows what asks: a compose item it
admits is not new, so no trigger asks about it (except under `new_network: any`).

`trusted_projects` (tenant only) puts a dev/test project in trusted mode for every grant
that works on it. The owner sets it here by hand (a state-repo commit); no tool writes it
and no grant can set it:

```yaml
trusted_projects:
  - node: node1                     # inventory node name
    project: hello-test             # compose project name
    reason: LAN-only test setup; every secret in it is the test's own   # required
    until: 2026-12-31T23:59:59Z     # optional RFC 3339 timestamp; omit for no end
```

Each entry is keyed by `node` and `project` together; `reason` is required and non-empty;
no other key is accepted. A node and project listed twice, an invalid project name or
timestamp, or an empty `reason` refuses the file (at a reload, the previous policy stays in
force). An entry whose `until` has passed is ignored from that moment, without a reload.
A node name not in the inventory is logged at `warn` at each load, not refused.
An entry matches on node and project name, whichever root the project lies under, so list
only names you mean: a name listed before its project exists applies to whichever project
is first created under it.
For a grant call on the project (on every project of the call, for one that spans two),
the tenant's compose check admits a host path of the project's own directory tree that
only its place there kept out: a mount of the project directory itself, when the project
holds no `secrets/` (otherwise `floor:project_dir`). Everything else is judged as without
the flag: the secret checks (`floor:secret_dir`, `floor:foreign_secret`,
`floor:scan_limit`, `secrets_interpolation`), a writable mount over a file compose reads
(`floor:project_file`, `writable_contains_compose_file`) or above another mount's source
(`writable_contains_mount`), symlinks, `floor:docker_system`, `floor:run_secrets`, the
docker socket, host paths outside the project the allowance does not list, and every item
that names no path (`privileged`, capabilities, devices, groups, host namespaces,
`security_opt`, networks, volumes): those still need the grant's allowance or the
baseline. The compose standards are unaffected. `homelab_grant_show` lists the entries a
grant's rules cover, and a tenant's content refusal says `trusted mode: on`. The admin
(operator sessions and the CLI) is not affected by it.

`approval` (admin only) decides how an operator's calls are approved
([`TOOLS.md`](TOOLS.md), Conventions, *Approval*). A tenant is never asked. The defaults, which
an absent section gives (`ApprovalSection` in `crates/hlctrl-mcp/src/approval/config.rs`):

```yaml
approval:
  gate:
    default: auto              # auto | elicitation | approve_tool | link (never none)
    honours_flag: [claude-code]
    clients: {}                # OAuth client_id -> elicitation | approve_tool | link | none
    # static_token:            # unset | elicitation | approve_tool | link | none
    pending_ttl: 5m
    link_ttl: 10m
    unavailable:               # a call that needs approval where no gate can ask
      dynamic: allow           # allow | refuse: a call a trigger made ask
      always: refuse           # allow | refuse: a call of an `always` tool
    elicitation_max_lines: 3   # lines the client's elicitation dialog shows
  tools: {}                    # tool -> always | dynamic | never, over the compiled-in table
  triggers: {new_network: unshared, new_bind: outside_project, elevated: ask,
             write_unlisted_path: ask, write_unlisted_dataset: ask, exec_privileged: ask,
             self_target: ask, root_itself: ask, secret_delete: ask, dataset_props: ask,
             rp_change: ask, other: ask}
```

`static_token` unset means the static token's calls are asked like an OAuth client that
`clients` does not list. `pending_ttl` and `link_ttl` are `<n>s`, `<n>m` or `<n>h`, from 30s
to 1h.

The compose triggers decide what an operator's compose-file write, `up`, `start`,
`restart`, `rebuild`, `homelab_compose_run` and `homelab_job_start` ask about. The server dry-runs the render
on the node and looks only at the items nothing established yet: not in the project's
baseline (what earlier admin runs and approvals recorded on the node), not admitted by
`shared`.

- `new_network`: `unshared` asks for a network `shared` does not name, `any` for every
  new network (shared ones too), `never` for none.
- `new_bind`: `outside_project` asks for a bind source outside the project directory,
  `any` for every new bind, `never` for none.
- `elevated`: `ask` for any item the node's helper marks root-equivalent (privileged,
  `SYS_ADMIN` and the like, `pid: host`, an unconfining `security_opt`, a writable docker
  socket), whatever its kind; it wins over the other three.
- `other`: `ask` for every other new item (a capability, a device, a foreign volume, an
  unknown key, ...).
- `exec_privileged` asks before `homelab_docker_exec` or `homelab_docker_copy_in`
  into, and `homelab_compose_run` or `homelab_job_start` of, a
  privileged container, and `self_target` before a call on the server's own project (Stage
  3.3).
- `write_unlisted_path`: `ask` before an admin's file-tool write of a path no
  `fs.allow_paths` entry covers: a host file outside every policy root (such as
  `/etc/nginx/nginx.conf`), or a file in a root the entries leave out (a data root).
- `write_unlisted_dataset`: `ask` before an admin's `homelab_dataset_create` of a dataset no
  `fs.allow_datasets` entry covers.
- `rp_change`: `ask` before an admin adds a reverse-proxy route (`homelab_project_route`).
- `root_itself`: `ask` before an admin's `homelab_file_attrs` on a policy root itself.
- `secret_delete`: `ask` before every admin `homelab_secret_delete`.
- `dataset_props`: `ask` (the default) before an admin's `homelab_dataset_create` that gives
  a property a tenant could not set (one in the node's reserved retention namespace, the
  namespace of `snapshots.ttl_property`; an admin-only native property
  such as `readonly`, a wider `sharenfs`); `never` lets it run unasked. A create of
  ordinary properties never asks.

A call asks at most once: every reason it needs (the tool's `always` mode, `self_target`,
`exec_privileged`, `write_unlisted_path`, `root_itself`, `dataset_props`, new compose items) is gathered and
listed in one prompt, and the tools whose calls can find such a reason of their own are not
advertised with the approval flag, so Claude Code never asks on the flag beside the server.
What is approved is added to the project's baseline (the ceiling a tenant works up to),
so it asks once; `homelab_compose_baseline_set`, `_add` and `_remove` change it on purpose. A write to a file
compose reads besides the compose files (the root `.env`, an `env_file`, an `include` or
`extends` source) is not dry-run: the next `up` asks about what it changed. Grants are
never asked; the same items are refused for them unless their allowance or the baseline
admits them.

The gate of a request is chosen in this order: `clients.<client_id>` (the verified OAuth
client of the token) or, for the static token, `static_token`; then `default` unless it is
`auto`; then `auto`, which picks `elicitation` when the client declared form elicitation
(in the request's own `_meta`), else `approve_tool` when its self-declared
`clientInfo.name` is in `honours_flag`, else `link`. The self-declared name only chooses
among gates; it never selects `none`. This is the admin's path only: a grant is never
asked. The server holds no MCP session and cannot send the client a request, so the
elicitation gate returns the form as the call's result and the client retries the call
with the answer (TOOLS.md, *Approval*); nothing in the setup changes for it.

Under `auto`, interactive Claude Code (the admin's usual client) gets form elicitation (a
dialog) and keeps the approval flag on the `always` tools. Its dialog shows
only the first three lines of a message, each cut at the terminal width (observed against a
current Claude Code; re-check on upgrades), so each ask chooses
its gate: a summary that fits `elicitation_max_lines` lines (default 3) of at most 76 columns
is elicited, a longer one answers `approval_required` and the agent calls `homelab_approve`,
whose prompt shows the whole summary. Every summary the server builds is longer than three
lines (a headline, the reasons, a blank line, then the detail), so under the default Claude
Code approves through `homelab_approve`. Set `elicitation_max_lines` only if Claude Code's
dialog changes how many lines it shows; `0` sends every ask to `homelab_approve`. A gate set
under `clients`, `static_token` or `default` is never changed per call.

Headless Claude Code (`claude -p`) declares elicitation too but cancels it at once (the call
answers `approval_declined`), and it denies a flagged call, `homelab_approve` included, so it
can approve nothing under any gate. It also shares its `client_id` with the interactive
client. Do not map a headless client to `approve_tool`. Give headless admin use its own OAuth
client id and map it to `link`, so `gate.unavailable` below decides its asks (under the
defaults a trigger-only ask runs and is audited, an `always` tool is refused); or, when its
approval truly happens upstream, treat it as trusted automation (`none`, below); or keep such
runs off the approval-gated tools. A headless agent that needs no admin powers should hold
a grant (Stage 5) instead.

```yaml
approval:
  gate:
    clients: {claude-code-headless: link}
```

A client that declares no elicitation and is not in `honours_flag` gets the `link` gate,
which the server does not serve, so no gate can ask for it; nor can one for a
`link` call of the static token or the unauthenticated mode. `gate.unavailable` decides
those calls, `dynamic` for a call only a trigger made ask and `always` for a call of an
`always` tool: `allow` runs it unasked, writes an audit row `no_gate_available` listing
what it would have asked about, and adds an `approval_warning` to the result naming the
key; `refuse` answers `approval_unavailable` naming the gate setting to change. The
defaults are `dynamic: allow` and `always: refuse`, so for such a client dataset destroy
and rollback, snapshot destroy, grant create, helper update and every other `always` tool
are refused until the client is mapped to a gate that asks. `unavailable` is always the
map `{dynamic, always}`; a scalar `unavailable: allow` or `unavailable: refuse` refuses the
whole file. Set `dynamic: refuse` where no unasked admin call is acceptable, or map such
clients to a gate that asks. Each of these refuses the whole file: a `tools` key that names
no tool, a retired tool name (the error names the tool that replaced it) or `homelab_approve`;
`link_ttl` under `pending_ttl`; a TTL outside 30s..1h; a scalar `unavailable`;
`default: none`. Held approvals live in memory; a restart drops them.

**Trusted automation** whose approval happens upstream gets the `none` gate: nothing is
asked for its calls, every call that would have asked runs, and each writes an audit row
`approved_upstream` naming the client; new compose items it ran with join the project's
baseline as approved. A `none` client lists no `homelab_approve` and no tool flagged.
agent-devbox's `dbm` is the case (Stage 5.3). `none` is accepted only under
`clients.<client_id>` and `static_token`: `gate.default: none` refuses the whole file (it
would run every unnamed client's calls unasked), a grant never has it, and the self-declared
`clientInfo.name` never selects it. `static_token: none` exists, but the static token reaches
no administration tool, so automation that mints grants needs an OAuth client.

`standards` (both roles, judged per role) turns on the homelab compose standards checks
(`hlctrl_core::standards`; the rules are `homelab_usage` section `standards`). They run on
every compose-file write or edit, `homelab_secret_wire`, compose `up` and `rebuild`, and
`homelab_compose_standards` / `hlctrl compose standards`, and on a k3s application at
`homelab_k3s_diff` and `homelab_k3s_apply` (an exception's `project` is then the application
and its `service` the workload). A **tenant** is refused an error
finding (`denied`, rule `standards`); the **admin** (operator sessions and the CLI) gets every
finding as a warning and is never refused, so the section needs no entry for the admin to get
past anything. Absent, or `enabled: false`, nothing is checked. The CLI reads the same
section from its state clone. The section is validated whole at load: an unknown key, a rule
id that is not a standards rule, a range that is not an IPv4 CIDR with no host bits, an
egress network not named `net-*`, a `gw_priority_label` that is not a docker label key
(lower-case letters, digits, `.` and `-`), a ZFS property name that is not one, or an
exception without its project, rules or reason refuses the whole file.

```yaml
standards:
  enabled: true
  traefik_project: traefik                   # owns net-rp-*, net-socket-proxy, net-traefik
  gw_priority_label: com.example.gw-priority    # the network label that says its gw_priority
  nodes:
    node1:
      pinned_range: 198.51.128.0/17           # where ipam subnets and ipv4_address pins go
      egress:                                # egress network -> the project that owns it
        net-internet: traefik
        net-vpn: vpn-client
      # Optional, read by the homelab_project_* tools (the checks read only the traefik keys):
      # traefik_project: traefik             # this node's traefik project (default: the global one)
      # traefik_service: traefik             # its traefik service (default: traefik)
      # datasets:
      #   props: {compression: lz4, atime: "off", xattr: sa, dnodesize: auto}
      #   sanoid_template: docker            # use_template of a new project's sanoid section
      # replica: {node: node2, prefix: bulk/backup/syncoid}
    node2:
      pinned_range: 198.19.128.0/17
      egress: {net-internet: traefik}
  exceptions:                                # {node?, project, service?, rules, reason}
    - node: node1
      project: devbox
      rules: [standards:no_new_privileges]
      reason: an interactive box; it sets no-new-privileges:false
    - project: traefik
      service: traefik
      rules: [standards:port_bind]
      reason: 80/443 on every interface; node2 is the public edge, node1 is not narrowed
    - node: node2
      project: game-server
      rules: [standards:port_bind]
      reason: its game ports are public by design
    - node: node1
      project: scratch
      rules: [standards:net_traefik, standards:network_name, standards:network_internal]
      reason: a test stack outside the standards' networks
    - node: node1
      project: docker-tooling
      rules: [standards:socket_proxy]
      reason: docker socket mount
```

The exceptions above are examples. Each project needs its own entry. An exception names its `project`, optionally its `node`
(absent: every node) and `service` (absent: the project's every service and its project-wide
findings), the rule ids it covers, and why. A covered finding is reported `excepted` with the
reason: it never refuses a tenant and is never hidden. Per node, `pinned_range` absent leaves
addressing unchecked there (comments on pins are still checked), and a network named in no
`egress` map is an ordinary network that must be `internal: true`.

`gw_priority_label` names the docker label a network carries to say the `gw_priority`
every attachment to it must set (rule `standards:gw_priority`). The key is yours; the
example uses `com.example.gw-priority`. Set it where the network is declared, in its
owner project, and recreate the network for a live one to carry it:

```yaml
networks:
  net-internet:
    name: net-internet
    labels:
      com.example.egress: "true"        # an example marker; the checks do not read it
      com.example.gw-priority: "-1"
```

The value must be an integer: anything else is a `standards:gw_priority_label` warning on
the network. An unlabelled non-internal bridge network expects `-1` (`source: derived`);
internal networks and other drivers are not checked. Without `gw_priority_label` no label
is read and every non-internal bridge network expects the derived `-1`.
`homelab_usage` section `standards` (`hlctrl usage --section standards`) lists, per node,
every live network with its expected value and source.

`file_rules` (both roles, judged per role) names files that must have a given owner, group or
mode wherever they sit, for a program that checks them. A backup tool, for instance, may
refuse a `.backup.toml` that root does not own:

```yaml
file_rules:
  - match: "/**/.backup.toml"
    owner: root
    group: root
    mode: "0644"
    enforce: true
```

| Key | What |
|---|---|
| `match` | required; an absolute path pattern |
| `nodes` | optional list of node names; absent, every node |
| `owner`, `group` | optional; an account name or a numeric id |
| `mode` | optional; a quoted octal string such as `"0644"`; no setuid or sticky bit |
| `enforce` | required; `true` applies the rule on every file-tool write, `false` only reports it |

A rule sets at least one of `owner`, `group` and `mode`. `match` is a path pattern in the block
grammar: whole path components, `**` for any number of components, and `*` or `?` inside a
component (`/**/*.env`), case-sensitive; a relative pattern is refused.
The first rule that names the node (or names none) and matches the path decides, so put the
specific rule above a broad one.

With `enforce: true`, `homelab_file_write`, `homelab_file_edit`, `homelab_secret_wire` and the
files the project lifecycle tools write (the CLI's commands over the same functions too) give
a new file the rule's attributes in place of its parent directory's, and set an existing file's
to them after the write. An attribute the rule does not set behaves as it does without a rule.
The **admin** is never refused: an explicit `owner`, `group` or `mode` that differs from the
rule wins, and the response carries `file_rule_notices` (the CLI prints a warning). A **tenant**
whose explicit value differs is refused (`denied`, rule `file_rule`); the rule's own values need
no `file.attrs` allowance, because the admin set them. With `enforce: false` a write is
unchanged and only `hlctrl drift --check file-rules` (`homelab_drift`, admin only) lists the
files that differ. That check walks each compose project's directory on the node, so a file
outside every project directory is not seen. A client that calls the node's helper directly is
not subject to the rules. The section is validated whole at load: an unknown key, a pattern
that does not parse, a rule that sets none of the three attributes, an invalid value or a
missing `enforce` refuses the whole file, which at a reload leaves the previous policy in
force. The CLI reads the same section from its state clone and refuses an invalid one.

Commit and push to `master`: the repo has one branch, `HL_CHANGELOG_BRANCH` (default
`master`), which the server clones, applies, pushes the changelog to and takes webhooks for;
set it for a repo on another branch. The operator also keeps the controller's **public** key
here as `hlctrl_key.pub` (the Ansible role and the NixOS example read it).

`changes/`, `baseline/` and `proposals/` need no content; the server writes them. The remote must accept
pushes from the server's token, and a pre-receive hook on the repo (the Markdown validation of
changelog entries) must accept pushes that touch paths outside `changes/`: the admin's
configuration pushes are exactly that. It must accept pushes that touch `baseline/` as well
(`baseline/<node>/<project>.json` is JSON, not Markdown): a hook that validates every pushed
file as a changelog entry refuses the baseline history, which then stays `pending`.
The same holds for `proposals/` (`proposals/<id>.md`, Markdown with its own frontmatter keys,
not a changelog entry): a hook that refuses it leaves each proposal's document queued, retried
after a long delay and logged at `error` (TOOLS.md §The proposal index).

**The proposal index.** With a state clone, the server writes one document per finished
proposal to `proposals/<id>.md` (one commit per ending, `proposal(<id>): <state>`), for the wiki
behind `homelab_proposal_search` to index; the wiki must index `proposals/` as well as
`changes/`. Without a state clone (decided at startup) nothing is written, the wiki is not
asked, and the search answers from the server's local index. With a clone the index is on and
pushes as the changelog does, so the server must be able to push (below): a clone it cannot push
to leaves every document queued, the writer either backing off (a failure git reports as the
remote being unreachable, such as an HTTP error status) or deferring each document with a
growing delay (any other failure, such as a missing credential), the reason logged either way;
the search finds those proposals through the local index, which fills in behind the wiki's
hits. A reopened proposal's document is rewritten while it is open. The documents hold what agents
wrote in their proposals (rationale, evidence, step arguments, results), cleaned of control
characters but **not scrubbed for secrets**, and that text stays in this repo's history.

**The baseline history.** The node keeps each project's baseline record
(`/var/lib/hlctrl-priv/baseline/<project>.json`) and enforces it; that stays authoritative. The
server and the CLI also copy each record into `baseline/<node>/<project>.json` of this repo,
one commit per change, so the owner can read how a ceiling came to be with `git log -p`. The
commit message is `baseline(<node>/<project>): <summary>`, the items that joined and left, the
call's `reason` and the tool (`homelab_compose_baseline_set`, `hlctrl compose up`, ...); an
automatic catch-up says `reconcile`. The files hold the record's items (binds, networks,
capabilities, devices, ...) and no secret value: they are scrubbed and masked before they are
written. Nodes never push. A commit that could not be pushed (the remote unreachable, a hook
refusing) does not fail the change; the tool reports `history.status: pending` and the next
reconcile commits it (the server re-runs one in the background while a `pending` is
outstanding). A changelog entry that could not be pushed is queued in
`<git-dir>/hlctrl-outbox/` of the state clone and pushed when the remote answers (see
TOOLS.md, `homelab_changelog_add`): keep the clone on the server's persistent volume, because
deleting it deletes the queue. The server reconciles every node at start, in the background; `hlctrl
state sync-baselines [--node <name> | --all-nodes]` does it on demand and is how the history
is created for baselines that have none yet.

Credential rules (three roles, one repo):

- The server's `HL_STATE_TOKEN` has **write** access to `homelab-state`: it pushes the
  `changes/`, `baseline/` and `proposals/` commits (the baseline history and the proposal index
  need this write access too: with a read-only token every history commit is `pending` and
  every proposal document stays queued). It is repo-wide, so what keeps the server off the
  configuration files is the controller's write guard, not the token; give it no other repo.
- Each node in policy-repo mode (Stage 2.1) gets a **read-only** token on `homelab-state`.
- The human admin pushes the configuration (`inventory/`, `server.yaml`, `nodes/`) with their
  own credential.

Rejected variables: a set `HL_CONFIG_*` variable (`HL_CONFIG_REPO`, `HL_CONFIG_URL`, ..., with
their `_FILE` / `_OP_REF` forms) or `HL_STATE_WEBHOOK_BRANCH` stops the server and the CLI at
startup, the message naming the `HL_STATE_*` / `HL_CHANGELOG_BRANCH` variable that replaces it
(`hlctrl_core::config::RETIRED_VARS`). Keep them out of the environment.

**Signing node policy (optional, HUMAN).** Without it, anyone who can push to `homelab-state`
(a stolen token, a compromised Gitea) can change what every node's root helper permits, because
`policy.sync` installs any valid policy that fast-forwards. A node that pins SSH signing keys
installs a change under `nodes/<host>/` only when a pinned key signed it. The rule binds both
callers (it is a floor of the helper, not a per-role rule), and the owner needs neither a
node-policy edit nor ssh to a node to satisfy it. Per admin who pushes configuration:

```bash
# A signing key, separate from any login key. Ed25519.
ssh-keygen -t ed25519 -f ~/.ssh/hlctrl_policy_signing -C "homelab-state policy signing"

# In the clone of homelab-state, or globally for the admin:
git config gpg.format ssh
git config user.signingkey ~/.ssh/hlctrl_policy_signing.pub
git config commit.gpgsign true
```

Every commit that touches `nodes/<host>/` is then signed when made. Commits elsewhere (the
server's and the CLI's own `changes/`, `baseline/` and `proposals/` commits) stay unsigned and are accepted,
since they change nothing under `nodes/<host>/`. A signature endorses the whole `nodes/<host>/`
directory as it is in that commit, not only the lines the commit changed: read what is
in the tree before signing on top of someone else's commit. Day-to-day practice (a push
hook, rebase and merge pitfalls, rollout order, key care) is in
[`signed-policy-practices.md`](signed-policy-practices.md).

Each node's pin is `/etc/hlctrl/allowed_signers`, one line per accepted key, in OpenSSH
`allowed_signers` format with the `git` namespace:

```text
admin namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... homelab-state policy signing
```

The first field is a principal name of your choosing; the key is the contents of the `.pub`
file. Install it with the Ansible role (`hlctrl_priv_policy_signers`, a list of such lines) or
the NixOS module (`policySigners`), in policy-repo mode (Stage 2.1). The file must be
root-owned and not group- or other-writable, as must every directory above it (`/etc/hlctrl`,
`/etc`); one that is empty or unsafe makes every
`policy.sync` on that node answer `denied` (rule `config_signers`), and a node with no file
does not verify. The helper never writes the file. A node needs `ssh-keygen`
(OpenSSH client); the role and the module install it.

- **What is already installed.** The check covers changes a sync brings in. A node that
  already holds a clone (including the one the Ansible role makes) keeps its current policy
  when you add the pin; compare its digest with the commit you reviewed, or push a signed
  commit under `nodes/<host>/` so the node installs it under verification.
- **A refusal.** `policy.sync` answers `validation_failed`, reason `commit_signature`, when
  the fetched `nodes/<host>/` is not signed by a pinned key; the live policy stays as it
  was. Push a commit that touches `nodes/<host>/`, signed by a pinned key, on top of the
  branch. An unsigned commit already in the history does not need removing.
- **Rotation.** Add the new key's line next to the old one on every node and redeploy, start
  signing with the new key, and when every node has synced a commit signed by it, remove the
  old line and redeploy. While both are listed, either signs.
- **Lost or compromised key.** Redeploy the file without that key (and with the replacement)
  through Ansible or Nix; that needs the node's provisioning and no repo (the Ansible role
  replaces the whole file, so the list is the full pin). Then push a signed commit under
  `nodes/<host>/`. To turn verification off instead, remove the file: on NixOS drop
  `policySigners`; on an Ansible node an empty list does not remove an installed file, so
  delete `/etc/hlctrl/allowed_signers` as root.
- **Merging pull requests.** A squash merge made by the forge creates a commit that is not signed
  by a pinned key, so its `nodes/<host>/` change is refused. Merge without squash (the pull
  request's own signed commits are what the node checks), or sign what lands on the branch.
  This flow is unconfirmed against a live forge.

Gate: `git clone` of the repo works from the controller; `inventory/nodes.yaml` parses as
YAML and `nodes/node1/policy.yaml` exists.

**Untested:** a freshly initialised, empty state repo on the server's first run.

## Stage 2: one node

Do this per node. Stage 2.1 needs root on the node (**HUMAN**, or an agent with the
operator's own ssh and sudo). On NixOS use the module instead, and on Ubuntu you may use the
Ansible role; both install exactly these pieces. See [`../packaging/README.md`](../packaging/README.md).

### 2.0 Build the helper (AGENT, on any Linux machine)

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked -p hlctrl-priv --target x86_64-unknown-linux-musl
./target/x86_64-unknown-linux-musl/release/hlctrl-priv --version
```

The result is a static binary at `target/x86_64-unknown-linux-musl/release/hlctrl-priv`. Copy
it, with the files under `packaging/systemd/` and `packaging/sshd/`, to the node. A release of
this project attaches the same binary to its GitHub release as
`hlctrl-priv-x86_64-unknown-linux-musl` with a `.sha256`, an Ed25519 `.sig` and the signing
key's public half, `hlctrl-priv-release-key.pub` ([`deployment.md`](deployment.md), The node
helper); a build from source is unsigned.

Gate: `--version` prints the workspace version.

### 2.1 Install on the node (HUMAN, as root)

These are the steps `packaging/ansible/hlctrl-priv` performs, in the order
`integration/helper/guest-setup.sh` performs them. **Untested** as a hand-run sequence on a
fresh host; the same steps run in the project's VM suite. The role installs a published
release rather than a local build, and only once its `.sig` verifies under the release key
(`hlctrl_priv_public_key`, the policy's `update.public_key`; pin it out of band, see
[`../packaging/README.md`](../packaging/README.md), *The release key*):
`packaging/ansible/hlctrl-priv/files/verify-signature.sh <binary> <binary>.sig <key>` is
the same check by hand.

```bash
# 1. The account. The uid must equal peer_uid in the policy. Shell must be /bin/sh
#    (sshd runs the forced command through it); no password.
groupadd --system --gid 990 hlctrl
useradd  --system --uid 990 --gid hlctrl --home-dir /var/lib/hlctrl --no-create-home --shell /bin/sh hlctrl
passwd -l hlctrl
install -d -m 0755 /var/lib/hlctrl /etc/ssh/authorized_keys.d

# 2. The controller's public key, restricted to the controller's addresses.
#    from= is mandatory: the key is refused from anywhere else.
printf 'restrict,from="192.168.1.0/24" %s\n' "$(cat hlctrl_key.pub)" > /etc/ssh/authorized_keys.d/hlctrl
chmod 0644 /etc/ssh/authorized_keys.d/hlctrl

# 3. Binary, units, tmpfiles, sysctl.
install -d -m 0755 /usr/local/libexec
install -m 0755 hlctrl-priv /usr/local/libexec/hlctrl-priv
install -m 0644 hlctrl-priv.socket     /etc/systemd/system/hlctrl-priv.socket
install -m 0644 hlctrl-priv@.service   /etc/systemd/system/hlctrl-priv@.service
install -m 0644 hlctrl-priv.tmpfiles.conf /etc/tmpfiles.d/hlctrl-priv.conf
systemd-tmpfiles --create /etc/tmpfiles.d/hlctrl-priv.conf
printf 'fs.protected_hardlinks = 1\n' > /etc/sysctl.d/50-hlctrl.conf
sysctl -q -w fs.protected_hardlinks=1

# 4. sshd: a Match block for user hlctrl only (forced command, no forwarding, no TTY).
install -m 0644 50-hlctrl.conf /etc/ssh/sshd_config.d/50-hlctrl.conf
sshd -t && systemctl reload ssh      # the unit is `sshd` on some distributions

# 5. The roots the policy names must exist before the policy is checked.
install -d -m 0755 /srv

# 6. The policy, then the socket.
install -d -m 0755 /etc/hlctrl
install -m 0644 policy.yaml /etc/hlctrl/policy.yaml     # from nodes/node1/policy.yaml
/usr/local/libexec/hlctrl-priv check-policy /etc/hlctrl/policy.yaml
systemctl daemon-reload
systemctl enable --now hlctrl-priv.socket
```

A policy installed this way is static: the node has no clone of the state repo, so a push
to it does not update the policy (`policy.sync` answers `unavailable` for that node).
Re-install the file by hand after a change, or use the policy-repo mode of the Ansible role
(`hlctrl_priv_policy_repo_url`, with `hlctrl_priv_policy_git_credentials`) or the NixOS module
(`services.hlctrl-priv.policyRepoUrl`): the node then keeps a shallow, sparse clone of
`homelab-state` (only `nodes/<host>/`), fetched with a **read-only** token the operator places
on the node, and the helper updates it on `policy.sync`
([`../packaging/README.md`](../packaging/README.md)). In that mode a node can also pin signing
keys, so that `policy.sync` installs only commits a pinned key signed
(`hlctrl_priv_policy_signers` or `policySigners`; Stage 1, *Signing node policy*). The Ansible role refuses
`hlctrl_priv_config_repo_url` / `hlctrl_priv_config_git_credentials`, and the NixOS option
`configRepoUrl` fails evaluation, each naming the replacement.

Your `sshd_config` must include `sshd_config.d/*.conf`. Ubuntu does by default; check other
distributions (`grep -i '^Include' /etc/ssh/sshd_config`).

Gate (on the node):

```bash
systemctl is-active hlctrl-priv.socket          # active
stat -c '%U:%G %a' /run/hlctrl-priv.sock        # root:hlctrl 660
sshd -T -C user=hlctrl,host=x,addr=127.0.0.1 | grep -E '^(forcecommand|permittty|allowtcpforwarding)'
```

The `forcecommand` line ends in `hlctrl-priv relay`; `permittty` and `allowtcpforwarding`
are `no`.

### 2.2 Install the CLI on the controller (AGENT)

```bash
cargo build --release -p hlctrl-cli          # produces target/release/hlctrl
install -m 0755 target/release/hlctrl ~/.local/bin/hlctrl   # or anywhere on PATH
```

The workspace crates are path dependencies and the build downloads only from crates.io.
Do not run `cargo publish`: every member crate has `publish = false`.

Point the CLI at your repo and key (add these to your shell profile):

```bash
export HL_STATE_URL=ssh://git@git.example.org/acme/homelab-state.git
export HL_SSH_USER=hlctrl                     # the default; set it when the login differs
export SSH_IDENTITY_FILE=$HOME/.ssh/hlctrl_key
```

The CLI is always the admin: its commands are refused only the floor, never asked through a
gate, and its destructive commands take a typed confirmation (or `--yes`).

The CLI clones the repo to `$XDG_DATA_HOME/hlctrl/homelab-state` (`HL_STATE_REPO` overrides the
path) when missing, and syncs it before every command (a pull is skipped within 60 seconds of
the last; an unreachable remote warns and the command uses the local clone). There is no
default URL. `hlctrl state sync` forces a pull and `hlctrl state path` prints the clone's path.
The CLI's commits (the changelog) land in the same repo through the write guard, so its
token or ssh key needs push access to `homelab-state`.

Gate:

```bash
hlctrl nodes                                  # lists node1 (reads the inventory; no connection)
hlctrl privileges --check --node node1        # reports helper version, protocol, policy digest; exit 0
hlctrl privileges --status --node node1
```

If `--check` reports the node unreachable, fix ssh first: the key, `from=`, the sshd Match
block, `SSH_PORT` (one global value). If it reports `helper_unavailable`, the helper's socket
is not reachable: check `hlctrl-priv.socket`. A policy that fails to load does not produce
that error: the helper then answers `meta.hello` from a recovery mode with an empty policy
digest, and `journalctl -u 'hlctrl-priv@*'` on the node shows the reason. `unauthorized` means
the `hlctrl` account's uid differs from `peer_uid`.

The `update:` section is optional. With it, helper self-update (`hlctrl privileges --update`,
admin) downloads the release asset from `releases_url` (the GitHub releases download base),
following GitHub's one redirect to its asset storage host and no other, and installs it only
once its signature verifies under the pinned `public_key`. Pin the key from
`hlctrl-priv-release-key.pub` out of band, as for the role; see
[`../packaging/README.md`](../packaging/README.md).

## Stage 3: the server

### 3.1 Build the image (AGENT)

CI publishes the image to `ghcr.io/st0nefish/mcp-homelab-ctrl` (see
[`deployment.md`](deployment.md) for its tags and pulling it). To build your own instead:

```bash
docker build --build-arg RUST_VERSION="$(.github/scripts/rust-version.sh)" \
  -f docker/mcp/Dockerfile -t hlctrl-mcp:local .
```

`RUST_VERSION` has no default; the script prints the version pinned in `rust-toolchain.toml`.
The runtime image is Alpine with `openssh-client`, `git`, `curl` and the 1Password CLI.
The 1Password layer is x86_64-only, so the image does not build for arm64 as written.

The server runs as the unprivileged user `hlctrl-mcp`, never as root. Its uid and gid are
**`PUID` / `PGID`** (environment, read at start), defaulting to the ids the image was built
with: build args `HLCTRL_UID` / `HLCTRL_GID`, default **10001**. Set `PUID` / `PGID` to the
host account that owns your secrets and volumes (often your own uid, `id -u`) and the image
adapts to it; nothing has to be chowned to 10001. To bake other ids in instead, add
`--build-arg HLCTRL_UID=<uid> --build-arg HLCTRL_GID=<gid>` to the build above.

The image has no `USER`: it starts as root, and its entrypoint
(`docker/mcp/entrypoint.sh`) then

- refuses to start (non-zero exit, a `refusing to start:` line on stderr) when `PUID` or
  `PGID` is set to anything but a decimal number in 1..2147483647 without a leading zero.
  `0` is refused: the server never runs as root. A `PUID` that another user in the image
  already holds (for example 65534, `nobody`) is refused too: the server never shares a uid;
- moves the `hlctrl-mcp` user to `PUID` when it differs from the image's. For `PGID`, it
  moves the `hlctrl-mcp` group to it, unless another group in the image already holds that
  gid (for example 100, Alpine's `users`, a common host `PGID`): then the user's primary
  group becomes that existing group and the `hlctrl-mcp` group keeps its own gid, so no gid
  is held by two groups. Either way the server runs as `PUID:PGID` and the files it owns
  carry `PGID`;
- hands the paths below that the image owns to `PUID:PGID`, recursively, when their top
  directory is owned by anyone else (a start that changes nothing walks no tree);
- execs the server as `PUID:PGID` with no supplementary groups, as PID 1.

What the server reads and writes at run time:

| Path | What | Owner |
|---|---|---|
| `/home/hlctrl-mcp` (`HOME`) | the 1Password CLI's config directory, and the two below | `PUID:PGID` (the entrypoint sets it), 0700 |
| `/home/hlctrl-mcp/.ssh` (a declared `VOLUME`) | `known_hosts` when `SSH_KNOWN_HOSTS_FILE` is unset | `PUID:PGID` (the entrypoint sets it), 0700 |
| `/home/hlctrl-mcp/.local/share/hlctrl` | the default state clone | `PUID:PGID` (the entrypoint sets it) |
| `HOMELAB_MCP_STATE_DIR` (the image's `/var/lib/hlctrl-mcp`, a declared `VOLUME`) | grants, audit log, sandboxes | `PUID:PGID` (the entrypoint sets it), 0700 |
| `/tmp/homelab-ctrl-mux-<pid>` | ssh ControlMaster sockets; created by the server, 0700 | the server's uid |
| `/run/secrets/*` | the `_FILE` secrets and `SSH_IDENTITY_FILE` | the host file's own (Stage 3.2); never chowned |

The entrypoint changes owners only, never modes. It chowns nothing else: a git working tree
you mount at an `HL_STATE_REPO` outside `$HOME/.local/share/hlctrl`, a
`SSH_KNOWN_HOSTS_FILE` outside `$HOME/.ssh` and every secret keep their own owner, and must
be owned by `PUID` (git refuses a working tree owned by another uid, and the server cannot
write a directory it does not own). A read-only mount inside the chowned directories must
already be owned by `PUID:PGID`, or the chown fails and the container stops. One of those
directories that is a symlink stops the container rather than being followed. Moving the
user rewrites `/etc/passwd`, so a container with a read-only root filesystem must use the
built-in ids (no `PUID` / `PGID`, or ones equal to them).

`user:` in compose (`--user`) still works, with the image's own ids only (`user:
"10001:10001"` for the default build, e.g. under a runtime that enforces `runAsNonRoot`): the
entrypoint then execs the server unchanged and ignores `PUID` / `PGID`, nothing is chowned,
and the table's paths must already be owned by that uid. ssh refuses to run for a uid with
no entry in the image's passwd file, so another uid fails. `docker exec` into the container
runs as root unless given `--user`.

Gate: `docker image inspect hlctrl-mcp:local` exits 0. The image is exercised in Stage 3.3.

### 3.2 Secrets and files (HUMAN)

Put each on the host, outside git, **owned by the server's uid and gid (`PUID` / `PGID`,
Stage 3.1), mode 0400**, and mount them as Docker secrets or files (the Stage 3.3 compose reads
`mcp_token`, `state_token` and `hlctrl_key`, the private key of Stage 0, from
`${PROJECT_BASE_PATH}/secrets/`). With `PUID` / `PGID` set to
the host account that already owns the files, only the mode needs setting:

```bash
chown "$PUID:$PGID" ./secrets/*     # skip when they are already yours and PUID is your uid
chmod 0400 ./secrets/*
```

A compose secret with a `file:` source is a bind mount: the file keeps its host owner and
mode inside the container, and compose ignores the long syntax's `uid`, `gid` and `mode` for
it (Docker documents them as implemented only for an `environment:` source). A root-owned
0400 file is therefore unreadable to the server, and the entrypoint never chowns
`/run/secrets`. The SSH key in particular must be owned by `PUID` and readable by nobody else: ssh ignores a private key of its own uid that its
group or others can read. Every secret setting also has a `_FILE` form (preferred under
compose); setting both forms of one variable stops the server.

| What | Setting | Notes |
|---|---|---|
| Operator bearer token | `HOMELAB_MCP_TOKEN(_FILE)` | `openssl rand -hex 32`. Full operator access. It carries no OAuth scope, so it cannot use the grant-admin tools. |
| State repo token | `HL_STATE_TOKEN(_FILE)` | **Write** access to `homelab-state` (the server pushes the changelog under `changes/` and the baseline history under `baseline/`) and to nothing else. The nodes' read-only tokens are a different token (Stage 2). |
| SSH private key | `SSH_IDENTITY_FILE` | The key whose public half is on every node. |
| `known_hosts` | `SSH_KNOWN_HOSTS_FILE` | Persist it: without it the pins live in the image's `/home/hlctrl-mcp/.ssh` volume and are lost with it (an anonymous volume does not survive `docker rm -v`, `compose down -v` or a prune), after which every node is trusted again on first contact. `SSH_STRICT_HOST_CHECKING` defaults to accept-new. With accept-new and no `SSH_KNOWN_HOSTS_FILE`, the server logs a warning at startup saying so. |

**Optional: keep these in 1Password instead.** Mount only a 1Password service-account token
(`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN_FILE`, `read_items` on a vault that holds nothing else the
server should not read) and give `HL_STATE_TOKEN_OP_REF`,
`HL_STATE_WEBHOOK_SECRET_OP_REF` and `SSH_IDENTITY_OP_REF` (and, with proposals, the
`HL_PROPOSALS_*_OP_REF` of Stage 5.4) as
`op://vault/item/field` references in place of the files above; the server fetches them once at
startup ([`TOOLS.md`](TOOLS.md), Startup secrets from 1Password). The token file follows the rule
above (owned by `PUID`, mode 0400). The fetched SSH key needs none: the server, already running as
`PUID`, writes it to `HOMELAB_MCP_SECRET_DIR/hlctrl-mcp-secrets/ssh-identity` (default
`/dev/shm`, tmpfs) in a 0700 directory as a 0600 file of its own uid, which ssh accepts; `op`
runs with `HOME=/home/hlctrl-mcp` (Stage 3.1). Rotating a secret is then a
change in 1Password and a container restart. Know what it costs: the token is itself a standing
credential that unlocks every secret it can read, so the exposure is consolidated, not removed;
the server cannot start while 1Password is unreachable; and revoking a service-account token is
possible only in the 1Password web UI (`op service-account` has no list or revoke command), so
decide a rotation cadence and record each token you issue.

### 3.3 Run it (AGENT)

A minimal `compose.yaml` (**Untested** as a whole; the variables are from the header of
`docker/mcp/Dockerfile` and [`TOOLS.md`](TOOLS.md), Configuration). It passes every compose
standard (`homelab_usage` section `standards`), with the project's `.env` setting
`PROJECT_BASE_PATH=/srv/docker/hlctrl-mcp` (the project directory):

```yaml
services:
  hlctrl-mcp:
    image: hlctrl-mcp:local         # built here (Stage 3.1); a registry deploy uses :latest
    restart: unless-stopped
    security_opt: [no-new-privileges:true]
    healthcheck:                    # the image's own HEALTHCHECK, as the service's
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3
    ports:
      - "127.0.0.1:8080:8080"       # put a TLS reverse proxy in front; the server has no TLS
    networks:
      net-hlctrl-mcp:
      net-internet:                 # ssh to the nodes, https to the forge
        gw_priority: -1
    environment:
      PUID: "1000"                  # the host uid that owns ./secrets and the volumes (Stage 3.1)
      PGID: "1000"
      HOMELAB_MCP_TOKEN_FILE: /run/secrets/mcp_token
      HL_STATE_URL: https://git.example.org/acme/homelab-state.git
      HL_STATE_TOKEN_FILE: /run/secrets/state_token
      HL_SSH_USER: hlctrl
      SSH_IDENTITY_FILE: /run/secrets/hlctrl_key
      SSH_KNOWN_HOSTS_FILE: /home/hlctrl-mcp/.ssh/known_hosts
      HOMELAB_MCP_STATE_DIR: /var/lib/hlctrl-mcp
    secrets: [mcp_token, state_token, hlctrl_key]
    volumes:
      - ssh:/home/hlctrl-mcp/.ssh
      - state:/var/lib/hlctrl-mcp
networks:
  net-hlctrl-mcp:
    name: net-hlctrl-mcp
    internal: true
  net-internet:                     # the egress network, owned by the traefik project
    external: true
volumes:
  ssh:
  state:
secrets:
  mcp_token:    {file: "${PROJECT_BASE_PATH}/secrets/mcp_token"}
  state_token:  {file: "${PROJECT_BASE_PATH}/secrets/state_token"}
  hlctrl_key:   {file: "${PROJECT_BASE_PATH}/secrets/hlctrl_key"}
```

Notes:

- `HL_STATE_URL` is the remote the server clones from when the clone path is
  missing (a failed clone stops the server; unset, the server starts without the inventory,
  node policies and changelog and applies nothing); the clone path itself (`HL_STATE_REPO`)
  defaults to `$HOME/.local/share/hlctrl/homelab-state`. Use `https://` URLs: the token is sent as an HTTP header
  (Gitea semantics), so an `ssh://` URL ignores it, and the container holds no git SSH key
  (`SSH_IDENTITY_FILE` serves node connections only). Token-as-password on GitHub, GitLab or
  Forgejo is **Untested**.
- To start from a clone you manage yourself, mount a git working tree at `HL_STATE_REPO`; an
  existing clone is left alone.
- `MCP_BIND` defaults to `0.0.0.0:8080` when auth is configured and `127.0.0.1:8080`
  otherwise; a non-loopback bind without auth refuses to start. The image's `HEALTHCHECK`
  hard-codes `127.0.0.1:8080`: override it if you change the port.
- `HOMELAB_MCP_ALLOWED_HOSTS` (optional) lists the `Host` values the MCP routes accept, as
  `host` or `host:port` entries separated by commas or spaces (e.g. `mcp.example.org`); an
  entry that is not a host stops startup. Unset with auth configured, any `Host` is accepted
  (the credential is the gate); unset without auth, only loopback names are, and a browser
  `Origin` must be loopback in that mode either way. Set it to the name the proxy forwards
  (the proxy must pass the client's `Host` through, or set it to that name).
- An MCP request body is limited to 16 MiB (413 beyond it); a proxy in front may set its own
  limit, which must not be lower.
- `HOMELAB_MCP_STATE_DIR` enables grants, the audit log, the `/mcp/grant` route and the
  last-good copy of `server.yaml`; leave it unset if you do not need them. The audit log's
  limits are `HOMELAB_MCP_AUDIT_RETENTION_DAYS` (default 90), `HOMELAB_MCP_AUDIT_MAX_ROWS`
  (default 1000000), `HOMELAB_MCP_AUDIT_MAX_DENIALS_PER_MINUTE` (default 60) and
  `HOMELAB_MCP_FORGE_LOG_MAX_LINES_PER_MINUTE` (default 600).
- OAuth (the admin's daily sign-in, and required for the grant tools) is configured with
  `HOMELAB_MCP_OAUTH_*`: Stage 4.2.
- Optional features, each off until its variables are set ([`TOOLS.md`](TOOLS.md),
  Configuration): the infra-issue tools need `HOMELAB_MCP_GITEA_URL`,
  `HOMELAB_MCP_GITEA_TOKEN(_FILE)` and `HOMELAB_MCP_INFRA_ISSUE_REPO` (any one missing hides
  them); Loki reads take `loki.url` in `server.yaml` and `LOKI_TOKEN(_FILE)` (a `LOKI_URL`
  variable is not read, and startup warns that it is ignored; `LOG_TAIL_MAX` caps a Loki
  read as it caps `docker.logs`, and is held to 4999 whatever its value, because the
  controller fetches one extra row to detect truncation and Loki's default per-query
  entry limit is 5000; the cap is fixed, not a setting); changelog search
  (`homelab_changelog_search`) takes `HOMELAB_MCP_WIKI_URL` and
  `HOMELAB_MCP_WIKI_TOKEN(_FILE)`, both or neither (the tool stays listed and answers
  from the controller's keyword fallback until both are set, and a value that is set but invalid stops startup).
  The wiki is deployed outside this project and must serve stateless MCP over HTTP at `/mcp`
  with bearer authentication and index the state repo's `changes/` and `proposals/`
  directories (`homelab_proposal_search` ranks `proposals/` through it; its `indexing.include`
  must cover both, as the default `**/*.md` does), refreshed by a push webhook; the `node`, `tag` and `since` filters also need a root `.schema.yaml` in the
  state repo declaring `date`, `nodes` and `tags` as `indexed: true` (TOOLS.md,
  *Changelog search wiki*). `hlctrl changelog search` reads the same variables from its own
  environment. `HOMELAB_MCP_DESCRIPTIONS_FILE` overrides tool descriptions.
- `HOMELAB_MCP_POLICY_FILE` and `HOMELAB_MCP_POLICY_FILE_FILE` are not read: the server
  refuses to start while either is set, naming `server.yaml` in the state repo as where its
  content goes.
- Set `HLCTRL_MCP_SELF_PROJECT` and `HLCTRL_MCP_SELF_NODE` together (or neither), and
  optionally `HLCTRL_MCP_SELF_SERVICE` (the compose service the server runs as, e.g. `mcp`),
  to guard the server's own compose project. One of the pair alone, or the service without
  them, stops startup; neither set, startup only warns. Per role:
  - **tenant:** every call on the project (compose, exec, one-shot, secret writes, file
    changes) is refused (`self_target`).
  - **admin:** those calls ask for approval (trigger `approval.triggers.self_target`),
    except a lifecycle verb (`up`, `start`, `stop`, `restart`, `rebuild`, `kill`, `rm`,
    `down`, `rmi`) that touches the server's own service, which stays refused: the server
    would kill itself mid-call and the helper would kill compose half-way. Without
    `HLCTRL_MCP_SELF_SERVICE` every lifecycle verb on the project is refused; `pull` still
    asks. Redeploy the server with `hlctrl compose` from a workstation, or by a release.
  - **both:** reads of the project's `secrets/` are refused. And a compose operation
    that would remove or recreate a docker network the server's own container is attached
    to is refused (`self_network`), on any project of the server's node: `down` or `rmi`
    of the project that declares the network non-external (`rm` removes no network),
    or `up` or `rebuild` whose rendered definition of it differs from the live network
    (driver, `internal`, `attachable`, `enable_ipv6`, `driver_opts`, IPAM, labels: what
    compose would recreate it for). The server reaches its node through that network, so
    the operation would cut it off mid-run. Do such work over ssh on the node, or with
    `hlctrl compose` from a workstation. If the server's address on that network moves (for example a
    network where the server is pinned at an address the `hlctrl` key's `from=`
    allows), add the new address to the key's `from=` pins first, move the server, then
    drop the old one. The guard reads the server's networks with
    `docker.container_detail` and the project's with the helper op `compose.networks`, so
    the node's helper must serve both ops: a helper that does not makes the guard refuse
    (`reason: unknown`) every `down`, `rmi`, `rm`, `up` and `rebuild` on the server's node
    until it is updated (`hlctrl privileges --update`). Without the self variables the
    server does not know its own container, and the guard does not apply.
- Terminate TLS in front (any reverse proxy). OAuth requires an `https` issuer, resource and
  JWKS URI except on loopback.
- A tool response is a `text/event-stream` held open for as long as the call runs (minutes
  for a compose pull), with an SSE comment every 10 s (fixed in the server). The server
  holds no MCP session, so nothing else keeps a call alive and no idle limit applies to a
  client. The proxy must not buffer or compress that stream, and its response and idle
  timeouts must be longer than the slowest call. A
  proxy that cuts the stream would leave the operation running and the client without its
  response (Claude Code reports `transport dropped mid-call`). To trace one report, compare
  three records from `docker logs`: `tool call completed`
  (the handler returned, `elapsed_ms`), `mcp response ended` for the same request (how the
  call's response stream ended: `ending=peer_dropped` means whatever holds the other end of
  the connection closed it first, the proxy or the client's own relay) and the proxy's
  access log for the same request. A request carries no session id, so match the records by
  time and path. A `completed` with no matching `mcp response ended` means
  the response stream is still open, or the server stopped before it ended.

Gate:

```bash
curl -fsS http://127.0.0.1:8080/healthz | jq .
```

`status` is `ok`. `degraded` names a failing check among `state_repo` and
`server_config` (a `server.yaml` that fell back to its last good copy); an absent secret
backend (`secret_backend`) does not degrade it. `/healthz` is unauthenticated and always
returns 200, so read the body.

### 3.4 Live reload (optional, Gitea only)

Without a webhook the clone refreshes only at server start: after pushing configuration to
the state repo, restart the container. With Gitea, add one push webhook on `homelab-state` to
`https://<server>/webhook/gitea` (content type JSON, a secret of your choosing set as
`HL_STATE_WEBHOOK_SECRET`, branch filter `HL_CHANGELOG_BRANCH`, default `master`). The server
verifies the `X-Gitea-Signature` HMAC-SHA256 (`401` on a bad one; `503` while the secret is
unset). The payload's repository name must match the last two path segments of `HL_STATE_URL`,
or be set in `HL_STATE_WEBHOOK_REPO`; a payload naming another repository is `403`. The
server pulls the clone and diffs it. A push that changed only `changes/`, `baseline/` and
`proposals/` (the server's and the CLI's own commits) is only pulled: nothing is reloaded and
no node is contacted. Any other push reloads `server.yaml`, re-reads the inventory and, for nodes that
run in policy-repo mode, syncs their policies to the helpers. GitHub-style
signatures are not supported; Forgejo compatibility is **Untested**.

### 3.5 Moving an existing deployment to the non-root image (HUMAN)

For a deployment whose container ran an image that ran as root, with `~/.ssh` at
`/root/.ssh`. Everything it wrote is root-owned. Pick the host account the server should run
as (usually the one that owns the compose project and its `./secrets`, `id -u` / `id -g`)
and set it as `PUID` / `PGID`: the entrypoint then hands the `~/.ssh` volume, the state
directory and the default clones to it on first start (Stage 3.1), so only what lives
outside those paths is chowned by hand. **Untested** as a whole; each step is plain Docker
and coreutils. Work on the Docker host, in the compose project's directory; `hlctrl-mcp`
below is the compose service name, and `$PUID` / `$PGID` the ids you picked (not 0).

1. Record what is mounted where, before anything is recreated:

   ```bash
   docker inspect "$(docker compose ps -q hlctrl-mcp)" \
     --format '{{json .Mounts}}' | jq -r '.[] | "\(.Type) \(.Name // .Source) -> \(.Destination)"'
   docker compose config | grep -nE '/root|user:'
   ```

   Note the volume or host path on `/root/.ssh`, on `/var/lib/hlctrl-mcp`, and on any
   `HL_STATE_REPO` / `SSH_KNOWN_HOSTS_FILE` path. A `volume` with a
   64-hex name is anonymous: it is discarded with the container unless step 3 copies it.

2. Stop the server (`stop`, not `down -v`, so no volume is removed):

   ```bash
   docker compose stop hlctrl-mcp
   ```

3. **known_hosts.** A named volume or a bind mount on `/root/.ssh` is only re-mounted at
   `/home/hlctrl-mcp/.ssh` (step 7); the entrypoint chowns it. An anonymous volume is copied
   into a named one first (the compose example's `ssh`, which Docker names `<project>_ssh`):

   ```bash
   docker run --rm -v <anonymous id>:/old -v <project>_ssh:/v alpine cp -a /old/. /v/
   ```

   If `SSH_KNOWN_HOSTS_FILE` names a file outside `~/.ssh`, chown that file and its
   directory to `$PUID:$PGID` (directory 0700, file 0600): the entrypoint does not.

4. **State directory** (only when `HOMELAB_MCP_STATE_DIR` is set): nothing to do. The
   entrypoint chowns the directory `HOMELAB_MCP_STATE_DIR` names, with the SQLite database and
   its `-wal` / `-shm` files, on first start.

5. **Secrets.** Every file under `secrets:` and the SSH key must be owned by `$PUID` with mode
   0400; the entrypoint never touches `/run/secrets`. When they are already owned by the
   account you picked, only the mode:

   ```bash
   chown "$PUID:$PGID" ./secrets/*   # only if they belong to someone else
   chmod 0400 ./secrets/*
   ```

6. **Clone.** A clone at the default path lived in the old container's writable layer and
   is cloned again from `HL_STATE_URL` under
   `/home/hlctrl-mcp/.local/share/hlctrl/` on first start; nothing to do. A clone you mount
   under `/home/hlctrl-mcp/.local/share/hlctrl` is chowned by the entrypoint; one mounted
   anywhere else: `chown -R "$PUID:$PGID"` it on the host or in its volume. An
   `HL_STATE_REPO` that names a path under `/root` must be changed: `/root`
   is unreadable to the server.

7. **`compose.yaml`.** In the `hlctrl-mcp` service:
   - `environment:` gains `PUID: "<uid>"` and `PGID: "<gid>"`;
   - `volumes:` `- ssh:/root/.ssh` becomes `- ssh:/home/hlctrl-mcp/.ssh`;
   - `SSH_KNOWN_HOSTS_FILE: /root/.ssh/known_hosts` becomes
     `SSH_KNOWN_HOSTS_FILE: /home/hlctrl-mcp/.ssh/known_hosts`; any other variable naming a
     path under `/root` moves the same way;
   - remove any `user:` line (with one, the entrypoint ignores `PUID` / `PGID` and chowns
     nothing);
   - an anonymous volume copied in step 3 is now mounted by name (`ssh:` under the top-level
     `volumes:`).

8. Start the new image:

   ```bash
   docker compose pull hlctrl-mcp && docker compose up -d hlctrl-mcp
   ```

9. Verify:
   - `docker compose exec hlctrl-mcp grep -E '^(Uid|Gid):' /proc/1/status` shows `$PUID` and
     `$PGID` in every column (`docker compose exec` itself runs as root; PID 1 is the server);
   - the Stage 3.3 gate: `/healthz` `status` is `ok`;
   - `docker compose logs hlctrl-mcp` shows no `refusing to start`, the entrypoint's
     `chown -R` lines for the paths it handed over, `state database opened` (when the state
     directory is set) and no `Permission denied`, `UNPROTECTED PRIVATE KEY FILE` or
     `bad permissions`;
   - one read tool against each node (`homelab_status`, or `hlctrl nodes` from the CLI)
     succeeds, and `wc -l` of `known_hosts` in the volume is the same as before the move (a
     longer file means a node was pinned again rather than matched);
   - with grants in use, the grant-admin tools still list the existing grants.

To roll back, restore the previous image tag and the step 7 edits. A root process reads the
`$PUID` files, so nothing needs to be chowned back.

## Stage 4: connect the admin

Every operator session on `/mcp` is the admin. **AGENT** for the registration command,
**HUMAN** for the token, the identity-provider client and the browser sign-in.

### 4.1 With the static token

With the static token (Claude Code; the endpoint is `/mcp`, streamable HTTP):

```bash
claude mcp add --transport http controller https://hlctrl.example.org/mcp \
  --header "Authorization: Bearer $HOMELAB_MCP_TOKEN"
```

The server also accepts the token in an `X-Homelab-Token` header. Other MCP clients that
support streamable HTTP, custom headers and MCP 2026-07-28 or later work the same way (the
server refuses a client that speaks only an earlier revision). A static-token caller is the
admin for every tool except the administration tools (grants, audit log), which need an
OAuth sign-in; its gate is `approval.gate.static_token`, else chosen as for an unlisted OAuth
client.

### 4.2 With an OAuth admin client (Authelia)

**HUMAN**, at the identity provider. Register a public client for the owner's interactive
Claude Code ([`mcp-oauth-design.md`](mcp-oauth-design.md) section 3 is the reference; written
against Authelia): `public: true`, `token_endpoint_auth_method: none`, `require_pkce: true`
(S256), grant types `authorization_code` and `refresh_token`, redirect URIs
`http://127.0.0.1/callback` and `http://localhost:<port>/callback`, scopes including
`mcp:read` and `offline_access`, `access_token_signed_response_alg: RS256` (otherwise
Authelia's access tokens are opaque and refused), and `audience: [https://hlctrl.example.org/mcp]`
with `requested_audience_mode: implicit` (Authelia puts only the configured audience in `aud`).

**AGENT**, on the server (the Stage 3.3 compose `environment:`, then restart; OAuth is read
once at startup). **Untested** as a sequence in this runbook; each setting is from the code and
[`TOOLS.md`](TOOLS.md), OAuth:

```yaml
      HOMELAB_MCP_OAUTH_ISSUER: https://auth.example.org          # byte-exact `iss`; Authelia's has no trailing slash
      HOMELAB_MCP_OAUTH_AUDIENCE: https://hlctrl.example.org/mcp  # what Authelia stamps into `aud`
      HOMELAB_MCP_OAUTH_RESOURCE: https://hlctrl.example.org/mcp
      HOMELAB_MCP_OAUTH_REQUIRE_AT_JWT: "true"                    # Authelia: accept only at+jwt tokens
      # HOMELAB_MCP_OAUTH_JWKS_URI:            unset: discovered from the issuer
      # HOMELAB_MCP_OAUTH_REQUIRED_SCOPE:      unset (and _SCOPES unset): mcp:read
      # HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS:  whitespace-separated; unset: no token-level client check
      # HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER: "false" ignores HOMELAB_MCP_TOKEN; default true
```

Any of `ISSUER`, `JWKS_URI`, `AUDIENCE`, `AUDIENCES` or `RESOURCE` set turns OAuth on, and then
`ISSUER`, `RESOURCE` and `AUDIENCE` (or `AUDIENCES`) are required: a partial set stops the
server, naming what is missing. `HOMELAB_MCP_OAUTH_ENABLED` forces it on or off. Every
`HOMELAB_MCP_OAUTH_*` variable also has a `_FILE` form. `ISSUER`, `RESOURCE` and `JWKS_URI`
must be `https` except on loopback. The full table and the crate settings read under the same
prefix (`REQUIRE_AT_JWT` among them) are in [`TOOLS.md`](TOOLS.md), OAuth. Set
`ALLOWED_CLIENT_IDS` to the admin client and any automation client (Stage 5.3) where the
audience is shared with other clients. To restrict what a client may do, or to refuse any
client the file does not list, add a `principals` section to `server.yaml`
([`TOOLS.md`](TOOLS.md), Configuration): list the owner's own client as `owner` first, because
once any client is listed an unlisted one is refused. Without the section every OAuth client
the token check admits is the owner, and the server logs a notice at startup.

**AGENT**, on the owner's workstation (Claude Code; `--client-id` and `--callback-port` as
registered):

```bash
claude mcp add --transport http --client-id <client id> --callback-port <port> \
  controller https://hlctrl.example.org/mcp
```

**HUMAN:** sign in in the browser when Claude Code asks (`/mcp` in the session).

Which gate this session gets: none of `clients`, `static_token` or a fixed `default` names
interactive Claude Code, so `auto` decides. Claude Code declares form elicitation and its
`clientInfo.name` is `claude-code` (in `honours_flag`), so it can use both
elicitation and `homelab_approve`, and each ask picks one by its summary's length (Stage 1,
`approval`); under the defaults every ask goes through `homelab_approve`. Leave this client out
of `approval.gate.clients`: mapping it would fix one gate for every call.

Gate: `curl -fsS https://hlctrl.example.org/.well-known/oauth-protected-resource | jq .resource`
prints the `RESOURCE` value, and in the signed-in session `homelab_status` answers; with
`HOMELAB_MCP_STATE_DIR` set, `homelab_grant_list` answers too (a static-token session is
refused it).

### 4.3 Smoke test

First-session smoke test, in order:

1. `homelab_usage`: returns the service-layout, bind, secrets and file-editing rules. Agents
   read it before writing any compose file.
2. `homelab_status`: lists nodes and projects; each node `reachable`.
3. A new project is a directory in a projects root: the file tools resolve a service with no
   containers only by its directory. Create it with `homelab_project_create` (`node: node1`,
   `project: hello`; on every node filesystem: a dataset on ZFS, a subvolume on btrfs, a
   directory here), or with `homelab_file_write` in the root form (`node: node1`, `root:
   srv`, `path: hello`, kind `dir`); then write `hello/compose.yaml` and bring it up with `homelab_compose` (`up`; a `reason` is optional for the admin and
   recorded when given). Then `homelab_which hello`, `homelab_logs`, and take it down with
   `homelab_compose_remove` (`down`), an `always` tool, which asks for your approval.

Gate: step 2 shows `node1` reachable, and step 3's project is running and then removed.

## Stage 5 (optional): tenants and trusted automation

A sandboxed agent runs in a container that holds no credentials. It reaches this server
through a sidecar proxy with a scoped **grant token** (`hlg_...`) on the `/mcp/grant` route;
the proxy also polls this server's `/mcp/grant/sandbox-agent/liveness` endpoint and posts to
`/mcp/grant/sandbox-agent/log` ([`TOOLS.md`](TOOLS.md), Routes and principals). The sibling
agent-devbox project (sandboxed agent containers
and the `dbm` devbox manager that mints their grant tokens) is such a runner; any client that
holds a grant token works. Everything
else in this runbook stands alone without it.

### 5.1 Enable grants

1. Set `HOMELAB_MCP_STATE_DIR` (Stage 3.3).
2. Configure OAuth (Stage 4.2). The grant tools (`homelab_grant_create`, `_list`, `_show`,
   `_update`, `_extend`, `_revoke`, `_schema`, `_validate`) are administration tools: served
   to any operator signed in with OAuth, whatever its token's scopes beyond the required one,
   and refused (`denied`) to the static token. There is no `hlctrl` command for them: grants
   are an MCP-only surface.
3. Optionally fill `server.yaml` `shared` (Stage 1) with what every tenant may use, such as the
   reverse proxy's networks.

### 5.2 Mint a tenant grant (admin)

In the admin's OAuth session, read `homelab_grant_schema` (the spec language, from the code
that validates it), draft the spec, check it with `homelab_grant_validate`, then call
`homelab_grant_create` with a `label`, the `spec`, and exactly one of `ttl_minutes` (1 to
10080) or `no_expiry: true`. `homelab_grant_create`, `_update`, `_extend` and `_revoke` are
`always` tools: each call asks the owner. The token (`hlg_` + 64 hex digits) is returned once;
only its hash is stored.

A spec is `{"allow": [rule, ...], "deny": [rule, ...], "approval": {tool: ...}}`. Each rule
names `ops` and one `target` (`project`, `root`, `container`, `path`, `dataset`, `node` or
`global`); every name is exact, no wildcards, and must exist now, except a `project` target
that names its `root` (a project that does not exist yet). An op in `ops` is an op key or a
class: `"@read"` is every op that changes nothing, resolved at each call, so a read op added
later reaches the grant. `deny` is optional: rules `{"ops": [...], "target": ...}` (`ops`
omitted: every op) on a node, project, root, container, path or dataset, refused whatever an
allow rule says; a deny wins, never needs to name something that exists, and is the same
`forbidden_by_grant` to the tenant as anything outside its scope. Its limits (what a deny does
not reach) are in [`TOOLS.md`](TOOLS.md), *Grant enforcement*. Inside the grant's projects the
tenant may do everything its ops list. Outside them it gets only:

- **`compose`** (on a `project`, `root`, `container` or `node` rule): the allowance, what the
  tenant may use outside its projects in the compose content of a project the rule covers,
  optionally narrowed by `services` (not on a container rule). Its fields are
  `homelab_grant_schema`'s `compose_fields` (`AllowanceFields`): `networks`, `volumes`,
  `binds`, `bind_classes`, `devices`, `gpu`, `cap_add`, `group_add`, `privileged`,
  `host_network`, `host_namespaces`, `security_opt`, `device_cgroup_rules`, `log_drivers`,
  `volume_drivers`, `network_drivers`, `annotations`, `oom`, `secret_mounts`.
  An empty allowance is refused, and so is one naming `image` (an allowance
  applies to its services whatever image they run) or `socket_proxy` (no
  allowance admits the docker socket; a tenant has it only from the baseline an admin run or
  `homelab_compose_baseline_set` recorded, pinned to the service's definition).
- **`secret_mounts: true`** (in `compose`): a bind this same allowance admits by `binds` skips
  the secret checks (the project directory's ancestors, the `secrets/` scan, other projects'
  `secrets/`), for a backup service reading whole pools. A `binds` source at or above a
  projects root needs it.
- **`exec_privileged: true`** (on the rule, beside `compose`): the rule's `docker.exec`,
  `docker.copy_in`, `compose.oneshot` and `compose.job` may reach a privileged container. Only on a rule
  that lists one of them.
- **`server.yaml` `shared`**, which every grant gets without naming it.

```json
{"allow": [
  {"ops": ["compose.up", "compose.restart", "file.edit", "file.write"],
   "target": {"type": "project", "node": "node1", "project": "hello", "root": "srv"},
   "compose": {"services": ["web"], "networks": ["net-media"],
               "binds": [{"source": "/mnt/media", "mode": "ro"}]}}
]}
```

Each allow rule's `compose` allowance stands alone: a rule's `secret_mounts` applies to that
rule's own `binds` only, so give a backup service's bind and its `secret_mounts` on the same
rule.

A read-only grant for a whole node that keeps one subtree out of reach:

```json
{"allow": [
  {"ops": ["@read"], "target": {"type": "node", "node": "node1"}}
 ],
 "deny": [
  {"target": {"type": "path", "node": "node1", "path": "/tank/data/private"}}
 ]}
```

Hand the token to the sandbox runner's setup, which registers the `/mcp/grant` route as an MCP
server in the sandbox.

### 5.3 A `none` client for trusted automation (a devbox manager such as `dbm`)

A devbox manager (agent-devbox's `dbm`) mints, updates, shows and revokes grants as an
operator once a human approved the devbox; that approval is upstream, so the server must not
ask again. It declares no elicitation and is not in `honours_flag`, so under the defaults
`auto` gives it `link`, no gate can ask, and every `always` grant tool answers
`approval_unavailable`.

1. **HUMAN**, at the identity provider: a confidential client for `dbm` with the
   `client_credentials` grant, the required scope (`mcp:read` by default) and the same
   audience as the admin client (Stage 4.2), its access tokens signed (`RS256`). Authelia
   puts the client's id in the token's `client_id` claim (unverified here; the server reads
   `client_id`, else `azp`). The client secret goes to the manager's own setup.

2. **AGENT**, in the state repo's `server.yaml`, map that client id to `none`:

   ```yaml
   approval:
     gate:
       clients:
         <dbm-client-id>: none    # dbm's OAuth client_id
   ```

3. When `HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS` is set, add the client id to it. When
   `server.yaml` has a `principals` section, add the client there too, with `admin_tools: true`
   (dbm mints grants, and the administration tools are not bounded by `allow`: this client can
   mint a grant of any scope) and the `allow` rules for the projects it manages (an unlisted
   client is refused).

The static token is not an alternative: it reaches no administration tool, so the grant tools
need the OAuth client.

Gate: a `homelab_grant_validate` from `dbm` answers, and a `homelab_grant_create` from it runs
without asking and shows as `approved_upstream` in `homelab_audit_list`.

See [`TOOLS.md`](TOOLS.md) (Administration tools; Routes and principals) and
[`DESIGN.md`](DESIGN.md) sections 5.4 (agent principals) and 6.1 (administration).

### 5.4 Proposals: a tenant asks the owner (optional)

A grant whose rule gives an op `approval: propose` may not call that op; it files a proposal
with `homelab_propose`, and the owner approves or denies it on a dashboard, which then runs
the call as the grant. This is for a headless agent (a triage agent working from alerts, for
one) that should be able to ask for a restart but not make it. It applies to tenants only: the
admin's own risky calls keep asking in the session ([`DESIGN.md`](DESIGN.md) 6.2), and the
owner is the only one who decides a proposal, on the dashboard, never through a tool.
Proposals are MCP-only: there is no `hlctrl` command. Spec: [`TOOLS.md`](TOOLS.md)
(Proposals); threat model: [`DESIGN.md`](DESIGN.md) 6.5.

**1. `server.yaml` (AGENT, in the state repo).** `proposals: {}` turns proposals on with every
default; every key is optional and no other key is accepted:

```yaml
proposals:
  enabled: true                      # false keeps the section and turns proposals off
  dashboard_bind: 0.0.0.0:8081       # ip:port of the owner's dashboard; read once at start
  public_base_url: https://triage.example.org   # the https origin the owner uses; no path needed
  dashboard_users: [owner]           # Remote-User names admitted; empty or absent: any the proxy vouches for
  pending_ttl: 7d                    # default 7d: how long a proposal waits for the owner
  deny_cooloff: 24h                  # default 24h: the same op for the same key is refused after a denial
  flap_window: 15m                   # default 15m: a cleared condition that returns reopens one proposal
  rate_cap: 20                       # default 20 (1 to 1000): proposals one grant may create per hour
  callback_allowlist:                # URL prefixes an outcome may be posted to
    - https://courier.example.org/hooks/
  callbacks:                         # proposal source name -> the URL its outcomes are posted to
    courier: https://courier.example.org/hooks/triage
```

Durations are `<n>s`, `<n>m`, `<n>h` or `<n>d`, from 30 seconds to 90 days. Every `callbacks` URL
must be `http` or `https` with a host, no credentials or fragment, and lie under a
`callback_allowlist` prefix (same scheme, host and port, whole leading path segments). The
callback URL is set here and nowhere else: a grant carries none. Proposals also need
`HOMELAB_MCP_STATE_DIR` (Stage 3.3). A bad value refuses the whole file: the server stops at
startup, and a reload keeps the previous policy. `dashboard_bind` is read once at start (a
reload does not start, stop or move the listener); the other keys are read from the policy in
force.

**2. Secrets (HUMAN).** Each takes `VAR`, `VAR_FILE` or `VAR_OP_REF` (Stage 3.2; one form only,
or the server stops):

| Variable | For | Rule |
|---|---|---|
| `HL_PROPOSALS_PROXY_SECRET` | the dashboard | At least 32 bytes (`openssl rand -hex 32`). **Required whenever `dashboard_bind` is set**: without it the server refuses to start, naming only the variable, even with `enabled: false`; one shorter than 32 bytes also stops it. The same value goes into the reverse proxy (below). |
| `HL_PROPOSALS_CALLBACK_SECRET` | signed callbacks | At least 32 bytes, else startup stops. Unset: callbacks are off, and the server logs a warning when `callbacks` is non-empty. The receiver holds the same key. |
| `HL_PROPOSALS_MATRIX_WEBHOOK_URL` | Matrix notices | A hookshot generic-webhook `http` or `https` URL; the URL is the secret. Unset: Matrix is off. An unusable value stops startup. |

**3. The dashboard behind Traefik and Authelia (HUMAN).** The dashboard is a second listener on
`dashboard_bind` with its own router; it trusts the `Remote-User` header only together with
`X-Hlctrl-Proxy-Secret`, so the proxy's job is to authenticate the owner and then add the
secret. Untested against a live Traefik and Authelia as a whole; the points below are what
the server depends on.

- **Network.** Traefik must reach `dashboard_bind`. With Traefik in another container, bind
  `0.0.0.0:8081` inside the hlctrl-mcp container, attach it to the network Traefik uses (an
  external network the Stage 3.3 compose example does not have: add it under the service's
  `networks:`), and **publish no port for it**. `127.0.0.1` is
  loopback of the hlctrl-mcp container, which a separate Traefik container cannot reach.
  `0.0.0.0` listens on every network the container is on, so a host on any of them can send
  requests: the secret is then the only gate for it. The MCP port (`8080`) is not the
  dashboard's and answers no dashboard route.
- **Middleware order on the router for the dashboard's host**, first to last: (1) a
  `headers` middleware that removes a client's own `Remote-User` and `Remote-Groups`
  (`customRequestHeaders` with an empty value); (2) the Authelia `forwardAuth` middleware with
  `authResponseHeaders: [Remote-User]`; (3) a `headers` middleware that adds
  `X-Hlctrl-Proxy-Secret`. The secret is added **after** Authelia because `forwardAuth` sends the
  request's headers to the auth server unless `authRequestHeaders` limits them. In Traefik's
  dynamic configuration the secret is in plain text: keep that file as private as the secret.
- `passHostHeader` stays `true` (the default). The server compares `Host` with
  `public_base_url` and answers `421` otherwise.
- `public_base_url` is the `https` origin the owner's browser uses. Without it the forms
  expect `Origin: http://<Host>`, and a browser on an `https` page sends `https`, so every
  POST is refused `403`. If the proxy serves the dashboard under a path prefix, put the prefix
  in `public_base_url` and have the proxy strip it before forwarding: the dashboard builds its
  links and redirects with that path in front and serves its routes at `/`.
- **Authelia.** An `access_control` rule for the dashboard's host with policy `two_factor` and
  the owner as `subject`, ahead of any broader rule, and **never** `bypass` or `one_factor`:
  every user the proxy vouches for may approve, unless `dashboard_users` narrows it.

```yaml
# Traefik dynamic configuration (file provider)
http:
  routers:
    hlctrl-proposals:
      rule: Host(`triage.example.org`)
      entryPoints: [websecure]
      tls: {}
      service: hlctrl-proposals
      middlewares:
        - hlctrl-strip-identity
        - authelia@file               # forwardAuth, authResponseHeaders: [Remote-User]
        - hlctrl-proxy-secret
  middlewares:
    hlctrl-strip-identity:
      headers:
        customRequestHeaders:
          Remote-User: ""             # an empty value removes the header
          Remote-Groups: ""
    hlctrl-proxy-secret:
      headers:
        customRequestHeaders:
          X-Hlctrl-Proxy-Secret: "<the HL_PROPOSALS_PROXY_SECRET value>"
  services:
    hlctrl-proposals:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: http://hlctrl-mcp:8081
```

```yaml
# Authelia configuration.yml
access_control:
  rules:
    - domain: triage.example.org
      policy: two_factor
      subject: "user:owner"
```

**4. Mint a grant that proposes (HUMAN, in the admin's OAuth session).** Give the op
`approval: propose` in the rule's `approval` map (keyed by the op key, or by the tool name),
and a rule for the proposal ops on the `global` target. The agent proposes
`homelab_compose` `restart` for `hello`; it cannot call it:

```json
{"allow": [
  {"ops": ["compose.restart"],
   "target": {"type": "project", "node": "node1", "project": "hello", "root": "srv"},
   "approval": {"compose.restart": "propose"}},
  {"ops": ["proposal.create", "proposal.list", "proposal.read", "proposal.sync",
           "proposal.resolve", "proposal.search"],
   "target": {"type": "global"}}
]}
```

Check it with `homelab_grant_validate`. A step is accepted only for an op the grant may only
propose; a grant given the op without `propose` calls it itself and its step is refused.
`proposal.sync` and `proposal.resolve` can be left out of a grant that should only report
what it sees. The tools a step may name are `homelab_compose`, `homelab_compose_remove`,
`homelab_compose_run`, `homelab_job_start`, `homelab_job_remove`, `homelab_docker_exec` and
`homelab_docker_copy_in`. `approval: propose` on any other tool or op is refused
(`propose_not_proposable`), since the grant could neither call it nor propose it; the
read-only `compose.remove_preflight` stays callable even when `homelab_compose_remove` is
`propose`. A grant is never asked: its scope is final, and a proposal adds nothing to it.

**5. Notices and callbacks.** Matrix gets a short notice for a new, reopened, resolved,
denied, expired or finished proposal, with a link to the dashboard page when `public_base_url`
is set. A callback receiver verifies `X-Hlctrl-Signature` (HMAC-SHA256 over
`<X-Hlctrl-Timestamp>.<body>`, keyed with `HL_PROPOSALS_CALLBACK_SECRET`) and treats a repeated
`X-Hlctrl-Delivery` as the same delivery; the scheme and body are in
[`TOOLS.md`](TOOLS.md), *Notifying and calling back*.

**Gate:**

1. The server log says `proposals dashboard started` with the address (or names why not: the
   section is disabled, or `HOMELAB_MCP_STATE_DIR` is unset).
2. From a host on the proxy's network, `curl -i http://hlctrl-mcp:8081/proposals` answers
   `401` (no secret). With the secret header but no `Remote-User` it also answers `401`.
3. In a browser signed out of Authelia, `https://triage.example.org/proposals` sends you to
   the Authelia login; signed in as the owner it lists proposals.
4. A grant from step 4 proposes a call; it appears pending; deny it with a reason and the
   grant reads that reason in `homelab_proposal_get`.

## Limits and sharp edges

- **Proposals are MCP-only and have one approver surface.** There is no `hlctrl` command and
  no tool that approves or denies; the dashboard is the only way. Its form tokens do not
  expire while a proposal is pending and unchanged. The dashboard has no rate limit on failed
  requests (the `401`s): the 32-byte secret is the only bound on guessing it, so keep
  `dashboard_bind` on networks only the proxy shares.
- **Finished proposals are kept indefinitely.** A proposal that is `done`, `failed`, `denied`,
  `expired`, `superseded`, `resolved` or `interrupted` stays in the state database with its
  steps, log and search row; no sweep removes them. The database grows only as fast as the
  per-grant `rate_cap` allows proposals to be created.
- **Matrix and callback delivery is best effort.** A failed send is retried up to three tries
  in all, then logged and dropped; a notice not yet sent when the server stops is not sent at
  the next start. The dashboard and `homelab_proposal_get` are the record.
- **The approval does not pin compose file content.** A replayed step re-resolves everything
  and is stopped if what it resolved to changed, but a compose file edited between the proposal
  and the approval is replayed as it is by then ([`DESIGN.md`](DESIGN.md) 6.2). Read the file
  before approving when that matters.
- **A grant that holds `propose`, a `deny` or an op class cannot be read by an older build.**
  Do not roll the server back to a build that predates one while any grant carries it; replace
  those specs first.
- **Gitea assumptions.** The live-reload webhook and the infra-issue tools speak Gitea. Cloning
  and pushing the state repo accept any git remote.
- **x86_64 Linux nodes only** for the helper. The Ansible role supports Ubuntu only; the NixOS
  module is `x86_64-linux` on `nixos-unstable`. Debian outside Ubuntu is untested.
- **No snapshot safety net on `filesystem: directory`.** File writes then return
  `snapshot: null` with a `no_snapshot_backend` warning. Snapshots, rollback, diff and sanoid
  tools need ZFS (btrfs has a subset). A project teardown there removes the tree with
  nothing to restore from, as it does on btrfs, whose snapshots live in the subvolume.
- **The static token is not enough for grants** (it reaches no administration tool) and is
  documented as transitional; tenants and trusted automation need OAuth.
- **Image portability.** The server image builds for x86_64 only (the 1Password CLI layer).
- **1Password at startup.** With any `*_OP_REF` variable set, the server needs 1Password reachable
  to start, and `HOMELAB_MCP_SECRET_DIR` (default `/dev/shm`) must be tmpfs when the SSH key is
  fetched. Docker mounts `/dev/shm` as tmpfs by default; where it does not (for example
  `ipc: none`), point `HOMELAB_MCP_SECRET_DIR` at a tmpfs mount; the server writes the key there
  itself, as `PUID`, so it needs no chown. `op` needs a writable `HOME`: the entrypoint sets it to
  `/home/hlctrl-mcp`, which it hands to `PUID:PGID`. Under `user:` the image's own uid has that
  `HOME` already; another uid has no passwd entry, so `HOME` is `/`. The server does not hand `op`
  that `HOME` (an unset, empty or `/` `HOME` is replaced by the system temp directory), so the
  fetch itself still runs; such a uid is nonetheless unusable, since ssh refuses it (above).
- **`policy.example.yaml`** is shaped by one deployment: its paths and project names are
  examples.
- **Snapshot retention needs a reaper on the node.** The helper stamps a retention TTL on
  every `pre-` ZFS snapshot (in `snapshots.ttl_property`, `dredge:ttl` by default), but
  nothing in this project destroys an expired one: a node needs its own reaper that
  destroys only `pre-*` snapshots whose TTL has passed, reading the property the policy
  names. Without one, `pre-` snapshots accumulate until removed by hand.
- **`ssh_user`** in `nodes.yaml` is required but does not select the login; `HL_SSH_USER`
  does, for every node.
- **`SSH_PORT`** is one value for all nodes.
- **Helper updates.** A helper installed by hand is replaced by repeating Stage 2.0 and 2.1
  (copy the new binary over `/usr/local/libexec/hlctrl-priv`; the next connection runs it).
  Check afterwards with `hlctrl privileges --check --all-nodes`.

## When something fails

| Symptom | First check |
|---|---|
| `hlctrl privileges --check` says unreachable | ssh as `hlctrl` from the controller with `-i $SSH_IDENTITY_FILE`; `from=` includes the controller's address; the Match block is active (`sshd -T -C user=hlctrl,...`) |
| `helper_unavailable` | `systemctl status hlctrl-priv.socket`; `/run/hlctrl-priv.sock` is `root:hlctrl 660`; `journalctl -u 'hlctrl-priv@*'` for the policy error |
| Policy refused at load | `hlctrl-priv check-policy <file>`; off the node add `--no-owner-check --no-host-check` (skip the root-ownership check, and the `peer_uid`-in-passwd and roots-exist checks); for every role (the floor): no YAML anchors or aliases, `<<` merge keys, duplicate keys (a key and its quoted spelling, `true` and `"true"`, count as one), unknown keys, byte order mark or empty file; a YAML tag on a value is ignored |
| `peer_uid` mismatch | The `hlctrl` account's uid equals `peer_uid` |
| A compose or file operation is refused | Read the refusal's rule id, then `homelab_usage` / `hlctrl usage` |
| Server exits at start | The log names the variable: both `X` and `X_FILE` (or `X_OP_REF`) set, a retired `HL_CONFIG_*` or `HL_STATE_WEBHOOK_BRANCH` variable set, a non-loopback `MCP_BIND` without auth, an incomplete OAuth set, `HOMELAB_MCP_POLICY_FILE(_FILE)` set, one of `HLCTRL_MCP_SELF_PROJECT` / `_NODE` without the other (or `_SELF_SERVICE` without them), a webhook secret whose repository is unknown, a bad `HOMELAB_MCP_ALLOWED_HOSTS` entry, a bad `PUID` / `PGID` (the entrypoint), `proposals.dashboard_bind` set without `HL_PROPOSALS_PROXY_SECRET` (or with a proxy secret under 32 bytes, or an address that cannot be bound), or, with a state directory set, a `HL_PROPOSALS_CALLBACK_SECRET` under 32 bytes or an unusable `HL_PROPOSALS_MATRIX_WEBHOOK_URL`, or an invalid `server.yaml` (`default: none`, an elevated `shared` item, an invalid `standards` section, an invalid `proposals` section, an unknown key) |
| A proposal dashboard request is refused | `401`: the secret header is missing or wrong, or `Remote-User` is missing, repeated or malformed (the proxy's middleware order, Stage 5.4); `421`: `Host` is not `public_base_url`'s (`passHostHeader`); `403`: a user not in `dashboard_users`, or a form `Origin` other than `public_base_url`'s origin; `503`: proposals are off in the policy in force |
| An admin call answers `approval_unavailable` | The client has no gate that can ask (a client with no elicitation outside `honours_flag`, or one mapped to `link`): map its `client_id` under `approval.gate.clients`, or set `gate.unavailable` |
| Headless Claude Code is refused every approval | Expected: it cancels elicitation and denies flagged calls. Give it its own client mapped to `link`, `none` if it is trusted automation, or a grant |
| `/healthz` is `degraded` | The failing check in `checks` |
