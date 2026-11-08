# Setting up your own homelab-ctrl

A runbook for standing up a working instance: one controller (the `hlctrl-mcp` server and the
`hlctrl` CLI) managing one or more Docker hosts ("nodes"). It is written to be executed by a
coding agent with a human at the keyboard for the steps that need one, and it reads just as
well top to bottom for a person.

This is a setup guide, not the specification. Where a rule has an owner doc, this runbook
links to it instead of copying it:

| Topic | Owner doc |
|---|---|
| Architecture, auth model, deployment shape, config/state repos | [`DESIGN.md`](DESIGN.md) |
| Every server setting, route, auth tier and tool | [`TOOLS.md`](TOOLS.md) |
| OAuth resource-server behaviour | [`mcp-oauth-design.md`](mcp-oauth-design.md) |
| What the node helper may do, and the safety layering | [`operation-safety-architecture.md`](operation-safety-architecture.md), [`filesystem-privileges.md`](filesystem-privileges.md) |
| Node packaging (NixOS module, Ansible role, units) | [`../packaging/README.md`](../packaging/README.md) |
| Compose layout, bind, secrets and file-editing rules agents follow | `crates/hlctrl-core/docs/service-usage.md` (served by `homelab_usage` / `hlctrl usage`) |

## What you are building

```text
 agent (Claude Code, ...)
        |  MCP over HTTPS  (/mcp)
        v
 hlctrl-mcp  ----- git ----->  config repo (read-only: inventory, server.yaml, node policies)
 (container)   ----- git ----->  state repo  (read-write: the changelog)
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
| 1 | Where do the config repo and the state repo live? Any git remote works for cloning; live reload needs a Gitea webhook (see [Limits](#limits-and-sharp-edges)). | One Gitea or Forgejo instance, two private repos | Stage 1, Stage 3 |
| 2 | How does the operator authenticate to the server? | Static bearer token (`HOMELAB_MCP_TOKEN`) | OAuth needs an identity provider; grants (Stage 5) need OAuth |
| 3 | Node OS: Ubuntu/Debian, or NixOS? | Ubuntu, manual install | Stage 2 |
| 4 | Node filesystem: plain directories, ZFS or btrfs? | Plain directories (`filesystem: directory`) | Plain directories mean no pre-write snapshot safety net |
| 5 | Where does the server container run, and what hostname and TLS front end does it get? | Any Docker host behind a reverse proxy | Stage 3 |
| 6 | Will sandboxed agents (the sibling `agent-sandbox` project) use it? | No | Stage 5 |

## Stage 0: what you need, and what you do not

You need:

- A controller host with Docker and a Rust toolchain (or a machine that can build the image).
- At least one **x86_64 Linux** node with systemd, sshd, Docker with the compose plugin, and
  kernel 5.11 or newer. The node helper is built for `x86_64-unknown-linux-musl` only.
- Two git repositories you can push to: the config repo and the state repo. Create the empty
  repos now. Names used below: `homelab-ctrl-config` and `homelab-state`.
- An SSH keypair for the controller (one key serves every node). **HUMAN** creates it:
  `ssh-keygen -t ed25519 -f hlctrl_key -N ''`; the private half stays on the controller.

You do **not** need any of the owner's CI and release machinery: Gitea Actions, Watchtower,
the KVM integration host, a signing key, the cargo registry, the `nixbump` job. Optional
features that are off until configured: 1Password (`homelab_secret_set` and
`homelab_secret_check` only), the infra-issue
tools (need a Gitea API token), Loki log queries, and helper self-update.

Gate: on each node, `uname -m` prints `x86_64`, `uname -r` is 5.11 or newer,
`/usr/bin/docker compose version` works (Debian/Ubuntu), and `systemctl --version` works.

Docker must be the distribution's package: the helper runs only programs at compiled-in
absolute paths (`/usr/bin/docker` on Debian and Ubuntu, `/run/current-system/sw/bin/docker` on
NixOS), root-owned. A snap or `/usr/local/bin` Docker is not found.

## Stage 1: the config repo and the state repo

**AGENT.** Work in a scratch clone of `homelab-ctrl-config`. This repo is written only by
people; the server holds a read-only clone.

`inventory/nodes.yaml`: a top-level `nodes:` map, one entry per node. Fields are parsed by
`NodeEntry` in `crates/hlctrl-core/src/inventory.rs`.

```yaml
nodes:
  node1:
    ssh_host: 192.168.1.20      # required: address the controller connects to
    ssh_user: hlctrl            # required, but not used to connect: the login is HL_SSH_USER
    filesystem: directory       # directory (default) | zfs | btrfs
    # context, ssh_aliases, docker_root, roles: optional
    # enabled: false            # skip the node
    # helper: false             # node without the helper (e.g. a firewall)
```

`ssh_host` and `ssh_user` are checked when the inventory loads, and an entry that fails is a
configuration error naming the field (the file does not load; nothing is stripped). Each must be
non-empty, must not start with `-`, and must not contain whitespace, control characters, `@`,
`/` (so no `://`). A host is a name, an IP address (`:` and `%` allowed, so IPv6 works) or an
`~/.ssh/config` alias; the user and port are never part of it, since ssh would let them
override the configured ones. A login additionally may not contain `:`.

`nodes/<node>/policy.yaml`: the node's helper policy, keyed by the same node name. Minimal
working policy (it must be valid against the schema in
`crates/hlctrl-priv/src/policy/schema.rs`; unknown keys are rejected; no YAML anchors):

```yaml
version: 1
peer_uid: 990        # must equal the uid of the node's `hlctrl` account (Stage 2)
roots:
  srv: {path: /srv, projects: true}   # compose projects live in /srv/<project>/
fs:
  allow_paths: ["/srv/**"]            # default-deny; the file tools may touch only these
```

Node policy holds the node's own facts and the floor every caller shares, nothing per
caller or per project: `version`, `peer_uid`, `roots`, `fs.*`, `compose.pull_budget_secs`,
`update.*`, `snapshots.pre_ttl`, `sanoid` and `btrfs.subvolumes`, all documented in
[`../packaging/policy.example.yaml`](../packaging/policy.example.yaml). The compose content
rules (binds, capabilities, networks, volumes) are compiled into the helper and judged per
caller: an operator session or the CLI (admin) is refused only the floor, and a grant token
(tenant) is held to its project plus its grant's allowance, which the server resolves from
the grant's own fields and `server.yaml` `shared` (below).

Every unknown key fails the load. The keys that held per-project allowlists,
`exec_into_privileged`, `bind`, `compose.grants` and `compose.networks`, are unknown keys
too: a policy that sets one is refused (`hlctrl-priv check-policy`, the helper's start and
`policy.sync` alike), with an error naming the key and where its content goes: a grant's
compose allowance (`binds`, `networks`, `privileged`, ...), its `exec_privileged`, or the
`server.yaml` `shared` section. Remove them from every `nodes/<host>/policy.yaml` before
installing a helper that refuses them.

Optional `server.yaml`: absent, built-in defaults apply. It sets `require_reason` per op or
project, the Loki URL, the `shared` set and the `approval` section; unknown keys are parse errors
([`TOOLS.md`](TOOLS.md), Configuration).

`shared` is what every grant (a tenant) may use outside its projects without its spec naming
it, per node or for all nodes. Put there the networks a new service behind the reverse proxy
needs:

```yaml
shared:
  nodes:
    node1: {networks: [net-traefik, net-internet]}
```

It takes the allowance fields of a grant rule's `compose` ([`TOOLS.md`](TOOLS.md),
`homelab_grant_create`). An elevated item (`privileged`, `host_network`, host namespaces,
`security_opt`, `socket_proxy: write`, `secret_mounts`, `image`, a root-equivalent capability)
refuses the whole file: grant it in the one grant that needs it. A node name not in the
inventory is logged at `warn`. Operator sessions and the CLI (the admin) are not limited by
it: they need neither `shared` nor a grant.

`approval` decides how an operator session's calls are approved ([`TOOLS.md`](TOOLS.md),
Conventions, *Approval*). Grants are never asked. The defaults, which an absent section
gives:

```yaml
approval:
  gate:
    default: auto              # auto | elicitation | approve_tool | link
    honours_flag: [claude-code]
    clients: {}                # OAuth client_id -> elicitation | approve_tool | link
    pending_ttl: 5m
    link_ttl: 10m
    unavailable:               # a call that needs approval where no gate can ask
      dynamic: allow           # allow | refuse: a call a trigger made ask
      always: refuse           # allow | refuse: a call of an `always` tool
    elicitation_max_lines: 3   # lines the client's elicitation dialog shows
  tools: {}                    # tool -> always | dynamic | never, over the compiled-in table
  triggers: {new_network: unshared, new_bind: outside_project, elevated: ask,
             write_outside_roots: ask, exec_privileged: ask, self_target: ask,
             root_itself: ask, secret_delete: ask, dataset_props: ask, other: ask}
```

The compose triggers decide what an operator's compose-file write, `up`, `start`,
`restart`, `rebuild` and `homelab_compose_run` ask about. The server dry-runs the render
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
- `exec_privileged` also asks before `homelab_compose_run` of a privileged service, and
  `self_target` before a call on the server's own project.
- `dataset_props`: `ask` (the default) before an admin's `homelab_dataset_create` that gives
  a property a tenant could not set (a `dredge:` property, an admin-only native property
  such as `readonly`, a wider `sharenfs`); `never` lets it run unasked. A create of
  ordinary properties never asks.

A call asks at most once: every reason it needs (the tool's `always` mode, `self_target`,
`exec_privileged`, `write_outside_roots`, `root_itself`, `dataset_props`, new compose items) is gathered and
listed in one prompt, and the tools whose calls can find such a reason of their own are not
advertised with the approval flag, so Claude Code never asks on the flag beside the server.
What is approved is added to the project's baseline, so it asks once. A write to a file
compose reads besides the compose files (the root `.env`, an `env_file`, an `include` or
`extends` source) is not dry-run: the next `up` asks about what it changed. Grants are
never asked; the same items are refused for them unless their allowance or the baseline
admits them.

Under `auto`, interactive Claude Code gets form elicitation (a dialog in the session) and
keeps the approval flag on the destructive tools. Its dialog shows only the first three
lines of a message, each cut at the terminal width, so each ask chooses its gate: a
summary that fits `elicitation_max_lines` lines (default 3) of at most 76 columns is
elicited, a longer one answers `approval_required` and the agent calls `homelab_approve`,
whose prompt shows the whole summary. Every summary the server builds is longer than
three lines, so under the default Claude Code approves through `homelab_approve`. Set
`elicitation_max_lines` only if Claude Code's dialog changes how many lines it shows;
`0` sends every ask to `homelab_approve`. A gate set under `clients`, `static_token` or
`default` is never changed per call. Headless Claude Code (`claude -p`)
declares elicitation too but cancels it at once, so it can never approve under `auto`, and
it shares its `client_id` with the interactive client. Give headless use its own OAuth
client id in Authelia and map it to `approve_tool` (the agent then calls
`homelab_approve`, which a headless session denies too) or keep such sessions off the
approval-gated tools:

```yaml
approval:
  gate:
    clients: {claude-code-headless: approve_tool}
```

A client that declares no elicitation and is not in `honours_flag` gets the `link` gate,
which this version does not serve, so no gate can ask in its sessions; nor can one in a
`link` session of the static token or the unauthenticated mode. `gate.unavailable` decides
those calls, `dynamic` for a call only a trigger made ask and `always` for a call of an
`always` tool: `allow` runs it unasked, writes an audit row `no_gate_available` listing
what it would have asked about, and adds an `approval_warning` to the result naming the
key; `refuse` answers `approval_unavailable` naming the gate setting to change. The
defaults are `dynamic: allow` and `always: refuse`, so in such a session dataset destroy
and rollback, snapshot destroy, grant create, helper update and every other `always` tool
are refused until the client is mapped to a gate that asks. `unavailable` is always the
map `{dynamic, always}`; a scalar `unavailable: allow` or `unavailable: refuse` refuses the
whole file. Set `dynamic: refuse` where no unasked admin call is acceptable, or map such
clients to a gate that asks. A `tools` key that names no tool or a former tool name, or
`link_ttl` under `pending_ttl`, refuses the whole file. Held approvals live in memory; a
restart drops them.

Trusted automation whose approval happens upstream gets the `none` gate: nothing is asked
in its sessions, every call that would have asked runs, and each writes an audit row
`approved_upstream` naming the client (new compose items it ran with are recorded in the
baseline). agent-sandbox's `dbm` is the case: it calls `homelab_grant_create`, `_update`,
`_revoke`, `_show`, `_schema` and `_validate` as an operator once a human approved the
devbox, declares no elicitation, and under the defaults would be refused
`approval_unavailable` on every `always` grant tool. Map its OAuth client id (the
`client_id` of its client-credentials token in Authelia) to `none`; for a deployment where
it authenticates with the static `HOMELAB_MCP_TOKEN` instead, set `static_token: none`
(the static token reaches no administration tool, so the grant tools need the OAuth
client):

```yaml
approval:
  gate:
    clients:
      agent-sandbox-dbm: none      # dbm's OAuth client_id
    # static_token: none           # only when dbm uses the static token
```

`none` is accepted only there: `gate.default: none` refuses the whole file, a grant never
has it, and the self-declared `clientInfo.name` never selects it.

Commit and push to `master`. The operator also keeps the controller's **public** key here as
`hlctrl_key.pub` (the Ansible role and the NixOS example read it).

The state repo needs no content; the server writes `changes/` into it. Its remote must accept
pushes from the server's state token.

Credential rules:

- `HL_CONFIG_TOKEN` is read-only and `HL_STATE_TOKEN` is read-write. The server refuses to
  start if they are equal. It does not check that the state token is unauthorized on the config
  repo: that is yours to enforce.
- `HL_CONFIG_REPO` and `HL_STATE_REPO` (the clone paths) must differ; the server refuses to
  start otherwise.

Gate: `git clone` of both repos works from the controller; `inventory/nodes.yaml` parses as
YAML and `nodes/node1/policy.yaml` exists.

**Untested:** a freshly initialised, empty state repo on the server's first run.

## Stage 2: one node

Do this per node. Steps 1 to 7 need root on the node (**HUMAN**, or an agent with the
operator's own ssh and sudo). On NixOS use the module instead, and on Ubuntu you may use the
Ansible role; both install exactly these pieces. See [`../packaging/README.md`](../packaging/README.md).

### 2.0 Build the helper (AGENT, on any Linux machine)

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked -p hlctrl-priv --target x86_64-unknown-linux-musl
./target/x86_64-unknown-linux-musl/release/hlctrl-priv --version
```

There is no public release to download: the published binaries are signed by the project
owner's key and live on the owner's registry. The result is a static binary at
`target/x86_64-unknown-linux-musl/release/hlctrl-priv`. Copy it, with the files
under `packaging/systemd/` and `packaging/sshd/`, to the node.

Gate: `--version` prints the workspace version.

### 2.1 Install on the node (HUMAN, as root)

These are the steps `packaging/ansible/hlctrl-priv` performs, in the order
`integration/helper/guest-setup.sh` performs them. **Untested** as a hand-run sequence on a
fresh host; the same steps run in the project's VM suite. The role installs a published
release rather than a local build, and only once its `.sig` verifies under the release key
(`hlctrl_priv_public_key`, the policy's `update.public_key`):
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

A policy installed this way is static: the node has no config-repo clone, so a config-repo
push does not update it (`policy.sync` answers `unavailable` for that node). Re-install the
file by hand after a change, or use the config-repo mode of the Ansible role or the NixOS
module ([`../packaging/README.md`](../packaging/README.md)).

Your `sshd_config` must include `sshd_config.d/*.conf`. Ubuntu 22.04 and newer do by default;
check other distributions (`grep -i '^Include' /etc/ssh/sshd_config`).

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
```

The workspace's `.cargo/config.toml` names the project owner's private cargo registry. The
workspace crates are path dependencies and the build downloads only from crates.io; it does
not contact that registry. Do not run `cargo publish`: every member crate is restricted to that
registry.

Point the CLI at your repos and key (add these to your shell profile):

```bash
export HL_CONFIG_URL=ssh://git@git.example.org/acme/homelab-ctrl-config.git
export HL_STATE_URL=ssh://git@git.example.org/acme/homelab-state.git
export HL_SSH_USER=hlctrl
export SSH_IDENTITY_FILE=$HOME/.ssh/hlctrl_key
```

The CLI clones both under `$XDG_DATA_HOME/hlctrl/` when missing. There is no default URL.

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

Leave the `update:` section out of the policy for a first setup. Helper self-update
(`hlctrl privileges --update`) verifies releases signed with a key you control and fetched
from a generic-package registry you run; see [`../packaging/README.md`](../packaging/README.md).

## Stage 3: the server

### 3.1 Build the image (AGENT)

No public image exists. Build your own:

```bash
docker build --build-arg RUST_VERSION="$(.gitea/scripts/rust-version.sh)" \
  -f docker/mcp/Dockerfile -t hlctrl-mcp:local .
```

`RUST_VERSION` has no default; the script prints the version pinned in `rust-toolchain.toml`.
The runtime image is Alpine with `openssh-client`, `git`, `git-crypt`, `curl` and the
1Password CLI. The 1Password layer is x86_64-only, so the image does not build for arm64 as
written.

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
| `/home/hlctrl-mcp/.local/share/hlctrl` | the default config and state clones | `PUID:PGID` (the entrypoint sets it) |
| `HOMELAB_MCP_STATE_DIR` (the image's `/var/lib/hlctrl-mcp`, a declared `VOLUME`) | grants, audit log, sandboxes | `PUID:PGID` (the entrypoint sets it), 0700 |
| `/tmp/homelab-ctrl-mux-<pid>` | ssh ControlMaster sockets; created by the server, 0700 | the server's uid |
| `/run/secrets/*` | the `_FILE` secrets and `SSH_IDENTITY_FILE` | the host file's own (Stage 3.2); never chowned |

The entrypoint changes owners only, never modes. It chowns nothing else: a git working tree
you mount at an `HL_CONFIG_REPO` / `HL_STATE_REPO` outside `$HOME/.local/share/hlctrl`, a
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
Stage 3.1), mode 0400**, and mount them as Docker secrets or files. With `PUID` / `PGID` set to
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
| Config repo read token | `HL_CONFIG_TOKEN(_FILE)` | Read-only. |
| State repo write token | `HL_STATE_TOKEN(_FILE)` | Read-write on the state repo only. Different from the config token. |
| SSH private key | `SSH_IDENTITY_FILE` | The key whose public half is on every node. |
| `known_hosts` | `SSH_KNOWN_HOSTS_FILE` | Persist it: without it the pins live in the image's `/home/hlctrl-mcp/.ssh` volume and are lost with it (an anonymous volume does not survive `docker rm -v`, `compose down -v` or a prune), after which every node is trusted again on first contact. `SSH_STRICT_HOST_CHECKING` defaults to accept-new. With accept-new and no `SSH_KNOWN_HOSTS_FILE`, the server logs a warning at startup saying so. |

**Optional: keep these in 1Password instead.** Mount only a 1Password service-account token
(`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN_FILE`, `read_items` on a vault that holds nothing else the
server should not read) and give `HL_CONFIG_TOKEN_OP_REF`, `HL_STATE_TOKEN_OP_REF`,
`HL_CONFIG_WEBHOOK_SECRET_OP_REF`, `HL_STATE_WEBHOOK_SECRET_OP_REF` and `SSH_IDENTITY_OP_REF` as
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
`docker/mcp/Dockerfile` and [`TOOLS.md`](TOOLS.md), Configuration):

```yaml
services:
  hlctrl-mcp:
    image: hlctrl-mcp:local
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"       # put a TLS reverse proxy in front; the server has no TLS
    environment:
      PUID: "1000"                  # the host uid that owns ./secrets and the volumes (Stage 3.1)
      PGID: "1000"
      HOMELAB_MCP_TOKEN_FILE: /run/secrets/mcp_token
      HL_CONFIG_URL: https://git.example.org/acme/homelab-ctrl-config.git
      HL_CONFIG_TOKEN_FILE: /run/secrets/config_token
      HL_STATE_URL: https://git.example.org/acme/homelab-state.git
      HL_STATE_TOKEN_FILE: /run/secrets/state_token
      HL_SSH_USER: hlctrl
      SSH_IDENTITY_FILE: /run/secrets/hlctrl_key
      SSH_KNOWN_HOSTS_FILE: /home/hlctrl-mcp/.ssh/known_hosts
      HOMELAB_MCP_STATE_DIR: /var/lib/hlctrl-mcp
    secrets: [mcp_token, config_token, state_token, hlctrl_key]
    volumes:
      - ssh:/home/hlctrl-mcp/.ssh
      - state:/var/lib/hlctrl-mcp
volumes:
  ssh:
  state:
secrets:
  mcp_token:    {file: ./secrets/mcp_token}
  config_token: {file: ./secrets/config_token}
  state_token:  {file: ./secrets/state_token}
  hlctrl_key:   {file: ./secrets/hlctrl_key}
```

Notes:

- `HL_CONFIG_URL` and `HL_STATE_URL` are remotes the server clones from when the clone path is
  missing; the clone paths themselves (`HL_CONFIG_REPO`, `HL_STATE_REPO`) default under
  `$HOME/.local/share/hlctrl/`. Use `https://` URLs: the token is sent as an HTTP header
  (Gitea semantics), so an `ssh://` URL ignores it, and the container holds no git SSH key
  (`SSH_IDENTITY_FILE` serves node connections only). Token-as-password on GitHub, GitLab or
  Forgejo is **Untested**.
- To start from a clone you manage yourself, mount a git working tree at `HL_CONFIG_REPO`; an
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
- `HOMELAB_MCP_STATE_DIR` enables grants, the audit log and the `/mcp/grant` route; leave it
  unset if you do not need them.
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
  - **both:** reads of the project's `secrets/` are refused.
- Terminate TLS in front (any reverse proxy). OAuth requires an `https` issuer, resource and
  JWKS URI except on loopback.
- A tool response is a `text/event-stream` held open for as long as the call runs (minutes
  for a compose pull), with an SSE comment every 10 s and an MCP `ping` every 15 s (fixed in
  the server, as is the 300 s a session may sit idle). The proxy must not buffer or compress
  that stream, and its response and idle timeouts must be longer than the slowest call. A
  proxy that cuts the stream would leave the operation running and the client without its
  response (Claude Code reports `transport dropped mid-call`). To trace one report, take
  the call's `session` from `docker logs` and compare three records: `tool call completed`
  (the handler returned, `elapsed_ms`), `mcp response ended` for the same session (how the
  call's response stream ended: `ending=peer_dropped` means whatever holds the other end of
  the connection closed it first, the proxy or the client's own relay) and the proxy's
  access log for the same request. A `completed` with no matching `mcp response ended` means
  the response stream is still open, or the server stopped before it ended.

Gate:

```bash
curl -fsS http://127.0.0.1:8080/healthz | jq .
```

`status` is `ok`. `degraded` names a failing check among `config_repo`, `state_repo` and
`server_config` (a `server.yaml` that fell back to its last good copy); an absent secret
backend (`secret_backend`) does not degrade it. `/healthz` is unauthenticated and always
returns 200, so read the body.

### 3.4 Live reload (optional, Gitea only)

Without a webhook the clones refresh only at server start: after pushing to the config repo,
restart the container. With Gitea, add a push webhook on each repo to
`https://<server>/webhook/gitea` (content type JSON, a secret of your choosing set as
`HL_CONFIG_WEBHOOK_SECRET` / `HL_STATE_WEBHOOK_SECRET`). The server verifies the
`X-Gitea-Signature` HMAC-SHA256. The payload's repository name must match the last two path
segments of `HL_CONFIG_URL` / `HL_STATE_URL`, or be set in `HL_CONFIG_WEBHOOK_REPO` /
`HL_STATE_WEBHOOK_REPO`. A config push reloads `server.yaml`, re-reads the inventory and, for
nodes that run in config-repo mode, syncs their policies to the helpers; a state push only
pulls the state clone. GitHub-style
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
   `HL_CONFIG_REPO` / `HL_STATE_REPO` / `SSH_KNOWN_HOSTS_FILE` path. A `volume` with a
   64-hex name is anonymous: it is discarded with the container unless step 3 copies it.
2. Stop the server (`stop`, not `down -v`, so no volume is removed):

   ```bash
   docker compose stop hlctrl-mcp
   ```

3. **known_hosts.** A named volume or a bind mount on `/root/.ssh` is only re-mounted at
   `/home/hlctrl-mcp/.ssh` (step 7); the entrypoint chowns it. An anonymous volume is copied
   into a named one first (the compose example's `ssh`, which Docker names `<project>_ssh`):

   ```bash
   docker run --rm -v <anonymous id>:/old -v <project>_ssh:/v alpine:3.21 cp -a /old/. /v/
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

6. **Clones.** A clone at the default path lived in the old container's writable layer and
   is cloned again from `HL_CONFIG_URL` / `HL_STATE_URL` under
   `/home/hlctrl-mcp/.local/share/hlctrl/` on first start; nothing to do. A clone you mount
   under `/home/hlctrl-mcp/.local/share/hlctrl` is chowned by the entrypoint; one mounted
   anywhere else: `chown -R "$PUID:$PGID"` it on the host or in its volume. An
   `HL_CONFIG_REPO` / `HL_STATE_REPO` that names a path under `/root` must be changed: `/root`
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

## Stage 4: connect an agent

**AGENT** for the registration command, **HUMAN** for the token.

With the static token (Claude Code; the endpoint is `/mcp`, streamable HTTP):

```bash
claude mcp add --transport http controller https://hlctrl.example.org/mcp \
  --header "Authorization: Bearer $HOMELAB_MCP_TOKEN"
```

The server also accepts the token in an `X-Homelab-Token` header. Other MCP clients that
support streamable HTTP and custom headers work the same way. For OAuth instead, see
[`mcp-oauth-design.md`](mcp-oauth-design.md) section 3 (a pre-registered public PKCE client)
and [`TOOLS.md`](TOOLS.md) (OAuth).

First-session smoke test, in order:

1. `homelab_usage`: returns the service-layout, bind, secrets and file-editing rules. Agents
   read it before writing any compose file.
2. `homelab_status`: lists nodes and projects; each node `reachable`.
3. A new project is a directory that already exists on the node: the file tools resolve a
   service with no containers only by its directory, and `homelab_dataset_create` is not
   served on a `filesystem: directory` node. **HUMAN:** on `node1` run
   `install -d -m 0755 /srv/hello`. Then write its first `compose.yaml` with
   `homelab_file_write` and bring it up with
   `homelab_compose` (`up`; a `reason` is optional for you and recorded when given). Then `homelab_which hello`,
   `homelab_logs`, and take it down with `homelab_compose_remove` (`down`), which asks for
   your approval (a dialog in interactive Claude Code).

Gate: step 2 shows `node1` reachable, and step 3's project is running and then removed.

## Stage 5 (optional): agent-sandbox and grants

The `agent-sandbox` project runs agents in containers that hold no credentials. It reaches
this server through a sidecar proxy with a scoped **grant token** (`hlg_...`) on the
`/mcp/grant` route; the proxy also polls this server's `/mcp/grant/sandbox-agent/liveness`
endpoint and posts to `/mcp/grant/sandbox-agent/log`. Everything else in this runbook stands alone without it.

To enable grants on this server:

1. Set `HOMELAB_MCP_STATE_DIR` (Stage 3.3).
2. Configure OAuth (Stage 4). Minting grants uses `homelab_grant_create`, which any operator
   signed in with OAuth may call (it asks for your approval); no extra scope is configured,
   and the static bearer cannot mint grants.
3. Mint a grant limited to the ops and nodes the sandbox needs, then give the token to the
   sandbox's setup. Its own runbook, `docs/setup.md` in the agent-sandbox repository, covers
   the rest, including registering the `controller` MCP route in the box.

See [`TOOLS.md`](TOOLS.md) (Administration tools; Routes and principals) and
[`DESIGN.md`](DESIGN.md) sections 5.4 (agent principals) and 6.1 (administration).

## Limits and sharp edges

- **Gitea assumptions.** The live-reload webhook and the infra-issue tools speak Gitea. Cloning
  and pushing the two repos accept any git remote.
- **x86_64 Linux nodes only** for the helper. The Ansible role supports Ubuntu only; the NixOS
  module is `x86_64-linux` on `nixos-unstable`. Debian outside Ubuntu is untested.
- **No snapshot safety net on `filesystem: directory`.** File writes then return
  `snapshot: null` with a `no_snapshot_backend` warning. Snapshots, rollback, diff and sanoid
  tools need ZFS (btrfs has a subset).
- **The static token is not enough for grants** and is documented as transitional.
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
- **`policy.example.yaml`** is shaped by one deployment: its paths, project names and the
  `dredge:ttl` snapshot property (read by a separate tool, `fs-dredge`) are examples.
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
| Policy refused at load | `hlctrl-priv check-policy <file>`; off the node add `--no-owner-check --no-host-check` (skip the root-ownership check, and the `peer_uid`-in-passwd and roots-exist checks); no YAML anchors, duplicate keys or unknown keys |
| `peer_uid` mismatch | The `hlctrl` account's uid equals `peer_uid` |
| A compose or file operation is refused | Read the refusal's rule id, then `homelab_usage` / `hlctrl usage` |
| Server exits at start | The log names the variable: both `X` and `X_FILE` set, equal config and state tokens, equal clone paths, a non-loopback bind without auth, or an incomplete OAuth set |
| `/healthz` is `degraded` | The failing check in `checks` |
