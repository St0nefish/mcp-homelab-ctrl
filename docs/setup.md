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
features that are off until configured: 1Password (`homelab_secret_set` only), the infra-issue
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

All bind, capability, snapshot and update options are documented in
[`../packaging/policy.example.yaml`](../packaging/policy.example.yaml). Start minimal and widen
a node's policy only when a refusal tells you to.

Optional `server.yaml`: absent, built-in defaults apply. It only sets `require_reason` per op
or project and the Loki URL; unknown keys are parse errors ([`TOOLS.md`](TOOLS.md),
Configuration).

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
fresh host; the same steps run in the project's VM suite.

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

Gate: `docker image inspect hlctrl-mcp:local` exits 0. The image is exercised in Stage 3.3.

### 3.2 Secrets and files (HUMAN)

Put each on the host, mode 0400, outside git, and mount them as Docker secrets or files. Every
secret setting also has a `_FILE` form (preferred under compose); setting both forms of one
variable stops the server.

| What | Setting | Notes |
|---|---|---|
| Operator bearer token | `HOMELAB_MCP_TOKEN(_FILE)` | `openssl rand -hex 32`. Full operator access. It carries no OAuth scope, so it cannot use the grant-admin tools. |
| Config repo read token | `HL_CONFIG_TOKEN(_FILE)` | Read-only. |
| State repo write token | `HL_STATE_TOKEN(_FILE)` | Read-write on the state repo only. Different from the config token. |
| SSH private key | `SSH_IDENTITY_FILE` | The key whose public half is on every node. |
| `known_hosts` | `SSH_KNOWN_HOSTS_FILE` | Persist it: without it, every image update re-trusts every node on first contact. `SSH_STRICT_HOST_CHECKING` defaults to accept-new. |

**Optional: keep these in 1Password instead.** Mount only a 1Password service-account token
(`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN_FILE`, `read_items` on a vault that holds nothing else the
server should not read) and give `HL_CONFIG_TOKEN_OP_REF`, `HL_STATE_TOKEN_OP_REF`,
`HL_CONFIG_WEBHOOK_SECRET_OP_REF`, `HL_STATE_WEBHOOK_SECRET_OP_REF` and `SSH_IDENTITY_OP_REF` as
`op://vault/item/field` references in place of the files above; the server fetches them once at
startup ([`TOOLS.md`](TOOLS.md), Startup secrets from 1Password). Rotating a secret is then a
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
      HOMELAB_MCP_TOKEN_FILE: /run/secrets/mcp_token
      HL_CONFIG_URL: https://git.example.org/acme/homelab-ctrl-config.git
      HL_CONFIG_TOKEN_FILE: /run/secrets/config_token
      HL_STATE_URL: https://git.example.org/acme/homelab-state.git
      HL_STATE_TOKEN_FILE: /run/secrets/state_token
      HL_SSH_USER: hlctrl
      SSH_IDENTITY_FILE: /run/secrets/hlctrl_key
      SSH_KNOWN_HOSTS_FILE: /root/.ssh/known_hosts
      HOMELAB_MCP_STATE_DIR: /var/lib/hlctrl-mcp
    secrets: [mcp_token, config_token, state_token, hlctrl_key]
    volumes:
      - ssh:/root/.ssh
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
- `HOMELAB_MCP_STATE_DIR` enables grants, the audit log and the `/mcp/grant` route; leave it
  unset if you do not need them.
- Set `HLCTRL_MCP_SELF_PROJECT` and `HLCTRL_MCP_SELF_NODE` together (or neither) to protect the
  server's own compose project from being stopped through its own tools.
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
   `homelab_compose` (`up`; it requires a `reason` by default). Then `homelab_which hello`,
   `homelab_logs`, and take it down with `homelab_compose_remove` (`down`), which needs the
   client's approval.

Gate: step 2 shows `node1` reachable, and step 3's project is running and then removed.

## Stage 5 (optional): agent-sandbox and grants

The `agent-sandbox` project runs agents in containers that hold no credentials. It reaches
this server through a sidecar proxy with a scoped **grant token** (`hlg_...`) on the
`/mcp/grant` route; the proxy also polls this server's `/mcp/grant/sandbox-agent/liveness`
endpoint and posts to `/mcp/grant/sandbox-agent/log`. Everything else in this runbook stands alone without it.

To enable grants on this server:

1. Set `HOMELAB_MCP_STATE_DIR` (Stage 3.3).
2. Configure OAuth (Stage 4). Minting grants uses `homelab_grant_create`, which needs a token
   with the `hlctrl:grants` scope; the static bearer cannot mint grants.
3. Mint a grant limited to the ops and nodes the sandbox needs, then give the token to the
   sandbox's setup. Its own runbook, `docs/setup.md` in the agent-sandbox repository, covers
   the rest, including registering the `controller` MCP route in the box.

See [`TOOLS.md`](TOOLS.md) (Administration tools; Routes and principals) and
[`DESIGN.md`](DESIGN.md) sections 5.4 (agent principals) and 6.1 (`hlctrl:grants`).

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
  `ipc: none`), point `HOMELAB_MCP_SECRET_DIR` at a tmpfs mount. `op` needs a writable `HOME`
  (the image's `/root` is).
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
