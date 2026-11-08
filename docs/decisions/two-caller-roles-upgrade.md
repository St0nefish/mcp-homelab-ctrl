# Two caller roles: upgrade steps from 0.3.x

> **Point-in-time record.** The ordered steps that move a running deployment from the last
> release (0.3.32) to the first release that ships the two-caller rework
> (`docs/decisions/two-caller-roles.md`). The 0.4.0 security review (PR #339) was never
> released, so this release carries its work too; this record supersedes
> `security-review-upgrade-steps.md`, whose node-policy allowlists are retired. The living
> specs (`docs/setup.md`, `docs/TOOLS.md`, `docs/operation-safety-architecture.md`,
> `crates/hlctrl-core/docs/service-usage.md`) describe the resulting system. Apply the
> steps from a session that reaches the controller host, the nodes, the config repo and the
> forge; tick each box as it is done.
>
> Items marked **(unverified)** were not checked against the code or a live deployment
> when this was written.

## How the release behaves

- The owner creates the release by hand (`CLAUDE.md`, Workflow): tag `vX.Y.Z` equal to the
  workspace version of the verified master commit (`[workspace.package] version` in the root
  `Cargo.toml`; 0.4.0 when this was written).
- The release workflow promotes the tested image to `:vX.Y.Z` and `:latest`, publishes the
  crates and the signed `hlctrl-priv`, opens the NixOS bump PR when `NIX_CONFIG_REPO` is
  set, then pokes Watchtower, which recreates the `hlctrl-mcp` container **with its existing
  compose config** and the new image, and gates on `/healthz`.
- The new server, at startup, pulls the config clone, reconciles node policy (a
  `policy.sync` only where a node's policy digest differs from its file in the clone), then
  updates the helper on every node whose loaded policy has an `update:` section
  (`propagate.rs` `Propagator::update_helpers`), then reconciles each node it updated
  again, so a `policy.sync` the old helper was refused runs on the new one in the same
  startup. Nodes without an `update:` section, and nodes it fails on, stay as they are until
  `hlctrl privileges --update` or the next server start.
- **Helper protocol 5.** The new controller speaks helper protocol 5 (0.3.32 speaks 4).
  `PrivClient` compares per-op schema digests from `meta.hello` and refuses an op whose
  params differ, and a mutating op whose result differs. Between the server's redeploy and
  a node's helper update, most ops on that node are refused (43 of 0.3.32's 73 ops changed
  their params, every op that carries the caller's role among them, `docker.logs`
  included). Running containers are not affected. `meta.hello`, `helper.update`,
  `helper.update_status` and `policy.sync` are unchanged (params and result schemas
  identical in the two `proto-schema.json` snapshots, so their digests are equal), so the
  new server still updates an old helper, and syncs the policy of a helper it has not
  updated yet (not run against a live 0.3.32 helper). With `update:` on every node, a fleet of 0.3.32
  helpers is brought to the new version and its policy at the first startup with no
  per-node step (the test `an_old_helper_refused_the_sync_is_updated_then_synced` in
  `propagate/tests.rs` runs this against a fake helper whose `policy.sync` digest differs;
  not run against a live 0.3.32 helper).
- **The retired node-policy keys are refused, with no compatibility window.** The new
  helper fails to load a policy that sets `exec_into_privileged`, `bind`, `compose.grants`
  or `compose.networks` (`LoadError::RetiredKey`, naming where the content goes): it serves
  no op but `policy.sync` until the policy is fixed, and `policy.sync` refuses to install
  such a file. The 0.3.32 helper is the reverse: it enforces those keys for every caller,
  so without them it refuses the binds, networks and capability grants they admitted.
  The keys must be gone from every `nodes/<host>/policy.yaml` before the release; the order
  is section 1.5.
- **Two config files reject unknown keys on the old build.** A 0.3.32 helper refuses any
  node-policy key it does not know (`compose.pull_budget_secs` included), and a 0.3.32
  server refuses a `server.yaml` with `shared` or `approval` (it keeps its last good copy
  and reports `server_config` degraded). So nothing new goes into either file before the
  component that reads it runs the new version.
- **Nothing needs adding to node policy.** The compose rules are compiled into the helper
  and decided per caller: an operator session or the CLI (admin) is refused only the floor,
  and a grant (tenant) is held to its projects plus its grant's allowance and `server.yaml`
  `shared`. Node policy keeps only the node's own facts (`setup.md`, Stage 1).

## 1. Before the release

### 1.1 Forge and CI

- [ ] The repository variable `VM_HOST_KNOWN_HOSTS` holds the VM host's known_hosts lines
      (every connection to the VM host checks against it; unset, a job warns and trusts the
      keys presented). Compare its keys with the VM host's `/etc/ssh/ssh_host_*_key.pub`.
- [ ] Local VM runs need the VM host in `~/.ssh/known_hosts`, or `VM_HOST_KNOWN_HOSTS_FILE`
      in `integration/vm.conf.local`.
- [ ] The PR that ships this work is merged and its master merge commit has the `verified`
      commit status. Note its full sha for the release.

### 1.2 Back up the server state

- [ ] Back up the volume behind `HOMELAB_MCP_STATE_DIR` (grants, audit log, status
      reports). The new server migrates the SQLite database from schema 2 to 3 on open
      (`store.rs` `MIGRATIONS`: an index for the per-principal audit cap), and a server
      whose build knows an older schema aborts startup on it. Keep the backup until the new
      release is confirmed healthy; it is the only way back to 0.3.32.

### 1.3 Controller container, compatible with both images

The new image runs as the non-root user `hlctrl-mcp`; Watchtower reuses the current compose
config, so every change must already be in place and must work on the old (root) image.
Follow `setup.md` §3.5 with these adjustments, apply with the old image still running, then
`docker compose up -d` and check the old image still works:

- [ ] Copy the current `/root/.ssh` volume (often anonymous) into a named volume and mount
      that one volume at **both** `/root/.ssh` and `/home/hlctrl-mcp/.ssh`, so both images
      see the same key and `known_hosts`.
- [ ] Set `SSH_KNOWN_HOSTS_FILE=/home/hlctrl-mcp/.ssh/known_hosts` (valid under both
      mounts). Move any other variable that names a path under `/root` (`SSH_IDENTITY_FILE`,
      an `HL_*_REPO`) out of it: `/root` is unreadable to the new server.
- [ ] Set `PUID` / `PGID` to the host account that owns the compose project and its
      `secrets/` (the old image ignores them). `0` is refused, and so is a `PUID` another
      image user holds; a shared `PGID` such as 100 is fine. Remove any `user:` line.
- [ ] Every file under the project's `secrets/` (the SSH key included) is owned by
      `PUID:PGID`, mode 0400. The entrypoint never touches `/run/secrets`, and compose
      ignores `uid`/`gid`/`mode` on `file:` secrets. Root in the old image still reads them.
- [ ] With `*_OP_REF` startup secrets: the service-account token file follows the same rule;
      remove a root-owned `hlctrl-mcp-secrets` directory left in a persistent
      `HOMELAB_MCP_SECRET_DIR` (the new server refuses it: `must be a directory of this user
      with mode 0700`, `startup_secrets.rs`).
- [ ] A clone or `known_hosts` file mounted outside the image's own paths: chown it to
      `PUID:PGID`. Do not chown the state volume, the ssh volume or the default clones: the
      entrypoint does.
- [ ] Set `HLCTRL_MCP_SELF_PROJECT` and `HLCTRL_MCP_SELF_NODE` (if not already) and the new
      `HLCTRL_MCP_SELF_SERVICE` to the compose service the server runs as (0.3.32 does not
      read the last one). The new server refuses to start with the service set but not the
      pair. See 3.5 for what it changes.

### 1.4 Inventory (config repo)

- [ ] `ssh_host` and `ssh_user` in `inventory/nodes.yaml` are validated at load: non-empty,
      no leading `-`, no whitespace, control character, `@` or `/` (so no `://`), and no `:`
      in a user. Move any `user@host` into `ssh_user`. An invalid entry makes the new server
      refuse the inventory (`setup.md`, Stage 1).

### 1.5 Node policy: remove the retired keys, last before the release

The two helpers cannot share one policy: the new helper refuses the retired keys, and the
0.3.32 helper enforces them. Remove them while the old helpers run, as the last step before
the release, so the gap is only the release workflow's run plus the startup helper update.

- [ ] Add nothing else to any `nodes/<host>/policy.yaml`. In particular do not add
      `compose.pull_budget_secs` yet: the 0.3.32 helper rejects it.
- [ ] Draft, on a branch, where each node's retired-key content goes (section 3.4's table).
      None of it is needed for operator sessions or the CLI; it matters only for grants.
- [ ] Right before `tea releases create` (section 2), commit the removal of
      `exec_into_privileged`, `bind`, `compose.grants` and `compose.networks` from every
      `nodes/<host>/policy.yaml` and let the **old** server's webhook sync it to the old
      helpers. Confirm with `hlctrl privileges --status --all-nodes` (old CLI) that every
      node's policy digest moved. A node with a hand-installed static policy: edit
      `/etc/hlctrl/policy.yaml` on the node the same way.
- [ ] **The window.** From that sync until a node runs the new helper, its 0.3.32 helper
      refuses, for every caller (it has no roles), each compose operation whose services
      need a bind, network or capability grant the removed keys admitted. Running
      containers are not touched. Run no `up`, `pull`, `rebuild` or one-shot of such a
      project in the window. It closes per node when the new server's startup updates its
      helper (section 2); for an admin nothing more is needed, for a grant once 3.2 and 3.5
      are applied.
- [ ] A node that is not updated at the new server's startup (no `update:` section, or its
      update failed, or the canary path below): it stays in the window until its helper is
      updated by hand (1.6), so update it right after the release. Its policy still syncs
      from the new server (`policy.sync` is unchanged), so keep its policy one the 0.3.32
      helper accepts until then.
- [ ] Do not do it the other way round. Removing the keys after the helper update leaves
      every node's new helper refusing its policy, so every op on the node but
      `policy.sync` is refused until the removal is pushed.

### 1.6 The helper update

The new server updates every opted-in helper at startup, in parallel, and then syncs each
updated node's policy. This is the default and needs no per-node step:

- [ ] Every node policy has an `update:` section (with `update.public_key`), loaded by the
      node's helper. Confirm with `hlctrl privileges --status --all-nodes` (old CLI).
- [ ] NixOS nodes: `helper.update` starts `nixos-upgrade.service`, which picks up the new
      version only once the flake bump (the release's `nixbump` PR, or a hand bump) is
      merged; merge it before the redeploy, or the node's update times out and is retried
      at the next start or by `hlctrl privileges --update`. **(unverified)**

Optional canary (update one node first). It keeps the other nodes in the 1.5 window
longer, so update them soon after the canary checks pass:

- [ ] Remove the `update:` section from every node policy except the canary's, commit, and
      let the **old** server's webhook sync it (or restart the old server). Confirm with
      `hlctrl privileges --status --all-nodes` (old CLI) that only the canary is opted in.
- [ ] Know how each other node will be updated afterwards:
  - **Config-repo mode** (Ansible `hlctrl_priv_config_repo_url`, NixOS `configRepoUrl`):
    restore `update:` in the config repo and let the new server sync it (`policy.sync` to
    an old helper is unchanged, so it is served); then `hlctrl privileges --update --node
    <n>`. **(unverified** as a sequence**)**
  - **Ansible, binary only:** `packaging/ansible/update-binary.yml` (needs
    `hlctrl_priv_public_key` or the policy's `update.public_key`).
  - **NixOS:** the helper's `helper.update` starts `nixos-upgrade.service`, which picks up
    the new version only once the flake bump (the release's `nixbump` PR, or a hand bump)
    is merged. **(unverified)**
  - **Hand-installed** (static policy): copy the new binary over
    `/usr/local/libexec/hlctrl-priv` and install `packaging/systemd/hlctrl-priv.tmpfiles.conf`
    (`setup.md`, Stage 2.1 and *Limits*).
  Each node updated by one of these paths gets its policy synced by the next push that
  touches its directory, or the next server start.
- [ ] Update the helpers with the controller, not after it. Besides the protocol change
      above, the new controller sends `secret.scrub` the `container` a Loki line came
      from, which an older helper rejects: until a node's helper is updated every Loki
      read of that node is `scrub_unavailable`. The startup update (with `update:` on
      the node) closes the gap on its own; a node without `update:` stays there until
      `hlctrl privileges --update --node <n>`.

### 1.7 Grants and grant callers

- [ ] Every agent or devbox using a grant token sends a non-empty `reason` on every tool
      that declares one; a grant call without it is refused `reason_required` (`TOOLS.md`,
      Conventions). This did not change with the rework. Update prompts and configs now.
- [ ] List the grants (`homelab_grant_list`) and note:
  - each rule listing `docker.exec` or `compose.oneshot` whose agent must reach a
    privileged container: it needs `exec_privileged: true` (3.5);
  - each project a grant runs that uses something outside the project (external or other
    project's networks and volumes, host binds, devices, capabilities, host namespaces,
    off-node logging drivers, annotations, OOM settings, a socket proxy): the allowance it
    may need (3.4, 3.5).
  Nothing can be applied yet: the 0.3.32 server does not know the fields.

### 1.8 `server.yaml`: draft, do not commit

- [ ] Draft the `shared` and `approval` sections (3.2) on a branch of the config repo. The
      0.3.32 server rejects both keys.
- [ ] Write the draft in the release's shapes only: the release accepts no older form and
      refuses the whole file on one. `approval.gate.unavailable` is the map
      `{dynamic: allow|refuse, always: allow|refuse}` (a scalar `allow`/`refuse` is
      refused), every `approval.tools` key is a current tool name (a former name such as
      `homelab_dataset_inherit` is refused, the message naming the current one), and
      `approval.gate.default` is never `none`.
- [ ] **agent-sandbox `dbm` (D19): put its gate in the draft, or devbox grant minting is
      refused after the upgrade.** dbm calls `homelab_grant_create`, `_update`, `_revoke`,
      `_show`, `_schema` and `_validate` as an operator, declares no elicitation, and is
      approved upstream at devbox creation. The grant tools that change a grant are
      `always`, and `approval.gate.unavailable.always` defaults to `refuse`, so without a
      gate entry each such call answers `approval_unavailable` and no devbox gets its
      grant. Look up the `client_id` of dbm's client-credentials client in Authelia (1.9)
      and add it with `none`:

      ```yaml
      approval:
        gate:
          clients:
            <dbm client_id>: none
      ```

      If dbm authenticates with the static bearer instead, the entry is
      `approval.gate.static_token: none`; the static token reaches no administration tool,
      though, so the grant tools need the OAuth client. Commit it with the rest of the
      draft right after the redeploy (3.2); until that commit, devbox creation fails.
      The gate is `none`, never `approve_tool`: dbm is headless, and headless Claude Code
      denies the flagged `homelab_approve` call, which needs an interactive human. The
      key must equal the client id the server reads from dbm's token; confirm that
      before the release (the pre-release check in 1.9).
- [ ] Decide whether any op should still require a `reason` from an operator. The built-in
      `require_reason` defaults (`compose.up`/`down`, `secret.generate`/`copy`, sanoid,
      exec) are gone: an admin is required a reason only where `server.yaml` opts in. A
      `server.yaml` that relied on them must set them (`ops.<op>.require_reason: true`, a
      shape the 0.3.32 server also accepts, so this part may be committed now). Grants still
      always need a reason.

### 1.9 OAuth (Authelia)

- [ ] Optional, any time: give headless Claude Code (`claude -p`) its own OAuth client id
      if headless operator sessions use approval-gated tools. Headless sessions declare
      elicitation and cancel it, so under `auto` they can never approve, and
      `approve_tool` does not help them either: headless Claude Code denies the flagged
      `homelab_approve` call, which needs an interactive human. The id is mapped in
      `approval.gate.clients` (3.2; `setup.md`, Stage 1) to `none` when the client is
      trusted automation (admin-owned, approved upstream, as dbm is); a headless client
      that is not trusted has no gate that can ask (`link` is not served), so
      `approval.gate.unavailable` decides its approval-needing calls (`dynamic: allow`
      runs them unasked with an audit row `no_gate_available`; `always: refuse` refuses an
      `always` tool).
- [ ] The `hlctrl:grants` scope is no longer needed: every OAuth operator sees the grant
      tools, and the static token still cannot reach them. Dropping it from the client
      config is optional cleanup.
- [ ] No approval-page OIDC client is needed: the `link` gate is not built in this release.
- [ ] Note the `client_id` of agent-sandbox `dbm`'s client-credentials client, for its
      `none` gate (1.8).
- [ ] **Pre-release check, unverified: not yet done.** Confirm that the access token
      Authelia issues to dbm's client for the client-credentials grant carries a `client_id`
      (or `azp`) claim equal to the key written under `approval.gate.clients` (1.8).
      - **Which claim the server reads.** The server takes the client id from the verified
      access token's claims: `client_id` (RFC 9068 section 2.2) first, else `azp`, the
      first of the two that is a non-empty string (`oauth-resource-server` 0.4.0,
      `token.rs` `client_id_of`, used for `AuthorizedToken::client_id` and for
      `allowed_client_ids`). `hlctrl-mcp` copies it into `Principal::Operator.client_id`
      (`principal.rs` `operator_principal`), and `approval::gate::select` looks it up in
      `approval.gate.clients` by exact string. If both claims are present, `client_id`
      wins. If neither is, the session has no client id, no `clients` entry can match, and
      dbm falls to `approval.gate.default` / `auto` (no usable gate, so its `always` grant
      tools answer `approval_unavailable`).
      - **How to check.** Request a token with the client-credentials grant, using dbm's
      client id and secret and the scopes and audience dbm requests. Hand the secret to
      curl on stdin, not in argv, and keep the token out of logs:

        ```sh
        TOKEN=$(curl -sS --config - https://<authelia>/api/oidc/token \
            -d grant_type=client_credentials -d 'scope=<dbm scopes>' \
            -d 'audience=<MCP resource URL>' <<EOF | jq -r .access_token
        user = "<dbm client_id>:$(cat <dbm secret file>)"
        EOF
        )
        ```

        (`user =` is HTTP basic client authentication; use the client's configured token
        endpoint auth method if it is `client_secret_post`.) Then decode the payload
        locally. A JWT's payload is base64url without padding, so translate the alphabet
        and pad it back to a multiple of four before `base64 -d`:

        ```sh
        p=$(cut -d. -f2 <<<"$TOKEN" | tr '_-' '/+')
        case $(( ${#p} % 4 )) in 2) p="$p==" ;; 3) p="$p=" ;; esac
        base64 -d <<<"$p" | jq '{client_id, azp, sub, aud, scope, iss, exp}'
        ```

        (`cut -d. -f2 <<<"$TOKEN" | tr '_-' '/+' | base64 -d 2>/dev/null | jq .` works too
        when `jq` still parses the output; a missing pad shows up as a truncated tail.) Do
        not paste the token into a web decoder: it is a bearer credential. `unset TOKEN`
        afterwards. Compare `client_id` (else `azp`) with the gate key, character for
        character; if they differ, write the value the token carries as the key.
      - **An opaque token.** The server accepts JWT access tokens only
        (`oauth-resource-server` has no RFC 7662 introspection), so if Authelia issued an
        opaque token to this client (`cut -d. -f2` yields nothing decodable), the server
        rejects dbm outright (a 401, not a gate mismatch). The fix is on the Authelia
        side: configure the client to issue JWT access tokens
        (`access_token_signed_response_alg`). Authelia's introspection endpoint
        (`/api/oidc/introspection`) shows an opaque token's `client_id` as a diagnostic
        only; it does not make the token acceptable. Interactive operator tokens are
        already accepted as JWTs; whether dbm's client-credentials token is one is the
        unverified part.

## 2. The release

- [ ] The owner runs
      `tea releases create --repo stonefish/homelab-ctrl --tag vX.Y.Z --target <full verified sha> --title vX.Y.Z`.
- [ ] Watch the release workflow to the end (check, notes, image, crate, binaries, nixbump,
      deploy, roll). `deploy` must see `/healthz` report the new version and tree.
- [ ] The new server's startup report (`/healthz`, the logs' `startup helper update done`)
      shows a `helper_update` step per node: `ok` for every opted-in node (or only the
      canary), `skipped` with "no update section" for the others. Each node updated `ok`
      then has one `policy_sync` step, `ok` (synced after the update) or `skipped` (already
      in sync). A node that was not updated is synced on its old helper; a `policy_sync`
      failed with `validation_failed` (reason `policy`) means a retired key is still in that
      node's policy (1.5).

## 3. After the release

### 3.1 Controller

- [ ] `docker compose exec hlctrl-mcp grep -E '^(Uid|Gid):' /proc/1/status` shows
      `PUID`/`PGID` in every column.
- [ ] `/healthz` `status` is `ok` (a `degraded` `server_config` means `server.yaml` did not
      load).
- [ ] `docker compose logs hlctrl-mcp`: the entrypoint's `chown -R` lines, `state database
      opened`, no `refusing to start`, `Permission denied`, `UNPROTECTED PRIVATE KEY FILE` or
      `bad permissions`, no `SSH_KNOWN_HOSTS_FILE` warning, and one `warn` per grant rule
      that lists exec without `exec_privileged` (3.5).
- [ ] `wc -l` of `known_hosts` in the ssh volume is unchanged (a longer file means a node
      was pinned again rather than matched).
- [ ] One read tool per updated node (`homelab_status`, `homelab_which`) and the grant list
      work.
- [ ] Drop the `/root/.ssh` mount from the compose file.
- [ ] Install the new `hlctrl` CLI on every workstation that runs it: a 0.3.x CLI is
      refused by updated helpers as the new server is by old ones.
- [ ] Known changes: changelog commits are authored as `hlctrl-mcp` instead of `root`
      **(unverified)**; `docker exec` into the container runs as root unless `--user` is
      given.

### 3.2 `server.yaml`

Commit right after the redeploy is healthy. Until then a grant whose services join a shared
network is refused it; operator sessions are unaffected.

- [ ] `shared`: what every grant may use outside its projects with no spec naming it, per
      node or for all nodes. The proxy and internet networks every service joins go here:

      ```yaml
      shared:
        nodes:
          <node>: {networks: [net-traefik, net-internet]}
      ```

      It takes a grant rule's allowance fields; an elevated item (`privileged`,
      `host_network`, host namespaces, `security_opt`, `socket_proxy: write`,
      `secret_mounts`, `image`, a root-equivalent capability) refuses the whole file. A node
      name not in the inventory is logged at `warn`.
- [ ] `approval`: how an operator session's calls are approved. An absent section gives the
      defaults; write it out only to change one:

      ```yaml
      approval:
        gate:
          default: auto              # auto | elicitation | approve_tool | link (never none)
          honours_flag: [claude-code]
          clients:                   # OAuth client_id -> elicitation | approve_tool | link | none
            <dbm client_id>: none    # agent-sandbox dbm (1.8, D19)
          # static_token: none       # the static bearer's gate; it reaches no grant tool, so not dbm's
          pending_ttl: 5m
          link_ttl: 10m
          unavailable:               # a map; a scalar refuses the file
            dynamic: allow           # allow | refuse
            always: refuse           # allow | refuse
          elicitation_max_lines: 3   # lines the elicitation dialog shows (D20)
        tools: {}                    # tool -> always | dynamic | never
        triggers: {new_network: unshared, new_bind: outside_project, elevated: ask,
                   write_outside_roots: ask, exec_privileged: ask, self_target: ask,
                   root_itself: ask, secret_delete: ask, dataset_props: ask, other: ask}
      ```

  - `unavailable.dynamic: allow` runs a call a trigger made ask, in a session where no
    gate can ask (a client with no elicitation outside `honours_flag`, or the static token
    on the `link` gate), with an audit row `no_gate_available` and an `approval_warning`
    in the result; `unavailable.always: refuse` refuses an `always` tool's call there.
    Set `dynamic: refuse` if such a client must never run an admin call unasked.
  - `none` (dbm's entry) asks nothing in that client's sessions; each call that would
    have asked writes an audit row `approved_upstream` naming the client.
  - `link` is not served in this release: a session on it has no gate.
  - A `tools` key naming no tool or a former tool, a scalar `unavailable`,
    `default: none`, or `link_ttl` under `pending_ttl`, refuses the file.
- [ ] dbm's `none` entry (1.8). Check: a devbox creation mints its grant, and
      `homelab_audit_list` shows an `approved_upstream (client_id <id>)` row for it.
- [ ] The headless client id, if made (1.9): `approval.gate.clients: {<id>: none}` for
      trusted automation such as dbm (`approve_tool` would not work for it: headless Claude
      Code denies the flagged call). A headless client that is not trusted gets no entry
      and is decided by `unavailable`.
- [ ] The pre-release token check of 1.9: the key written for dbm equals the `client_id`
      (else `azp`) claim of its client-credentials token. **Unverified: not yet done.**
- [ ] The `require_reason` entries decided in 1.8.
- [ ] Check: `/healthz` stays `ok`, and the server log shows the reload with no parse error.

### 3.3 Canary node

- [ ] `hlctrl privileges --status --node <canary>` shows the new version, and
      `hlctrl privileges --check --node <canary>` lists no refused op.
- [ ] `hlctrl-priv check-policy /etc/hlctrl/policy.yaml` on the node prints `policy ok`.
      A `policy refused` naming a retired key means 1.5 missed this node: remove the key in
      the config repo and let it sync.
- [ ] Baseline directory: `stat -c '%U %a' /var/lib/hlctrl-priv/baseline` is `root 700`.
      The Ansible role and the NixOS module install it through
      `packaging/systemd/hlctrl-priv.tmpfiles.conf`; `helper.update` replaces only the
      binary, so on other installs run the tmpfiles step of `setup.md` §2.1 with the new
      file. Without it the first baseline write creates it at 0700 (`baseline/store.rs`), so
      it is recommended, not required.
- [ ] Optional: `compose.pull_budget_secs` (default 900, 1 to 7200) for a node that pulls
      large pinned images. In this release only a tenant's runs pull: a vetted socket proxy
      and an elevated service the baseline keeps run pinned to the registry digest; an admin
      run pins and pulls nothing.
- [ ] For a project grants will run, on a node using Docker's containerd image store,
      `docker pull` of a pinned image prints a `Digest:` line, and a tenant `restart` of an
      unchanged service is not refused `stale_container` (the config-hash label must match
      `docker compose config --hash` on this compose version). **(unverified** on the live
      nodes**)**
- [ ] Run the per-role checks of 3.7 on this node.

### 3.4 Remaining nodes, and where the retired keys' content goes

- [ ] Without a canary, every opted-in node was updated at startup: confirm with
      `hlctrl privileges --status --all-nodes` and repeat 3.3 on each.
- [ ] With a canary only: update each remaining node by the path chosen in 1.6, confirm
      with `hlctrl privileges --status --all-nodes`, repeat 3.3 on each, and restore the
      `update:` sections removed in 1.6 (from now on `policy.sync` succeeds).
- [ ] Move the retired keys' content where a grant needs it. An admin needs none of it.

      | Retired node-policy key | Goes to |
      |---|---|
      | `exec_into_privileged` | grant rule `exec_privileged: true` (admin: asks, trigger `exec_privileged`) |
      | `bind.allow`, `bind.profiles`, `bind.global_profiles`, `bind.grants` | grant `compose.binds` (`{source, mode}`), `devices`, `bind_classes`, `secret_mounts`; or `server.yaml` `shared` for a non-elevated item every grant on the node needs |
      | `bind.classes` | grant `compose.bind_classes` (`gpu`, `host_metrics`, `host_logs`, `docker_state`) |
      | `bind.write_proxies` | grant `compose.socket_proxy: write` |
      | `compose.grants."<project>/<service>"` | the `compose` allowance of the grant rule covering that project, with `services: [<service>]`: `privileged`, `cap_add`, `host_network`, `host_pid`/`ipc`/`uts`/`cgroup`/`userns` -> `host_namespaces`, `unconfined` -> `security_opt` (the entries), `device_cgroup_rules` -> the rules, `gpu`, `devices`, `group_add`, `volumes` -> `{name, mode}`, `networks`, `annotations`, `logging` -> `log_drivers` (the drivers), `oom`, `image` |
      | `compose.networks` | `server.yaml` `shared.nodes.<node>.networks`, or a grant's `networks` |

      Many of these need no allowance at all: an item an admin `up` recorded in the
      project's baseline stays usable by the tenant (3.6). Add an allowance for what a
      tenant must add new, or for an elevated item on a service whose definition the tenant
      edits.

### 3.5 Grants

- [ ] `exec_privileged: true` on each rule noted in 1.7 (`homelab_grant_update` with
      `patch.add_rules` naming the same target ORs it in). Without it a grant's
      `homelab_docker_exec` and `homelab_compose_run` no longer reach a privileged
      container (`exec_into_privileged`, default true in 0.3.32, is ignored). The startup
      `warn` lines list the candidates.
- [ ] The `compose` allowances from 3.4, by `homelab_grant_update` (preview with
      `homelab_grant_validate`). A compose bind at or above a `projects: true` root needs
      `secret_mounts` (`secret_mounts_required`).
- [ ] Two allow rules of one grant that can apply to the same service of one project (same
      node, overlapping targets, overlapping `services`; any two container rules on one
      node) and name different compose `image`s are refused when the spec is created,
      replaced or patched (`allowance_image_conflict`, `index` the later rule; the message
      names the earlier). A stored grant that already has such a pair still loads and fails
      closed at run time: the earlier rule's allowance and pin hold, and the later rule adds
      nothing to that entry. A patch that adds a second image to an existing rule's
      allowance is `patch_allowance_image_conflict`. Check the grants listed in 1.7 for such
      pairs before updating them.
- [ ] Re-read `homelab_usage` in each grant's agent: the refusal rules and hints are now
      written per role, and a tenant refusal names the allowance field that would admit the
      item.

### 3.6 Baselines

The helper keeps each project's baseline in `/var/lib/hlctrl-priv/baseline` on the node. A
project with no record is seeded from its running containers at a tenant's first run, and
the seed admits only non-elevated items; an elevated item (`privileged`, a root-equivalent
capability, a host namespace, a device, the docker socket, a bind of a host system
directory, ...; `service-usage.md`, *The baseline*) reaches a baseline only through an admin
run or an approved change.

- [ ] For each project with privileged or elevated services that a grant will run, run one
      admin `up` before the grant relies on it: `hlctrl compose up <service>` asks nothing,
      while an operator session's `homelab_compose up` asks once for the elevated and other
      new items. An `up` of an unchanged project recreates nothing.
- [ ] Check each with `homelab_compose_baseline {service}` (`hlctrl compose-baseline
      <service>`): a recorded record, the elevated items marked.

### 3.7 Verify per role

Admin (an interactive Claude Code operator session, which gets elicitation):

- [ ] An env-var-only edit of a compose file (`homelab_file_edit`) and the following
      `homelab_compose up` run with no prompt.
- [ ] Adding an external network not in `shared` to a test project asks once (one dialog
      listing the network); after approving, the next `up` asks nothing (the response's
      `baseline` reports it added). Revert the test change.
- [ ] A lifecycle verb on the server's own service is refused with a pointer to
      `hlctrl compose`; a file write in the server's project asks (`self_target`).

Tenant (a grant token):

- [ ] Adding a bind outside the project (or a network neither the grant nor `shared` names)
      to a granted project is refused `bind_denied` with the violation's `item` and a hint
      naming the allowance field (`binds`, `networks`); nothing is asked.
- [ ] `homelab_compose_baseline` on the granted project returns the records of 3.6, and on
      another project is refused before the helper is asked.
- [ ] A grant call without `reason` is refused `reason_required`.

Both:

- [ ] `homelab_logs` works on every updated node (the controller refuses `docker.logs`
      against an old helper, and a Loki read needs the node's `secret.scrub`, which an old
      helper does not serve: `scrub_unavailable`).
- [ ] Log scrubbing (`TOOLS.md` `homelab_logs`, *Secret scrub*): on a container that logs
      a value from its project's `secrets/`, a `source=docker` read and a `source=loki`
      read each show `<redacted>` in its place and a non-zero `redactions`. An operator's
      host-journal read (`unit`, Loki) answers, scrubbed with the node-wide set; a grant's
      host-journal read is refused `scrub_unavailable` (`cause` `denied`, rule
      `tenant_scope`). With the node's helper stopped, a Loki read of that node returns no
      line (`scrub_unavailable`, `cause` `unreachable`).
- [ ] Other output scrubbing: one `homelab_docker_exec` that prints a known secret shows it
      replaced (`redactions`); `homelab_file_read` of a file that holds one shows it
      replaced, and an edit based on that read is refused `denied` rule `scrubbed_file`.
- [ ] CI's next PR run passes the `vm` job with the pinned host key.

### 3.8 Behaviour changes to know (no action)

- CLI: `hlctrl policy audit` is gone (no node `bind:` section is left to draft). The
  confirmations of file-remove, dir-remove, dataset-set/inherit, docker-image-prune, the
  secret writes, sanoid set/remove, docker-exec, compose-run and `privileges --update` are
  gone (`--yes` accepted and ignored); dataset-destroy, dataset-rollback and
  snapshot-destroy keep their typed confirmation. An invalid `--include`/`--exclude` glob
  fails.
- Admin: compose content outside the project is admitted and asks only for what is new
  (3.2's triggers); only the floor refuses (`invalid_path`, `secrets_interpolation`, a
  broken `network_mode: service:` chain, the path floor, `helper_integrity`). The file
  tools take an absolute path on a node (`--path /… --node` on the CLI), and a change
  outside the roots asks.
- Tenant: the 0.4.0 compose refusals (`unjudged_key`, `floor:foreign_secret`,
  `writable_contains_mount`, `stale_container` on start/restart, non-registry
  `build.cache_from`/`cache_to`, socket-proxy pinning and `image_pull_failed`) now apply to
  grants only, and the baseline and allowance admit what they name.
- Secrets: a file is secret by content when it holds a PEM private-key block
  (`secret_content`), and by name for `*.key`, `*.ppk`, `*.jks`, `*.keystore`, `*.p12`,
  `*.pfx`, `id_*` (not `id_*.pub`), `.htpasswd`, `acme.json`; certificates and public keys
  read. New tools: `homelab_secret_delete`, `homelab_secret_check`, `homelab_secret_wire`;
  `homelab_secret_list` reports kinds and lengths. `homelab_docker_exec` and
  `homelab_compose_run` refuse a project whose `secrets/` holds more than 4 MiB of values to
  scrub.
- Scrubbing: no tool output carries a known secret value, for any role. `homelab_logs`
  (container logs from Docker and from Loki, and host journals from Loki), the compose run
  and build streams, the `compose.config` report and compose errors,
  `homelab_inspect`, exec and one-shot output, and `homelab_file_read` replace each value
  by `<redacted>` and report `redactions`. The match is exact, so a re-encoded value is
  not caught. A Loki read is scrubbed on its node (`secret.scrub`) and returns no line
  when that fails (`scrub_unavailable`, also for a node that is down). A scrubbed
  `homelab_file_read` is no base for a write (`scrubbed_file`; use
  `homelab_secret_wire`).
- Grants lose host-journal reads: a grant's `homelab_logs` with `unit` (`logs.host_read`)
  needs the node-wide secret set, which a tenant is refused, so it is now
  `scrub_unavailable`. Operator sessions and the CLI still read host journals.
- Compose interpolation from the project's own `secrets/` is no longer refused
  (`secrets_interpolation` now fires only for another directory's `secrets/`); the values
  are scrubbed from everything the run returns.
- Approval with no usable gate: `approval.gate.unavailable` defaults to `dynamic: allow`,
  `always: refuse`. A session whose gate is `link` (Claude Desktop and claude.ai
  connectors: no form elicitation, not in `honours_flag`), which this release cannot
  serve, therefore gets `approval_unavailable` for every
  `always` tool (the secret writes, dataset destroy and rollback, `homelab_grant_create`,
  `homelab_helper_update`, ...) instead of running it unasked; a call that asks only for
  a dynamic reason still runs, with `approval_warning`. Run those tools from interactive
  Claude Code or the CLI, or set `approval.gate.unavailable.always: allow` in
  `server.yaml` to accept them unasked.
- Approval of a whole-project admin `up`: the summary lists new items elevated first and
  counts the ones past its size limit in "… and N more"; an elevated item is never among
  them (the call is refused `too_many_items` instead). The helper's admin run records
  every item of what it deploys, so those "N more" items, all non-elevated, join the
  baseline unseen (`TOOLS.md`, *Approval*, *Summary*). A file write records only what the
  summary showed.
- Approval summaries: in an interactive Claude Code session each ask chooses between
  elicitation (when the whole summary fits the dialog: at most
  `approval.gate.elicitation_max_lines` lines, none wider than 76 columns) and
  `homelab_approve` (D20); a `homelab_approve` whose summary differs is answered
  `approval_mismatch` with the stored text and the call stays held for two such
  answers. The summary of a `homelab_file_write` lists an owner, group or mode change
  passed with the write as a `chown <owner>:<group>` / `chmod <mode>` line in its detail.
- New: `homelab_approve` (in `approve_tool` sessions), `homelab_compose_baseline`.
- Server: `HOMELAB_MCP_AUDIT_MAX_ROWS` caps rows per principal; `HOMELAB_MCP_ALLOWED_HOSTS`
  optionally restricts the `Host` header; MCP request bodies over 16 MiB are answered 413.
- CI runner isolation (the runners hand the host's Docker socket to every job) is tracked
  in infra issue `infra-tracker#284`, not here.

## 4. Rollback limits

- **The server and the helpers roll back together.** A 0.3.32 server and a protocol 5
  helper refuse each other's ops, as the new server and an old helper do.
- **The state database** is at schema 3 once the new server opened it; 0.3.32 aborts on
  it. Restore the 1.2 backup (grants and audit rows made since are lost).
- **A helper downgrade** is refused by `helper.update` (`validation_failed`, `downgrade`).
  Reinstall 0.3.32 by hand (the update leaves the previous binary beside the installed one
  as `.prev`, `packaging/policy.example.yaml`), by the Ansible role, or by the NixOS flake.
- **Node policy** needs the retired keys back for a 0.3.32 helper to admit what they
  admitted, and must not hold `compose.pull_budget_secs`. Restore them only after the node's
  helper is back on 0.3.32: the new helper refuses a policy that sets them (1.5).
- **`server.yaml`** must lose `shared` and `approval` for a 0.3.32 server, or it runs on
  its last good copy, degraded.
- **The controller container**: restore the previous image tag; the 1.3 changes work on
  both images, so only the dropped `/root/.ssh` mount (3.1) comes back. Root reads the
  `PUID`-owned files, so nothing is chowned back.
- **Baseline records** on the nodes are ignored by a 0.3.32 helper and harmless.
