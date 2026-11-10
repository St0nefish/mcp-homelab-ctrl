# Two caller roles: upgrade steps from the previous release

> **Point-in-time record.** The ordered steps that move a running deployment from the last
> release (the "previous release" below) to the first release that ships the two-caller
> rework (`docs/decisions/two-caller-roles.md`). The security review (PR #339) was never
> released, so this release carries its work too; this record supersedes
> `security-review-upgrade-steps.md`, whose node-policy allowlists are retired. The living
> specs (`docs/setup.md`, `docs/TOOLS.md`, `docs/operation-safety-architecture.md`,
> `crates/hlctrl-core/docs/service-usage.md`) describe the resulting system. Apply the
> steps from a session that reaches the controller host, the nodes, the config and state
> repos and the forge; tick each box as it is done. The release also merges the config repo
> (`homelab-ctrl-config`) into `homelab-state` (1.10, 3.9): before 1.10, "the config repo"
> is `homelab-ctrl-config`; from 1.10 on, configuration lives in `homelab-state`.
>
> Items marked **(unverified)** were not checked against the code or a live deployment.
>
> Image pinning was removed before the release, per the owner's image policy (`CLAUDE.md`,
> "Image Tags: The Owner's Policy"): no allowance `image`, no pull-and-pin of a socket proxy
> or an elevated baseline service, no vetted proxy by image, no `compose.pull_budget_secs`,
> no `standards.socket_proxy_images` or `standards:socket_mount`. The steps below are
> written for that release.

## How the release behaves

- The owner creates the release by hand (`CLAUDE.md`, Workflow): tag `vX.Y.Z` equal to the
  workspace version of the verified master commit (`[workspace.package] version` in the root
  `Cargo.toml`).
- The release workflow promotes the tested image to `:vX.Y.Z` and `:latest`, publishes the
  crates and the signed `hlctrl-priv`, opens the NixOS bump PR when `NIX_CONFIG_REPO` is
  set, then pokes Watchtower, which recreates the `hlctrl-mcp` container **with its existing
  compose config** and the new image, and gates on `/healthz`.
- The new server, at startup, pulls its one clone, `homelab-state`, which holds the
  configuration from 1.10 on, reconciles node policy (a
  `policy.sync` only where a node's policy digest differs from its file in the clone), then
  updates the helper on every node whose loaded policy has an `update:` section
  (`propagate.rs` `Propagator::update_helpers`), then reconciles each node it updated
  again, so a `policy.sync` the old helper was refused runs on the new one in the same
  startup. Nodes without an `update:` section, and nodes it fails on, stay as they are until
  `hlctrl privileges --update` or the next server start.
- **The helper protocol changed.** The new controller speaks the current helper protocol,
  which the previous release's helper does not (the protocol advanced several times over
  the unreleased work this release carries: the image-pin removal took fields off the wire,
  the baseline ceiling removed the `tenant_narrow` origin and added the
  `compose.baseline_set` and `compose.baseline_remove` ops, and the removal of the allowance
  `socket_proxy` field took that field off the role).
  `PrivClient` compares per-op schema digests from `meta.hello` and refuses an op whose
  params differ, and a mutating op whose result differs. Between the server's redeploy and
  a node's helper update, most ops on that node are refused (a large share of the previous
  release's ops changed their params, every op that carries the caller's role among them,
  `docker.logs` included). Running containers are not affected. `meta.hello`,
  `helper.update`, `helper.update_status` and `policy.sync` are unchanged (params and result
  schemas identical in the previous release's `proto-schema.json` and the current one, so
  their digests are equal), so the new server still updates an old helper, and syncs the
  policy of a helper it has not updated yet (not run against a live previous-release
  helper). With `update:` on every node, a fleet of previous-release helpers is brought to
  the new version and its policy at the first startup with no per-node step (the test
  `an_old_helper_refused_the_sync_is_updated_then_synced` in `propagate/tests.rs` runs this
  against a fake helper whose `policy.sync` digest differs; not run against a live
  previous-release helper).
- **The retired node-policy keys are refused, with no compatibility window.** The new
  helper fails to load a policy that sets `exec_into_privileged`, `bind`, `compose.grants`
  or `compose.networks` (`LoadError::RetiredKey`, naming where the content goes): it serves
  no op but `policy.sync` until the policy is fixed, and `policy.sync` refuses to install
  such a file. The previous-release helper is the reverse: it enforces those keys for every caller,
  so without them it refuses the binds, networks and capability grants they admitted.
  The keys must be gone from every `nodes/<host>/policy.yaml` before the release; the order
  is section 1.5.
- **Two config files reject unknown keys on the old build.** A previous-release helper refuses any
  node-policy key it does not know, and a previous-release
  server refuses a `server.yaml` with `shared` or `approval` (it keeps its last good copy
  and reports `server_config` degraded). So nothing new goes into either file before the
  component that reads it runs the new version.
- **No allowlist goes into node policy.** The compose rules are compiled into the helper
  and decided per caller: an operator session or the CLI (admin) is refused only the floor,
  and a grant (tenant) is held to its projects plus its grant's allowance and `server.yaml`
  `shared`. Node policy keeps only the node's own facts (`setup.md`, Stage 1). One of those
  facts matters more now: the **data locations** containers bind (media, documents, model
  stores) are declared as roots with `projects: false`. The elevated set
  (`baseline::item::elevated`) counts a bind of any source outside every policy root as
  elevated, and its `HostRoots` (`ops::compose::host_roots`) holds every root, `projects`
  or not; so a bind inside a data root is an ordinary item, and a bind of an undeclared
  data location is elevated (asks the admin, is never seeded for a tenant, and is pinned to
  the service's definition). The `bind.allow` paths a node had are exactly such locations
  (3.4, Appendix A).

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
      reports). The new server migrates the SQLite database on open to the current schema
      (`store.rs` `MIGRATIONS`), and a server whose build predates that schema aborts startup
      on it. Keep the backup until the new release is confirmed healthy; it is the only way
      back to the previous release.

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
      `HLCTRL_MCP_SELF_SERVICE` to the compose service the server runs as (the previous release does not
      read the last one). The new server refuses to start with the service set but not the
      pair. See 3.5 for what it changes.

### 1.4 Inventory (config repo)

- [ ] `ssh_host` and `ssh_user` in `inventory/nodes.yaml` are validated at load: non-empty,
      no leading `-`, no whitespace, control character, `@` or `/` (so no `://`), and no `:`
      in a user. Move any `user@host` into `ssh_user`. An invalid entry makes the new server
      refuse the inventory (`setup.md`, Stage 1).

### 1.5 Node policy: remove the retired keys, last before the release

The two helpers cannot share one policy: the new helper refuses the retired keys, and the
previous-release helper enforces them. Remove them while the old helpers run, as the last step before
the release, so the gap is only the release workflow's run plus the startup helper update.

- [ ] Add no key but the data roots below to any `nodes/<host>/policy.yaml`. Never add
      `compose.pull_budget_secs`: no helper knows it (the previous-release helper rejects it as
      unknown, the new one as removed). A node policy that a test deployment of the unreleased work gave it
      drops it now.
- [ ] Draft, on a branch, where each node's retired-key content goes (section 3.4's table;
      this deployment's rewrite is Appendix A). The `bind.allow` paths become data roots
      (`roots.<name>: {path, projects: false}`); the rest is needed only for grants.
- [ ] Check each data root before committing it. A root's path must be absolute and
      normalized, an existing directory with no symlink component, not at, above or under
      a forbidden root (`policy::FORBIDDEN_ROOTS`), and must not overlap another root:
      roots may not nest (`PolicyError::RootsOverlap`, `Policy::from_file`), so a data
      location at or above an existing root cannot be declared as written. The previous-release
      helper accepts `projects: false` roots (its `RootEntry` is the same), so they may go
      in with the removal below or before it. Validate the drafted file on the node with
      the installed helper: `hlctrl-priv check-policy <draft>` (`--no-owner-check` for a
      draft root does not own) exits 0; it checks that every root exists with no symlink.
      A helper built from the release's commit catches a leftover retired key too (run
      off the node with `--no-owner-check --no-host-check`); the previous-release one accepts them.
- [ ] Right before `tea releases create` (section 2), commit the removal of
      `exec_into_privileged`, `bind`, `compose.grants` and `compose.networks` from every
      `nodes/<host>/policy.yaml`, together with the data roots, and let the **old**
      server's webhook sync it to the old helpers. Confirm with
      `hlctrl privileges --status --all-nodes` (old CLI) that every node's policy digest
      moved. A node with a hand-installed static policy: edit
      `/etc/hlctrl/policy.yaml` on the node the same way.
- [ ] **The window.** From that sync until a node runs the new helper, its previous-release helper
      refuses, for every caller (it has no roles), each compose operation whose services
      need a bind, network or capability grant the removed keys admitted. Running
      containers are not touched. Run no `up`, `pull`, `rebuild` or one-shot of such a
      project in the window. It closes per node when the new server's startup updates its
      helper (section 2); for an admin nothing more is needed, for a grant once 3.2 and 3.5
      are applied.
- [ ] A node that is not updated at the new server's startup (no `update:` section, or its
      update failed, or the canary path below): it stays in the window until its helper is
      updated by hand (1.6), so update it right after the release. Its policy still syncs
      from the new server (`policy.sync` is unchanged), so keep its policy one the previous-release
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
  - **Config-repo mode** (Ansible `hlctrl_priv_config_repo_url`, NixOS `configRepoUrl`;
    renamed in 3.9): restore `update:` in `homelab-state` and let the new server sync it (`policy.sync` to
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
    off-node logging drivers, annotations, OOM settings): the allowance it may need (3.4,
    3.5). A socket proxy needs no allowance (there is no field for it): it needs an admin
    baseline for the project (3.5, 3.6).
  Nothing can be applied yet: the previous-release server does not know the fields.

### 1.8 `server.yaml`: draft, do not commit

- [ ] Draft the `shared` and `approval` sections (3.2) on a branch of the config repo. The
      previous-release server rejects both keys. After 1.10 the file lives in `homelab-state`: carry
      the draft onto a branch there.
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
      grant. dbm's client id is `dbm-manager` (verified 2026-11-09 from its token, 1.9);
      add it with `none`:

      ```yaml
      approval:
        gate:
          clients:
            dbm-manager: none
      ```

      If dbm authenticates with the static bearer instead, the entry is
      `approval.gate.static_token: none`; the static token reaches no administration tool,
      though, so the grant tools need the OAuth client. Commit it with the rest of the
      draft right after the redeploy (3.2); until that commit, devbox creation fails.
      The gate is `none`, never `approve_tool`: dbm is headless, and headless Claude Code
      denies the flagged `homelab_approve` call, which needs an interactive human. The
      key equals the client id the server reads from dbm's token (checked, 1.9).
- [ ] Decide whether any op should still require a `reason` from an operator. The built-in
      `require_reason` defaults (`compose.up`/`down`, `secret.generate`/`copy`, sanoid,
      exec) are gone: an admin is required a reason only where `server.yaml` opts in. A
      `server.yaml` that relied on them must set them (`ops.<op>.require_reason: true`, a
      shape the previous-release server also accepts, so this part may be committed now). Grants still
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
      config is optional cleanup. For dbm, which requests `mcp:read hlctrl:grants` today,
      the scopes become `mcp:read`: the server requires `mcp:read` by default
      (`DEFAULT_OAUTH_REQUIRED_SCOPE` in `hlctrl-mcp` `main.rs`, unless
      `HOMELAB_MCP_OAUTH_REQUIRED_SCOPE(S)` names others) and reads it from Authelia's `scp`
      array (`oauth-resource-server` `DEFAULT_SCOPE_CLAIMS` is `scope` and `scp`).
- [ ] No approval-page OIDC client is needed: the `link` gate is not built in this release.
- [x] The `client_id` of agent-sandbox `dbm`'s client-credentials client is `dbm-manager`
      (1.8).
- [x] **Pre-release check, verified 2026-11-09.** The access token Authelia issues to dbm's
      client for the client-credentials grant is a JWT (`RS256`, `typ` `at+jwt`) with
      `client_id: dbm-manager`, `aud` the MCP URL, no `azp`, and its scopes in an `scp`
      array (no `scope` string). The server reads `client_id` first, so the gate key is
      `dbm-manager`. The notes below are how it was checked; repeat them only if dbm's
      Authelia client changes.
      - **Which claim the server reads.** The server takes the client id from the verified
      access token's claims: `client_id` (RFC 9068 section 2.2) first, else `azp`, the
      first of the two that is a non-empty string (`oauth-resource-server`,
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
        already accepted as JWTs, and dbm's client-credentials token is one (checked
        2026-11-09).

### 1.10 One state repo: copy the configuration, freeze it, retire `HL_CONFIG_*`

The release also merges `homelab-ctrl-config` into `homelab-state`
(`docs/setup.md`, the state repo). The new server and CLI read the inventory, `server.yaml`
and the node policies from the state clone, commit only under `changes/` and `baseline/`
(`hlctrl_core::git::GitRepo::land_tool_commit`), and **refuse to start** while any retired
variable is set (`hlctrl_core::config::RETIRED_VARS`: every `HL_CONFIG_*`, and
`HL_STATE_WEBHOOK_BRANCH`). The previous-release server still reads the config clone until its
redeploy, and Watchtower recreates the container with the compose config it finds, so the
compose change below is made just before the release and must leave the old server
serving. Do this after 1.5 (it copies the policies 1.5 produced) and after the canary's
`update:` edits of 1.6, as the last step before the release. From here until 3.9, edit
configuration nowhere: the copy below is the one the new server starts from.

- [ ] **Check the state repo's pre-receive hook.** It validates changelog Markdown; it must
      accept a push that adds files outside `changes/`. If it rejects other paths, change
      the hook first. **(unverified:** the hook's rules are not in this repository**)**
- [ ] **Copy the configuration in one commit.** In a working copy of `homelab-state`
      (current with its remote), copy every tracked file of `homelab-ctrl-config` at the
      same relative path: `inventory/`, `server.yaml`, `nodes/`, and whatever else that
      repo holds at its root (`hlctrl_key.pub`, the Ansible `ansible/` directory, per
      `packaging/README.md`). First check that none of those paths exists in
      `homelab-state`, and that the config repo has no `changes/` or `baseline/`.

      ```bash
      git -C <config-wc> pull --ff-only && git -C <state-wc> pull --ff-only
      git -C <config-wc> ls-files > /tmp/config-files
      git -C <state-wc> ls-files | grep -Fxf /tmp/config-files  # must print nothing
      git -C <config-wc> archive HEAD | tar -x -C <state-wc>
      git -C <state-wc> add -A
      git -C <state-wc> commit -m "config: move homelab-ctrl-config into homelab-state (<config sha>)"
      git -C <state-wc> push
      ```

      The previous-release server pulls this into its state clone and ignores it (it reads
      configuration from its config clone only). Record the config repo's head sha in the
      message: it is what 3.9 compares against.
- [ ] **`HL_STATE_TOKEN` can push to `homelab-state`.** It already pushes the changelog;
      confirm it is still scoped `write:repository` with write access to the repo, since
      the new server's only clone is this one. A server that cannot push reports changelog
      entries `logged: false`; nothing else needs write.
- [ ] **Controller compose: remove every `HL_CONFIG_*` variable** (`HL_CONFIG_REPO`,
      `HL_CONFIG_URL`, `HL_CONFIG_BRANCH`, `HL_CONFIG_SYNC`, `HL_CONFIG_TOKEN` and its
      `_FILE`/`_OP_REF`, `HL_CONFIG_WEBHOOK_SECRET` and its `_FILE`/`_OP_REF`,
      `HL_CONFIG_WEBHOOK_REPO`) and `HL_STATE_WEBHOOK_BRANCH`, and their `secrets:`
      entries. If `HL_STATE_WEBHOOK_BRANCH` was not `master`, set `HL_CHANGELOG_BRANCH` to
      it. Keep `HL_STATE_REPO`, `HL_STATE_URL`, `HL_STATE_TOKEN`,
      `HL_STATE_WEBHOOK_SECRET` (and `HL_STATE_WEBHOOK_REPO` if set).

      Without `HL_CONFIG_REPO` the previous-release server looks for its config clone at its default
      path, `$XDG_DATA_HOME/hlctrl/homelab-ctrl-config`, else
      `$HOME/.local/share/hlctrl/homelab-ctrl-config` (`HOME` is `/root` in the old image).
      To keep it serving the inventory until the redeploy, mount the existing config clone
      there (for example the volume that held `HL_CONFIG_REPO`, at
      `/root/.local/share/hlctrl/homelab-ctrl-config`); the new server never reads that path.
      Without the mount the old server starts without a config clone: no inventory, the
      last-good policy, until the redeploy. Either way it can no longer pull the config
      repo (no token, no webhook secret), which is what freezes it.
      **(unverified:** the old image's `HOME`/`XDG_DATA_HOME` and its startup without the
      variables were not run**)**

      `docker compose up -d`, then check the old server: `/healthz` `checks.config_repo`
      is `ok` (with the mount) and one read tool answers.
- [ ] **Gitea webhooks: one hook, on `homelab-state`.** Delete the push webhook of
      `homelab-ctrl-config` (the old server now refuses its deliveries anyway). Keep the
      `homelab-state` hook: push events, target `https://<server>/webhook/gitea`, secret
      `HL_STATE_WEBHOOK_SECRET`, branch filter the repo's branch (`HL_CHANGELOG_BRANCH`,
      default `master`). The new server handles every path on it: a push that changed only
      `changes/` or `baseline/` is pulled, any other push is applied (`server.yaml` reload,
      `nodes/<host>/**` policy.sync, inventory reload).
- [ ] Keep `homelab-ctrl-config` itself until 3.9 (a rollback to the previous release needs it, section 4).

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
- [ ] Install the new `hlctrl` CLI on every workstation that runs it: a previous-release CLI is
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
      `host_network`, host namespaces, `security_opt`,
      `secret_mounts`, a root-equivalent capability) refuses the whole file; an `image` or a
      `socket_proxy` key does not parse (no allowance admits the docker socket). A node
      name not in the inventory is logged at `warn`.
- [ ] `approval`: how an operator session's calls are approved. An absent section gives the
      defaults; write it out only to change one:

  ```yaml
  approval:
    gate:
      default: auto              # auto | elicitation | approve_tool | link (never none)
      honours_flag: [claude-code]
      clients:                   # OAuth client_id -> elicitation | approve_tool | link | none
        dbm-manager: none        # agent-sandbox dbm (1.8, D19)
      # static_token: none       # the static bearer's gate; it reaches no grant tool, so not dbm's
      pending_ttl: 5m
      link_ttl: 10m
      unavailable:               # a map; a scalar refuses the file
        dynamic: allow           # allow | refuse
        always: refuse           # allow | refuse
      elicitation_max_lines: 3   # lines the elicitation dialog shows (D20)
    tools: {}                    # tool -> always | dynamic | never
    triggers: {new_network: unshared, new_bind: outside_project, elevated: ask,
               write_unlisted_path: ask, exec_privileged: ask, self_target: ask,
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
    `default: none`, or `link_ttl` under `pending_ttl`, refuses the file; so does an
    unknown `triggers` key, such as `write_outside_roots` (the trigger is
    `write_unlisted_path`: an admin's file-tool write of a path no `fs.allow_paths` entry
    covers, outside every root or in a data root).
- [ ] dbm's `none` entry (1.8). Check: a devbox creation mints its grant, and
      `homelab_audit_list` shows an `approved_upstream (client_id dbm-manager)` row for it.
- [ ] The headless client id, if made (1.9): `approval.gate.clients: {<id>: none}` for
      trusted automation such as dbm (`approve_tool` would not work for it: headless Claude
      Code denies the flagged call). A headless client that is not trusted gets no entry
      and is decided by `unavailable`.
- [x] The pre-release token check of 1.9: the key written for dbm, `dbm-manager`, equals
      the `client_id` claim of its client-credentials token (verified 2026-11-09).
- [ ] The `require_reason` entries decided in 1.8.
- [ ] Check: `/healthz` stays `ok`, and the server log shows the reload with no parse error.

### 3.3 Canary node

- [ ] `hlctrl privileges --status --node <canary>` shows the new version, and
      `hlctrl privileges --check --node <canary>` lists no refused op.
- [ ] `hlctrl-priv check-policy /etc/hlctrl/policy.yaml` on the node prints `policy ok`.
      A `policy refused` naming a retired key means 1.5 missed this node: remove the key in
      `homelab-state` and let it sync.
- [ ] Baseline directory: `stat -c '%U %a' /var/lib/hlctrl-priv/baseline` is `root 700`.
      The Ansible role and the NixOS module install it through
      `packaging/systemd/hlctrl-priv.tmpfiles.conf`; `helper.update` replaces only the
      binary, so on other installs run the tmpfiles step of `setup.md` §2.1 with the new
      file. Without it the first baseline write creates it at 0700 (`baseline/store.rs`), so
      it is recommended, not required.
- [ ] For a project grants will run, a tenant `restart` of an unchanged service is not
      refused `stale_container` (the config-hash label must match `docker compose config
      --hash` on this compose version). **(unverified** on the live nodes**)**
- [ ] Run the per-role checks of 3.7 on this node.

### 3.4 Remaining nodes, and where the retired keys' content goes

- [ ] Without a canary, every opted-in node was updated at startup: confirm with
      `hlctrl privileges --status --all-nodes` and repeat 3.3 on each.
- [ ] With a canary only: update each remaining node by the path chosen in 1.6, confirm
      with `hlctrl privileges --status --all-nodes`, repeat 3.3 on each, and restore the
      `update:` sections removed in 1.6 (from now on `policy.sync` succeeds).
- [ ] Move the retired keys' content where it now belongs. The data locations went into
      node policy as data roots in 1.5; the rest is per caller. For the admin each
      remaining item is one approval at its first `up` (then recorded in the baseline);
      only a tenant grant that must add such an item new sets it as an allowance.

  ```text
  | Retired node-policy key | Goes to |
  |---|---|
  | `exec_into_privileged` | gone. Admin: asks (trigger `exec_privileged`). Tenant: grant rule `exec_privileged: true` |
  | `bind.allow` (shared data locations) | **node policy data roots**, `roots.<name>: {path, projects: false}` (1.5). Node layout, not a grant: it keeps every bind inside them non-elevated for both roles. Paths that may not nest with an existing root are split or merged (1.5, Appendix A) |
  | `bind.profiles`, `bind.global_profiles` that name a data location | data roots, as `bind.allow` |
  | `bind.classes`; `bind.profiles` and `bind.grants` that name specific services, devices or host paths | gone. Admin: one approval each (trigger `elevated`, or `new_bind`/`other` for a non-elevated item). Tenant: only a grant that needs one sets it: `compose.binds` (`{source, mode}`), `bind_classes` (`gpu`, `host_metrics`, `host_logs`, `docker_state`), `devices`, `secret_mounts` |
  | `bind.write_proxies` | gone. Every socket proxy (any image, either tier) is an elevated item: the admin approves it once; a tenant has it only from the baseline an admin run or `homelab_compose_baseline_set` recorded, pinned to the service's definition (no allowance field admits the docker socket) |
  | `compose.grants."<project>/<service>"` | gone. Admin: one approval each. Tenant: the `compose` allowance of the grant rule covering that project, with `services: [<service>]`: `privileged`, `cap_add`, `host_network`, `host_pid`/`ipc`/`uts`/`cgroup`/`userns` -> `host_namespaces`, `unconfined` -> `security_opt` (the entries), `device_cgroup_rules` -> the rules, `gpu`, `devices`, `group_add`, `volumes` -> `{name, mode}`, `networks`, `annotations`, `logging` -> `log_drivers` (the drivers), `oom` |
  | `compose.networks` | `server.yaml` `shared.nodes.<node>.networks` (admitted for every tenant, and asked of no admin under `new_network: unshared`), or a grant's `networks` |

  Most of the tenant column needs no allowance at all: an item an admin `up` recorded in
  the project's baseline stays usable by the tenant (3.6), and a non-elevated item of a
  running container (a bind inside a data root included) is seeded at the tenant's
  first run. Add an allowance only for what a tenant must add new, or for an elevated
  item on a service whose definition the tenant edits.
  ```

### 3.5 Grants

- [ ] `exec_privileged: true` on each rule noted in 1.7 (`homelab_grant_update` with
      `patch.add_rules` naming the same target ORs it in). Without it a grant's
      `homelab_docker_exec` and `homelab_compose_run` no longer reach a privileged
      container (`exec_into_privileged`, default true in the previous release, is ignored). The startup
      `warn` lines list the candidates.
- [ ] The `compose` allowances from 3.4, by `homelab_grant_update` (preview with
      `homelab_grant_validate`). A compose bind at or above a `projects: true` root needs
      `secret_mounts` (`secret_mounts_required`).
- [ ] Each allow rule's `compose` allowance is judged on its own: rules no longer merge.
      A rule's `secret_mounts` widens only that rule's own `binds`. Check the grants listed
      in 1.7 for a backup-style bind whose `secret_mounts` sits on a different rule from the
      `binds` entry: put both on one rule, or the mount is refused (`floor:secret_dir`,
      `floor:scan_limit` or `floor:project_dir`). The helper protocol changed: every node's
      helper is updated with the release (`hlctrl privileges --update`).
- [ ] No grant allowance names `image`: an allowance applies to its services whatever
      image they run. A spec or patch that still names it is refused `malformed_spec`
      (its message says the field `image` was removed); a store migration drops it from
      every stored grant at the server's first start (a rule left with nothing but
      `services` loses its `compose`), so a grant made on a test deployment of the unreleased work keeps
      loading, wider than before. Check each such grant with `homelab_grant_get` and drop
      the rules the image alone justified. The grant callers (agent-sandbox and any other
      script) send no `image` either.
- [ ] No grant allowance names `socket_proxy`: the docker socket is root on the node, and a
      tenant has it only from the baseline an admin recorded. A spec or patch that still
      names it is refused `malformed_spec` (its message says the field `socket_proxy` was
      removed); a store migration drops it from every stored grant at the server's first
      start (a rule left with nothing but `services` loses its `compose`), so a grant that
      carried it keeps loading, and its tenant is refused the socket
      (`socket_proxy_not_allowed`) until the project has a baseline that holds it. **A grant
      that carries `socket_proxy` must drop it, and the tenant needs an admin baseline for
      the project:** run an admin `up` that records the proxy (the first `up` asks once) or
      `homelab_compose_baseline_set` for the proxy service (3.6); a changed service
      definition (a new command or environment) needs it set again, as for any elevated
      item. Find the grants with `homelab_grant_get` before the update. `server.yaml`
      `shared` takes no `socket_proxy` either.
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
      new items. An `up` of an unchanged project recreates nothing. A project a grant does
      not run needs no such `up`. One more case needs it: the seed records what a
      container shows, never the project's own network or volume definitions
      (`baseline/seed.rs`), so a project that defines a non-bridge network (a macvlan, for
      example) also needs an admin `up` before a grant runs it, or the grant's
      `network_drivers` allowance.
- [ ] Check each with `homelab_compose_baseline {service}` (`hlctrl compose-baseline
      <service>`): a recorded record, the elevated items marked. The baseline is the
      ceiling a grant works up to, so a service the owner changed since its last `up`
      (an environment variable on a privileged service) loses its elevated items for the
      grant until the owner records it again: `homelab_compose_baseline_set {service}`
      (`hlctrl compose-baseline-set <service>`) makes the current rendered definition the
      ceiling without a run; `_add` and `_remove` (`hlctrl compose-baseline-add|remove
      <service> --item '<json>'`) change one item. A record an earlier build wrote with
      origin `tenant_narrow` is unreadable to this helper (`baseline_unreadable`): an admin
      `up` or `baseline_set` rewrites it.
- [ ] **Create the baseline history.** After the redeploy, once the baselines above are
      recorded, run `hlctrl state sync-baselines --all-nodes` once from the workstation that
      owns the CLI clone. It copies every node's records to `baseline/<node>/<project>.json`
      in `homelab-state` (the first commit of each file says `reconcile`); a rerun commits
      nothing. Before it, confirm that the state repo's pre-receive hook accepts pushes that
      touch `baseline/` (the changelog's Markdown validation must not judge these JSON
      files): until it does, every commit stays `pending` (`kind` `schema`) and the command
      exits 1. The server also reconciles at its start, in the background, so a restart does
      the same; `HL_STATE_TOKEN` needs the write access it already has. Check
      `git log --stat -- baseline/` in the state repo. After this, each baseline change
      (the three `homelab_compose_baseline_*` tools, an operator's `up` or `rebuild`) adds
      one commit with its reason, and a result's `history` says `committed`.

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
- Tenant: the baseline is a ceiling, not a status quo that only shrinks. A tenant's run
  (`up`, `start`, `restart`, a one-shot) never changes the record: it may drop a bind, a
  device, a capability or `privileged` and put it back in a later run, up to what the owner
  set, without asking (a read-only mount may be made writable again). An elevated item
  still needs the approved definition: restoring it while another definition field is
  changed is refused until the field is back. Nothing beyond the ceiling is admitted. The
  owner's tools to change it: `homelab_compose_baseline_set`, `_add`, `_remove`.
- Tenant: the security review's compose refusals (`unjudged_key`, `floor:foreign_secret`,
  `writable_contains_mount`, `stale_container` on start/restart, non-registry
  `build.cache_from`/`cache_to`) now apply to grants only, and the baseline and allowance
  admit what they name. No run pulls or pins an image: run `pull` before `up` to take the
  newest image.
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
- New: `homelab_approve` (in `approve_tool` sessions), `homelab_compose_baseline`,
  `homelab_compose_baseline_set`, `_add` and `_remove` (operator-only).
- Server: `HOMELAB_MCP_AUDIT_MAX_ROWS` caps rows per principal; `HOMELAB_MCP_ALLOWED_HOSTS`
  optionally restricts the `Host` header; MCP request bodies over 16 MiB are answered 413.
- CI runner isolation (the runners hand the host's Docker socket to every job) is tracked
  in infra issue `infra-tracker#284`, not here.
- Project lifecycle tools: `homelab_project_create`, `_route`, `_teardown`, `_rename` and
  `homelab_drift` (`hlctrl project-create`, `project-route`, `project-teardown`,
  `project-rename`, `drift`). They need the release's helper (ops `zfs.rename`,
  `zfs.rename_keys`, `docker.networks`, `docker.network_remove`, `docker.volumes`,
  `docker.container_labels`, `compose.drift`, `host.ref_scan`, `secret.dir_ensure`); an
  older helper answers `unsupported_operation`. They read the optional `standards` keys
  `traefik_project`, `traefik_service`, `datasets` and `replica` per node (setup.md);
  without `datasets` a create sets no extra properties and writes no sanoid section. A
  new approval trigger, `rp_change` (default `ask`), asks before a route is added or
  removed. Route, teardown and rename are not grantable; create and drift are.

### 3.9 One state repo: workstations, nodes, archive

After 3.1 passes, finish the move started in 1.10. Configuration edits are made in
`homelab-state` from now on, by hand and push, as before; the server and the CLI never
write them.

- [ ] **The new server reads the merged repo.** `/healthz` has `checks.state_repo: ok` and
      no `config_repo`; the startup report's `policy_sync` steps are `skipped` (in sync) or
      `ok`, none `no_policy_file`; `homelab_status` lists the inventory's nodes.
- [ ] **The configuration matches.** With the config working copy at the sha recorded in
      1.10, `diff -r <config-wc> <state-wc> -x .git -x changes -x baseline` reports only
      files that `homelab-state` alone has (`Only in <state-wc>`), or edits made in
      `homelab-state` since.
- [ ] **Workstations.** Remove every `HL_CONFIG_*` variable (and `HL_STATE_WEBHOOK_BRANCH`)
      from each shell profile, direnv or service unit that runs `hlctrl`; the new CLI
      refuses to start while one is set, naming its replacement. Then delete the CLI's old
      clone, `$XDG_DATA_HOME/hlctrl/homelab-ctrl-config` (default
      `~/.local/share/hlctrl/homelab-ctrl-config`), and run `hlctrl state sync`.
      `hlctrl config path|sync` no longer exists; scripts use `hlctrl state path|sync`.
- [ ] **Nodes in policy-repo mode** (they pull their own policy; formerly "config-repo
      mode"). The option is renamed, with no alias:
  - Ansible: `hlctrl_priv_config_repo_url` is `hlctrl_priv_policy_repo_url`, and
    `hlctrl_priv_config_git_credentials` is `hlctrl_priv_policy_git_credentials` (its value
    stays `/root/.config/git/credentials-hlctrl-config`); the role fails on the old names.
    `hlctrl_priv_config_dir` is unchanged.
  - NixOS: `services.hlctrl-priv.configRepoUrl` is `policyRepoUrl`; the old name fails
    evaluation naming the new one. `configDir` is unchanged. Rename it in the flake that
    takes the release's `nixbump` PR, or that PR's evaluation fails.

  For each such node, one at a time:

  - [ ] The git-credentials file (`/root/.config/git/credentials-hlctrl-config`) holds a
        **read-only** token that can read `homelab-state` (a token scoped to the config repo
        alone, or a line carrying that repo's path, is replaced). Root-owned, 0600.
  - [ ] Set the renamed option to the `homelab-state` URL and apply (the role, or
        `nixos-rebuild switch`).
  - [ ] Move the node's clone off the old repo. Its `policy.sync` fetches from the clone's
        own `origin` and refuses a commit that does not descend from the installed one, so
        the clone of `homelab-ctrl-config` is replaced, not repointed: remove
        `/var/lib/hlctrl-config` (or the node's `configDir`). Ansible: re-run the role,
        which clones `homelab-state` shallow and sparse. NixOS: `hlctrl privileges --check
        --node <n>` or the next push touching `nodes/<n>/` runs `policy.sync`, whose
        bootstrap clones it from the new URL. Between the removal and the new clone the
        helper has no policy and serves `policy.sync` only.
        **(unverified:** the bootstrap after removal was not run on a node**)**
  - [ ] `git -C /var/lib/hlctrl-config remote get-url origin` names `homelab-state`, and
        `hlctrl-priv check-policy <policyPath>` prints `policy ok`.

- [ ] **Drop the old config clone's mount** from the controller compose, if 1.10 added one.
- [ ] **Archive `homelab-ctrl-config`** in Gitea (Settings, archive) once every node and
      workstation reads `homelab-state` and the release is confirmed healthy. Revoke the
      read-only token that was `HL_CONFIG_TOKEN`, and any node token scoped to that repo
      only.

## 4. Rollback limits

- **The server and the helpers roll back together.** A previous-release server and a
  current-protocol helper refuse each other's ops, as the new server and an old helper do.
- **The state database** is migrated to the current schema once the new server has opened
  it; the previous release aborts on that newer schema. Restore the 1.2 backup (grants and
  audit rows made since are lost).
- **A helper downgrade** is refused by `helper.update` (`validation_failed`, `downgrade`).
  Reinstall the previous release by hand (the update leaves the previous binary beside the
  installed one as `.prev`, `packaging/policy.example.yaml`), by the Ansible role, or by the
  NixOS flake.
- **Node policy** needs the retired keys back for a previous-release helper to admit what they
  admitted. Restore them only after the node's
  helper is back on the previous release: the new helper refuses a policy that sets them (1.5).
- **`server.yaml`** must lose `shared` and `approval` for a previous-release server, or it runs on
  its last good copy, degraded.
- **The controller container**: restore the previous image tag; the 1.3 changes work on
  both images, so only the dropped `/root/.ssh` mount (3.1) comes back. Root reads the
  `PUID`-owned files, so nothing is chowned back.
- **Baseline records** on the nodes are ignored by a previous-release helper and harmless.
- **The repo merge** (1.10): a previous-release server needs its `HL_CONFIG_*` variables and the
  config repo back. Until 3.9 archives it, `homelab-ctrl-config` is unchanged since 1.10;
  carry any configuration committed to `homelab-state` since then back to it by hand.

## Appendix A. For this deployment

From a read-only audit of the owner's stack on 2026-11-09 (node policies, every compose
project's rendered config, the dbm token's claims; no secret value read). node6 is dead and
out of scope.

### Nodes

| Node | OS | Helper | `update:` | Retired keys present |
|---|---|---|---|---|
| charlie | Ubuntu | previous release | yes | `bind:` (`allow`, `classes`, `profiles`, `grants`); `compose.grants` (about 30 service entries) |
| alpha | Ubuntu | previous release | yes | `bind:` (`classes` host-logs; profiles docker-socket and homeassistant-serial; `grants`) |
| delta | NixOS | previous release | yes | `bind:` (`classes` host-logs; `write_proxies: watchtower/watchtower-socket-proxy`) |

No node sets `exec_into_privileged` or `compose.networks`. Every compose key in use is one
`compose::keys` knows, so no project is refused `unjudged_key` for a key it uses today.

Roots today: charlie `docker=/fast/docker/data` and `mctest=/scratch/tdarr/test`; alpha
`docker=/store/docker/data`; delta `docker=/delta/docker/data`. Each node's `fs.allow_paths`
is the same paths.

### A.1 Node policy rewrite (1.5)

**charlie.** Delete the whole `bind:` section and the whole `compose.grants` section. Add the
six `bind.allow` paths as data roots. They are the data locations behind about 25 projects'
binds (plex, jellyfin, every *arr, immich, nextcloud, gitea packages, tdarr, llm models,
triage, pdf, bambu-studio); left undeclared, every one of those binds is elevated.

```yaml
roots:
  docker:    {path: /fast/docker/data, projects: true}   # as today
  media:     {path: /bulk/media, projects: false}
  documents: {path: /bulk/documents, projects: false}
  data:      {path: /bulk/data, projects: false}
  ingest:    {path: /scratch/ingest, projects: false}
  ai-models: {path: /scratch/ai/models, projects: false}
  tdarr:     {path: /scratch/tdarr, projects: false}        # replaces mctest; see below
```

**`/scratch/tdarr` cannot sit beside the existing `mctest=/scratch/tdarr/test` root.** Roots may
not nest: `Policy::from_file` refuses any two roots where one is at or beneath the other
(`PolicyError::RootsOverlap`; the test `overlapping_roots`). Two ways out, depending on what
`mctest` is (not captured by the audit: check its `projects` flag on charlie):

- **Merge (proposed, when `mctest` is not a projects root):** drop the `mctest` root and
  declare `tdarr=/scratch/tdarr` as above. Keep `/scratch/tdarr/test` (and its glob) in
  `fs.allow_paths`: an entry must lie beneath some root (`AllowPathOutsideRoots`), and it
  now lies beneath `tdarr`, so file-tool access there is unchanged. Only a caller that
  addresses files by the root name `mctest` changes (to `tdarr` with `rel` `test/...`).
- **Split (when `mctest` must stay, e.g. it holds compose projects):** keep `mctest` and
  declare one data root per child of `/scratch/tdarr` other than `test` (list them on charlie).
  A bind of `/scratch/tdarr` itself then lies outside every root and stays elevated.

`fs.allow_paths`: leave as today. A data root needs no entry for binds; it only scopes the
file tools. Without one, an admin reads inside a data root, and its file-tool writes there
ask for approval (`write_unlisted_path`), as they would were the location left undeclared;
a tenant reads and writes nothing there (the closed fallthrough, `ops::path_decision`). Add
an entry only for a subtree the file tools should write unasked (and a tenant at all).

**alpha.** Delete the whole `bind:` section. No data roots: its `bind:` held classes,
profiles and grants for specific services, not shared data locations.

**delta.** Delete the whole `bind:` section. No data roots.

On every node: add nothing else until its new helper runs, and never
`compose.pull_budget_secs` (removed).

### A.2 `server.yaml` (3.2)

```yaml
shared:
  nodes:
    charlie:  {networks: [net-internet]}
    alpha: {networks: [net-internet]}
    delta:  {networks: [net-internet]}
approval:
  gate:
    clients:
      dbm-manager: none
# standards: see setup.md for the standards config and its exceptions (placeholder)
```

`net-internet` is on every node. `net-traefik` is not shared: under the owner's network
standard (KB `sysadmin/infrastructure/docker-network-isolation.md`) nothing new joins it, and
alpha and delta have none. A routed tenant project gets its own `net-rp-<slug>`
(traefik-owned, internal, joined as external) through its grant's `networks` allowance.
charlie's `net-llm` and its other cross-project networks are not shared either: each is granted
to the one grant that needs it (`networks`), and for the admin each is recorded at the first
`up` that uses it.

The `standards:` section of `server.yaml` (a compose standards checker) is documented in
`setup.md`, with its exceptions; this record drafts only its `gw_priority` part (A.7).

`dbm-manager` is verified (1.9, 2026-11-09): dbm's client-credentials token is a JWT whose
`client_id` is `dbm-manager`, which the server reads before `azp` (it has none).

### A.3 Authelia: dbm's scopes

dbm no longer needs `hlctrl:grants`: its scopes become `mcp:read` (today it requests
`mcp:read hlctrl:grants`). Its token carries scopes in an `scp` array, which the server reads
by default. Changing it is optional cleanup and can be done any time after the release.

### A.4 Elevated items that will each ask once

These are elevated whatever the roots (`baseline::item::elevated`). For the admin, each is
listed in the one approval of the first operator-session `up` of its project (or recorded
unasked by `hlctrl compose up`), then held in the baseline. A tenant never gets them from
the seed.

- **Binds outside every data location:**
  - charlie github-runners: `/var/lib/gha-*`;
  - charlie llm-router: `/llm-router/config`, `/llm-router/models`,
    `/llm-router/dashboard-data` (at the filesystem root);
  - charlie and alpha monitoring (alloy): `/var/log/journal:ro`.
- **The docker socket:**
  - charlie: common/socket-proxy, traefik/socket-proxy, 3 gitea runners, 9 github-runners,
    mcp-devbox, watchtower;
  - alpha: watchtower, traefik/socket-proxy;
  - delta: traefik/socket-proxy and watchtower/watchtower-socket-proxy.

  Every socket proxy, whatever its image and tier, is elevated: each asks once at its
  admin `up`. Its tier is read from its environment, which the audit did not record;
  watchtower-socket-proxy on delta was the node's `write_proxies` entry, so it is write
  tier. Check the proxies' tier with `homelab_compose_baseline` (or the `compose.config`
  report) after the update.
- **Devices:** charlie `/dev/dri` and `/dev/kfd` on llm, llama-cpp, llm-router and radiance;
  charlie `/dev/kvm` on github-runners nix-config-1; alpha `/dev/ttyUSB0` on homeassistant.
- **Capabilities:** `SYS_ADMIN` on charlie changedetection/sockpuppet.
- Nowhere: `privileged`, host namespaces.

Not elevated, but not seeded either (project network definitions are never seeded): alpha
homeassistant's macvlan `net-iot` (parent `eth0.5`) and alpha unifi's macvlan `net-default`
and `net-management` (parents `eth0`, `eth0.3`). Their static `ipv4_address` and fixed
`mac_address` are known keys. The admin is asked once for each definition at the first
`up`.

### A.5 Admin `up` before a grant

Run one admin `up` (3.6) of a project **only before a tenant grant relies on it**, and only
for a project in A.4: one with an elevated item, or (unifi, homeassistant) a project-defined
macvlan network. A project no grant runs needs nothing: the admin's own first `up` asks
once and records it. A project whose out-of-scope items are only binds inside the data roots
and the shared networks needs no admin `up` even for a grant: the tenant's first run seeds
them from the running containers.

### A.6 Config drift found 2026-11-09

Fix these in the config repo with the A.1 rewrite (owner's edit; the tools never write it).

- **charlie `fs.block_paths`.** It lists `/fast/docker/data/gitea/runner1` and
  `/fast/docker/data/gitea/runner2`. The runner data moved to
  `/fast/docker/data/gitea/runners/1`, `/2` and `/3`: replace the two entries with those
  three.
- **charlie `bind.profiles.triage-bazarr`.** It points at the old `arr` path (the project is
  now `media-tools`). No fix: it goes away with the whole retired `bind:` section (A.1).
- **`fs.allow_datasets`.** It does not cover `bulk/backup/syncoid`, where the syncoid
  replicas are. The admin no longer needs it there: an admin's dataset change outside
  `allow_datasets` asks instead of being refused (destroying a retired service's replica
  included), held to `block_datasets` and the floor. Add an entry only if a grant must
  reach a replica.
- **The `hlctrl` key's alpha `from=`.** It is now `198.19.129.10/32` (plus LAN and
  tailnet; homelab-ctrl-config #11, nix-config #132). mcp-hl-ctrl is pinned at that address
  on alpha's `net-internet`, which alpha's traefik project owns. A `down` of traefik, or an
  `up` that recreates `net-internet`, would cut the server off: with the self variables set
  (`HLCTRL_MCP_SELF_PROJECT`, `HLCTRL_MCP_SELF_NODE`, `HLCTRL_MCP_SELF_SERVICE`) the server
  refuses both (`self_network`); do that work over ssh. To move the address, add the new one
  to the `from=` pins first, move the container, then drop the old one.
- **`shared` networks.** Per the owner's standard, `shared` is `net-internet` only on all
  three nodes (A.2); routed tenant projects get `net-rp-<slug>` through a grant `networks`
  allowance.

### A.7 `gw_priority` (standards rule `standards:gw_priority`)

Every attachment to a non-internal bridge network now carries the `gw_priority` the network
expects, checked on compose writes and `up`/`rebuild` (a tenant is refused, the admin
warned) and as `drift` in `homelab_compose_standards`. The expected value comes from a label
on the network, or `-1` derived for an unlabelled non-internal bridge. `server.yaml` gains
one key (validated as a docker label key; no other form):

```yaml
standards:
  gw_priority_label: com.example.gw-priority
  nodes:
    charlie:
      egress:
        net-internet: traefik     # unchanged: network -> owner project
        net-vpn: media-tools
```

- **charlie `net-internet`** gets the label when it is re-owned by the traefik project, which
  recreates the network anyway: `labels: {com.example.gw-priority: "-1"}` in its
  declaration.
- **alpha and delta `net-internet`** need a recreate to add the label (a `down`/`up` of
  their traefik projects, done over ssh on alpha: the server's own address is pinned
  there, A.6). Until then the derived `-1` covers them, reported `source: derived`.
- **charlie services.** 19 services on `net-internet` lack `gw_priority` and need
  `gw_priority: -1` on that attachment. `-1` is the value from the handoff example; the
  owner confirms it before the labels are set. `homelab_compose_standards` with `node: charlie`
  (`hlctrl compose standards --node charlie`) lists them, each with the exact line to add.

The owner reports every `net-internet` now carries `com.example.egress: "true"` and
`com.example.gw-priority: "-1"`; the checks read only the second (the first is this
deployment's own marker).

### A.8 The second compose standards

New rules (`homelab_usage` section `standards` teaches each): `port_bind` and
`port_bind_address` (published ports name an interface), `no_new_privileges` (explicit in
`security_opt`), `cap_add_reason` and `cap_add_dangerous`, `privileged` (a warning: the
compose check already refuses a tenant), `healthcheck` (present, or disabled with a
comment), and `image_pin` (any tag but `latest` carries a comment; the owner's policy
allows only a major tag, on a key service such as a database), which replaces
`image_version_pin`. `include:` paths count as `paths_relative` like every other path.

**No image list.** `standards.socket_proxy_images` and the rule `standards:socket_mount`
are removed: every service that mounts the docker socket is held to the proxy hardening
(`standards:socket_proxy`), whatever its image. A `server.yaml` that still sets
`socket_proxy_images`, or an exception naming `standards:socket_mount`, fails to load.

- [ ] Drop `socket_proxy_images` from `server.yaml` `standards`, and name
      `standards:socket_proxy` where an exception named `standards:socket_mount` (the
      entries below already do).

**Inventory.** `nodes.yaml` gains an optional `lan_ip` per node (validated as an address, no
default): what `port_bind_address` compares a published port's address with. Add it per
node: charlie `198.18.2.20` and alpha `198.18.2.10` (from the owner's standards handoff of
2026-11-09); delta's is for the owner to fill in. Without it, only ports on every interface
are found.

**Exceptions** (`server.yaml` `standards.exceptions`), from the owner's list of
2026-11-09. Project names are the owner's; `<...>` is for the owner to fill in:

```yaml
standards:
  exceptions:
    - node: charlie
      project: devbox
      rules: [standards:no_new_privileges]
      reason: an interactive box; it sets no-new-privileges:false
    - project: traefik
      service: traefik
      rules: [standards:port_bind]
      reason: 80/443 on every interface; delta is the public edge, charlie and alpha are not narrowed yet
    - node: delta
      project: teamspeak
      rules: [standards:port_bind]
      reason: 9987/udp and 30033 are public by design
    - project: devbox-manager
      rules: [standards:paths_relative, standards:network_name, standards:network_unnamed,
              standards:network_internal, standards:port_bind]
      reason: generated box compose (relative paths, a non-net-* network, agent ports on every interface; agent-sandbox 157)
    - node: charlie
      project: tdarr-test
      rules: [standards:net_traefik, standards:network_name, standards:network_internal]
      reason: a /scratch/tdarr/test stack, not converted
    - node: charlie
      project: media-curator-test
      rules: [standards:net_traefik, standards:network_name, standards:network_internal]
      reason: a /scratch/tdarr/test stack, not converted
    - node: charlie
      project: <each other /scratch/tdarr/test project>
      rules: [standards:net_traefik, standards:network_name, standards:network_internal]
      reason: a /scratch/tdarr/test stack, not converted
    - node: charlie
      project: <the Gitea CI runners' project>
      rules: [standards:socket_proxy]
      reason: CI runner socket mount (homelab-admin 284)
    - node: charlie
      project: <the GitHub CI runners' project>
      rules: [standards:socket_proxy]
      reason: CI runner socket mount (homelab-admin 286)
    - node: charlie
      project: mcp-devbox
      rules: [standards:socket_proxy]
      reason: docker socket mount (homelab-admin 284 and 286)
```

The traefik and teamspeak entries say *why* in the exception; the lines themselves are
already commented, which is enough for `port_bind` without an exception. Keep the
exception only where a line is not commented. The node of `devbox-manager` and of
`mcp-devbox`, and the runners' project names, are not in the owner's list.

**The server's own deploy (alpha `mcp-hl-ctrl`).** At its next deploy add
`security_opt: [no-new-privileges:true]` and, when the compose file has none, the service's
own `healthcheck` (the image's HEALTHCHECK does not count; `setup.md` Stage 3.3 shows it,
`curl -fsS http://127.0.0.1:8080/healthz`). `setup.md`'s server example now passes every
standard.

### A.9 Stale charlie node policy: kopia (owner's step)

Backups now run on the host as `kbackup`, with `/etc/kbackup/config.toml` root-only. In
homelab-ctrl-config `nodes/charlie/policy.yaml` (the tools never write that repo):

- remove the `fs` deny entry `/fast/docker/data/kopia/config`; optionally point a deny
  entry at `/etc/kbackup/config.toml` instead (the owner's choice);
- the bind profiles `kopia-sources` and `kopia-repo` (`/bulk/backup/kopia`, `/tmp/kopia`)
  and the image grant `kopia/kopia` go with the A.1 rewrite, which deletes the whole
  `bind:` and `compose.grants` sections on charlie: nothing extra to do for them.

### A.10 Healthchecks: the owner's rule

Every service has a `healthcheck` with a `test`: the app's health endpoint or subcommand,
else a listen check (`/proc/net/tcp`), else process liveness. Opting out
(`disable: true` with a comment on its line) is for throwaway test endpoints only: today
the `traefik/whoami` containers, and nothing else. A commented opt-out is the warning
`standards:healthcheck_disabled`; an uncommented one, and a service with no `healthcheck`,
refuse a tenant (`standards:healthcheck`). Running containers that are `unhealthy`, or that
run with no health and are not an opt-out, show as `drift` in `homelab_compose_standards`.

An image with nothing to probe with (a scratch image) mounts a static probe instead of
opting out: a `type: image` volume of `busybox:musl` at `/probe` (`image.subpath: bin`),
with `["CMD", "/probe/busybox", "wget", ...]` as the test (`homelab_usage` section
`standards` has the snippet). delta `continuwuity` uses it, probing
`/_matrix/client/versions`. An image mount needs Docker Engine 28 or newer, and Docker
still marks it experimental: a node below Engine 28 cannot use the pattern, and its
services need another check (or stay a finding until the engine is updated). The helper
admits image mounts for both callers; they are no baseline item.

