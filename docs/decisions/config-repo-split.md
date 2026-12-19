# Splitting `homelab-ctrl-config` out of `homelab-state` — migration runbook

**Status:** not executed. A point-in-time runbook for the human admin; nothing in
it is automated, and every step below is still to be done.

## Why

The controller (`hlctrl-mcp`) must hold no write credential for anything that
defines node policy. While inventory, `server.yaml` and the node policies lived
in `homelab-state` beside the changelog, the server's read-write state token
(it pushes changelog entries) could also rewrite policy; keeping it off
`config/nodes/**` depended on a Gitea path rule. After the split:

| Repo | Holds | Who writes | Server credential | Node credential |
|---|---|---|---|---|
| `homelab-state` | `changes/` (changelog) | the server (changelog pushes), the admin | `HL_STATE_TOKEN` (read-write) | none |
| `homelab-ctrl-config` | `inventory/nodes.yaml`, `server.yaml`, `nodes/<host>/policy.yaml`, `hlctrl_key.pub`, `ansible/` | the admin only | `HL_CONFIG_TOKEN` (read-only) | read-only token in `/root/.config/git/credentials-hlctrl-config` |

A push to `homelab-ctrl-config` is applied (server policy reload, inventory
check, node `policy.sync`, reconcile). A push to `homelab-state` only refreshes
the server's state clone.

## Path mapping

| In `homelab-state` | In `homelab-ctrl-config` |
|---|---|
| `inventory/nodes.yaml` | `inventory/nodes.yaml` |
| `config/server.yaml` | `server.yaml` |
| `config/nodes/<host>/policy.yaml` | `nodes/<host>/policy.yaml` |
| `config/hlctrl_key.pub` | `hlctrl_key.pub` |
| `config/ansible/inventory/` (and the rest of `config/ansible/`) | `ansible/inventory/` (`ansible/`) |
| any other `config/<x>` | `<x>` |

On a node the clone moves from `/var/lib/hlctrl-state` to
`/var/lib/hlctrl-config`, so `HLCTRL_POLICY_PATH` becomes
`/var/lib/hlctrl-config/nodes/<host>/policy.yaml`.

## Before you start

- Freeze edits under `inventory/` and `config/` in `homelab-state` until step 9.
  A change made there mid-migration is not carried over.
- The release containing the split must be published (server image and the
  `hlctrl-priv` package), and your `hlctrl` CLI upgraded to it.
- Note the current release tag of the server image and of the helper: they are
  the rollback targets.

## 1. Create the repo

In Gitea, create `example-org/homelab-ctrl-config`, private, default branch
`master`. Do not add `ci-bot`, the server's state-token user, or any team
with write access as a collaborator. Protect `master` if you want reviews; the
server never pushes to it either way.

## 2. Move the files

**With history** (needs `git-filter-repo`; run in a scratch directory, never in
your working clone of `homelab-state`):

```bash
git clone --no-local ssh://git@git.example.org:222/example-org/homelab-state.git hcc
git -C hcc filter-repo --path inventory/ --path config/ --path-rename config/:
git -C hcc remote add origin ssh://git@git.example.org:222/example-org/homelab-ctrl-config.git
git -C hcc push origin master
```

**Without history:** copy `inventory/` and the *contents* of `config/` into a
fresh clone of `homelab-ctrl-config` at the root, commit, push.

Either way, check the result before going on:

```bash
git -C hcc ls-files | sort        # inventory/nodes.yaml, server.yaml, nodes/<host>/policy.yaml, …
git -C hcc ls-files | grep '^config/' && echo "a config/ prefix is left: remap it"
```

and validate each node policy with the helper
(`hlctrl-priv check-policy --no-owner-check hcc/nodes/<host>/policy.yaml`
on a node, or in the dev container).

## 3. Credentials

Gitea tokens belong to a user, not to a repo, so the boundary is which repos
that user can see.

1. **Reader account.** Create a Gitea user (e.g. `hlctrl-config-reader`), add
   it to `homelab-ctrl-config` as a **read** collaborator, and to nothing else.

2. **Server config token.** As the reader, create a token with scope
   `read:repository` only. It becomes `HL_CONFIG_TOKEN_FILE` on the server.

3. **Node tokens.** As the reader, one `read:repository` token per node (so one
   can be revoked alone). `policy.sync` fetches over HTTPS through git's
   credential store, so these are tokens, not SSH deploy keys. On each node,
   as root:

   ```bash
   install -d -m 0700 /root/.config/git
   umask 077
   printf 'https://hlctrl-config-reader:%s@git.example.org\n' "$TOKEN" \
     > /root/.config/git/credentials-hlctrl-config
   chmod 0600 /root/.config/git/credentials-hlctrl-config
   ```

   Leave `/root/.config/git/credentials-hlctrl-state` in place until step 9.

4. **State token.** The server's `HL_STATE_TOKEN` must not be authorized on
   `homelab-ctrl-config` at all. If it belongs to the owner (who
   can write every repo) or to any user with access to the config repo, replace
   it: a dedicated user with write access to `homelab-state` only, token scope
   `write:repository`. Check from anywhere:

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: token $STATE_TOKEN" \
     https://git.example.org/api/v1/repos/example-org/homelab-ctrl-config
   # must print 404
   curl -s -o /dev/null -w '%{http_code}\n' -X PUT -H "Authorization: token $CONFIG_TOKEN" \
     -H 'Content-Type: application/json' -d '{"content":"eA=="}' \
     https://git.example.org/api/v1/repos/example-org/homelab-ctrl-config/contents/probe
   # must print 403 or 404 (never 201)
   ```

   The server refuses to start when `HL_STATE_TOKEN` and `HL_CONFIG_TOKEN` are
   the same token; it cannot tell whether two different tokens reach the same
   repo, which is what the checks above are for.

## 4. Webhook on the new repo

On `homelab-ctrl-config` → Settings → Webhooks → Gitea: target
`https://<server>/webhook/gitea` (the same URL as the state repo's), content
type `application/json`, a **new** secret (it becomes
`HL_CONFIG_WEBHOOK_SECRET_FILE`), trigger *Push events*, branch filter
`master`. Keep the existing `homelab-state` webhook and its secret
(`HL_STATE_WEBHOOK_SECRET_FILE`).

Deliveries fail (`401`/`403`/`503`) until step 7: expected, and harmless.

## 5. Ansible variables

In the config repo's `ansible/` (formerly `config/ansible/` of `homelab-state`),
`group_vars/hlctrl_nodes.yml`:

| Remove | Add |
|---|---|
| `hlctrl_priv_state_repo_url` | `hlctrl_priv_config_repo_url: https://git.example.org/example-org/homelab-ctrl-config.git` |
| `hlctrl_priv_state_git_credentials` (if set) | nothing: `hlctrl_priv_config_git_credentials` must stay at its default |
| `hlctrl_priv_state_dir` (if set) | `hlctrl_priv_config_dir` (only if not `/var/lib/hlctrl-config`) |

Set `hlctrl_priv_version` / `hlctrl_priv_sha256` to the new release. The role
refuses to run while any `hlctrl_priv_state_*` variable is still defined.
Commit and push to `homelab-ctrl-config` (no apply happens yet: nothing reads
it).

## 6. Nodes, one at a time

From the repository root of `homelab-ctrl`, after `hlctrl config sync`:

```bash
INV="$(hlctrl config path)/ansible/inventory"
ansible-playbook -i "$INV" packaging/ansible/deploy.yml --ask-become-pass --check --diff --limit <node>
ansible-playbook -i "$INV" packaging/ansible/deploy.yml --ask-become-pass --limit <node>
```

Why this never leaves the node without a valid policy:

- The role clones `homelab-ctrl-config` (shallow, sparse to `/nodes/<host>/`)
  into `/var/lib/hlctrl-config`, runs `hlctrl-priv check-policy` on the node's
  file and asserts its `peer_uid` **before** it rewrites the drop-in that
  points `HLCTRL_POLICY_PATH` at the new file. A failure there stops the play
  with the drop-in still naming `/var/lib/hlctrl-state/config/nodes/<host>/policy.yaml`.
- The old clone is not touched, so a rollback is the drop-in alone.
- The new helper binary loads whichever file the drop-in names; only
  `policy.sync` uses the new credentials path. Until step 7 an old-server
  `policy.sync` against the old clone fails (wrong credential for
  `homelab-state`) and leaves the policy as it is — fail closed.

Check the node before the next one:

```bash
hlctrl privileges --check --node <node>   # its digest …
sha256sum "$(hlctrl config path)/nodes/<node>/policy.yaml"   # … must equal this
```

Then the remaining nodes (`--limit` dropped). NixOS nodes: change `policyPath`
to `/var/lib/hlctrl-config/nodes/<host>/policy.yaml`, set `configRepoUrl` so the
helper clones the config repo itself (root-owned, sparse to `/nodes/<host>/`) on
its first `policy.sync`, and place the credentials file from step 3.

## 7. Server

Redeploy `hlctrl-mcp` on the new release with, in addition to its current
environment:

| Variable | Value |
|---|---|
| `HL_CONFIG_REPO` | a new path on the persistent volume, different from `HL_STATE_REPO` (the server refuses one directory for both) |
| `HL_CONFIG_URL` | `https://git.example.org/example-org/homelab-ctrl-config.git` |
| `HL_CONFIG_TOKEN_FILE` | the server config token (step 3.2) |
| `HL_CONFIG_WEBHOOK_SECRET_FILE` | the new webhook secret (step 4) |
| `HL_CONFIG_WEBHOOK_REPO` | only when `HL_CONFIG_URL` does not end in `example-org/homelab-ctrl-config(.git)` |
| `HL_STATE_TOKEN_FILE` | the dedicated state token, if step 3.4 replaced it |
| `HL_STATE_WEBHOOK_REPO` | only when `HL_STATE_URL` is unset or does not name `example-org/homelab-state` |

At startup the server clones the config repo, loads `server.yaml` (same bytes
as before, so the same policy; the last-good copy under
`HOMELAB_MCP_STATE_DIR` keeps its name), pulls the state clone, then reconciles
every node against `nodes/<host>/policy.yaml` — the same bytes the nodes hold
after step 6, so each node is `skipped`.

Check `/healthz`: `checks.config_repo` and `checks.state_repo` `ok`,
`checks.server_config` `file`, `last_apply` (delivery `startup`) `ok`,
`last_state_pull` `ok`.

## 8. Verify both webhooks

- Push a comment-only change to one `nodes/<host>/policy.yaml` in
  `homelab-ctrl-config`: the delivery answers 200, `/healthz` `last_apply` shows
  a `policy_sync` `ok` for that host, the audit log a `config/apply` row.
- Add a changelog entry (any tool with a `reason`): the server pushes it to
  `homelab-state`, the delivery answers 200, `last_state_pull` moves, and
  `last_apply` does not.
- Gitea's delivery log for both hooks shows no `401`/`403`.

## 9. Clean up (only after every node and the server run the new release)

1. As the admin, remove `inventory/` and `config/` from `homelab-state` and
   push. Before step 7 this would have left the old server without an
   inventory; after it, nothing reads them.
2. On each node: `rm -rf /var/lib/hlctrl-state` and
   `rm -f /root/.config/git/credentials-hlctrl-state`; revoke those tokens in
   Gitea.
3. Revoke the old state token if step 3.4 replaced it.
4. Point any script still using `$(hlctrl state path)/config/...` at
   `$(hlctrl config path)/...`.

## Rollback

- **Before step 9:** redeploy the server on the previous release tag with its
  previous environment, and on nodes re-run the previous role version with the
  `hlctrl_priv_state_*` variables (the drop-in goes back to
  `/var/lib/hlctrl-state`, which is still there). `homelab-state` still holds
  `inventory/` and `config/`.
- **After step 9:** restore `inventory/` and `config/` in `homelab-state` with
  `git revert` of the cleanup commit first, then as above.
