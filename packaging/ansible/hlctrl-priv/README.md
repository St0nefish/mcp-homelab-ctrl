# hlctrl-priv Ansible role (Ubuntu)

Installs the `hlctrl-priv` node helper: the pinned static binary, the `hlctrl` user, the
systemd units from `packaging/systemd/`, the sshd Match block from
`packaging/sshd/50-hlctrl.conf`, the sysctl, the policy and root's registry auth.

The role reads the units and the sshd block through `{{ role_path }}/../../`, so it must be
used from this repository's layout (a checkout or a submodule, e.g. `roles_path` pointing at
`packaging/ansible`); copying the role directory alone breaks it.

## Variables

| Variable | Default | Purpose |
|---|---|---|
| `hlctrl_priv_version` | required | `X.Y.Z` of the release to install |
| `hlctrl_priv_sha256` | required | sha256 of the binary (the release's `.sha256` file) |
| `hlctrl_priv_public_key` | required unless the templated policy has `update.public_key` | the Ed25519 key releases are signed with: standard base64 of the raw 32-byte public key, the format of the policy's `update.public_key` (equal to it when both are set) and of each release's `hlctrl-priv-release-key.pub` asset. Pin it out of band (`packaging/README.md`, "The release key"), not from the release being installed. The binary is downloaded beside the installed one, and its `.sig` (the URL plus `.sig`) must verify under this key on the node (`files/verify-signature.sh`, OpenSSL 3) before it is moved into place; an installed binary with the pinned checksum is not downloaded again, but its signature is still checked. A failure leaves the installed binary as it was |
| `hlctrl_priv_releases_url` | `https://github.com/St0nefish/mcp-homelab-ctrl/releases/download` | the GitHub releases download base; the binary is the asset of release `v<hlctrl_priv_version>` under it. Change it only for a fork or a mirror with the same layout |
| `hlctrl_priv_url` | `<hlctrl_priv_releases_url>/v{{ hlctrl_priv_version }}/hlctrl-priv-x86_64-unknown-linux-musl` | download location (`https` only); the signature is this URL plus `.sig`. The download sends no credentials |
| `hlctrl_priv_uid` | required | uid and gid of `hlctrl`; must equal `peer_uid` in the policy |
| `hlctrl_priv_authorized_keys` | `[]` | controller public keys, each installed with `restrict,from="<hlctrl_priv_allowed_sources>"` |
| `hlctrl_priv_allowed_sources` | required | non-empty list of addresses or CIDR ranges the controller connects from, joined into each key's `from=`; a key used from anywhere else is refused. Set it to the networks the controller connects from, e.g. the LAN plus a VPN range such as `100.64.0.0/10` |
| `hlctrl_priv_policy` | required unless `hlctrl_priv_policy_repo_url` is set | the policy file text, written to `/etc/hlctrl/policy.yaml` (root:root 0444, validated with `hlctrl-priv check-policy`) |
| `hlctrl_priv_policy_repo_url` | `""` | when set, the policy is not templated: the role installs git, clones this repo (`homelab-state`) as root to `hlctrl_priv_config_dir` (shallow and sparse, see Policy-repo mode), validates `nodes/<inventory_hostname>/policy.yaml` in it and points the helper at that file (`HLCTRL_POLICY_PATH`, with `HLCTRL_CONFIG_DIR` and `HLCTRL_CONFIG_URL` from this variable and `hlctrl_priv_config_dir`, in `hlctrl-priv@.service.d/20-policy-path.conf`; the helper clones the repo itself only when the clone is missing, which the role has already made) |
| `hlctrl_priv_policy_git_credentials` | `/root/.config/git/credentials-hlctrl-config` | git-credentials file with a read-only token for the homelab-state repo; the operator places it on the node (root, 0600 or 0400; a symlink to such a file, as agenix installs, is accepted) and the role only checks it is there. The helper's `policy.sync` reads this exact path, so the role refuses any other value |
| `hlctrl_priv_config_dir` | `/var/lib/hlctrl-config` | where the homelab-state repo is cloned (root:root 0755) |
| `hlctrl_priv_policy_signers` | `[]` | `allowed_signers` lines, one per SSH key whose signed commits endorse the node policy: `<principal> namespaces="git" <key type> <base64 key>`. Non-empty (needs `hlctrl_priv_policy_repo_url`, asserted; each entry one non-blank line) installs `/etc/hlctrl/allowed_signers` (root:root 0644, replaced on every run, so the list is the whole pin) and `openssh-client`, and turns on signature verification in the helper's `policy.sync` (Policy-repo mode). Several lines let an old and a new key overlap during rotation. Empty leaves the node as it is: no file is installed and an installed one is not removed (delete it as root to turn verification off) |
| `hlctrl_priv_registry_auth_json` | unset | docker `config.json` text for root, written to `/root/.docker/config.json` (0600); keep it in a vault |
| `hlctrl_priv_binary_path` | `/usr/local/libexec/hlctrl-priv` | install path; written into the unit's `ExecStart` and the sshd block's `ForceCommand <path> relay` |

The `hlctrl` user's shell is `/bin/sh`: sshd runs `ForceCommand` through the login shell,
and the Match block makes the relay the only thing that runs. After writing the sshd
drop-in the role checks, with `sshd -T -C user=hlctrl,...`, that every keyword of the block
is in effect (`ForceCommand <path> relay`, every forwarding off, no TTY, no user rc), and that
the block does not apply to another user.

The variables `hlctrl_priv_config_repo_url`, `hlctrl_priv_config_git_credentials`,
`hlctrl_priv_state_repo_url`, `hlctrl_priv_state_git_credentials` and `hlctrl_priv_state_dir`
are refused; the node policy lives in the homelab-state repo, so use
`hlctrl_priv_policy_repo_url` and `hlctrl_priv_policy_git_credentials` (and
`hlctrl_priv_config_dir` when not at its default)
(`docs/decisions/two-caller-roles-upgrade.md`). `hlctrl_priv_registry_base` is refused as
well: set `hlctrl_priv_releases_url` (or leave its default) or `hlctrl_priv_url`.

## Self-update policy block

The policy may carry an `update` section for the helper's `helper.update` op (`releases_url`,
the GitHub releases download base; `public_key` of the Ed25519 key releases are signed with;
`channel`; see `packaging/policy.example.yaml`). The role has no variable for it: the template is
`{{ hlctrl_priv_policy }}` verbatim, and in policy-repo mode the policy is the node's file in
the homelab-state repo, so the block is written into that text and nothing else is needed. The role
also does not place the optional `/root/.config/hlctrl/registry-token` that `helper.update`
sends to a release server that needs a token (a public GitHub release needs none);
`hlctrl_priv_registry_token` is only for root's container registry auth. A helper without
`helper.update` is updated with `packaging/ansible/update-binary.sh`.

## Policy-repo mode

With `hlctrl_priv_policy_repo_url` set, a push to the homelab-state repo that changes
`nodes/<inventory_hostname>/` is the policy deploy. The role clones the repo with `--depth 1 --filter=blob:none --sparse`
and runs `git sparse-checkout set --no-cone /nodes/<inventory_hostname>/`, so the node holds
only its own directory. A clone that is not shallow and sparse is
removed and cloned again. The git credentials are passed to each command and never stored
in the clone's `.git/config`, through the same get-only credential helper `policy.sync`
uses (it answers `get` from the credentials file and ignores `store` and `erase`), so git
never rewrites or erases the file.

No timer runs on the node. The server's webhook, on a homelab-state change under
`nodes/<host>/`, calls the helper's `policy.sync` op: the helper runs `git fetch` in the clone with the
credentials file (read by a get-only credential helper, so git never rewrites or erases
it), requires the fetched commit to descend from the installed one, validates the fetched
node policy as `check-policy` does and requires its `peer_uid` to be the running policy's,
and only then runs `git reset --hard <fetched commit>` and reads the file back. A rewound
branch, a `peer_uid` change, or a git lock file left in the clone's `.git` is refused and
needs a step by hand on the node (`docs/filesystem-privileges.md`, clone mode). Only the
human admin writes the policy files (`nodes/<host>/policy.yaml`, with `inventory/` and
`server.yaml`). The server's token can push to the repo, but the server and the CLI commit only
under `changes/`, `baseline/` and `proposals/`, a guard in their code. The nodes' credentials are
read-only tokens (or deploy keys) for the homelab-state repo, so a node holds no write access to
it. The helper reads the
policy once per connection, so the new file takes effect on the next one. The server
compares policy digests at startup and re-syncs a node that differs; a webhook contacts
only the nodes whose own `nodes/<host>/` changed, plus those whose sync failed in
the previous webhook. A policy `check-policy` refuses is never applied: the live policy
stays as it was. A node's helper must serve `policy.sync`; one that does not is updated
(`packaging/ansible/update-binary.sh`), and until then a policy
push does not reach it.

**Signed policy.** With `hlctrl_priv_policy_signers` set, `policy.sync` also checks the
commit's authorship, after the ancestry check and before anything else: it installs the
fetched commit only if its `nodes/<inventory_hostname>/` tree equals the installed one, or
equals the tree of a non-merge commit in `installed..fetched` that touches that directory and
carries an SSH signature from a listed key (`ssh-keygen -Y verify -n git`, so every line needs
`namespaces="git"`). The controller's own unsigned `changes/` and `baseline/` commits pass,
since they change nothing under the node's directory. A signature endorses the whole
directory as it is in that commit. The first clone is deepened before the check. The helper
never writes `/etc/hlctrl/allowed_signers`; the role does. A commit no listed key signed is
refused (`validation_failed`, reason `commit_signature`) and the live policy stays as it was;
a file that is empty, not root-owned or group- or other-writable is refused (`denied`, rule
`config_signers`). Both bind every caller (a floor of the helper), and neither needs a
node-policy edit or ssh: push a commit that touches `nodes/<host>/`, signed by a listed key,
or redeploy the list. To rotate, list both keys, deploy, start signing with the new key, then
remove the old line and deploy again; to recover from a lost key, deploy a list without it
and with its replacement. A squash merge made by Gitea is not signed by a listed key, so
merge without squash or sign what lands on the branch. The admin's signing setup
(`ssh-keygen -t ed25519`, `gpg.format ssh`, `user.signingkey`, `commit.gpgsign`) is in
`docs/setup.md`, Stage 1.

The helper requires the file and every directory above it, up to `/`, to be root-owned and
not group- or other-writable, so the clone must stay root's; never edit it by hand. Setting the variable back to empty removes the drop-in, so the helper
reads `/etc/hlctrl/policy.yaml` again; the clone stays until removed by hand.

The templated policy is installed as `/etc/hlctrl/policy.yaml`. The helper reads policy only
from a path ending `.yaml` or `.yml`; `update-binary.yml` stops before replacing the binary
when the installed drop-in does not name one.

## Handlers

`hlctrl-priv daemon-reload`, `hlctrl-priv restart socket`, `hlctrl-priv reload sshd`.

## Example

```yaml
- hosts: nodes
  become: true
  roles:
    - role: hlctrl-priv
      vars:
        hlctrl_priv_version: "X.Y.Z"
        hlctrl_priv_sha256: "{{ vault_hlctrl_priv_sha256 }}"
        hlctrl_priv_public_key: "REPLACE-WITH-44-CHARACTERS-OF-BASE64="
        hlctrl_priv_uid: 990
        hlctrl_priv_authorized_keys: ["ssh-ed25519 AAAA... controller"]
        hlctrl_priv_allowed_sources: ["192.168.1.0/24", "100.64.0.0/10"]
        hlctrl_priv_policy: "{{ lookup('file', 'policy/' ~ inventory_hostname ~ '.yaml') }}"
        hlctrl_priv_registry_auth_json: "{{ vault_root_docker_config }}"
```
