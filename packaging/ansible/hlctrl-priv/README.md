# hlctrl-priv Ansible role (Ubuntu)

Installs the `hlctrl-priv` node helper: the pinned static binary, the `hlctrl` user, the
systemd units from `packaging/systemd/`, the sshd Match block from
`packaging/sshd/50-hlctrl.conf`, the sysctl, the policy and root's registry auth.

The role reads the units and the sshd block from `../../systemd/` and `../../sshd/`, so it
must be used from this repository's layout (e.g. `roles_path` pointing at
`packaging/ansible`).

Requirement: run the role from this repository (a checkout or a submodule). It reads the
units and the sshd block through `{{ role_path }}/../../`, so copying the role directory
alone breaks it.

## Variables

| Variable | Default | Purpose |
|---|---|---|
| `hlctrl_priv_version` | required | `X.Y.Z` of the release to install |
| `hlctrl_priv_sha256` | required | sha256 of the binary (the release's `.sha256` file) |
| `hlctrl_priv_url` | Gitea generic registry URL for `hlctrl-priv/{{ hlctrl_priv_version }}/hlctrl-priv-x86_64-unknown-linux-musl` | download location |
| `hlctrl_priv_registry_token` | unset | token for the download, sent as `Authorization: token <value>` |
| `hlctrl_priv_uid` | required | uid and gid of `hlctrl`; must equal `peer_uid` in the policy |
| `hlctrl_priv_authorized_keys` | `[]` | controller public keys, each installed with `restrict,from="<hlctrl_priv_allowed_sources>"` |
| `hlctrl_priv_allowed_sources` | required | non-empty list of addresses or CIDR ranges the controller connects from, joined into each key's `from=`; a key used from anywhere else is refused. Set it to the LAN plus the Tailnet (`100.64.0.0/10`) |
| `hlctrl_priv_policy_toml` | required | the policy file text, written to `/etc/hlctrl/policy.toml` (root:root 0444, validated with `hlctrl-priv check-policy`) |
| `hlctrl_priv_registry_auth_json` | unset | docker `config.json` text for root, written to `/root/.docker/config.json` (0600); keep it in a vault |
| `hlctrl_priv_binary_path` | `/usr/local/libexec/hlctrl-priv` | install path; written into the unit's `ExecStart` and the sshd block's `ForceCommand <path> relay` |

The `hlctrl` user's shell is `/bin/sh`: sshd runs `ForceCommand` through the login shell,
and the Match block makes the relay the only thing that runs. After writing the sshd
drop-in the role checks, with `sshd -T -C user=hlctrl,...`, that every keyword of the block
is in effect (`ForceCommand <path> relay`, every forwarding off, no TTY, no user rc), and that
the block does not apply to another user.

## Handlers

`hlctrl-priv daemon-reload`, `hlctrl-priv restart socket`, `hlctrl-priv reload sshd`.

## Example

```yaml
- hosts: nodes
  become: true
  roles:
    - role: hlctrl-priv
      vars:
        hlctrl_priv_version: "0.3.0"
        hlctrl_priv_sha256: "{{ vault_hlctrl_priv_sha256 }}"
        hlctrl_priv_uid: 990
        hlctrl_priv_authorized_keys: ["ssh-ed25519 AAAA... controller"]
        hlctrl_priv_allowed_sources: ["192.168.1.0/24", "100.64.0.0/10"]
        hlctrl_priv_policy_toml: "{{ lookup('file', 'policy/' ~ inventory_hostname ~ '.toml') }}"
        hlctrl_priv_registry_auth_json: "{{ vault_root_docker_config }}"
```
