# Helper self-update from GitHub releases: upgrade steps

> **Point-in-time record.** The steps that move a node whose policy has an `update:` section
> naming a generic package registry (`update.registry_url`) to the release that downloads
> from GitHub releases (`update.releases_url`). The living specs (`packaging/README.md`,
> `docs/setup.md`, §11.2 of `node-privileged-helper.md`) describe the resulting system.
> Nodes without an `update:` section need none of this.

## What changed

- The node policy's `update.registry_url` is a retired key: a policy that sets it fails to
  load and the load error names `update.releases_url`, the GitHub releases download base
  (`https://github.com/<owner>/<repo>/releases/download`). The helper downloads the asset
  `hlctrl-priv-x86_64-unknown-linux-musl` of release `v<version>` and follows GitHub's one
  redirect to its asset storage host, and no other.
- Each release publishes `hlctrl-priv-release-key.pub`, the public key the binary is signed
  with, in the form `update.public_key` takes.
- The Ansible role and `update-binary.yml` refuse `hlctrl_priv_registry_base`; the default
  `hlctrl_priv_releases_url` is the project's GitHub releases. The binary download sends no
  credentials. `update-binary.sh` finds the latest version from GitHub
  (`HLCTRL_GITHUB_REPO`) and refuses the `HLCTRL_REGISTRY_*` variables.

## Steps, per node (admin)

A helper that predates this release refuses a policy with `releases_url` (an unknown key),
and this release refuses one with `registry_url`, so the policy and the binary cannot change
in one step:

1. Remove the `update:` section from the node's policy (both releases accept a policy
   without it) and let it reach the node (`policy.sync`, or the role).
2. Install this release's binary with `packaging/ansible/update-binary.sh --version X.Y.Z`
   (its `check-policy` passes, since the policy has no `update:` section).
3. Pin the release key out of band (`packaging/README.md`, *The release key*); confirm it
   equals the node's current `public_key` if the signing key did not change.
4. Add the section back with `releases_url` and the pinned `public_key`.
5. In the Ansible inventory, replace `hlctrl_priv_registry_base` with nothing (the default)
   or `hlctrl_priv_releases_url`, and point `hlctrl_priv_sha256`'s lookup at the GitHub
   release's `.sha256`.

**(unverified)** Not run against a live node; the steps follow from the load rules above.
