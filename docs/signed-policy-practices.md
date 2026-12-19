# Signed node policy: best practices

How to operate signed node policy day to day. The mechanism, the rule and the rotation
steps are in [`setup.md`](setup.md), *Signing node policy*; the reasoning is in
[`decisions/signed-node-policy.md`](decisions/signed-node-policy.md). This page is for the
admin who pushes `<state-repo>`. Placeholders: `<host>` (a node), `<state-repo>` (the
state repository), `<signing-key>` (the signing key's path).

## The rule

A node that pins signing keys installs a `nodes/<host>/` change only when a pinned key
signed it. Commits that change nothing under `nodes/<host>/` (`changes/`, `baseline/`,
`inventory/`, `ansible/`) need no signature.

A refusal never damages anything: the live policy stays as it was. The sync answers
`validation_failed`, reason `commit_signature`, and a signed commit touching
`nodes/<host>/` on top clears it. A damaged pin file (empty, not root-owned, group- or
other-writable) answers `denied`, rule `config_signers`, and stops every sync on that node
until the file is fixed.

## Sign every commit going forward

1. Use one dedicated signing clone of `<state-repo>` for pushes that touch `nodes/`.

2. Set three things in it:

   ```bash
   git config gpg.format ssh
   git config user.signingkey <signing-key>.pub   # the .pub path
   git config commit.gpgsign true
   ```

3. Give every new clone, machine, agent and devbox the same three settings before it commits
   under `nodes/`.

4. Before pushing, check the commit: `git cat-file -p HEAD | grep -c 'BEGIN SSH SIGNATURE'`
   prints `1`; `0` means unsigned.

5. After pushing, check the controller's audit log with `homelab_audit_list` (tool
   `config/apply`, op `policy_sync`). A synced node shows `decision` `allow` with
   `target.outcome` `ok` and the new `target.digest`; a refusal shows `decision` `deny`
   with the reason.

### Check before every push

Install a `pre-push` hook in the signing clone. It refuses a push that contains an unsigned
non-merge commit touching `nodes/`. Save as `.git/hooks/pre-push`, mode 0755:

```bash
#!/bin/sh
# Refuse to push unsigned commits that touch nodes/.
zero=0000000000000000000000000000000000000000
bad=0
while read -r _ local_sha _ remote_sha; do
  [ "$local_sha" = "$zero" ] && continue            # a branch delete
  if [ "$remote_sha" = "$zero" ]; then range="$local_sha --not --remotes"
  else range="$remote_sha..$local_sha"; fi
  for c in $(git rev-list --no-merges $range); do
    git diff-tree --root --no-commit-id --name-only -r "$c" -- nodes/ | grep -q . || continue
    git cat-file -p "$c" | grep -q 'BEGIN SSH SIGNATURE' && continue
    echo "pre-push: unsigned commit $c touches nodes/" >&2
    bad=1
  done
done
exit $bad
```

A hook lives in one clone; install it in each signing clone. Merge commits are not checked:
the node accepts a merge whose `nodes/<host>/` tree equals a signed commit's.

## Rebase and merge pitfalls

- `git pull --rebase` re-signs your commits only when `commit.gpgsign` is set. Repeat the
  `grep -c` check after a rebase.
- A squash merge made by the forge creates an unsigned commit, and its `nodes/<host>/` change is
  refused. Merge without squash, or sign what lands on the branch. (The setup docs mark this
  flow as unconfirmed against a deployed repo; try it once on the pilot node.)
- A signature endorses the whole `nodes/<host>/` directory as it is in that commit, not only
  your diff. Read the tree (`git diff <installed-commit> HEAD -- nodes/<host>/`) before
  signing on top of someone else's commit.
- The controller and other automation push under `changes/` concurrently, so a push to
  `<state-repo>` often needs `git pull --rebase` first. Those commits need no signature.

## Rollout order

1. Update every node's helper to a release that supports signed policy before pinning
   (`hlctrl privileges --status` shows each helper's version). A helper that predates the
   feature does not know it, so it never verifies and nothing tells you.
2. Pin on one pilot node (`hlctrl_priv_policy_signers`, or `policySigners` on NixOS).
3. On the node, check `/etc/hlctrl/allowed_signers` is a regular file, `root:root`, mode
   0644, and `/etc/hlctrl` and `/etc` are root-owned and not group- or other-writable.
4. Prove an accepted change: make a signed, comment-only commit under `nodes/<host>/`, push
   it, and confirm the node's policy digest (sha256 of the policy file's bytes) changed.
   Pinning alone does not re-check the policy a node already holds; this commit installs
   under verification.
5. Prove a refusal: push a harmless, unsigned, comment-only commit under `nodes/<host>/`.
   The live digest must not change, and the audit log shows the refusal.
6. Recover with a signed commit on top. A signed revert of the comment works and returns the
   tree to the earlier state.
7. Repeat steps 2 to 4 on the other nodes, one at a time.

## Key care

- Use a dedicated Ed25519 signing key, separate from every login key.
- Keep the private key in the signing account's `~/.ssh`, mode 0600. A key without a
  passphrase signs unattended, but anyone who can read that account can sign policy. A
  passphrase plus `ssh-agent` closes that, at the cost of an unlock per session.
- Back the private key up in your secret manager.
- Rotate: list the old and new keys together on every node and redeploy, start signing with
  the new key, and remove the old line once every node has synced a commit signed by the new
  key.
- Lost or compromised key: redeploy the signer list without it (and with its replacement),
  then push a signed commit under `nodes/<host>/`. If the key was stolen, review what it
  signed since your last review.
- Emergency only: deleting `/etc/hlctrl/allowed_signers` as root turns verification off on
  that node. Tell the other admins first.

## New nodes

- Put the signer pin in the node's configuration from day one (Ansible
  `hlctrl_priv_policy_signers`, NixOS `policySigners`). A node without it silently accepts
  unsigned policy.
- Keep the signer list in one shared place (Ansible `group_vars`, a shared NixOS module) so
  it cannot drift per node.

## Ansible deployment notes

- `ansible-playbook --check` fails the sshd assertion, because the validation tasks that
  feed it are skipped in check mode. This is an artifact of check mode, not a real failure.
- Set `hlctrl_priv_public_key` in `group_vars` so no `-e` flags are needed. It is the release
  key: the content of the `hlctrl-priv-release-key.pub` asset every release publishes, the
  same value as each node policy's `update.public_key`. Pin it out of band, once: a key
  served beside the binary protects only later updates, not the first install, so compare it
  with a copy from another channel before you trust it (`packaging/README.md`, *The release
  key*). The binary comes from the GitHub release by default (`hlctrl_priv_releases_url`);
  set that or `hlctrl_priv_url` only for a fork or a mirror.
- Keep `hlctrl_priv_version` and `hlctrl_priv_sha256` in `group_vars` current. The role
  installs the pinned binary whenever the installed binary's checksum differs from
  `hlctrl_priv_sha256`, so a pin left behind an updated helper downgrades it on the next
  run, and a helper that predates signed policy drops verification.
