# Signed node policy: verifying commits in `policy.sync`

Point-in-time record of the design behind Gitea issue #210. The living specs
([`node-privileged-helper.md`](../node-privileged-helper.md), section 11.2 `policy.sync`;
[`../filesystem-privileges.md`](../filesystem-privileges.md), clone mode;
[`../setup.md`](../setup.md), the admin signing workflow) describe the behaviour as built;
this record holds the reasoning and the alternatives that were weighed, so it may mention
what the living specs may not.

## Problem

A node's policy is `nodes/<host>/policy.yaml` in the state repo `homelab-state`. The helper's
`policy.sync` op fetches the repo and installs whatever fast-forwards the installed commit,
after checking that the file is valid. It cannot tell who wrote it. The only trust root left
for node policy was therefore the forge: anyone who can push to `homelab-state` (a stolen
admin token, a stolen server token, a compromised Gitea) can widen what the root helper
permits on every node (roots, `fs.allow_paths`, the `update.public_key`).

The server's write guard (`GitRepo::land_tool_commit`) already keeps the controller itself
off the configuration; this closes the gap for everything else that can reach the repo.

## Decision

Each node pins one or more SSH signing keys in `/etc/hlctrl/allowed_signers`. When the file
is present, `policy.sync` installs a fetched commit only if the `nodes/<host>/` content it
installs is endorsed by a signature from a pinned key. Details of the behaviour are in the
living specs; the points below are the choices and why.

**The caller this binds.** Both. It sits in the node helper under the floor's item 7,
*Helper integrity* (`docs/decisions/two-caller-roles.md`, "The floor"): the config-clone
trust checks the helper already applies to every role, and the helper's own files, one of
which is now the signers file. No role-specific rule is added, and the owner needs neither a
node-policy edit nor ssh to get past a refusal:

- A refusal for a commit that is not signed (`validation_failed`, reason
  `commit_signature`) is cleared by pushing a commit that touches `nodes/<host>/` and is
  signed by a pinned key. Signing is the admin's normal workflow.
- A lost or rotated key is an Ansible or Nix redeploy of one file, which needs no repo and
  no helper op. Removing the file turns verification off.

## The verification rule

Let `H` be the host named in the configured policy path. `policy.sync` accepts the fetched
commit `fetched` when either:

1. the tree id of `fetched:nodes/H` equals the tree id of `installed:nodes/H` (nothing under
   the node's directory changed, so unsigned commits elsewhere, such as the controller's own
   `changes/` and `baseline/` commits, pass), or
2. that tree id equals the `nodes/H` tree of some non-merge commit in `installed..fetched`
   that touches `nodes/H/` and carries a valid signature from a pinned key. Which commit
   that is does not matter; there is no "newest by date".

### Alternative: every touching non-merge commit must be signed

The issue's wording is: every non-merge commit that touches `nodes/**` between the installed
commit and the fetched one must be signed. It was rejected for two reasons.

- **The evil-merge hole.** A merge commit is not a non-merge commit, so it is not checked.
  A merge can resolve a conflict, or be crafted, so that `nodes/H/` ends up with content no
  signed commit ever held, while adding no non-merge commit to the range that touches the
  directory. Under that rule an unsigned merge rewrites the policy and passes. Tree equality
  compares what is installed, not who authored the path to it, so the merge's result has to
  equal a tree a pinned key signed.
- **Permanent poisoning.** One unsigned commit touching `nodes/H/` blocks every later sync,
  because every later fetch still contains it. Removing it rewrites history, which breaks the
  fast-forward requirement, so the recovery is root on every affected node. Under tree
  equality the recovery is one signed commit on top: its tree is what is installed, and the
  unsigned commit beneath it is irrelevant.

The issue's acceptance cases still hold: an unsigned or wrongly signed commit that changes
`nodes/**` is refused, and unsigned commits that do not touch `nodes/H/` are accepted.

### Trade-offs of tree equality

- **A signature endorses the whole `nodes/H/` tree at that commit**, not the diff of the
  commit. An admin who signs a commit on top of an unreviewed, unsigned change to the same
  directory endorses that change. The mitigation is process, not code: review what is in the
  tree before signing.
- **A rollback inside the range is accepted.** If the range holds two admin-signed states of
  `nodes/H/`, a fetched commit whose tree equals the older one is accepted (it equals a
  signed commit's tree). That is within the admin's own signatures; a state the admin never
  signed cannot be installed.
- **A signed commit that was never merged can be installed.** The endorsing commit has to
  be in `installed..fetched`, not on the first-parent line, because a PR merged without
  squash carries its signed commits only on the merge's second parent. An unsigned merge
  that brings a signed commit from a side branch (an abandoned draft, say) into the range,
  with the same `nodes/H/` tree, is therefore accepted. It is still a state the admin
  signed; a state the admin never signed cannot be installed. Someone who can push to the
  state repo can pick among the admin's signed states, not write a new one. Delete branches
  that hold signed states you do not want installable, and treat a signed commit as an
  endorsement of its tree for as long as the commit exists in the repository.
- **The policy a node already holds is trusted.** Verification covers what a sync changes.
  A fetched commit whose `nodes/H/` tree equals the installed one passes, so a node that
  gets the pin after its clone was made (or whose clone the Ansible role seeded with a plain
  `git clone`) keeps whatever policy it holds until a signed commit changes the directory.
  Provisioning is the admin's own act, as installing the pin is; after enabling the pin on a
  node, compare its policy digest with the commit you reviewed, or push a signed commit
  under `nodes/<host>/` to have it installed under verification. Only a first clone made by
  the helper's own bootstrap is verified from the start.
- It does not check who pushed, only what the tree is. A pinned-key holder is trusted for
  the whole directory.

## Per-commit signatures against a detached signature over the file

The alternative was a detached signature over `policy.yaml` itself (for example a
`policy.yaml.sig` beside it, or a signed digest the server relays).

| | Per-commit signatures (chosen) | Detached signature over the file |
|---|---|---|
| What it covers | The whole `nodes/H/` tree at a commit | The one file's bytes (and nothing else under `nodes/H/`) |
| Admin workflow | Normal `git commit -S`; nothing new to run | A signing step after every edit, and a second file to commit |
| Merge commits | Fine under tree equality when the tree equals a signed commit's | No issue: the file is what is checked, not the history |
| Rotation | Edit one file on each node; old commits stay valid while the old key is listed | Re-sign the current file on rotation, or accept old signatures only while the old key stays pinned |
| Failure modes | An unsigned squash commit on the branch is refused until a signed one lands on top | A forgotten or stale `.sig` blocks the sync, and a valid old `.sig` plus an old policy replays a rollback with no ordering at all |
| Replay of an older file | Bounded by `installed..fetched` and the fast-forward requirement | An old file with its old signature always verifies; the fast-forward requirement is the only guard |
| Tooling | `ssh-keygen -Y verify` on the commit's own signature, the format git already writes | Signature format and signing tool to design and document |

Per-commit signatures were chosen because they are what a signing admin already produces
with `commit.gpgsign true`, the history keeps its own audit trail, and replay is bounded by
the same fast-forward and range checks the sync already makes. The detached design covers
only one file, which is not wrong for a node whose directory holds only `policy.yaml`, but
it adds a second artifact to keep in step and no ordering.

## SSH signatures, not GPG

Only SSH signatures (`ssh-keygen -Y`) are accepted. GPG needs a keyring on every node, a trust
database and `gpg`'s own program and home-directory handling, which sit badly with a helper
that builds every child from a resolved absolute program and a cleared environment
(`exec::Cmd`). SSH signing needs one text file of public keys, the same Ed25519 family the
release key uses, and a tool every node with sshd already has. A commit carrying a PGP
signature is treated as unsigned. GPG is out of scope.

The helper does not call `git verify-commit` or any `git` verification: git would run
`ssh-keygen` by `PATH`, bypassing the program resolution and ownership checks. It reads the
signature out of the commit object and runs `ssh-keygen -Y find-principals`, then
`ssh-keygen -Y verify -n git`, itself, as an `exec::Cmd` program.

## Where the pin lives

Not in the synced repo and not in the policy: the policy is the thing `policy.sync` can
change, and `policy.sync` is served in recovery mode, where no policy has loaded at all. A
key pinned in either place would be as movable as the thing it protects.

It is a root-owned file at a compiled-in path, `/etc/hlctrl/allowed_signers`, in standard
OpenSSH `allowed_signers` format, with `namespaces="git"` on every line. Several lines are
allowed, which is the rotation overlap. The helper never writes it; the path is in the helper
integrity set (`ops::integrity`, `fsops::fixed`), so no file op changes it for any caller.

### Fail open when the file is absent

With no file, verification is off and `policy.sync` behaves as it did before. This is
fail-open on purpose:

- Existing nodes keep working with no action, and a deployment turns verification on node by
  node.
- The file is not something the forge can create or remove, so absence is not a downgrade a
  Gitea compromise can cause. Only root on the node, or the node's provisioning, can.
- The alternative, refusing every sync until a file exists, turns an upgrade of the helper
  into an outage of policy delivery on every node that has not been provisioned yet.

A file that is present but empty, unreadable, not root-owned or group- or world-writable is
not "absent": it is refused with `denied`, rule `config_signers`, so that damage to the pin
cannot silently switch verification off.

## Bootstrap

The first clone is shallow (`--depth 1`). With the signers file present the clone is deepened
(`fetch --unshallow`; the clone is blob-less, so it is cheap) before verification, because
the commit that signed the tip may not be the tip. The rule is the same with no installed
tree: a signed non-merge commit that touches `nodes/H/` and whose `nodes/H` tree equals the
tip's. A node with no file bootstraps exactly as before.

## Key rotation and loss

**Rotation, with overlap.** Add the new key's line to `allowed_signers` on every node
(Ansible `hlctrl_priv_policy_signers`, NixOS `policySigners`), start signing with the new
key, and once every node holds both and the last commit signed by the old key is synced,
remove the old line. Commits already installed need no re-signing, since the check is only
made on commits being installed.

**Loss or compromise of a key.** The file is redeployed from the provisioning source with
the key removed (and a replacement added). The node needs no repo access and no helper op for
that. A commit signed by the lost key that has not been synced yet is refused from then on;
push a new signed commit on top. If the key was stolen, review the `nodes/<host>/` history
the key signed since the last review: every node that synced a commit signed with it
installed that content.

**Every key lost.** Removing the file turns verification off (root on the node; on NixOS,
dropping `policySigners`). The Ansible role replaces the file when the list is non-empty and
never removes one, so an empty list does not turn it off. A new list restores verification.
No helper op is involved either way.

A refused sync keeps the live policy and the clone as they were.

## The state-repo flow

Unconfirmed against the deployed `homelab-state` workflow. If changes to `nodes/**` land
through Gitea pull requests merged by squash, the squash commit is created by Gitea and is
not signed by a pinned key, so it is refused. Two ways to keep the flow working:

- merge without squash, so the PR's own signed commits are the touching commits and the
  merge commit's tree equals the last signed one (the tree rule accepts that); or
- sign what lands on the branch, for example by pushing the signed commit directly.

Gitea can sign commits it creates with a key of its own, but a key the node does not pin is
not accepted, and pinning Gitea's key would make Gitea a signer again, which is the trust
root being removed.

## Alternatives not taken

- **Verify on the controller only.** The server could check signatures and refuse to call
  `policy.sync`. A compromised server, or a node whose webhook is bypassed, would not be
  stopped: the node would still install whatever fast-forwards. The check belongs where the
  policy is installed.
- **Pin the key in the policy.** Rejected under *Where the pin lives*.
- **Fail closed on a missing file.** Rejected under *Fail open when the file is absent*.
- **Check only the tip commit's signature.** A tip created by `changes/` or `baseline/` tooling
  would never be signed, so every sync after a tool commit would be refused. Tree equality
  accepts it.
