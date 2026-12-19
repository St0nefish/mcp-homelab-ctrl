# Decision records

> Point-in-time record. Not a specification: see [DESIGN.md](../DESIGN.md) and [TOOLS.md](../TOOLS.md) for the current contract.

This directory holds the design write-ups, migration plans, code-review reports and
campaign trackers behind the project. They are history, not contract: each was accurate
when written, and the code and the living specs in [`docs/`](../) have moved on since.
Where a record and the code disagree, the code is the truth. Paths, names and numbers in
a record are as of when it was written.

Two files here are not history. They are living specs that are kept in this directory:
[`node-privileged-helper.md`](node-privileged-helper.md) and
[`filesystem-capabilities.md`](filesystem-capabilities.md).

## Living specs kept here

- [`node-privileged-helper.md`](node-privileged-helper.md): the spec of the `hlctrl-priv`
  helper: protocol, node policy, path safety, the floor, ops and packaging.
- [`filesystem-capabilities.md`](filesystem-capabilities.md): what a node's storage can
  do, how the controller knows it, and what happens when a node cannot do something.

## Two caller roles (admin and tenant)

- [`two-caller-roles.md`](two-caller-roles.md): the model of two callers (the admin and the
  tenant) and where each is restricted.
- [`two-caller-roles-disposition.md`](two-caller-roles-disposition.md): the table that
  classifies each rule of the previous release under the two-role model.
- [`two-caller-roles-helper-plan.md`](two-caller-roles-helper-plan.md): the plan for the
  helper and protocol side.
- [`two-caller-roles-server-plan.md`](two-caller-roles-server-plan.md): the plan for the
  controller side (approval engine, gates, grant schema, secrets).
- [`two-caller-roles-upgrade.md`](two-caller-roles-upgrade.md): the ordered steps from the
  previous release to the release that ships the rework.
- [`security-review-upgrade-steps.md`](security-review-upgrade-steps.md): the upgrade steps
  of the earlier security-review branch; superseded by the record above.

## Design records

- [`helper-update-github-releases.md`](helper-update-github-releases.md): the upgrade steps for
  a node whose `helper.update` downloaded from a generic package registry to the GitHub
  releases layout (`update.releases_url`).
- [`signed-node-policy.md`](signed-node-policy.md): verifying commits in `policy.sync` so
  the forge is no longer the only trust root for node policy.
- [`triage-proposals.md`](triage-proposals.md): durable approve-to-execute proposals for
  unattended agents.
- [`service-account-secrets-and-client-approval.md`](service-account-secrets-and-client-approval.md):
  secret resolution through a 1Password service account, and client-enforced approval in
  place of a server-enforced TOTP.
- [`docker-exec-without-plan-binding.md`](docker-exec-without-plan-binding.md): shipping
  `docker.exec` without the `PlanHash` binding.
- [`redacted-files-masked-read-edit.md`](redacted-files-masked-read-edit.md): masked
  read and edit of redacted files instead of denying them.
- [`project-lifecycle-plan.md`](project-lifecycle-plan.md): the plan for the project
  lifecycle tools (create, teardown, rename, route, drift).

## Migration and consolidation plans

- [`unification-plan.md`](unification-plan.md): collapsing three Rust projects into one
  workspace.
- [`homelab-ctrl-consolidation-plan.md`](homelab-ctrl-consolidation-plan.md): moving the
  surrounding admin tooling into this repository, a secrets broker and a plugin.
- [`p3-deploy-migration-design.md`](p3-deploy-migration-design.md): the design for absorbing
  the legacy deployer into the workspace.
- [`p4-mcp-write-path-design.md`](p4-mcp-write-path-design.md): the design for the MCP
  write path (OTP write gate, `homelab_compose`).
- [`ssh-migration-blueprint.md`](ssh-migration-blueprint.md): the blueprint for moving SSH
  handling onto the `openssh` crate.
- [`config-repo-split.md`](config-repo-split.md): the runbook for splitting the
  configuration out of the state repository.

## Code reviews and remediation

- [`deep-code-review.md`](deep-code-review.md): the initial multi-agent deep code review.
- [`remediation-campaign.md`](remediation-campaign.md): the working tracker of the
  campaign that fixed its findings.
- [`deep-code-review-v2.md`](deep-code-review-v2.md): the re-verification pass after the
  campaign.
