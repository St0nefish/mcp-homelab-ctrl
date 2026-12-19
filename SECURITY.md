# Security policy

## Reporting a vulnerability

Report privately through GitHub's *Report a vulnerability* button on the repository's
Security tab (private vulnerability reporting), not in a public issue.

## What this project is

It drives root-level operations on hosts you manage (the `hlctrl-priv` node helper runs as
root) and holds SSH keys, API tokens and OAuth state. Before judging a finding, read:

- [`docs/DESIGN.md`](docs/DESIGN.md) — the auth model.
- [`docs/operation-safety-architecture.md`](docs/operation-safety-architecture.md) — the
  safety contract and the host-safety floor that binds every caller.
- [`AGENTS.md`](AGENTS.md), "Who This Tool Serves" — the two caller roles: the admin (the
  owner, who may do anything short of the floor, with risky changes approved) and the
  tenant (a grant token, confined to its grant).

A finding is most useful when it shows one of: a tenant reaching beyond its grant; any
caller crossing the host-safety floor; a node operation that is not a typed helper op; a
secret exposed in tool output, logs or the repository; or an authentication bypass on the
server. An admin doing something the admin is allowed to do is not a vulnerability.

## Deployment assumptions

The server speaks plain HTTP and must sit behind a TLS-terminating proxy, never directly
on the internet ([`docs/deployment.md`](docs/deployment.md)).

## Supported versions

The latest release.
