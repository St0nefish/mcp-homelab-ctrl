# hlctrl-deploy (archived)

This crate is not in use. It is excluded from the Cargo workspace and is not
built, tested or released. It is kept for reference only.

To revive it, check out the tag `hlctrl-deploy-archived`, the last commit at
which it builds as a workspace member.

The ctrl surface (`hlctrl-mcp`, the `hlctrl` CLI) now reaches nodes through the
`hlctrl-priv` node helper; see `docs/decisions/node-privileged-helper.md`.
