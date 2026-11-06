# hlctrl-deploy (archived)

This crate is not in use. It is excluded from the Cargo workspace and is not
built, tested or released. It is kept for reference only.

To revive it, check out commit `e7d813df948ed748cd53429f7b6b92febaa5f780`, the
first parent of the merge `9c30171` that moved it here: the last commit at
which it is a workspace member, under `crates/hlctrl-deploy`.

The ctrl surface (`hlctrl-mcp`, the `hlctrl` CLI) now reaches nodes through the
`hlctrl-priv` node helper; see `docs/decisions/node-privileged-helper.md`.
