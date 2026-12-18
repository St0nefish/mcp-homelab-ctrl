# Security policy

Report a vulnerability privately through GitHub's *Report a vulnerability* button on the
repository's Security tab (private vulnerability reporting), not in a public issue.

This project drives root-level operations on hosts you manage (the `hlctrl-priv` node
helper) and holds SSH keys, API tokens and OAuth state. Please read `docs/DESIGN.md`
(auth model) and `docs/operation-safety-architecture.md` (the safety floor) before judging
a finding; the two caller roles (admin and tenant) are described in `CLAUDE.md`.

Supported version: the latest release.
