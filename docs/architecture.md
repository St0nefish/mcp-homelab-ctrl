# Architecture at a glance

The full design is [`DESIGN.md`](DESIGN.md); the safety contract is
[`operation-safety-architecture.md`](operation-safety-architecture.md). This is the one-page
orientation.

```text
 admin (Claude Code, OAuth) ─┐
 tenant agent (hlg_ grant) ──┼─► hlctrl-mcp ──┐
 trusted automation ─────────┘   (server)     │ SSH, one session channel per request
                                              ▼
 hlctrl (CLI, always admin) ────────────► hlctrl-priv relay ─► hlctrl-priv (root, on the node)
                                                                 │
                              state repo (git): inventory, server.yaml, node policy, changelog
                                                                 ▼
                                                   docker compose · zfs · btrfs · files
```

- **Every node operation is a typed op** served by `hlctrl-priv`; the controller never builds a
  shell command for a node and holds no sudo. A request carries the caller's role.
- **Two callers.** The admin may do anything except the host-safety floor, asked once when a
  change adds something risky. A tenant (grant token) is confined to its grant's projects and
  allowances and is never prompted.
- **One state repo** holds configuration (written by a human) and the tool-written changelog,
  baseline history and proposal index.
- **CLI and MCP share the capability**: both are thin edges over `hlctrl-core` and
  `hlctrl-compose`.

Crate map: see [`CONTRIBUTING.md`](../CONTRIBUTING.md), *Crates*.
