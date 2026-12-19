# Shipping `docker.exec` Without the `PlanHash` Binding

> Point-in-time record. Not a specification: see [DESIGN.md](../DESIGN.md) and [TOOLS.md](../TOOLS.md) for the current contract.

**Status:** Proposed. **Not reviewed by the owner.** This record states a
decision the code already embodies (`homelab_docker_exec` and `hlctrl
docker-exec` are on master, commit `c50907a`); it takes effect as a decision
only when the owner accepts it. Until then the question it answers is open.
The living specs (`../TOOLS.md`, `../DESIGN.md`,
`../operation-safety-architecture.md`) describe the behaviour and point here.

## 1. Context

`docs/decisions/service-account-secrets-and-client-approval.md` replaced the
server-enforced TOTP with client-enforced approval (its D4) and did not build
the two-step preflight/`PlanHash` binding of
`operation-safety-architecture.md` §6. Before `c50907a` that record carried a
reopen condition:

> §6's invariant already states the model holds only while no exec-shaped tool
> exists. That condition now governs this decision too: if an exec-shaped tool
> is introduced, or the server acquires a caller that is not an interactive
> Claude Code session, client-enforced approval stops being sufficient and the
> two-step `PlanHash` binding must be built.

Both halves of that condition are met:

- **An exec-shaped tool exists.** `c50907a` added `homelab_docker_exec` (and
  `hlctrl docker-exec`), which runs a caller-supplied argv inside a container
  through the helper's `docker.exec`.
- **A non-interactive caller exists.** Grant principals (`/mcp/grant`) are
  driven unattended by sandboxed agents.

`c50907a` replaced the reopen condition in that record with a *Scope of
client-enforced approval* paragraph instead of building the binding. That
replacement was not recorded as a decision anywhere. This record is that
decision, made explicit, and it amends the earlier record's D4 for
`docker.exec`. The earlier record is left as it is.

## 2. Decision

`docker.exec` ships, on both surfaces, **without** the two-step `PlanHash`
binding and without any server-side approval gate:

| # | Decision |
|---|---|
| E1 | Operators are not prompted: `homelab_docker_exec` carries no `requiresUserInteraction` by default (a grant's `approval` map can still set it for that grant). The CLI asks the operator to retype the resolved container (or `--yes`). The control on output is the helper's scrub of known secret values (E4). |
| E2 | Grant principals may hold `docker.exec` on a container or a project rule only, never a node rule (refused when a spec is created or replaced; one a stored grant carries authorizes nothing). For a grant the per-tool `approval` map is advertised metadata only; nothing gates the call until a server-side gate exists (#171). |
| E3 | The server-side controls that do exist are the bound on reach: `require_reason`, exact-name resolution to one running container, the self-target refusal (when the self identity is configured), the helper's argv-only exec with timeout and output cap, and the node policy's `exec_into_privileged`. |
| E4 | The helper scrubs known secret values from the output of every exec before it leaves the node, replacing each with `<redacted>` and counting them in `redactions`: the content of the regular files directly inside the project's `secrets` directory, the container's own values of every env var a `secrets/*.env` file assigns, and the values of the container env vars whose names the controller sends in `scrub_env` (chosen with the `homelab_inspect` judgement). A `secrets` directory or file that cannot be read refuses the exec. Values under 6 bytes are never scrubbed. The scrub is best-effort and literal: it does not catch transformed output or a secret it was not given. |

## 3. Reasoning

- **A prompt on every exec is friction without a matching control.** The prompt shows the argv, not what the command will print, and an operator's exec is the routine case (reading a status, running a CLI inside a container). What the threat model of `operation-safety-architecture.md` §1 (a capable, well-intentioned agent that can be wrong) needs is that the output does not carry secrets into a transcript; the scrub addresses that directly, for the values the helper can know. It is best-effort, so the reach controls of E3 remain.
- **The grant case is bounded by scope, not by approval.** A grant names the
  containers or projects it may exec into, by exact name, checked against
  every match before anything runs. Excluding node rules keeps a grant from
  reaching every container of a node, the privileged ones included, through
  one rule.
- **The binding belongs to #171, for every flagged tool.** A gate built for
  exec alone would be a second, divergent approval mechanism, and building
  #171 first would hold exec back until then.

## 4. Alternatives considered

- **Build the `PlanHash` binding before shipping exec.** The stronger design
  (`operation-safety-architecture.md` §6). Not taken now; remains the target
  for #171.
- **Operator-only exec (ungrantable).** Removes the unattended case entirely,
  at the cost of exec for every sandboxed agent. Not taken: `c50907a` made the
  tool grantable. This is the alternative to fall back to if the owner
  declines this record.
- **Ship exec behind a server-side "always deny for grants unless approved"
  stub.** Without the credential flow there is nothing for a human to approve
  with; the stub would be equivalent to ungrantable.

## 5. Consequences

- A grant holding `docker.exec` on a project or container runs commands there
  with no human in the loop. Its output is scrubbed of known secret
  values only (E4), so a command that prints a secret the scrub does not know,
  or prints it transformed, returns it to the agent.
- On a node whose policy leaves `exec_into_privileged` at its default
  (`true`), a grant whose rule covers a privileged container is root on that
  node through exec.
- An operator runs exec with no prompt on any client.
- The scrub costs one extra helper round trip per exec (the container's env is read to name the variables to scrub), and a container whose env cannot be read is not run in.
- When the self identity (`HLCTRL_MCP_SELF_PROJECT`, `HLCTRL_MCP_SELF_NODE`) is
  unset, exec reaches the server's own container and the service-account token
  it mounts; startup only warns.

## 6. Reopen condition

Revisit when any of these holds:

- #171 (server-side approval gate) is built: `docker.exec` then takes that
  gate like every other flagged tool, and E2's "nothing gates the call" ends.
- Exec gains reach this record did not weigh: a node-scoped grant, stdin or a
  TTY on the MCP surface, or a host-level (non-container) exec.
- The owner declines this record: then the earlier record's reopen condition
  stands, and the binding (or making `docker.exec` ungrantable) is required
  before exec is used by grants.
