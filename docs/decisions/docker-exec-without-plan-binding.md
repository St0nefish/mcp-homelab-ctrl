# Shipping `docker.exec` Without the `PlanHash` Binding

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
| E1 | Operator sessions rely on client-enforced per-call approval: `homelab_docker_exec` carries `requiresUserInteraction`, which an interactive Claude Code session prompts on every call. The CLI asks the operator to retype the resolved container. |
| E2 | Grant principals may hold `docker.exec` on a container or a project rule only, never a node rule (refused when a spec is created or replaced; one a stored grant carries authorizes nothing). For a grant the per-tool `approval` map is advertised metadata only; nothing gates the call until a server-side gate exists (#171). |
| E3 | The server-side controls that do exist are the bound on reach: `require_reason`, exact-name resolution to one running container, the self-target refusal (when the self identity is configured), the helper's argv-only exec with timeout and output cap, and the node policy's `exec_into_privileged`. |

## 3. Reasoning

- **The operator case is the case the earlier record already accepted.** A
  prompt in an interactive session shows the resolved tool and its argv, which
  is what the threat model of `operation-safety-architecture.md` §1 (a capable,
  well-intentioned agent that can be wrong) needs. The `PlanHash` binding
  would add replay-resistance and proof that the prompt happened; it would not
  change what the operator sees.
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
  with no human in the loop. Its output is not redacted, so a command that
  prints a secret returns it to the agent.
- On a node whose policy leaves `exec_into_privileged` at its default
  (`true`), a grant whose rule covers a privileged container is root on that
  node through exec.
- An operator whose client does not honour `requiresUserInteraction` (another
  MCP client, a direct HTTP call, an old Claude Code) runs exec with no gate,
  as for every other flagged tool.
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
