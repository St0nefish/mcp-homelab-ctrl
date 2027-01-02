# k3s nodes

> Point-in-time record. Not a specification: see [DESIGN.md](../DESIGN.md) and [TOOLS.md](../TOOLS.md) for the current contract.

Tracking issue: #18. A node can run single-node k3s beside Docker, and services move from one
to the other over time. This record covers how the controller sees k3s (built with this
record) and how it should change it (a sketch). Questions marked **open** are the owner's.
Those marked **settled** have the answer the owner let stand, and may be reopened.

## Phases

1. Read state: which, status, logs, inspect, node stats. Built.
2. Deploy, lifecycle and manifest edits, with the approval, changelog and grant behaviour of
   the Docker path. Built, as sketched below.
3. Exec and jobs. Built, as sketched below.

## The helper's access to the API

The helper runs `k3s kubectl get --raw <fixed path>` with a credential of its own: a service
account that may get and list pods, pod logs, events, workloads, jobs, role bindings and pod
metrics.

**Settled: which credential.** (a).

| | (a) own read-only account | (b) k3s's admin kubeconfig | (c) admin kubeconfig, impersonating a read-only account |
|---|---|---|---|
| Setup per node | apply a manifest, write a kubeconfig | none | apply a manifest |
| If a read op has a bug | can read what the role lists | cluster admin | limited while every call passes the flag |
| New secret on the node | a read-only token, root only, renewed by a timer and short-lived | none | none |

The helper is root on the node, so it can reach the admin kubeconfig whichever is chosen. What
(a) buys is that a mistake in the code cannot become a write or a Secret read.

**Settled: Secrets and the log scrub.** The account cannot read Secrets, so a value that
exists only in the cluster is not scrubbed from a log. Values that kustomize generates from a
`secrets/` directory beside the manifests are, because the helper reads those files. An answer
says so when the pod uses a Secret that no such directory makes. Allowing
the account to read Secrets would close that gap, and put every Secret of the cluster within
reach of the read credential.

## Grants and namespaces

**Settled: an explicit namespace target**, built with phase 2. In phase 1 no grant reaches k3s. A `node` rule does not cover a pod, a `project` rule does
not cover a namespace of the same name, and the helper refuses a tenant by itself.

Why not map a project to the namespace of its name: existing grants would widen without anyone
deciding it, and the names do not line up (one manifests directory can hold several
namespaces, and the reverse).

A new grant target `{type: namespace, node, namespace}`, which covers the workloads,
pods and applications of that namespace:

- a `node` rule covers no namespace, since such grants were written for Docker projects;
- CI runners get a namespace rule with `@read`;
- the rendered objects tie a manifests directory to its namespaces: each must be in a granted
  one.

## Nodes with two engines

- The inventory's `kubernetes: true` tells the controller to ask k3s too; the policy's
  `kubernetes` section lets the helper answer. A node without the flag costs no extra call.
- Results stay apart. A k3s workload is never a `ServiceMatch`, so compose, exec, file and
  removal tools cannot resolve to one.
- A name on both engines is `ambiguous` for a read until the caller passes `engine`. During a
  migration the old compose project often still exists: a plain name must not silently pick one.
- k3s failing never hides Docker's answer, and is never reported as "not found".

Not handled: `homelab_compose up` on the leftover compose project of a service that moved still
starts a second copy. **Settled:** phase 2 makes it ask first when a k3s workload has the name.

## Phase 2: deploys, lifecycle, manifests (sketch)

- **Files.** The manifests directory becomes a policy root, so the file tools, locks, pre-write
  snapshots and redaction apply as they are. The unit is one kustomize directory.
- **Deploy.** A typed op renders the directory (`kubectl kustomize`), judges the objects, shows
  the server-side diff for approval, then applies exactly the objects it judged. Pruning is a
  separate, flagged step.
- **Lifecycle.** Restart (`rollout restart`) and scale, on a workload resolved from
  `kube.list`.
- **Judging.** The same two callers as compose. An admin is asked about what a change adds:
  privileged, host namespaces, hostPath, added capabilities, devices. A tenant is held to its
  namespace: none of those beyond the baseline, and no cluster-scoped object, RBAC or object
  in another namespace.
- **Credential.** A second one, used by the write ops only. **Settled:** an account with a
  role per managed namespace, not cluster admin. Each new namespace needs a role first. The API
  answers a write with the object, so this account can see the Secrets of its namespaces though it
  may not `get` one.
- **Floor.** hostPath must meet the host-path floor that binds do. **Settled:** admission
  policy in the cluster enforces it as well, since an apply outside the controller skips the
  helper. It judges who writes a workload, not the controllers that make its pods, so that a
  monitoring agent installed before it still comes back after a reboot.
- **Changelog.** The same entries, with the engine and namespace.

## Phase 3: exec and jobs (sketch)

`docker.exec`'s rules carry over: an argv array, no TTY, a container the helper resolved. A job
is a Job object made from a workload's own pod template. Both need `pods/exec` or Job creation,
so they use the write credential, never the read one. A grant needs an explicit namespace rule
for them, as `docker.exec` needs a project rule today.
