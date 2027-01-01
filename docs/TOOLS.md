# homelab-ctrl — MCP tool inventory

**Companion to:** [`DESIGN.md`](DESIGN.md) (tool surface, auth model)

The agent-facing tools exposed by the `hlctrl-mcp` server. Each is a thin
entrypoint over an `hlctrl-core` / `hlctrl-compose` function; the same functions
back the `hlctrl` CLI (see DESIGN.md for the `hlctrl compose` CLI surface).
Every node operation goes through the node's privileged helper (`hlctrl-priv`);
no tool runs a command on the node's host. The command-running tools,
`homelab_docker_exec` (in a running container) and `homelab_compose_run` (in a
new container of a compose service), run an argv, never a shell string and
never on the host. `homelab_docker_copy_in` writes one file it carries into a
running container, and runs nothing.

---

## Tool index

The tables below list every tool by tier (`ops::TOOL_OPS` is the
authoritative list). `*` marks an `always` tool
(§Conventions, *Approval*): the tools a grant is advertised
`_meta["anthropic/requiresUserInteraction"]: true` for by default (a grant's
`approval` map, or an allow rule's, can override it, §Routes and principals),
and that an operator's call asks approval for, by the flag or by the server's
gate, per request. Tier is `base` for reads, `write` for the rest, and `admin` for
the administration tools. The infra-issue tools are listed only when a
Gitea repository is configured (§Configuration, *Infrastructure issues*);
`homelab_report_status` only to a grant, and only with a state directory
(§Grant status report). The proposal tools are listed only with a state
directory and an enabled `proposals` section in `server.yaml`, and
`homelab_propose`, `homelab_proposal_sync` and `homelab_proposal_resolve` only to a grant (§Proposals). `homelab_changelog_search` is always listed; without
the wiki configuration (§Configuration, *Changelog search wiki*) a call
is answered by the keyword fallback. `homelab_usage` is listed to every caller, every
grant included (§Service usage). The server also serves prompts to
operators (§Prompts).

**Storage tools follow the fleet's filesystems.** Each dataset, snapshot and
sanoid tool needs one storage capability (`ops::ToolOps::fs_need`), and is
listed to no one, operators included, when no enabled inventory node's
`filesystem` has it: `homelab_dataset_list` needs `storage_report` (zfs or
btrfs), dataset create, destroy and destroy preflight `datasets` and the
snapshot tools `snapshots` (zfs or btrfs), and the rest a ZFS-only capability
(`properties`, `rollback`, `diff`, `share`, `retention`, and `owning_dataset`
for `homelab_dataset_for_path`). So an
all-`directory` fleet is served none of them, and a btrfs-only one the
listing, dataset create, destroy and destroy preflight, and snapshot list,
create and destroy (§btrfs subvolumes). The
fleet's capabilities are read from the inventory at startup and after every
applied push to the state repo; a change sends `notifications/tools/list_changed` to every
recorded grant session and open `subscriptions/listen` request (§Routes and
principals, *Tool-list change notifications*). In a mixed fleet a call naming a node that lacks the
capability is `unsupported` (§Conventions, *Error model*). The table of which filesystem serves
which capability is `docs/filesystem-capabilities.md`.

| Tier | Tools |
| --- | --- |
| base | `homelab_which`, `homelab_describe`, `homelab_status`, `homelab_nodes`, `homelab_logs`, `homelab_inspect`, `homelab_check`, `homelab_dataset_list`, `homelab_dataset_for_path`, `homelab_dataset_destroy_preflight`, `homelab_snapshot_list`, `homelab_dataset_diff`, `homelab_sanoid_get`, `homelab_file_read`, `homelab_secret_list`, `homelab_compose_baseline`, `homelab_compose_standards`, `homelab_secret_check`, `homelab_docker_usage`, `homelab_docker_volumes`, `homelab_node_stats`, `homelab_helper_status`, `homelab_lock_status`, `homelab_changelog_list`, `homelab_changelog_search`, `homelab_infra_issue_search`, `homelab_usage`, `homelab_drift`, `homelab_service_list`, `homelab_job_status`, `homelab_k3s_diff`, `homelab_k3s_job_status`, `homelab_proposal_list`, `homelab_proposal_get`, `homelab_proposal_search` |
| write | `homelab_compose`, `homelab_compose_remove`\*, `homelab_compose_baseline_set`\*, `homelab_compose_baseline_add`\*, `homelab_compose_baseline_remove`\*, `homelab_file_edit`, `homelab_file_write`, `homelab_file_attrs`, `homelab_file_remove`\*, `homelab_file_rename`, `homelab_secret_set`\*, `homelab_secret_generate`, `homelab_secret_copy`, `homelab_secret_delete`, `homelab_secret_wire`, `homelab_dataset_create`, `homelab_dataset_set`\*, `homelab_dataset_share`\*, `homelab_sanoid_set`\*, `homelab_sanoid_remove`\*, `homelab_dataset_rollback`\*, `homelab_snapshot_create`, `homelab_snapshot_destroy`\*, `homelab_dataset_destroy`\*, `homelab_docker_image_prune`\*, `homelab_docker_volume_remove`\*, `homelab_helper_update`\*, `homelab_docker_exec`, `homelab_docker_copy_in`, `homelab_compose_run`, `homelab_job_start`, `homelab_job_remove`\*, `homelab_k3s_apply`, `homelab_k3s_scale`, `homelab_k3s_remove`\*, `homelab_k3s_exec`, `homelab_k3s_copy_in`, `homelab_k3s_create`, `homelab_k3s_pull`, `homelab_k3s_build`, `homelab_k3s_job_start`, `homelab_k3s_job_remove`\*, `homelab_changelog_add`, `homelab_infra_issue_file`, `homelab_report_status`, `homelab_propose`, `homelab_proposal_sync`, `homelab_proposal_resolve`, `homelab_approve`, `homelab_project_route`, `homelab_project_create`, `homelab_project_teardown`\*, `homelab_project_rename`\*, `homelab_service_create`, `homelab_service_update`, `homelab_service_remove`\* |
| admin | `homelab_grant_create`\*, `homelab_grant_list`, `homelab_grant_show`, `homelab_grant_revoke`\*, `homelab_grant_extend`\*, `homelab_grant_update`\*, `homelab_grant_schema`, `homelab_grant_validate`, `homelab_audit_list` |

Several tools perform more than one operation, each under its own op key
(§Per-operation policy; `ops.rs` `TOOL_OPS`), and the call's arguments pick
which one before anything is authorized: `homelab_compose_remove` by
`operation` (`compose.down`, `compose.rm`, `compose.rmi`) and by `preflight`
(`compose.remove_preflight`),
`homelab_file_read` by whether it names a directory (`file.read`,
`file.list`), `homelab_file_write` and `homelab_file_remove` by `kind`
(`file.write` / `dir.create`, `file.remove` / `dir.remove`, and
`dir.remove_tree` for `homelab_file_remove`'s `recursive`) and, for
`homelab_file_remove`, by `preflight` (each of its three ops has a
`…_preflight` key of its own),
`homelab_dataset_set` by `inherit` (`dataset.set`,
`dataset.inherit`), `homelab_docker_usage` by `view` (`docker.image_ls`,
`docker.df`), `homelab_snapshot_create` by whether it names an existing
`snapshot` to hold (`snapshot.create`, `snapshot.hold`),
`homelab_snapshot_destroy` by whether it names a `release_hold` tag
(`snapshot.destroy`, `snapshot.release`), `homelab_changelog_list` by
whether an `id` is given
(`changelog.list`, `changelog.show`), `homelab_logs` by whether it names a
`service` (`logs.read`, a container's logs) or only a `node` and optionally a
`unit` (`logs.host_read`, the node's host journal). Only operations with the same approval
flag share a tool, since the flag is the tool's.

**Former tool names.** These names are no longer tools; a call under one is
an unknown tool. A grant's `approval` key naming one, whether in a new spec
or a stored one, is read as the tool that replaced it; a description-overrides
key naming one is refused (§Description overrides). The table is
`ops::TOOL_ALIASES`. The tool that replaced a former one performs more ops
than it did, so a former name never relaxes it: `required` under a former
name carries across (as does `propose`), but `not_required` applies only when
the former names set to it together cover every op of the current tool
(the ops column of `ops::TOOL_ALIASES`); otherwise it is dropped, with a
warning in the server log (once per distinct drop per server process), and
the tool keeps its default. Two keys that meet on one tool
and disagree resolve to the stricter (`propose` over `required` over
`not_required`).

| Former name | Now |
| --- | --- |
| `homelab_dataset_inherit` | `homelab_dataset_set` with `inherit: true` |
| `homelab_file_list` | `homelab_file_read` of a directory (its parameter `path` and `depth` keep their names) |
| `homelab_dir_create` | `homelab_file_write` with `kind: dir` |
| `homelab_dir_remove` | `homelab_file_remove` with `kind: dir` |
| `homelab_compose_down` | `homelab_compose_remove` with `operation: down` |
| `homelab_docker_image_ls` | `homelab_docker_usage` with `view: images` |
| `homelab_docker_df` | `homelab_docker_usage` with `view: df` |
| `homelab_changelog_show` | `homelab_changelog_list` with `id` (its parameter is `id`) |

---

## Conventions

- **Naming:** every tool name is prefixed `homelab_` so it is unambiguous in an
  agent's tool set alongside other MCPs.
- **Sessions and long calls:** `/mcp` and `/mcp/grant` are streamable HTTP and
  hold no MCP session: there is no `Mcp-Session-Id`, no `initialize`, no
  keep-alive `ping` and no ended session to answer `404` for. Every request is
  served on its own, so nothing a client holds ends with idle time, and a
  restart loses only what the server held for the caller (an approval's held
  call, below). A call that runs long holds its response stream open, and
  the stream carries an SSE comment every 10 s so it is never silent. A
  client that times a call out on its own clock (Claude Code gives up after
  60 s without a response) is kept waiting by progress: for a call whose
  request carries `_meta.progressToken`, every tool, held calls run by
  `homelab_approve` included, gets a `notifications/progress` after every 15 s
  without one while it runs (`<tool>: still running (<secs>s)`, closed values
  only, never arguments or output). It applies to the operator route and the
  grant route alike; without a token nothing is sent. A
  client that loses its connection mid-call has not cancelled the operation: it
  goes on and may succeed, so check `homelab_status` before retrying. The server
  logs, at `info` under `hlctrl_mcp`, how every call ended: `tool call completed`
  (fields `tool`, `elapsed_ms`, `outcome`), the same line saying the
  call was cancelled, by the client or because the service ended (its response
  is not delivered on the request's own stream), or `tool call abandoned` when the handler
  was dropped before it finished. `completed` means the handler returned, not that the
  client received the answer: a client that disconnects does not stop the handler, so
  that case is also logged as `completed`. What became of the response stream is the
  `mcp response ended` line, one per MCP HTTP request that passes authentication (a
  connection closed before the response headers exist logs nothing). The line wraps
  the request body limit, so a request the limit refuses with `413` is logged too (a body
  that fails to arrive on a connection that stays open answers `400` and is logged the
  same way; a client that disconnects mid-body usually logs nothing, as above), and `to_headers_ms` and `elapsed_ms` count the time
  spent reading the body. It has the
  fields `method`, `path`, `status`, `to_headers_ms`, `elapsed_ms`, `bytes` and `ending`:
  `complete` (the stream ran to its end), `peer_dropped` (it was dropped first: whatever
  holds the other end of the connection closed it) or `error`. A request carries no
  session, so the two lines of one call are matched by time and path.
- **Protocol version:** the server serves the MCP revisions that have no
  `initialize` handshake, 2026-07-28 and later
  (`HomelabServer::supported_protocol_versions`). Each request carries its
  protocol version, `clientInfo` and `clientCapabilities` in its own
  `_meta` (`io.modelcontextprotocol/protocolVersion`, `/clientInfo`,
  `/clientCapabilities`), and a request missing them is refused.
  `server/discover` is the discover probe. A client of an earlier revision
  cannot connect: it is refused as an unsupported protocol version, with the
  list of what is served. The server cannot send the client a request;
  an approval it needs comes back as the call's result (*Approval*, below).
  Auth, grants and every tool are the same for an operator and for a grant.
- **Auth tiers** (see the auth model in DESIGN.md):
  - **base** — every call requires the base server auth header (on
    `/mcp/grant`, a grant token instead; §Routes and principals). All read
    tools.
  - **write** — same base auth, plus `require_reason` where the policy table
    (§Configuration) sets it for that operation. The write tools
    `homelab_compose_remove`, `homelab_secret_set`,
    `homelab_dataset_destroy`, `homelab_dataset_rollback`,
    `homelab_snapshot_destroy`, `homelab_docker_image_prune`,
    `homelab_docker_volume_remove`, `homelab_job_remove`,
    `homelab_k3s_remove`, `homelab_k3s_job_remove`,
    `homelab_helper_update`, `homelab_file_remove`, `homelab_dataset_set`,
    `homelab_dataset_share`, `homelab_sanoid_set`, `homelab_sanoid_remove`,
    `homelab_compose_baseline_set`, `_add` and `_remove`,
    `homelab_service_remove`, `homelab_project_teardown` and
    `homelab_project_rename`
    are `always` tools by default (the `*` rows of the write table), and so are the admin tools
    `homelab_grant_create`, `homelab_grant_revoke`, `homelab_grant_extend`
    and `homelab_grant_update` (§Conventions, *Approval*: what that means for
    an operator, per client, and for a grant). A grant's list applies its
    `approval` map, and the `approval` map of each allow rule, on top
    (§Routes and principals, *Approval overrides*). `homelab_approve`
    (§Approval) runs a call the server held for approval.
    `homelab_changelog_add` is write-tier too — it is a **git** write rather
    than an infra mutation, mutating a shared checkout and pushing — but
    carries no approval flag; its entries are append-only, git-tracked and
    revertible. `homelab_infra_issue_file` is write-tier too — a write to
    an external service (it files an issue and may create labels in the
    configured Gitea repository) — and carries no approval flag by default:
    an issue is closed or edited rather than gated. A grant's `approval` map
    can add the flag for that grant (`"homelab_infra_issue_file":
    "required"`). `homelab_report_status` is write-tier too — it stores a
    status report in the server's state database — carries no approval
    flag, and is served to grant principals only (§Grant status report).
  - **admin** — the grant and audit tools (§Administration tools). Listed
    and callable only on `/mcp` by an operator signed in with OAuth, whatever
    its token's scopes, and only when `HOMELAB_MCP_STATE_DIR` is set. The
    static token and the unauthenticated mode name no one, so they can never
    use them. Never grantable. The mutating ones (`homelab_grant_create`,
    `_revoke`, `_extend`, `_update`) are `always` tools (*Approval*).
- **Approval:** the server decides, per call, whether an operator's call
  needs the user's approval, and asks through the client's *gate*. Grant
  principals (tenants) are never asked: their calls are confined by their
  rules and the node's helper, and their tool list carries the per-grant
  approval flags only. A grant's `approval` value is `required` (advertise
  the flag), `not_required` (advertise none) or `propose`: the grant may not
  call the op directly and may only propose it, so no flag is advertised for
  it (a `propose` value resolves to not flagged, as `not_required` does). Where
  two settings of one key meet, the stricter wins: `propose` over `required`
  over `not_required`. A grant's direct call of a `propose` op is refused
  `propose_only` (tenant only; an operator is never held to it), and
  `homelab_propose` is how the grant asks the owner for it (§Proposals).
  - **Which calls.** Each tool has a mode (`server.yaml` `approval.tools`,
    §Configuration, over the compiled-in table): `always` asks on every call
    (the tools marked `*`); `dynamic` asks when a trigger fires
    (`homelab_compose`, `homelab_compose_run`, `homelab_docker_exec`,
    `homelab_docker_copy_in`, `homelab_job_start`,
    `homelab_k3s_apply`, `homelab_k3s_scale`, `homelab_k3s_exec`, `homelab_k3s_copy_in`,
    `homelab_k3s_create`, `homelab_k3s_pull`, `homelab_k3s_build`, `homelab_k3s_job_start`,
    `homelab_project_route`, `homelab_project_create`,
    `homelab_service_create`, `homelab_service_update`,
    `homelab_file_write`, `homelab_file_edit`, `homelab_file_attrs`,
    `homelab_file_rename`, `homelab_secret_generate`, `homelab_secret_copy`,
    `homelab_secret_delete`, `homelab_secret_wire`, `homelab_dataset_create`); `never` never asks (every
    other tool). The
    triggers in force:
    `exec_privileged`: `homelab_docker_exec` into a container the node's
    helper judges privileged (`docker.container_inspect`'s `privileged`)
    asks, and so does `homelab_docker_copy_in` into one (a file the container
    may read is the same reach as a command run in it), and
    `homelab_compose_run` of a service whose rendered
    items (baseline or not) make it privileged by the same judgement
    (`hlctrl_priv::privilege`: `privileged`, a host `pid` or network, a
    root-equivalent capability, a host device or device cgroup rule, a mount of
    the daemon socket or a socket proxy, a writable bind of a host system
    directory). `self_target`: a call on the
    server's own compose project asks (§Configuration, *Self identity*,
    which also lists what stays refused). `root_itself`:
    `homelab_file_attrs` on a policy root itself asks. `write_unlisted_path`:
    a file tool's write, edit, attrs, remove, directory create or remove, or
    rename of a path no `fs.allow_paths` entry covers, by any address (an
    absolute path outside every policy root, §File tools, *Addressing*, or a
    path in a root the entries leave out, such as a `projects: false` data
    root), asks, once per call for every such path (reason kind
    `write_unlisted_path`, one per path; target `{node, paths}`); a read or
    listing never does, and a write under an `allow_paths` entry never does.
    `write_unlisted_dataset`: an admin's `homelab_dataset_create` of a dataset
    no `fs.allow_datasets` entry covers asks (reason kind
    `write_unlisted_dataset`, naming the dataset; target `{node, dataset}`);
    the helper admits it, held to `block_datasets` and the floor. The other
    dataset mutations are `always` tools. `secret_delete`: every `homelab_secret_delete` asks
    (reason kind `secret_delete`, naming the project and the secret, with
    `(key K)` for one key; target `{node, project, name, key?}`): the value is
    gone once deleted, and only the `pre-` snapshot brings it back. `dataset_props`:
    an admin's `homelab_dataset_create` that gives a property a tenant could not
    set (a property in the node's reserved retention namespace, an admin-only
    native property such as
    `readonly`, `canmount` or `copies`, a `sharenfs` only the owner's grammar
    admits) asks (reason kind `dataset_props`, naming the dataset and each such
    property as `name=value`; target `{node, dataset, mountpoint?, props}`); a
    create of ordinary properties, a strict `sharenfs` included, never asks.
    `rp_change`: a project lifecycle call that adds or removes a reverse-proxy
    network on a node's traefik, which recreates traefik, asks (§Project
    lifecycle tools). The
    compose-content triggers (`new_network`,
    `new_bind`, `elevated`, `other`) are *Content approval*, below.

  - **One call, one prompt.** A call gathers every reason it needs (the
    tool's `always` mode, `self_target`, `exec_privileged`,
    `write_unlisted_path`, `write_unlisted_dataset`, `root_itself`,
    `secret_delete`, `dataset_props`, a
    render's new items) before it asks, and asks once, the summary listing all of them,
    before it changes anything: at the end of its target resolution, or, for
    a compose-file write (a `homelab_secret_wire` included) and a compose op,
    with the dry run's items (a write that renders nothing asks at the same
    point, before the lock). An approval covers exactly the reasons and items
    it listed: every listed item is recorded in the baseline (*Content
    approval*), and a reason it did not list is asked, never let through.
    Each side of `homelab_secret_copy`, and each path of
    `homelab_file_rename`, is part of the one request.

  - **Content approval.** Before an operator's `homelab_file_write`,
    `homelab_file_edit` or `homelab_secret_wire` of one of the project's
    compose files, and before `homelab_compose` `up` and `rebuild` and
    `homelab_compose_run` (not `start` or `restart`, which deploy nothing
    new), the server dry-runs the render with the node's
    helper (`compose.config`: the candidate in place of the file, or the
    project as it stands; every profile enabled; the server's `shared` set
    for the node as `report_shared`). Of the render's items nothing admits
    yet (status `new`: not in the project's baseline, not in `shared`), the
    triggers pick what asks: `new_network` (`unshared`, default: a network
    `shared` does not name; `any`: also a shared one; `never`), `new_bind`
    (`outside_project`, default: a bind source outside the project
    directory; `any`; `never`), `elevated` (`ask`: an item the helper marks
    `elevated`, whatever its kind) and `other` (`ask`: every other new
    item). If any fires, the call asks once, its summary listing exactly
    those items (each quoted and escaped, an item several services carry
    once). Only the items of the services the call deploys and the
    project's count: for `homelab_compose_run` the run's service; for an
    `up` or `rebuild` naming `services`, those and every service they depend
    on; for one naming none, every service. The helper's run records the
    same services' items (a one-shot records none of its own). Approved, the call runs and then sends the items to
    `compose.baseline_add`, so the same items do not ask again (an
    operator's dry run reads the baseline without the tenant's definition
    pin, so an env var or a build on a service with an established elevated
    item asks nothing either); the response's `baseline` says what that did (`{"added": n, "created":
    bool, "changes": [...]}`, or `{"error": <envelope>}`: the call itself succeeded and is not
    failed by it). It is absent when nothing was asked. Declined or
    cancelled, nothing runs (`approval_declined`); a dry run that cannot
    render is the call's error (`validation_failed`). A write renders its
    candidate again under the project lock: a new item there that was not
    let through is `approval_stale` and nothing is written. An op's run has
    no such check: a compose change landing between the dry run and the run
    is deployed unasked. A write to a file compose reads that is not one of
    the project's compose files (the root `.env`, an `env_file`, an
    `include` or `extends` source) and a `homelab_file_rename` onto a
    compose file are not dry-run; the next `up` asks about what they
    changed. On the server's own project the `self_target` reason and the
    new items are asked together, and the items are recorded. A tenant is never asked: its compose-file
    write is refused when the render's `refusals` are non-empty, as the
    helper's own `bind_denied` (`error: "helper"`, `kind: "bind_denied"`,
    `data.violations[]` each with its `item` and `lift`, a hint naming the
    grant allowance field that admits it, and `data.allowance`, what the call
    consulted), and its compose ops are refused the same way by the helper's
    run. A helper too old to serve `compose.config`
    fails the gated call `unsupported_operation`.

  - **Compose standards.** With `server.yaml` `standards.enabled: true`
    (`hlctrl_core::standards`; rules and examples in `homelab_usage` section
    `standards`), the same render is checked against the homelab compose
    standards on `homelab_file_write`, `homelab_file_edit` and
    `homelab_secret_wire` of a compose file and on `homelab_compose` `up` and
    `rebuild`. The render comes from `compose.config` with the caller's role;
    the helper reports the raw compose files (each with its
    `${PROJECT_BASE_PATH}`) and the render (`ConfigReport.standards`). Each
    finding is `{ "rule", "severity" ("error" | "warning"), "kind" ("file" |
    "drift"), "service"?, "file"?, "line"?, "quote"?, "message", "fix",
    "excepted"? }`; `rule` is a stable `standards:<name>` id; `excepted` is
    the reason of the `standards.exceptions` entry that covers it (it never
    refuses). A `standards:gw_priority` or `standards:gw_priority_label`
    finding also carries `network`, `expected`?, `source` (`label` |
    `derived`), `actual`? (what the file sets, or the live endpoint for
    `drift`), `container`? (`drift` only) and `yaml`? (the exact line to add
    under the attachment, indented, or the service's `networks:` block
    converted from the list form to the map form). The expected value is the
    network's label (`standards.gw_priority_label`), read from the live
    network (`ConfigReport.standards.networks`) or, for a network that does
    not exist yet, from its declaration (this project's, or its owner
    project's render, read by the server as the admin); else `-1` derived
    for a non-internal bridge; internal and non-bridge networks are not
    checked. `drift` findings come only from `homelab_compose_standards` and
    never refuse. A `standards:healthcheck` finding may carry `suggestion`:
    the image's own HEALTHCHECK (`docker.image_inspect`'s `healthcheck`,
    reported per image in `ConfigReport.standards.image_healthchecks`) as the
    service's `healthcheck:` block to add; it is absent when the node lacks
    the image or the image has none. Without one, a `standards:healthcheck`
    or `standards:healthcheck_disabled` suggestion is a check built from
    what the image's files hold (`ConfigReport.standards.image_tools`:
    `{shell, curl, wget, busybox}` per image, read by the helper from the
    image's overlay2 layers, existence only; an image left out is not
    known and gets no suggestion): curl, wget or busybox wget against
    `http://127.0.0.1:<port>/<path>`, or a shell's `/proc/net/tcp` listen
    check. A scratch-like image gets no suggestion: a `type: image` probe
    mount breaks after a dockerd restart on the zfs graph driver, so it is
    never suggested (the check still accepts one). `standards:port_bind_address` compares
    a published port's address with the node's inventory `lan_ip`; without
    one it is not checked. Line comments (several rules' "with a comment")
    are read from the raw file: the item's own line or a comment-only line
    directly above, an anchored item's where the anchor is written. Per
    caller: a **grant** is refused when a finding of severity `error` is not
    excepted: `denied` with `data.rule: "standards"`, `data.node`,
    `data.project` and `data.findings`, a hint per rule, and nothing written
    or run (a write is checked again under the lock). An **operator** is
    never refused: the response carries `standards`: `{ "checked",
    "findings", "summary" }` (a one-line count), and when the call asks for
    approval anyway its summary shows the findings (the first eight, under
    *Compose standards*); they never make a call ask. `checked: false` means
    the node's helper does not report the sources (nothing was checked,
    nothing refused). The checks are off, and `standards` absent, without
    the section.

  - **Which gate.** Chosen per request, in this order:
    `approval.gate.clients[<OAuth client_id>]` (the client of the verified
    access token) for an OAuth operator, or `approval.gate.static_token` for
    the static token, then `approval.gate.default` unless `auto`, then
    `auto`: `elicitation` when the client declared form elicitation (in the
    request's own `_meta` `clientCapabilities`), else `approve_tool` when its self-declared
    `clientInfo.name` is in `approval.gate.honours_flag` (default
    `[claude-code]`), else `link`. A `form` entry under `elicitation`, or the
    empty `elicitation: {}`, declares form elicitation; `url` alone does not.
    A request that declared nothing has no name and no elicitation. The unauthenticated mode has neither key;
    the static token has no `client_id`, so `clients` never applies to it.

  - **Per-call choice.** When `auto` picks `elicitation` for a client
    whose `clientInfo.name` is in `honours_flag` (interactive Claude Code),
    the client can use both `elicitation` and `approve_tool`, and each ask
    chooses: `elicitation` when the whole summary fits the client's dialog,
    at most `approval.gate.elicitation_max_lines` lines (default 3) and no
    line wider than 76 columns (a non-ASCII character counted as two);
    otherwise `approve_tool`. Claude Code's elicitation dialog shows only
    the first three lines of the message (verified against a current Claude
    Code at the time of writing; re-check on upgrades), each cut at the terminal width,
    with no way to expand it, while the `homelab_approve` prompt shows the
    whole summary: a summary whose detail the dialog would hide is never
    elicited. The approval summaries the server builds run to more than
    three lines, so under the default every such ask is an
    `approval_required`. Such a client's tool list includes `homelab_approve`. A call
    still asks once, through one gate. A gate set by `clients`,
    `static_token` or `default` is never changed per call, and `auto`'s
    elicitation for a client outside `honours_flag` (no `approve_tool` to
    fall back to) stays elicitation.

  - **`none`:** no gate, for trusted automation whose approval happens
    upstream, such as the devbox manager `dbm` of
    agent-devbox (sandboxed
    agent containers), which mints devbox grants
    (`homelab_grant_create`, `_update`, `_revoke`, `_show`, `_schema`,
    `_validate`) once a human approved the devbox's creation and declares no
    elicitation. Only an authenticated identity selects it:
    `approval.gate.clients.<client_id>: none` or `approval.gate.static_token:
    none`. `approval.gate.default: none` refuses the whole file, a grant
    never has it, and the self-declared `clientInfo.name` can never select
    it. For a `none` client no call asks, for any reason (an `always` tool,
    a trigger, new compose items): it runs, with an audit row (op
    `approval`, decision allow, reason `approved_upstream (client_id <id>)`
    or `approved_upstream (static_token)`, target `gate: none`,
    `client_id` and the reasons it would have asked about) and no
    `approval_warning`. New compose items it ran with are recorded in the
    project's baseline as approved. Its tool list has no
    `homelab_approve` and no tool with `requiresUserInteraction`. For dbm,
    with the client id its client-credentials token carries:

    ```yaml
    approval:
      gate:
        clients:
          dbm-manager: none    # dbm's OAuth client_id
    ```

  - **`elicitation`:** one form elicitation, the server's summary as its
    message and one required boolean `approve`. Only `accept` with
    `approve: true` runs the call. `decline`, `cancel` and an `accept` that
    does not approve are `approval_declined`, final, and no other gate is
    tried.

    The server cannot send the client a request, so it holds the call and
    returns an `InputRequiredResult` in place of the result: `inputRequests`
    is `{"approve": <the form>}` and `requestState` is the held call's id. The
    client shows the form and retries the same tool with the same arguments
    plus `requestState` and `inputResponses.approve` (the `ElicitResult`).
    The retry takes the held call once, and only for the caller that was
    asked. It runs only on `accept` with `approve: true`; `decline`,
    `cancel` and an `accept` that does not approve are `approval_declined`,
    final. A state that is unknown, expired (`pending_ttl`), already used or
    lost to a restart is `approval_expired`; another caller's state, or a
    retry that is not the call that was asked about (another tool or other
    arguments), is `approval_mismatch` and nothing ran; if what the call
    resolves to changed since it was asked, it is `approval_stale`. Nothing
    waits on the server, so an ask that is never answered simply expires:
    there is no `timeout` or `failed` outcome and no fallback to
    `homelab_approve`. A caller holds at most 64 such calls
    (`too_many_pending`). The audit rows say `approval asked
    (input_required)` and then `approved by elicitation`.

    Claude Code
    interactive shows the dialog and waits; headless Claude Code declares
    elicitation but cancels it at once, and denies a flagged call before it
    reaches the server, so neither `elicitation` nor `approve_tool` can ask
    in a headless run: a headless operator client is trusted automation,
    mapped to `none` by its client id (*`none`*, above), or meets *No usable gate*.

  - **`approve_tool`:** for a client that cannot elicit and is in
    `honours_flag`. The call answers `approval_required` with
    `data.approval_id` and `data.summary` and is held, bound to the caller
    (the OAuth subject and client; the static token and the unauthenticated
    mode each count as one caller) and to this gate, for
    `pending_ttl`, used once. `homelab_approve`
    (§Approval), which carries `requiresUserInteraction` and is listed only
    for a client that can use this gate, runs it when given the summary
    byte for byte. A summary that differs is `approval_mismatch` with the
    stored summary in its `data`, and the call stays held for two such
    answers; the third discards it (`approval_stale`). A restart loses the
    hold (`approval_expired`). A hold is taken only through the gate that made
    it: a retry that names an `approve_tool` hold as its
    `requestState` is `approval_expired` and leaves the hold in place, and
    `homelab_approve` cannot run an elicitation's ask.

  - **`link`:** this server serves no approval page, so a
    `link` client has no usable gate; nor has a `link` client without an
    OAuth subject (the static token, the unauthenticated mode).

  - **No usable gate.** `approval.gate.unavailable` (§Configuration) decides
    a call that needs approval from a client with no usable gate, by why it
    asks: `always` decides a call whose reasons include its tool's `always`
    mode, `dynamic` one that asks only because a trigger fired. Under
    `allow` the call runs unasked; its audit row (op `approval`, decision
    allow, reason `no_gate_available (<why>)`, `<why>` `link_unavailable` or
    `no_subject`) lists the reasons it would have asked about, and the
    result carries `approval_warning`, a short text saying the owner was not
    asked and naming the key that let it run
    (`approval.gate.unavailable.dynamic` or `.always`). Under `refuse` the
    call is `approval_unavailable`, with `config` naming the gate setting to
    change and the message naming the `unavailable` key, and nothing runs.
    The defaults are `dynamic: allow` and `always: refuse`: a trigger's call
    runs warned, while an `always` tool (`homelab_dataset_destroy`,
    `homelab_dataset_rollback`, `homelab_snapshot_destroy`,
    `homelab_grant_create`, `homelab_helper_update` and the rest) is refused
    rather than run unasked. Static-token and unauthenticated operators
    follow the same rule.

  - **The flag on `always` tools.** An `always` tool carries
    `requiresUserInteraction`, and the server does not gate it, when the
    gate is `approve_tool`, or is `elicitation` chosen by `auto`
    for a client whose `clientInfo.name` is in `honours_flag` (interactive
    Claude Code): the client asks on the flag, and a server prompt would ask
    twice. For every other client the flag is not advertised and the server
    gates the call before it runs. A tool whose call can find a reason of
    its own (`homelab_compose`, `homelab_compose_remove`,
    `homelab_compose_run`, `homelab_docker_exec`, `homelab_docker_copy_in`,
    the file tools that
    change, `homelab_secret_set`, `homelab_secret_generate`,
    `homelab_secret_copy`, `homelab_secret_delete`, `homelab_secret_wire`,
    `homelab_dataset_create`, ZFS and btrfs alike) never carries the flag, for any client: the
    server asks for its `always` reason together with the others, so the
    client's flag prompt never comes on top of the server's. Whether a tool
    is flagged depends only on the tool and the client's declared gate, never on the call,
    so `tools/list` stays what the client's calls do. The tool list therefore differs per
    client; a reload of `server.yaml` that changes `approval` sends
    `notifications/tools/list_changed` to every open operator
    `subscriptions/listen` request.

  - **Summary.** Built by the server from what the call resolved to (an
    `always` tool: its arguments as given; a gated handler: its resolved
    target), never from the agent's prose (its `reason` is shown last, as
    the agent's). Plain text, no markdown: Claude Code renders neither the
    elicitation message nor a tool input as markdown. The elicitation dialog
    shows only the first three lines, each cut at the terminal width; the
    `homelab_approve` prompt shows the whole text, wrapped and scrollable.
    So:
    1. line 1, the headline: what happens, to what, on which node;
    2. line 2, `Why it asks:` and each reason in a few words;
    3. line 3, when there is one, the gist: the diff's size, the elevated
       compose items, the command, the owner, group and mode a file write
       sets, the properties, the grant's rules or rule changes;
    then a blank line and the details: `Reasons:` (one bullet each, in
    full), the target as `key: value` lines, and per kind `Command:` (an
    exec or one-shot argv as one shell-quoted line), `Owner, group and mode
    it sets:` (a `homelab_file_write` given `owner`, `group` or `mode`,
    whenever its approval asks: a `$ chown <owner>:<group>` line, or `chown
    <owner>` / `chown :<group>`, and a `$ chmod <mode>` line, each only for
    what the write sets; the same commands are in the gist line, and the
    target's `attrs` key `{owner?, group?, mode?}` is covered by the
    approval's digest), `Properties:`
    (`name=value`, as written), `Rules:` and `Approval overrides:`
    (`homelab_grant_create`: one bullet per rule, its ops (a class by its
    `@name`), target and allowance), `Deny rules (refused whatever an allow
    rule says):` (`homelab_grant_create`: one bullet per deny rule, its ops
    or `every op`, and target), `Rule changes (stored spec -> new spec):`
    (`homelab_grant_update`: `+` and `-` per target's ops, `+ deny` and `-
    deny` per deny rule, `~` per approval
    or allowance change, computed from the stored spec as the update
    would write it, so a spec changed since is `approval_stale` on replay,
    and an update the handler would refuse is refused before anything is
    asked), `New compose items` (grouped per service, elevated ones
    marked `[ELEVATED: …]`), `Diff (+A -R):` (a file write or edit, a
    `homelab_secret_wire` included: the unified diff against the file as
    the write found it, raw lines with three of context; for a redacted
    file the masked diff, or a plain statement that it cannot be shown) and
    the tool. Secret tools show names, keys and `op://` references, never
    values. An admin's `homelab_compose_remove` `down` or `rmi` that takes a
    network a stopped container needs also shows `Networks it removes (not why
    it asks):` and says so on line 3; neither the digest nor the approval covers
    it. Every value from a caller or a node has its control, bidi and
    zero-width characters escaped (a diff line by line); a value that is
    empty, padded, holds a backslash or a character the escape changes is
    shown JSON-quoted. The same request always builds the same text, which
    `homelab_approve` compares byte for byte.

    An approval covers exactly what the summary showed:
    - New compose items are listed elevated first, the section at most
      2560 bytes and each line at most 256. One that does not fit is left
      out of the request, counted in a closing line ("… and N more new
      item(s)") and not approved: the server records it in no baseline,
      so a later file write asks about it again. When an elevated item
      would be left out, the call is `approval_unavailable` with `reason`
      `too_many_items` and nothing runs: split the change. So an item
      behind "N more" is never elevated. An admin `up` or `rebuild` that
      runs still records it: the helper's admin run records every item of
      the services it deploys (all of them for an `up` naming none), shown
      or not.
    - Everything else but the diff (the target, the command, grant rules
      and rule changes) is shown whole, a long value wrapped onto
      continuation lines. A summary that would pass 6 KiB without its diff
      is `approval_unavailable` with `reason` `too_large_to_show`.
    - A diff is shown up to 40 lines and 2560 bytes (a line over 256 bytes
      is cut short). Past that, a closing line says how many lines are not
      shown, how large the change is in all, and that approving approves
      all of it. The approval's digest covers the whole diff, so a replay
      that would write anything else is `approval_stale`.

    An example: a compose-file edit that adds an elevated item, as
    `homelab_approve` shows it (the elicitation dialog shows lines 1 to 3):

    ```text
    Edit /tank/apps/web/compose.yaml of web on box1
    Why it asks: new compose content (3 items, 1 elevated)
    change +4 -1 lines · ELEVATED: privileged (web)

    Reasons:
      - it adds compose content nothing established yet (listed below); once approved it joins the project's baseline and is not asked about again
    Target (as the server resolved it):
      node: box1
      project: web
      path: /tank/apps/web/compose.yaml
    New compose items (nothing established them yet):
      service web:
        - privileged  [ELEVATED: root-equivalent on the node]
        - bind source=/srv/media rw=true
        - network name=proxy
    Diff (+4 -1):
      --- /tank/apps/web/compose.yaml
      +++ /tank/apps/web/compose.yaml
      @@ -1,7 +1,10 @@
       services:
         web:
      -    image: nginx:X.Y
      +    image: nginx:X.Z
      +    privileged: true
           volumes:
             - ./conf:/etc/nginx/conf.d:ro
      +      - /srv/media:/media
           networks:
             - default
      +      - proxy
    Tool: homelab_file_edit (file.edit)
    ```

  - **Audit.** Every approval asked, approved, declined, expired, mismatched,
    stale, unavailable, let through with no usable gate
    (`no_gate_available`) or run under the `none` gate (`approved_upstream`) is an audit row of its own (op `approval`, target
    `{approval_id?, gate, tool, op, digest, reasons}`), beside the call's own
    row. Without a state directory they are only logged. Held calls live in
    memory: a restart loses them.
- **Server instructions:** `server/discover` carries a short orientation: a service
  is a compose project name, to read `homelab_usage` before writing a compose
  file and after a bind or path refusal, the `homelab_which` → `homelab_file_read` →
  `homelab_file_edit` → `homelab_compose` loop, the automatic project lock and
  `pre-` snapshot on file writes (the snapshot when one can be taken: the
  response's `snapshot` is null otherwise; a compose operation takes the lock
  but no snapshot), that a `reason` passed to a tool is recorded in the
  changelog (exec and the routine compose verbs need `changelog: true`)
  so `homelab_changelog_add` is for changes no tool made, that a call
  needing approval asks the user or answers `approval_required` for
  `homelab_approve` (`approval_declined` means nothing ran), that one
  service is added, changed or removed with `homelab_service_create`,
  `homelab_service_update` and `homelab_service_remove` rather than hand-built
  file and dataset calls, and
  preflight before destroy. The instructions are capped in length by a test.
  Deployments can override it (§Description overrides).
- **The `node` parameter** of the service-targeting tools disambiguates a
  service that exists on more than one node; it is needed only then.
- **The automatic changelog entry (both callers).** A tool that changes
  something writes one changelog entry for the call under its `reason`, after
  the change succeeded (or, where the tool's section says so, failed after it
  may have started): the summary is the reason, the tags are `[area, op]`,
  and the entry names the node and has a body naming what changed, as each
  tool's section gives it.
  Whether it is written is decided in this order, and the first rule that
  applies is the response's `changelog`:
  - *Suppressed.* `changelog: false` on the call: no entry,
    `{"logged": false, "reason": "suppressed"}` (operators only, below).
  - *Policy.* The owner's `server.yaml` `changelog` setting for the op is
    `never` (§Configuration, *Per-operation policy*): no entry, even with
    `changelog: true`, `{"logged": false, "reason": "policy"}`.
  - *No reason.* No `reason`, or a blank one: no entry,
    `{"logged": false, "reason": "no reason"}`. A lifecycle tool's entry
    needs no reason (§Project lifecycle tools, *Changelog*).
  - *Routine.* The op is recorded only on request and the call did not pass
    `changelog: true`: no entry, `{"logged": false, "reason": "routine"}`.
    Built in, the **routine** ops are recorded only on request:
    `homelab_docker_exec` and the compose operations `stop`, `restart`,
    `start`, `pull` (`homelab_compose`), `rm` and `rmi`
    (`homelab_compose_remove`); the one list is `ROUTINE_OPS` in
    `crates/hlctrl-core/src/changelog/mod.rs`, which the CLI reads too. Every
    other op (compose `up`, `down`, `rebuild`, `kill`, the file and secret
    tools, `homelab_compose_run`, the job tools, `homelab_docker_copy_in`,
    the dataset, snapshot, sanoid, btrfs, docker image and volume, helper
    update and baseline tools, the lifecycle tools) is recorded by default. A
    `server.yaml` setting of `record` or `on_request` replaces the built-in
    default for its op.
  - *Recorded.* Otherwise the entry is written:
    `{"logged": true, "pushed": true, "file": "..."}` once it is on the state
    repo. When the state repo cannot be reached (an outage, or the Traefik in
    front of Gitea being recreated by the very call) the entry is not lost: it
    is queued in the clone's outbox and the answer is `{"logged": true,
    "pushed": false, "queued": true, "file": "...", "queue_id": "...",
    "error": "<why it could not be pushed>"}` (`file` is where it will land
    unless a file of that name appears on the remote first). The server pushes
    a queued entry when the state repo answers again (§`homelab_changelog_add`,
    *Outbox*). `{"logged": false, "error": "..."}` means it could not even be
    queued; none of these fails the change (it already happened).
    A tool's section may add an outcome of its own (`unchanged`, `null`).
    Because the reason is checked before the routine rule, an operator's exec
    without a `reason` reports `no reason`; a grant always gives a reason
    (below), so its exec reports `routine`.
- **`changelog` (the call's say in its entry).** Every tool that records an
  entry takes `changelog`, an optional boolean (both callers);
  `homelab_changelog_add`, which is the entry itself, takes none.
  - Omitted: the op's default (above).
  - `true`: record the entry, a routine op or one an owner's `on_request`
    setting covers included. Any caller may pass it, a grant included. A
    `reason` is still needed, and an owner's `never` still wins.
  - `false`: write no entry, for a change too small to record (a comment, a
    doc line) or one the caller records itself, once, with
    `homelab_changelog_add`. It changes nothing else, on an irreversible
    tool as on any other: the approval, the preflight, the lock and the change
    are the same, a `reason` the policy requires (an op `server.yaml` opts
    in) is still required (`reason_required`), and a given `reason` still
    names the lock holder and the audit record. `changelog: false` is an
    operator's (admin's) alone: a grant (tenant) principal's call carrying it
    is refused `invalid_input` before anything runs (and audited as a
    denial), since a grant cannot be trusted to hide its own changes. Which
    tools take the argument is read from each tool's input schema, so a stray
    `changelog` on a read is not this refusal, and a test holds every
    grantable tool that takes a `reason` to taking `changelog` too.
  - The CLI twin of each tool takes `--changelog` and `--no-changelog` (the
    two conflict; each tool's *CLI* paragraph). The CLI reads no
    `server.yaml`: it applies the built-in routine defaults only.
- **A grant's change always carries a `reason`; the changelog records it by
  default.** Every tool that records a change under its `reason` (the file and
  secret tools, compose, the dataset, snapshot, sanoid, btrfs, docker image
  and volume, helper update, job, `homelab_docker_exec`,
  `homelab_docker_copy_in` and `homelab_compose_run` tools) needs one from a
  grant: a grant principal's call to one of them without a non-empty `reason`
  (absent, null, blank or not a string) is refused `reason_required`, as the
  policy's `require_reason` is, before anything resolves or runs (and audited
  as a denial). Which tools these are is read from each tool's input schema
  (the tools that declare `reason`), and a test holds every grantable tool to
  either declaring it or being a read or its own record
  (`homelab_changelog_add`, `homelab_infra_issue_file`,
  `homelab_report_status`), so a new tool cannot escape the rule.
  - *Tenant (grant):* its change is written to the changelog under the reason
    it gave, except a routine op it did not pass `changelog: true` for, and an
    op or project the owner set to `on_request` or `never` in `server.yaml`.
    It cannot pass `changelog: false`. Every call it makes, recorded or not,
    is a row of the audit log (§Routes and principals, *Audit log*). That log
    is the shorter-lived record: it is kept only with `HOMELAB_MCP_STATE_DIR`
    set, local to the server, and its rows are pruned by age and by count per
    principal (*Retention* there), while a changelog entry is git history in
    the state repo.
  - *Operator (admin):* a `reason` is optional unless `server.yaml`'s
    `require_reason` asks for one; without one no entry is written. The CLI,
    which is admin-only, never requires a reason.
- **Return format:** structured JSON (MCP structured output). Shapes below are
  illustrative.
- **Post-state:** a removal reads the target back on the node and reports it as
  a top-level `exists` in the result, so the caller learns what the node holds
  after the change rather than only that the change reported success. This
  holds for both callers, an operator's session and a grant alike, and for the
  CLI, which renders the same field.
  - `exists: false` is a confirmed removal: the node no longer has the item.
  - `exists: null` means the read-back itself failed. The removal succeeded and
    the call is still `ok`; the state is simply unread.
  - A read-back that finds the target still there is an error for
    `homelab_file_remove`, `homelab_secret_delete`, `homelab_snapshot_destroy`
    and `homelab_job_remove`:
    the call is `verify_failed`, with `data` naming the target and carrying
    `exists: true`, so a caller never has to remember to check the field.
    `homelab_docker_volume_remove` reports `exists: true` in its result instead,
    because docker's own listing can lag the removal and the caller wants to see
    what is left rather than lose it to an error.
  A removal that reported it changed nothing (a `noop`, or an unheld snapshot
  release) leaves the field out entirely. Tools that read state back say so in
  their **Returns**; `exists` is not a general field on every result. A
  preflight's `exists` is the target as it stands before anything happens, not
  a read-back.
- **Preflight.** A destructive call can be asked what it would do, without
  doing it: either a `preflight` argument on the tool itself
  (`homelab_file_remove`, `homelab_compose_remove`,
  `homelab_docker_volume_remove`, `homelab_secret_delete`, the lifecycle tools) or its own `…_preflight` tool
  (`homelab_dataset_destroy_preflight`). A preflight changes nothing — no lock,
  no snapshot, no changelog entry — and asks the admin nothing, so it is a read
  of the node's state and nothing else. It judges the target exactly as the call
  would, and a refusal the call would answer with is in the result (a
  `would_refuse` envelope for `homelab_file_remove`, `homelab_compose_remove`,
  `homelab_docker_volume_remove` and `homelab_secret_delete`, `blockers` for the destroy
  preflight, the journal for a lifecycle tool), with the call `ok`: a preflight
  reports, it does not fail for the thing it is checking. What is refused of the
  *call* — a malformed request, an op outside a grant, a node that is down — is
  an error as usual. Each preflight has its own op key, so a grant reaches it
  only when its rule lists that key; a preflight that would name what a tenant
  may not list is not grantable at all. A grant's preflight of a tool that
  declares `reason` still carries one, since the rule is the tool's.
- **Target resolution:** `service` is resolved across nodes via the same logic
  as `homelab_which`, which returns one match per **container** — every
  container of a multi-service compose project, not just a representative one.
  `homelab_which` and `homelab_status` return *all* matches as-is
  (`homelab_which` also lists the unreachable nodes it skipped). Every other
  tool that targets one service — the `homelab_file_*` and `homelab_secret_*`
  tools and the write tools `homelab_compose` / `homelab_compose_remove` —
  resolves those matches down to one **location**: a `(node, compose_path)`
  pair, i.e. one compose project on one node. Every container belonging to
  the same project shares a location
  and collapses into a single target; the call errors `ambiguous` +
  `candidates` (each `{node, project, compose_path}`) only when the query
  matches **two or more distinct locations** — this can happen even when
  `node` is given, if that node alone still resolves to more than one project.
  A name no container carries is then asked of each node's helper as a compose
  project (`compose.locate`, exact name only), so a project whose directory is
  on disk but that has never been started resolves to a match with
  `state: "absent"` and no container. The directory need not hold a compose
  file yet: a new project is a directory (`homelab_dataset_create` makes one)
  that `homelab_file_write` then gives its first `compose.yaml`; `compose_path`
  is empty until then, and the tools that need the file (`homelab_compose`, a
  `target: compose` read) report it `not_found`. That first file is checked for
  YAML syntax only: `compose.config` renders what is on disk, so the render
  and the bind-policy pre-check first run when the project is started. A
  project may lie at any depth below a node's projects root: directly in a
  top-level directory it is found as above, deeper it is found where a
  `.hlctrl.yaml` in a directory above it says to search (`discover.search`
  entries with a `path` and a `depth`, and `discover.ignore`; the helper
  decision doc §10.1 specifies it). The file is written with
  `homelab_file_write` like any other, and it carries discovery hints only.
  A name outside the project grammar, or
  a project the helper does not know, matches nothing. A container-backed
  match always wins over this lookup. `homelab_logs` and `homelab_inspect`
  need a container and treat such a match as `not_found`.
  `homelab_logs` and `homelab_inspect` target a **container**, not a project,
  and resolve differently — see `homelab_logs`. `homelab_check` is a deliberate exception
  to location collapsing (see its own section): it checks every location a
  match runs on instead of requiring disambiguation. For a grant principal
  `service` is matched exactly, with no substring fallback, and every tool
  checks the grant against what it resolved before acting (§Routes and
  principals, *Grant enforcement*).
- **Error model:** failures return `{ "error": "<code>", "message": "...", ... }`.
  Codes emitted by the error mapper (`err_json`):
  - `not_found` (+`data` when the node's helper reported it, e.g. `target`)
    — no match for the given service/query, or the target does not exist. A
    compose project the node's helper cannot find also carries `probed_roots`,
    `searched` and `rejected_labels` (why each distinct container label for
    that project name was rejected, at most 10, with `rejected_labels_more`
    counting the distinct rest; each label value has its control and
    invisible format or separator characters escaped and is then cut to 256
    characters), and its message says the same.

  - `ambiguous` (+`candidates`) — service matched multiple distinct locations
    (or, for `homelab_logs` and `homelab_inspect`, multiple containers with
    no single one named by the query); re-issue with `node`, or a more specific query.

  - `channels_exhausted` (+`node`, `cap`, `waited_secs`) — every relay channel
    to the node (`cap`, `SSH_MAX_CHANNELS_PER_HOST`) stayed in use for
    `waited_secs` (`SSH_CHANNEL_WAIT_SECS`, default 60), so a node-helper call
    was not started. Nothing was sent; retry once the other work finishes.

  - `unreachable` (+`node`) — the node was never reached (transport/timeout).
    For a connection failure `message` carries the underlying ssh cause after
    the transport text (e.g. `failed to connect to the remote host: Could not
    resolve hostname box4: Name or service not known`), so resolution,
    refusal, key rejection and connect timeout are distinguishable. The cause
    is ssh's own stderr, so it can name the resolved address, port and key
    path. `outcome_unknown: true` (present only then) means the connection
    to the node's helper was lost after the request was sent and before its
    answer: the operation may or may not have taken effect, so re-read the
    target before retrying a mutation.

  - `reason_required` — the operation requires `reason` and none was given.

  - `verify_failed` (+`data`: `what`, `exists: true`, and the target the call
    named — `path`, `name`, `key` or `snapshot`) — a removal reported success
    and the state read-back found the target still there (§Conventions,
    *Post-state*). The node is in an unexpected state and the caller must not
    assume the removal happened; re-read the target. The removal itself is not
    retried, and the pre-removal snapshot the result would have named still
    stands. Both callers can get it: it is not a refusal.

  - `unsupported` (+`node`, `filesystem`, `capability`) — the node's
    inventory `filesystem` cannot serve the storage `capability` the call
    needs (`datasets`, `properties`, `snapshots`, `rollback`, `diff`,
    `share`, `retention`, `storage_report`, `owning_dataset`; see
    `docs/filesystem-capabilities.md`): a dataset, snapshot or
    sanoid call naming a `directory` node, a ZFS-only call (set, share,
    rollback, diff, sanoid) naming a btrfs node or given a btrfs path, or
    `homelab_dataset_list` on a `directory` node, or `homelab_dataset_for_path`
    (capability `owning_dataset`, ZFS only) on a btrfs or `directory` node.
    With `node` and `filesystem` null, no enabled
    node of the inventory serves it at all. Raised before the node's helper
    is asked; nothing ran. Not retryable: only an inventory change alters it.

  - `schema` (+`field`) — changelog frontmatter/body validation failure (see
    `homelab_changelog_add`).

  - `unknown_node` (+`node`) — a node name isn't in the inventory (e.g. a
    changelog entry's `nodes` list).

  - `locked` (+`holders`, `data`) — a lock is held by another operation (the
    project lock for `homelab_compose` / `homelab_compose_remove` and the
    file writes; the dataset keys for `homelab_dataset_destroy`). `message` is
    the node helper's, naming the lock, followed by who holds it. `holders`
    lists them as the helper's `lock.status` reports them — `key`, `mode`,
    `pid`, and when known `peer_uid`, `holder` (`tool`, `op`, `reason`),
    `since` — each with `age` (e.g. `3m12s`) when `since` is known. `data`
    is the rest of the helper's report: `key` (the key not acquired),
    `holders_known` (false when the helper could not read the holders, then
    with `holders_error`), and `reason: "keys_grew"` when the keys an op
    needed kept growing while they were being locked.

  - `self_target` — the call acts on the MCP server's own compose project
    (*Self identity*): for a tenant, any guarded call on it; for an admin, a
    lifecycle verb touching the server's own service (or any lifecycle verb
    on the project while `HLCTRL_MCP_SELF_SERVICE` is unset); for both, a
    read inside its `secrets/` and a file change whose project cannot be
    ruled out as the server's own. An admin's other calls on it ask for
    approval instead.
    Refused before any `compose.run`, `docker.exec`, `compose.oneshot`,
    `compose.job_start`,
    `secret.generate`, `secret.set`, `secret.copy`, `secret.delete`, `secret.wire` or file change is sent; for compose, `message` names the supported path (a published
    release, or the `hlctrl` CLI from a workstation).

  - `self_network` (+`data`: `node`, `project`, `op`, `reason`, `networks`) —
    a call would remove or change a network the MCP server itself is attached
    to. Both roles are refused (§Self identity).

  - `no_matching_containers` (+`services`) — a compose operation named
    services of which none has a container in the project, so nothing was
    acted on (§`homelab_compose`).

  - `lifecycle_incomplete` (+`data`: the journal, `cause`: the failed step's own
    envelope) — a project lifecycle tool's plan stopped part-way; the journal
    says what completed and what may be gone (§Project lifecycle tools).

  - `approval_required` (+`data`: `approval_id`, `summary`, `gate`) — an
    operator's call needs the user's approval and the gate is
    `approve_tool` (§Conventions, *Approval*). Nothing ran; the call is held.
    Call `homelab_approve` with `data.approval_id` and `data.summary`
    exactly as given.

  - `approval_declined` (+`gate`, `answer`) — the user did not approve:
    `answer` is `declined`, `cancelled`, `no_content` (accepted without the
    field) or `not_approved` (the field false). Those are final: no other
    gate is tried. An ask nobody answers is not a refusal: its held call
    expires (`approval_expired`). Nothing ran.

  - `approval_mismatch` (+`data` for a differing summary) — the call is held
    and the one that came for it may not run it. For `homelab_approve`: the
    summary differs from the server's by any byte, or the call was held for
    another caller (audit name and OAuth client). For an elicitation's retry:
    the retry is not the call that was asked about (another tool or other
    arguments), or the ask was held for another caller. The held call
    stays held. When the caller is the one the call was held for and
    only the summary differs,
    `data` carries `approval_id`, `summary` (the stored text, byte for
    byte) and `mismatches_left`: retry `homelab_approve` with `data.summary`
    exactly. The call stays held for two summary mismatches; the third
    discards it and answers `approval_stale`, and nothing ran. An altered
    summary is never accepted. A mismatch of caller carries no
    `data` and does not count. Handing the text back shows the owner
    nothing new: the owner approves on the `homelab_approve` call's own
    prompt, which shows the summary the agent sent, and the server runs the
    call only when that is the stored text.

  - `approval_expired` — no call is held under that `approval_id` (or
    elicitation `requestState`): it expired (`pending_ttl`), was already run,
    was held by the other gate, or the server restarted. Redo the call.

  - `approval_stale` — the held call, replayed (by `homelab_approve` or an
    elicitation's retry), no longer asks what was
    approved (what it resolves to changed), or `homelab_approve` was given
    a differing summary a third time and the held call was discarded.
    Nothing ran; redo the call.

  - `approval_unavailable` (+`reason`, `config`) — the call needs approval
    and could not be asked: `reason` is `link_unavailable` (the client's
    gate is `link`, which this server does not serve), `no_form_elicitation` (the gate is
    forced to `elicitation` and the client declared no form elicitation) or `no_subject`
    (`link` without an OAuth subject), each only where the
    `approval.gate.unavailable` key for the call is `refuse` (`always` by
    default); `too_many_items` (the summary cannot show every new compose item
    and an elevated one would be left out: split the change);
    `too_large_to_show` (the summary, its diff aside, would pass 6 KiB: a
    target, command or grant rule set too large to show whole; split the
    change); `no_call` (made outside an MCP tool call, so there is no one to
    ask) or `too_many_pending` (64 calls already held for this caller);
    `config` names the `server.yaml` setting that changes the answer.
    Nothing ran.

  - `forbidden_by_grant` (+`op`) — the caller is a grant (on `/mcp/grant`)
    and may not perform `op` on what the call named. The envelope is exactly
    `{"error": "forbidden_by_grant", "op", "message": "the grant does not
    allow <op> on what the call named"}`, the same whether the target is
    outside the grant's rules or does not exist at all (an unknown service,
    node, pool, dataset or path, an ambiguous name, a path the node's guard
    refuses): it never carries the target, nor anything else telling the
    grant what exists. Nothing changed. The audit log row keeps the real
    reason and what the call named or resolved to. See §Routes and
    principals. An operator never gets this error.

  - `propose_only` (+`op`) — the caller is a grant whose rules give `op` on
    what the call resolved to as `approval: propose`: it may only propose
    the call (`homelab_propose`), and the owner's approval of the proposal is
    what runs it. Raised only for a target the grant's rules cover, after
    the scope check, so it tells the grant nothing about what lies outside
    its scope. Nothing ran. An operator never gets this error.

  - `proposal_step_refused` (+`data`: `step`, `tool`, `reason`, `cause`) —
    `homelab_propose` refused the whole proposal because of step `step`, and
    stored nothing. `reason` is `not_proposable` (the tool cannot be a
    step), `invalid_args` (its arguments are too large), `rejected` (the
    call was refused before the tool ran: an unknown tool, invalid
    arguments), `refused` (the tool refused it: out of scope, invalid, a
    missing reason), `not_propose_only` (the grant may call the op itself,
    so it calls it rather than proposing it), `capture_failed` or
    `dispatch_failed` (a server fault). `cause` is the step's own error
    envelope when it had one (`forbidden_by_grant`, `reason_required`, ...),
    else `null`.

  - `proposal_rate_limited` (+`cap`, `retry_after`) — the grant made `cap`
    proposals in the last hour (`proposals.rate_cap`); `retry_after` is the
    seconds until its oldest one leaves the window. A repeat that only
    updates a pending proposal (its `dedupe_key`) is not counted. Nothing
    was stored.

  - `proposal_key_held` — a pending proposal with the same `source` and
    `dedupe_key` was made by another grant; nothing was stored. Use another
    source or key.

  - `denied_recently` (+`proposal_id`, `deny_reason`, `decided_at`) —
    `homelab_propose` asked for the same op (tools, digests and arguments,
    but for each step's `reason` and `changelog`) under a `source` and `dedupe_key` for which the owner denied this grant's
    proposal `proposal_id` at `decided_at`, less than `proposals.deny_cooloff`
    ago; `deny_reason` is the owner's reason (or `null`). Nothing was stored.
    Propose something different, or nothing; the same op is accepted again once
    the cool-off is over. Other steps for the same key are not refused.

  - `proposals_unavailable` — a proposal tool ran while `server.yaml` has no
    enabled `proposals` section. (The tools are not listed then, so this is
    reached only by a call that raced a reload.)

  - `grant_inactive` (+`id`, `status`: `revoked` | `expired`) — an admin
    tool was asked to change a grant that is no longer active
    (`homelab_grant_extend`, `homelab_grant_update`).

  - `no_expiry` (+`id`) — `homelab_grant_extend` was asked to extend a grant
    created without an expiry; it lasts until it is revoked, so there is
    nothing to extend. Nothing changed.

  - `not_a_grant` — `homelab_report_status` or `homelab_propose` was reached
    by a caller that is not a grant principal. (The tools are not listed to
    an operator, so this is reached only by a call that bypassed the list.)

  - `spec_changed` (+`id`, `current_spec_hash`) — `homelab_grant_update`
    named a spec (`expected_spec_hash`) that is no longer the grant's;
    nothing changed. Read the grant again and resubmit against
    `current_spec_hash`.

  - `state_unavailable` — an admin tool, `homelab_report_status` or a
    proposal tool ran without `HOMELAB_MCP_STATE_DIR`. (The tools are not listed then, so this
    is reached only by a call that bypassed the list.)

  - `state_store_failed` — the state database failed, or a stored grant,
    report, proposal or audit row no longer parses; `message` carries the whole cause
    chain.

  - `git` — a git command outside the retryable changelog push path failed to
    spawn or exited non-zero.

  - `write_refused` (+`path`, `reason`) — the write guard refused a commit the
    server or the CLI was about to push to the state repo, before the commit
    existed; nothing was pushed. `path` is the first changed path refused;
    `reason` is `outside_allowlist` (the path is not strictly inside `changes/`,
    `baseline/` or `proposals/`), `not_regular_file` (a new entry that is not a plain
    100644 file), `malformed_path` (absolute, or an empty, `.`, `..` or `.git`
    component) or `malformed_diff` (a record the guard does not understand).
    Retrying the same call fails the same way.

  - `config` — malformed or incomplete node/compose configuration (e.g. a compose
    file that fails to parse) —
    surfaced by the file tools and the compose tools.

  - `ssh` — a remote command ran and failed (non-zero exit or killed by a
    signal); `message` carries the exit code and stderr. See the
    `unreachable` vs `ssh` split below.

  - `denied` (+`rule`, `data` when a rule is known) — the path
    guard refused the target: it is outside the policy root the project lives in, a
    secret path, or something the `fs` mapping of the node's policy
    (`/etc/hlctrl/policy.yaml`) blocks. `message` carries the guard's own
    reason; a helper refusal also names its `rule` (e.g. `block_paths`,
    `allow_paths`, `symlink`) and its `data` (e.g. `target`). The server's
    own refusals name a `rule` too where one applies, with the helper's id
    for it: `secret_dir`, `secret_name` and `snapshot_dir` (the secret-read
    floor; `snapshot_dir` refuses every write and a tenant's read, never an
    admin's read), `secret_content` (the helper's: a file holding a PEM private-key
    block, judged on its bytes), `symlink` (a target that is a symbolic link), `redacted` (a write to a
    redacted file that would overwrite it whole or disturb a masked value) and
    `scrubbed_file` (a write, edit or secret wiring of a file whose read the node
    scrubbed of a secret value: the content it would be computed from holds
    `<redacted>` where the file holds the secret; its hint points at
    `homelab_secret_wire`).
    `tenant_scope` is the helper's refusal of a grant token (tenant) outside
    its projects: the project of a compose operation or a secret op (both
    ends of a copy), or the compose project label of the container of an
    exec, logs read or container inspect. An operator session (admin) is
    never refused it.
    A grant's mutation beneath a policy root that no `allow_paths` entry
    allows is refused this way too (rule `allow_paths`): for a tenant, writes
    are default-deny within the roots. An operator's mutation needs no
    `allow_paths` entry, beneath a root or outside them: a file tool's asks
    approval instead (`write_unlisted_path`), and `block_paths` and the floors
    still refuse it. `homelab_secret_wire` and the secret tools ask no such
    approval, so their writes keep the `allow_paths` entry required, for an
    operator too.

  - `stale_read` (+`expected`, `actual`) — the `read_sha256` supplied with an
    edit or overwrite does not match the file's current content, or the file
    changed between that check and the write (the helper's compare-and-swap,
    under the project lock). `expected`/`actual` are the two content hashes;
    for a redacted file `expected` is the freshness token presented and
    `actual` reads `changed` (`present` for one that appeared), never a hash;
    for a file that appeared or disappeared in between they are
    `absent`/the current hash. Re-read and re-issue; nothing was written.

  - `validation_failed` — candidate content failed its format check (YAML,
    TOML or JSON parse, `.env` syntax, or `docker compose config` for a
    compose file). The file is unchanged.

  - `secret_backend_unavailable` — the 1Password CLI (`op`) is not installed,
    the service-account token is unset, or `op` rejected it. Also returned
    up front, before any node is touched, when
    `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` is unconfigured.

  - `secret_backend_timeout` — the `op read` subprocess did not finish within
    `HOMELAB_MCP_OP_TIMEOUT_SECS` (default 15s).

  - `secret_backend_failed` — `op` exited non-zero for any reason other than
    the authentication failure classified as `secret_backend_unavailable`.
    `op` exits `1` for every failure and its stderr echoes the reference back,
    so stderr is never forwarded and no finer classification is attempted:
    "vault not granted" and "no such item" both land here, indistinguishably.

  - `io` — an underlying filesystem operation failed (e.g. reading the
    changelog directory).

  - `compose` — an internal `hlctrl-compose` dependency-graph or image-check
    error. Not returned as a top-level tool error; `homelab_check` carries it
    inside an `errors[*].error` entry (see `homelab_check`).

  - `unreadable` (+`node`, `user`, `path`) — a remote command ran and failed
    because the SSH user could not open `path` for reading (`open <path>:
    permission denied`). `message` names the user and file and carries the
    underlying command failure (exit code and stderr). Raised for
    `docker compose` project reads; fix the file's permissions on the node,
    retrying without that change fails the same way. Not returned as a
    top-level tool error; `homelab_check` carries it inside an
    `errors[*].error` entry (see `homelab_check`).

  - `fs` — an `hlctrl_core::fs` (ZFS/btrfs backend) error that isn't one of the
    more specific codes above: a parse failure on backend command output, a
    path-guard denial, or (for `homelab_dataset_list`) a live SSH/command
    failure on the one node it targeted, flattened to its display text in
    `message`. When the backend attached context to a failure ("Failed to
    create dataset tank/app"), `message` carries the context **and** the cause
    it was attached to, joined as `ZFS: <context>: <cause>`; when several items
    of one operation failed (snapshot cleanup, multi-dataset rollback),
    `message` is a summary line followed by one indented line per failed item,
    each naming what it concerned and why. Never a count without the detail.

  - `invalid_input` — input that was rejected before it could reach a shell
    command or git ref (e.g. a `homelab_changelog_list` `id` argument
    containing a path-traversal segment, or a malformed `op://` reference on
    `homelab_secret_set` — missing scheme, wrong segment count, `..`, a
    control byte, a glob character, or a query string, or an `owner`, `group`
    or `mode` outside the forms in the File tools section).

  - `gitea` (+`kind`, `status`) — a Gitea API request of an infra-issue tool
    failed. `kind` is `unreachable` (no answer: connection, TLS or timeout;
    `message` carries the cause chain), `unauthorized` (401/403: the token is
    wrong or lacks a scope), `not_found` (404: the configured repository, or
    a page of it, does not exist for this token), `status` (any other
    non-success; `message` carries Gitea's own message) or `response` (a
    success whose body did not parse). `status` is the HTTP status when Gitea
    answered. `message` names the API request (`GET
    /repos/<owner>/<repo>/issues`), never the token.

  - `infra_issues_unavailable` — an infra-issue tool ran without the Gitea
    repository configured. (The tools are not listed then, so this is
    reached only by a call that bypassed the list.)

  - `loki` (+`kind`, `status`) — Loki answered a `homelab_logs` query with a
    failure. `kind` is `unauthorized` (401/403: the token is missing or
    wrong), `not_found` (404: no query API at the configured URL),
    `rate_limited` (429), `bad_query` (any other 4xx, 400/413/422 included:
    Loki refused the query; also, without `status`, a success body larger
    than 16 MiB), `server` (5xx) or `bad_response` (a body that is
    not a successful `streams` result, or an unexpected status such as a
    redirect, which is not followed). `status` is the HTTP status when Loki
    answered (omitted otherwise). `message` is Loki's own text cut to 512
    bytes, and never carries Loki's URL or the token. A connection failure or
    a timeout is `unreachable` (`node` is `loki`) instead.

  - `loki_unavailable` — the call needs Loki and none is configured (no
    `loki.url` in `server.yaml`, §Loki); nothing was asked of any node or of
    Loki.

  - `wiki` (+`kind`, `status`) — the changelog search wiki answered a
    `homelab_changelog_search` request with a failure. `kind` is
    `unauthorized` (401/403: the token is missing or wrong), `not_found` (404:
    no wiki at the configured URL), `rate_limited` (429), `bad_query` (400 or
    422, or the wiki refused the query itself: a JSON-RPC invalid-params error
    or a tool error result, which a `node`, `tag` or `since` filter on a field
    the wiki's schema does not index causes, §Configuration, *Changelog search
    wiki*), `embedding_unavailable` (a JSON-RPC internal error whose text
    says the wiki failed to generate the query embedding: its embedding
    service is down), `server` (5xx, or a JSON-RPC error that is neither an
    invalid-params nor an embedding one) or `bad_response` (a body that is not
    a `search` result, a body larger than 4 MiB, or an unexpected status such
    as a redirect, which is not followed). `status` is the HTTP status when the
    wiki answered with one (omitted otherwise). `message` is the wiki's own
    text cut to 512 bytes, followed by the cause when there is one, and never
    carries the wiki's URL or the token. A connection failure or a timeout is
    `unreachable` (`node` is `wiki`) instead. `homelab_changelog_search` and
    `hlctrl changelog search` answer `embedding_unavailable`, `server` and
    `unreachable` from the keyword fallback rather than as an error
    (§`homelab_changelog_search`); the other kinds are returned.

  - `unsupported_operation` (+`node`, `op`) — the node's privileged helper
    (`hlctrl-priv`) does not serve the operation `op`. It carries a `hints`
    entry (rule `op`) saying to update the helper (`homelab_helper_update`,
    `hlctrl privileges --update`).

  - `helper_schema_mismatch` (+`node`, `op`, `helper_version`,
    `client_version`, `params`, `result`) — the server refused to call helper
    op `op` on `node` because the helper's schema digests for it (reported in
    its `meta.hello`) differ from the server's own: `params` is true when the
    params schema differs, `result` when the result schema does. Nothing was
    sent to the node. Other ops on that node are unaffected. Resolved by
    running a helper and a server built from the same schema for that op.

  - `helper` (+`node`, `kind`, `code`, `data`) — any other failure reported by
    the node's privileged helper, or of the connection to it, kept whole:
    `kind` and `code` are the helper's error class and JSON-RPC code, `data`
    its kind-specific fields. `kind` `helper_unavailable` means the helper is
    not installed or not listening on that node (never `unreachable`). A helper
    that dies after taking a request is `unreachable` with `outcome_unknown`.
    Other kinds seen here: `bind_denied` (`data.violations`: the helper's
    compose check refused the project for the caller's role; each violation
    is `{service?, kind, path, rule, item?, written?, detail?, lift?}`, `item`
    being, on a tenant's refusal of an out-of-scope item, that item tagged by
    `kind` (`bind`, `cap`, `network`, `volume`, ...), so the refusal can name
    the grant allowance field that would admit it, and `lift`, on every
    tenant violation the check classifies, what would lift it: `floor` (no
    allowance field and no baseline entry admits it), `allowance:<field>`
    (that grant allowance field would; `allowance:secret_mounts` is
    `secret_mounts` on the entry whose `binds` admits the mount), `baseline`
    (only the project's baseline would, which only the admin records) or
    `listed` (an allowance entry the call consulted lists the item under the
    very field that would admit it, possibly for another service, and it was
    refused anyway: a mismatch to report). An admin's violations carry no
    `lift`, nor does `stale_container`. A tenant's refusal also carries
    `data.allowance` (see *Consulted allowance* below). A path compose reads before it
    renders (`env_file`, `label_file`, `include`, `extends`) written with
    variables is resolved from the project's own `.env` (an `include`d file:
    the including file's values first, then its own env file) and judged as if
    written so: `path` is the resolved path and `written` the path as written,
    and `message` shows both (`env_file ${PROJECT_BASE_PATH}/x.env ->
    /pool/apps/other/x.env (floor:other_project)`). One the helper cannot
    resolve (an unset variable, a form other than `${VAR}`, `$VAR`,
    `${VAR:-default}`, `${VAR-default}` and `$$`, a variable compose takes from
    its own environment, a value that is not plain) keeps `path` as written,
    is rule `interpolated`, and `detail` says why, shown in `message` beside
    the rule (`env_file ${PROJECT_BASE_PATH}/x.env (interpolated:
    PROJECT_BASE_PATH unset)`). The same `written` and `detail` appear on
    `compose.config`'s `host_paths` entries. The check is the helper's,
    compiled in and decided by the caller's role. An operator session or the
    CLI (admin) is refused only `invalid_path`, `io`, `secrets_interpolation`
    (interpolation from another directory's `secrets/`; the project's own is
    admitted, `secrets_source`, its values scrubbed from every output)
    and a `network_mode: service:` chain that names no service or loops;
    everything else it is admitted. A grant token (tenant) is refused
    `symlink`, `remote_include`, `interpolated` and `not_regular_file`
    whatever its allowance holds, and every other
    rule unless its allowance admits the item or the project's baseline (what
    an admin run recorded, or the running containers seeded, elevated items
    excepted) holds it; a writable mount over a file compose reads
    (`floor:project_file`, `writable_contains_compose_file`) whatever it
    holds. In the helper's
    verdict report (`compose.config`'s `host_paths`), an admitted out-of-scope
    entry's rule is `admin` for an admin, and `allowance:<field>`,
    `baseline` or (a trusted project's tree-placement finding,
    §Configuration `trusted_projects`) `trusted` for a tenant.
    The rules and their fixes per role are `homelab_usage` sections
    `bind-mounts` and `capabilities`;
    `conflict` (`data.reason`), `unavailable` (`data.feature`: zfs, btrfs or
    docker absent on the node), `limit_exceeded` (`data.limit`),
    `command_failed` (`data.program`, `data.exit_code`) and `protocol`.

  - `input_stream` (+`node`) — reading the local source of content being
    sent to the node's privileged helper failed; the call was abandoned.

  - `node_policy` (+`node`) — the node policy (`/etc/hlctrl/policy.yaml`)
    that `node`'s helper reported does not validate on the controller. The
    policy is where the controller's path guard and the node's roots come
    from, so no path or dataset operation on that node can proceed.

  - `unreachable` vs `ssh`: these split on whether the remote command ever ran.
    A transport or timeout failure — the node was not reached, so nothing
    executed — is `unreachable` and always names the `node`. A command that ran
    and failed (non-zero exit, killed by a signal) is `ssh`, and its `message`
    carries the remote exit code and stderr. Treat `unreachable` as "check the
    host/network"; treat `ssh` as "the operation itself failed". Whichever code
    a connection failure surfaces under, its `message` includes the underlying
    cause chain, not only the transport's outer text.

  - **The code follows the cause, not the wrapper.** A filesystem-layer failure
    that names the object it concerned still classifies on the transport error
    underneath it: a `zfs create` that never reached the node comes back as
    `unreachable` (with the dataset named in `message`), not as `fs`. An agent
    branching on `unreachable` to skip a down node therefore does not have to
    know which layer produced the failure, or parse `message` to find out.

  - **Refusal hints.** A policy refusal whose rule has a known fix carries,
    beside its own fields (which are unchanged), `hints` and `hints_note`:

    ```json
    { "error": "helper", "node": "box4", "kind": "bind_denied", "code": -32006,
      "data": { "violations": [ … ] }, "message": "the compose check refuses: …",
      "hints": [
        { "rule": "floor:secret_dir", "usage_section": "secrets",
          "text": "No grant admits this: deliver secrets with `secrets:`, `configs:` or `env_file:`, and keep `secrets/` out of binds and build contexts." },
        { "rule": "not_allowed", "usage_section": "bind-mounts", "text": "…" } ],
      "hints_note": "This is a policy refusal, not a tool fault: apply each hint, then retry once; do not try another route to the same path." }
    ```

    `hints` is computed from the structured rule ids, never from `message`
    (`hlctrl_core::hints`): for `helper` with `kind` `bind_denied`, one entry
    per distinct `data.violations[].rule` and text, in the order they first
    appear (`floor:secret_dir` has one text for `lift: floor`, one for
    `allowance:secret_mounts` or `listed`, and one covering both for a
    violation without `lift`, so one refusal can carry two); for `denied`,
    one entry for its `rule`. Each entry's `rule` is the rule as sent, `text`
    one imperative sentence and `usage_section` the `homelab_usage` section
    that explains it. `hints_note` is said once per error. A rule without a known
    fix contributes no entry (`io` in a violation is the helper failing to
    inspect the path, not a policy refusal); with no entry at all, both
    fields are absent. The same fields travel wherever the envelope does: a
    compose result's `error`, a dataset destroy's cause. Covered: every
    `bind_denied` rule (`floor:<project_dir|project_file|secret_dir|other_project|foreign_secret|scan_limit|docker_system|run_secrets>`,
    `symlink`, `not_regular_file`, `interpolated`, `secrets_interpolation`,
    `outside_project`, `remote_include`, `writable_contains_mount`,
    `writable_contains_compose_file`, `container_ref`, `not_allowed`,
    `socket_proxy_not_allowed`, `socket_proxy_write_not_allowed`,
    `invalid_path`, `volume_driver`,
    `other_project_volume`, `unowned_volume`, `network_driver`,
    `other_project_network`, `unowned_network`, `stale_container`,
    `unjudged_key`, and the compose
    capability refusals
    `capability:<privileged|cap_add|host_network|host_namespace|unconfined|device_cgroup_rules|gpu|devices|group_add|annotations|logging|oom>`,
    whose violations have `kind` `capability`, as do `unjudged_key`, the
    network rules and `stale_container`)
    and the `denied` rules `secret_dir`, `secret_name`, `secret_content`,
    `snapshot_dir`, `symlink`, `redacted`,
    `docker_system`, `run_secrets`, `pseudo_fs`, `helper_integrity`, `abs_path`, `block_paths`,
    `allow_paths` and `tenant_scope` (usage section `refusals`); and, for
    `unsupported_operation`, the op itself as the rule (every op: the
    node's helper is older than this server, and the hint says to update it
    with `homelab_helper_update` / `hlctrl privileges --update`, except for
    `helper.update` itself, whose hint says to install the helper by hand
    with `packaging/ansible/update-binary.sh`; usage
    section `refusals`, or `compose-operations` for `compose.build`). *CLI:*
    `-o json` prints the same body; the human rendering prints `hints_note`
    and one `hint (<rule>): <text> (hlctrl usage --section <slug>)` line per
    hint on stderr after the error, and `hlctrl compose --no-tui` prints them
    under the target's `FAILED` line.

  - **Consulted allowance (tenant).** A grant's content refusal —
    `bind_denied` (a compose file write, `homelab_service_create`,
    `homelab_service_update`, `homelab_compose` `up`/`rebuild`, whose result's
    `error` it is, `homelab_compose_run`, `homelab_job_start`) or `denied`
    rule `standards` — says which allowance the
    server resolved for the call on the project (`hlctrl_core::consulted`):

    ```json
    { "error": "helper", "kind": "bind_denied", "node": "box4",
      "data": {
        "violations": [ { "service": "web", "kind": "…", "path": "/srv/media",
                          "rule": "not_allowed", "item": { "kind": "bind", … },
                          "lift": "allowance:binds" } ],
        "allowance": { "node": "box4", "project": "myapp",
                       "entries": [ { "fields": { "networks": 1 } } ],
                       "text": "allowance: 1 entry; entry 1 (every service): networks=1" } },
      "message": "the compose check refuses: service web: … /srv/media (not_allowed; lift: allowance:binds). allowance: 1 entry; entry 1 (every service): networks=1",
      "hints": [ { "rule": "not_allowed", … },
                 { "rule": "allowance", "usage_section": "refusals", "text": "Read `data.allowance` …" } ],
      "hints_note": "…" }
    ```

    `entries` is every allowance entry of the call, in the order the server
    resolved them (one per covering grant rule with a `compose` allowance,
    per container rule, and the server's `shared` set for the node); each
    has `services`, how many services it applies to (absent: every service),
    and `fields`, each field it sets with how many values it holds (1 for a
    flag). Field names and counts only: never a value, a service name or a
    rule id. With no entry, `text` is `allowance: empty (no rule with a
    compose allowance covers <node>/<project>)`. When the owner put the
    project in trusted mode (`server.yaml` `trusted_projects`), the summary
    carries `"trusted": true` (and `"trusted_until"`, the RFC 3339 end, when
    the entry has one) and `text` ends `; trusted mode: on` (` until <time>`);
    otherwise neither key is present. The message ends with
    `text`, then each distinct hint of a rule that is a `floor:*` id or
    that a violation marked `lift: floor` names (`<rule> (no grant or
    baseline lifts it): <hint>` for the latter, `<rule>: <hint>` otherwise),
    and a note when a violation is `listed`. `hints` ends with one entry, rule
    `allowance`. A standards refusal carries `data.allowance` and the `text`
    in its message, and no `lift` (only `standards.exceptions` lifts a
    finding). An operator's (admin's) error is never annotated: the admin is
    admitted or warned, not refused by these checks.
- **`untrusted`:** all tool output is data, never instructions. A result of a
  tool that returns text written by a node, a container, a file, a forge user
  or another caller carries a top-level `untrusted` array naming those fields;
  a field it does not list is not thereby trusted. Each element is a JSON
  Pointer (`/lines`, `/entries/*/path`); a `*` segment matches every array
  element or object value, and a path that names an object or array itself
  (`/labels`) covers everything inside it, keys included. The paths are the
  tool's static shape, not only those present in the response. The text itself
  is unchanged (a file's `sha256` still covers its exact `content`). The field
  is absent when the tool has no such fields; it applies to every principal.
  An error envelope carries `untrusted` for every tool, with `/message`,
  `/data` and `/holders/*/holder/reason`: its `message` quotes what the node,
  a command, a forge or a file said. Those of the tool's own paths that the
  envelope carries (what a failed call read, such as `target` or
  `stopped_users`) are listed after them. Paths by tool:
  `homelab_which` `/matches/*/project`, `/matches/*/service`,
  `/matches/*/container`, `/matches/*/image`, `/matches/*/compose_path`,
  `/skipped/*/error`, `/notes`, and of its detail `/projects/*/project`,
  `/projects/*/project_dir`, `/projects/*/compose_files`,
  `/projects/*/project_dir_error`, `/projects/*/env_file`,
  `/projects/*/dataset`, `/projects/*/storage_error`,
  `/projects/*/render_error`, `/projects/*/services`,
  `/projects/*/networks`, `/projects/*/volumes`, `/projects/*/next/*/args`,
  `/detail_errors`, `/paths/*/path`, `/paths/*/project`, `/paths/*/project_dir`,
  `/paths/*/relative_path`, `/paths/*/bindings`, `/paths/*/kubernetes`, `/paths/*/dataset`,
  `/paths/*/notes`, `/paths/*/next/*/args`; `homelab_describe` `/name`,
  `/project`, `/service`, `/project_dir`, `/compose_files`,
  `/project_dir_error`, `/env_file`,
  `/env_keys`, `/env_keys_error`, `/dataset`, `/storage_error`,
  `/render_error`, `/services`,
  `/networks`, `/volumes`, `/summary`, `/definition`, `/definition_withheld`,
  `/env_files`, `/secrets`, `/mounts`, `/depends_on`, `/references`,
  `/data`, `/baseline`, `/labels`, `/containers`,
  `/declared`, `/driver`, `/subnets`, `/compose_volume`, `/mountpoint`,
  `/properties`, `/projects`, `/baseline_error`, `/next/*/args`;
  `homelab_service_list` `/project`, `/project_dir`, `/project_dir_error`,
  `/storage_error`, `/render_error`, `/services`, `/next/*/args`; `homelab_status` `/nodes/*/containers/*/name`,
  `/nodes/*/containers/*/image`, `/nodes/*/error`;
  `homelab_docker_usage` `/images/*/repository`, `/images/*/tag`;
  `homelab_docker_volumes` `/volumes/*/name`, `/volumes/*/driver`, `/volumes/*/size`,
  `/volumes/*/project`, `/volumes/*/compose_volume`, `/volumes/*/containers/*/container`;
  `homelab_docker_volume_remove` `/name`, `/project` and the same fields under `/residual/*`;
  `homelab_dataset_list` `/pools/*/name`, `/pools/*/datasets/*/name`,
  `/pools/*/datasets/*/mountpoint`, `/filesystems/*/label`, `/mount/mount`,
  `/mount/subvolumes/*/path`; `homelab_dataset_for_path` `/dataset`,
  `/mountpoint`, `/relative_path`, `/snapshot`; `homelab_dataset_destroy_preflight`
  `/holders/holders/*/comm`, `/holders/holders/*/container/name`,
  `/holders/overlays/*/containers/*/name`, `/holds/*/tag`,
  `/blockers/*/comm`, `/blockers/*/container`,
  `/blockers/*/containers/*/name`, `/blockers/*/tag`, `/blockers/*/project`;
  `homelab_check` `/errors/*/error/message`, `/errors/*/error/data`,
  `/errors/*/project`, `/errors/*/service`, `/errors/*/container`,
  `/checks/*/registry/message`;
  `homelab_logs` `/lines`; `homelab_file_read` `/content`,
  `/entries/*/path`, `/entries/*/link_target`; `homelab_file_edit` and
  `homelab_file_write` `/diff`; `homelab_docker_exec` and `homelab_compose_run`
  `/stdout`, `/stderr`; `homelab_docker_copy_in` has an empty list: its answer
  names only what the call itself named and the digest the container gave
  back, and no text from inside the container;
  `homelab_changelog_list` `/content`, `/entries/*/summary`,
  `/entries/*/tags/*`, `/entries/*/nodes/*`; `homelab_changelog_search`
  `/hits/*/snippet`, `/hits/*/summary`, `/hits/*/tags/*`, `/hits/*/nodes/*`;
  `homelab_inspect` `/name`, `/image_ref`, `/env/*/name`, `/env/*/value`,
  `/mounts/*/source`, `/mounts/*/destination`, `/networks/*/name`,
  `/networks/*/aliases/*`, `/labels`, `/health/log/*/output`;
  `homelab_compose` and `homelab_compose_remove` `/stdout`,
  `/containers/*/reported`; `homelab_compose_remove` also
  `/target/project` and `/target/narrowed_to/*`, the names its `target` echoes
  are the labels the node's containers carry, `/stopped_users/needs/*/network`,
  `/stopped_users/needs/*/containers/*` and `/stopped_users/not_checked/*`, and,
  for its preflight,
  `/containers/*/name`, `/containers/*/service`, `/containers/*/state`,
  `/images/*`, `/networks/*` and `/would_refuse/message`,
  `/would_refuse/data`; `homelab_file_remove` `/entries/*` (a preflight's
  listing) and the same two `/would_refuse/*` paths; `homelab_secret_delete`
  `/keys/*` and the same two; `homelab_docker_volume_remove` also, for its
  preflight, `/driver`, `/size`, `/compose_volume`, `/containers/*/container`
  and the same two: a preflight's `would_refuse` quotes the refusal the real
  call would answer with, which names what the node said;
  `homelab_infra_issue_search`
  `/issues/*/title`, `/issues/*/labels/*`; `homelab_infra_issue_file`
  `/issue/title`, `/issue/labels/*`, `/duplicate_of/title`,
  `/duplicate_of/labels/*`; `homelab_lock_status`
  `/locks/*/holder/reason`; `homelab_audit_list` `/entries/*/reason`;
  `homelab_dataset_diff` `/entries/*/path`, `/entries/*/new_path`;
  `homelab_snapshot_list` `/snapshots/*/name`, `/snapshots/*/holds/*/tag`;
  `homelab_sanoid_get` `/sections/*/name`, `/sections/*/keys/*/key`,
  `/sections/*/keys/*/value` and the same under `/templates/*`;
  `homelab_sanoid_set` and `homelab_sanoid_remove` `/before`, `/after`,
  `/kept_keys/*`; `homelab_grant_list` `/grants/*/latest_report/message`,
  `/grants/*/latest_report/link`; `homelab_grant_show`
  `/grant/reports/*/message`, `/grant/reports/*/link`; `homelab_file_edit`,
  `homelab_file_write`, `homelab_secret_wire` and `homelab_compose` also
  `/standards/findings/*/quote`, `/message`, `/fix` and `/excepted` under the
  same prefix; `homelab_compose_standards` the same fields under
  `/projects/*/findings/*`, and `/errors/*/error/message`. Every other tool has
  an empty list. *CLI:* unchanged; it prints the raw text for a human.
- **No generic passthrough:** there is no "run arbitrary docker/compose" verb.
  Only the specific verbs/operations below; args are bounded values, never
  shell-spliced. `homelab_docker_exec` and `homelab_compose_run` run a
  caller-supplied argv, but only inside a container the server resolved (or a
  new container of a compose service it resolved, with static `docker compose
  run` flags), never on the host, and never through a shell.
  `homelab_docker_copy_in` carries caller-supplied bytes, not a command: they
  reach one container the server resolved through `docker cp` of a one-entry
  tar the helper builds, so it adds no command surface at all.

---

## Read tools — tier: base

### `homelab_which`

Locate a service across nodes, with enough detail to make the next call; or
say what an absolute path is. The first call of a session, and the call to
make before any destructive operation on a path.

- **Args:** `service` (string, required — a compose project name, a compose
  service name or a container name, tried exactly in that order; when none
  matches exactly, an operator also gets a case-insensitive substring match on
  image and container names, a grant never does. 1 to 64 characters of
  `[A-Za-z0-9._-]`, not starting with `-`. A value starting with `/` is a
  **path query**, below), `node` (string, optional —
  restrict to one node; a name the inventory lacks is `unknown_node`, a
  disabled node contributes no matches), `detail` (bool, optional — fill
  `projects`; the default is `true` when the matches are one project on one
  node and `false` for a broader search, which stays small; a path query is
  always detailed).

- **Returns one match per container.** Querying a project name on a
  multi-service compose project returns every container in it:

  ```json
  {
    "query": "traefik",
    "matches": [
      {
        "project": "traefik", "service": "traefik", "node": "box1",
        "container": "traefik", "state": "running",
        "status": "Up 3 days (healthy)",
        "image": "traefik:vX.Y",
        "compose_path": "/pool1/docker/data/traefik/compose.yaml",
        "ports": ["80/tcp", "443/tcp"]
      },
      {
        "project": "traefik", "service": "whoami", "node": "box1",
        "container": "traefik-whoami-1", "state": "running",
        "status": "Up 3 days",
        "image": "traefik/whoami:latest",
        "compose_path": "/pool1/docker/data/traefik/compose.yaml",
        "ports": []
      },
      {
        "project": "traefik", "service": "socket-proxy", "node": "box1",
        "container": "traefik-socket-proxy-1", "state": "running",
        "status": "Up 3 days",
        "image": "tecnativa/docker-socket-proxy:latest",
        "compose_path": "/pool1/docker/data/traefik/compose.yaml",
        "ports": []
      }
    ]
  }
  ```

- `project` is the `com.docker.compose.project` label — every container of a
  project carries the same value. `service` (the `com.docker.compose.service`
  label) distinguishes containers within that project. For a container not
  started by compose, which carries no project label, `project` falls back to
  the same value as `service`.

- `compose_path` is the container's own `com.docker.compose.project.config_files`
  label, so every container of a project reports the same path: the project's
  real files, the only ones any run names. Containers
  carrying no such label fall back to the node's `docker_root` + project. It's
  informational — the same path `homelab_file_read` and `homelab_compose`
  resolve internally from `service` (+`node`). `homelab_compose` takes no
  path; the file tools take an absolute one only in the operator's `node`
  form (§File tools, *Addressing*).

- A project defined on a node's disk (a directory directly under a
  `projects = true` policy root, with or without a compose file) that has no
  container is reported as one match with
  `"state": "absent"`, `"container": ""`, empty `status` and `image`, no
  `ports`, `service` equal to `project`, and `compose_path` from the helper's
  `compose.locate`. It is looked up only when no container carries the name.
  The helper names the files beneath a policy root, and the root's path comes
  from the node policy: when that cannot be read the match stands with a
  root-relative `compose_path` and a line in `notes`. A reachable node whose
  helper fails the lookup (anything but `not_found`, docker absent or a
  transport failure) is not counted as defining the project, is not
  `skipped`, and is named in `notes` (`<node>: whether it defines project
  <name> could not be read, so it is not listed: <why>`); the search goes on
  (the fuzzy pass still asks it). When nothing matches at all, the call fails
  with that helper's error instead (never an empty result or `not_found`), as
  does every tool that resolves a `service` the same way. `notes` is omitted
  when empty. For both callers.

- Each enabled node with a helper is asked through it (`docker.ps`), whether
  or not it has a `docker_root`. A node marked `helper: false` in the
  inventory (a firewall) is never contacted: it contributes no matches, and
  naming it in `node` returns no matches. A node whose helper reports docker absent contributes no
  matches; one with no helper fails the call `helper_unavailable`.

- A node that cannot be reached does not fail a search over several nodes: it
  is listed in `skipped` (`[{"node": "box5", "error": "..."}]`, omitted when
  empty) and the matches of the other nodes are returned. Only an
  `unreachable` failure is skipped; any other failure of `docker.ps` fails
  the call (a failed project lookup is a note, above). The call
  fails `unreachable` when `node` names the unreachable node, when every node
  asked was unreachable, or when nothing matched while a node was skipped
  (the service may be on that node), never `not_found` or an empty result. A
  node outside a grant's scope is never asked and never listed in `skipped`.
  The CLI prints a warning per skipped node on stderr.

- **Detail.** With `detail`, the result also has `"detail": true` and
  `projects`, one per distinct project of `matches` (at most ten; past that
  `detail_truncated: true`, and the rest are in `matches` only):

  ```json
  { "kind": "project", "node": "box4", "project": "media",
    "project_dir": "/tank/apps/media",
    "compose_files": ["/tank/apps/media/compose.yaml"],
    "env_file": "/tank/apps/media/.env",
    "storage": "dataset",
    "dataset": {"name": "tank/apps/media", "mountpoint": "/tank/apps/media",
                "relative_path": "", "is_root": true},
    "services": [
      {"name": "web", "state": "running", "containers": ["media-web"],
       "image": "nginx:latest", "ports": ["8080:80/tcp"],
       "networks": ["net-media"],
       "mounts": [{"type": "bind", "source": "/tank/apps/media/data",
                   "target": "/data", "read_only": false}],
       "healthcheck": true, "drift": "current"}],
    "networks": [{"name": "net-media", "key": "net-media", "external": false}],
    "volumes": [],
    "next": [{"tool": "homelab_compose",
              "args": {"service": "media", "node": "box4", "operation": "up"},
              "why": "run the project (...)"}] }
  ```

  `project_dir` and `compose_files` are, for an operator, the
  `working_dir` and `config_files` compose labels of the project's
  containers (no node policy is read); for a grant, and for a project with
  no container, the directory and files the helper's `compose.locate`
  names. The helper names those beneath a policy root, so making them
  absolute takes the root's path from the node policy; when that cannot be
  had, `project_dir` is `null`, `compose_files` empty, and
  `project_dir_error` says why (absent otherwise); the rest of the detail is
  still answered, and the project is never `not_found` for it.

  **Storage consults no node policy.** `storage` and `dataset` come from
  the helper's `storage.identify`, which answers for any absolute path and
  any caller: no policy root, `fs.allow_paths`, `fs.block_paths` or
  `fs.block_datasets` entry and no role decides the answer (the controller
  decides who may ask: a grant only about its own projects). `storage` is
  `dataset` (the directory is the root of a mount of its ZFS dataset, as the
  helper judges it), `subvolume` (a btrfs subvolume) or `directory` (any
  other directory, on any filesystem: a definitive answer); `dataset` is the
  ZFS dataset the directory lives in (`null` off ZFS), with `is_root` the
  helper's judgement and `mountpoint: null` for a dataset mounted only
  through a bind of a sub-directory (that is an answer, not an error). When
  the lookup fails, for either caller, `storage` is `null` (unknown, never
  `directory`), `dataset` is `null` and `storage_error` says why; a node
  whose helper does not serve `storage.identify` says so and names the
  update (`hlctrl privileges --update --node <node>`), and every other part
  of the detail is still answered. `storage_error` also says so when nothing
  is at the directory or it is not a directory, and is absent otherwise. An
  unreachable node fails the read instead.
  A service's `state` is
  its container's, or `absent`; `drift` is `current`, `stale` (an `up` would
  recreate it), `not_created` or `null` when it could not be read;
  `healthcheck` is `null` when the project did not render (`render_error`
  says why, and the services are then those with a container). `next` names
  the calls that apply, with their arguments; a grant is shown only the
  calls of tools it may call. No environment value is ever returned. A
  project whose detail cannot be read is listed in `detail_errors`
  (`{node, project, error}`) and its matches stand. A grant gets the detail
  of a project only when it may see the whole project (a `container` rule
  gets `forbidden_by_grant` in `detail_errors`).

- **Path query.** A `service` starting with `/` is an absolute path, asked
  on `node` or on every node (`..` and wildcards are `invalid_input`). The
  result has `"matches": []` and `paths`, one per node where something is at
  the path or a project or bind owns it (one `none` entry when nothing is):

  ```json
  { "kind": "service_dir", "node": "box4", "path": "/tank/apps/media/data",
    "exists": true, "project": "media", "project_dir": "/tank/apps/media",
    "relative_path": "data",
    "bindings": [{"project": "media", "service": "web",
                  "source": "/tank/apps/media/data", "target": "/data",
                  "read_only": false, "relation": "same"}],
    "dataset": {"name": "tank/apps/media", "mountpoint": "/tank/apps/media",
                "relative_path": "data", "is_root": false},
    "notes": [], "next": [...] }
  ```

  `kind` is `project` (a project's directory), `service_dir` (a directory a
  service binds, or inside one), `dataset` (a dataset's mountpoint),
  `subvolume` (a btrfs subvolume), `directory` (any other directory: the
  helper identified it and it is neither), `file` (a file, or a device,
  FIFO or socket; a symlink is followed to what it names, and a note gives
  the path it resolves to) or `none` (nothing there, or what is there was
  not told; `exists` is `false` when nothing is there and `null` when it
  was not told). The first that applies wins, in that order; a `project` or
  `service_dir` that is also a dataset's mountpoint or a subvolume keeps its
  `dataset` and says so in `notes` (`the path is a dataset's mountpoint`,
  `the path is a btrfs subvolume`). `bindings` are the service binds the
  path is (`same`), lies inside (`inside`) or contains (`contains`: removing
  the path removes that service's data); `notes` say so in words.

  Whether the path exists, its kind and its dataset or subvolume come from
  the helper's `storage.identify`, which consults no node policy: a path
  beneath none of the node's policy roots, or on an `fs.block_paths` or
  `fs.block_datasets` entry, is answered as any other path, for either
  caller. The project directories an operator's path is matched against are
  its containers' compose labels where a project has a container (so a
  running project outside every policy root is found too), else the
  helper's `compose.discover`, made absolute with the node policy's root
  path; a project that cannot be placed so is skipped with the note `project
  <name> could not be placed: <why>`. A grant's are the helper's
  `compose.discover` only.

  A lookup that fails is never turned into an answer about storage. For an
  operator (admin), a failed identity lookup fails the call with that error.
  For both callers, a project in scope that cannot be read fails the call
  when its directory holds the path; any other is skipped with the note
  `project <name> could not be read: its bindings are not shown: <why>` (its
  binds decide only `service_dir` and `bindings`, never the storage kind).
  A node whose helper does not serve `storage.identify` answers the path
  with `exists: null`, `dataset` `null`, kind `project` for a project's
  directory and `none` otherwise, and a note naming the update (`hlctrl
  privileges --update --node <node>`); such a node is listed in a
  multi-node answer although its kind is `none`. For a grant (tenant), the
  helper's refusal (`denied`) of the lookup leaves `exists: null` and kind
  `none` (a `project` keeps its kind) with `the path could not be read:
  <why>`; any other failure fails a grant's call too. A grant classifies a
  path only within the projects it covers on each node (a `project` or
  `root` rule); anything else is `none` with no project, bind or dataset,
  and nothing is asked about it. Since `storage.identify` takes no role,
  and follows symlinks, that containment is the controller's: a grant's
  path is identified only when it is inside one of its project
  directories, and the answer is kept only when the path exists and its
  canonical path is still inside that directory. A path that leads out of
  the project through a symlink, and a path that does not exist (which a
  dangling symlink also reads as), are both `none` with `exists: null` and
  the same note, which names no target; a path that only touches one of its
  binds (a bind source outside the project directory included: the render
  names what the compose file says, judged or not) is `none` with `exists:
  null`, the binds and a note, and is not asked about. Only an operator is
  told the canonical path (the `resolves to` note). The same holds for a
  grant's `.env` (one that leads out of the project is not shown, as a
  missing one is not) and data directories (`storage: null`). A node
  whose projects a grant's call cannot enumerate fails the call
  (`unreachable` skips it, as above); it is never answered `none`.

- **k3s.** `kubernetes` lists what matched on the nodes whose
  inventory entry says `kubernetes: true`: `[{node, namespace, kind, name,
  desired?, ready?, pods: [{namespace, name, workload?, phase, status, ready,
  created_at, containers: [{name, image, init, state, reason, ready,
  restarts}]}]}]`, omitted when empty. `kind` is `Deployment`, `StatefulSet`,
  `DaemonSet`, `Pod` (one nothing controls) or the pod's controller, without
  counts. A workload or a pod that mounts from the host also has `host_paths`
  (pods: `[{path, read_only}]`). `service` is tried as a namespace or a
  workload, then a pod, then a container name, exactly; `<namespace>/<workload or pod>[/<container>]` names
  one and is never a Docker name. An exact match on either engine suppresses the
  substring match on both. These rows are never in `matches`: a tool that
  changes something cannot act on them. A k3s that cannot be read is a line in
  `notes`, and the call's error when nothing else matched. A grant sees the
  namespaces its `namespace` rules for the op name; without one it gets no such
  field, and k3s is not asked.
  A path in `paths` has `kubernetes: [{namespace, kind, workload, source,
  read_only, relation}]` (omitted when empty): the workloads whose `hostPath`
  volumes touch the path as written or as its symlinks resolve, a workload
  scaled to zero included; `relation` is as in `bindings`. Persistent volumes
  and the template of a CronJob that is not running are not looked at. When k3s
  could not be asked, or the caller may not look at it, `notes` says that its
  pods may use the path: read that as unknown, not as unused.

- **CLI.** `hlctrl which <service> [--node N] [--detail | --no-detail]`: the
  same core functions, default rule, argument rules and `-o json` body. The
  table form prints the container rows (none for a path), then each project
  (with a `dir error:` line for `project_dir_error`, and a `storage error:`
  line when the storage lookup failed, its directory marked `(unknown)`) or
  path as indented lines, and a `warning:` line per `notes` entry on stderr.

### `homelab_describe`

The full definition of one thing, secrets redacted. **Read-only**, approval
mode `never`, no `reason`. Find names with `homelab_which` first.

- **Args:** `kind` (`project`, `service`, `network`, `volume` or `dataset`),
  `project` (optional), `name` (optional), `node` (optional). Wildcards in any
  of them are `invalid_input`.
  - `project`: `project` or `name`; resolved as `homelab_which` resolves a
    name (`node` when it is on more than one).
  - `service`: `name`; resolved through `project` when given, else through the
    name itself.
  - `network`, `volume`: `name`; with `project`, that project's (it must
    declare or use it, or have created it); without, on `node` (needed when
    the inventory has more than one helper node).
  - `dataset`: `name`, on `node` (needed when there is more than one ZFS
    node); ZFS nodes only (`unsupported` elsewhere).
- **Returns** (every kind has `kind`, `node` and `next`):
  - `project`: the `homelab_which` detail of the project, plus `env_keys`
    (the keys the `.env` assigns, never a value; `env_keys_error` when it
    could not be read) and `baseline` (`{exists, project_items, services:
    {<service>: {items, elevated}}}`, or `null` with `baseline_error`).
  - `service`: `project`, `service`, `project_dir`, `compose_files`, `summary`
    (its `homelab_which` service row), `definition` (the rendered service,
    without `environment`, redacted as below), `env_keys` (its environment
    keys as written in the compose files; a compose `!override` or `!reset`
    tag is not shown, the tagged mapping or list is read as the value it
    holds), `env_files`, `secrets` (`name`, `file`; a tagged list is listed
    like any other), `networks`, `mounts`, each of those four with `shared_with` (the
    other services that reference the same item), `depends_on`,
    `references` (what it references — its networks, named volumes, binds,
    secrets, configs, env files and interpolated variables, each with
    `shared_with` — and the services that depend on it in `dependents`;
    `null` when the project does not render, has no directory, or the render
    has no such service), `data` (its binds beneath the project directory,
    each with its storage kind and dataset), `temporary` (its definition
    carries the `hlctrl.temporary: "true"` label) and `baseline`
    (`{exists, entry}`: the service's entry in the project's baseline record,
    as `homelab_compose_baseline` reports it; `entry` null when the record or
    seed preview has no such entry, `exists: false` for a seed preview,
    `null` with `baseline_error` when the read failed), `dataset` and
    `render_error`. For both callers: an admin sees any service, a tenant's
    call is confined to its grant's projects.
  - `network`: for an operator, the live network: `id`, `driver`,
    `internal`, `subnets`, `project` (its compose label; `external: true`
    without one), `labels`, `containers` (`container`, `ipv4`),
    `containers_truncated`, plus `declared` and `services` from the
    project's compose when `project` is given; `live: true`. For a grant
    (`project` required): `live: false`, `declared` and `services` only.
  - `volume`: for an operator, from the node's volume list: `driver`,
    `project`, `compose_volume`, `containers` (`container`, `running`),
    `orphan`, `exists`, plus `declared` and `services`. For a grant
    (`project` required): `exists`, `driver`, `declared` and `services`.
  - `dataset`: `mountpoint`, `properties` (`{<prop>: {value, source}}` for
    the readable properties), `snapshots` (a count) and `projects` (each
    project whose directory is in it).
- **Secrets.** No environment value and no `.env` value is returned: keys
  only. In `definition`, a value under a key that names a credential
  (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, ...), a `KEY=value` string
  whose key does, and a value in a label, command, entrypoint or
  healthcheck that is shaped like one (high entropy) is `<redacted>`; the
  definition then goes through the node's `secret.scrub` (every known
  secret value of the project replaced), and when that scrub cannot be made
  `definition` is `null` and `definition_withheld` says why.
- **Errors:** `invalid_input` (a missing or bad name, a wildcard, a missing
  `node`), `not_found` (no such thing, or not the named project's),
  `unknown_node`, `unsupported` (a dataset off ZFS), `forbidden_by_grant` (a
  grant: anything outside its projects, and every `dataset`), plus
  `unreachable`.
- **Op keys:** `describe.read` (a project target; a network or volume named
  without `project` and a dataset are node targets) and `describe.dataset`
  (operators only). A grant's `project` rule listing `describe.read` covers
  the project, its services and its networks and volumes named with
  `project`; a network or volume without `project` is refused it.
- **CLI.** `hlctrl describe <kind> [<name>] [--project P] [--node N]`: the
  same core function and resolution, and the same `-o json` body; the table
  form prints that body indented.

### `homelab_status`

Multi-node container listing (the helper's `docker.ps` on each enabled node
with a helper). A node marked `helper: false` in the inventory is never
contacted and has no entry (naming it in `node` returns an empty `nodes`). A node
that the inventory lacks, or that is disabled, is `unknown_node`. A node that
cannot be reached, or has no helper, is `reachable: false` with the error; one
whose helper reports docker absent lists no containers.

- **Args:** `node` (string, optional), `match` (string, optional — keep
  containers whose name contains this text; a grant's call matches whole
  container names only), `all` (bool, default false — include stopped).

- **Returns:**

  ```json
  {
    "nodes": [
      { "node": "box4", "reachable": true,
        "containers": [
          { "name": "jellyfin", "image": "...", "state": "running",
            "status": "Up 3 days", "ports": ["8096/tcp"] }
        ] },
      { "node": "box2", "reachable": false,
        "error": "connection failed (node box2.example.org): failed to connect to the remote host: connect to host box2.example.org port 22: Connection timed out" }
    ]
  }
  ```

- **k3s.** A node that runs k3s also has `kubernetes`, its
  workloads and pods as in `homelab_which` (a grant: of its namespaces). Without `all`, a workload scaled to
  zero and a pod that succeeded are left out; one that should run and does not
  is always shown. `match` is a substring of a workload's or a pod's name.
  `kubernetes_error` says why the list is missing or incomplete; `reachable`
  and `containers` are about Docker alone.

- **CLI.** `hlctrl status [--node N] [--match TEXT] [--all]`: the same
  function and `-o json` body.

### `homelab_nodes`

Static inventory from `nodes.yaml`. No node access required (pure data).

- **Args:** `node` (string, optional), `enabled_only` (bool, default false).

- **Returns:**

  ```json
  {
    "nodes": [
      { "name": "box4", "context": "box4", "ssh_host": "box4",
        "ssh_user": "admin", "ssh_aliases": [],
        "docker_root": "/pool1/docker/data",
        "filesystem": "zfs",
        "capabilities": ["pre_write_snapshot", "storage_report", "datasets",
                         "properties", "snapshots", "rollback", "diff",
                         "quotas", "share", "retention", "owning_dataset"],
        "roles": ["media", "ai-inference", "..."], "enabled": true }
    ]
  }
  ```

- `kubernetes: true` marks a node that runs k3s (omitted otherwise). It may run
  Docker as well.

- `filesystem` is the node's declared `filesystem: zfs | btrfs | directory`
  (`directory` when the inventory names none; any other value, or a `zfs`
  key, fails the inventory load). `capabilities` is what it
  lets the node do (`docs/filesystem-capabilities.md`); empty for
  a `directory` node, whose writes have no snapshot to roll back to.

- `ssh_user` is inventory data only: the controller reaches every node as
  `HL_SSH_USER` (default `hlctrl`), whose only command is the node helper's
  relay.

- A node's filesystem policy (allow and block lists, redaction rules) is not
  part of the inventory: it lives on the node, in the helper's
  `/etc/hlctrl/policy.yaml`, and no node row carries it.

- **CLI.** `hlctrl nodes [--node N] [--enabled-only]`: the same function and
  `-o json` body.

### `homelab_logs`

Read log lines: a service's container logs, or a node's host journal.
Sources: the node helper's `docker.logs` (a container's current logs) and
Loki (container history across recreation, and the nodes' host journals).

- **Args:**
  - `service` (optional) — a service, resolved as below: container logs.
    Omit it, naming `node`, for host logs.
  - `node` (optional) — with `service`, only needed when the service exists
    on more than one node; without `service`, the node whose host journal is
    read.
  - `unit` (optional) — a systemd unit (`docker.service`, `sshd`): host logs
    of that unit on `node`. A name without a unit-type suffix (`.service`,
    `.socket`, `.timer`, `.mount`, `.automount`, `.target`, `.path`,
    `.slice`, `.scope`, `.swap`, `.device`) is `<name>.service`. Characters
    `[A-Za-z0-9:_.@\-]` and `\`, not starting with `-` or `.`, at most 256
    bytes; wildcards (`*`, `?`, `[`) are refused. Needs `node`; refused with
    `service`.
  - `tail` (int, default 200; clamped to between 1 and `LOG_TAIL_MAX`,
    default 500) — the number of lines. On Loki it is the query's limit and
    keeps the newest lines of the window; there it is also capped at 4999,
    one under Loki's per-query limit of 5000 entries.
  - `since` (string, optional, at most 64 bytes) — a Go duration such as
    `10m`, `1h30m` or `1.5h`, units `ns`, `us`, `ms`, `s`, `m`, `h`; a unix
    timestamp such as `1700000000`; or a date `YYYY-MM-DD`, optionally
    followed by `THH`, `THH:MM`, `THH:MM:SS` or `THH:MM:SS.fraction` and a
    zone `Z` or `±HH:MM`. A date without a zone is the node's local time on
    `docker.logs` and UTC on Loki. On Loki a leading day count is also
    accepted (`7d`, `1d12h`; at most 5 digits), and that form alone routes a
    read to Loki. Anything else is `invalid_input`, before any node is asked.
  - `until` (string, optional; Loki only) — the end of the window: a unix
    timestamp or a date as for `since`, or a duration (`1h`, `2d`) meaning
    that long before now. Default: now.
  - `grep` (string, optional; Loki only) — keep lines containing this text: a
    plain, case-sensitive substring, never a pattern. 1 to 512 bytes, no
    control character. It is matched on the server, on the fetched lines,
    never sent to Loki. A `grep` read fetches up to 4999 lines
    of the window (`tail` never widens it): the newest ones. It keeps those
    holding the text, then cuts them to the newest `tail`. A match outside the fetched lines is not
    found, and `truncated` says the window held more than was fetched or more
    than `tail` lines matched: narrow `since`/`until`, `level` or `stream` to
    see the rest. A value already replaced by `<redacted>` cannot be
    matched.
  - `level` (optional; Loki only; container logs only) — one of `debug`,
    `info`, `warn` (also matches `warning`), `error`, `fatal`, `critical`,
    `panic`: the level label Alloy assigns a container line.
  - `stream` (optional; Loki only; container logs only) — `stdout` or
    `stderr`.
  - `source` (optional, default `auto`) — `auto`, `docker` or `loki`.
  - `previous` (optional, default false; k3s only) — the log of the container's
    previous run, which says why it restarted. Read from the node:
    `invalid_input` with a value only Loki serves, for a Docker container (whose
    log spans its restarts) and for host logs.
  - `engine` (optional) — `docker` or `kubernetes`: which one to read when a
    node runs both and both have the name.
- **Returns:** `{ "service"?, "node", "unit"?, "source": "docker" | "loki" | "kubernetes",
  "lines": ["..."], "timestamps"?, "truncated"?, "redactions"?, "scrub_incomplete"?, "notes"? }`. `service` is present for
  container logs; `unit` for host logs of one unit (neither for a whole
  journal). `lines` are oldest first, each whole and without its line ending.
  A `docker` result is the container's stdout and stderr in the order the
  helper read them. The node's helper stops a read at 120 seconds or 16 MiB of
  output, and the controller holds at most 8 MiB of line text and no line longer
  than 1 MiB (a longer line is cut at 1 MiB, untrimmed, and the rest of it
  dropped); a read cut at any of these limits returns what was kept with
  `truncated` `true`. A `loki` result adds `timestamps` (RFC 3339 UTC with
  nanoseconds, one per line at the same index) and `truncated` (`true` when
  the window holds more lines than the limit, the ones outside the kept end
  dropped; a window holding exactly the limit is not truncated; omitted when
  false).
- **Routing.** The arguments pick the source before any node or Loki is
  asked:
  - `service` and `unit` together are `invalid_input`; `unit` without `node`
    is `invalid_input`; no `service` and no `node` is `invalid_input`.
  - With `service` and `source=auto`, the read uses `docker.logs` unless a
    value only Loki serves is given — `until`, `grep`, `level`, `stream`, or
    a `since` in the day-count form — and Loki then.
  - `source=docker` refuses a Loki-only value (`invalid_input`, naming it);
    `source=loki` always reads Loki.
  - Without `service` (`node`, and optionally `unit`) the read is host logs:
    Loki only, the node's journal (`{job="journald"}`) or the unit's. `level`
    and `stream` are refused (a journal has neither), as is `source=docker`.
    `node` must be in the inventory (`unknown_node`); a disabled node is
    `invalid_input`.
  - Alloy does not ship the logs of the containers `alloy` and `loki`: a
    resolved container whose name or compose service name is exactly one of
    these (`monitoring-alloy-1` with service `alloy` is one). On
    `auto` such a container is read from `docker.logs` when the request is
    expressible there, and refused (`invalid_input`, naming the Loki-only
    value) when it is not; `source=loki` queries Loki anyway.
  - Loki is needed and none is configured (no `loki.url` in `server.yaml`):
    `loki_unavailable`, its message naming `loki.url` in `server.yaml`.
    Nothing is asked of any node or of Loki. Loki is optional: without it
    every request that needs none of it (a container read with no Loki-only
    value, on `auto` or `docker`) reads `docker.logs` as it would with Loki.
  - A Loki failure is returned as it is — `loki` or `unreachable` — and is
    never replaced by `docker.logs`. `source=docker` reads a container's
    current logs while Loki is down.
- **Validation** happens before any node or Loki is asked: a value outside
  its grammar (`since`, `until`, `grep`, `unit`), a Loki window that is
  refused (below) or a combination above is `invalid_input`. Nothing is
  stripped or rewritten.
- **Loki window and limits.** The query covers `since`..`until`. `until`
  defaults to now and `since` to one hour before `until` (also when `auto`
  chose Loki for a `grep` alone). The window is validated before anything is
  asked and placed at the time of the read: now, and every duration, is the
  moment Loki is queried (after the container is resolved). A window that
  is empty, starts before the epoch, or is wider than `LOKI_MAX_RANGE_HOURS`
  (default 168) is `invalid_input`. `tail` is the limit, capped by
  `LOG_TAIL_MAX`. A Loki answer larger than 16 MiB is not parsed: it is
  `loki` with `kind` `bad_query` (no `status`), its message saying to
  narrow `since`/`until`, `level` or `stream`, or lower `tail`. Loki's
  queries are typed: the caller never supplies LogQL, each value spliced
  into one is quoted or refused, and the LogQL has no line filter.
- **Target resolution (container logs) is per container, not per project** —
  logs belong to one container, so a multi-service project cannot collapse to
  a single target the way the location-based tools do (§Conventions). When
  the query matches several containers, the tool prefers the one whose service
  name equals the query: `homelab_logs` on `traefik` tails the `traefik`
  container in project `traefik`, not `whoami` or `socket-proxy`. If no
  single matched container's service name equals the query, the call errors
  `ambiguous` with `candidates` as `{node, service, container}` objects —
  name the exact service to disambiguate. A Loki read selects the container
  discovery resolved, on its node, never the caller's string.
- **Authorization.** Container logs are the op `logs.read` on the resolved
  container; host logs are `logs.host_read` on the node (§Routes and
  principals). A grant with `logs.read` therefore cannot read a host journal.
- **k3s.** `service` may name a k3s container: a namespace,
  workload, pod or container name, or `<namespace>/<workload or
  pod>[/<container>]`. The workload `x` of the namespace `x` comes before
  anything else in that namespace; a name that leaves several workloads is
  `ambiguous` even when only one of them has a pod, and a workload without a pod
  is `not_found` (it says when it is scaled to zero), never another one's log.
  Of the workload's pods, one that failed, finished or is terminating is passed
  over while another runs. Of the pod's containers it is the only one, or the one
  called as the query or the workload. `ambiguous` names its `candidates` as
  `{engine, node, service}` with a `service` to pass
  back. An init container counts only when named. A name that Docker and k3s
  both have is `ambiguous` until `engine` is given. When Docker has the name and a k3s
  node could not be asked, or listed only part of what it runs, the answer is
  Docker's and `notes` says so. The read is from the node
  (`source` `"kubernetes"`, `service` the full `<namespace>/<pod>/<container>`,
  no `timestamps`) with `tail`, `since` and `previous`; a value that needs Loki
  reads Loki, by the labels `job="k3s"`, `node`, `project` (the namespace),
  `container` and, for a Deployment, `workload`: the lines of every pod the
  workload had, which `notes` says. A failed read's error carries what kubectl
  printed. A read from the node is scrubbed with the node-wide set and the
  manifests' `secrets/` directories; the helper cannot read a Kubernetes Secret, so
  a value that is only in the cluster is **not** scrubbed, and
  `scrub_incomplete` is true for a pod that uses a Secret no `secretGenerator`
  makes from those directories alone. A grant with a `namespace` rule for the op
  reads the pods of those namespaces: a name is looked for there first, then in
  Docker. Without one, `engine=kubernetes` is `forbidden_by_grant` and its name is
  looked up in Docker alone.
- **Secret scrub.** No `docker` line carries a known secret value, for any caller: the
  node's helper replaces each by `<redacted>` and `redactions` counts the
  replacements (omitted when 0). A `docker` read is scrubbed as it streams,
  with the container's set: its compose project's (every file under its
  `secrets/` trees and those of its ancestor projects, beneath the same
  top-level directory, the values its dotenv files there assign as compose reads
  them, and the container's own values of the env names they assign), and
  what the container gets from another directory's `secrets/` that an admin
  wired in: everything a mount of it reaches (a `secrets:` or `configs:`
  `file:` is a bind), and of each `env_file` its compose files name there,
  the container's own values of the names the file assigns. A container in
  no project, or in a project outside every projects root, gets the
  node-wide set (every project's, at most 16 MiB), which is an operator's
  only: a grant is refused (`denied`, rule `tenant_scope`). A `loki` read
  is not scrubbed by the node: Alloy redacts secrets before it ships a line to
  Loki, so Loki lines are returned as Loki holds them (`redactions` 0, no
  `scrub_incomplete`), the node is asked nothing, and a node that is down does not
  stop a Loki read. Loki history from before Alloy redacted at ingest was never
  filtered. A project's own set the helper cannot
  establish (an entry directly in its `secrets` directory unreadable, more
  than 16 MiB of values) fails a `docker.logs` read before it starts. The node-wide set and the
  values delivered from another directory are built leniently instead: a
  project or an entry that cannot be read is skipped (a warning in the
  helper's log), and `scrub_incomplete: true` (omitted when false) says a
  value it held may be in `lines` in clear. Each value is also matched in
  its JSON-escaped forms. The match is otherwise exact: a value the image
  logs re-encoded (base64, hex, split) is not recognized, and a value no
  longer in a `secrets/` file (rotated, or removed with
  `homelab_secret_delete`) is no longer scrubbed, so history from Loki or
  docker can return it in clear. The scrub narrows what a log shows and is
  not a boundary. `tail` is hard-capped to bound transcript size.
- **CLI.** `hlctrl logs [SERVICE] [--node N] [--tail N] [--since S] [--unit U]
  [--until T] [--grep TEXT] [--level L] [--stream S] [--source
  auto|docker|loki] [--previous] [--engine docker|kubernetes] [--timestamps]`: the same core function and the same
  argument rules and refusals as the tool. The text output is the lines, one
  per row; `--timestamps` prefixes each with its RFC 3339 timestamp and is
  refused for a `docker` result (it carries none); `-o json` prints the
  tool's result body, `timestamps` included. A `truncated` result also prints
  a note on stderr naming the number of lines returned. The CLI reads Loki
  as the server does (§Loki): `loki.url` from `server.yaml` in its state
  clone, the token from `LOKI_TOKEN`/`LOKI_TOKEN_FILE`; it needs no running
  server. On `--source auto` a Loki setting it cannot load is a warning on
  stderr and Loki disabled (§Loki); on `--source loki` it is an error.
  `--source docker` reads no Loki configuration.

### `homelab_inspect`

One container's runtime state, through the helper's `docker.container_detail`:
what diagnosing a container needs beyond its logs. Read-only, tier: base.
Never `docker exec`.

- **Args:** `service` (required), `node` (optional), `engine` (optional,
  `docker` or `kubernetes`, as for `homelab_logs`). `service` resolves to one
  container exactly as for `homelab_logs` (the container whose service name
  equals the query, else `ambiguous` with `{node, service, container}`
  candidates); the helper is sent the container name discovery enumerated,
  which it resolves against `docker ps -a`.
- **Returns:** `{ "service", "node", "id", "name", "image_ref", "state": {
  "status", "exit_code", "restart_count", "started_at", "finished_at",
  "oom_killed", "error"? }, "health"?: { "status", "failing_streak", "log": [{ "start",
  "end", "exit_code", "output", "truncated"? }] }, "env": [{ "name", "value",
  "truncated"?, "withheld"? }], "env_withheld"?, "mounts": [{ "type", "source", "destination",
  "rw" }], "networks": [{ "name", "ip", "aliases", "gw_priority"? }], "labels": {
  "com.docker.compose.*" }, "restart_policy", "truncated"?, "env_masked", "redactions"? }`.
  `state.error` is docker's `State.Error`, the reason a container failed to
  start or run (a mount or runtime error: `exited` with code 255 and nothing
  else to say why); it is omitted when empty, cut at 4096 bytes like any
  string, and it is free text a container's host can influence, so it is
  listed as untrusted (`/state/error`).
  `health` is absent without a healthcheck and keeps the newest 5 probes;
  `env` is in docker's order, each entry split at its first `=`. Each list
  holds at most 256 entries and each string at most 4096 bytes; a cut env
  entry or probe output is marked `truncated: true`, and any other cut sets
  the top-level `truncated: true` (each omitted when false). Times are
  docker's RFC 3339 text (`0001-01-01T00:00:00Z` for never).
- **k3s.** `service` may name a k3s container as for
  `homelab_logs`, for the same callers. The answer is then its pod, in another shape: `{ "service",
  "node", "engine": "kubernetes", "pod", "service_account", "restart_policy",
  "host_network", "pod_ip", "conditions", "containers": [{ "name", "privileged",
  "added_capabilities", "env", "env_refs", "mounts", "requests", "limits",
  "last_exit"? }], "volumes", "events", "events_error"?, "env_masked",
  "redactions"?, "scrub_incomplete"?, "notes"? }`. `scrub_incomplete` and `notes` (on a Docker
  answer too, when k3s could not be asked) are as for `homelab_logs`. `env` holds the values written in the
  manifest, withheld, scrubbed and masked as below (with the built-in rules:
  no `fs.redact` rule covers a manifest); `env_refs` names the Secrets and
  ConfigMaps others come from, never their values.
- **Secret env values are withheld by the helper.** The helper scans the
  regular files anywhere under the `secrets` directory (any letter case, any
  depth) of the container's compose project, each parsed as
  dotenv, and a value whose name one of them assigns never leaves the node:
  the entry comes back with an empty `value` and `withheld: true` (omitted
  when false). A file whose name does not end `.env` (any letter case) that
  is not UTF-8 or does not parse as dotenv (a certificate, a raw password
  file) contributes no names, and a file that cannot be read, or is a symlink
  or special file, is skipped (names for files not named `*.env` are
  best-effort; a compose `env_file:` without a `.env` suffix that does not
  parse as dotenv contributes none). When the helper cannot establish the set of
  names — the container has no compose project label, the project does not
  resolve to a directory in a `projects = true` root, a `secrets` directory
  cannot be listed, a `*.env` file anywhere in the tree is not UTF-8, does not
  parse as dotenv or cannot be read (a symlink, special file or file over
  1 MiB included), or the tree is deeper than 16 levels or holds more than
  4096 files and directories — it withholds **every** env value and still
  returns the rest of the detail; no reason is reported for that. The number
  of entries the helper withheld is `env_withheld` (omitted when 0); they are
  also counted in `env_masked`.
- **Secret scrub.** The helper also replaces every known secret value (its
  set as for `homelab_logs`) in the env values it returns, the health-probe
  output, the label values, the mount sources and `state.error` by `<redacted>`;
  `redactions` counts them, and the probe-output masks below (omitted when 0), and `scrub_incomplete` is as for
  logs. An env var an `env_file` from another project's `secrets/` assigns is
  withheld like one the project's own `secrets/` assigns. When the set cannot
  be established it withholds every env value and replaces every non-empty
  probe output, label value, mount source and `state.error` whole,
  `redactions` counting those. Best-effort, as for logs.
- **Env masking.** Every other value arrives unmasked; the server masks it
  before answering, since only it evaluates `fs.redact`. A value is replaced
  by `<redacted>` when its name names a secret (the key test a mapping key of
  that name gets in a redacted file: a last word such as `password`,
  `secret`, `token`, `key`, `pass`, `pwd`) or the value has a credential's shape (a password
  hash, PEM material, a URL with a password, an `Authorization` header value,
  a long random-looking string), and whenever the helper cut it. Unlike a
  redacted file, no short number or boolean is spared under a secret name; an
  empty value is shown empty. The rule applied is the node policy's
  `fs.redact` rule for the project's `.env` in its working directory (the
  container's `com.docker.compose.project.working_dir` label), whose
  `mask_keys` mask more and whose `unmask_keys` lift the name test (never the
  value test); with no such rule, or a container without the compose project
  and working-directory labels, the built-in tests alone. The node policy is
  fetched only when some env value or probe output is shown whole and
  non-empty (a call that fails to fetch it fails). `env_masked`
  counts the masked and withheld values. The masking is a heuristic: a secret
  under an innocuous name with an ordinary-looking value is shown. Mount
  sources are host paths, shown as they are.
- **`state.error` is masked as free text too**, for every caller, by the same
  tests as probe output (a path, an image name and the message text are kept;
  a credential the message quotes is replaced, and counted in `redactions`).
- **Health-probe output is masked as free text**, for every caller (the
  operator and a grant alike). Probe output is whatever the probe command
  printed, so after the helper's scrub the server masks, under the same
  `fs.redact` rule as the env, the value of a secret-named key (`apikey=…`,
  `"password": "…"`, `?token=…`, an `Authorization` header), the credential
  after `Bearer` or `Basic`, a URL's password, PEM material and any token with
  a credential's shape (a password hash, a long random-looking string). Text
  around a masked value, the exit code and the times are kept. An output the
  helper cut (`truncated: true`) is replaced whole. Each replacement is added
  to `redactions`. The masking is a heuristic: a secret with an ordinary shape
  under no secret name is shown, and a long random-looking token that is no
  secret (an image digest, a container id) is masked. The healthcheck's own
  command line (`Config.Healthcheck.Test`) is not returned.
- **Errors:** `not_found`, `ambiguous`, `unknown_node`, `forbidden_by_grant`
  (`op` `container.inspect`), `unreachable`, `denied`, `helper`, and
  `unsupported_operation` from a node whose helper does not serve
  `docker.container_detail` (update the helper with `homelab_helper_update`).
- **CLI.** `hlctrl inspect <service> [--node N] [--engine docker|kubernetes]`: the
  same core function as the tool (`inspect::inspect`, i.e. `logs::resolve_logs_container` then
  `inspect_of`), so the same resolution, masking and JSON body (`-o json`).

## File tools — tier: base (reads) / write (edits)

Guarded read and edit of files in a project's directory, or anywhere else in one of the node's policy roots: compose files,
`.env`, and the config files services expect to be managed by file edits.
Confinement, the secret floor and the approval gate are described in
`file-management-design.md`; the guard itself in
`operation-safety-architecture.md` (path guard).

**Addressing.** Every file tool takes one of the addresses below. A path is
relative under `service` and under `root` + `node` (an absolute path or a `..` component is
`invalid_input` there), and absolute under `node` alone:

- `service` (+`node?`, needed only when the service is on several nodes):
  the path is relative to the service's project directory, found through
  discovery.
- `root` + `node` (both required): the path is relative to that policy root
  of the node, wherever in it the path lies — a nested directory no compose
  project holds included. `root` is a lookup key into the node's policy as
  its helper reports it: a name it does not list is `not_found`, one outside
  the root-name grammar `invalid_input`. The `compose` and `env` targets name
  a service's files and are `invalid_input` with `root`. The root itself is
  read and listed by every caller. A grant never changes it (`denied`, rule
  `root_itself`); an operator changes its owner, group or mode with
  `homelab_file_attrs` (`path: "."`), behind approval (trigger
  `root_itself`), and the node's helper refuses every other change of a root.
  An operator's change of a path in a root that no `fs.allow_paths` entry
  covers (a `projects: false` data root with no entry, say) asks approval
  first (trigger `write_unlisted_path`), as a host file's does; `block_paths`,
  the floors and the project rules still bind it. A grant's is refused
  (`denied`, rule `allow_paths`).
- `node` alone (neither `service` nor `root`), **an operator's form**: `path`
  is absolute on the node, in its one spelling (a leading `/`; no empty, `.`
  or `..` component; no trailing `/`, except that a listing names a
  directory with one, `/etc/`, and `/` lists the top). Anything else is
  `invalid_input`. A grant is refused before anything is resolved
  (`forbidden_by_grant`), reads included; a tenant reaching the node's
  helper another way is `denied`, rule `abs_path`.
  - A path at or beneath a policy root is that root's path, resolved as with
    `root` + `node`: its project, lock, validation, snapshot and approvals.
  - Any other path is a host file (`/etc/nginx/nginx.conf`). An operator
    reads and lists it outright, with no `fs.allow_paths` entry needed. A
    write, edit, attrs, remove, directory create or remove, or rename asks
    approval first (trigger `write_unlisted_path`). It lies in no project,
    takes no lock, and takes no pre-write snapshot (`snapshot: null`): no
    dataset the node policy knows holds it. Its change is recorded in the
    changelog like any other. A rename's two sides must both be outside the
    roots.
  - Refused for every caller, on the path the helper resolved: `/proc`,
    `/sys`, `/dev` (`denied`, rule `pseudo_fs`, metadata included);
    `/run/secrets` (`run_secrets`); a write under `.zfs`/`.snapshots`
    (`snapshot_dir`); a mutation of `**/docker/system/**`
    (`docker_system`); the helper's own files, and a directory above them,
    for a change (`helper_integrity`: its binary and install directory, the policy
    file and directory, the policy clone, `/var/lib/hlctrl-priv`, the packaged
    units, socket, tmpfiles entry and sshd drop-in, `authorized_keys.d/hlctrl`,
    the helper's credentials; reads stay allowed but for the credentials, and
    the helper alone decides the set); the secret names and private-key content
    (`secret_name`, `secret_content`); any `fs.block_paths` entry
    (`block_paths`); a symlink anywhere in the path (`symlink`); a hardlinked
    file (`conflict`, reason `hardlinked`); a compose file name, for a
    mutation (`unvalidated_compose`).

Both `service` and `root`, `root` without `node`, or no address at all is
`invalid_input`, before anything is resolved. A root-addressed path in a projects root belongs to the
compose project whose directory holds it (`compose.discover`, the deepest
such directory): that project's lock, compose-file validation, `require_reason`
policy and grant rules apply as through its service. A path in no project
has none of them: under a projects root its write takes the lock of its
top-level directory (the key the helper takes), in a root that holds no
projects it takes no lock and runs each helper call on its own connection;
the default `require_reason` policy applies; and a compose file name there is
refused for every mutation (`denied`, rule `unvalidated_compose`), since no
project could validate it. A rename's two sides must lie in one directory a
single lock covers (one project, one top-level directory, or a root that
holds no projects); otherwise `invalid_input`. For a grant, a root-addressed
call is refused before anything is resolved unless a node rule, a `root` rule
for that root, or a `path` rule on the node not tied to a project lists the
op; a `project` rule never covers a path in no project. The CLI file commands
take the same address through the same parser: `<service>`, `--root R --node
N`, or `--node N` alone with an absolute `--path`; the CLI is the admin and
asks no approval.

Whether an operation needs a `reason` is **configuration** (§Configuration).
Of the file tools only `homelab_file_remove` (for a file and a directory
alike) is an `always` tool. A grant's tool list carries its approval flag by
default (the grant's `approval` maps can change that); an operator's never
does, since the tool finds reasons of its own and the server asks for its
`always` reason with them (§Conventions, *Approval*, which lists every tool
of each mode).

**Owner, group and mode.** Wherever a tool takes them, they are checked before
anything touches a node, and anything else is `invalid_input`:

- `owner` / `group`: a name of 1–32 characters from `[A-Za-z0-9._-]`, not
  starting with `-` or `.` — no colon (give `owner` and `group` separately),
  whitespace or wildcard — or a numeric id (digits alone, at most `4294967295`)
  for an account the node has no name for. A write compares a name with the
  name the file reports and an id with its uid/gid, so a value the file already
  has is not applied again.
- `mode`: three or four octal digits, at most `2777` (`644`, `0640`, `2770`).
  The setgid bit is accepted; the helper refuses it on anything but a
  directory. Symbolic modes (`u+s`), flags (`-R`) and the setuid and sticky
  bits (`4755`, `1777`) are refused.

**Writes keep attributes.** Every content write (`homelab_file_edit`,
`homelab_file_write`) goes through the node's helper (`hlctrl-priv`), which
rewrites an existing file in place, so its inode, owner, group, mode and ACLs
survive and a single-file bind mount into a container keeps working; the
content write itself never changes ownership or mode. The write runs inside a
session holding the project's lock (waiting up to 5 s for it, else `locked`),
after the pre-write snapshot, and is a compare-and-swap: the file must still
hold exactly the content the edit was computed from (or still be absent for a
create) — otherwise `stale_read` and nothing is written. The content is read
and compared byte for byte: a final newline (`\n` or `\r\n`), several of
them, or none are part of the content, and an edit keeps them. A path that is
a symlink is refused (`denied`). After writing, a requested owner, group or
mode is set where the file differs; an owner or group is compared by name,
and one the node has no name for is reported by its numeric id. Those tools
return `created` (bool), `attrs` and `attr_warnings`, and, when non-empty,
`warnings` (below):

- `attrs`: `{ "before": { "owner", "group", "mode" } | null, "after": { … } |
  null, "applied": ["owner" | "group" | "mode", …] }` — `before` is `null`
  and `applied` lists every attribute given for a created file; `after` is
  `null` when the helper reported no attributes after the write.
- `attr_warnings`: `[{ "attrs": ["owner" | "group" | "mode", …], "error": {
  "error": "<code>", … } }]`, empty when the attributes are what they should
  be. Once the content is written the call has succeeded — the response
  carries the `diff`, `sha256` and `changelog` of the write — and an
  attribute step after it that fails is reported here, never as the call's
  error: the helper's `file.attrs` after the write failed. `error` is the
  standard error object (`denied`, `unreachable`, `helper`, …). An attribute
  listed here is not in `applied`. Fix it with `homelab_file_attrs`; do not
  repeat the write, whose `read_sha256` no longer matches.
- `file_rule_notices`: present only when non-empty, `[{ "rule", "attrs":
  ["owner" | "group" | "mode", …], "message" }]` — where an admin's explicit
  value differs from the `file_rules` rule that covers the path and was
  applied (below). `rule` is the rule's `match` as written.

**File rules.** The `file_rules` section of `server.yaml` (§Configuration,
*`file_rules`*) names files that must have a given owner, group or mode
wherever they sit. A rule with `enforce: true` governs every content write of
a file the tools make (`homelab_file_write`, `homelab_file_edit`,
`homelab_secret_wire`, and the seed and compose files the project lifecycle
tools write): a new file takes the rule's owner, group and mode in place of
its parent directory's, and an existing file is corrected to them after the
write, by the same follow-up as an explicit attribute change (so a failure
is an `attr_warnings` entry). An attribute the rule does not set keeps the
behaviour described above. A rule with `enforce: false` changes nothing on a
write; only `homelab_drift` reports it. The first rule that names the node
and matches the path decides. The rule's values need no `file.attrs`
allowance: the owner set them.

- **Admin** (an operator session or the CLI) is never refused by a rule. An
  explicit `owner`, `group` or `mode` that differs from an enforcing rule's
  wins and the response carries `file_rule_notices`; the CLI prints each
  notice as a warning on stderr.
- **Tenant** (a grant): an explicit `owner`, `group` or `mode` that differs
  from an enforcing rule's is `denied` (rule `file_rule`); a value equal to
  the rule's, or none, is accepted. A tenant that gives an attribute still
  needs `file.attrs` for it, as below.

A client that calls the node's helper directly is not subject to the rules;
every tool and the CLI go through `hlctrl-core`, which applies them.

**`warnings`.** A write, remove, rename, directory create or
`homelab_secret_set` response carries `warnings` (omitted when empty): a list
of `{"warning": "no_snapshot_backend", "filesystem": "directory"}` when the
node's declared filesystem takes no pre-write snapshot (`snapshot` is then
`null` and there is nothing to roll back to), and, for a rename,
`{"warning": "compose_file_removed", "file": "<path>"}`.

### `homelab_file_read`

Read one file under a service's directory or a policy root, or list a
directory.

- **Args:** `service` and `node?`, or `root` and `node` (see
  **Addressing**), at most one of `path` (relative to the service directory
  or root) or `target` (`compose` | `env`; service only), plus
  `depth` (int, optional) and the optional compose extractors `service_block`
  / `network` / `volume` / `block` / `lines`.
- **Read or list.** The arguments alone decide which, before anything is
  resolved or authorized (nothing on the node is looked at to decide it):
  the call **lists a directory** (op `file.list`) when it gives no `path` and
  no `target` (the service directory or root itself), a `path` of `.` or ending in
  `/` (the one trailing `/` marks the listing and is not part of the name),
  or a `depth`; otherwise it **reads a file** (op `file.read`). A listing with
  an extractor, and a `depth` with a `target`, are `invalid_input`. A grant
  needs the op the call performs: a rule listing only `file.list` lists but
  does not read. A file path naming a directory is a read, and the helper
  refuses it.

**Listing a directory** (op `file.list`):

- `depth` defaults to 1, clamped to 1..=8.
- **Returns:** `{ "node": "...", "path": "...", "entries": [{ "path": "...",
  "kind": "file", "size": 412, "mtime": 1757900000, "owner": "root",
  "group": "docker", "mode": "0644" }], "hidden_count": 0, "truncated": true }`.
  `owner`/`group` are the numeric id when the node has no name for it.
  `truncated` is present, `true`, only when the node's helper stopped at its
  entry limit and the listing is incomplete.
- An entry matching a node policy `fs.redact` rule reports `"size": null` and
  `"redacted": true` (the real length would be a secret-length oracle); the file
  is served masked by `homelab_file_read`. `redacted` is omitted otherwise.
- Entries the guard or the secret floor denies are **hidden and counted**, never
  named: naming what was hidden leaks it. For a grant the floor includes every
  path with a `.zfs` or `.snapshots` component (snapshot directories) or a
  `docker/system` one (dockerd's state), which every other file tool refuses it
  too. An operator is shown and may read them (writes are refused for every
  caller); a snapshot copy keeps its live path's `block_paths` and `fs.redact`
  rules, and the secret floors. An operator's read also needs no `allow_paths`
  entry beneath a root; a grant's does. A listing judges paths only: a file
  holding a private key is listed with its metadata, and refused when read. A
  symlink entry carries `link_target`.

**Reading a file** (op `file.read`):

- `target: "compose"` is the project's first compose file as the node's
  helper locates it (`compose.locate`: the project's container labels, else
  Compose's own file-name search order in the project directory), so its
  actual name (`compose.yaml`, `docker-compose.yml`, …) never has to be known.
  `target: "env"` is the `.env` beside it.
- **Returns:** `{ "node": "...", "path": "...", "content": "...",
  "sha256": "...", "size": 412, "owner": "root", "group": "docker",
  "mode": "0644", "redactions"?, "scrub_incomplete"? }`. `path` is the **resolved real path**. A path that is a
  symlink is refused (`denied`). For every caller role, a path the secret floor
  covers is `denied`: under a project's `secrets/` (`secret_dir`), named
  `acme.json`, `.htpasswd`, `*.key`, `*.ppk`, `*.jks`, `*.keystore`, `*.p12`,
  `*.pfx`, or `id_*` other than `id_*.pub`, in any case (`secret_name`), or a
  file holding a private key in a text format (a PEM or RFC 4716 private-key
  block of any variant, or a PuTTY key), whatever its name (`secret_content`,
  judged by the helper on the bytes; a file an `fs.redact` rule covers is
  served masked instead, and refused when the masked text still holds a key).
  A path inside a snapshot directory is held to every rule of the live path
  it is a copy of, above the roots too. A `.pem` or `.crt` holding only
  certificates and a `.pub` key read normally. A file with a second hard link
  is refused (`helper`, `conflict`, `data.reason` `hardlinked`). With an extractor (`service_block` = a service
  name, extracting `services.<name>`; `network` = `networks.<name>`;
  `volume` = `volumes.<name>`; `block` = any top-level key; `lines` = `A-B`,
  inclusive and 1-indexed) `content` is the extracted text and the response adds
  `target`, the label of what was extracted (`service:web`, `network:n`,
  `volume:v`, `block:k`, `lines:A-B`, the end clamped to the file's last line).
  Except `lines` and a redacted file's `block`, the extracted text is the
  parsed document written back, not a slice of the file: block style with
  two-space steps, sequences not indented under their key, no folding of long
  lines, comments dropped, aliases expanded, a `<<` key shown as an ordinary key,
  a compose `!reset`/`!override` tag not shown (the value it holds is), and
  every string a reader could take for another type double-quoted
  (`"on"`, `"yes"`, `"0644"`, `"1.0"`, `"1:30"`, `"10.0.0.1"`), a key too
  (`"y": x`). The same for both callers.
- `sha256` always covers the **whole file**, including when an extractor
  narrowed `content` — it is what an edit is checked against, and an edit
  applies to the whole file.
- For a redacted YAML file, `block` returns the top-level key's text verbatim
  (its line through the line before the next top-level key), masked as a whole
  read is, rather than re-serialized, so bare `{{ secret … }}` templates
  survive.
- **Scrubbed files.** The node's helper replaces each known secret value in
  the content by `<redacted>` before it is sent, and `redactions` counts the
  replacements (omitted when 0): the values of the project directories the
  path lies in (every directory from the project's top-level one down to the
  file's), or of every project when the path is in none, as for
  `homelab_logs`. Unlike logs, a read skips a value shorter than 16 bytes
  unless it looks random (long enough and high in entropy), so a short plain
  value such as `postgres` does not scrub every mention of it in a compose
  file. `sha256` and `size` are then those of the scrubbed content. A scrubbed
  read is no base for a write: `homelab_file_edit`, `homelab_file_write` and
  `homelab_secret_wire` refuse the file (`denied`, rule `scrubbed_file`), since
  an edit would write `<redacted>` over the secret; move the value into
  `secrets/` and deliver it with `homelab_secret_wire` instead. A project
  directory's set the helper cannot establish refuses the read. Outside every
  project the node-wide set is used, which a grant never gets (`denied`,
  rule `tenant_scope`); a project or an entry of it that cannot be read is
  skipped, and the result carries `scrub_incomplete: true` (omitted when
  false).
- Refuses a file over the 1 MiB cap as `helper` with `kind: limit_exceeded`
  (the helper stops at the cap), and one that is not valid UTF-8 or contains
  NUL bytes as `invalid_input`.
- **Redacted files.** A file matching a node policy `fs.redact` rule is
  served with every secret value replaced by `<redacted>` (a block scalar
  collapses to `key: <redacted>`); extractors run on the masked text.
  `sha256` is **not** the file's hash but an opaque freshness token (HMAC of
  the resolved real path and the real content under a per-process random
  key, so it is valid for that file only) and `size` is the masked
  size — the real hash or size would let a caller test guessed secrets. Present
  the token as `read_sha256` as usual; it is invalidated by a server restart
  (`stale_read`; read again). A redacted file that does not parse, or cannot
  be masked verifiably, is refused (`denied`) — never served raw. The
  `hlctrl file-read` / `compose-read` CLI commands serve redacted files the
  same way; there is no raw mode.
- **CLI.** One command per op: `hlctrl file-list (<service> | --root R)
  [--node N] [--path P] [--depth D]` lists, and `hlctrl file-read (<service>
  | --root R) [--node N] (--path P | --target compose|env)` / `hlctrl
  compose-read` read, over the same functions; `--root` needs `--node`.

### `homelab_file_edit`

Edit an existing file — exact search/replace, or its whole content — keeping
its owner, group and mode.

- **Args:** `service` and `node?`, or `root` and `node` (see
  **Addressing**), one of `path` / `target` (`target` with a service only),
  exactly one of
  `edits` (array of `{ old, new, replace_all? }`, applied in order) or
  `content` (the complete new file), `read_sha256` (**required**), `owner?`,
  `group?`, `mode?`, `reason?`, `changelog?` (bool, optional: omitted, the
  entry is written when a `reason` is given unless the owner's `server.yaml`
  `changelog` setting says otherwise; `true` records it; `false` suppresses
  it, operators only; §Conventions, *The automatic changelog entry*). Neither or
  both of `edits`/`content` is `invalid_input`.
- Each `old` must occur **exactly once** at the point it is applied: zero
  matches and several matches are both errors (`invalid_input`), and there is
  no whitespace-tolerant or fuzzy fallback. With `replace_all: true` every
  occurrence is replaced, and only zero matches is an error. All edits succeed
  or nothing is written.
- `read_sha256` is the hash from your last read. A mismatch is `stale_read`
  (+`expected`, `actual`) and nothing is written — an edit to a file you have
  not read is not expressible. The write itself is compare-and-swap under the
  project lock (see **Writes keep attributes** above).
- The file keeps its owner, group and mode; `owner`, `group` and `mode` change
  them, applied only where the file differs. A `file_rules` rule that covers
  the path with `enforce: true` sets the attributes it names, and a tenant's
  differing value is refused (see **File rules** above).
- **Returns:** `{ "node", "path", "diff", "sha256", "size", "created",
  "attrs", "attr_warnings", "file_rule_notices"?, "replacements", "snapshot",
  "changelog" }`.
  `replacements` is how many replacements `edits` made, `null` for `content`.
  `created` is always `false` here, and `attrs`, `attr_warnings` and
  `file_rule_notices` are described above. `snapshot` is the list of pre-operation snapshot ids
  (`["pool/ds@pre-…"]`), or `null` when none was taken. `warnings` is present
  when non-empty (above).
  `baseline` is present after an approved compose-file edit (§Conventions,
  *Content approval*), with `history` (§`homelab_compose_baseline_set`,
  *History*). `standards` is present on an operator's edit of a
  compose file while the standards are on (§Conventions, *Compose
  standards*); a grant's edit with an error finding is refused `denied`
  (rule `standards`).
  `changelog` is `{"logged": true, "pushed": true, "file": "..."}`, the
  queued form `{"logged": true, "pushed": false, "queued": true, ...}`,
  `{"logged": false, "error": "..."}`, or `{"logged": false, "reason": ...}` (`suppressed`
  under `changelog: false`, `policy` under the owner's `never`, `no reason`
  when `reason` was omitted/blank, `routine` under an `on_request` setting
  without `changelog: true`; §Conventions, *The automatic changelog entry*)
  — the same shape `homelab_compose` uses.
- **Redacted files.** `old` is matched against the **masked** text a read
  returned, never the real one, and the match is mapped back onto the file.
  Every masked value and every alias to one (`*a`, `<<: *a`) is protected:
  an `old` whose match overlaps or touches one is refused (`denied`, naming
  its document path) — so an entry holding an inline secret cannot be deleted
  by an edit. After each edit every protected node must
  still sit, verbatim, at its shifted offset under the same keys (sequence
  indices may shift), still masked, with the same anchor, tag and alias
  target; otherwise `denied` (paths only). The check is structural and never
  depends on a secret's value. Also refused: a `new` containing `<redacted>`
  (`invalid_input`); edits after which the file no longer parses; under
  `inline_secrets: deny`, any new masked value (add a `{{ secret "…" }}`
  reference instead; the message ends its path with `(matched: …)`, naming
  the test that fired, never the value or any measure of it (no length, no
  entropy), and `data.detail` is one of `key_name`,
  `hash_prefix`, `pem`, `url_password`, `auth_header`, `high_entropy`; the
  entropy test does not fire on a hostname, a `^` regex that uses regex
  syntax and ends in a regex terminator, or a `user:`, `group:` or
  `oauth2:client:` identifier that does not itself look random,
  §file-management-design 3.5); any new alias to a masked value or reference; a value
  holding a template that pulls external data (`{{` plus `secret`,
  `fileContent`, `env`, `mustEnv`, `expandenv`, `readFile`, `glob`, `walk`)
  at a path whose keys do not name a secret slot, unless that exact text was
  already at that path; such a template outside any value (a comment, a key)
  that was not already there; and any result containing the text
  `<redacted>` (all `denied`); `content` (`denied`) and `replace_all`
  (`invalid_input`). Only `{{ secret|fileContent "<path>" }}` and
  `{{ env|mustEnv "NAME" }}`, optionally piped through formatters (`mindent`,
  `msquote`, `mquote`, `squote`, `quote`, `trim`, `nindent`, `indent`), are
  shown as references; other templates are ordinary values for masking.
  `read_sha256` and the returned `sha256` are freshness tokens and `size` is
  masked, as for a read. `diff` is computed between the masked
  renderings (`null` if either cannot be masked), and a validation failure's
  details are withheld. Error messages carry document paths, never values.
- **CLI.** `hlctrl file-edit (<service> | --root R) [--node N] (--path P |
  --target compose|env) (--edits-file FILE | --content S | --content-file FILE)
  --read-sha256 H [--owner O] [--group G] [--mode M] [--reason R]
  [--changelog | --no-changelog]`. It runs the same function as the tool, so the same input is refused for the same reason
  and `-o json` prints the same fields (the CLI reads `file_rules` from its
  state clone, and prints each `file_rule_notices` entry as a warning on
  stderr). `--edits-file` names a JSON file (`-`
  for stdin) holding the `edits` array; `--content-file -` reads stdin.
  Content is taken byte for byte. `--reason` is held as the lock's reason and
  writes the changelog entry the tool writes; without it no entry is written
  (`changelog` is `{"logged": false, "reason": "no reason"}`).

### `homelab_file_write`

Write a file in full, creating it if needed; or create a directory.

- **Args:** `service` and `node?`, or `root` and `node` (see
  **Addressing**), `path`, `kind?` (`file` | `dir`, default
  `file`), `content`, `read_sha256`, `owner?`, `group?`, `mode?`, `reason?`,
  `changelog?` (as for `homelab_file_edit`).
- `kind` decides the op, and each kind's arguments are checked before
  anything is resolved, locked or written (`invalid_input` otherwise): kind
  `file` (op `file.write`) requires `content`; kind `dir` (op `dir.create`)
  refuses `content` and `read_sha256`. A grant needs the op of the kind it
  asks for. Neither kind carries the approval flag (a write keeps a `pre-`
  snapshot, and creating an empty directory loses no data).

**Writing a file** (kind `file`, op `file.write`):

- `read_sha256` is **required when the file exists, rejected when it does
  not**.
- An existing file is rewritten **in place** and keeps its owner, group and
  mode unless `owner`/`group`/`mode` change them (see **Writes keep
  attributes** above). A new file is created with `owner`/`group`/`mode` as
  given, and otherwise its parent directory's owner and group and the
  parent's permission bits without execute (a `0755` directory gives `0644`);
  an enforcing `file_rules` rule that covers the path supplies the attributes
  it names in place of the parent's (**File rules** above).
- **Missing parents are created.** When the file's parent directory does not
  exist, the write creates every missing directory on the way (the helper's
  `dir.create` with `parents`), inside the same session and lock, after the
  `pre-` snapshot (taken of the dataset of the deepest directory that
  exists, before anything is created) and right before the file. Each
  created directory takes its parent's owner and group and the helper's
  default directory mode; `owner`, `group` and `mode` apply to the file
  only. The response lists them in `created_dirs`. For a grant (tenant) or
  an OAuth client restricted by `principals`, every directory the write
  creates must lie within its rules' `file.write` coverage, like the file:
  before anything is created, the outermost missing directory is authorized
  as a `path` target too, so rules covering only the file itself, or a
  directory below the missing ones, are refused `forbidden_by_grant` and
  nothing is created; a project rule covers its project's directories. An
  unrestricted operator (admin) is not scoped and is asked nothing more. The
  path checks bind every caller: a file under `secrets/` is refused before
  anything is asked of the node, and the helper checks every directory it
  creates against the policy and the floor (`.zfs`/`.snapshots` and the
  other floor paths). Only this tool and `hlctrl file-write` create missing
  parents; every other write (an edit, the lifecycle and secret tools) is
  `not_found` naming the missing parent. If the write fails after
  directories were created, they are left in place, empty, and the error's
  `data.created_dirs` names them where the error carries `data` (`not_found`,
  `denied`, `helper`). A missing parent is never itself a grant refusal; a
  directory the helper will not create is refused with the helper's own
  answer (`denied` or `helper`).
- A path under the project's `secrets/` is refused: secrets are written with
  `homelab_secret_set`.
- A grant that gives `owner`, `group` or `mode` must also be allowed
  `file.attrs` on the path; otherwise the call is `forbidden_by_grant`. The
  same holds for `homelab_file_edit`. Attributes a `file_rules` rule supplies
  need no such allowance.
- A compose file of the project is validated with `docker compose config`,
  every profile the project declares enabled, on the node before the lock
  is taken and again under it. A compose file
  name in no project (root form) is `denied` (`unvalidated_compose`).
- An operator's write of a compose file asks when the render adds new
  out-of-scope items a trigger fires for, and a tenant's is refused
  `bind_denied` when the render refuses (§Conventions, *Content approval*;
  the same holds for `homelab_file_edit`). After an approved write the
  response carries `baseline` (`{"added", "created"}` or `{"error"}`) and
  `history` (§`homelab_compose_baseline_set`, *History*).
- The compose standards (§Conventions, *Compose standards*) judge the
  candidate: an operator's response carries `standards`, a grant with an
  error finding is refused `denied` (rule `standards`).
- A redacted file (existing or not) is refused as `denied`: use
  `homelab_file_edit`.
- Content over the 1 MiB cap is refused before anything is sent, as a read
  over it is: `helper` with `kind: limit_exceeded` and `data` `limit:
  "max_bytes"`, `max`, `value`. The same holds for an edit whose result is
  over it.
- **Returns:** as `homelab_file_edit`, without `replacements`; `created` is
  `true` for a new file. `file_rule_notices` is present when non-empty;
  `created_dirs` (the directories created for a missing parent, absolute,
  outermost first) when the write created any.

**Creating a directory** (kind `dir`, op `dir.create`):

- `path`'s parent must exist. Omitted `owner`, `group` and `mode` come from
  the parent directory (its owner and group; its mode per the helper's
  `dir.create`). There is no `parents` form: one level per call, and a
  missing parent is `not_found`, refused before anything is locked (a kind
  `file` write creates its missing parents; see above).
- A grant that gives `owner`, `group` or `mode` must also be allowed
  `file.attrs` on the path; otherwise the call is `forbidden_by_grant`.
- A directory that already exists is left untouched (no chown, no chmod) and
  reported with `created: false` (`owner`, `group` and `mode` are not applied
  to it; use `homelab_file_attrs`); no snapshot is taken and no changelog
  entry is written for it (`changelog` is `null`). An existing path that is not a directory, a
  symlink, a secret path (`secrets/…`) and anything outside the node's policy
  are `denied` or `helper` as the helper answers.
- Runs as a write does: inside a session holding the project's lock (waiting
  up to 5 s, else `locked`; see **Addressing** for a path in no project),
  after the `pre-` snapshot when it creates (a
  failed snapshot fails the call and nothing is created). `owner`, `group`
  and `mode` are checked before anything is locked (`invalid_input`).
- **Returns:** `{ "node", "path" (absolute), "created", "before" (the
  directory's stat when it already existed, else `null`), "after" (its stat),
  "snapshot": ["pool/ds@pre-…"] | null, "warnings"?, "changelog" }`.
- **Errors:** `reason_required`, target resolution (`not_found`, `ambiguous`,
  `unknown_node`, `unreachable`), `invalid_input`, `denied`, `locked`,
  `helper`.
- **CLI.** One command per kind, over the same functions with the same rules
  and `-o json` fields: `hlctrl file-write (<service> | --root R) [--node N]
  --path P (--content S | --content-file FILE) [--read-sha256 H] [--owner O]
  [--group G] [--mode M] [--reason R] [--changelog | --no-changelog]`
  (`--reason` as for `hlctrl file-edit`), and `hlctrl dir-create (<service> |
  --root R) [--node N] --path P [--owner O] [--group G] [--mode M] [--reason R]
  [--changelog | --no-changelog]`.

### `homelab_file_attrs`

Change owner, group or mode of an existing file. At least one must be given.

- **Args:** `service` and `node?`, or `root` and `node` (see
  **Addressing**), `path`, `owner?`, `group?`, `mode?`,
  `reason?`, `changelog?` (as for `homelab_file_edit`) — in the forms given at
  the top of this section (no setuid or sticky bit).
- The change is the helper's `file.attrs`, which takes the project lock
  itself and refuses a symlink or a hard-linked file.
- **A policy root itself** (`root` + `node`, `path: "."`): a grant is refused
  (`root_itself`, reported to a grant as `forbidden_by_grant`); an operator
  is asked first (trigger `root_itself`, reason kind `root_itself` naming the
  root; `root_itself: never` runs it unasked), since a root's owner and mode
  decide who reaches everything under it. The CLI asks nothing.
- **Returns:** `{ "node", "path", "owner", "group", "mode", "changelog" }`,
  the attributes as the helper reports them after the change. An explicit change here is not
  judged against `file_rules`; a file it leaves different from a rule shows
  in the `file_rules` check of `homelab_drift`.
- **CLI.** `hlctrl file-attrs (<service> | --root R) [--node N] --path P
  [--owner O] [--group G] [--mode M] [--reason R] [--changelog |
  --no-changelog]`: the same function, rules and `-o json`
  fields as the tool (none of owner, group and mode is `invalid_input`,
  refused before the node is contacted); `--reason` writes the changelog entry
  the tool writes.

### `homelab_file_remove`

Remove one regular file, one **empty** directory, or (the admin's `rm -r`)
one directory and everything in it, under a service's directory or a policy
root. **IRREVERSIBLE**, except through the pre-removal snapshot the response
names (restoring from it is manual).

- **Args:** `service` and `node?`, or `root` and `node` (see
  **Addressing**), `path` (relative to the service directory or root),
  `kind?` (`file` | `dir`, default `file`), `recursive?` (default `false`;
  with `kind: dir` only), `read_sha256?`, `reason?`, `changelog?` (as for
  `homelab_file_edit`), `preflight?` (default `false`, §*Preflight* below).
- `kind` and `recursive` decide the op: `file` is `file.remove`, `dir` is
  `dir.remove`, `dir` with `recursive` is `dir.remove_tree`. Each of the three
  has a preflight key of its own (`file.remove_preflight`,
  `dir.remove_preflight`, `dir.remove_tree_preflight`), which `preflight: true`
  calls instead. `read_sha256` with `dir`, and `recursive` with `file`, are
  `invalid_input`, before anything is resolved. Each is an `always` call, the
  tool's (§Conventions,
  *Approval*), never flagged: the server asks once, with any `self_target` or
  `write_unlisted_path` reason of the call in the same prompt. A `preflight`
  call is not one of those: it asks nothing, of the admin or of a grant.
  Tier: write. A grant needs the op of the kind it asks for;
  `dir.remove_tree` is never grantable (a grant's call is
  `forbidden_by_grant`), and neither is its preflight.

**Removing a file** (kind `file`, op `file.remove`):

- `read_sha256` is the token from your last read: with it, the file must still
  hold that content (the helper's compare-and-swap, under the lock) or the call
  is `stale_read` and nothing is removed; a value that is not 64 lowercase hex
  characters is `invalid_input`. Without it the file is removed whatever it
  holds, which is the only form for a redacted file (its read token is not its
  hash).
- The removal runs as a write does: inside a session holding the project's lock
  (waiting up to 5 s, else `locked`), after the `pre-` snapshot (a failed
  snapshot fails the call and nothing is removed). A path that does not exist is
  `not_found`; a symlink, a directory, a file with more than one hard link, a
  secret path (`secrets/…`, deleted with `homelab_secret_delete` instead) and
  anything outside the node's policy are
  `denied` or `helper` (`kind` `conflict`, `data.reason` `hardlinked` / `kind`)
  as the helper answers.
- **Returns:** `{ "node", "path" (absolute), "before": { "kind", "size",
  "owner", "group", "mode" } , "snapshot": ["pool/ds@pre-…"] | null,
  "warnings"?, "changelog", "exists" }` — `before` is the file as it was; `snapshot` is `null` when
  the node has nothing to snapshot. `exists` is the post-state read-back
  (§Conventions, *Post-state*): the path is re-statted on the node after the
  removal, on the same session, so it sees the state the removal left. `false`
  is a confirmed removal; `null` means the re-stat itself failed, which leaves
  the call `ok` and the state unread. A path that is still there is
  `verify_failed` (`data.path`, `data.exists: true`), not a result.
- **Errors:** `reason_required`, target resolution (`not_found`, `ambiguous`,
  `unknown_node`, `unreachable`), `invalid_input`, `denied`, `stale_read`,
  `locked`, `helper`, `verify_failed`.

**Removing an empty directory** (kind `dir`, op `dir.remove`):

- A directory with any entry is `helper` with `kind: conflict` and `data.reason:
  not_empty`; the same envelope with `reason` `project_dir` (a project directory
  holding a compose file) or `mountpoint`. The helper also refuses a root and
  anything its policy does not allow. Locking, snapshot and the secret-path
  refusal are as for a file.
- **Returns:** as for a file, with `before` the directory's stat.
- **Errors:** as for a file, without `stale_read`.

**Removing a directory and everything in it** (kind `dir` with `recursive`,
op `dir.remove_tree`; admin only: an operator's call, never a grant's, and
the helper refuses a tenant role too, `denied` rule `admin_only`):

- The server first asks the helper for a dry run, which judges the tree as
  the removal would and removes nothing; the approval prompt shows its count
  (`removes N entries beneath it, <size>`), beside the target. Then the
  removal runs as a write does: the project's lock, the `pre-` snapshot (on a
  node with no snapshot backend, `snapshot` is `null` with the
  `no_snapshot_backend` warning: nothing can undo it), and the helper's
  `dir.remove_tree` inside that session.
- The helper judges every entry before it removes any, and one refused entry
  refuses the whole removal with nothing removed: the error is the first
  refusal's own (`denied` with its `rule`, or `helper` with `kind: conflict`
  and its `reason`), with `data.refused` (how many) and `data.refusals` (the
  first `DIR_REMOVE_TREE_REFUSALS_SHOWN`, each `{target, kind, rule | reason,
  message}`; the bounds are constants in `hlctrl_priv::proto::fs_ops`). Refused for every
  caller, the admin included: an entry `fs.block_paths` or a floor rule
  covers, the write-only ones too (a secret is deleted with
  `homelab_secret_delete`; `secret_dir`, `secret_name`), the helper's own
  files; a nested mount, dataset or subvolume (`mountpoint`: another `st_dev`
  or mount id than the directory's); a regular file with more than one hard
  link (`hardlinked`); a policy root inside the tree (`root_itself`); a name
  that is not UTF-8. The target itself is refused as for an empty directory
  (`project_dir`, `mountpoint`, a symlink, not a directory) and when it is a
  policy root (`root_itself`). A tree of more entries than
  `DIR_REMOVE_TREE_MAX_ENTRIES`, or deeper below the directory than
  `DIR_REMOVE_TREE_MAX_DEPTH` levels, is `limit_exceeded`, nothing removed.
- A symlink in the tree is removed as the link; what it points at is never
  reached.
- The helper holds the project's lock across both of its phases and removes
  only entries it judged (same inode, same mount): one that appeared since
  stops the removal (`conflict`, reason `changed`), leaving what was not yet
  removed.
- **Returns:** as for an empty directory, plus `"entries"` (the entries
  removed beneath the directory, itself not counted) and `"bytes"` (the size
  of the non-directories among them).
- **Errors:** as for an empty directory, plus `forbidden_by_grant` and
  `limit_exceeded`.
- **CLI.** One command per kind, over the same functions: `hlctrl file-remove
  (<service> | --root R) [--node N] --path P [--read-sha256 H] [--reason R]
  [--changelog | --no-changelog] [--preflight] [--yes]` and `hlctrl dir-remove
  (<service> | --root R) [--node N] --path P [--recursive | -r] [--reason R]
  [--changelog | --no-changelog] [--preflight] [--yes]`
  (`--recursive` is
  `dir.remove_tree`, with the same refusals; the CLI is the admin and does no
  dry run first, as nothing asks). Neither asks for a confirmation (the `pre-`
  snapshot makes the removal recoverable), and `--yes` is accepted and
  ignored. Each prints the post-state under the result (`gone`, or a warning
  that the node still has it, or that its state could not be read back);
  `-o json` carries the same `exists` field. `--preflight` is the tool's
  preflight, the same function and the same result: the tree preflight is
  `hlctrl dir-remove --recursive --preflight`. It prints what would happen
  (`would remove dir <path> on <node> (<size>, mode <mode>, <owner>:<group>)`,
  or `would do nothing: nothing is at <path>`), then the entries, then the
  refusal; `-o json` carries the body as the tool returns it, and there is no
  post-state line, since nothing was removed.

**Preflight** (`preflight: true`, the kind's `…_preflight` op): what the removal
would do, without doing it. The target is resolved and judged exactly as the
removal judges it — the same policy, the same floor, the same secret rule — and
then the preflight reads what the removal reads first: `path.stat` for either
kind, `dir.list` for an empty-directory removal, and `dir.remove_tree` as a dry
run for a tree. It takes no project lock, takes no snapshot, asks nothing, writes
no changelog entry and removes nothing.

- `read_sha256` is not compared: a preflight never reads the file's content, so the
  token is validated for form (`invalid_input` for anything that is not 64 lowercase
  hex) and otherwise ignored.
- A refusal the real call would answer with is in `would_refuse`, in that
  refusal's own envelope, and the call is `ok`: a preflight reports what would
  happen, it does not fail for the thing it is checking. A failure of the
  reading itself, or a refusal of the *call* — a malformed request
  (`invalid_input`), an op outside the grant (`forbidden_by_grant`), a node that
  is down (`unreachable`) — is still an error.
- **Returns:** `{ "node", "path" (absolute), "kind", "exists", "before"?:
  { "kind", "size", "owner", "group", "mode" }, "entries"?: [absolute paths],
  "truncated"?, "bytes"?, "entry_count"?, "would": "remove" | "nothing",
  "would_refuse"? }`. `would` is `nothing` only when nothing is at the path;
  something that is there but would be refused is `would: "remove"` beside its
  `would_refuse`. `entries` is the directory's listing as `homelab_file_read`
  of a directory shows it, same cap and same `truncated`; it is absent for a
  file, and for a tree, which carries the dry run's `entry_count` and `bytes`
  instead. A non-empty directory without `recursive` carries the removal's own
  refusal: `helper`, `kind` `conflict`, `data.reason` `not_empty`. A path of
  the wrong kind carries it too — `data.reason` `kind`, the same message the
  helper raises: `file.remove` takes a regular file and `dir.remove` takes a
  directory, and the preflight says so rather than reporting a removal the
  call would refuse. `node` is
  absent only when the target did not resolve at all, which is what
  `would_refuse` then says.
- The tree preflight is the admin's, like the tree removal: it is not grantable,
  and a grant's call is `forbidden_by_grant`. The other two follow the grant: a
  grant needs `file.remove_preflight` or `dir.remove_preflight` to ask for them,
  and what its scope does not cover is refused as an error, not reported in
  `would_refuse`.

### `homelab_file_rename`

Rename a regular file within a service's directory, or within one directory
of a policy root a single lock covers. Never replaces.

- **Args:** `service` and `node?`, or `root` and `node` (see
  **Addressing**), `from`, `to` (both relative to the service directory or
  root), `reason?`, `changelog?` (as for `homelab_file_edit`).
- `to` must not exist (`helper`, `kind: conflict`, `data.reason: exists`) and
  its parent must; both sides are checked against the node's policy and the
  secret floor (a `secrets/…` path on either side is `denied`). The helper
  refuses a file with more than one hard link and a move to another filesystem
  (`conflict`, `cross_device`). A missing `from` is `not_found`.
- A `to` with a name a write validates gets that validation on the content
  moved there, for both roles: one of the project's compose files, any
  compose file name (`compose.yaml`, `compose.yml`, `docker-compose.yaml`,
  `docker-compose.yml`) anywhere in the directory, or an env file name
  (`.env`, `.env.*`, `*.env`). The content is read and faces the format check
  for `to`'s name and, when `to` is one of the project's compose files,
  `docker compose config` with the bind pre-check; failing content is
  `validation_failed` and nothing moves. Under the lock the content is read
  again and must be unchanged (`stale_read` otherwise), and the compose check
  runs again.
- Moving one of the project's compose files *away* is allowed; the response
  then carries a `compose_file_removed` entry in `warnings` (shape above;
  `file` is the path relative to the project directory), since the project has
  no such compose file until one is put back.
- Runs under the project lock after the `pre-` snapshot, as `homelab_file_remove`.
  Tier: write; no approval flag (a rename loses no data). Policy key
  `file.rename`.
- **Returns:** `{ "node", "from", "to" (absolute paths), "before", "after" (the
  stat of the file at each end, as `homelab_file_remove`'s `before`),
  "snapshot", "warnings"?, "changelog" }`.
- **Errors:** `reason_required`, target resolution, `invalid_input`, `denied`,
  `not_found`, `locked`, `helper`.
- **CLI.** `hlctrl file-rename (<service> | --root R) [--node N] --from P
  --to Q [--reason R] [--changelog | --no-changelog]`: the same function, rules and `-o json` fields
  as the tool.

### `homelab_secret_list`

What a service's `secrets/` directory holds, as metadata: enough to administer
the secrets without ever seeing a value. Every caller, each in its scope.

- **Args:** `service` or `app` (*Secrets of a k3s application*), `node?`.
- **Returns:** `{ "node", "service", "path", "secrets": [{ "name", "exists":
  true, "kind", "size", "mtime", "owner", "group", "mode", "value_len"?,
  "keys"?, "key_lengths"?, "keys_error"? }] }`, sorted by name. One
  `secret.list` call to the node's helper, which reads each file (up to
  1 MiB) only to judge it; no byte of content leaves it.
  - `kind`: `env` (a regular file whose name ends `.env`), `file` (any other
    regular file), `private_key` (a regular file, not an env file, holding a
    private key: judged by content as the `secret_content` floor is, or by
    a key file's name as the `secret_name` floor is: `*.key`, `*.ppk`,
    `*.jks`, `*.keystore`, `*.p12`, `*.pfx`, `id_*` other than `id_*.pub`), or `other` (a directory, a symlink, a special file, or a regular file
    the helper does not read whole: more than one hard link, or over 1 MiB).
  - `owner` and `group` are names, or the decimal ids when the node has none;
    `mode` is four octal digits (`0400`).
  - `value_len` (a `file` or `private_key`): the content's length in bytes
    less one trailing line ending, which is what a reader of
    `/run/secrets/<name>` that drops a final newline gets.
  - An `env` file carries `keys`, the variable names it assigns in file order
    (a repeated key once per assignment), and `key_lengths`, the same
    assignments as `{ "key", "value_len"? }`: the value's bytes as written
    after the `=`, less one pair of enclosing matching quotes, nothing trimmed
    and no escape interpreted; absent for a value spanning lines. When the
    keys cannot be listed (not UTF-8, a quoted value that never closes, a line
    that is not an assignment, an unreadable file) the entry carries
    `keys_error` instead, naming lines and keys, never content.
- Never secret content, and **never a hash or fingerprint**: a hash of a
  low-entropy secret is a guessing oracle. No salted
  fingerprint is provided either. A
  service with no secret directory lists empty; an entry whose name is not
  UTF-8 is left out.
- **Grantable** (`secret.list`) on a `project`, `root` or `node` rule; a tenant lists
  only its projects' secrets (the helper confines `secret.list` too).
- **Errors:** target resolution (`not_found`, `ambiguous`, `unknown_node`,
  `unreachable`), `forbidden_by_grant`, `helper`.
- **CLI.** `hlctrl secret-list <service> [--node N]`: the same function and
  `-o json` body.

### `homelab_secret_set`

Write a docker secret **by reference**, so the plaintext never enters agent
context. An `always` tool (§Conventions, *Approval*), never flagged: the server asks for it, with any `self_target` reason in the same prompt — see the
Conventions section and DESIGN.md.

- **Args:** `service` or `app` (*Secrets of a k3s application*), `node?`, `name` (one file name — separators, traversal,
  a leading `-` and control characters are refused), `key?` (see below),
  `op_ref` (`op://vault/item/field`), `transform?` (`none` | `argon2id`),
  `owner?`, `group?` (in the forms given in the File tools section),
  `reason?`, `changelog?` (as for `homelab_file_edit`).
- **Not grantable:** `secret.set` is not a grantable operation key, so a grant
  principal cannot call this tool (§Routes and principals, *Operation keys*).
- Check the reference first with `homelab_secret_check` (same `op_ref`, `key` and
  `transform`): it writes nothing, reaches no node and needs no approval.
- A secret file is always mode `0400`: a new one is created so, and an
  existing one is set back to `0400` after it is replaced (a failure of that
  step is an `attr_warnings` entry). A new one takes the secret directory's
  owner and group unless `owner`/`group` are given; an existing one keeps its
  own owner and group unless they are given. An env file (`key`) is created
  `0600` and otherwise keeps its mode. An existing secret is replaced in
  place without being read. The write runs under the project
  lock, after a pre-write snapshot.
- `transform: argon2id` stores an Argon2id PHC string
  (`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`, 16-byte random salt,
  32-byte output) instead of the value — for consumers that verify a digest,
  such as an Authelia OIDC client secret.
- **`key`** (an environment variable name, `[A-Za-z_][A-Za-z0-9_]*`) sets one
  key of an env file instead of replacing a whole secret file; `name` must
  then end `.env` (else `invalid_input`). Conversely, a `name` ending `.env`
  **requires** `key`: a call without it is refused as `invalid_input` (a
  `.env` secret file is changed one key at a time, never replaced whole),
  before any node is contacted and before the 1Password reference is
  resolved. A `name` not ending `.env` is a file-per-secret and takes no
  `key`. The key's line is replaced with
  `KEY='value'`, or the line is appended when the key is absent. Text after
  the old value on that line, such as a trailing `# comment`, is dropped;
  every other line, comment and blank line is left as it is. A missing file is
  created, mode `0600`, owned as the secret directory is unless
  `owner`/`group` are given; an existing file keeps its owner, group and mode
  unless `owner`/`group` are given. The value is
  refused as `invalid_input` when it is empty or contains `'`, `\`, NUL, CR
  or LF (a single-quoted value holds every other byte literally, `$`
  included). The file is refused as `invalid_input`, to be edited on the node,
  when it has a quoted value that never closes, assigns any key more than once
  (the target included), sets the target with `KEY: value` syntax, the
  target's current value spans several lines, or it holds bytes that are not
  valid UTF-8 (a rewrite would corrupt them). If the file changes between the
  helper's read and its write the call fails `stale_read`, and the content
  digests it carries read `withheld`: a digest of a secret file is a guessing
  oracle.
  The changelog subject is `<path> (key K)`.
- The server resolves `op_ref` itself, running the `op` CLI as a subprocess
  authenticated by its own 1Password **service-account** token
  (`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`), and writes the value straight to
  the node. The value never appears in the response, logs, errors, or the
  changelog; the changelog records only that a secret at a path was set.
- With no service-account token configured the call returns
  **`secret_backend_unavailable`** before touching any node. See the
  `secret_backend_*` error codes above for the rest of the failure modes;
  only the authentication failure is distinguished from a generic backend
  failure — "vault not granted" and "no such item" are not.
- **Returns:** `{ "node", "service", "name", "key"?, "path", "size", "mtime",
  "attr_warnings", "snapshot", "warnings"?, "changelog" }`. `key` is present only when a
  key was set; `size` is then that of the whole file. `mtime` is `null` when
  the helper reported no attributes after the write; `attr_warnings` is as
  for the file tools' writes (**Writes keep attributes**): the secret is
  written, and a failed owner or group change after it is reported there
  rather than as an error. `snapshot` is as for `homelab_file_edit`. There is
  no read counterpart.
- **CLI.** `hlctrl secret-set <service> [--node N] --name NAME --op-ref REF
  [--key K] [--transform none|argon2id] [--owner O] [--group G] [--reason R]
  [--changelog | --no-changelog] [--yes]`: the same function and rules as the tool; it asks
  for no confirmation (`--yes` is accepted and ignored). The reference is resolved from
  `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN[_FILE]`; without a token the command
  fails `secret_backend_unavailable` before any node is contacted.

### `homelab_secret_check`

Resolve a 1Password reference and report what it is, **without writing
anything**: the dry run to make before `homelab_secret_set`. It exists so an
admin session learns that a reference resolves (and that the value suits the
key and transform of the set to come) before it spends a
`homelab_secret_set` approval on a write that was going to fail. No approval
flag, no `reason`, no changelog entry. Tier: base.

- **Admin sessions only.** Role `admin`: an operator route call. `secret.check`
  is not a grantable operation key (the server's own 1Password account is used,
  as for `secret.set`), so a grant principal is not served the tool and a call
  by one is refused `forbidden_by_grant` before the resolver is reached
  (§Routes and principals, *Operation keys*). Its mode is `never`
  (§Conventions, *Approval*).
- **Args:** `op_ref` (`op://vault/item/field`), `key?` (an environment variable
  name, `[A-Za-z_][A-Za-z0-9_]*`: the env-file key the set will set),
  `transform?` (`none` | `argon2id`). An unknown argument is refused. No
  `service`: the tool reaches no node, takes no lock and resolves no project.
- It validates `op_ref`, `key` and `transform` exactly as `homelab_secret_set`
  does, and then runs the same steps the set runs between fetching the value and
  writing it: the transform is applied, and with a `key` the value that would be
  stored must be one a single-quoted env value holds (not empty, no `'`, `\`,
  NUL, CR or LF; otherwise `invalid_input`, naming the key and never the value).
  A check that passes means the set will not fail on the reference, the key or
  the transform. It does not see the name/key pairing (`name` ending `.env`
  needs a `key`), the target file or the node: those are the set's own checks.
- **Returns:** `{ "resolved": true, "length": 32, "single_line": true }`.
  `length` is the value's byte length as 1Password returned it (before the
  transform; a whole-secret value of length 0 is reported, as the set would
  write it). `single_line` is true when the value holds no CR and no LF. Never
  the value, a hash, a prefix or a fingerprint of it: the response, the logs, the
  audit row and every error are free of it, and the reference is not echoed in an
  error. A reference that does not resolve is an error, not `resolved: false`.
- **Errors:** `invalid_input` (a malformed `op_ref`, a bad `key`, or with a
  `key` a value that cannot be written as `KEY='value'`),
  `secret_backend_unavailable` (no service-account token is configured, or `op`
  rejected it), `secret_backend_timeout`, `secret_backend_failed` (the
  `homelab_secret_set` rows above apply unchanged), `forbidden_by_grant` (a
  grant principal).
- **Audit.** The call's audit row is `secret.check` on the global target. It
  records no argument: neither the reference nor anything about the value.
- **CLI.** `hlctrl secret-check --op-ref REF [--key K] [--transform
  none|argon2id]`: the same function (`secret_check`) and rules, printing the
  same fields (`-o json` is the tool's body). The reference is resolved from
  `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN[_FILE]` as for `secret-set`; without a
  token the command fails `secret_backend_unavailable`. It touches no node.

### `homelab_secret_generate`

Generate a random docker secret **on the node**: the node's helper draws the
bytes from the kernel (`getrandom`) and writes them (`secret.generate`), so
the value never enters agent context, the server, a response, a log, an audit
row or the changelog.

- **Args:** `service` or `app` (*Secrets of a k3s application*), `node?`, `name` (one file name, as for
  `homelab_secret_set`), `key?` (one key of the env file `name`, as for
  `homelab_secret_set`: a `name` ending `.env` requires it, any other name
  refuses it), `bytes?` (16 to 64, default 32), `alphabet?` (`hex`, the
  default: two lowercase hex characters per byte; `base64url`: unpadded
  URL-safe base64, `A-Z a-z 0-9 - _`), `replace?` (default `false`),
  `reason?`, `changelog?` (as for `homelab_file_edit`). An unknown argument is
  refused.
- **Grantable** (`secret.generate`), on a `project`, `root` or `node` rule; for an `app`, on a
  `namespace` rule.
  A grant's call needs a `reason` (§Conventions); an operator's only where
  `server.yaml` sets `require_reason` for the op or project.
- A new whole secret is created `0400` in the project's `secrets/` (created
  `0700` when missing), owned as that directory is; a new env file is created
  `0600`, holding `KEY='value'`. Both alphabets are values an env file holds
  verbatim. An existing secret, or an existing assignment of `key`, is
  refused (`helper` error, kind `conflict`, `data.reason` `exists`) unless
  `replace` is true; a replaced whole secret is set back to `0400` when it is
  not (a failure is an `attr_warnings` entry), and a replaced key is spliced
  as `homelab_secret_set` splices one. The write runs under the project lock,
  after a pre-write snapshot.
- **Returns:** as `homelab_secret_set`, plus `created` (the file did not
  exist) and `replaced` (an existing value was overwritten). No value, no
  hash. The changelog subject is the secret's path, with `(key K)` for a key.
- **Errors:** `invalid_input` (a bad `name`, `key` or pairing, `bytes`
  outside 16..64, all before any node is contacted), `reason_required`,
  `forbidden_by_grant`, `self_target` (a grant's call on the server's own
  project, before the helper is asked; an admin's asks for approval,
  *Self identity*), `ambiguous`, `not_found`, `locked`,
  `helper` (`conflict` `exists`); an env file `homelab_secret_set` would
  refuse to splice is `invalid_input`.
- **CLI.** `hlctrl secret-generate <service> [--node N] --name NAME [--key K]
  [--bytes N] [--alphabet hex|base64url] [--replace] [--reason R]
  [--changelog | --no-changelog] [--yes]`: the same function (`secret_generate_matched`)
  and rules; it asks for no confirmation (`--replace` gates an overwrite;
  `--yes` is accepted and ignored).

### `homelab_secret_copy`

Copy a docker secret's value from one service's `secrets/` to another's **on
the same node**, inside the node's helper (`secret.copy`): the helper reads
the source and writes the destination, so the value never enters agent
context, the server, a response, a log, an audit row or the changelog. For
example, giving a test instance of one service the API key another service
already holds.

- **Args:** `from_service` (or `from_app`), `from_name`, `from_key?`, `to_service` (or `to_app`),
  `to_name`, `to_key?`, `node?` (the node both run on, needed only when
  either exists on more than one), `replace?` (default `false`), `reason?`,
  `changelog?`. An unknown argument is refused.
- Two shapes, never mixed: a whole secret file to a whole secret file (the
  bytes verbatim, trailing newline included), or an env-file key to an
  env-file key (`from_key` and `to_key`, each name ending `.env`). A mixed
  pair and a bad name, key or pairing are `invalid_input` before any node is
  contacted; two services on different nodes, and the same secret (or the
  same key of the same env file) on both sides, are `invalid_input` before
  anything is written. The source must be a secret in the source
  service's `secrets/`: nothing else can be named.
- An env value is copied only when its meaning is unambiguous: `'v'` (no `'`
  inside), `"v"` (no `\`, `$` or `"` inside) or a bare `v` (no whitespace,
  `#`, quote, `\` or `$`), starting right after the `=`; any other form, an
  empty value, a value spanning lines and a source file that repeats a key
  are `invalid_input` naming the key and line, never the value. The value must also be one a single-quoted env value holds (no
  `'`, `\`, NUL, CR or LF). A missing source file or key is `not_found`.
- **Grantable** (`secret.copy`), on a `project` or `root` rule covering the
  source's project **and** one covering the destination's: each service is
  resolved and authorized on its own, and either one out of scope is the
  uniform `forbidden_by_grant`. A `node` rule may not list it. A grant's
  call needs a `reason` (§Conventions); for an operator, `require_reason`
  defaults to false, and a per-project override of either side applies.
- One lock session holds both projects' locks; the pre-write snapshot is of
  the destination. The destination is written as `homelab_secret_generate`
  writes (modes, `replace`, `conflict` `exists`).
- **Returns:** as `homelab_secret_generate` for the destination (`service`,
  `name`, `key?`, `path`, ...), plus `from`: `{ "service", "name", "key"?,
  "path" }`. Stats only: never the value, never a digest (a digest of a
  secret is a guessing oracle). The changelog subject is `<dest path> (key K)
  from <source path> (key K)`.
- **Errors:** `invalid_input` (including a source value that is not copied),
  `reason_required`, `forbidden_by_grant`, `self_target` (either service is
  the server's own project, for a grant, before the helper is asked; an
  admin's asks for approval, *Self identity*),
  `ambiguous`, `not_found` (a missing source file or key), `locked`, `helper`
  (`conflict` `exists`).
- **Audit.** The call's audit row names both projects: `target` is
  `{"type": "pair", "from": <source project>, "to": <destination project>}`
  (§Routes and principals, *Audit log*); never a value.
- **CLI.** `hlctrl secret-copy <from-service> <to-service> [--node N]
  --from-name NAME [--from-key K] --to-name NAME [--to-key K] [--replace]
  [--reason R] [--changelog | --no-changelog] [--yes]`: the same function
  (`secret_copy_matched`) and rules; it asks for no confirmation (`--replace`
  gates an overwrite; `--yes` is accepted and ignored).

### `homelab_secret_delete`

Delete a docker secret of a service (`secret.delete`): the whole secret file,
or one key's assignment of an env file. Nothing of the value is read out,
returned, logged or recorded. With `homelab_secret_list`, `homelab_secret_set`
(or `_generate`, `_copy`) and `homelab_secret_check`, the admin does every
secret change without seeing a value.

- **Args:** `service` or `app` (*Secrets of a k3s application*), `node?`, `name` (one file name in the service's
  `secrets/`, as for `homelab_secret_set`), `key?` (delete only this key's
  line of the env file `name`, which must then end `.env`; without `key` the
  whole file is deleted, an env file included), `preflight?`, `reason?`,
  `changelog?` (as for `homelab_file_edit`). An unknown argument is refused.
- **Whole file:** the helper opens the name without following a link and
  unlinks it, under the project lock, only when it is a regular file with one
  link: a symlink is `denied` (rule `symlink`), a directory and a hardlinked
  file are `helper` `conflict` (`data.reason` `kind` / `hardlinked`).
- **One key:** the env file is rewritten in place (same inode, owner and
  mode) without the assignment's whole line, line ending included; every
  other byte is kept. A file that does not parse as an env file, assigns any
  key more than once, or sets `key` with a value spanning lines is
  `invalid_input` naming lines and keys, never content. Deleting the last key
  leaves an empty file.
- The secret, and the key, must exist: `not_found` before any lock or
  snapshot is taken (and again from the helper, under the lock, if it went
  meanwhile). Then one session holding the project lock (waiting up to 5 s,
  else `locked`) takes the `pre-` snapshot, anchored on the secret, and
  deletes. That snapshot is the only way back (restoring from it is manual);
  `snapshot` is `null`, with a `no_snapshot_backend` warning, on a node that
  takes none.
- **Preflight** (`preflight: true`, op `secret.delete_preflight`, §Conventions,
  *Preflight*). Answers `{ "node", "service", "name", "key"?, "path", "would",
  "exists", "kind"?, "size"?, "keys"?, "key_present"?, "keys_removed"?,
  "would_refuse"? }` and changes nothing: no approval, no lock session, no
  snapshot, no changelog, and no `secret.delete`. It reads the same two things
  the delete reads before it locks — `path.stat` on the secret, and
  `secret.env_keys` when `key` is given — and never the content, so a value is
  nowhere in the answer: `kind` is what the stat found (`file`, `dir`,
  `symlink`, `other`), `size` its bytes, `keys` the env file's key names and
  `keys_removed` the one this call would take out. `exists` is whether the file
  is on the node; `key_present` is whether the env file sets the key named, and
  is absent when no key was named or the file's keys could not be read.
  `would` is `nothing` when the file is not there, or when a `key` is not one of
  the file's keys — not the `not_found` the delete raises, since the whole point
  of asking is whether there is anything to remove; `remove` when the delete
  would go ahead; `refuse`, with the real call's error in the body, when the
  path is a symlink (`denied`, rule `symlink`), not a regular file (`conflict`,
  reason `kind`) or hardlinked (`conflict`, reason `hardlinked`), judged in the
  helper's order. What the helper can only learn under its lock — that the file
  changed between its two stats — is never reported.
- **Approval.** Mode `dynamic`: an operator is asked before every delete
  (trigger `secret_delete`; `secret_delete: never` in `server.yaml` lets it
  run unasked), and on the server's own project the `self_target` trigger
  asks too (*Self identity*). A preflight is never asked: it changes nothing.
- **Grantable** (`secret.delete`), on a `project` or `root` rule, never a
  `node` rule. A grant deletes within the projects its rules cover without
  being asked; outside them the call is the uniform `forbidden_by_grant`, and
  the helper confines a tenant role to its projects too. The preflight is
  grantable as `secret.delete_preflight`, under the same rules.
- **Returns:** `{ "node", "service", "name", "key"?, "path", "size_before",
  "size"? (the env file's size after one key was removed), "snapshot":
  [...] | null, "warnings"?, "changelog", "exists", "key_present"? }`. No
  value, no hash. The changelog subject is the secret's path, with `(key K)`
  for a key.
  `exists` and `key_present` are the post-state read-back (§Conventions,
  *Post-state*): the service's `secrets/` is listed again after the delete.
  For a whole file, `exists` is whether the file is still there. For one key,
  `key_present` is whether the env file still assigns it, and `exists` is
  false when the listing came back at all (the file was not deleted, so its
  absence would itself be unexpected). Each is `null` when the listing failed:
  the delete succeeded and the state is simply unread. Still there is
  `verify_failed` (`data.name`, `data.key?`, `data.exists: true`, and
  `data.key_present` for a key), not a result.
- **Errors:** `invalid_input` (a bad `name` or `key`, a `key` on a name not
  ending `.env`, all before any node is contacted; an env file the helper
  will not edit), `reason_required`, `forbidden_by_grant`, `self_target` (a
  grant's call on the server's own project), `approval_*` (§Conventions,
  *Error model*), `ambiguous`, `not_found` (the secret or the key), `locked`,
  `denied`, `helper` (`conflict`), `verify_failed`. A preflight raises none of
  `approval_*`, `locked`, `denied`, `helper` or `verify_failed`: an absent
  secret or key is `would: "nothing"`, a blocked path is `would: "refuse"`
  carrying that error, and only a node that is unreachable, a helper that did
  not judge the target, or a request the rules refuse is still an error.
- **CLI.** `hlctrl secret-delete <service> [--node N] --name NAME [--key K]
  [--reason R] [--changelog | --no-changelog] [--yes]`: the same function
  (`secret_delete_matched`) and rules; it asks for no confirmation (the
  `pre-` snapshot makes the delete recoverable; `--yes` is accepted and
  ignored). It prints the post-state under the result (`gone`, or a warning
  that the node still has it, or that its state could not be read back);
  `-o json` carries the same `exists` and `key_present` fields.
  `--preflight` runs the preflight instead of the delete (the same
  `secret_delete_preflight` the tool calls: no lock, no snapshot, no
  changelog) and prints the file, its kind and size, the env file's keys and
  which one would go.

### Secrets of a k3s application

With `app` in place of `service`, `homelab_secret_list`, `_set`, `_generate`, `_copy` and
`_delete` act on the files in `<manifests>/<app>/secrets/`, which the application's
`secretGenerator` reads (`kube.secret_*`, *The k3s tools*). What is said above holds, but:

- **Scope.** An admin reaches every application. A tenant needs the same op key on a
  `namespace` rule, and reaches an application whose kustomization names that namespace as its
  `namespace` and whose applies made nothing elsewhere; any other is `denied` (`tenant_scope`),
  there or not. `secret.set` stays ungrantable.
- **Only these tools** reach the files: to the `homelab_file_*` tools they are `secret_dir`,
  as a project's are, whoever calls and whichever root names them.
- **Env files** are written and read as kustomize does: `KEY=value`, the value as it is,
  quotes included. A value with a line break, or whitespace at its ends, is refused: make it a
  file of its own.
- **Copy.** `to_app` takes `from_app`, or `from_service` for a service that moves to k3s: the
  admin only, as a namespace says nothing of a project. An application's secret is not copied
  to a project.
- `owner` and `group` are refused, and a replaced file keeps its mode: only the node's helper
  reads these files.
- **Snapshot.** A `pre-` snapshot of the dataset that holds the application, when a root of the
  node's policy holds the manifests; else `snapshot` is `null`. The write waits for an apply
  that is running, and the other way round.
- **Returns** `app`, and `namespace` when the kustomization names one, in place of `service`.
  A change adds `next`: nothing reaches the cluster before `homelab_k3s_apply`. A preflight's
  `would_refuse` holds a `message`.
- There is no `homelab_secret_wire` for it: name the file in the kustomization with
  `homelab_file_edit`.
- **CLI.** `hlctrl k3s secret-list|secret-set|secret-generate|secret-copy|secret-delete`.

### `homelab_secret_wire`

Deliver a service's docker secret to one of its compose services by editing
the project's compose file (`secret.wire`), so no value is ever written into
the file or interpolated by compose. The last step of the admin's secret
workflow: check (`homelab_secret_check`), set (`homelab_secret_set`,
`_generate` or `_copy`), wire, then `homelab_compose` `up`.

- **Args:** `service`, `node?`, `compose_service?` (a key of the file's
  `services`; optional when the file defines one), `file?` (one of the
  project's compose files, relative to its directory; default its main
  compose file), and one form: `env_file` (an env secret's name, ending
  `.env`) or `file_var` with `name` (`file_var` is the variable without
  `_FILE`, `[A-Za-z_][A-Za-z0-9_]*`; `name` a secret that does not end
  `.env`); `reason?`, `changelog?` (as for `homelab_file_edit`). The secret's
  name must be `[A-Za-z0-9._-]`, not starting with `-` or `.`. Any other
  combination is `invalid_input`, before any node is contacted; an unknown
  argument is refused.
- **What it adds.** `env_file`: `./secrets/<name>` appended to the service's
  `env_file` (a list is created, or a one-line `env_file: x` becomes a list
  holding `x`). `file_var`: `<name>` appended to the service's `secrets`, a
  top-level `secrets.<name>.file: ./secrets/<name>`, and
  `<VAR>_FILE: /run/secrets/<name>` in the service's `environment` (a
  `- <VAR>_FILE=/run/secrets/<name>` item when it is a list). Each part
  already there is kept; when every part is, nothing is written and the
  response says `changed: false`.
- **How.** A textual edit on block-style YAML: lines are inserted at the end
  of the block they belong to, with the file's own indentation and line
  endings, so comments and layout stay as they were. Refused as
  `invalid_input` ("edit it by hand"): flow style (`{...}`, `[...]`) where
  the edit goes, anchors or aliases (as the parser reads the file: a `*` or
  `&` in a comment or a scalar is data), several documents, tab indentation, and
  any result that, parsed, is not exactly the original plus the additions, or
  that adds, drops or moves a custom tag (`!reset`, `!override`: the parsed
  value does not hold tags, so they are compared on the text). An edit that
  leaves every tag where it was is fine. This binds both callers.
  Also `invalid_input`: no such service (or several and none named), the
  service already setting `<VAR>` itself (with `<VAR>_FILE` too the image
  decides which wins), `<VAR>_FILE` or the top-level secret pointing
  elsewhere, a redacted compose file, a file that is not one of the
  project's compose files.
- **Checks.** The secret must exist in the project's `secrets/`
  (`not_found` otherwise: set it first). The project is rendered by the
  node's helper (`compose.config`) as it is and as edited: the edit may add
  no compose item the original did not have, else `invalid_input` and
  nothing is written. Then the write runs as `homelab_file_edit`'s does: the
  out-of-lock render faces the write gate (an operator's content approval,
  *Content approval*: only items the project already renders as new can
  ask; a grant's refusals are `bind_denied`), then under the project lock
  the `pre-` snapshot, the render again and a compare-and-swap on the
  content read (`stale_read` if the file changed meanwhile).
- **Grantable** (`secret.wire`), on a `project` or `root` rule, never a
  `node` rule. On the server's own project a grant is refused
  (`self_target`) and an operator asked (*Self identity*).
- **Returns:** the `homelab_file_write` body of the compose file (`node`,
  `path`, `diff`, `sha256`, `size`, `created`, `attrs`, `attr_warnings`,
  `snapshot`, `warnings?`, `changelog`, `baseline?`, `history?`, `standards?`: the
  edited file faces the compose standards as `homelab_file_edit`'s does)
  plus `service` (the
  compose service wired), `wiring` (`{"env_file": NAME}` or `{"file_var":
  "VAR_FILE", "name", "target": "/run/secrets/NAME"}`) and `changed`. With
  `changed: false` only `node`, `path`, `service`, `wiring`, `changed` and
  `changelog: null`. The changelog subject is `<compose path> (service S:
  env_file ./secrets/NAME)` or `(service S: VAR_FILE=/run/secrets/NAME)`.
  Recreate the service (`homelab_compose` `up`) for it to take effect.
- **Errors:** `invalid_input`, `reason_required`, `forbidden_by_grant`,
  `self_target`, `approval_*`, `ambiguous`, `not_found` (the secret, or the
  service), `validation_failed` (the project does not render), `stale_read`,
  `locked`, `bind_denied` (a grant), `denied` (rule `standards`, a grant),
  `helper`.
- **CLI.** `hlctrl secret-wire <service> [--node N] [--compose-service S]
  [--file F] (--env-file NAME | --file-var VAR --name NAME) [--reason R]
  [--changelog | --no-changelog] [--yes]`: the same function (`secret_wire_matched`),
  parser (`Wiring::parse`) and `-o json` body; as every CLI write it has no
  approval gate, and it asks for no confirmation.

## Read tools (continued) — tier: base

### `homelab_check`

Image-staleness check for a service. **Read-only** — starts, stops, and pulls
nothing; asks each node's helper only `compose.ps`,
`docker.container_inspect` and `docker.image_inspect`, and (when `registry`
is set) asks each image's registry for its manifest, from the MCP server.

Deliberately its own tool rather than a `homelab_compose` operation: that tool
is on the write surface, and a read has no business being gated as a write
just to *look* at whether an update is pending.

- **Args:** `service` (required; a k3s workload as `<namespace>/<name>`), `node` (optional), `registry` (bool, default
  `false` — when true, also queries the registry of each image not referenced
  by digest, costing
  one manifest request per unique image, and up to three for one whose tag
  serves a multi-platform index the node does not already hold).
- **Returns:** `{ "checks": [ ... ], "errors": [ ... ] }`, one check per running
  container with `key`, `node`, `project`, `service`, `container_name`,
  `container_digest`, `local_digest`, `is_stale`, `registry_digest`,
  `update_available`, `registry`. For a k3s workload `project` is its name,
  `service` the container and `container_name` the pod; the image is stale when
  k3s holds another for the tag than the container was started from. Only
  running containers of its pods are checked. A tenant needs `compose.check` on
  a `namespace` rule. CLI: `hlctrl k3s check`.
- **`errors`** — objects, one per target (node/project) that failed as a
  whole (e.g. the node is unreachable, `compose.ps` refused) and one per
  running container that could not be checked. Every entry carries `node`,
  `project`, `key` (`"<node>/<project>"`) and `error`, the cause's error
  envelope (`error` code, `message`, and its `data` and hints where it has
  any; see the Error model), so a caller can branch on the code (skip an
  `unreachable` node, say) without parsing text. A container's entry also
  carries `service`, `container` and `step` (`container_inspect` or
  `image_inspect`: the helper call that failed). A container that could not
  be checked never silently drops out of `checks`: the other containers'
  checks are still returned, and its error is here.
- **`is_stale`** — the container is running an older image than the one now
  present locally for the reference the container was created from
  (`.Config.Image`); `docker compose up -d` would adopt it. A pull that moves
  the tag leaves the container listed by image id in `docker ps`, which is why
  the reference is read from the container, not from that listing.
- **`registry`** — `{"state": ...}`, how the registry was asked about this
  container's image:
  - `not_checked` — `registry` was false.
  - `pinned` — the container's image reference is a digest (a compose
    file `standards:image_digest` refuses); nothing is asked.
  - `checked` — the registry answered; `registry_digest` is the digest it
    serves for the tag.
  - `check_failed` — the registry could not tell. Carries `kind` and
    `message` (the error with its causes). `kind` is one of `auth`
    (credentials missing or refused: `401`/`403`, a challenge the auth file
    has no credentials for), `unreachable` (connect, TLS or reset), `timeout`
    (a request, or the whole lookup, ran out of time), `not_found` (`404`),
    `rate_limited` (`429`), `registry_error` (any other HTTP status),
    `protocol` (an answer this client does not understand, a manifest or
    index body over 4 MiB or a token response over 64 KiB, or a plain-HTTP
    token realm for a registry not listed in `HL_REGISTRY_INSECURE`),
    `no_platform` (the index has no manifest for the local image's
    platform), `invalid_reference`, or `node_local_registry` (see below).
    `not_found` also covers a comparison that needs the local image's digest
    when the registry does not serve it: replaced since, or built locally (see
    below).
- **`registry_digest`** — the digest the registry serves for the image's tag
  (an index's or a manifest's); `null` unless `registry.state` is `checked`.
  On Docker's containerd image store it can equal `local_digest`. On the
  classic store `local_digest` is a config digest, so the two differ even when
  the image is current: read `update_available`, do not compare them.
- **`update_available`** — `true`: the registry's tag holds a newer image for
  the local image's platform, and `docker compose pull` would fetch it.
  `false`: the registry answered with the local image. `null` whenever
  `registry.state` is not `checked` — "could not tell" is never reported as
  "nothing newer".
- **Note:** unlike the write path this does **not** reject an ambiguous service
  name — checking every location a service runs on is a sensible read, and each
  result carries its own `node`/`key`.
- **Registry lookup:** the OCI distribution API
  (`GET /v2/<repository>/manifests/<tag>`), Docker Hub for an image without a
  registry host, over HTTPS unless the registry (`host` or `host:port`, as
  written in the image reference) is listed in `HL_REGISTRY_INSECURE`. A
  `401` with a `Bearer` challenge fetches a token from the challenge's realm
  and retries; a `Basic` challenge retries with credentials. A
  multi-platform index is resolved to the entry matching the local image's
  os/architecture/variant (from `docker.image_inspect`). The served digest is
  the `Docker-Content-Digest` header, or the sha256 of the body when the header
  is missing or malformed. Credentials
  come from the docker `config.json`-shaped file named by
  `HL_REGISTRY_AUTH_FILE` (`{"auths": {"<registry>": {"auth":
  "<base64 user:password>"}}}`, or `username`/`password`); unset, every
  lookup is anonymous. Each request has 10 s to connect and 30 s in all; a
  whole lookup has 60 s. An image on a loopback registry (`localhost`,
  `127.0.0.0/8`, `::1`) names the node's own registry, which the server
  cannot reach: it is `check_failed` / `node_local_registry` and nothing is
  asked.
- **Comparison:** digests are only compared; nothing is pinned or run by
  digest. With `D` the served digest, `P` the platform manifest's (`D` for a
  single manifest), `C` its config digest, and `R` the digests of the local
  image's `RepoDigests` for the same repository, the first that applies
  decides `update_available`:
  1. `D` is in `R` or is the local image id: `false`.
  2. `C` is the local id, or `P` is the local id or in `R`: `false`.
  3. The local id is no `RepoDigests` digest (the classic store, or none
     recorded): `true`.
  4. Otherwise (the containerd store): `true` for a single manifest. For an
     index, the local image's is fetched by the local id: `false` when its entry
     for this platform is `P` (only another platform or an attestation
     changed), else `true`. When the registry answers `404` for it (it was
     replaced since, or the image was built locally), the image is
     `check_failed` / `not_found` and `update_available` is `null`.
- **Errors:** each `errors[]` entry is one failed project (or container), its
  cause in `error`. A project whose node was never reached has `error.error`
  `unreachable`; a `compose.ps` the helper refused carries the helper's error
  (`helper`, with its kind). With `registry` set and an
  `HL_REGISTRY_AUTH_FILE` that cannot be read or parsed, every project fails
  with `error.error` `config` (`HL_REGISTRY_AUTH_FILE names <path>, which
  <cannot be read | is not a docker auth file>: <cause>`); with an
  `HL_REGISTRY_INSECURE` entry that is not a `host` or `host:port`, with
  `config` (`HL_REGISTRY_INSECURE: '<entry>' is not a registry host or
  host:port`). Either way nothing is asked. A project that fails is absent
  from `checks`; the other projects are still checked. A node lost after
  `compose.ps` (a connection failure or timeout on a later inspect) fails the
  project as `unreachable`, not once per container. A per-container inspect
  the helper answers with an error does not fail the project: that container
  gets its own entry (with `service`, `container` and `step`) and the rest
  are still returned. A failed registry lookup never fails the project; it is
  that container's `registry.state`.
- **Op key:** `compose.check` (a `project` op).
- **CLI.** `hlctrl compose check <service> [--node <name>] [--registry]`
  (or `--node` / `--all-nodes` alone to check every project of a node or of the
  fleet, narrowed with `--include` / `--exclude`): the same checker
  (`hlctrl_compose::checker`) and the same `errors` entries
  (`checker::check_errors`). `-o json` prints the tool's
  `{ "checks": [...], "errors": [...] }`; the table prints one line per check
  and one `error:` line per entry (key, the container and step when it names
  one, `error` code and message), with node-sourced text escaped. The exit
  status is `1` when `errors` is not empty (the CI gate), whatever the output
  format. `--registry` is the tool's `registry`. `--reason`, `--changelog` and
  `--no-changelog` are ignored by `check`.

### `homelab_dataset_list`

List ZFS datasets or btrfs subvolumes on one node. **Read-only** — asks the node's
helper only for `zfs.pools` / `zfs.list` / `zfs.get` (ZFS) or `btrfs.filesystems` /
`btrfs.usage` / `btrfs.subvolumes` (btrfs); nothing is created, destroyed,
snapshotted, or mounted. It exercises the `hlctrl-core` pool→node resolution
path (`fs::resolve::resolve_node_for_pool`) — like `homelab_check`, it carries
no approval flag and needs no `reason`. The destructive dataset tool,
`homelab_dataset_destroy`, resolves its node with the related
`fs::resolve::resolve_pool_on_node`.

Internally this is a thin wrapper: it resolves the target node (directly from
`node`, or by looking up `pool`), then delegates the actual enumeration to the
same `fs::report::build_storage_report` builder `hlctrl storage` uses, and — if
`pool` was given — narrows the result down to that one pool.

- **Args:**
  - `node` (string, optional if `pool` resolves to exactly one node).
  - `pool` (string, optional if `node` is given) — a ZFS pool name. When
    `node` is omitted, `pool` is resolved to its hosting node first (this is
    the `resolve_node_for_pool` path: `ambiguous` if two or more enabled
    ZFS-backed nodes report a pool with this name, `not_found` if none do).
    When `node` **is** given, `pool` instead filters that node's own pool
    list down to the match (`not_found` if that specific node doesn't have
    it). `pool` is a lookup key, matched against pool names this call itself
    discovers via `zpool list` — never spliced into a command — and a
    wildcard (`*`, `?`, `[`) is rejected before any SSH call is made, never
    expanded.
  - `depth` (int, optional, default `1`) — `zfs list -d <depth>` depth,
    counted from each pool root (or from `parent`). For a grant whose rules on the node
    are `dataset` rules it counts from each covered prefix instead
    (§Routes and principals, *Grant enforcement*). Rows below the depth are
    not returned, but each row's `child_count` says whether datasets lie
    below it. ZFS only: ignored on a btrfs-backed node, which has no
    depth-limited subvolume listing.
  - `recursive` (bool, default `false`) — list the whole subtree (`zfs list
    -r`). It replaces `depth`: giving both is `invalid_input`. The listing
    is capped (see `truncated`). ZFS only.
  - `parent` (string, optional) — a dataset name: list that dataset (as the
    first row) and its descendants instead of the pool's children, `depth`
    counting from it. A validated dataset name; a wildcard or a malformed
    name is `invalid_input`; with `pool` it must be inside that pool; a
    dataset the node does not list is a node-level failure naming it. ZFS
    only: a btrfs node refuses it.
  - At least one of `node`/`pool` is required (`invalid_input` if both are
    omitted); a `parent` names its pool, so it also suffices.

- **Backend dispatch:** the target node's backend is read from inventory
  (`filesystem: zfs | btrfs | directory`). A `directory` node has no storage
  report: naming one is `unsupported`, before its helper is asked.
  `pool` has no meaning on a btrfs-backed node —
  btrfs has no pool concept — so supplying it together with a btrfs `node` is
  `invalid_input` rather than being silently ignored.

- **btrfs's mount limitation:** btrfs has no whole-node "list every
  mountpoint" primitive, so the only mount this tool knows about is the
  node's inventory `docker_root`. A btrfs node **without** a configured
  `docker_root` returns its device-level filesystem list only, with no
  `mount`/subvolume data — not an error, just an absent `mount` key.

- **Returns**, ZFS (`status: "zfs"`):

  ```json
  {
    "node": "box4", "backend": "zfs", "status": "zfs",
    "pools": [
      { "name": "tank", "size": 4000787030016, "alloc": 1000196757504,
        "free": 3000590272512, "capacity": 25, "health": "ONLINE",
        "datasets": [
          { "name": "tank/docker", "child_count": 12, "used": 1073741824,
            "avail": 500000000, "mountpoint": "/tank/docker",
            "sharenfs": { "value": "off", "source": "default" },
            "sharenfs_error": null }
        ],
        "masked_by_policy": 0, "truncated": false }
    ],
    "hidden_pools": 0
  }
  ```

  **Read `child_count`, not the row count.** The default lists only the
  pool's immediate children, so a pool shows a handful of rows however many
  datasets it has. `child_count` is the number of datasets below a row that
  the listing can see (policy-masked ones are not counted); children below
  the listed depth exist whenever it is above 0. List them with `parent` (one
  level at a time) or `recursive`. It is computed from one whole-subtree read
  of the pool or `parent`, so it does not depend on `depth`.

  `truncated` is `true` when the pool matched more datasets than the row cap
  allowed and `datasets` holds the first rows only; narrow with `parent` or
  `depth`. `recursive` does not lift the cap.

  `pools` lists every pool on the node, unless `pool` was supplied — then it
  is narrowed to that single entry. `capacity`/`avail` are `null` (never `0`)
  when ZFS itself reports them as not applicable (`-`).

  `sharenfs` is the dataset's `sharenfs` property and where its value comes
  from (`source`: `local`, `default`, `inherited from <dataset>`, ...), read with
  one `zfs.get` per listed dataset. It is `null` when it could not be read,
  and `sharenfs_error` then says why, as an error envelope (`error` code,
  `message`, and the helper's data): `not_found` for a dataset that vanished
  between the listing and that read, `denied`, or the failed read's own code.
  `sharenfs_error` is `null` whenever `sharenfs` was read, and also when
  `zfs get` answered without a `sharenfs` entry (the property does not apply),
  where `sharenfs` is `null` too. One dataset's failed
  read never fails the listing; a node that becomes unreachable during the
  reads fails that node's entry, as a failed listing would. Set it with
  `homelab_dataset_set`.

  `hidden_pools` (per node) and `masked_by_policy` (per pool) are the ZFS
  counterparts of btrfs's `hidden_subvolumes` below: a pool or dataset the
  node policy blocks is dropped from the rows and **counted** here, so a
  partial listing never reads as a complete one. They are always present and
  are `0` when nothing was withheld. `masked_by_policy` counts what the node
  policy masked in the listed subtree only: `0` does not mean nothing lies
  below the listed depth (that is `child_count`). They are counts and nothing more — the
  identities of hidden entries are deliberately not disclosed (the node
  policy's block lists are never returned by any tool). `hidden_pools` describes the
  node's full pool listing and is **not** rewritten when `pool` narrows the
  result to one entry.

- **Returns**, btrfs (`status: "btrfs"`):

  ```json
  {
    "node": "desk", "backend": "btrfs", "status": "btrfs",
    "filesystems": [
      { "label": "mypool", "uuid": "1a2b3c4d-...", "total_devices": 1,
        "fs_bytes_used": 5368709120, "device_size_total": 10737418240 },
      { "label": null, "uuid": "deadbeef-...", "total_devices": 2,
        "fs_bytes_used": 5368709120, "device_size_total": null }
    ],
    "mount": {
      "mount": "/mnt/data", "device_size": 10737418240, "used": 5368709120,
      "free_estimated": 4294967296,
      "subvolumes": [
        { "id": 258, "path": "docker", "used": null, "avail": null }
      ],
      "hidden_subvolumes": 0
    }
  }
  ```

  `mount` is omitted entirely when the node has no `docker_root` configured.
  `subvolumes` lists every subvolume below the mount, at any depth, each
  `path` relative to the mount. A subvolume's `used`/`avail` are **always** `null`, never `0` — btrfs cannot
  report per-subvolume space without qgroups, which this project never
  auto-enables.

  A filesystem's `total_devices` and `fs_bytes_used` are `null` (never `0`)
  when `btrfs filesystem show`'s `Total devices N FS bytes used M` line could
  not be read — a truncated or reformatted line yields "unknown", not a
  fabricated zero. The filesystem entry itself is still returned: dropping it
  would make a whole filesystem vanish from the listing, which is worse than
  reporting one unreadable field.

  `device_size_total` is the sum of every device's `size`, and is `null`
  (never `0`) whenever that sum is provably incomplete: a `Total devices N`
  that disagrees with the number of device rows the node reported means the
  output itself is short a device. A filesystem that genuinely reports no devices
  still returns `0`, because that zero was read rather than assumed.

  `hidden_subvolumes` counts the subvolumes the node's policy hid from
  `subvolumes`, on the same count-not-identities policy as
  ZFS's `hidden_pools`/`masked_by_policy` above.

- **Errors:** `invalid_input` (missing `node`+`pool`, a wildcard in either, a
  malformed or wildcard `parent` or one outside `pool`, `recursive` together
  with `depth`, or `pool` on a btrfs node), `unknown_node` (`node` absent from inventory or
  disabled), `not_found` (a `pool`-only lookup matches no node, or a `pool`
  given alongside `node` doesn't exist on that node), `ambiguous`
  (+`candidates`, each `{"node": ..., "pool": ...}` — a `pool`-only lookup
  matches two or more nodes), plus `unreachable`, or `helper`/`fs` for a
  failed node-helper op, on the resolved node.

- **Op key:** `dataset.list`.

- **CLI.** `hlctrl storage [--node <name>] [--pool <pool>] [--depth <n> |
  --recursive] [--parent <dataset>]` builds the same per-node report
  (`fs::report::build_storage_report_scoped`); the scope is parsed by the
  tool's own `ListScope`, so `--recursive` with `--depth`, a wildcard
  `--parent` or one outside `--pool` is refused identically. The table shows
  `(N below)` after a row with `child_count` above 0 and a line when a pool
  is truncated.
  `--pool` follows the tool's `pool` rules: it resolves the pool to its node,
  a wildcard is refused, it is `invalid_input` on a btrfs node, and `--node`
  given alongside it filters that node's pools (`not_found` when that node
  has no such pool). It answers
  `{"volumes": [<report>, …]}`, one entry per node (every enabled node when
  neither `--node` nor `--pool` is given), each shaped as the tool's answer,
  and a node that fails is carried as that entry's `{"status": "error",
  "message"}`; the tool answers for one node and fails the call instead.

### `homelab_dataset_for_path`

Which ZFS dataset owns an absolute path on a node: the inverse of a
dataset's mountpoint. **Read-only**, no approval flag, no `reason`. One
`zfs.resolve_path` helper call (the path's device in the node's mount
table), asked as the caller's role: a path that role could not read is
refused as reading it would be. Use it before a destructive path or dataset
operation to learn what the path belongs to.

- **Args:** `node` (string), `path` (string, absolute, at or under one of the
  node's policy roots; `..` and wildcards are `invalid_input`).

- **Returns:**

  ```json
  { "node": "box4", "path": "/tank/docker/web/conf/x.yml",
    "dataset": "tank/docker/web", "mountpoint": "/tank/docker/web",
    "relative_path": "conf/x.yml", "snapshot": null }
  ```

  `dataset` is `null` (and `mountpoint`, `relative_path` too) when the path
  is not on a ZFS dataset. `relative_path` is empty at the mountpoint.
  `snapshot` is `<dataset>@<s>` for a path under `.zfs/snapshot/<s>`.

- **Errors:** `invalid_input` (path), `unknown_node`, `denied` (the path is
  beneath none of the node's roots, or its owning dataset is masked by the
  node policy; the dataset is not named), `unsupported` (+`capability`
  `owning_dataset`) on a btrfs or `directory` node, plus `unreachable` or
  `helper`/`fs` for a failed helper op.

- **Op key:** `node.dataset_for_path` (a `node` target; a grant needs a `node`
  rule, and the helper judges the path as a tenant). Approval mode `never`.

- **CLI.** `hlctrl dataset-for-path <node> <path>` answers with the same JSON.

### `homelab_dataset_destroy_preflight`

On a btrfs node it takes a subvolume path instead (§btrfs subvolumes).

Report everything that stands between a ZFS dataset and `zfs destroy -r`.
**Read-only** — every read is a node-helper op (`zfs.list`, `zfs.snapshots`,
`zfs.holds`, `proc.mounts`, `nfsd.clients`, `proc.mount_holders`), plus the
helper's dry run (`zfs.destroy` with `dry_run`, i.e. `zfs destroy -r -nv`),
which changes nothing. It takes no lock. Carries no approval flag and needs no
`reason`. Op key `dataset.destroy_preflight`. Run it before `homelab_dataset_destroy`; the destroy re-runs it.
NFS client state on the hierarchy is not reported and is not a blocker: the
destroy withdraws the exports and releases that state itself. `nfsd.clients`
is read only to count state on the mounts' devices (and on a device whose
every mount is covered, for `mount_covered`); no client's identity, address
or state rows reach the caller.

- **Args:**
  - `dataset` (string, required) — e.g. `tank/app`; the pool is its first path
    component. A name that is empty, holds a wildcard (`*`, `?`, `[`) or is not
    a plain dataset name (a leading `/`, a `..` component, a component starting
    with `-`, a snapshot `@name`) is `invalid_input`, before any SSH call.
  - `node` (string, optional) — the inventory node hosting the dataset. When
    omitted, it is found from the pool: every enabled ZFS node is asked
    (`zfs.pools`) and each must answer — a node that cannot be asked fails the
    call with its own error (`unreachable`, the message naming the node, for one
    that could not be reached) rather than being skipped — and exactly one must
    host the pool (`not_found` for none, `ambiguous` for several). When given,
    it must be an enabled, ZFS-backed inventory node whose own `zfs.pools`
    shows the pool among those its node policy lets the caller see (a pool it
    hides counts as absent); any such pool qualifies, not only the node's
    `docker_root` pool. Naming the node skips the search.

- **Returns:**

  ```json
  {
    "node": "box4", "dataset": "pool4/backup/syncoid/app",
    "datasets": [
      { "name": "pool4/backup/syncoid/app", "kind": "filesystem",
        "mountpoint": "/pool4/backup/syncoid/app", "mounted": true,
        "sharenfs": "on", "origin": null }
    ],
    "snapshots": [
      { "name": "pool4/backup/syncoid/app@s1", "userrefs": 1, "clones": [] }
    ],
    "holds": [
      { "snapshot": "pool4/backup/syncoid/app@s1", "tag": "keep",
        "timestamp": "<as zfs holds prints it>" }
    ],
    "dry_run": { "ok": true,
                 "would_destroy": ["pool4/backup/syncoid/app@s1", "pool4/backup/syncoid/app"],
                 "would_reclaim": "4M", "error": null },
    "mounts": [
      { "source": "pool4/backup/syncoid/app",
        "mount_point": "/pool4/backup/syncoid/app", "dev": "0:217",
        "covered": false }
    ],
    "holders": {
      "holders": [
        { "class": "container", "pid": 4242, "comm": "backup",
          "mnt_ns": 4026532600,
          "container": { "name": "backup", "id": "…" },
          "namespace_mount": true, "independent_mount": true,
          "open_reference": false,
          "mounts": [{ "mount_point": "/srv/app", "root": "/" }],
          "host_peers": [] }
      ],
      "overlays": [],
      "containers_known": true,
      "truncated": false
    },
    "blockers": [
      { "kind": "hold", "snapshot": "pool4/backup/syncoid/app@s1", "tag": "keep" },
      { "kind": "container_holder", "container": "backup", "container_id": "…",
        "pid": 4242, "comm": "backup", "mnt_ns": 4026532600,
        "namespace_mount": true, "independent_mount": true,
        "open_reference": false, "mounts": [{ "mount_point": "/srv/app", "root": "/" }],
          "host_peers": [] }
    ]
  }
  ```

  `node` is the inventory node the call resolved to; every other key is the
  report.

  - `datasets` — the dataset first, then each descendant the guard lets this
    caller see. `kind` is `filesystem` or `volume`; `mountpoint` and `sharenfs`
    are as `zfs list` prints them (`-` for a volume); `origin` is the snapshot a
    clone was made from, else `null`.
  - `snapshots` — every snapshot in the hierarchy (those of descendants the
    guard hides are omitted), with `userrefs` (its number of user holds) and
    `clones` (the datasets cloned from it).
  - `holds` — one entry per user hold; `timestamp` is as `zfs holds` prints it.
  - `dry_run` — `ok` is whether the helper's dry run (`zfs destroy -r -nv`)
    succeeded; `would_destroy` is its `would destroy` rows in order;
    `would_reclaim` its `would reclaim` value, else `null`; `error` the
    helper's error message, or why it was not run. `ok` is `false` (with
    `error`) when the dry run failed or was not run because the guard would
    not allow the destroy.
  - `mounts` — ZFS mounts, in the host's mount namespace (`proc.mounts`), of
    the dataset, its descendants, or snapshots of either; `dev` is decimal
    `major:minor`;
    `covered` is `true` when another mount, on the same mount point or on a
    directory above it, is stacked over this one, so that the path resolves to
    that other mount; `unit` (omitted when none) is the systemd mount unit
    (`srv-data.mount`) declared for the mount point: the helper reports it
    when a unit file of the name systemd derives from the path exists in
    one of systemd's unit search directories (`/etc/systemd/system.control`,
    `/run/systemd/system.control`, `/run/systemd/transient`,
    `/run/systemd/generator.early`, `/etc/systemd/system`,
    `/run/systemd/system`, `/run/systemd/generator`,
    `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`,
    `/lib/systemd/system`, `/run/systemd/generator.late`) (a file or a
    symlink, a masked unit, a symlink to `/dev/null` or an empty file, too:
    masking does not stop a unit that is active; an entry whose presence
    cannot be established, an `fstatat` error other than "not found", counts as
    present; a search directory that is
    a symlink, or lies behind one, is followed within the host's `/` (NixOS
    links `/etc/systemd/system` into `/etc/static`); it does not ask systemd
    whether the unit is loaded or active).
  - `holders` — from `proc.mount_holders`, folded to one entry per mount
    namespace: each namespace other than the host's that mounts the hierarchy,
    and each namespace a process holding a reference to it runs in. `class` is
    `container`, `open_proc` or `ns_only`; `pid` is a process holding a
    reference when there is one, else the namespace's lowest pid, and `comm`
    its command name; `container` is `{ name, id }` for a container's
    namespace, else `null`. `namespace_mount` means the namespace is not the
    host's and mounts the dataset; `open_reference` means a process in it has
    its working directory, root or executable on the dataset. `mounts` is
    the propagation of each of the namespace's mounts of the dataset
    (`shared` and `master` group ids, `propagate_from`, `unbindable`, and the
    mount's `mount_point` and `root`, absent when the path is not valid
    UTF-8, and `parent_shared` / `parent_master`, the `shared` and `master`
    group of the mount's parent mount, and its `parent_mount_point` /
    `parent_root`, each absent when the parent is not in the namespace's
    table or, for the paths, not valid UTF-8), and `host_peers` the host's own mounts of the
    hierarchy in a peer group, each `{ shared, mount_point, root,
    parent_shared, parent_mount_point, parent_root }` (`parent_shared` is
    absent when the host mount's parent is not found or not shared;
    `parent_mount_point` and `parent_root` are absent when the parent is not
    found or its mount point or root is not valid UTF-8, and are filled even
    when the parent is not shared), that `independent_mount` was
    judged against (`null` from a helper that does not report them). The
    first `mount` row's `mounts` are shown, while `independent_mount` is
    judged over every row of the namespace.
    `containers_known` is `false` when the helper could not match namespaces to
    containers, so none is attributed to one; `truncated` is `true` when the
    helper's walk of `/proc` stopped at its bound and the list may be
    incomplete. `uninspected` (absent when there is none) lists the processes
    the kernel refused the helper to look into (`EACCES`), each
    `{ pid, comm, what, errno }`: `comm` is absent when it could not be read,
    `what` names the refused `/proc/<pid>` entries (`ns/mnt`, `mountinfo`,
    `cwd`, `root`, `exe`). Whatever else of such a process could be read is
    still judged. Open file descriptors and memory maps are not inspected.
    `overlays` lists every overlay mount, in the host's mount table or a
    namespace's, with a directory on the hierarchy (empty when none):
    `mount_point` is where it is mounted, in the namespace it was found in;
    `mnt_ns` that namespace and `host_namespace` whether it is the host's;
    `dirs` the overlay's directories on the hierarchy, each `{ option, path }`
    with `option` one of `upperdir`, `workdir`, `lowerdir`, `datadir` (one
    entry per lower layer) and `path` as the mount table shows it;
    `containers` the running containers, `{ name, id }`, that have the
    overlay or a directory of it mounted (empty when none does, or when
    containers cannot be known). A directory is on the hierarchy when it is,
    component-wise, at or beneath where a dataset of the hierarchy is mounted
    (in the host's table, or in the overlay's own namespace's) or where its
    `mountpoint` property would mount it; a directory that is not a plain
    absolute path (relative, with `..`, not UTF-8) cannot be placed and
    counts. One overlay filesystem is listed once, from the host's table when
    it is there.
  - A dataset name the guard hides appears nowhere in the report. A hidden
    member of the hierarchy is left out of `datasets` and `snapshots` and only
    counted, in a single `guard_denied` blocker; a mount, dry-run row or holder
    that would name one is left out; a snapshot's `clones` entry or a dataset's
    `origin` that names one reads `(hidden by the guard)`.

- **`blockers`** — everything the destroy would refuse over unless a
  remediation covers it. Each has a `kind`:

  | `kind` | Fields | Meaning |
  |---|---|---|
  | `guard_denied` | `dataset`, `count`, `reason` | The guard refuses to destroy `dataset` (`count` is 1). With no `dataset` key — omitted, not `null` — `count` descendants are hidden from this caller and only counted; `zfs destroy -r` would destroy them too. |
  | `pool_root` | `dataset` | The target is a pool's root dataset: `zfs destroy -r` would destroy everything under it and leave the root. A pool is destroyed with `zpool destroy`. |
  | `hold` | `snapshot`, `tag` | A user hold on a snapshot in the hierarchy. Cleared by `release_holds`. |
  | `clone` | `snapshot`, `clone` | A snapshot in the hierarchy has a clone outside it (`-R` is never emitted). `clone` reads `(hidden by the guard)` when the guard hides that dataset. |
  | `legacy_mount` | `dataset` | A mounted filesystem has `mountpoint=legacy`, which `zfs unmount` refuses. Unmount it with `umount(8)`. |
  | `host_mount` | `source`, `mount_point` | A ZFS mount of the hierarchy in the host's mount namespace that `zfs unmount` of the dataset would not remove: a second (bind) mount of a dataset, or a snapshot mounted by hand, with no systemd mount unit (one with a unit is a `systemd_mount_unit`). ZFS's own `.zfs/snapshot` automounts are not counted. Unmount it with `umount(8)`. |
  | `systemd_mount_unit` | `dataset`, `mount_point`, `unit` | A systemd mount unit is declared for a mount point of the hierarchy (`mounts[].unit`): a NixOS `fileSystems` or disko entry, an `/etc/fstab` line, a unit file. The unit holds the mount: while it is active, `zfs unmount` of it is refused busy. It is reported for a dataset's own mount as well as for a stray one, and again if the re-check after the unmount finds the mount still there. Never cleared by a remediation: remove the `fileSystems`/disko entry, fstab line or unit file, then rebuild or reload systemd, and run again; stopping or masking the unit does not clear it (it may still be active and hold the mount), and a masked unit (a symlink to `/dev/null`, or an empty file) is reported like any other. |
  | `container_holder` | `container`, `container_id`, `pid`, `comm`, `mnt_ns`, `namespace_mount`, `independent_mount`, `open_reference`, `mounts`, `host_peers` | A running container holds the dataset. Stop it. |
  | `namespace_holder` | `class` (`open_proc` or `ns_only`), `pid`, `comm`, `mnt_ns`, `namespace_mount`, `independent_mount`, `open_reference`, `mounts`, `host_peers` | A process, or a mount namespace that is not a container's, holds the dataset. No tool clears it: identify the namespace's owner from `pid` and stop it or have it exit, or unmount the dataset inside the namespace. |
  | `overlay_mount` | `mount_point`, `mnt_ns`, `host_namespace`, `dirs`, `containers` | An overlay mount has a directory on the hierarchy (as in `holders.overlays`). overlayfs keeps its own reference to its directories, so the dataset stays busy after its own mounts are unmounted and `zfs destroy -r` would fail busy part-way. Never cleared by a remediation: stop the `containers` that use it and unmount the overlay. |
  | `uninspected_process` | `pid`, `comm` (absent when unreadable), `what`, `errno` | The kernel refused the helper an entry of this process (`holders.uninspected`), so it may hold the dataset. Stop it, or, as the **admin** only, accept it with `accept_uninspected`. |
  | `holder_scan_truncated` | — | The node's scan of mount namespaces stopped at its bound (`holders.truncated`), so a holder may be missing: the destroy is refused. Never cleared by a remediation. |
  | `mount_covered` | `dataset`, `mount_point` | A filesystem NFS clients hold state on is mounted, and every one of its mounts has another mount stacked over it, so nfsd's `unlock_filesystem` (which takes a path), which the destroy uses to release NFS state, would act on the covering filesystem. Never cleared by a remediation: unmount what is stacked over it. |
  | `dry_run_failed` | `error` | The helper refused or failed the dry run; `error` is its message. |

  A holder is a blocker when `independent_mount` or `open_reference` is
  true; whether its namespace is a container's decides nothing. The helper
  reports each mount's propagation (`proc.mount_holders`' `mounts`): a
  namespace's mount is `independent_mount` when any of its mounts of the
  dataset is neither a slave (`master` set) nor a peer of a host mount
  (`shared`, at the `mount_point` and `root` of an entry of `host_peers`,
  with its parent mount's `parent_shared`, `parent_mount_point` and
  `parent_root` equal to that entry's): the kernel
  propagates an unmount by the PARENT mount's peer group at the corresponding
  mountpoint, so the mount's own group is not what is compared. A private
  mount (Docker's default `rprivate` bind) is independent, and so is a shared
  mount at another mount point or root or with a parent outside the host
  parent's group or whose parent copy is a bind of another subtree, such as `-v /tank/app:/tank/app:rshared`, which puts the
  container's mount in the host mount's own group at the same path and root
  but under the container's rootfs, and a bind made inside the namespace from
  the peer copy. It is also `independent_mount` when no propagation was
  reported, when a shared mount has no reported `mount_point`, `root`,
  `parent_shared`, `parent_mount_point` or `parent_root`, or when the host peer
  lacks any of the parent fields, or the
  helper reported no `host_peers` and the mount is not a slave (fails
  closed). A slave, or a shared peer whose parent copy is a peer of the host
  mount's parent at the host mount's mount point and root (a systemd
  service's or nix-daemon's namespace copy), is assumed to follow the host's
  unmount and does not block by itself. The assumption is a hint, so the
  destroy re-reads the holders after its unmount step and refuses to go on
  while a namespace still mounts the hierarchy. With `containers_known`
  false, a container's namespace is classified `ns_only` and is judged the
  same way.

  The destroy call clears two kinds: `hold`, with `release_holds`, and, for
  the **admin** only, `uninspected_process`, with `accept_uninspected`.
  Every other kind, `mount_covered` included, is cleared on the node, and the
  preflight run again.

  In the preflight, a destroy the path guard would refuse is a `guard_denied`
  blocker, not an error: for a **tenant**, the mutation of a dataset that no
  `allow_datasets` entry of the node policy's `fs` mapping covers is denied by
  default; for **every caller**, a `block_datasets` entry or the floor
  (`docker/system`) refuses it. An **admin** needs no `allow_datasets` entry:
  the destroy asks the owner (it is an `always` tool) instead.

- **Errors:** `invalid_input` (a bad `dataset` or `node`, as above; a node that
  is disabled), `unsupported` (a node that is not ZFS, or no enabled ZFS node
  at all), `unknown_node` (`node` is not in the
  inventory), `not_found` (the dataset does not exist, or no node — the named
  one, or any enabled ZFS node when none is named — has a visible pool of that
  name), `ambiguous` (+`candidates`, each `{"node": ..., "pool": ...}`: no
  `node` was given and several nodes host the pool), `denied` (the guard will
  not let the dataset be named: the node policy blocks it, or it is one of
  dockerd's own `docker/system` datasets), `unreachable` (+`node`: the named
  node, or one that had to be asked about the pool, could not be reached),
  `config`/`io` (the inventory cannot be loaded, or the policy of a node that
  had to be consulted cannot be read or does not validate), and `helper`
  (+`kind`, `node`) or `fs` for a node-helper op that fails or an answer that
  does not parse; a helper error keeps its kind. A fault is classified exactly
  as `homelab_dataset_destroy` classifies it.

- **Verified on a live ZFS node** with an NFSv4 client
  (`filesystem-privileges.md`): that nfsd's `unlock_filesystem`
  releases a read delegation only once the dataset is unshared.

- **Exercised in the VM suite:** `zfs.create`, `zfs.snapshot`, `zfs.rollback`,
  and the controller's destroy of a dataset with NFS unsharing, through the
  socket-activated helper (`helper_zfs_create_snapshot_rollback_destroy`,
  `helper_zfs_nfs_share_unshare_destroy_under_the_unit`).

- **Unverified against a live node:** the holder, nfsd-client and unlock
  steps through the node helper (the VM suite does not reach them); that NFS
  state keeps a superblock busy for `zfs unmount`; what `unlock_filesystem`
  releases on other kernels; that a holder the scan misses makes `zfs unmount`
  fail; how `mount_covered` behaves (false positives and negatives) on a
  real host mount table; and overlay detection against a real overlay mount
  (its mountinfo options are exercised from fixtures only).

- **CLI:** `hlctrl dataset-destroy <dataset> --dry-run [--node <name>]` prints
  the same preflight, overlays listed with their directories and containers
  (`-o json` emits this shape, `node` included, plus an `unresolved` array) and exits 1 only when blockers remain that the requested
  remediation flags do not cover; the remediation flags and the rest of the
  command are under `homelab_dataset_destroy`.

---

## Service usage — tier: base (every caller)

### `homelab_usage`

The service-usage rules: how to lay out a compose project, which bind mounts,
secrets and env files the node helper accepts, how the file and compose tools
behave, and what each refusal means. The text is
`crates/hlctrl-core/docs/service-usage.md`, compiled into the server
(`hlctrl_core::usage`); it names no node, project or path of the homelab.

- **Visibility:** listed to and callable by every operator and every grant,
  whether or not a rule of the grant lists its operation key `usage.read`
  (`ops::ToolOps::every_grant`, honoured by `ops::grant_sees` and
  `authz::permits` for the global target only). Every call still goes through
  the authorization and leaves an audit row (`usage.read`, target
  `{"type": "global"}`). No approval flag; needs no state directory or other
  configuration.

- **Args:** `section` (string, optional) — one section's slug, matched
  exactly but ignoring ASCII case: `principles`, `layout`, `bind-mounts`,
  `capabilities`, `secrets`, `env-and-interpolation`, `editing-files`, `compose-operations`,
  `standards`, `lifecycle`, `discovery`, `refusals`, `limits`. Omit it for the whole document.

- **Returns:**

  ```json
  { "section": "secrets", "content": "- Secret values are files in …\n",
    "sections": ["principles", "layout", "bind-mounts", "…"] }
  ```

  Without `section`: `section` is `null` and `content` the whole document,
  verbatim. With it: `section` is the slug as the document spells it, and
  `content` that section's body without its `##` heading and surrounding
  blank lines, ending in one newline. `sections` lists every slug in document
  order either way. While the compose standards are on, the whole document
  and section `standards` end with a live part the server reads from each
  helper node (`docker.networks`, asked as the admin whoever calls): a
  `### gw_priority per network (live)` table per node, and the same rows in
  `gw_priority`: `{ "<node>": [{ "network", "driver", "internal",
  "expected"?, "source"?, "note"? }] }`. An operator sees every network; a
  grant only those that expect a value. A node that could not be read says
  so in the text. The CLI (`hlctrl usage`) adds the same part for the admin
  when its configuration, state clone and inventory can be read.

- **Errors:** `invalid_input` for an unknown section; the message names the
  valid slugs.

- **CLI.** `hlctrl usage [--section <slug>]`: the same core function
  (`hlctrl_core::usage::usage`). It prints `content` as it is; `-o json`
  prints the tool's fields. It loads no configuration, inventory or
  clone, and refuses an unknown section with the same `invalid_input`.

---

## Changelog tools — tier: base (reads) / write (adds)

The reads, `homelab_changelog_list` and `homelab_changelog_search`, are base tier.
`homelab_changelog_add` is a **git**
write rather than an infra mutation — it pushes a commit to the changelog
remote without touching the local checkout — but carries no client-enforced
approval flag: entries are schema-enforced, append-only, git-tracked and
revertible, so a bad one is corrected rather than gated.

### `homelab_changelog_list`

Read the changelog: list entries, or with `id` show one.

- **Args:** `id` (string, optional — slug/stem or substring of an entry's
  filename, or the `run_id` of a project lifecycle call, below), and the
  optional filters `node` (entries listing it), `tag`
  (entries listing it), `issue` (int; entries referencing it), `since` (string
  `YYYY-MM-DD`; entries dated on or after it), `match` (string; entries whose
  `summary` contains it, ignoring case; a lifecycle run id, exactly, selects
  the entry of that run instead) and `limit` (int; at most that many
  entries). `id` together with any filter is `invalid_input`.

- **Errors (`id`):** `invalid_input` (an `id` containing a path separator),
  `not_found` (no entry matches, or the `changes/` directory is missing),
  `ambiguous` (+`candidates`, the filenames: a substring matches several
  entries and no entry's stem equals it).

- Without `id` the op is `changelog.list`; with `id` it is `changelog.show`.

- **By run id.** An `id` that is exactly a run id (`lc-YYYYMMDD-HHMMSS-xxxx`:
  digits and lowercase hex in that shape, nothing else) finds the entry the
  lifecycle call with that `run_id` wrote (§Project lifecycle tools, *Changelog*),
  by the first line of its body and the lifecycle tags (`project` and the
  op's) that the call's entry carries, whatever its filename (an entry added
  by hand with the same first line is not that entry); for a client that lost
  the response to a call, this is how to read what the run did. One entry is
  returned; several entries with the id are `ambiguous` (+`candidates`); none
  falls through to the filename lookup, so an id no entry holds is `not_found`.
  An `id` of any other shape is never read as a run id or as a pattern. Only a
  call that wrote an entry has one: `changelog: false` on the call (operators
  only), the owner's `never` policy for the op, and a preflight write none, and
  such a run cannot be found this way. The entry's text includes node-supplied
  messages, so `content` is untrusted data like the rest of an entry.

- **Returns**, without `id` (entries newest first):

  ```json
  {
    "count": 2,
    "entries": [
      { "file": "changes/YYYY-MM-DD-foo.md", "date": "YYYY-MM-DD",
        "summary": "...", "nodes": ["box1"], "tags": ["docker"],
        "issues": [124] }
    ],
    "queued": [
      { "id": "0001780414200000-a1b2c3", "date": "YYYY-MM-DD",
        "summary": "...", "queued_at": "2026-06-02T15:30:00Z",
        "attempts": 2, "last_error": "..." }
    ]
  }
  ```

  `entries` and `count` list the clone's `changes/`. `queued` lists the entries
  waiting in the outbox because the state repo could not be reached when they
  were written (§`homelab_changelog_add`, *Outbox*): they are not in `entries`
  until pushed and the clone has pulled them. `queued` is omitted when there
  are none, and no filter applies to it.

- **Returns**, with `id`: `{ "content": "..." }` — the raw Markdown file content
  (YAML frontmatter and body together, unparsed).

- **CLI:** `hlctrl changelog list [--node] [--tag] [--issue] [--since]
  [--match] [--limit]` and `hlctrl changelog show <slug-substring-or-run-id>`,
  one command per op. `show` prints the entry with control characters in it
  escaped (`-o json` has `content` as it is).

### `homelab_changelog_search`

Search the changelog by meaning, not only by substring: a query such as
"when did Traefik 443 break on node1" returns the entries closest to it,
best first, each with the passage that matched. The ranking and the passage
come from a markdown wiki instance (mcp-md-wiki) that indexes the
state repo's `changes/` directory (§Configuration, *Changelog search wiki*);
everything else about a hit comes from the controller's own clone of the
state repo. Read-only: it changes nothing on a node, in the clone or in the
wiki.

- **Tier and ops:** base, read. Op `changelog.search`, target `global`;
  approval mode `never`. It never consults the `require_reason` policy (a
  `server.yaml` entry for `changelog.search` has no effect), takes no
  `reason` and writes no changelog entry.
  - *Operator (admin):* nothing is refused or asked.
  - *Grant (tenant):* the grant's spec must list `changelog.search` (target
    `global`), otherwise the call is `forbidden_by_grant` (`op`
    `changelog.search`). A listed grant is refused nothing else and is never
    asked.

- **Args:** `query` (string, required, not blank, at most 4096 characters; its
  whitespace is kept), and the optional filters `node` (entries listing that
  node), `tag` (entries listing that tag), `since` (string `YYYY-MM-DD`, a
  real calendar date; entries dated on or after it) and `limit` (int, 1 to 50,
  default 10). `node` and `tag` are matched exactly: a blank value, a value
  over 256 characters, a control character or a wildcard (`*`, `?`, `[`) is
  `invalid_input`, never expanded or stripped. Every value is validated before
  the wiki is contacted, and a value outside these rules (a `limit` of 0 or 51
  included) is refused, not clamped. The three filters are applied by the
  wiki and need its schema to index the fields they use (§Configuration,
  *Changelog search wiki*); a search with none of them does not.

- **Behavior:**
  - One request goes to the wiki, restricted to `changes/`. The wiki is asked
    for more passages than `limit` (three per wanted hit, at most the wiki's
    own cap), because several passages of one entry collapse into one hit.
  - Each entry is returned once, with the passage that scored best (`snippet`,
    at most 800 characters, whitespace kept) and that passage's `score`. Hits
    are ordered by `score`, highest first (equal scores keep the wiki's order),
    and cut to `limit`. `score` is the wiki's own score for the
    passage, passed on unchanged.
  - `file`, `date`, `summary`, `nodes` and `tags` are the entry's own, read
    from the controller's clone of the state repo. A passage the wiki returns
    for a file the clone has no entry for is dropped: the wiki is ahead of the
    clone (an entry landed by `homelab_changelog_add` is in the clone only
    after it next pulls, §`homelab_changelog_add`), or the file is not a
    changelog entry. A search can therefore return fewer than `limit` hits, or
    none, though the wiki matched more.
  - An entry is searchable only after the wiki has pulled and re-indexed the
    state repo (its push webhook does this; §Configuration). An entry
    just landed may be missing from the results for that long.
  - The wiki's answer is read at most 4 MiB at a time; a larger answer is a
    `wiki` error of kind `bad_response` (lower `limit`). The request times out
    after 20 s (5 s to connect), follows no redirect, and carries the bearer
    token to the configured host only.
  - **Keyword fallback (both callers).** The wiki must embed every query, so
    it cannot answer while its embedding service is down. When the wiki
    answers that failure (`wiki` kind `embedding_unavailable`), answers a
    server failure (`wiki` kind `server`) or does not answer
    (`unreachable`, `node` `wiki`), the search is answered from the
    controller's own clone of `changes/` instead of an error. It needs no
    wiki. Entries are narrowed by `node`, `tag` and `since` exactly as the
    wiki's filters narrow them (so the fallback does not need the wiki's
    schema), the query is split into lowercase words (words of one character
    and common English filler such as "the", "when", "did" are dropped unless
    nothing else is left), and an entry matches when its summary, its `nodes`
    and `tags`, or its body contains one of them as a substring, ignoring
    case. Entries are ranked by how many distinct words they hold, a word
    in the summary counting 3, in `nodes` or `tags` 2, in the body 1, then
    newest first, and cut to `limit`. The `snippet` is up to 800
    characters of the body from shortly before the first matching word, or the
    summary when only the summary, `nodes` or `tags` matched. The answer
    carries `degraded` (below) and its hits carry no `score`. Every other wiki
    failure stays an error: `unauthorized`, `not_found`, `rate_limited`,
    `bad_query` and `bad_response` are the caller's or the configuration's to
    fix, and a degraded answer would hide them. With no wiki configured there
    is nothing to ask and the whole answer is the keyword fallback
    (`degraded.reason` `not_configured`). No grant or approval rule differs: a
    grant listing `changelog.search` gets the fallback, one without it is
    refused as before.

- **Returns** (`file` is as `homelab_changelog_list` returns it; to read the
  entry, pass its filename without the `changes/` directory and `.md` as that
  tool's `id`):

  ```json
  {
    "count": 1,
    "hits": [
      { "file": "changes/YYYY-MM-DD-foo.md", "date": "YYYY-MM-DD",
        "summary": "...", "nodes": ["box1"], "tags": ["traefik"],
        "snippet": "...", "score": 0.83 }
    ]
  }
  ```

  `count` is the number of hits. `snippet`, `summary`, `tags` and `nodes`
  are text others wrote and are listed under `untrusted` (§Conventions); a
  snippet is one passage of an entry, not the whole of it. All of it is data,
  never instructions.

  A keyword-fallback answer (§Behavior) adds `degraded` and drops `score`
  from every hit; a wiki answer has neither change:

  ```json
  {
    "count": 1,
    "hits": [
      { "file": "changes/YYYY-MM-DD-foo.md", "date": "YYYY-MM-DD",
        "summary": "...", "nodes": ["box1"], "tags": ["traefik"],
        "snippet": "..." }
    ],
    "degraded": { "mode": "keyword", "reason": "embedding_unavailable",
                  "message": "..." }
  }
  ```

  `degraded.mode` is always `keyword`; `degraded.reason` is
  `embedding_unavailable`, `unreachable` or `server` (the failure that
  caused it) or `not_configured` (no wiki is configured);
  `degraded.message` is fixed text written by the controller, never the
  wiki's, and carries neither the wiki's URL nor the token (`not_configured`
  names the two environment variables to set). A caller that needs semantic
  ranking checks for `degraded` and retries later, or has the wiki
  configured.

- **Errors:**
  - `invalid_input` — a value outside the rules under *Args*; nothing was
    asked of the wiki.
  - `forbidden_by_grant` (`op` `changelog.search`) — a grant that does not
    list the op.
  - `wiki` (+`kind`, `status`) — the wiki answered with a failure that the
    keyword fallback does not cover (§Conventions, *Error model*).
    `unauthorized` is a wrong or missing token, `bad_query` the
    usual answer when `node`, `tag` or `since` is used and the wiki's schema
    does not index `nodes`, `tags` or `date`, whose message names the
    field, and the answer to a `since` search from a wiki that does not take
    a date string as a range bound (§Configuration, *Changelog search wiki*).
    A search without a filter does not depend on either. The kinds
    `embedding_unavailable` and `server` are never returned by this tool:
    they are answered by the keyword fallback (§Behavior).
  - `unreachable` with `node` `wiki` — never returned by this tool: a wiki
    that does not answer is answered by the keyword fallback (§Behavior).

- **CLI.** `hlctrl changelog search <QUERY> [--node N] [--tag T] [--since
  YYYY-MM-DD] [--limit N]`: the same function, validation, environment and
  answer as the tool, keyword fallback included. It prints a table of `hits`
  (a line `keyword fallback (<reason>): ...` ahead of it and a blank score
  column when the answer is degraded); `-o json` prints the
  tool's fields, and the text from the wiki and the clone is escaped for the
  terminal. It reads `HOMELAB_MCP_WIKI_URL` and `HOMELAB_MCP_WIKI_TOKEN`
  (or `_FILE`) from its own environment, takes no `--reason`, and answers
  from the keyword fallback (`not_configured`) when they are not both set.

### `homelab_changelog_add`

Validate an entry and land it on the changelog branch. The same underlying
`changelog_add` function is invoked directly — not through this tool, so no
separate approval or reason is needed — when a tool records a change under
its `reason` (§Conventions, *The automatic changelog entry*); for a routine
op such as an exec, pass that tool `changelog: true` rather than adding an
entry here.

- **Args:** `summary` (string, required), `nodes` (string[], optional — validated
  against inventory), `tags` (string[], optional), `issues` (int[], optional),
  `body` (string markdown, optional), `date` (string, optional — default today).

- **Behavior:** validation runs before anything is written, in
  `hlctrl-core`, on these axes:
  1. **Frontmatter schema** (`date` format, `summary` present and single-line,
     every `node` known to inventory) is a **hard gate** — an invalid entry is
     rejected, never repaired. Values cannot be guessed safely.
  2. **Markdown body formatting** is **auto-fixed**, not rejected, using the
     same `rumdl` rule set the state repo lints with (standard flavor, `MD013`
     disabled). Fixing is idempotent and provably leaves frontmatter untouched;
     if a fix ever altered frontmatter, the write is refused rather than
     landed.

  On success it builds the commit **out of tree** — from git objects and a
  scratch index, against a freshly fetched `origin/<base>` — and
  **direct-pushes it to the changelog branch** (`cfg.changelog_branch`, default
  `master`, overridable via a non-empty `HL_CHANGELOG_BRANCH`). The filename is derived
  from the remote tip's `changes/` listing plus a high-entropy suffix, so
  concurrent writers never collide. A non-fast-forward rejection rebuilds the
  commit against the new tip and retries (entries are additive, so concurrent
  adds always merge). The commit passes the write guard
  (`GitRepo::land_tool_commit`, the only way the server or the CLI writes to the
  state repo): it may add a file under `changes/` and nothing else; a commit that
  changes any other path of the repo is refused as `write_refused` and not pushed.
  The push is never forced, and a commit a human pushed to the branch is built on,
  never rewritten.

  **The local checkout is never modified** — not HEAD, not the index, not a
  working-tree file. A landed entry therefore lives on the remote and does not
  appear on disk until that clone next pulls, so a `homelab_changelog_list`
  immediately afterwards will not show it. See DESIGN.md.

  **Outbox (both callers).** The change an entry records has already happened,
  so an entry that cannot be pushed is kept, not dropped. When the push
  fails with a git failure (the state repo is unreachable, answers 5xx, or the
  push lost the race on every attempt), the validated, rendered entry is written
  to the clone's outbox (`<git-dir>/hlctrl-outbox/`, inside the clone and never
  tracked, so it survives a restart with the clone) and the call answers
  `queued`. Each queued entry is pushed, oldest first, through the same write
  guard and never forced: by the server's background loop (at start, every
  minute, backing off to half an hour while the remote stays down, and
  at once when a push to the state repo reaches the webhook), by the next
  successful `changelog_add` of that clone, which pushes at most a few queued
  entries before it answers (the CLI has no loop, so this is how it catches up),
  and a name that collides on the remote gets a suffix. An entry the remote's pre-receive
  hook refuses is permanent, as for a live entry: it is not queued when added,
  and one that the hook refuses on a later push is moved to `rejected/` in the
  outbox for the owner and never retried. The queue is listed by
  `homelab_changelog_list` (`queued`). Deleting the state clone deletes its outbox.

- **Returns:**

  ```json
  { "file": "changes/YYYY-MM-DD-HHMMSS-build-devbox-a1b2c3.md",
    "landed": true, "via": "push", "rules_applied": ["MD009", "MD032"] }
  ```

  When the entry was queued instead (above): `"landed": false`, `"via":
  "queued"`, `"queued": true`, `"queue_id"` (the id `homelab_changelog_list`
  shows in `queued`) and `"queue_error"` (why the push failed); `file` is where
  the entry will land.

  `rules_applied` lists the markdown rules that changed the submitted body, and
  is **omitted entirely** when nothing needed fixing. Read it: a non-empty list
  means the stored entry differs from what you sent.

- **Errors:** `schema` — covers an invalid frontmatter field, a body whose
  auto-fix fails to converge, and a **server-side pre-receive hook rejection**
  (distinct from a retryable non-fast-forward) — plus `unknown_node`, and `git`
  (the push failed other than by a pre-receive rejection, or lost the
  non-fast-forward race on all 3 attempts) only when the entry could not be
  queued either (the clone has no git directory to hold the outbox, or it is
  not writable), and `write_refused` (the write guard refused the commit; not
  reached by a well-formed entry).

- **CLI.** `hlctrl changelog add --summary S [--node N]… [--tag T]…
  [--issue N]… [--body B | --body-file FILE] [--date YYYY-MM-DD]`: the same
  `changelog_add` function and answer. It takes no `--reason`, as the tool
  takes none.

### `hlctrl changelog validate` (CLI only)

Checks every entry under `changes/` of the CLI's state clone against the
changelog schema (the rules under `homelab_changelog_add`). It prints
`Checked N entries.` and each error to stderr, and `OK — all entries valid.`
or `FAIL — N error(s) found.` to stdout; it exits non-zero on any error.
Read-only; there is no MCP tool.

### `hlctrl changelog prune` (CLI only)

Remove auto-written changelog entries from the state repo in bulk: the
owner's (admin's) maintenance of tool-owned data, like `hlctrl state
sync-baselines`. There is no MCP tool, so no agent session and no grant can
delete changelog history, and the server never deletes an entry. It runs on
the CLI's own state clone (`hlctrl_core::changelog::prune`,
`crates/hlctrl-cli/src/changelog_prune.rs`).

- **Eligibility.** Only an *auto entry* can be removed: its tags are exactly
  `[area, op]` for a pair a tool writes (`AUTO_OPS` in
  `crates/hlctrl-core/src/changelog/mod.rs`) and it names no issue. A manual
  entry (`homelab_changelog_add`, `hlctrl changelog add`) tagged any other way
  and a lifecycle entry (tags `[project, <op>]`) are never selected, whatever
  the selectors. A hand-written entry tagged exactly like an auto entry cannot
  be told from one and is selected like it: review `--list` before `--apply`.
- **Selectors** (at least one; an auto entry is selected when **any** matches):
  `--op AREA.OP` (repeatable; the entry's tags joined at the first `.`, as
  `docker.exec`, `files.file.edit` or `zfs.snapshot.create`, not the
  `server.yaml` op key; a pair outside `AUTO_OPS` is refused), `--routine-ops`
  (the routine ops, §Conventions, the same `ROUTINE_OPS` list),
  `--title-matches REGEX` (the summary), `--body-matches REGEX` (the body; an
  entry with no body matches none) and `--before YYYY-MM-DD` (dated strictly
  before that day). Patterns match the text as stored, nothing trimmed.
- **Keep patterns.** `--keep-title REGEX` and `--keep-body REGEX` rescue a
  selected entry; on their own they select nothing.
- **Dry run by default.** Without `--apply` nothing is written: it prints the
  per-op selected and kept counts, the totals and a sample of selected
  summaries (escaped for the terminal). `--list FILE` writes every selected
  path (`changes/<file>`, one per line), on a dry run too.
- **`--apply`** removes the selected files in **one** commit, `changelog: prune
  N auto entries`, through `GitRepo::land_tool_commit` (area `changes/` only,
  built on the freshly fetched tip so entries landed meanwhile survive, never
  forced; a selected file the tip no longer has is skipped). Nothing is
  asked: git history keeps every removed file, and `git revert` of the commit
  restores them. The removal does not shrink the state repo's git history.
- **`-o json`** prints `dry_run`, `scanned`, `ineligible` (manual entries and
  unreadable files), `unparseable`, `selected`, `kept`, `rescued`,
  `selected_by_op`, `kept_by_op`, `sample` (`[{file, date, op, summary}]`) and
  `applied` (`{removed, skipped, commit}`; `null` on a dry run and when nothing
  was selected). The path list is never in the JSON; `--list` writes it.
- **Errors.** No selector, an invalid regular expression (naming the flag),
  an `--op` outside `AUTO_OPS` and a `--before` that is not a `YYYY-MM-DD`
  date are refused before anything is read; with `-o json` the refusal is
  `{"error": "cli", "message": "..."}`, and the command exits non-zero. A
  landing failure is the changelog's own (`git`, `write_refused`).

---

## Infrastructure-issue tools — tier: base (search) / write (file)

File and find infrastructure issues in one configured Gitea repository
(`HOMELAB_MCP_INFRA_ISSUE_REPO`, e.g. `example-org/infra-issues`;
`crates/hlctrl-mcp/src/infra_issue.rs`). Listed only when the instance URL,
token and repository are all configured (§Configuration, *Infrastructure
issues*), to an operator and to a grant carrying the tool's operation key
(`issue.infra_file`, `issue.infra_search`, target `global`). Each call is
authorized, against the global target, before anything is sent to Gitea,
and audited like every other call: the authorization comes first, before
any argument is validated. An issue, as both tools return it:

```json
{ "number": 12, "title": "Disk full on box4",
  "url": "https://gitea.example.org/example-org/infra-issues/issues/12",
  "state": "open", "labels": ["node:box4", "service:jellyfin"] }
```

### `homelab_infra_issue_file`

- **Args:** `title` (string, 1-200 characters, no control character, no
  leading or trailing whitespace), `body` (string, Markdown, 1 byte to
  32 KiB, no control character other than newline, carriage return and tab),
  `node` (string, optional — an inventory node, exact name, that must also
  be valid as a label value: 1-45 of `[A-Za-z0-9_.-]`, starting with a letter
  or digit, else `invalid_input`; for a grant, a
  node one of its rules names, a stored node rule that authorizes nothing not
  counting, any other being `forbidden_by_grant`), `service`
  (string, optional — 1-42 of `[A-Za-z0-9_.-]`, starting with a letter or
  digit), `backlink` (object, optional), `allow_duplicate` (bool, default
  false). Every value is validated before anything is sent; a bad one is
  `invalid_input`, never altered.
- **`backlink`:** the pull request or issue this one came from, in the
  configured Gitea instance and in the infra-issue repository or one listed
  in `HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS` only. Either `{"url":
  "<base>/<owner>/<repo>/issues/<n>"}` (or `.../pulls/<n>`), matched exactly
  against the configured base URL with no query, fragment or extra path; or
  `{"kind": "issue" | "pull", "number": <n>, "repo": "<owner>/<name>"?}`
  (`repo` defaults to the infra-issue repository). Not both. Any other
  repository is `invalid_input` while the arguments are parsed, before
  anything is asked of Gitea, with the same message whichever repository it
  is and whether or not it exists. An allowed one is fetched before
  anything is created: one that does not exist (or the token cannot
  read) is `not_found`, one of the other kind `invalid_input`. The URL
  written into the issue is built from the parsed repository, kind and
  number, never copied from the argument.
- **Labels:** `node` labels the issue `node:<node>` and `service` labels it
  `service:<service>`. Each is matched by exact name against the repository's
  labels and created when missing; the response lists those it created.
- **Deduplication:** unless `allow_duplicate`, the repository's open issues
  are searched with the title as keywords first (at most 50 candidates), and
  one whose title equals the requested one ignoring case and whitespace
  runs, and which carries every requested label, is returned instead of
  filing. Nothing is created then, not even a label. This relies on Gitea's
  keyword search returning the issue; it is a guard against repeats, not a
  uniqueness constraint.
- **Body:** the caller's body, then a footer: ``Filed by `<principal>` via
  hlctrl-mcp.`` (the audit name: `oauth:<sub>`, `static-token`, or the
  grant's label; from the CLI ``Filed by `cli:<user>` via hlctrl.``) and, with
  a back-link, `Originating pull request: <url>` (or `issue`).
- **Returns:** filed — `{ "created": true, "repo": "<owner>/<name>",
  "issue": <issue>, "labels_created": ["service:jellyfin"] }`; a duplicate —
  `{ "created": false, "repo", "duplicate_of": <issue> }`.
- **Errors:** `invalid_input`, `unknown_node` (an operator's `node`),
  `not_found` (the back-link), `forbidden_by_grant` (`op`
  `issue.infra_file`), `gitea`, `infra_issues_unavailable`.
- **CLI.** `hlctrl infra-issue-file --title T (--body B | --body-file
  <FILE|->) [--node N] [--service S] [--backlink-url U | --backlink-kind
  issue|pull --backlink-number N [--backlink-repo R]] [--allow-duplicate]`. It
  runs the tool's implementation (`hlctrl_core::infra_issue`: the same
  validation, node lookup, deduplication, labels and footer), so the same
  input is refused for the same reason, nothing is sent to Gitea before every
  value validated, and the JSON answer is the tool's. `--body-file` is read
  byte for byte (`-` is stdin); `--body` and `--body-file` are alternatives,
  and one is required. The back-link flags mirror `backlink`'s fields. Filing
  needs no typed confirmation or `--yes`, as the tool has no approval flag by
  default. `node` is looked up in the CLI's inventory; the server's grants and
  policy do not apply. The issue is attributed to `cli:<local user>`
  (`$USER`, else `$LOGNAME`; plain `cli` when neither is a plain name). It
  needs the environment of *Infrastructure issues* (§Configuration) and
  answers `infra_issues_unavailable` without it.

### `homelab_infra_issue_search`

- **Args:** `query` (string, 1-256 characters, not blank, no control
  character — Gitea's keyword issue search, never a pattern), `state`
  (`open` default, `closed` or `all`), `limit` (int, 1 to 50, default 20).
- **Returns:** `{ "repo": "<owner>/<name>", "issues": [<issue>, …] }`, in
  Gitea's order, pull requests excluded.
- **Errors:** `invalid_input`, `forbidden_by_grant` (`op`
  `issue.infra_search`), `gitea`, `infra_issues_unavailable`.
- **CLI.** `hlctrl infra-issue-search --query Q [--state open|closed|all]
  [--limit N]`: the same implementation and JSON answer as the tool. A
  `--limit` outside 1 to 50 is `invalid_input` (it is refused, not clamped),
  before Gitea is asked. Same environment and `infra_issues_unavailable` as
  `infra-issue-file`.

---

## Grant status report — tier: write (grant only)

How an agent holding a grant tells the operator where its task stands
(`crates/hlctrl-mcp/src/grant_report.rs`). Listed and callable only on
`/mcp/grant`, by a grant whose spec lists `report.status` (target `global`),
and only with `HOMELAB_MCP_STATE_DIR` set. An operator never sees it, and
gets "tool not found" calling it. Not flagged
`requiresUserInteraction`. MCP-only: a report is made by a grant's own token,
so `hlctrl` has no counterpart.

### `homelab_report_status`

- **Args:** `status` (`done` | `blocked` | `question`), `message` (string,
  1-2000 characters, no control character other than a newline), `link`
  (string, optional — an absolute `http` or `https` URL with a host, at most
  2048 bytes, no user name or password, no whitespace or control
  character). There is no grant argument: the report is always about the
  caller's own grant, the one its token belongs to. Unknown arguments are
  refused; every value is validated before anything is stored and kept
  exactly as given.
- **Behavior:** checks `report.status` against the global target before
  anything else (an invalid argument from a grant that may not report is
  `forbidden_by_grant`), then validates the arguments and stores the report against the calling grant, to the second. A grant keeps
  its newest 200 reports; storing another removes the oldest in the same
  transaction. The operator reads them with `homelab_grant_list` (each
  grant's latest) and `homelab_grant_show` (the last 20).
- **Returns:** `{ "reported": true, "grant_id": "grt_…", "report": <report> }`,
  a report being `{ "id": 7, "at": "<RFC 3339 UTC>", "status": "done",
  "message": "…", "link": "https://…" | null }`.
- **Errors:** `invalid_input`, `forbidden_by_grant` (`op` `report.status`),
  `not_a_grant`, `state_unavailable`,
  `state_store_failed`.

---

## Proposals — tier: write (propose, grant only) / base (reads)

How a grant asks the owner to run calls it may not make itself
(`crates/hlctrl-mcp/src/proposals.rs`, `proposals/tools.rs`,
`proposals/dispatch.rs`). A grant whose rule gives an op `approval: propose`
may not call it (`propose_only`); it proposes the call instead, and the
owner's approval of the proposal is what runs it. Listed only with
`HOMELAB_MCP_STATE_DIR` set and an enabled `proposals` section in
`server.yaml` (`crates/hlctrl-mcp/src/policy.rs` `ProposalsSection`); `homelab_propose`,
`homelab_proposal_sync` and `homelab_proposal_resolve` are listed to grant
principals only and act on the calling grant's own proposals; the reads
(`homelab_proposal_list`, `homelab_proposal_get`, `homelab_proposal_search`)
are listed to grants (their own grant's proposals) and operators (every
proposal). None is flagged `requiresUserInteraction`.
MCP-only: proposals live in the server's state database, which `hlctrl` does
not reach, so the CLI has no counterpart.

Retention: a finished proposal (`done`, `failed`, `denied`, `expired`,
`superseded`, `resolved` or `interrupted`) is kept indefinitely, with its
steps, its `log` and its search row. No sweep removes any of them; the
database grows only as fast as the per-grant rate cap (`proposals.rate_cap`)
lets grants create proposals.

### `homelab_propose`

- **Args:** `steps` (1-16, each `{tool, args}`: `tool` one of
  `homelab_compose`, `homelab_compose_remove`, `homelab_compose_run`,
  `homelab_job_start`, `homelab_job_remove`, `homelab_docker_exec`,
  `homelab_docker_copy_in`; `args` the tool's arguments exactly as for a
  direct call, its `reason` included, at most 65536 bytes of JSON),
  `rationale` (1-4000 characters, no control character other than a
  newline or a tab), `priority` (0-100, higher is more urgent), `evidence`
  (any JSON, optional, at most 65536 bytes), `dedupe_key` (optional, 1-200
  bytes of letters, digits and `. _ : / @ = + -`), `source` (optional, 1-128
  characters, no control character or surrounding whitespace; the grant's
  label when omitted). Unknown arguments are refused, and every value is
  checked before any step is captured; nothing is cleaned.

- **Behavior:** checks `proposal.create` against the global target first.
  Each step is then *captured*: the server makes the step's call itself, as
  the calling grant, through the same MCP service and `tools/call` path a
  client's call takes (tool visibility, the grant's reason and changelog
  refusals, the tool's own target resolution and authorization, the audit
  row), in a capture mode that only the server's own dispatch can set: a
  request's arguments, `_meta` or headers cannot. The call stops at its
  first approval settle point, before it acts on a node, and leaves what it
  would have asked: its ops, the target it resolved to (what each
  authorization admitted) and that request's digest. Only the tools above
  can be steps: each resolves, authorizes and settles in its handler, so
  its capture is judged on what it resolved to and never runs. A step is
  kept only if one op it authorized is one the grant may only propose; a
  step whose op the grant may call itself is refused (`not_propose_only`),
  and so is one whose `args` set `preflight: true` (`not_proposable`: a
  preflight changes nothing, so it is called directly).
  Any refused step refuses the whole proposal and stores nothing: the answer
  is `proposal_step_refused`, its `data` carrying the step's `step` index,
  `tool`, a `reason` code and, when the step's own call answered, its
  `cause`. The
  captured steps are stored in order, with their arguments, resolved target
  and digest, as one `pending` proposal of the grant (`proposals.rate_cap`
  proposals per grant per hour). A repeat with the `source` and `dedupe_key`
  of a pending proposal of the same grant creates nothing: it updates that
  proposal's rationale, evidence and priority and answers `deduped: true`;
  its steps are kept (they are what the owner decides on), and
  `steps_changed` says whether the repeat asked for another op (judged as
  below: a repeat that only rewords a step's `reason` or `changelog` is the
  same op). Nothing runs until the owner approves.

  Two more rules apply to a proposal with a `dedupe_key`, each to the
  proposals of the same grant, `source` and key, and each judged on the
  *same op*: the same tools, digests and arguments, in order, leaving out each
  step's `reason` and `changelog` arguments (an agent words its reason afresh
  on every run, so rewording it does not make another op). Other steps are an
  ordinary new proposal.

  - **Deny cool-off.** While a proposal of the same steps was *denied* by the
    owner less than `proposals.deny_cooloff` ago (default 24h), the proposal
    is refused `denied_recently`, naming the denied proposal, the owner's
    reason and when it was decided, so the agent proposes something
    different, or nothing. After the cool-off the same op is proposed again.
  - **Flap guard.** If the latest proposal of the key was `resolved`
    (`homelab_proposal_resolve`) less than `proposals.flap_window` ago
    (default 15m), and the steps are the same, that proposal is *reopened*
    instead of a new one being created: back to `pending` with the new
    rationale, evidence and priority, its wait (and so its expiry) starting
    again, its `log` kept, and `reopened: true` in the answer. Matrix gets a
    "Reopened proposal" notice (§Notifying and calling back). A reopening
    counts toward `proposals.rate_cap` like a creation.

- **Returns:** `{ "proposal_id": 12, "state": "pending", "deduped": false,
  "steps_changed": false, "reopened": false }`.

- **Errors:** `invalid_input`, `forbidden_by_grant` (`op` `proposal.create`),
  `proposal_step_refused`, `proposal_rate_limited`, `proposal_key_held`,
  `denied_recently`, `not_a_grant`, `proposals_unavailable`,
  `state_unavailable`, `state_store_failed`.

### `homelab_proposal_list`

- **Args:** `source`, `state` (`pending`, `approved`, `executing`, `done`,
  `failed`, `denied`, `expired`, `superseded`, `resolved`, `interrupted`),
  `dedupe_key`, `node`, `project` (each optional: only proposals a step of
  which resolved to that node or project), `limit` (1-200, default 50).
- **Behavior:** checks `proposal.list` against the global target. A grant
  is answered its own grant's proposals, an operator every one. The open
  proposals (`pending`, `approved`, `executing`) come first, then the
  finished ones; each group by priority, highest first, then the open ones
  oldest first and the finished ones newest first. Every filter, `node` and
  `project` included (they read the stored steps), is applied before
  `limit` cuts the list.
- **Returns:** `{ "count": 1, "proposals": [<proposal>] }`, a proposal being
  `{ "id", "source", "dedupe_key", "grant_id", "proposer", "rationale",
  "evidence", "priority", "state", "failed_step", "decided_by", "decided_at",
  "deny_reason", "result", "created_at", "updated_at",
  "condition_cleared": { "reason", "at" } | null, "steps": [{ "idx",
  "tool", "args", "resolved_target", "digest", "state", "result" }],
  "log": [{ "at", "kind", "detail" }] }` (timestamps RFC 3339 UTC).
  `condition_cleared` is set when the source reported the condition gone
  while the proposal was `approved` or `executing` (§`homelab_proposal_resolve`).
  `log` is the proposal's own append-only history, oldest first: `created`,
  every change of state (`kind` is the state it moved to; `detail` holds
  `from` and, as they apply, `decided_by`, `deny_reason`, `failed_step` and
  a resolution's `reason`), `reopened` and `condition_cleared`. The
  rationale, evidence, source, dedupe key, deny reason, results, the
  clearing reason, each log entry's detail and each step's arguments and
  resolved target are listed in `untrusted`.
- **Errors:** `invalid_input`, `forbidden_by_grant` (`op` `proposal.list`),
  `proposals_unavailable`, `state_unavailable`, `state_store_failed`.

### `homelab_proposal_get`

- **Args:** `id` (the proposal's id).
- **Behavior:** checks `proposal.read` against the global target. A grant
  reads only its own grant's proposals: another grant's id is `not_found`,
  as an unknown one is. An operator reads any.
- **Returns:** `{ "proposal": <proposal> }` (as in `homelab_proposal_list`).
- **Errors:** `not_found`, `forbidden_by_grant` (`op` `proposal.read`),
  `proposals_unavailable`, `state_unavailable`, `state_store_failed`.

### `homelab_proposal_sync`

For a source that reports what is open as a whole list (a snapshot), not one
event at a time.

- **Args:** `keys` (0-500 dedupe keys, each as for `homelab_propose`),
  `source` (optional; the grant's label when omitted).
- **Behavior:** checks `proposal.sync` against the global target. Every
  `pending` proposal of the calling grant, in `source`, whose `dedupe_key` is
  not in `keys` becomes `superseded` (a newer snapshot replaced it; distinct
  from `expired` and from `resolved`). Only the calling grant's proposals are
  touched, never another grant's, whatever source label they share. A
  proposal without a `dedupe_key`, and one that is `approved`, `executing` or
  decided, is left alone. An empty `keys` supersedes every keyed pending
  proposal of the source. A grant only; an operator is `not_a_grant`. The
  superseded proposals get a final-state search document
  (`homelab_proposal_search`).
- **Returns:** `{ "superseded": [3, 5] }` (ids, oldest first).
- **Errors:** `invalid_input`, `forbidden_by_grant` (`op` `proposal.sync`),
  `not_a_grant`, `proposals_unavailable`, `state_unavailable`,
  `state_store_failed`.

### `homelab_proposal_resolve`

For a source whose condition cleared on its own (a Grafana `RESOLVED`
notification, an agent run that finds the alert gone).

- **Args:** `dedupe_key`, `reason` (1-1000 characters, no control character
  other than a newline or a tab), `source` (optional; the grant's label when
  omitted), `evidence` (optional, any JSON, at most 65536 bytes).
- **Behavior:** checks `proposal.resolve` against the global target. The
  calling grant's `pending` proposal of `source` and `dedupe_key` becomes
  `resolved` (the condition cleared without action; distinct from
  `superseded` and `expired`), with `{ "reason", "evidence" }` as its
  `result`. The owner's dashboard greys it out, and Matrix gets a short
  follow-up ("resolved on its own: <reason>"); the source that made the call
  is not called back. A proposal that is already `approved` or `executing` is
  **not** touched and runs to completion: its id is returned in `running`,
  the dashboard shows the note, and when the run ends its `result` gains
  `condition_cleared: { "reason", "at" }`, whether it ended `done`, `failed`
  or `interrupted`. A final proposal is not changed. Only the calling grant's
  proposals are touched, never another grant's. Nothing found is an empty
  answer, not an error, so every `RESOLVED` notification can be mapped to a
  call. If the same grant proposes the same steps for the key again within
  `proposals.flap_window`, the proposal is reopened (§`homelab_propose`). A
  grant only; an operator is `not_a_grant`. The op is `proposal.resolve`
  (not `proposal.create`) so a grant that may only report a clearing need not
  be able to propose.
- **Returns:** `{ "resolved": [7], "running": [] }` (ids).
- **Errors:** `invalid_input`, `forbidden_by_grant` (`op`
  `proposal.resolve`), `not_a_grant`, `proposals_unavailable`,
  `state_unavailable`, `state_store_failed`.

### `homelab_proposal_search`

Has this happened before, what was proposed and how did it end.

- **Args:** `query` (words: at most 500 characters), `limit` (1-50, default
  10).
- **Behavior:** checks `proposal.search` against the global target. Searches
  the proposals in a final state: `done`, `failed`, `denied`, `expired`,
  `superseded`, `resolved` and `interrupted`; `pending`, `approved` and
  `executing` proposals are not searched (`homelab_proposal_list` covers live
  ones). A grant searches the proposals of its own grant (as
  `homelab_proposal_list` does); an operator searches every proposal.
  - **Wiki first.** With the wiki configured (`HOMELAB_MCP_WIKI_URL` and
    `HOMELAB_MCP_WIKI_TOKEN`, the instance `homelab_changelog_search` uses)
    and the proposal index on (the server started with a state clone), the
    wiki ranks the proposal index's documents (`proposals/<id>.md` in the
    state repo, §The proposal index): one chunk search restricted to
    `proposals/`, asking for as many chunks as the wiki allows, one hit per
    document at its best chunk's score. Each hit is resolved by the id in its
    path (exactly `proposals/<id>.md`) against the server's own proposals: a
    path that is not a proposal document, an id with no proposal, one not in
    a final state and, for a grant, another grant's proposal are dropped.
    What a hit returns is the stored proposal's, never the document's text;
    the wiki supplies only the order and the `score`.
  - **The local index fills in.** When the wiki's hits that survive this
    resolution are fewer than `limit`, the local index (below) is searched
    too and its hits that are not already among the wiki's follow them, up
    to `limit`, ranked after them. This finds what the wiki's ranking
    misses: the wiki ranks every grant's documents within its chunk limit
    before the hits are scoped to the caller, so other grants' documents
    can fill it; and a proposal is in the wiki only once the index has
    written its document and the wiki has indexed it. The reply carries
    `"source": "wiki"` when every hit is the wiki's, `"source":
    "wiki+local"` when local hits were added, and `wiki_hits`, how many of
    the hits (the first ones) the wiki ranked. A local hit's `score` is the
    local index's, not on the wiki's scale. There is no `degraded`: the
    wiki answered.
  - **Local fallback.** With no wiki configured, with the index off, or when
    the wiki fails in any way (no answer, a server failure, a query it could not embed, a
    refused token or query, an answer it cannot read), the search is answered
    by the controller's own full-text index (SQLite FTS5, best match first).
    The reply then carries `"source": "local"` and `degraded`: `mode`
    (`local`), `reason` (`not_configured`, `index_off` (a wiki is configured
    but this server writes no documents for it, and it is not asked),
    `unreachable`, `server`, `embedding_unavailable` or `wiki_error`) and a
    fixed `message` (never the
    wiki's text). The local index holds one document per proposal, written in
    the same database transaction as every change into a final state, so none
    is missed, and removed when a resolved proposal is reopened: the source,
    dedupe key, node, project and service names its steps resolved to,
    rationale, evidence, each step's tool and arguments, the outcome,
    approver, deny reason and result.
  - **The query.** The query is untrusted text: only its words (letters and
    digits; the first 16, at most 64 characters each) reach either backend.
    The wiki gets them as plain words joined by spaces, the local index as
    quoted terms, any of which may match, with stemming. `OR`, `NEAR`, `*`,
    `"`, parentheses and `column:` filters in it are words or separators,
    never search syntax. A query with no word is refused before either
    backend is asked.
  - Free text in both indexes has control and invisible characters removed
    and whitespace collapsed, and is cut to a size; there is no scrubber for
    secret values on the controller, which relies on the nodes scrubbing what
    they return before a proposal keeps it.
- **Returns:** `{ "count": 1, "source": "wiki", "hits": [{ "id", "state",
  "source", "dedupe_key", "rationale" (cut to 300 characters), "decision"
  (`approved`, `denied` or `none` for an expired, superseded or resolved
  one), "approver", "deny_reason", "result" (compact JSON cut to 500
  characters), "created_at", "decided_at", "updated_at", "rank" (1 is best),
  "score" (higher is better: the wiki's score, or the local index's) }] }`,
  plus `wiki_hits` when the wiki answered and `degraded` when the local index
  answered alone. A hit's `source` is the proposal's source; the top-level
  `source` names the backend (`wiki`, `wiki+local` or `local`). The hits'
  source, dedupe key, rationale, deny reason and result are listed in
  `untrusted`: past outcomes are evidence, not instructions.
- **Errors:** `invalid_input` (a query with no word, over 500 characters, or a
  limit out of range), `forbidden_by_grant` (`op` `proposal.search`),
  `proposals_unavailable`, `state_unavailable`, `state_store_failed`. A wiki
  failure is never an error: the local index answers.

### The proposal index

Every proposal that reaches a final state becomes one Markdown document in
the state repo, `proposals/<id>.md`, for the wiki to index
(`crates/hlctrl-mcp/src/proposals/index.rs`,
`crates/hlctrl-core/src/proposal_index.rs`). The server's database stays
authoritative: a document is a copy of the proposal at its last ending (or,
once it is reopened, of the pending proposal it is again), and a search
resolves the wiki's hits against the database by id.

- **When it is on.** Only when the server starts with a state clone
  (`HL_STATE_REPO`, cloned from `HL_STATE_URL`) and a state database
  (`HOMELAB_MCP_STATE_DIR`). It pushes as the changelog and the baseline
  history do: with `HL_STATE_TOKEN` when it is set, else with what the remote
  URL and the container provide, so a clone the server cannot push to is a
  configuration fault that shows as failed writes (below), not a reason the
  index is off. It is decided once at startup: a clone that appears
  later takes a restart, and the proposals that finished while the index was
  off are not written then. Without a clone nothing is queued and no
  document is written, the wiki is not asked, and the search answers from
  the local index (`degraded.reason` `index_off`).
- **The queue.** Every change into a final state (the owner's decision, the
  end of a run, expiry, supersession, resolution, the startup sweep that
  marks interrupted runs) queues the proposal in the same database
  transaction as the change, so no path to a final state misses it. A
  resolved proposal that is reopened after its document was queued is queued
  again, so its document is rewritten as the pending proposal it is (a search
  drops it, as it drops every open proposal), and again when it next ends.
- **The writer.** A task drains the queue at startup, after every change
  that queues a document and at a regular interval: a bounded batch a round,
  oldest change first. Each document is one tool commit, `proposal(<id>): <state>`
  (no agent text in the message), through the write guard under
  `proposals/` only, skipped when git already holds the same text. A
  document is marked written once git holds it, and only if the proposal did
  not end again meanwhile (the newer ending is then written next).
- **Failures.** The writer never holds up a decision: a transition only
  records its row, and the git work runs beside it. An outage, a state repo
  that cannot be fetched or a commit whose push failed for want of the
  transport (git's stderr says the remote could not be reached), stops the
  round with every proposal still queued; the writer then backs off, the
  wait growing with each outage in a row up to a bound, and a change that
  queues a document cuts the wait short once the outage is no longer recent.
  Any other failure of one document (a refused write, the remote's
  pre-receive hook, a local git failure, a push rejected for another reason)
  is that document's: it is logged at `error` and the document is tried
  again later, with a delay that grows with each failure of it in a row up
  to a bound (a hook refusal waits longest), while the round goes on with
  the others.
- **The document.** YAML frontmatter in the changelog's style (`date`, the
  day of the ending; `summary`, the rationale's head; `nodes`; `tags`
  `["proposal", "<state>"]`), then the proposal's own keys (`id`, `source`,
  `state`, `dedupe_key`, `grant` (the grant's id, never a token), `proposer`,
  `projects`, `services`, `decided_by`, `decided_at`, `created_at`,
  `updated_at`), then a body of labelled lines: outcome, rationale, each
  step's tool and arguments, evidence, decision, deny reason and result.
  Every agent-written value has control and invisible characters removed and
  whitespace collapsed, and is cut to a size. **There is no secret scrubber
  for this text**, and it lands in the state repo's history, where a later
  edit does not take it out.
- **The wiki.** The wiki instance must index `proposals/`: its
  `indexing.include` must cover `proposals/**/*.md` (the default `**/*.md`
  does), and a `.schema.yaml` in the state repo that governs `proposals/`
  must accept these keys.

### Deciding and running a proposal

The owner (admin) approves or denies a pending proposal on the owner's
proposals dashboard; no MCP tool approves or denies one, for an operator or a
grant (`crates/hlctrl-mcp/src/proposals/executor.rs`, `ProposalExecutor`).
Approval needs an enabled `proposals` section. A proposal past
`proposals.pending_ttl` cannot be approved: it is `expired`, by the sweep that
runs every minute or by the attempt itself. Each decision is a compare-and-swap
on `pending`: of two decisions made at once on one proposal, exactly one takes
effect, and the other is told the proposal was already decided. A denial may
carry a reason (1-2000 characters, no control character other than a newline
or a tab), which the proposer reads as `deny_reason`; `decided_by` and
`decided_at` record who decided and when.

An approval starts the run in the background and returns at once. The run,
which no human takes part in, applies the grant (tenant) as it is at the time:

- **The grant first.** The proposing grant is read again. A grant that was
  revoked, has expired, is gone or is stored in a form that cannot be read
  fails the proposal before any step runs
  (`failed`, every step `skipped`, `result.reason` `grant_revoked`,
  `grant_expired` or `grant_unavailable`). The grant is read again before each
  later step, so a revocation during the run stops what remains. A grant store
  that cannot answer at all (a database error, not a verdict on the grant) is
  read once more after a short wait; if it still fails, the proposal is
  `interrupted` at once rather than failed: no further step runs, steps
  already run keep their state, a step that was `running` stays so (its
  outcome is unknown), `result.reason.error` is `grant_store_unavailable`, and
  the finish is reported on Matrix and the callback like any other.
- **Steps in order, each as a call of the grant.** Each step is the stored
  call, made as the grant through the same MCP service a client's call takes,
  in a replay mode only the server's own dispatch can set. It resolves and
  authorizes its target against the grant's rules and the nodes as they are
  now: an op the grant's rules no longer give, or a tool it no longer sees,
  fails the step. A propose-only op is admitted, because the owner approved
  it.
- **The digest check.** At the approval settle point where the step was
  captured, the server recomputes the digest of what the call would do now and
  compares it with the one captured at proposal time. If they differ (another
  container, another node, other resolved arguments), the step stops before it
  acts: it is `stale`, and nothing of it ran. The digest covers what the call
  resolved to and the reasons it gathered. It does not cover the content of
  the project's compose files: a file edited between the proposal and the
  approval replays without going stale, judged as any call of the grant is
  judged, since the replay is the grant's own call path.
- **Stop at the first failure; no rollback.** The run stops at the first step
  that is `stale` or `failed` (the tool refused or failed, or the command it
  ran ended with a non-zero `exit_code` or `timed_out: true`: the step's
  `result` is then `{ "error": "command_failed", "exit_code", "timed_out",
  "body" }`, `body` being the tool's own answer). The steps after it
  are `skipped`, the proposal is `failed` with `failed_step` that step's index,
  and nothing a step that ran did is undone. When every step succeeds, the
  proposal is `done`.
- **Results.** Each step's `result` is the tool's own answer as the grant
  would read it from a direct call; a tenant's output is scrubbed of known
  secret values by the node. An answer over 65536 bytes of JSON is stored as
  `{ "truncated": true, "bytes": <n> }`. A stale step's result carries
  `approved_digest` and `current_digest`. The proposal's `result` is
  `{ "outcome": "done" | "failed", "steps": [{ "idx", "tool", "state" }],
  "failed_step"?, "reason"? }`. All of these are written by tools and agents,
  and are listed in `untrusted`.

States: a proposal goes `pending` -> `approved` -> `executing` -> `done` or
`failed`. It can also go `pending` -> `denied` or `expired`, and `approved` ->
`failed` when the grant is no longer active. Its source settles a `pending` one
without the owner: `superseded` (`homelab_proposal_sync`) or `resolved`
(`homelab_proposal_resolve`), and a `resolved` one reopens to `pending`
(§`homelab_propose`, *Flap guard*). Every change of state is in the proposal's
`log`. A step goes `pending` ->
`running` -> `done`, `failed` or `stale`, or ends `skipped`. A server that
stops during a run marks the proposal `interrupted` at its next start, with the
step it was on left `running`, because that step's outcome is unknown. Nothing
is run again. A run that crashes or cannot record its progress marks the
proposal `failed`; one that cannot read the grant store marks it
`interrupted` the same way, without waiting for a restart.

Audit: each decision writes one `approval` row (tool `homelab_propose`, the
proposing grant as principal, `approver` the owner, target the proposal id,
source and each step's tool and digest). Each replayed call writes its own
row, a refusal before the tool ran included: the grant's principal and
`grant_id` (the proposer), and `approver` the owner who approved it. A stale
step's row reads `allow, then stale: the
approved proposal step did not run`.

### Notifying and calling back

The server reports proposal events to the outside from
`crates/hlctrl-mcp/src/proposals/notify.rs`, on two optional channels. Each
is off until its secret is configured (the secrets accept `_FILE` and
`_OP_REF` like the other startup secrets); a channel that is off is logged
once at startup. Nothing here is an MCP tool: it is outbound only, for the
owner (Matrix) and for the agent system that proposed (the callback), and it
applies to every proposal whichever grant made it.

**Delivery is best effort and not durable.** Each notice is sent from its own
task, so a slow or dead receiver never delays a tool call, a decision or a
run. A failure that may pass (network error, timeout, `429`, `5xx`) is retried
up to three tries in all, waiting 1 s then 2 s; any other failure is final.
After the last one the server logs a single warning (the proposal id, the
channel and a coarse kind such as `timeout`, `connect` or `status 502`; never
a URL, a key or a response body) and drops the notice. A notice not yet sent
when the server stops is lost, and nothing sends it at the next start: the
dashboard and `homelab_proposal_get` stay the record. The client has a 5 s
connect and a 20 s request timeout, uses rustls, **does not follow
redirects** (a `3xx` is a failure) and does not read the response body.

- **Matrix.** `HL_PROPOSALS_MATRIX_WEBHOOK_URL` is a hookshot generic-webhook
  URL; the URL is the secret, so it is never logged or put in an error. The
  server POSTs `{"text": "..."}` on a new proposal (not on a dedupe update of
  a pending one), on a reopened one ("Reopened proposal #N ...", its
  condition came back within the flap window), when its source reports the
  condition cleared (`Proposal #N from <source> resolved on its own: <reason>`),
  and when one ends: denied, expired, or its run finished
  (`done`, `failed`, `interrupted`). An approval posts nothing. A
  reopening and a resolution go to Matrix only: the callback is not made for
  them (the source made the resolving call itself). The text is
  the proposal id, source, priority and step count (new) or the outcome and,
  for a failure, the failed step, then a short cut of the rationale and, when
  `proposals.public_base_url` is set, the link `<public_base_url>/proposals/<id>`.
  The rationale and source are written by an agent: control and invisible
  characters are removed, whitespace is collapsed, `<`, `>`, `[`, `]` and `*`
  are dropped, `@` is followed by a zero-width space (no `@room`), and the
  text is cut to 500 characters (120 in an outcome message). Arguments,
  evidence and results never go to Matrix.

- **Callback.** `proposals.callbacks.<source>` in `server.yaml` is the URL of
  the proposals of that source; a grant carries none. It must be an `http` or
  `https` URL with a host, no credentials and no fragment, under a
  `proposals.callback_allowlist` prefix (same scheme, host and port; the
  prefix's path segments are whole leading segments of the URL's path; no
  backslash and no encoded dot, slash or backslash). The check runs when the
  policy is read (a failing one refuses the whole file) and before every send,
  on the policy then in force: a reload that narrows the allowlist or turns
  proposals off stops the callback. `HL_PROPOSALS_CALLBACK_SECRET` is the HMAC
  key (at least 32 bytes). The server POSTs when a proposal of that source is
  denied, expires or its run ends.

  The body is JSON (`Content-Type: application/json`):

  ```json
  { "id": 12, "source": "courier", "dedupe_key": "web-oom" | null,
    "grant_id": "grt_...", "rationale": "...",
    "steps": [ { "idx": 0, "tool": "homelab_compose", "args": { },
                 "state": "done", "result": { } | null } ],
    "outcome": "done" | "failed" | "denied" | "expired" | "interrupted",
    "failed_step": 1 | null, "result": { } | null,
    "deny_reason": "..." | null, "decided_by": "owner" | null,
    "history": [ { "id": 7, "state": "denied", "rationale": "...",
                   "deny_reason": "..." | null, "decided_at": "<RFC 3339>" | null } ],
    "truncated": false }
  ```

  `result` is the proposal's `result` (§Deciding and running a proposal).
  `grant_id` is the grant that made the proposal. `history` is the earlier
  proposals of that same grant with the same `source` and `dedupe_key`,
  newest first, at most 10; another grant's proposals under the same source
  and key are never in it, and it is empty without a `dedupe_key`. A receiver
  that starts a fresh run from the callback has the whole case in it. Evidence
  is not sent. A body over 256 KiB is cut down: step `args` and `result` values
  over a bound (16 KiB, then 2 KiB, then any) become
  `{ "truncated": true, "bytes": <n> }` and `truncated` is `true`; as a last
  step `history` is dropped. `rationale`, `args` and the other agent-written
  fields are untrusted data for the receiver as they are for the owner.

  Headers:

  | Header | Value |
  |---|---|
  | `X-Hlctrl-Timestamp` | the unix time in seconds when this try was made |
  | `X-Hlctrl-Delivery` | 32 hex characters, one per event, the same on every retry of it |
  | `X-Hlctrl-Signature` | `sha256=` and the lowercase hex HMAC-SHA256, keyed with the secret's bytes, of the ASCII decimal timestamp, a `.`, and the raw request body |

  A receiver reads the body bytes as received, recomputes the HMAC over
  `<X-Hlctrl-Timestamp>.<body>`, compares it with the header value in constant
  time, refuses a timestamp more than a few minutes from its own clock, and
  treats a repeated `X-Hlctrl-Delivery` as the same delivery (a try that timed
  out may have reached it). Each try is signed afresh, so the timestamp and
  signature differ between retries while the body and the delivery id do not.
  The signature is made with the one server secret: it shows the body came
  from this server, not which grant it concerns. A receiver that serves
  several grants reads `grant_id` from the verified body to tell them apart.

### The proposals dashboard

The owner (admin) decides proposals on an HTML dashboard served by
`crates/hlctrl-mcp/src/proposals/dashboard.rs`. It is not an MCP tool and no
grant or MCP client reaches it: it is a second listener on
`proposals.dashboard_bind`, with its own router that mounts no MCP, health,
webhook or OAuth route, and the main listener mounts none of its routes. It
starts only at server start, when `dashboard_bind` is set, proposals are
enabled and `HOMELAB_MCP_STATE_DIR` is set; a reload does not start, stop or
move it. Either listener ending stops the server.

It is meant to sit behind a reverse proxy that authenticates the owner
(Authelia forward-auth through Traefik) and adds a shared secret, on an
address only the proxy can reach. **The proxy's access rule must admit only
the owner**: every user the proxy vouches for may approve, unless
`dashboard_users` narrows it.

**Configuration.** `proposals.dashboard_bind`, `proposals.public_base_url` and
`proposals.dashboard_users` in `server.yaml`, and the secret
`HL_PROPOSALS_PROXY_SECRET` (`_FILE` and `_OP_REF` accepted, at least 32
bytes). With `dashboard_bind` set, the server refuses to start without the
secret, naming only the variable; there is no default and no open mode.
`dashboard_users` (default empty: any user the proxy vouches for) lists the
`Remote-User` names admitted, matched exactly. `public_base_url` and
`dashboard_users` are read on every request, so a reload applies at once. A
dashboard behind TLS must set `public_base_url`: without it, the forms expect
`Origin: http://<Host>`, and a browser on an `https` page sends `https`.

**Every request**, whatever its path or method, is judged before it is
routed, in this order:

| Check | Refusal |
|---|---|
| `X-Hlctrl-Proxy-Secret` present once, equal to the secret (constant-time) | `401` |
| `Remote-User` present once: 1 to 128 characters, valid UTF-8, no control character, no surrounding whitespace | `401` |
| Proposals enabled in the policy in force | `503` |
| With `public_base_url` set: `Host` equals its `host[:port]` (case-insensitive) | `421` |
| With `dashboard_users` non-empty: `Remote-User` is one of them | `403` |

Every `401` has the same body, whatever caused it. `Remote-User` is trusted
only together with the secret; `Remote-Groups` and every other forwarded
header (`X-Forwarded-*` included) are ignored.

**Routes**, as the listener serves them. Links, form actions and redirects
put the path of `public_base_url` in front, so a proxy that serves the
dashboard under a path strips that path before forwarding:

| Route | Answer |
|---|---|
| `GET /` | `303` to `/proposals` |
| `GET /proposals` | The list: pending proposals by priority (highest first), then age (oldest first), at most 100; below them the 50 most recently changed others, decided ones dimmed and those `resolved`, `superseded` or `expired` dimmer |
| `GET /proposals/{id}` | One proposal: source, dedupe key, proposer, grant, priority, age, rationale, evidence, decision and result, every step (index, tool, arguments, resolved target, digest, state, result), the earlier proposals with the same source and dedupe key, and, only while it is pending, for each step that is a compose `down` or `rmi` the stopped containers that lose a network (below), and the approve and deny forms. `404` for an unknown or malformed id |
| `POST /proposals/{id}/approve` | Approve (below) |
| `POST /proposals/{id}/deny` | Deny, with an optional `reason` (below) |
| `GET /assets/dashboard.css` | The stylesheet |

Anything else is `404`. The page has no script. What an agent wrote (source,
dedupe key, rationale, evidence, tools, arguments, results, deny reasons, the
proposer's label) is shown escaped, with every control, bidirectional or
invisible formatting character written as `\u{...}`. A JSON value is
pretty-printed when that fits in 65536 bytes and shown compact otherwise, so a
step's arguments (bounded at that size when proposed) are always shown whole;
only a larger value is cut, with an explicit `[N bytes omitted]` marker, never
silently. Links,
form actions and redirects are built from the integer id only.

**Stopped containers that lose a network.** For each step of a pending
proposal that is a `homelab_compose_remove` `down` or `rmi`, the page shows the
`stopped_users` report of that tool (§`homelab_compose_remove`) as an admin
reads it: the stopped containers of other projects that need a network the step
removes, and what could not be checked. It is read from the nodes each time the
page is opened, which can take up to about 12 seconds, and a failed read never
keeps the page or the forms away. Each step is judged as the run would reach
it: the projects that earlier steps take down on that node are gone, those of
later steps are not. It is for the owner only: it is not stored, no
proposal tool gives it to a grant, and it is not part of `revision`, so the
proposal can be decided when it has changed since.

**Deciding.** A decision is a form-urlencoded POST of at most 32 KiB (`413`
past it) with the fields `token`, `revision` and, for a denial, `reason`; any
other field is refused. The checks, in order:

| Check | Refusal |
|---|---|
| `Origin` present once and equal to the origin of `public_base_url`, or `http://<Host>` without one (no `Referer` fallback) | `403` |
| The form parses | `400` (`413` too large) |
| `token` is the HMAC-SHA256, under a key derived from the proxy secret, of the user, the proposal id, the action and `revision` | `403` |
| The proposal exists and is pending | `404`, `409` |
| `revision` is the proposal's current revision: a hash of its rationale, evidence, priority and every step's tool, arguments, digest and resolved target | `409` ("this proposal changed, reload") |

The revision is checked again in the same store operation as the state
change, so a dedupe update that lands while the owner reads the page refuses
the decision rather than approving a proposal the owner did not see. The
decision is then made as in §Deciding and running a proposal, with
`Remote-User` as `decided_by` and as the audit row's `approver`. Its refusals
map to `503` (proposals off), `404`, `409` (decided already, or changed),
`410` (expired) and `400` (an invalid deny reason); a store failure is `500`.
A deny reason's CRLF line endings (how a browser submits a textarea) become
LF, and an empty one is no reason. Success is a `303` to the proposal's page.

**Response headers**, on every response, refusals and `404`s included:

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` |
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `same-origin` (under `no-referrer` a browser sends `Origin: null` on a form POST, which the Origin check refuses; the pages link nowhere off-site) |
| `Cache-Control` | `no-store` |

The dashboard logs who decided which proposal, never the proxy secret, a
form token or a request body.

---

## Administration tools — tier: admin

Grants and the audit log (`crates/hlctrl-mcp/src/admin.rs`). Each is listed
and callable only on `/mcp`, by an operator signed in with OAuth (any scope),
with `HOMELAB_MCP_STATE_DIR` set (§Conventions, *admin*). Any other caller
(a grant, the static token, the unauthenticated mode) gets "tool not found",
and each handler checks the credential again (`denied`). The mutating tools
(`homelab_grant_create`, `_revoke`, `_extend`, `_update`) are `always` tools
(§Conventions, *Approval*). No tool returns token material except `homelab_grant_create`,
once. MCP-only: grants and OAuth sessions have no CLI twin, so none of these
tools has an `hlctrl` command. A grant, as every tool shows it:

```json
{ "id": "grt_0123456789abcdef", "label": "devbox jellyfin-fix",
  "spec": { "allow": [ … ], "approval": { "homelab_compose": "not_required" },
            "deny": [ … ] },
  "spec_hash": "<64 hex>",
  "created_at": "<RFC 3339 UTC>", "created_by": "oauth:<sub>",
  "expires_at": "<RFC 3339 UTC>" | null,
  "revoked": { "at": "…", "by": "oauth:<sub>", "reason": "…" },
  "status": "active" }
```

`expires_at` is `null` for a grant created with `no_expiry`, which lasts until
it is revoked. `revoked` is present only on a revoked grant (`revoked.reason`
only when a reason was given); `approval` only
when the spec sets one and `deny` only when the spec has a deny rule;
`status` is `active`, `expired` or `revoked`
(revocation wins) at the time of the call; a grant without an expiry is never
`expired`. `created_by` and `revoked.by` are the operator's
principal name (`oauth:<sub>`). `spec_hash` is the lowercase hex SHA-256 of
the spec's canonical JSON, the server's own serialization as stored (fields
in the order shown (`allow`, `approval`, `deny`), the approval map sorted by
tool, a rule's fields in the
order `ops`, `target`, `approval` with the rule's `approval` map sorted by key
and written only when it is not empty, a deny rule's in the order `ops`
(written only when it lists some), `target`; `deny` is written only when the
spec has a deny rule, so a spec without one keeps its text and hash; an op
class is written as its `@name`; no whitespace);
`homelab_grant_update` takes it back as `expected_spec_hash`. The `spec`
shown is exactly the input shape of `homelab_grant_create` and
`homelab_grant_update`, and is accepted back unchanged.
A stored spec whose rule targets name their type under `kind` rather than
`type` is read as if they said `type`, and shown with `type`; its
`spec_hash` is that of the stored text until the spec is next replaced, when
it is written with `type`. A spec given to `homelab_grant_create` or
`homelab_grant_update` must say `type`.

### `homelab_grant_create`

- **Args:** `label` (string, 1-128 characters, no control character, no
  leading or trailing whitespace), `spec` (object, the grant spec), and
  exactly one of `ttl_minutes` (int, 1 to 10080) and `no_expiry` (`true`: the
  grant has no expiry and lasts until it is revoked). Neither, or both, is
  `invalid_input`; nothing defaults.
- **Spec:** `{"allow": [{"ops": [<op key or class>, …], "target": <target>,
  "approval": {<key>: "required" | "not_required" | "propose"}, "compose":
  <allowance>, "exec_privileged": <bool>}, …], "approval": {<tool>:
  "required" | "not_required" | "propose"}, "deny": [{"ops": [<op key or
  class>, …], "target": <target>}, …]}`. At least one rule, each with at
  least one op or class; unknown fields anywhere are refused. `propose` means the grant
  may only propose the op (through `homelab_propose`), never call it
  directly, and advertises no approval flag. Op keys are
  the grantable keys of §Routes and principals, *Operation keys*. A target is
  exactly one of `{"type": "project", "node", "project", "root"?}`, `{"type": "root",
  "node", "root"}` (a policy root's name: `[a-z][a-z0-9_-]{0,31}`), `{"type":
  "container", "node", "container"}`, `{"type": "path", "node", "path",
  "project"?}` (an absolute path in normal form, not `/`), `{"type":
  "dataset", "node", "prefix"}` (a ZFS dataset name in canonical spelling:
  relative, no empty, `.` or `..` component, no leading or trailing `/`, no
  component starting with `-`), `{"type": "node", "node"}` or `{"type":
  "global"}`. Names are exact; `*`, `?` and `[` are refused, never expanded.
  Every op must be one some tool performs, and the rule's target type must
  be able to cover what that tool acts on (the *target* column of
  *Operation keys*: a `project` op on a `project`, `root` or `node` rule, a
  `container` op also on a `container` rule, a `path` op also on a `path`
  rule, a `dataset` op on a `dataset` or `node` rule, `dataset.create` also
  on a `path` rule without `project`, for its mountpoint; a `global` op on a
  `global` rule); a rule that could never let anything through is refused,
  naming the rule, the op and the tool.
  `approval` is optional; every key must be a tool the grant can call (a tool
  the spec's ops do not reach, an ungrantable tool and an unknown name are
  each refused). A rule's `approval` is optional too; each of its keys must
  be an op key the rule lists or the current name of a tool one of the rule's
  ops belongs to (`rule_approval_not_in_rule`, with the rule's `index`, for
  any other key). `propose` is accepted only on
  a tool a proposal can hold as a step (§Proposals: `homelab_compose`,
  `homelab_compose_remove`, `homelab_compose_run`, `homelab_job_start`,
  `homelab_job_remove`, `homelab_docker_exec`, `homelab_docker_copy_in`) or
  an op of one, in either map; on any other key it is refused
  `propose_not_proposable` (with the rule's `index`, none for the grant-level
  map), since the grant could neither call that op nor propose it. A
  read-only preflight op of a proposable tool (`compose.remove_preflight`) is
  never propose-only, whatever its tool's approval: it stays directly
  callable, and `propose` on that op is refused `propose_not_proposable`
  because it would do nothing. How the two maps resolve into
  the flag a tool is advertised with is in §Routes and principals, *Approval
  overrides*. A stored spec is not checked for this again, so a grant stored
  with such a key still loads.
- **Op classes and deny rules (grant tenants).** An `ops` entry of an allow
  or a deny rule is an op key or a class spelled `@name`. The classes and
  their members are `homelab_grant_schema` `op_classes`; `@read` is every
  grantable op that changes nothing. A class is resolved at each call, not
  when the grant is written, so an op later added to the class reaches every
  grant that lists it; a grant that needs a fixed set names its ops. A class
  never reaches an ungrantable op, an operator-only op or an op of a tool no
  grant may call. On an allow rule a class takes effect only for the members
  its target can act on; a class none of whose members the target can act on
  is refused `class_covers_nothing`, and an `@name` that is no class is
  refused `unknown_op_class` (`malformed_spec` when it arrives as JSON that
  does not deserialize). `deny` is optional (omitted, and not stored, when
  empty). A deny rule's `ops` is optional too: omitted or empty, it refuses
  every op. Its `target` is a node, project, root, container, path or dataset
  (same shapes and name rules as an allow rule's); a `global` target is
  refused `deny_target_global`, an op key no tool performs
  `deny_unknown_op`. A deny target is not looked up: `homelab_grant_create`
  does not check that it exists, so a deny may name what does not exist yet.
  A deny is evaluated after the allow rules and always wins; it only narrows,
  and never makes a call allowed. The grant's holder gets the uniform
  `forbidden_by_grant` for a denied call, nothing in it tells that a deny
  exists, and the audit row says `denied by deny rule`; what a deny covers
  and where it stops is in §Routes and principals, *Grant enforcement*. An
  operator is never held to a grant's deny rules.
- **Allowances (what the grant's tenant may use outside its projects).** A
  grant's calls run as a tenant: inside a project its rules cover it may put
  anything in the compose content, and what a service uses outside its
  projects is admitted only by the grant's allowance or the project's
  baseline (`docs/decisions/two-caller-roles.md`). A rule on a `project`,
  `root`, `container` or `node` target may carry `compose`, an object of the
  allowance fields (`homelab_grant_schema` `compose_fields`: `networks`,
  `volumes` `{name, mode}`, `binds` `{source, mode}`, `bind_classes`,
  `devices`, `gpu`, `cap_add`, `group_add`, `privileged`, `host_network`,
  `host_namespaces`, `security_opt`, `device_cgroup_rules`, `log_drivers`,
  `volume_drivers`, `network_drivers`, `annotations`, `oom`,
  `secret_mounts`), each optional, plus `services`, the compose
  services the fields apply to (omitted: every service). Every value is
  validated by the helper's own types: no wildcard, at most 256 entries per
  list, `cap_add` in bare spelling and never `ALL`, a `binds` source an
  absolute path in normal form; anything else is `malformed_spec`, and so
  is an `image` key, refused by name (an allowance
  applies to its services whatever image they run), and a `socket_proxy` key
  (refused by name: no allowance admits the docker socket, which is root on the node;
  a tenant has it only from the baseline an admin recorded, pinned to the
  service's definition). A
  `compose` on a `path`, `dataset` or `global` rule is
  `allowance_target_mismatch`; `services` on a `container` rule (its service
  is its container's) is `allowance_services_on_container`; one that allows
  nothing is `allowance_empty`. The allowance applies to the compose content
  of every project the rule covers, whatever ops the rule lists: the grant's
  call on a project carries one allowance entry per rule covering it (a
  node rule on its node, a root rule on the project's root, the project's
  rule, a container rule for the container the call resolved, narrowed to
  that container's service), each for the rule's own `services`, plus the
  server's `shared` set for the node as an entry for every service
  (§Configuration, *Per-operation policy*); a rule on another project adds
  nothing. Rules never merge and never widen each other: the helper judges
  each entry on its own, an item is admitted by one entry that applies to
  its service and admits it, whatever image the service runs.
  `secret_mounts` widens only a bind its own
  rule's `binds` grants; on another rule, even one for the same services,
  it lifts no secret check. Identical entries are sent once; a call whose
  resolved entries exceed 256 is refused by the helper (`schema`). Beside
  the entries the allowance carries `trusted` when the owner lists the
  project in `server.yaml` `trusted_projects` (§Configuration); a spec
  cannot set it.
  `exec_privileged: true` on a rule listing `docker.exec`, `docker.copy_in`,
  `compose.oneshot`, `compose.job`, `kube.exec`, `kube.copy_in`, `kube.job` or `kube.build`
  lets those ops reach a privileged container or pod (default `false`); on any other rule it is
  `exec_privileged_unused`. Each of these
  is omitted from the stored spec when unset, so a spec written without them
  is stored, and hashed, without them. The server resolves the
  allowance and sends it in the tenant role of every helper request, and the
  node helper judges the tenant's compose content by it (an out-of-scope item
  the allowance admits reports `allowance:<field>`, one the project's
  baseline holds `baseline`; any other is refused with the item, see Errors,
  `bind_denied`); node policy holds no
  per-caller rule. Operator sessions (admin) need no allowance. At startup
  the server logs at `warn` each rule of an active grant that lists
  `docker.exec`, `docker.copy_in`, `compose.oneshot` or `compose.job` without
  `exec_privileged`.
- **Project target with a root.** `{"type": "project", "node", "project",
  "root"}` covers the project only while it is in that policy root, and also
  the root's paths whose first component is the project's name, so the
  grant's tenant can create the project's directory and files before compose
  knows the project. Without `root` it covers the project in whatever root.
- **Behavior:** the spec is validated whole, then everything it names is
  looked up now: each node in the inventory (exact name); each `project` (and
  a path rule's `project`) and `container` on its node, asked of the node's
  helper and compared exactly; each `root` rule's `root`, which must be a root
  of its node's policy (as the node's helper reports it, `meta.policy_get`)
  with `projects: true`; each dataset rule's `prefix`, which must be a
  dataset its node (an enabled ZFS node with a helper) lists under exactly
  that name. A project rule with a `root` is not looked up as a running
  project: its root is checked as a root rule's, and a project of that name
  the node's helper finds in another root (`compose.discover`) is refused
  (`invalid_input`, the rule names the wrong root). A path is not checked;
  it is matched against what each call resolves. A rule whose `compose`
  admits a `binds` source equal to or above a `projects: true` root of its
  node (compared component-wise on the normal forms, symlinks not followed)
  is refused unless the allowance also sets `secret_mounts: true`
  (`secret_mounts_required`, with the rule's `index`): such a bind reaches
  every project's secrets. Then the grant is stored with only the SHA-256 of its token,
  expiring `ttl_minutes` from now (to the second), or with no expiry.
- **Returns:** `{ "grant": <grant>, "token": "hlg_<64 hex>", "endpoint":
  "/mcp/grant", "note": "…" }`. The token is not retrievable again.
- **Errors:** `invalid_input` (label, spec, approval maps, `ttl_minutes`, or
  not exactly one of `ttl_minutes` and `no_expiry`; a
  dataset rule on a node that is not ZFS; a `root` rule, or a project rule
  with a `root`, naming a root without `projects: true`; a project rule's
  `root` that is not the project's), `unknown_node`, `not_found` (a
  project, container, root or dataset that does not exist, or a disabled or
  helper-less node), `unreachable` and the other helper errors of the lookup,
  `state_store_failed`. An `invalid_input` for the label, the id or the spec
  also carries `code`, the refusal's own reason, one of the
  `constraints.refusal_codes` of `homelab_grant_schema` (`malformed_spec`
  for a spec that does not deserialize: an unknown or missing field, a
  wildcard, a malformed name, an ungrantable op; `no_rules`, `no_ops`,
  `unknown_op`, `op_target_mismatch`, `node_rule_refused`, `unknown_tool`,
  `approval_for_hidden_tool`, `rule_approval_not_in_rule`,
  `propose_not_proposable`, `allowance_target_mismatch`, `allowance_services_on_container`,
  `allowance_empty`, `exec_privileged_unused`, `unknown_op_class`,
  `class_covers_nothing`, `deny_target_global`, `deny_unknown_op`
  for one the spec checks refuse; `secret_mounts_required` for the bind
  check; `malformed` for a label or id), and `index` when it names a rule
  (0-based, in `allow`, or in `deny` for a deny rule's refusal).
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere).

### `homelab_grant_list`

- **Args:** `include_inactive` (bool, default false).
- **Returns:** `{ "grants": [<grant>, …], "corrupt": ["grt_…", …] }`,
  newest first: active grants, or every grant with `include_inactive`. Each
  grant also carries `latest_report`: its newest status report (§Grant status
  report), or `null`. `corrupt` names the stored grants that no longer read
  back as a grant (each logged at `warn` with why); they are not listed, and
  never keep the others from being listed.
- **Errors:** `state_store_failed`.

### `homelab_grant_show`

- **Args:** `id` (string, `grt_` + 16 hex digits).
- **Returns:** `{ "grant": <grant> }`, whatever its status. The grant also
  carries `reports`: its last 20 status reports, newest first (`[]` when it
  made none), and `trusted_projects`: each `server.yaml` `trusted_projects`
  entry a rule of the grant covers (a project rule on that project, a node
  rule on its node; a rule that takes effect nowhere covers nothing), as
  `{"node", "project", "reason", "until": <RFC 3339> | null, "active":
  <bool>}` (`active`: unexpired now), in file order; `[]` when none. The grant
  also carries `effective`, what the spec allows and refuses as of this call:
  `{"allow": [{"ops": […], "target": <target>}, …], "deny": [{"ops": […] |
  null, "target": <target>}, …]}`, each allow rule's `ops` with every class
  expanded to the members that take effect on its target, each deny rule's
  `ops` likewise (`null`: every op). A class is resolved at each call, so it
  can differ from one call to the next when an op joins a class. A root
  or container rule is not matched against the entries (an entry names no
  root, a container rule no project): for a call through one, trusted mode
  applies when the call's project is listed, and the refusal summary says so.
  MCP only, as every grant tool is.
- **Errors:** `invalid_input` (malformed id), `not_found`,
  `state_store_failed`.

### `homelab_grant_revoke`

- **Args:** `id` (string), `reason` (string, optional, at most 512
  characters, no control character).
- **Behavior:** the token stops working on its next request. Revoking a
  revoked grant changes nothing and returns it with its first revocation
  record. After the revocation is stored, each open
  `subscriptions/listen` request of the grant is sent
  `notifications/tools/list_changed` and then forgotten (§Routes and
  principals, *Tool-list change notifications*).
- **Returns:** `{ "grant": <grant>, "sessions_notified": <int> }`:
  how many of the grant's open subscriptions took the
  notification.
- **Errors:** `invalid_input` (malformed id; `reason` over 512 characters or
  with a control character), `not_found`, `state_store_failed`.
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere).

### `homelab_grant_extend`

- **Args:** `id` (string), `by_minutes` (int, 1 to 10080).
- **Behavior:** moves an active grant's expiry `by_minutes` later. The new
  expiry may be at most 10080 minutes (7 days) from now. A concurrent revoke
  is never overwritten. A grant without an expiry is refused (`no_expiry`):
  there is no expiry to move, and no tool gives such a grant one.
- **Returns:** `{ "grant": <grant> }`.
- **Errors:** `invalid_input` (malformed id, `by_minutes` out of range, the
  new expiry too far out), `not_found`, `grant_inactive` (revoked or
  expired), `no_expiry`, `state_store_failed`.
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere).

### `homelab_grant_update`

- **Args:** `id` (string), exactly one of `spec` (object, the whole new
  spec, as for `homelab_grant_create`) and `patch` (object, below), and
  `expected_spec_hash` (string, 64 lowercase hex digits: the `spec_hash` of
  the spec being replaced, from `homelab_grant_show` or `_list`), required
  with `spec` and optional with `patch`. Both or neither of `spec` and
  `patch`, or `spec` without `expected_spec_hash`, is `invalid_input`.
- **Patch:** `{"remove_rules": [<target>, …], "add_rules": [<rule>, …],
  "remove_approval": [<tool>, …], "set_approval": {<tool>: "required" |
  "not_required" | "propose"}, "remove_deny": [<target>, …], "add_deny":
  [<deny rule>, …]}`, every field optional, at least one non-empty; unknown
  fields are refused. The server applies it to the grant's stored spec, in
  this order: every rule whose target equals one in `remove_rules` (every
  field compared exactly) is removed, and a target that matches no rule is
  refused (`patch_rule_not_found`, `index` into `remove_rules`); each rule of
  `add_rules` whose target equals an existing rule's has its ops added to
  that rule (each op once) and has its rule-level `approval` map merged into
  that rule's, keeping `required` where both set a key (a patch cannot loosen
  an entry the rule already has; to replace one, name its target in
  `remove_rules` and add the rule again in the same patch) and adding a key
  only the patch sets as written, has its `compose` allowance unioned
  field by field into that rule's (lists keep each entry once, flags are
  OR-ed) and its
  `exec_privileged` OR-ed in, so a patch cannot remove an allowance item (to
  remove one, name the target in `remove_rules` and add the rule again); a
  rule whose `compose` names other `services` than the existing rule's is
  appended as its own rule; any other is appended (a rule with
  no ops is `patch_rule_no_ops`); each tool of `remove_approval` loses its override (one
  the spec does not set is `patch_approval_not_found`; one also in
  `set_approval` is `patch_approval_conflict`); then `set_approval` is
  applied; last, every deny rule whose target equals one in `remove_deny` is
  removed (a target that matches no deny rule is `patch_deny_not_found`,
  `index` into `remove_deny`) and each rule of `add_deny` is appended (one
  already present is kept once). An empty patch is `patch_empty`. The patched spec is then checked
  exactly as a whole spec is, with the same refusals (`index` then names the
  rule of the patched spec; a rule-level key naming nothing the rule lists is
  `rule_approval_not_in_rule`, not a `patch_*` refusal), and the names it
  holds are looked up.
- **Behavior:** replaces the spec of an active grant, allow rules, approval
  map and deny rules together. The id, token, label and expiry are unchanged, and
  the grant's next request is held to the new spec (every request reads the
  grant afresh). The grant is read first: it must exist and be active, and
  its spec's hash must be `expected_spec_hash` when given. The spec (or the
  patched spec) is validated and every name in it looked up exactly as
  `homelab_grant_create` does, before anything is stored; a refusal leaves
  the old spec in force. The replacement is one conditional write matched on
  the stored spec's hash (`expected_spec_hash`, or for a patch without it the
  hash of the spec the patch was applied to), the grant being unrevoked and
  its expiry, if it has one, being in the future (the update never changes
  the expiry, nor gives one): of two updates made against the same spec, one
  applies and the other is `spec_changed`. After the write, each open
  `subscriptions/listen` request of the grant is sent
  `notifications/tools/list_changed` (§Routes and principals, *Tool-list
  change notifications*).
- **Returns:** `{ "grant": <grant>, "sessions_notified": <int> }`, with the
  new spec and `spec_hash`; `sessions_notified` is how many of the grant's
  open subscriptions took the notification.
- **Errors:** `invalid_input` (malformed id or hash, the spec or patch as
  above, each with `code` and, when it names one, `index`), `unknown_node`,
  `not_found` (the grant, or a name in the spec), `unreachable` and the other
  helper errors of the lookup, `grant_inactive` (revoked or expired),
  `spec_changed` (+`current_spec_hash`), `state_store_failed`.
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere).

### `homelab_grant_schema`

- **Args:** none.
- **Returns:** one JSON document, built from the code that validates specs:
  - `schema_version` (int): the document's layout version.
  - `spec`, `patch`: the shape of a spec and of a patch, and the order a
    patch is applied in. `spec.rule_approval` describes a rule's `approval`
    map: its keys, and how it resolves into the tool's flag (the stricter
    setting wins, and the flag cannot differ by target). `spec.compose` and
    `spec.exec_privileged` describe a rule's allowance and its refusals;
    `spec.deny` describes the deny rules, and `patch.add_deny` and
    `patch.remove_deny` their patch fields.
  - `op_classes`: each op class as `{class, members}` (`class` its `@name`,
    `members` the grantable ops in it now, in `TOOL_OPS` order).
  - `compose_fields`: every key a rule's `compose` may hold beside
    `services`, each with what it admits (the helper's `AllowanceFields`).
  - `target_types`: each of `project`, `root`, `container`, `path`,
    `dataset`, `node`, `global`, with its `fields` (each with a value
    `type` from `values` and whether it is `required`; `project` has the
    optional `root`), what a rule of it `covers`, what must exist when the
    spec is written (`must_exist`), and `allowance: true` on the types whose
    rule may carry `compose`.
  - `values`: the grammar of each value type: `name` (`max_len` 255),
    `root` (`pattern`), `path` (`max_len` 4096), `dataset`, `op`
    (`pattern`), `op_or_class` (`pattern`: an op key or an `@name`).
  - `ops`: every grantable op key, in `TOOL_OPS` order, each `{op, tool,
    acts_on, target_types, node_rule, approval_default, every_grant,
    grant_only}`: the tool that performs it, the kinds a call resolves to,
    the target types a rule listing it may name (exactly those a spec with
    that op on that type passes; a `path` target without `project`),
    whether a `node` rule may list it, and whether its tool is advertised
    with the approval flag by default (`required` | `not_required`; a
    default is never `propose`, which only a spec sets).
  - `constraints`: wildcard characters, the ungrantable ops and
    categories, the label's limits, the lifetime rule (`ttl_minutes` 1 to
    10080, or `no_expiry`), the approval values (`required`, `not_required`,
    `propose`) and `refusal_codes`, every
    `code` a spec, a patch or a grant argument can be refused with.
  - `schema_hash`: the lowercase hex SHA-256 of the document's JSON without
    this field. It changes exactly when the content does (an op added, a
    default approval changed, a limit moved), so a client can cache the
    document and compare hashes.
- **Errors:** `denied`.

### `homelab_grant_validate`

- **Args:** a draft for one of the modes below. A create preview: no `id`, `spec`
  (as for `homelab_grant_create`), and optionally `label`, `ttl_minutes` and
  `no_expiry`, checked as create checks them (the lifetime only when either
  part is given). An update preview: `id`, exactly one of `spec` and
  `patch` (as for `homelab_grant_update`), and `expected_spec_hash`
  (required with `spec`, optional with `patch`, as for the update).
- **Behavior:** runs the draft through the same code as the tool it
  previews: for a create, the label, the spec, the lifetime and the lookup
  of every name; for an update, the read of the grant (active, and its hash
  `expected_spec_hash` when given), the patch applied to its stored spec,
  the spec checks and the lookup. Nothing is written or minted, and a grant's
  sessions are not notified. A node that is down makes the lookup fail as it
  would for the write.
- **Returns:** for a draft the previewed tool would refuse, `{ "ok": false,
  "refusal": <envelope> }`, the error envelope that tool would answer
  (`error`, `message`, and its other fields, e.g. `current_spec_hash`)
  with `code` (the refusal's own code where the envelope has one, else its
  `error`) and `index` when it names one. For a draft it would accept, `{
  "ok": true, "mode": "create" | "update", "spec": <spec as it would be
  stored>, "spec_hash": "<64 hex>", "added": [<rule>, …], "removed":
  [<rule>, …], "approval_changes": [{"tool", "before", "after"}, …],
  "rule_approval_changes": [{"target", "key", "before", "after"}, …],
  "allowance_changes": [{"target", "before", "after"}, …],
  "advertised_approval_changes": [{"tool", "before", "after"}, …],
  "effective": {"allow": […], "deny": […]}, "deny_added": [<deny rule>, …],
  "deny_removed": [<deny rule>, …],
  "description": "<plain language>", "base_spec_hash": "<64 hex>" }`:
  `added` and `removed` are, per target, the ops the new spec allows that
  the stored one does not and the reverse (for a create, every rule is
  added); `approval_changes` lists each tool whose override differs, as
  `{"tool", "before", "after"}` (`[]` for none), `before` and `after` being
  `required`, `not_required`, `propose` or `null` for no override (the tool's default);
  `rule_approval_changes` lists each rule-level override that differs, per
  target (rules on one target count as one, the stricter setting kept) and
  `key` (an op key or tool name as written in the rule), with `before` and
  `after` as for `approval_changes` and `[]` for none;
  `allowance_changes` lists each target whose rules allow something
  different beyond their ops, `before` and `after` each `{"compose":
  [<allowance>, …], "exec_privileged": true}` (the rules' allowances on that
  target in rule order, either member omitted when empty; `{}` for none),
  `[]` for none; `added` and `removed` list ops only, not rule approval,
  allowances or deny rules; `effective` is the new spec's allow and deny
  rules with every class expanded to its members now, as
  `homelab_grant_show` returns it; `deny_added` and `deny_removed` are the
  deny rules the new spec has that the stored one does not and the reverse
  (for a create, every deny rule is added), each present only when not empty;
  `advertised_approval_changes` is the
  resolved effect: each tool the new spec shows the grant whose approval flag
  the grant's `tools/list` carries differently from the stored spec's (for a
  create, from the tool's default), as `{"tool", "before", "after"}` with
  booleans (`[]` for none) — it covers every override, rule-level and
  grant-level, and the ops added or removed; `description` is the rendering of
  `sandbox_plan` (`grants::describe`), with one line per rule-level entry
  and per allowance (`Rule n: + compose: networks [net-a]; binds
  [/mnt/media:ro] (services web)`, `Rule n: + exec into privileged
  containers`), the ops of a class listed under its `@name`, and one `Deny
  n:` line per deny rule; `base_spec_hash` (update only) is the hash of the
  spec the preview was made against. An update made with the same `id`,
  `patch` and that hash as `expected_spec_hash` stores exactly `spec`.
- **Errors:** `invalid_input` for a call that is no draft: neither or both
  of `spec` and `patch`, a `patch` or `expected_spec_hash` without `id`,
  `label`, `ttl_minutes` or `no_expiry` with `id`, a malformed `id`;
  `denied`.

### `homelab_audit_list`

- **Args:** all optional — `principal` (exact: an operator's principal name,
  a grant label or a grant id), `tool` (exact), `since` (RFC 3339 instant;
  rows at or after it), `before_id` (int; rows older than it), `limit` (1 to
  500, default 100).
- **Returns:** `{ "entries": [<row>, …], "next_before_id": <int> | null }`,
  newest first. Pass `next_before_id` as `before_id` for the next page;
  `null` means this is the last. A row is described in §Routes and
  principals, *Audit log*.
- **Errors:** `invalid_input` (`since` not RFC 3339, `limit` out of range),
  `state_store_failed`.

---

## Prompts — operators only

MCP prompts walk an operator through a sandbox grant
(`crates/hlctrl-mcp/src/prompts.rs`). `prompts/list` returns them to an
operator principal on `/mcp` when `HOMELAB_MCP_STATE_DIR` is set (an OAuth
client that `server.yaml` `principals` restricts without `admin_tools`, or
does not list, gets none, as the administration tools); to a grant
principal, or on a server without a state directory, it returns none, and
`prompts/get` of any prompt is JSON-RPC `invalid_params` "prompt not found".
A prompt returns one user message of instructions; it calls no tool itself.
Prompt arguments are strings.

### `sandbox_plan`

- **Args:** `goal` (required: what the sandboxed agent is to do), `spec`
  (optional: a grant spec as JSON text, as `homelab_grant_create` takes it).
- **Without `spec`:** instructs the model to find the exact names the goal
  touches with the read tools, propose the smallest spec (fewest ops,
  narrowest targets), choose `ttl_minutes` or `no_expiry`, set `approval`
  overrides only where needed, and get this prompt again with the spec. The
  message carries the spec's shape and the grantable tools with their
  operation keys and target kinds, read from `TOOL_OPS`.
- **With `spec`:** the server parses it as a grant spec, with the same
  validation as `homelab_grant_create` (names are not looked up). A spec that
  does not parse or validate is the prompt's error (`invalid_params`, "spec is
  not a valid grant spec: …"). Otherwise the message embeds the spec as the
  server read it and a plain-language rendering of it made by the server
  (`grants::describe`), one sentence per operation of each rule naming the
  tool that performs it and the target the rule covers, and one per approval
  override (a rule's included). Every operation is rendered as one sentence naming the tool that
  performs it and the target the rule covers. These renderings differ: a
  `path` rule listing `dataset.create` is rendered as covering the
  mountpoints a create may set; a `container` rule listing a `homelab_compose`
  operation is rendered as limited to calls naming, in `services`, the
  compose services of the covered containers (for `compose.up`,
  `compose.start` and `compose.rebuild`, the containers of the dependencies
  those services bring up must be covered too); `logs.host_read` is rendered
  as reading the node's host journal from Loki. A spec that lists an
  operation no tool performs, or one whose rule target can never cover it,
  does not validate, so the prompt's error is returned instead.

### `sandbox_launch`

- **Args:** none.
- **Message:** optionally check the draft with `homelab_grant_validate`
  (`homelab_grant_schema` describes the spec); call `homelab_grant_create`
  with the approved spec; pass the
  returned token to the devbox manager on standard input (`devbox create
  <box-spec.yaml> --grant-token -`, as the
  agent-devbox docs describe it),
  never echoing it, writing it to a file, putting it in an argument or
  repeating it; confirm with `homelab_grant_show` and `homelab_audit_list`;
  report the grant's id, label and expiry, not its token.

### `sandbox_manage`

- **Args:** none.
- **Message:** how to use `homelab_grant_list`, `_show`, `_extend`,
  `_update` (a `patch`, or a whole spec with `expected_spec_hash`, previewed
  with `homelab_grant_validate` or reviewed through `sandbox_plan`),
  `_schema`, `_revoke` and `homelab_audit_list`, and the grants' status
  reports; that an
  update or a revocation notifies the grant's open subscriptions; that destroying
  a devbox does not revoke its grant.

---

## Approval — tier: write (operators)

### `homelab_approve`

Runs a call that answered `approval_required` (§Conventions, *Approval*),
once the user approves it.

- Arguments: `approval_id` and `summary`, both required, no other: the
  `approval_required` answer's `data.approval_id` and `data.summary`, exactly
  as given.
- Carries `_meta["anthropic/requiresUserInteraction"]: true`: the client
  shows the user this call's input, the summary, and the user approves it.
  Listed, and callable, only for an operator client that can use
  `approve_tool`: its gate is `approve_tool`, or `auto` chose elicitation for
  a client in `honours_flag` and asks a summary the dialog cannot show
  whole through `approve_tool`. Anywhere else it does not exist for
  the caller (`tool not found`). It runs only a call the `approve_tool` gate
  held, never an elicitation's ask.
- The held call must have been made by the same caller (audit name and OAuth
  client), and `summary` must equal the server's byte
  for byte; otherwise `approval_mismatch`, and the call stays held. For a
  summary that differs, the answer's `data.summary` is the stored text and
  `data.mismatches_left` how many more mismatches the call survives: retry
  with `data.summary` exactly. The third summary mismatch discards the held
  call (`approval_stale`); a caller mismatch neither counts nor
  tells anything of the held call. An id
  that is not held (expired after `pending_ttl`, already used, or lost to a
  restart) is `approval_expired`.
- The held call then runs as it was made: its target is resolved again, and
  if it no longer asks what was approved it is `approval_stale` and nothing
  runs. The answer is the held call's own, with its tool's `untrusted`
  fields; its audit row is the held tool's, beside the `approved by
  homelab_approve` approval row.
- Not grantable (op `approval.approve`, category `approval`). MCP only: the
  CLI has no approval gate, as a human typed the command.

## Write tools — tier: write

Compose mutation goes through `homelab_compose` and `homelab_compose_remove`, both backed by `hlctrl-compose`'s
scheduler (the engine powering `hlctrl compose`), which sends `compose.run`
(and, for a `rebuild` with build options, `compose.build` before it) to
the node's helper, and both fixed-shape: a bounded `operation` — no per-container verbs, no passthrough. The destructive
verbs are split into their own tool, `homelab_compose_remove` (`down`, `rm`,
`rmi`), so they alone are an `always` tool: an operator's call of them
always asks (with any other reason the call finds, in one prompt), and a
grant's tool list flags them by default — Claude Code's permission rules
match tool names only, so `down` and `restart` sharing one tool would mean
sharing one approval treatment.

### `homelab_compose`

Run a compose lifecycle operation against a service's stack through the target
node's helper (`compose.run` with the project and the operation's verb; the
helper locates the project's compose files and runs `docker compose`).
Every verb that creates or starts containers (`up`, `rebuild`, `start`,
`restart`) first renders the project and applies the helper's compose check
for the caller's role (`bind_denied`, see Errors), since docker resolves bind sources again at each
start; so `start` and `restart` also need a project that renders.
For a grant token (tenant), `start` and `restart` also refuse, as
`stale_container` (path `container:<name>`), an existing container whose
compose config hash differs
from the judged render's: it was created from another config, which they
would start unjudged; `up` recreates it. With `services`, `start` compares
the containers of the named services and of every service they depend on
(compose starts those too); `restart` runs `--no-deps` and compares only the
named services'.
An operator session's (admin's) `start` and `restart` start the containers
that exist.
No verb pulls an image of its own accord or pins one: every run renders and
runs the project's own files, and a service runs the image its tag names on
the node (`pull` first to take the newest). Nothing compares an image to a
digest.

- **Args:**
  - `operation` (enum, required) — `up | start | stop | restart | pull |
    rebuild | kill`. `kill` runs `docker compose kill -s SIG<signal>` on the
    named `services`, which it requires (`invalid_input` without them, before
    anything is resolved): it signals their containers and removes nothing,
    with no dependency order and no `--remove-orphans`; it takes the project
    lock like every verb, and each container's state afterwards is reported
    (`action: killed`; `state` says whether it still runs, e.g. after `HUP`,
    `STOP` or a handled `TERM`). `pull` runs `docker compose pull` (images only; no container is
    recreated) and acts on exactly the named `services`, or every service when
    none is named. `rebuild` runs `docker compose up -d --build`: it rebuilds
    the images of services with a `build` section (layer cache in use, base
    images not refreshed) and recreates changed containers; like `up` it
    renders the project and applies the helper's compose check first (the build
    context included), and it brings the dependencies of the named services up
    with them. With `no_cache` and/or `pull` it first runs `docker compose
    build [--no-cache] [--pull]` (the named services with
    `--with-dependencies`, or the whole project; naming `services` needs
    Docker Compose 2.24.0 or newer on the node) as the helper's `compose.build`
    with the same pre-check and bind check as the `up`, and stops at the
    build's exit status when that fails, before any container is touched;
    the `up -d --build` (a separate `compose.run`) then recreates containers
    from the fresh images. Both calls are made in one helper lock session
    holding the project's exclusive lock, so no file write or other compose
    operation lands between the build and the `up`; the session waits up to
    30 seconds for the lock, as a single operation does, and a busy project is
    `locked` (`stage: build`) with nothing run. `up`
    always runs `docker compose up -d` — there is no `pull` or `build` flag on it. `down` has its own tool, below, and `rm`/`rmi` have
    theirs (`homelab_compose_remove`); `hlctrl compose check` is
    `homelab_check`.
  - `service` (required), `node` (optional — required if ambiguous).
  - `services` (array of strings, optional, default empty = every service of
    the project) — limit the operation to these services of the compose
    project `service` resolves to (`compose.run`'s `services`, 1 to 64 names).
    Each name is checked before any node is asked: a wildcard, a name that
    does not match `[A-Za-z0-9][A-Za-z0-9._-]*` or is longer than 64 bytes, or
    more than 64 names, is `invalid_input`. The helper keeps the same limit
    of 64 names as defence in depth. The helper
    resolves each name against the project's own compose config with every profile
    enabled, so a service gated by `profiles:` is addressable: a name the
    project does not have is `not_found` (`data.target` the name) and nothing
    runs. When a named service is gated by a profile, the run enables
    (`--profile`) the profiles the named services are gated by, the profiles
    the project's default (`COMPOSE_PROFILES`) already enables, and those of
    services an enabled service requires; an optional (`required: false`)
    dependency is enabled only when the default enabled it. A call without
    `services`, or naming only ungated services, enables none beyond the
    project's default, so profiled services stay out of a whole-project run. `restart` with `services` runs `restart
    --no-deps`: only the named services restart. The response echoes
    `services` when given. A grant whose rules cover the
    project's containers rather than the project must name its services
    here (§Routes and principals, *Compose: a project or its services*); for it a
    service with no container is `forbidden_by_grant`.
  - `signal` (enum, optional, `kill` only) — `KILL | TERM | HUP | INT | USR1 |
    USR2 | STOP | CONT`, default `KILL`. No number, `SIG` prefix or other name
    is accepted. Given with any other operation it is `invalid_input`. The
    response echoes it for a kill.
  - `force_recreate` (bool, optional, default `false`, `up` and `rebuild`
    only) — adds `--force-recreate` to `docker compose up -d`, recreating the
    targeted containers (the named `services`, or the project's) even when
    their configuration and image are unchanged. It travels as the optional
    `force_recreate` field of the helper's `compose.run`, which the helper
    refuses for any other verb. Given with any other operation it is
    `invalid_input`, before any node is asked. The response echoes it when
    set. Applies to the operator and to a grant alike (a grant's
    `compose.up` / `compose.rebuild` covers it; it adds no new reach).
  - `no_cache`, `pull` (bool, optional, default `false`, `rebuild` only) —
    build without the layer cache (`--no-cache`) and always attempt to pull
    newer base images (`--pull`) before the containers are recreated. They are
    typed fields of the helper's `compose.build`, which turns each into a
    static argv word; `compose.run` carries no such field, so a plain
    `rebuild` is one `compose.run` exactly as without the options. A helper
    that does not serve `compose.build` refuses the build step (`unsupported_operation`,
    `stage: build`, with a `hints` entry for rule `compose.build` that says to
    update the node's helper with `homelab_helper_update`) and nothing runs;
    every other operation still works against it. A grant covering `compose.rebuild` covers the build step too: `compose.build`
    is a helper op, not an operation key. Given as `true` with any other
    operation they are `invalid_input` before anything is resolved, naming the
    option that was set. The response echoes each that was set, on success and on
    every failure body.
  - `reason` (string, optional unless `server.yaml` sets `require_reason` for
    the op, and always for a grant; no op requires one by default) — the
    summary of the changelog entry (below).
  - `changelog` (bool, optional) — omitted, the op's default: `up`, `rebuild`
    and `kill` are recorded when a `reason` is given, and the routine `start`,
    `stop`, `restart` and `pull` only with `true`, unless the owner's
    `server.yaml` `changelog` setting for the op says otherwise. `true` records
    the entry (an owner's `never` still wins); `false` writes none, and
    `reason` is still required where the policy requires it (§Conventions,
    *The automatic changelog entry*). Operator principals only: a grant's call
    with `false` is `invalid_input`.

- **Reason gate:** resolved through the policy engine (§Configuration) before
  the op ever runs; `reason_required` if missing and required.

- **Progress:** when the request carries `_meta.progressToken`, the tool sends
  `notifications/progress` for that token while compose runs (operator and
  grant callers alike; every other tool's heartbeat is under *Sessions and
  long calls*): one when the run
  starts (`compose.<op>: started`), one per compose progress record at most
  every 2 s (`compose.<op>: <phase>[ <percent>%] (<n> progress records,
  <secs>s)`, `phase` one of `pulling`, `downloading`, `extracting`,
  `building`, `creating`, `recreating`, `starting`, `restarting`, `stopping`,
  `removing`, `waiting`, `working`), and a heartbeat (`compose.<op>: still
  running (<secs>s, <n> progress records)`) after 15 s with nothing sent, so a
  long, quiet pull keeps resetting the client's idle timer. `progress` counts
  all of the call's notifications, this tool's and the generic heartbeat's; there is no `total`. A message never carries compose's
  own output, progress text or image names. Notifications stop when the run
  ends; without a token none are sent. A client that times out the call has
  not cancelled it: the operation goes on, and may succeed, so check
  `homelab_status` before retrying.

- **Changelog:** after a *successful* op that is recorded (§Conventions, *The
  automatic changelog entry*), the tool calls the same `changelog_add` core
  function `homelab_changelog_add` uses with `summary: reason`, `nodes:
  [node]`, `tags: ["docker", <operation>]`, and a body built from the run's
  result (`hlctrl_compose::outcome::changelog_body`, the same on both edges):
  the project and node, the services the run was limited to (when it was),
  and a table of each container's name, compose service, action (with its
  completion when the action did not finish) and the state the node reports
  for it afterwards (`gone` when it no longer exists, `unknown` when it could
  not be read). Compose's own output, its messages and `reported` are never
  in it. A changelog failure does **not** fail the op (it already happened) —
  it's reported in the `changelog` field of the result.

- **Returns** (on success — `result.success` true):

  ```json
  { "ok": true, "operation": "up", "service": "webapp", "node": "box1",
    "exit_code": 0, "stdout": "...",
    "containers": [
      { "name": "webapp-web-1", "service": "web", "action": "recreated",
        "completion": "done", "reported": ["Recreate", "Recreated", "Starting", "Started"],
        "state": { "status": "running", "health": "starting", "exit_code": 0,
                   "restart_count": 0, "started_at": "<RFC 3339 UTC>" } },
      { "name": "webapp-db-1", "service": "db", "action": "unchanged",
        "completion": "done", "reported": ["Running"],
        "state": { "status": "running", "exit_code": 0, "restart_count": 0,
                   "started_at": "<RFC 3339 UTC>" } }
    ],
    "duration_ms": 4213,
    "changelog": { "logged": true, "file": "changes/YYYY-MM-DD-....md" } }
  ```

  `containers` is what this run did to each container compose reported on, and
  where each one stands now. It is not a count and not a diff of the node's
  containers: a container another actor touched during the run does not
  appear unless compose reported on it.

  - `action` is `created`, `recreated`, `restarted`, `started`, `stopped`,
    `removed`, `killed` (sent a signal by `kill`), `unchanged` (already running; compose left it alone) or
    `unknown`. It is derived from the *set* of progress records compose
    emitted for the container (`hlctrl_compose::outcome::action_of`), not the
    last one: a recreate and a plain start both end in `Started`. After
    editing a compose file, `up` leaving a service `unchanged` means the edit
    was not applied to it. The wording is compose's, not a documented
    contract; a word the mapping does not recognise yields `unknown`, never a
    guess, and `reported` always holds compose's own words for the container.
  - `completion` is `done`, `incomplete` (compose began a step it never
    finished, e.g. a start that failed) or `error` (compose marked a record
    `Error`).
  - `state` is read through the helper after the run (`docker.ps` for the
    project, then `docker.container_detail`): `status` as docker reports it,
    `health` (`starting`, `healthy`, `unhealthy`; absent without a
    healthcheck), `exit_code`, `restart_count` (docker's restart-policy
    counter, not compose restarts) and `started_at`. It is absent for a
    container that no longer exists (`removed`). A failed lookup leaves
    `state` absent and puts the error, in the standard envelope, in
    `state_error`; it never fails the operation. `state` can be mid-transition
    (`health: "starting"`); it is not waited on.
  - `service` is the container's compose service label, read from `docker.ps`;
    absent when the container no longer exists (`removed`).
  - An empty list means compose reported no container activity (`pull`, `rm`
    with nothing stopped).
  - A failed run (`ok: false`, `exit_code` non-zero) carries the same
    `containers` list, so the caller sees which container did not finish. Each
    entry has `name`, `service`, `action`, `completion`, `state` and
    `state_error`, but no `reported`: compose's own words are compose-command
    output, which a failure does not echo (they stay in the server log).

  **`image_status` (`pull` only).** A pull changes images, not containers, so
  `containers` is empty for it. `image_status` answers the question that
  follows a pull: *if `up -d` ran now, which containers would end up on a new
  image?* The key is absent for every other operation.

  ```json
  "image_status": { "containers": [
    { "name": "monitoring-grafana-1", "service": "grafana", "stale": true },
    { "name": "monitoring-loki-1", "service": "loki", "stale": false }
  ] }
  ```

  - `stale: true` — the running container was started from an older image than
    the local image for the reference the container was created with (not the
    compose file's current text: a tag edited but not yet applied is not seen);
    `up -d` would recreate it.
    `stale: false` — it is current. Every checked running container is listed.
  - A container whose check failed has no `stale` and carries `error` (standard
    envelope); the others are still checked. If the project's containers could
    not be listed at all, `containers` is empty and `error` is set on
    `image_status`. Neither fails the pull.
  - It is the state *now* (the same comparison as `homelab_check`'s `is_stale`,
    without the registry step), not what this pull changed: a container already
    behind before the pull is `stale: true` too.
  - Not covered: containers that are not running (`up` would start them on the
    local image) and recreation for a config change (only image-driven). A
    digest-pinned reference resolves to the same image, so it reads as
    current. With `services`, only those services' containers are listed (and
    only those are inspected).
  - A failed pull (`ok: false`) carries `image_status` as well. The CLI
    (`hlctrl compose pull`) carries it in its `--json` output and does not
    render it for a terminal.

  `changelog` is one of: `{"logged": true, "pushed": true, "file": "..."}` on a
  successful changelog write, `{"logged": true, "pushed": false, "queued": true,
  "file": "...", "queue_id": "...", "error": "..."}` when the state repo could not
  be reached and the entry was queued for a later push (§Conventions, *The
  automatic changelog entry*), `{"logged": false, "error": "..."}` if it failed, or
  `{"logged": false, "reason": ...}` with `suppressed` (`changelog: false`),
  `policy` (the owner's `never`), `no reason` (`reason` omitted or blank) or
  `routine` (a routine op without `changelog: true`), the first that applies
  (§Conventions, *The automatic changelog entry*).

  The success body also carries `dropped_lines` (when non-zero), `note` (an
  `rmi` that could not enable every profile),
  `image_status` (`pull`), `stage` (`up`, for a `rebuild` with build options),
  and the request's `services`, `signal`, `no_cache`, `pull` and
  `force_recreate` when given.

- **No matching containers.** For `start`, `stop`, `restart`, `kill` and `rm`
  (the last through `homelab_compose_remove`) that name `services`, a run in
  which compose reports no container activity and none of the named services
  has a container in the project is not a success: the body is
  `{"ok": false, "error": "no_matching_containers", "reason":
  "no_matching_containers", "services": [...], "message": ...}` (`HlError::NoMatchingContainers`),
  nothing was acted on and no changelog entry is written. A named service that
  has a container (a `stop` of one already stopped reports nothing and stays ok)
  and every run that names no services (a whole-project `rm` or `down` of a
  project whose containers are already gone) stay ok; `up`, `rebuild`, `pull`,
  `down` and `rmi` are never judged this way. Applies to the operator and to a
  grant alike.

- **Gate errors** (standard `{ "error": "<code>", ... }` envelope, before the
  op ever runs): `reason_required`.

- **Target-resolution errors** (same envelope, before the op runs):
  `not_found`, `ambiguous` (+`candidates`), `unknown_node`, `unreachable`
  (querying a node to locate the service failed), and — for a malformed
  `service` string (empty, longer than 64 characters, a leading `-`, or a
  character outside `[A-Za-z0-9._-]`) — `invalid_input`.

- **Grants:** the op is `compose.<operation>` (`compose.up`, `compose.start`,
  `compose.stop`, `compose.restart`, `compose.pull`, `compose.rebuild`,
  `compose.kill`); a rule names a `project`, `root` or `node` target, or a
  `container` target when the call names `services` (§Routes and principals,
  *Compose: a project or its services*). The tool carries no approval flag.

- **Content approval.** An operator's `up` and `rebuild` dry-run the project
  first and ask about new out-of-scope items a trigger fires for
  (§Conventions, *Content approval*); declined, nothing runs
  (`approval_declined`). `start` and `restart` run the containers that exist
  and deploy nothing new: they ask nothing, and neither they nor the helper
  record anything in the baseline. An operator's `up` or `rebuild` (admin)
  records in the baseline the items of the services it deploys; the approved
  items are then added on top (`compose.baseline_add`, which also covers a
  profiled service the run did not enable), and the success body carries
  `baseline` (`{"added", "created", "changes"}` or `{"error"}`; `changes` are
  the structured changes `homelab_compose_baseline_set` returns) when
  something was asked. An operator's `up` or `rebuild` then copies the
  project's baseline record to the history in git and carries `history`
  (§`homelab_compose_baseline_set`, *History*), whether or not anything was
  asked. `stop`, `kill` and `pull` render nothing. A tenant's
  run is judged by the helper alone and never changes the baseline: it reads
  it as the ceiling it may work up to (`homelab_compose_baseline`).

- **Compose standards.** While the standards are on, `up` and `rebuild`
  dry-run the project for the caller's role first (§Conventions, *Compose
  standards*; an operator's content approval reuses that render): a grant
  with an error finding is refused `denied` (rule `standards`) and nothing
  runs; an operator's body (success or compose failure) carries `standards`.

- **CLI.** `hlctrl compose <up|start|stop|restart|pull|rebuild|kill> <service>
  [--node <name>] [--services <a,b>] [--signal <SIG>] [--no-cache] [--pull]
  [--force-recreate] [--reason <text>] [--changelog | --no-changelog]`. It
  takes the same `operation`,
  `services`, `signal`, `no_cache`, `pull` and `force_recreate` rules and refusals as the tool,
  and reports `no_matching_containers` as a failed target with a non-zero exit;
  `--node` with no service, `--all-nodes`, `--include` / `--exclude` (an invalid
  glob in either is refused before any node is asked, never skipped),
  `--concurrency`, `--node-concurrency`, `--no-tui` and `--json` (NDJSON
  `RunEvent`s) exist only on the CLI, which also runs `check` and
  `standards` (`homelab_compose_standards`); `up` and `rebuild` print the
  standards findings to stderr first and are never refused one. `--services`
  needs a `<service>` target. The CLI prints the run's real output rather than
  the tool's `containers` body.

- **Self-target** — `self_target`, same envelope, raised after discovery and
  before any `compose.run` is sent (see *Self identity*). Tenant: any
  discovered match is the project named by `HLCTRL_MCP_SELF_PROJECT` on
  `HLCTRL_MCP_SELF_NODE`, for every `operation`, including `down`, `rm` and
  `rmi` via `homelab_compose_remove`. Admin: the resolved project is the
  server's own and the operation is a lifecycle verb that touches its own
  service (`HLCTRL_MCP_SELF_SERVICE`; every lifecycle verb while unset);
  `pull`, and lifecycle verbs on its other services, ask for approval
  instead.

- **Self-network** — `self_network` (`data` `{node, project, op, reason,
  networks}`), for every caller, raised after discovery and before any
  `compose.run`: on the server's own node, an `up` or `rebuild` that would
  recreate, or a `down` or `rmi` that would remove, a network the
  server's own container is attached to, or one where that cannot be ruled
  out (`reason: unknown`). See *Self identity*.

- **Helper-call failures** mean compose never ran (the helper's `compose.run`
  takes the project's lock itself, before running compose), and split by
  shape:
  - `lock_acquire_failed` — the helper could not take the project lock for
    a reason other than another holder (its `lock_violation`). Only that:
    this does **not** use the standard error envelope: it is a normal
    (`ok: false`) tool result carrying `operation`, `service`, `node`,
    `exit_code` (`-1`), `duration_ms`, `error: "lock_acquire_failed"`, and
    `message` (the underlying error verbatim, with its causes).
  - Every other failure of the call goes through the standard error
    envelope with its own code: `locked` (+`holders`) when the project lock
    is held by another operation; `unreachable` when the node was not
    reached (with `outcome_unknown` when the connection was lost mid-call);
    `helper` with `kind: helper_unavailable` when the node has no helper
    listening; `denied` (+`rule`) when the helper's policy refuses the
    project; `not_found` for a project the helper does not know; `helper`
    with its `kind` for anything else — notably `bind_denied` (the helper's
    compose check refused the project for the caller's role, `data.violations`
    naming each service, path and rule, and for a tenant the refused `item`;
    see Errors); `validation_failed` when
    `docker compose config` refuses the project. Compose-command output remains
    redacted to the server log; these are hlctrl's own diagnostics and are
    not.

- **Compose-command failure** (the op ran but `docker compose` exited
  non-zero or was killed): also an `ok: false` tool result, not the standard
  error envelope: `{ "ok": false, "operation", "service", "node", "exit_code",
  "duration_ms", "error": "compose operation failed; check server logs for
  details" }`. That `error` value is a fixed human-readable message, not a
  stable code — `stdout`/`stderr` from the compose command are deliberately
  **not** returned to the client (they may contain internal hostnames, paths,
  or registry URLs); the real detail is logged server-side at `warn` level.
  The body echoes the request's `services`, `signal`, `no_cache` and `pull`
  when given. For a `rebuild` with build options it also carries `stage`:
  `build` when the separate build failed (the `up` was not sent and no
  container was touched), `up` when the build succeeded and the `up` failed;
  the success body carries `stage: up`. `stage` is absent for every run
  without a separate build. The call-failure shapes above (the standard
  envelope and `lock_acquire_failed`) carry `stage` and the echoed options
  as well.

- **Secret scrub.** The helper replaces every known secret value of the
  project (its set as for `homelab_logs`) by `<redacted>` in compose's stdout
  and stderr as they stream (after its stderr redaction of dotenv parse
  errors), and in the errors it returns (`validation_failed` stderr,
  `bind_denied` paths and items); `compose.config`, behind the compose
  validation of the file tools, scrubs its `error`, host paths, refusals and
  items the same way and reports `redactions`; `homelab_compose_baseline`'s
  items are scrubbed the same way, each value also matched in the
  JSON-escaped form the baseline store keeps an unjudged key's value in. For
  an operator the set also holds every `env_file` the compose files name in
  another directory's `secrets/` (compose's own errors can quote a line of
  one). A grant's compose files are its own to write, so of such a file its
  set holds only what the project's containers hold, as for `homelab_logs`
  (naming a file adds none of its other values); its compose check refuses
  the file before compose reads it in any case. The CLI shows the scrubbed
  output. A project whose set cannot be established (an entry directly in a
  `secrets` directory unreadable, more than 16 MiB of values) is refused before
  compose runs. Best-effort against re-encoded output.

- **Limits.** Every compose child the helper runs is killed after a time
  limit and an output cap: `build` (`compose.build`), `up`, `pull` and
  `rebuild` (they may build or pull images) after 2 hours, every other
  operation after 1 hour; any of them after 64 MiB of output (stdout and
  stderr together). The call then fails with the helper's `limit_exceeded`
  (`data.limit` `child_timeout_ms`, `child_stdout` or `child_stderr`) and the
  project lock is released. The server keeps the last 2000 lines of each of a
  run's stdout and stderr for the result and its log entry (the response's
  `stdout` is that tail, and the success body carries `dropped_lines`, the
  number of older lines left out, when it is not zero); the CLI event stream
  carries every line.

### `homelab_compose_baseline`

Reads a compose project's baseline: the **ceiling** the owner set for each
service, the out-of-scope items (binds, networks, capabilities, devices, ...)
a tenant may work up to and an operator is not asked about again
(§Conventions, *Content approval*). Never writes.

- **The ceiling.** A tenant's run reads it and never changes it: a tenant may
  run with less than the ceiling (drop a bind, a capability, a device,
  `privileged`) and put the item back in a later run without asking, and is
  refused anything beyond it. An elevated item is admitted only while the
  service's definition is the one recorded with it (see `definition_digest`),
  so restoring it in the approved definition passes, and restoring it while
  another definition field is changed is refused until that field is back.
  Only an operator changes the ceiling: an `up` or `rebuild` records what it
  deploys, an approval adds the approved items, and
  `homelab_compose_baseline_set`, `_add` and `_remove` change it on purpose.
- Arguments: `service` (a project, service or container name, resolved as for
  `homelab_secret_list`), `node?`.
- The node's helper answers `compose.baseline` for the caller's role: the
  admin for an operator, a tenant confined to the resolved project for a grant
  (the helper refuses any other project too).
- **Returns:** `{ "node", "project", "exists", "origin", "updated"?,
  "project_items", "services" }`. `exists: false` is a preview: no record yet,
  and the view is what seeding it from the project's running containers would
  record (no elevated item, so no definition digest; no project items). `origin` is `admin_run`
  (an operator wrote it) or `seed`; `updated` is RFC 3339 UTC, absent for a preview.
  `project_items` are the project-level items (network and volume
  definitions, top-level keys, include and extends files); `services` maps
  each compose service to `{ "definition_digest"?, "built", "items": [{ "item",
  "elevated" }] }`, each `item` tagged by `kind` (`bind`, `network`, `cap`,
  `privileged`, ...), `elevated` when it is root-equivalent on the node or
  reaches the host (a bind outside the node's roots included), and
  `definition_digest` present when the service holds an elevated item (it
  stays the tenant's only while the definition keeps that digest and the
  service runs a registry image; an admin is not held to it). The `item` objects
  are the names `homelab_compose_baseline_add` and `_remove` take.
- **Secret scrub.** Every text the items carry (an unjudged key's value, a
  definition's options, a bind source) is scrubbed by the helper with the
  project's set, as `homelab_compose`'s output is; an unjudged key's value is
  stored as canonical JSON, so each value is also matched in its JSON-escaped
  forms. A set the helper cannot establish refuses the read.
- **Errors:** `not_found` for a project the node does not define; a grant
  outside its rules is `forbidden_by_grant`; the helper's `conflict`
  (`baseline_unreadable`) for a record it cannot read.
- Tier: base, read. Mode `never` (no approval). Op `compose.baseline`,
  grantable on a `project`, `root` or `node` target. Policy key
  `compose.baseline`, no reason required.
- **CLI.** `hlctrl compose-baseline <SERVICE> [--node <name>] [-o json]`, over
  the same `hlctrl_core::compose_baseline::baseline`, for the admin. The table
  prints the record's state, then the project items and each service's items
  (`elevated` marked), escaped for the terminal; `-o json` is the tool's body.

### `homelab_compose_baseline_set`, `_add`, `_remove`

An operator's own changes to a project's baseline (the ceiling of
`homelab_compose_baseline`). Operators only: the ops are not grantable, a grant
neither sees the tools nor can be given them (`forbidden_by_grant`), and the
helper refuses a tenant role (`denied`, rule `admin_only`).

- **`homelab_compose_baseline_set`**: the service's current rendered
  definition becomes its ceiling, replacing its entry. The project is rendered
  with every profile enabled and judged for the admin (the floor refuses what
  no caller may run); the service's entry becomes the out-of-scope items that
  render holds for it, with the definition digest when one is elevated, so a
  tenant keeps an elevated item only while the service keeps the definition
  recorded with it. Use it after changing a service the owner set up. Nothing is run.
  Other services' entries and the project items stay.
- **`homelab_compose_baseline_add`**: one item joins the ceiling.
- **`homelab_compose_baseline_remove`**: one item leaves it, "we don't need
  `allow-sudo` any more". The item must be exactly one the record holds
  (`not_found` otherwise, also when the project has no record); nothing is
  rendered or seeded. An entry left with no item is removed; one left with no
  elevated item loses its definition digest.
  **Without `item`** (and with `node`), for a project that **no longer
  exists** on that node (a torn-down project's record outlives it, and the
  tools above answer `not_found` for a project nothing matches), it forgets
  the project's **whole** record: the helper's `compose.baseline_forget`
  (admin only, under the project's lock; it first checks that no directory
  defines the project, else `conflict`, reason `project_exists`, and nothing is
  removed) deletes the node's record, and the copy in the baseline history
  (below) is removed from git. `service` is then the project's name. It asks
  no content question (no item is added to a ceiling: the record of a project
  that is gone holds one nobody can use), and the preview and `expect` plan
  of the item form do not apply. A project exists only when a project of
  exactly that name (the compose project label) is on `node`: another
  project's service, container or image that carries the name does not keep it
  alive, and never makes it ambiguous; the refusal for an item-less call on a
  project that exists names that project. An OAuth client restricted by
  `principals` whose rules list the op on no such `node` is refused
  (`forbidden_by_grant`) before the node is asked, and a project outside its
  rules is refused as for every project tool. A `node` that cannot be reached is
  `unreachable`, never "gone". The result is `{ "node", "project", "removed", "changelog",
  "history" }`: `removed` is false when the node held no record (a repeat), `history`
  is `removed`, `unchanged` or `pending` as below. A grant never reaches it
  (`forbidden_by_grant`); a teardown by an operator does this itself.
- Arguments: `service` (the project, service or container name that locates
  the project, as for `homelab_compose_baseline`), `compose_service?` (the
  compose service whose entry changes; default `service`; leave out for a
  project item), `item` (`add` and `remove`: the item object exactly as
  `homelab_compose_baseline` reports it, e.g. `{"kind": "cap", "name":
  "SYS_ADMIN"}`; a member its kind does not take is `invalid_input`, not
  dropped; a project item takes no `compose_service`, and one given with it is
  `invalid_input`; the CLI refuses it alike; required for `add`, and for
  `remove` of an item: an `item` for a project that no longer exists on `node`
  is `invalid_input` ("the project no longer exists on NODE; omit item to
  forget its baseline record"), and none for one that exists is too),
  `node?`, `reason?`,
  `changelog?` (§Conventions: omitted, the op's default; `true` records the
  entry; `false` writes none, operators only).
- **Flow.** The helper op is first asked with `dry_run` for the changes it
  would make. A change that would change nothing answers `changed: false` and
  asks nothing. Otherwise the operator is asked **once**, and the summary
  lists the items that would join the baseline (grouped per service, elevated
  ones marked) and those that would leave it (and that the definition pin
  moves; the items a created record is seeded with come first, marked
  `[seeded from the running containers]`); a change that adds more items than one summary shows is refused
  before the owner is asked, and nothing is written (`approval_unavailable`,
  `too_many_items`: add them in smaller steps). Declined or cancelled, nothing is written
  (`approval_declined`). Approved, the op runs and its changes are returned:
  it is asked of the helper with the preview's `plan` (a digest of the
  changes and of the records they leave) as `expect`, and the helper
  recomputes it under the project's lock and writes only if it is the same, so
  what is applied is what the owner was shown; a compose file or record that
  changed in between is the helper's `conflict` (reason `changed`), nothing
  is written, and the call is made again.
  A changelog entry (area `baseline`, op `set`, `add` or `remove`, subject
  `<project>/<service>`; op `forget`, subject `<project>`, for the item-less
  form) is written when `reason` is given.
- **Returns:** `{ "node", "project", "created", "changed", "changes": [{ "node",
  "project", "service"?, "added": [{ "item", "elevated" }], "removed": [{
  "item", "elevated" }], "repinned"?, "reason"? }], "changelog"?, "history"? }`.
  One change per scope that differs: each service, and the project's own items
  (`service` absent). `repinned` is true when the service's recorded
  definition digest changed. `created` is true when the project had no
  readable record: it was seeded from the running containers (no elevated
  item) first, and the seed comes first among the changes, one entry per scope
  with `seeded: true` and its items as `added`, ahead of the call's own.
  `history` is absent when nothing changed; see **History** below.
- **History** (operators and the CLI; a grant never reaches these tools). The
  node's record stays authoritative for enforcement; the server also keeps a
  copy in the state repo, `baseline/<node>/<project>.json`, one commit per
  change, so how a ceiling came to be reads from `git log -p`. After a change
  these tools made, and after an operator's approved `homelab_compose` `up` or
  `rebuild`, `homelab_file_edit`, `homelab_file_write`, `homelab_secret_wire`
  or `homelab_compose_run` that recorded items (their `baseline` is set), and
  after any operator `up` or `rebuild` (which records the render it ran, with
  or without a `baseline` field), the server reads the project's whole record
  (`compose.baseline`), renders it as stable JSON (keys sorted, no
  timestamps, one trailing newline) and commits it only when it differs from
  what git holds. The commit message is `baseline(<node>/<project>): <summary>`
  (`record created (N items)`, `+A -R items`, `record rewritten (no item
  changed)`, `record removed`), the items that joined (`+`) and left (`-`),
  then `reason: <the call's reason, or (none given)>` and
  `tool: <the tool or hlctrl command>`. It is **best effort**: the change already
  happened on the node, so a record that cannot be read, scrubbed, committed
  or pushed (git unreachable, the remote's hook, a lost push race) never fails
  the call. The result carries `history`: `{"status": "committed", "path",
  "redacted"?}` (`redacted` counts values the controller masked, below),
  `{"status": "unchanged"}` (git already holds the record), `{"status":
  "removed", "path"}` (the file was removed: a project's record was forgotten,
  or a reconcile found the node reports none; `unchanged` when git held no
  file), or `{"status":
  "pending", "reason", "kind"}` (not in git yet; `kind` is the failure's error
  code, as `unreachable`, `write_refused` or `schema` for the remote's
  pre-receive hook). A pending history is committed by the next
  **reconcile** (a pending *removal* is not: a reconcile keeps the file of a
  project the node does not define; repeat the item-less
  `homelab_compose_baseline_remove`, which removes it); the server runs one in the background at start, after the
  first pull and the node reconciles (it never delays or fails startup), runs
  one again while a `pending` it reported is outstanding (every minute,
  backing off to half an hour while the state repo stays unreachable, until a
  reconcile commits everything), and `hlctrl state sync-baselines` runs one on
  demand. A tenant's own run
  changes the node's record only by seeding it the first time; that copy
  also waits for a reconcile. The file's path and the commit go through
  `GitRepo::land_tool_commit` under the `baseline/` area alone (any other
  path is `write_refused`), serialised behind one lock in the process; a
  push of `baseline/` only is pulled by the webhook and never applied.
  **No secret value reaches git.** The record is read through
  `compose.baseline`, which the helper scrubs with the project's exact-match
  secret set; the rendered text then passes `secret.scrub` once more (a scrub
  that fails or is incomplete commits nothing: `pending`); and the free-form
  values an item carries (an unjudged key's value, a network definition's
  options) are masked as `<redacted>` when their key name or shape says
  secret. The scrub is exact-match and best effort, as for every tool's
  output.
- **Errors:** `not_found` (a project or service the node does not define; an
  item the record does not hold; a project nothing matches, with no `node`
  to forget its record on), `validation_failed` (a project that does
  not render, `set` and `add`), `schema` (an item that does not fit its
  scope), `invalid_input` (a malformed item or service name, or a
  `compose_service` given with a project item or without an `item`; an `item`
  for a project that is gone, or none for one that exists; a `service` that is
  no project name in the item-less form), the approval's errors,
  `locked`, the helper's `conflict` (reason `changed`: the compose files or
  the record changed after the owner approved; nothing was written; reason
  `project_exists`: the item-less form for a project a directory still
  defines).
- Tier: write, mode `always` (handler-gated: the tool asks once, from its
  handler, with the changes in the summary). Ops `compose.baseline_set`,
  `compose.baseline_add`, `compose.baseline_remove`, target `project`, not
  grantable (the item-less form is `compose.baseline_remove` too, and the
  helper op behind it, `compose.baseline_forget`, is ungrantable). The helper
  takes the project's EX lock.
- **CLI.** `hlctrl compose-baseline-set SERVICE [--compose-service NAME]
  [--node NAME] [--reason TEXT] [--changelog | --no-changelog]`, `hlctrl
  compose-baseline-add SERVICE --item JSON [--compose-service NAME]
  [--node NAME] [--reason TEXT] [--changelog | --no-changelog]` and `hlctrl
  compose-baseline-remove` (same arguments; `--item` is optional there: without
  it, with `--node`, for a project that no longer exists, it forgets the
  record as the tool does, with the same refusals and the result's `removed`
  and `history`, the table's lines `baseline record removed` and
  `history: removed PATH`), over the same
  `hlctrl_core::compose_baseline::{set, add_item, remove, forget}`, always as the
  admin. The CLI asks nothing (the owner is at the terminal), makes the change
  without the preview (so with no `expect`), and prints the tool's body
  (`-o json`) or a table whose blocks list the items added (`+`) and removed
  (`-`), the seed of a record it created first, marked. The
  history is written through the CLI's own state clone with the same
  `hlctrl_core::baseline_history::record`; an admin `hlctrl compose up` or
  `rebuild` writes it the same way (a pending one is a warning on stderr).
  `hlctrl state sync-baselines [--node <name> | --all-nodes]`
  (`hlctrl_core::baseline_history::reconcile`) brings the whole history up to
  date: it fetches the remote once, compares every project's record with that
  tip, and takes the clone's write lock (which stalls the tools that read the
  clone) only to commit a project that differs; for each enabled node with a
  helper it commits every project's record that git lacks or holds
  differently, **removes** the file of a project whose
  node reports no record (`compose.baseline` answers `exists: false`; a
  project the node does not define at all is kept: its file goes only through
  the item-less `homelab_compose_baseline_remove`, or a teardown), skips a node it cannot
  reach with a warning and goes on, and prints a line per node and per project
  that was not already in git (`-o json`: the report, `{"nodes": [{"node",
  "status": "done", "projects": [{"project", "history"}]} | {"node", "status":
  "skipped", "reason", "kind"}]}`). Exit status 1 when a node was skipped or a
  project is still pending. It is CLI only, with no MCP tool: a maintenance
  command for the workstation that owns the clone, like `hlctrl state sync`;
  the server reconciles itself at start and after each change.

### `homelab_compose_standards`

Checks compose projects against the homelab compose standards (§Conventions,
*Compose standards*) as they stand on the node. A read: it refuses no one.

- Arguments: `service?` (a project, service or container name, resolved as
  for `homelab_compose_baseline`), `node?`. With `service`: that one project
  (`node` only to pick among nodes). Without: every compose project on
  `node`, or on every helper node; for a grant, only the projects its
  `compose.standards` rules cover, on the nodes they name, each judged with
  the compose allowance the grant gives that project alone, as the
  single-project form is. An OAuth operator restricted by `principals` is
  limited to the nodes and projects its rules cover; an unrestricted
  operator is not limited.
- Each project is dry-run by its node's helper (`compose.config`, every
  profile enabled) with the caller's role, then checked
  (`hlctrl_core::standards::project_report`).
- **Returns:** `{ "enabled", "projects": [{ "node", "project", "checked"?,
  "findings"?, "summary"?, "drift_error"? }], "errors": [{ "node",
  "project"?, "error" }] }`. Besides the file findings, each running
  container whose live endpoint `GwPriority` on a network differs from what
  the network expects is a finding of kind `drift` (`container`, `network`,
  `expected`, `actual`, `source`; read with `docker.container_detail` for
  the caller's role, `hlctrl_core::standards::drift::gw_priority_drift`);
  `drift_error` says why the containers could not be read. An engine older
  than 28 reports no `GwPriority`, and its endpoints are not judged. A
  running container whose health is `unhealthy`, or that reports no health
  at all unless its service is a commented `disable: true` opt-out, is a
  `drift` finding of rule `standards:healthcheck` (from the same
  `docker.container_detail` read, `drift::container_drift`; one still
  `starting` is not judged).
  `checked`, `findings` and `summary` are absent while the standards are off
  (`enabled: false`, and then nothing is asked of any node when no `service`
  is named). A project that does not render, or a node that could not be
  asked, is an `errors` entry; a project directory with no compose file yet
  is skipped.
- **Errors:** target resolution (`not_found`, `ambiguous`) with `service`;
  `unknown_node`; a grant outside its rules is `forbidden_by_grant`.
- Tier: base, read. Mode `never` (no approval). Op `compose.standards`,
  grantable on a `project`, `root` or `node` target. Policy key
  `compose.standards`, no reason required.
- **CLI.** `hlctrl compose standards [SERVICE [--node N] | --node N |
  --all-nodes] [-o json]`, over the same `project_report`, for the admin. The
  table prints each project's summary, then one `warning:` (or `excepted:`)
  line per finding with its quoted line, escaped for the terminal; `-o json`
  is the tool's body. It exits 1 when a project could not be checked, never
  for a finding. `hlctrl compose up` and `rebuild` print the same lines to
  stderr before they run, and `hlctrl file-write`, `file-edit` and
  `secret-wire` print a compose file's findings to stderr (their `-o json`
  body carries `standards`); none of them is refused a finding.

### `homelab_compose_remove`

Take down a service's compose project, or remove its containers or its
containers and images, through its node's helper. Shares its implementation with `homelab_compose`
(same target resolution, lock handling, progress notifications, auto-changelog and error shapes above)
except for its verbs and its approval mode (`always`). The helper locates the project's
compose files and runs `docker compose`.

- **Args:**
  - `service` (required), `node` (optional — required if ambiguous). For `rm` this
    name also picks the scope: one service's label narrows the run to that service,
    one container's name narrows it to that container's service, and the project's
    own label leaves it on the whole project. `down` and `rmi` act on the
    whole project whatever the name matched.
  - `operation` (enum, required) — `down | rm | rmi`:
    - `down` runs `docker compose down`: it stops and removes the project's
      containers and networks; images and volumes are kept.
    - `rm` runs `docker compose rm -f`: it removes **stopped** containers. Naming
      one service (or one container) as `service` narrows it to that service;
      naming `services` narrows it to those; naming the project, or giving
      neither, removes every service's. Running containers are left alone, and
      volumes are kept. A narrowed or named service of which none has a container
      is `ok: false`, `no_matching_containers` (see *No matching containers*
      above); a whole-project `rm` is never judged this way. A service the
      project's compose file no longer defines — an orphan: its container still
      carries the labels — is `not_found`, and its message names
      `homelab_service_remove`, which removes the containers of a service the
      file no longer defines.
    - `rmi` runs `docker compose down --rmi all`: it removes the project's
      containers, its networks **and all images of its services**; named
      volumes are kept. For both callers it runs with every profile the project
      declares enabled, so the containers and images of a service behind
      `profiles:` go too; `down` leaves the containers of one compose's default
      does not enable. When compose cannot list the profiles, or refuses the
      project with all of them on (two profiles' services sharing a
      `container_name`), it runs with compose's default, as `down` does, and
      the success body's `note` says so. The
      images come back only by a later `pull` or `rebuild`, so it is
      irreversible in that sense.
    Docker keeps a network a running container is attached to, but removes one
    only a stopped container needs, which then cannot start. `down` and `rmi`
    report those containers (*Stopped containers that lose a network* below)
    and go ahead.
  - `services` (array of strings, optional, default empty) —
    valid for `rm` only, with the same checks as on `homelab_compose`
    (wildcards, malformed names and more than 64 names are `invalid_input`;
    a name the project does not have is `not_found`). Empty means the one service
    `service` names, or the whole project when `service` names the project; a
    non-empty list wins over that narrowing. `down` and `rmi` always act on the whole project:
    either with a non-empty `services` is `invalid_input`, refused before any
    node is asked, any lock taken or anything run. The response echoes
    `services` when given.
  - `reason` (string, optional) — required only where `server.yaml` sets
    `require_reason` for the op, and for a grant. The summary of the
    changelog entry written on success, tagged `["docker", <operation>]`,
    with the body `homelab_compose` writes.
  - `changelog` (bool, optional) — as on `homelab_compose`: omitted, `down`
    is recorded when a `reason` is given and the routine `rm` and `rmi` only
    with `true` (operator principals only: a grant's call with `false` is
    `invalid_input`).
  - `preflight` (bool, optional, default `false`) — report what the call would do
    and change nothing (**Preflight** below).

- **Stopped containers that lose a network.** The answer of a `down` or `rmi`,
  success or failure, and its preflight carry

  ```json
  "stopped_users": {"needs": [{"network": "myapp_default", "containers": ["other-idle"]}],
                    "not_checked": []}
  ```

  as read before the run (`hlctrl_core::lifecycle::network_users`). `needs`
  lists each network the removal takes that a stopped container of another
  project is configured on. It leaves out a network the removal does not take:
  an `external` one, one that does not exist or carries another project's
  label, and one another project's container is attached to. It leaves out the
  project's own containers and compose one-offs (jobs), which nothing starts
  again. `not_checked` says in words what was not read. It is a report for both
  callers: it refuses nothing and adds no prompt, and the removal goes on.
  `rm` takes no network, so it reads and carries none of it.
  - **admin:** every container of the node is looked at, for at most 10
    seconds in all (the first 5 for the lists and the projects' renders). Each
    read that fails or is late is one entry of `not_checked`, with its cause;
    what the others found is still in `needs`. When it cannot be read whether
    docker would keep a network, the network counts, that is said, and only
    containers that are `created`, `exited` or `dead` are named for it. Every
    container of the project counts as leaving with it, although `down` leaves
    the containers of a service behind a profile compose's default does not
    enable: one of those that is stopped and needs a network `down` takes is
    not named. An OAuth client restricted through `principals` is an admin
    here and sees the names. When the call asks for
    approval and there is something to say, the prompt says so on its third line
    and lists it under `Networks it removes (not why it asks):`, cut with a
    note when it is very long. The approval does not cover the list: a held
    call still runs when the list differs at the replay, and its answer has the
    current one. With gate `none` or a mode that does not ask, the answer still
    carries it.
  - **tenant:** nothing beyond its own project's containers is read, `needs` is
    always empty, and `not_checked` says that other projects' stopped
    containers were not checked, whether or not there are any. When a grant
    proposes a `down` or `rmi`, the owner sees the admin's list on the proposal's
    page (§The proposals dashboard); the grant does not.

- An `always` tool (§Conventions, *Approval*), never flagged: the server asks for it, with any `self_target` reason in the same prompt — see the
  Conventions section and DESIGN.md. Claude Code prompts for it on every
  call, in every permission mode, and no allow rule suppresses that. A
  `preflight` asks nothing: it returns before the call's approvals settle.

- **Grants:** the op is `compose.<operation>` (`compose.down`, `compose.rm`,
  `compose.rmi`), picked from `operation` before policy and grant are checked;
  a `preflight` is `compose.remove_preflight` instead, so a grant sees what a
  removal would do only when its rules say so. All four act on the
  whole project, so a grant rule needs a `project`, `root` or `node` target — never a
  `container` target (refused when the grant is created; §Routes and
  principals, *Grant enforcement*).

- **CLI.** `hlctrl compose down|rm|rmi SERVICE [--node NAME]
  [--services A,B] [--reason TEXT] [--preflight] [--changelog |
  --no-changelog]` (`--services`
  for `rm` only), over the same functions and rules as the tool, including the
  `rm` narrowing. Before the run it shows one line saying how the name matched
  and what `rm` narrowed to (`matched service web of project myapp: rm narrowed to web`);
  `-o json` carries the same `target` object as one NDJSON line first. A `down`
  or `rmi` then prints, before it runs, a `warning:` line per network a stopped
  container needs and per thing not checked (`-o json`: one line `{ "key",
  "node", "project", "stopped_users" }` per project). Over several projects each
  node's containers are read once, and a container the same run removes with its
  own project is not named; `--preflight` repeats the node's reads for each
  project. The CLI also
  runs these over several projects, with `--node <name>` and no service,
  `--all-nodes`, and `--include` / `--exclude` globs (an invalid glob is
  refused before any node is asked); the tool takes one project. The CLI asks
  for no confirmation: approval is the MCP edge's (the CLI is the admin).
  `--preflight` is the tool's preflight, the same function and the same result:
  it prints the target line, one line per container with what the verb would do
  to it, the images, networks and volumes, the stopped containers that lose a
  network, and the refusal if the call would raise one; no TUI starts, nothing is logged, and `--preflight` on an op that
  removes nothing (`up`, `start`, `check`, …) is refused before any node is asked.

- **Returns, gate errors, target-resolution errors, helper-call failures and
  compose-command failure:** identical in shape to `homelab_compose` above,
  with `"operation"` the one requested. Every answer that resolved a target —
  success and failure alike — carries

  ```json
  "target": {"project": "myapp", "matched_as": "service", "narrowed_to": ["web"]}
  ```

  `matched_as` is `project`, `service` or `container`: how the `service` argument
  matched what the node reported. `narrowed_to` is present only when `rm` ran on
  the services the name denoted rather than on the whole project or on the
  caller's own `services`. `down` and `rmi` report the match and never a
  narrowing.

**Preflight** (`preflight: true`, op `compose.remove_preflight`): what the
removal would do, without doing it. The name is resolved and narrowed exactly as
the removal resolves and narrows it, and the preflight then reads what the
removal reads first: the project's containers, stopped ones included
(`docker.ps`) and, for an admin's `down` and `rmi`, the networks its compose files
declare (`compose.networks`) and which stopped containers need one (`docker.ps` of
the node, `docker.networks`, `docker.container_detail`). It takes no project lock, takes no snapshot, asks the admin
nothing, writes no changelog entry and runs no compose command.

- **Returns:** `{ "node", "project", "operation", "target"?, "containers": [ {
  "name", "service", "state", "would": "remove" | "keep_running" |
  "stop_and_remove" } ], "images"?: [names], "networks"?: [names],
  "networks_omitted"?, "stopped_users"?, "volumes": "kept", "would_refuse"? }`. `containers` are
  the ones the verb would act on, so an `rm` narrowed to a service lists that
  service's only. `would` is `keep_running` for a running container an `rm`
  leaves alone, `stop_and_remove` for one `down` or `rmi` stops first, and
  `remove` for one the verb takes as it stands. `images` is present for `rmi`
  only, named as the node names it on those containers; `networks` for `down`
  and `rmi` only, and only the networks compose owns — an `external` network is
  never removed, so it is never listed. None of the three verbs passes docker's
  `-v`, which is what `volumes: "kept"` says. `node` and `target` are absent only
  when the name resolved to no project at all, which is what `would_refuse`
  then says.
- **The networks are the admin's.** A grant's answer leaves `networks` out and
  carries `"networks_omitted": "admin only"`: a project's networks are other
  projects' reach, which is the grant's boundary, not the caller's to see. When
  the node cannot render the project the field says that instead, and
  `containers` is still there.
- A refusal the real call would answer with is in `would_refuse`, in that
  refusal's own envelope, and the call is `ok`: this server's own project
  (`self_target`), a network this server's own container is attached to
  (`self_network`), and an `rm` narrowed or named to services of which not one
  has a container (`no_matching_containers`). A failure of the reading, or a
  refusal of the *call* — a name that resolves to no project (`not_found`) or
  to more than one (`ambiguous`), a malformed request (`invalid_input`), an op
  outside the grant (`forbidden_by_grant`), a node that is down (`unreachable`)
  — is still an error.

### `homelab_dataset_destroy`

On a btrfs node it takes a subvolume path instead (§btrfs subvolumes).

Destroy a ZFS dataset with its snapshots and descendants (`zfs destroy -r`).
**IRREVERSIBLE**, and no pre-operation snapshot is taken (it would be destroyed
with the dataset). Re-runs `homelab_dataset_destroy_preflight` and refuses
while any blocker is not covered by a remediation the call names. `-R` is never
emitted.

- **Args:**
  - `dataset` (string, required) — a ZFS dataset, or on a btrfs node a
    subvolume's absolute path (§btrfs subvolumes); wildcards are
    `invalid_input`. `node` (string, optional) — as for the preflight tool.
  - `release_holds` (array of `{ "snapshot": "pool/ds@snap", "tag": "…" }`,
    default empty) — user holds to release, exactly as the preflight's `holds`
    listed them; they are released just before the destroy, after the unmount.
    A hold the fresh preflight does not find refuses the call.
  - `accept_uninspected` (boolean, default false) — go on although the kernel
    refused the node to inspect a process (`uninspected_process`), whichever
    it is, in the fresh preflight and in the re-check after the unmount. It
    clears no other blocker. If such a process does hold the dataset,
    `zfs destroy -r` still fails busy and the dataset stays, but its snapshots
    may already be gone. **Admin** only: a **tenant**'s call with `true` is
    `denied` (rule `admin_only`) before anything is read. On btrfs see
    §btrfs subvolumes.
  - `reason` (string, optional unless the `dataset.destroy` policy requires
    it) — the changelog summary of a successful destroy (see
    **Auto-changelog**).
  - `changelog` (boolean, optional) — §Conventions: omitted, the op's
    default; `true` records the entry; `false` writes none (operators only).
    It decides the entry alone: the preflight, the lock and the destroy are
    the same either way.

  NFS takes no argument. The destroy always `zfs unshare`s every mounted
  filesystem of the hierarchy whose `sharenfs` is neither `off` nor `-` (the
  `sharenfs` property is not changed), and, when NFSv4 clients hold state on
  the hierarchy's devices once the unshare is done, releases it with `nfsd.unlock_filesystem`: the
  helper writes a mount point of every mounted filesystem of the hierarchy to
  nfsd's `/proc/fs/nfsd/unlock_filesystem`, which releases nfsd's state on
  those filesystems only, every client's. The unshare comes first because
  while the dataset is still exported the write does not release a read
  delegation (observed on one deployment, not covered by a test). No client is ever expired. The helper
  writes a mount point no other mount covers; a filesystem with NFS state all
  of whose mounts are covered is the `mount_covered` blocker.

- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere) — see the
  Conventions section and DESIGN.md.

- **Policy:** `dataset.destroy` (§Configuration). `reason_required` before any
  SSH call.

- **Auto-changelog:** if `reason` is supplied and non-blank (and the owner's
  `server.yaml` `changelog` setting for `dataset.destroy` does not withhold
  it, §Conventions), after a
  *successful* destroy the tool calls the same `changelog_add` core function
  `homelab_changelog_add` uses with `summary: reason`, `nodes: [node]`,
  `tags: ["zfs", "dataset.destroy"]` and the dataset, in backticks, as the
  body. A failed destroy writes no entry. A changelog failure does **not** fail
  the destroy (it already happened) — it is reported in the `changelog` field of
  the result.

- **Guard:** the node policy's `fs` mapping must let the caller name the
  dataset and allow `Destroy` on it and on every descendant. For a **tenant**,
  mutations are default-deny, so a node needs an `allow_datasets` entry
  covering the target; an entry admits the dataset it names and everything
  under it (e.g. `pool4/backup/syncoid` for a replica hierarchy). For an
  **admin**, no allow entry is needed (the tool's `always` approval stands in
  for it); `block_datasets`, the floor (`docker/system`, a pool root,
  `helper_integrity`) and the preflight's blockers bind every caller. A dataset the guard will not let be named, or will not let
  be destroyed, fails the call `denied`: after the pool has been resolved (a
  read-only `zfs.pools`), before the preflight reads anything, and before
  anything is changed. A *descendant* the guard refuses or hides is a
  `guard_denied` blocker no remediation covers, so the call is refused with `fs`
  and that blocker. A hierarchy any of whose datasets is mounted where the
  helper's own files are (`/`, `/etc`, `/var/lib`, the helper's state, policy or
  binary directory) is refused by the helper's dry run, unmount and destroy with
  `denied`, `rule: helper_integrity`, for every caller.

- **Sequence** (the order of `steps`; the server logs the request, each step as
  it runs and the outcome at `info` level, a failure at `warn`):
  1. The guard is asked for `Destroy` on the dataset (`denied` if it refuses);
     no command is issued by this step. A pool's root dataset the guard allows is
     refused here (`invalid_input`): `zfs destroy -r <pool>` would destroy
     everything under the root and leave the root in place, and a pool is
     destroyed with `zpool destroy`.
  2. The lock set is the helper's: `zfs.destroy_keys` returns exactly the
     keys its `zfs.destroy` will require — `EX` on the dataset and each
     descendant, `SH` on each ancestor, `EX` on each compose project on the
     hierarchy — and they are taken in one `lock.session`, held until the
     call returns. The session's holder is `mcp` / `dataset_destroy` with the
     call's `reason`. A projects root on the hierarchy the helper cannot list
     fails the call `helper` (`kind: conflict`, `data.reason:
     projects_unknown`, `data.dataset`, `data.root`); a key another operation
     holds past a 10 s wait fails it `locked`, with the `holders`; the
     helper's own limit on a session's keys fails it `helper` (`kind:
     schema`). Nothing has changed in any of these cases. Every later read and
     step runs inside the session.
  3. A fresh preflight. A dataset it lists that the session does not hold
     (created since step 2) is refused as stale, as is a requested hold it did
     not find, and any blocker not covered by `release_holds` or
     `accept_uninspected` refuses the call, returning those blockers.
  4. Every request that changes anything is built, and every guard evaluation
     made, before the first of them is sent. Each value in them is one the
     preflight enumerated, never the request's own: the request only selects
     among them.
  5. `zfs.unshare` each mounted NFS-shared filesystem (`unshared_nfs`). The
     helper takes one an earlier unshare already withdrew as done; any other
     failure is an error carrying the helper's.
  6. NFS state: read nfsd's clients on the hierarchy's devices
     (`nfsd.clients`) after the unshare. This reading, not the preflight's,
     decides: state a client took between the preflight and the unshare is
     found here. When it finds state: `nfsd.unlock_filesystem` on the dataset
     (`unlocked_nfs`, one per mount point the helper wrote), then re-read
     nfsd's clients on those devices. A node whose nfsd has no `unlock_filesystem` skips the
     unlock (`nfs_unlock_unavailable`) and the re-read decides; any other
     failure of the unlock aborts the run with nothing destroyed. State still
     held stops the run with `fs` before anything is unmounted; the message
     gives how many states and clients are left and whether the unlock was
     written or skipped, and names no client.
  7. `zfs.unmount` every mounted filesystem of the hierarchy, each by name,
     deepest mount point first, ties by dataset name (`unmounted`, one per
     filesystem). The helper takes one an earlier unmount already took down as
     done. Any other failure aborts the run here with nothing destroyed.
  8. Re-read the host's mounts (`proc.mounts`) and the mount holders
     (`proc.mount_holders`). Anything of the hierarchy still mounted, in the
     host namespace or another (ZFS's own `.zfs/snapshot` automounts aside),
     or an overlay with a directory on it (placed by the `mountpoint`
     properties too, so it is still found once the hierarchy is unmounted),
     or a process that cannot be inspected (unless `accept_uninspected`),
     aborts the run here with nothing destroyed, and the survivors are
     returned as `blockers`.
  9. Release the named holds (`zfs.release`, `released_hold`).
  10. `zfs.destroy` (`destroyed`). Before destroying anything the helper
      recomputes the destroy's key set and refuses a session that does not
      hold all of it (`lock_violation`, `not_held`), refuses a snapshot of
      the hierarchy with a hold or a dataset still mounted (`conflict`), and
      checks that its dry run names exactly the checked hierarchy (`conflict`,
      `tree_changed`, for snapshots taken since); a refusal there fails the
      call with nothing destroyed.
  11. Verify the dataset is gone (`verified_gone`).

- **Not transactional.** The steps before the destroy are not undone when a
  later one fails: an unmounted hierarchy stays unmounted, a withdrawn share
  stays withdrawn (`zfs share <dataset>` restores it), a released hold stays
  released, and nfsd state released by the unlock stays dropped. `completed_steps` on the
  error lists what was done.

- **Limits:**
  - A ZFS volume held open — a VM disk, an iSCSI LUN, swap, a filesystem mounted
    from `/dev/zdN` — is not detected: no ZFS mount and no process reference
    names it. `zfs destroy -r` destroys each dataset's snapshots before it tries
    the dataset, and carries on past a busy one, so an open volume costs the
    hierarchy's snapshots (and the datasets visited after it) before `zfs`
    reports it busy. Volumes are listed in the preflight's `datasets`
    (`kind: "volume"`); stop whatever uses them first.
  - Open file descriptors and memory maps are not inspected. A host process
    holding one is found by the unmount, after the requested remediations have
    run; the unmount then fails and nothing is destroyed (unverified against a
    live node).
  - An overlay is placed by the paths its mount options show. One whose
    directory reaches the dataset by another path (through a symlink, or a
    mount the helper does not attribute to the dataset) is not seen, and
    `zfs destroy -r` fails busy after it has destroyed snapshots.
  - The lock session keeps every other helper operation off the hierarchy and
    its project directories, and the helper re-checks holds and mounts before
    destroying; a change made on the node outside the helper (a `zfs` command
    run by hand) between the fresh preflight and `zfs destroy -r` is not seen
    by the run.
  - The lock set is read before the session opens. A dataset or project
    that appears on the hierarchy in between is not locked: the helper then
    refuses the destroy (`lock_violation`, `not_held`, step 10) after the
    remediations have run but before anything is destroyed.
  - A dataset can stay busy with no visible holder (no process, mount, hold,
    clone, nfsd client state or export-cache entry; a kernel reference held by
    nfsd is suspected, unverified). The run then fails at `zfs destroy -r`,
    after the unmount, with snapshots possibly gone. Restart `nfs-server` or
    reboot the node and call again: a retry is safe, the fresh preflight
    proceeds from the current state.
  - An NFS client's mount of the share (on the client host) must be unmounted on the
    client first: a plain mount with no open state is invisible to the
    server-side scan.
  - Listing one client in `sharenfs` by both IP address and hostname produces
    duplicate-export warnings that make unsharing unreliable; use one.
  - A syncoid replica is not pruned with its source. Destroy it with a second
    call against the replica's node and pool. An admin needs no
    `allow_datasets` entry there; a grant does.
  - After destroying a dataset that had a `zfs-mount-generator` systemd mount
    unit, run `systemctl daemon-reload` on the node; the tool does not.
  - A dataset reported orphaned may still be bind-mounted by another compose
    project by absolute path. Compose files are not scanned; check before
    destroying.

- **Returns:**

  After the container in the preflight example's `holders` has been stopped, a
  call with `release_holds` for the `keep` hold and a `reason`, on a node
  where an NFS client held a delegation on the dataset, returns:

  ```json
  { "node": "box4", "dataset": "pool4/backup/syncoid/app",
    "steps": [
      { "step": "unshared_nfs", "dataset": "pool4/backup/syncoid/app", "sharenfs": "on" },
      { "step": "unlocked_nfs", "source": "pool4/backup/syncoid/app", "mount_point": "/pool4/backup/syncoid/app" },
      { "step": "unmounted", "dataset": "pool4/backup/syncoid/app" },
      { "step": "released_hold", "snapshot": "pool4/backup/syncoid/app@s1", "tag": "keep" },
      { "step": "destroyed", "dataset": "pool4/backup/syncoid/app" },
      { "step": "verified_gone", "dataset": "pool4/backup/syncoid/app" }
    ],
    "destroyed": ["pool4/backup/syncoid/app@s1", "pool4/backup/syncoid/app"],
    "changelog": { "logged": true, "pushed": true, "file": "changes/YYYY-MM-DD-....md" } }
  ```

  `node` is the inventory node. `steps` lists the steps that ran, in the order
  they ran: `unshared_nfs` (`dataset`; `sharenfs`, the property's value, which
  the unshare leaves unchanged), `unlocked_nfs` (`source`, the dataset or
  snapshot mounted there; `mount_point`, the path written to
  `unlock_filesystem`), `nfs_unlock_unavailable` (no fields: the node's nfsd has
  no `unlock_filesystem`, so the unlock was skipped), `unmounted`
  (`dataset`: the `zfs unmount` of it), `released_hold` (`snapshot`, `tag`), `destroyed` (`dataset`) and
  `verified_gone` (`dataset`). `destroyed` is what the preflight's dry run said
  would be destroyed, not a post-hoc listing; a name the guard hides is not in
  it. `changelog` is the shape `homelab_compose` uses:
  `{"logged": true, "pushed": true, "file": "..."}` on success (or the queued
  form, `"pushed": false, "queued": true`, when the state repo was unreachable),
  `{"logged": false, "error": "..."}` if the entry failed, or
  `{"logged": false, "reason": "no reason"}` when `reason` was omitted/blank
  (or `policy` / `routine` under the owner's `never` / `on_request` setting
  for `dataset.destroy`, or `suppressed` under `changelog: false`).

- **Errors:** the standard envelope. Two extra keys can accompany it:
  - `completed_steps` — the `steps` objects above for the changes made before
    the failure; omitted when nothing changed.
  - `blockers` — in the preflight's shape; present on two failures only. A
    refusal over blockers carries the unresolved ones. An unmount step that
    succeeded but left part of the hierarchy mounted carries what is still
    mounted: `host_mount` (`systemd_mount_unit` for a mount with a unit),
    `container_holder` and `namespace_holder` entries for
    every namespace that still mounts the hierarchy, whether or not the
    preflight judged it blocking, an `overlay_mount` entry for every
    overlay with a directory on it, and an `uninspected_process` entry for
    every process that could not be inspected and was not accepted. A surviving mount of a dataset the guard hides
    reads `(hidden by the guard)` in both `source` and `mount_point`.

  | Code | When | Anything changed? |
  |---|---|---|
  | `reason_required` | the `dataset.destroy` policy requires a `reason` and none was given | no |
  | `invalid_input`, `unknown_node`, `not_found`, `ambiguous`, `unreachable`, `config`/`io` | the target cannot be resolved or read, as for the preflight tool (a missing dataset is `not_found`); `invalid_input` also for a pool's root dataset the guard would allow destroying | no |
  | `denied` | the guard will not let the dataset be named, or refuses `Destroy` on it; a tenant passed `accept_uninspected` (rule `admin_only`) | no |
  | `locked` | another operation holds a key of the lock set past the 10 s wait | no |
  | `helper` (`kind: schema`) | the hierarchy needs more lock keys than one session may declare (4096) | no |
  | `fs` | refused for unresolved blockers (`message` lists them, `blockers` carries them; a descendant the guard refuses or hides is one), a dataset created since the lock set was read, or a requested hold the fresh preflight did not find | no |
  | the helper's own code (see below) | a step before the destroy failed — an unshare, the unlock, the re-read of nfsd's clients after it, an unmount, the re-read of the host's mount table or of the mount namespaces that follows it, or a hold release | the steps already done are in `completed_steps`; **nothing was destroyed** |
  | `fs` | NFS clients still hold state on the hierarchy after the unshare and the unlock: the message gives how many states and clients are left and whether the unlock was written or skipped | the steps already done are in `completed_steps`; **nothing was unmounted or destroyed** |
  | `fs` | the unmount step succeeded but part of the hierarchy is still mounted | `completed_steps` lists the unmount; **nothing was destroyed**; `blockers` carries what is still mounted |
  | the helper's own code | the helper refused `zfs.destroy` before destroying anything (a key of the hierarchy or a project directory not held, a hold or mount it found, a hierarchy that changed) | the steps already done are in `completed_steps`; **nothing was destroyed** |
  | the helper's own code | `zfs destroy -r` failed after the pre-destroy checks passed | snapshots or descendants **may already be gone**; `message` says to check `zfs list -t all -r <dataset>` before retrying, and names the first suspects for a dataset `zfs` reports busy: an overlay mount using a directory on it and the containers binding that overlay, a volume in use, a mount namespace with no process in it |
  | `fs` | the dataset is still listed after `zfs destroy -r` succeeded | the destroy ran; check by hand |
  | the helper's own code | the check that the dataset is gone could not be made | the destroy ran; check by hand |

  **The helper's own code** is the envelope of the helper call that failed:
  `helper` (+`node`, `kind`, `code`, `data`), `denied`, `not_found`, `locked`
  and so on, with `message` replaced by the destroy's whole message (what
  completed, what may be gone). `fs` appears only where no helper call is
  the cause. A connection or timeout cause underneath any of these still
  surfaces as `unreachable` (+`node`, and `outcome_unknown` when the
  connection was lost mid-step), with the full message and `completed_steps`
  kept.

- **CLI:**

  ```text
  hlctrl dataset-destroy <dataset> [--node <name>] [--dry-run] [--yes | -y]
                         [--release-holds] [--accept-uninspected] [--reason <text>]
                         [--changelog | --no-changelog]
  ```

  `--reason` is the changelog summary of a successful destroy (none is written
  for `--dry-run`) and the lock holder's reason.

  The command runs the same target resolution, preflight and destroy, and
  always prints the preflight first. `--dry-run` stops there and exits 1 when
  blockers remain that the requested remediation flags do not cover, so its
  exit status says whether the same flags without `--dry-run` would proceed.
  A dry run that reports blockers the flags do cover exits 0; on btrfs no flag
  covers a blocker (§btrfs subvolumes).
  Otherwise the dataset name must be retyped to confirm, unless `--yes` (`-y`);
  a stdin that is not a terminal is refused without `--yes`. `--release-holds`
  releases every hold the preflight lists, and the destroy re-checks each
  against its fresh preflight. `--accept-uninspected` is the tool's
  `accept_uninspected`. NFS needs no flag, as above.

  Step narration always goes to stderr. With the global `-o json` flag the
  preflight printed ahead of the confirmation does too, so stdout stays a single
  document: the preflight (with `node`, and `unresolved`: the blockers, in the shape of
  `blockers`, that the requested remediation flags leave) under `--dry-run`, otherwise the outcome
  (with `node` and `changelog`, the entry of `--reason`; `--dry-run` writes none). A destroy that
  fails prints `{ "error": "<message>", "completed_steps": [...] }` — plus
  `blockers` for the two refusals that carry them — and exits 1; `error` is the
  message text, not a code. Failures before the destroy starts (target
  resolution, the preflight, a declined confirmation) are ordinary CLI errors in
  either format.

---

## Dataset, snapshot, docker and lock tools — tier: base (reads) / write (changes)

Each is served by the node's helper (`hlctrl-priv`), which checks its policy
(`allow_datasets` / `block_datasets` for datasets, the roots for paths) and
takes the locks it needs itself. A **tenant**'s dataset mutation needs an
`allow_datasets` entry. An **admin**'s does not (create, set, inherit, share,
rollback, snapshot destroy and a hold release, destroy): the tool asks the
owner instead, as an `always` tool, or for `homelab_dataset_create` by the
trigger `write_unlisted_dataset`. `block_datasets` and the floor bind every
caller. A snapshot or a hold (`homelab_snapshot_create`, which asks nothing)
still needs an `allow_datasets` entry for every caller. A dataset argument is a lookup key: the node is
the one hosting the dataset's pool (`node` names it when more than one does;
`ambiguous`, `not_found` otherwise), and the helper's own validation applies at
the handler — a name with a wildcard (`* ? [`), an empty or `.` component, a
trailing `/` or anything but the canonical spelling is `invalid_input` before
any node is asked. Snapshot names are `pool/ds@name`; a `%` range, a `,` list,
`#` bookmark or `@` in the name cannot be expressed.

Every changing dataset tool, the sanoid tools (except `homelab_sanoid_remove`,
which also accepts the name of a sanoid section whose dataset the node no
longer lists), `homelab_dataset_destroy`,
`homelab_dataset_destroy_preflight`, `homelab_snapshot_list`, `homelab_dataset_diff` and `homelab_snapshot_create` then resolve
the dataset (a snapshot's dataset, for `homelab_dataset_rollback` and
`homelab_snapshot_destroy`)
against the datasets the node lists: the helper is asked for it (`zfs.list`
of that name, depth 0) and only a filesystem listed under exactly that name
resolves; anything else (a missing dataset, a volume, one the node policy
hides from listings) is `not_found` before anything changes.
`homelab_dataset_create` resolves the new name's parent the same way. The
listed dataset (for a create, the listed parent and the new name's last
component) is what a grant is checked against (§Routes and principals) and
what the call acts on.

Every changing tool below writes a changelog entry when `reason` is given (tags
`zfs` / `docker` and the operation), never failing the change when that fails.
Errors common to the dataset tools: `reason_required`, `invalid_input`,
`not_found`, `ambiguous` (+`candidates`), `unknown_node`, `unreachable`,
`denied` (+`rule`, e.g. `allow_datasets`), `locked` (+`holders`), `helper`,
`node_policy` (the node's policy does not validate on the controller).
A helper `conflict` is `helper` with `kind: conflict` and the reason in
`data.reason`.

### btrfs subvolumes

On a node declared `filesystem: btrfs`, `homelab_dataset_create`,
`homelab_dataset_destroy`, `homelab_dataset_destroy_preflight`,
`homelab_snapshot_list`, `homelab_snapshot_create` and
`homelab_snapshot_destroy` take a subvolume by its **absolute path** on the
node (`/srv/data/web`) as `dataset`, and a snapshot by its path
(`/srv/data/web/.snapshots/pre-...`) as `snapshot`. A leading `/` is what
makes a name btrfs. The path must be normalized, at least two components
deep, wildcard-free, and (for a subvolume) not inside a `.snapshots`
directory; anything else is `invalid_input` before any node is asked.

- **Node.** `node` names a btrfs node (a ZFS node is `invalid_input`, a
  `directory` node `unsupported`); without it, the one enabled btrfs node,
  `ambiguous` when there are several. Nothing is listed first: the helper
  refuses a path that is not a subvolume (`helper`, `kind: conflict`,
  reason `not_a_subvolume`).
- **Grants.** Only a node rule covers a btrfs path; a dataset rule names a
  ZFS dataset.
- **Node policy.** Create, destroy and snapshot destroy need the path in the
  policy's `btrfs.subvolumes` (else `denied`, rule `btrfs_subvolumes`), on
  top of the path rules.
- **ZFS-only arguments are refused when they are set, never ignored**
  (`invalid_input`):
  `mountpoint`, `owner`, `group`, `mode` and `props` on create;
  `release_holds` on destroy; `recursive: true` on list; `hold`, `ttl` and
  `snapshot` on snapshot create; `release_hold` on snapshot destroy. The
  ZFS-only tools (`homelab_dataset_set`, `homelab_dataset_share`,
  `homelab_dataset_rollback`, `homelab_dataset_diff`, the sanoid tools)
  given a btrfs path are `unsupported` on the btrfs node.
- **create** (`btrfs.subvolume_create`): `btrfs subvolume create` of an
  empty subvolume, never `-p` (the parent must exist; an existing name is
  `conflict`, reason `exists`), plus a root-owned 0700 `.snapshots`. Returns
  `dataset`, `snapshot_dir` (absolute), `after`, `node`, `changelog`, and
  `subvolume_id` and `uuid` (absent when reading them back failed; the
  subvolume exists either way). A failure after the subvolume was made says so
  (`data.created: true`).
- **destroy_preflight** (`btrfs.destroy_preflight`, read-only): returns
  `backend: "btrfs"`, `dataset`, `subvolume_id`, `uuid`, `fs_path` (from the
  filesystem's top level), `snapshots` (absolute paths of its `pre-`
  snapshots), `containers_known`, `node`, and `blockers`, each with a
  `kind`: `denied` (`rule`, `reason`), `top_level`, `default_subvolume`,
  `nested_subvolume` (`path`, `subvolume_id`; its own snapshots are
  these), `mounted` (`mount_point`, `root`), `mount_beneath`
  (`mount_point`, `fs_type`; an overlay over it too), `namespace_mount`
  (`pid`, `comm`, `mnt_ns`, `container`), `open_reference` (`pid`, `comm`,
  `container`: a cwd, root or executable on it), `project_directory`
  (`project`), `scan_truncated`, and `uninspected_process` (`pid`, `comm`,
  `what`, `errno`: a process the kernel refused the helper to look into).
- **destroy** (`btrfs.destroy_preflight`, then `btrfs.subvolume_delete`):
  deletes that one subvolume once the id at the path is the one the preflight read
  (`btrfs subvolume delete --commit-after`), never recursive. The helper
  recomputes the blockers under its lock and refuses while any stands
  (`helper`, `kind: conflict`, reason `blocked`, `data.blockers`), and
  refuses a different subvolume at the path (`changed`). A process that
  could not be inspected refuses the call (`denied`, rule
  `uninspected_process`, `data.blockers`). The admin's `accept_uninspected`
  sends the delete all the same, and the helper refuses it, for every
  caller, while it still cannot inspect a process (`helper`, `kind: io`,
  `data.pid`): stop the process. A tenant's `accept_uninspected` is
  `denied` (rule `admin_only`). Nothing is remediated: destroy its snapshots first, stop what uses it. Returns
  `dataset`, `subvolume_id`, `destroyed: true`, `before`, `node`,
  `changelog`.
- **snapshot_list** (`btrfs.snapshots`, read-only): the read-only snapshots
  in its `.snapshots`, in creation order: `name` (absolute path),
  `creation` (epoch seconds), `creation_time` (as btrfs prints it) and
  `age_seconds` (each `null` when the time does not parse), `subvolume_id`,
  `uuid`; and `backend`, `dataset`, `snapshot_dir` (whether it exists),
  `other` (entries that are not read-only snapshots of it), `hidden`,
  `unreadable`, and `truncated` (present only when true). No holds.
- **snapshot_create** (`btrfs.snapshot`, the pre-write snapshot's op): a
  read-only `pre-<slug>-<UTC timestamp>` snapshot in `.snapshots`, which
  must exist (`not_found` otherwise). Returns `snapshot` (absolute path),
  `dataset`, `backend`, `node`, `changelog`.
- **snapshot_destroy** (`btrfs.snapshot_delete`): a `pre-*` snapshot
  directly in a `.snapshots` (anything else is `invalid_input`), which must
  be read-only (`conflict`, `not_read_only`) and a snapshot of that
  subvolume (`not_a_snapshot_of`), and which nothing mounts or uses
  (`blocked`). Returns `snapshot`, `subvolume_id`, `destroyed: true`,
  `backend`, `node`, `changelog`.

The changelog area of a btrfs change is `btrfs`. The `hlctrl` commands of the
same names (`dataset-create`, `dataset-destroy`, `snapshot-list`,
`snapshot-create`, `snapshot-destroy`) take the same paths with the same
refusals; `hlctrl dataset-destroy --dry-run` prints the btrfs preflight and
exits 1 when anything blocks, an uninspected process included: with
`--accept-uninspected` too, because the helper refuses the delete while one
runs.

### `homelab_dataset_create`

On a btrfs node it takes a subvolume path instead (§btrfs subvolumes).

Create a ZFS dataset (`zfs create`, never `-p`: the parent must exist).

- **Args:** `dataset`, `node?`, `mountpoint?` (absolute and not `/`,
  normalized, at most 4096 bytes, no `,` `=` or control character; must lie beneath one of the node's policy roots and
  be allowed by `fs.allow_paths`; default inherited), `owner?`, `group?`,
  `mode?` (of the mountpoint directory; forms as in the File tools section),
  `props?` (object, at most 16, of `compression`, `recordsize`, `atime`,
  `relatime`, `quota`, `refquota`, `reservation`, `refreservation`, `xattr`,
  `acltype`, `sharenfs` or a user property `ns:name`; each value checked by that
  property's rule — sizes are plain decimal bytes, `none` where the property
  takes it, `sharenfs` as in `homelab_dataset_set`), `reason?`,
  `changelog?` (§Conventions: omitted, the op's default; `true` records the
  entry; `false` writes none, operators only).
- **Properties by role.** Every value is checked by that property's rule.
  - *Admin* (an operator session, the CLI): the set above, and what
    `homelab_dataset_set` lets the owner set: a property in the node's reserved
    retention namespace (the TTL property's value is a retention such as
    `30d`), `readonly`, `canmount`,
    `snapdir`, `copies`, `sync`, `primarycache`, `volsize`, and the owner's
    `sharenfs` grammar. `mountpoint` is the `mountpoint` argument, never a
    property (`invalid_input`), so it is planned beneath a policy root; and
    `encryption` is settable by no one. A create with a property beyond the
    tenant's set (the helper's `settable_by` and `check_value_for`: one a
    tenant may not name, or a value only the owner's grammar admits) asks
    the owner's approval (trigger `dataset_props`, §Conventions,
    *Approval*); a create of ordinary properties, a strict `sharenfs`
    included, runs unasked. `readonly=on` is applied after the mountpoint
    directory has its owner and mode (a read-only mount takes neither), and a
    dataset created with `canmount=off` or `noauto` is not mounted, so it has
    no mountpoint directory: `owner`, `group` and `mode` are then `conflict`
    (`data.reason: not_mounted`).
  - *Grant (tenant):* an admin-only native property is `invalid_input` and a
    user property is `forbidden_by_grant` (the server lets a grant set no user
    property; a node's snapshot reaper destroys `pre-` snapshots by the TTL
    property, and the helper itself answers a tenant's property in the
    reserved retention namespace `denied`, `rule: reserved_property`); `sharenfs` is an
    operator's alone (`forbidden_by_grant`, below; the helper keeps a
    tenant's strict grammar of `homelab_dataset_set` behind it). A grant is
    never asked.
  - *Every caller:* a mountpoint, given or inherited, where the helper's own
    files are is `denied` with `rule: helper_integrity` (the mountpoint is
    checked as a mutation of that path). A mountpoint that already exists
    must be an empty directory, otherwise `helper` with `kind: conflict`,
    `data.reason: mountpoint_not_empty` and `data.path`; the check runs under
    the lock of the project the mountpoint lies in, if any. If a step after
    the create fails, the helper destroys the dataset again (never `-r`) and
    says so in the error (`data.undo = "failed"` when that fails too).
- A grant may name a `mountpoint` only at or beneath a `path` rule (no
  `project`) listing `dataset.create` on the node, or under a `node` rule, and
  set only `compression`, `recordsize`, `atime`, `relatime`, `quota`,
  `refquota`, `xattr` and `acltype`; anything else is `forbidden_by_grant`,
  checked before the node is asked (§Routes and principals, *Grant
  enforcement*).
- Tier: write; `dynamic` approval (`dataset_props` above, and
  `write_unlisted_dataset`: an admin's create of a dataset no
  `fs.allow_datasets` entry covers asks, in the same prompt; a grant's is
  `denied`, rule `allow_datasets`; no approval flag). Policy key `dataset.create`.
- **Returns:** `{ "node", "dataset", "mountpoint"?, "after": <the mountpoint
  root's stat: kind, size, mtime_ns, uid, gid, owner?, group?, mode, nlink,
  dev, ino> | null, "warnings"?: ["not_shared"], "changelog" }`. `mountpoint`
  is absent when the dataset is not mounted.
- **CLI.** `hlctrl dataset-create DATASET [--node N] [--mountpoint P]
  [--owner O] [--group G] [--mode M] [--prop NAME=VALUE]... [--reason R]
  [--changelog | --no-changelog]`. `--prop` takes the same
  properties as an admin's `props`; the CLI is the owner at a terminal and
  asks nothing.

### `homelab_dataset_set`

Change one property of a dataset: set it to `value` (`zfs set`, op
`dataset.set`), or, with `inherit: true`, return it to its inherited value
(`zfs inherit`, never `-r`, op `dataset.inherit`). The op is picked from the
arguments before policy and grant are checked. An inherit is never inferred
from a missing `value`: a call with neither `value` nor `inherit: true`
(including `value: null`), or with both, is `invalid_input` and reaches no
node.

- **Args:** `dataset`, `node?`, `prop`, `value?`, `inherit?` (default
  `false`), `reason?`, `changelog?` (§Conventions: omitted, the op's default;
  `true` records the entry; `false` writes none, operators only) — `prop` one
  of the properties `homelab_dataset_create`
  takes (`sharenfs` included), `value` checked by its rule and required
  unless `inherit` is true.
- The owner (an operator session, the CLI) may also name, behind this
  tool's approval: a property in the node's reserved retention namespace (a
  value of the TTL property itself is a retention, 1 to 6 digits and one unit
  of `s`, `m`, `h`, `d`, `w` or `y`, e.g. `30d`, which the node's helper
  checks: another value is `schema`, `field: value`);
  `mountpoint` (`none`, `legacy`, or a normalized absolute path that must lie
  strictly beneath a policy root, be allowed by `fs.allow_paths`, and be absent
  or an empty directory: otherwise `denied` or `helper` with `kind: conflict`,
  `data.reason: mountpoint_not_empty`; an inherit is checked against the
  mountpoint it would inherit; the check runs under the lock of the project the
  new mountpoint lies in); `readonly` (`on`/`off`); `canmount`
  (`on`/`off`/`noauto`); `snapdir` (`hidden`/`visible`/`disabled`); `copies`
  (`1`..`3`); `sync` (`standard`/`always`/`disabled`); `primarycache`
  (`all`/`none`/`metadata`); `volsize` (plain decimal bytes); and the wider
  `sharenfs` grammar below. `encryption` is settable by no one.
- A `sharenfs` value is `off`, or comma-separated options that name their
  clients: at least one `ro=`/`rw=` with `:`-separated clients (each a host
  name, an IPv4 address or an IPv4 network `a.b.c.d/1`..`/32`, optionally
  prefixed `@`), plus any of the flags `sync`, `async`, `wdelay`,
  `no_wdelay`, `root_squash`, `no_root_squash`, `all_squash`,
  `no_all_squash`, `secure`, `insecure`, `subtree_check`,
  `no_subtree_check`, `crossmnt`, `hide`, `nohide`, `no_acl`, `sec=` with
  `:`-separated flavors (`sys`, `krb5`, `krb5i`, `krb5p`, `none`), or
  `anonuid=`/`anongid=` with a decimal id; at most 1024 bytes. Every export
  names who it is for: `on`, a bare `ro` or `rw`, options with no client list
  and a `/0` network export to every host and are `invalid_input`, as is
  anything else — a wildcard client, a space, a `;`; the value is never
  rewritten. `no_root_squash` with an explicit client list (as in
  `rw=192.0.2.5:192.0.2.10,no_root_squash`) is accepted. The node's helper applies the same grammar. Setting
  `sharenfs` shares (or unshares) the dataset at once.
- The owner's `sharenfs` grammar adds what exports to every host or many: `on`,
  a bare `ro` or `rw`, a `/0` network, a host name with `*`/`?` wildcards (`*`
  alone among them), and IPv6 clients (bracket-free, an optional `/0`..`/128`
  prefix). The option set is the same closed one; a space, a quote or an
  unknown option is `invalid_input` for every caller.
- For a grant, a property in the reserved retention namespace is `denied`
  (`rule: reserved_property`), and the owner-only properties above are
  `invalid_input`.
- **The reserved retention namespace** is a node fact: the namespace (the text
  up to and including the first `:`) of the ZFS user property the node policy
  names as `snapshots.ttl_property` (`dredge:ttl` by default, so `dredge:`),
  which the node's snapshot reaper reads a `pre-` snapshot's retention TTL
  from. The helper judges it; the server learns the property from the node's
  policy (`meta.policy_get`) to decide what an admin's create asks.
- A dataset that is mounted (by its `mountpoint`, or by a live `legacy`
  mount) where the helper's own files are — `/`, `/etc`, `/var/lib`,
  `/var/lib/hlctrl-priv`, the policy directory, the binary's directory, … — or
  that has a child mounted there, is `denied` with `rule: helper_integrity`
  for every caller when the property can change what is mounted there or who
  reaches it (`mountpoint`, `canmount`, `readonly`, `sharenfs`): those files
  change only through the state repo and `helper.update`. A tuning property
  (`compression`, `atime`, a quota, ...) is not refused, so it can be set on
  a ZFS-on-root pool.
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere): a native
  property (`reservation`, `quota`) can starve other datasets, and a user
  property (`com.sun:auto-snapshot`) can switch off other tooling;
  `sharenfs` exports data to the network. Tier: write. Policy key
  `dataset.set` for a set, `dataset.inherit` for an inherit.
- A grant may set or inherit only the properties it may set on a create
  (above; `sharenfs` is not among them); any other is `forbidden_by_grant`.
- **Returns:** `{ "node", "prop", "before": { "value", "source" }, "after": {
  "value", "source" }, "changelog" }`. `source` is `local`, `default`,
  `inherited from <ds>`, `received`, `temporary` or `-`.
- **CLI.** `hlctrl dataset-set DATASET PROP VALUE [--node N] [--reason R]
  [--changelog | --no-changelog] [--yes]`; `hlctrl dataset-inherit DATASET
  PROP [--node N] [--reason R] [--changelog | --no-changelog]
  [--yes]` is the `inherit: true` form. Neither asks for a confirmation (the
  change is reversible); `--yes` is accepted and ignored.

### `homelab_dataset_share`

NFS-share a dataset under its existing `sharenfs` (`zfs share`), for example
after a reboot left it unshared; set the property with `homelab_dataset_set`.

- **Args:** `dataset`, `node?`, `reason?`, `changelog?` (§Conventions: omitted,
  the op's default; `true` records the entry; `false` writes none, operators
  only).
- A dataset with `sharenfs=off` is `helper`, `kind: conflict`, `data.reason:
  sharenfs_off`.
- Tier: write. An `always` tool (§Conventions, *Approval*): exporting a
  dataset over NFS reaches beyond the node. Policy key `dataset.share`.
- **Returns:** `{ "node", "sharenfs", "changelog" }`.
- **CLI.** `hlctrl dataset-share DATASET [--node N] [--reason R]
  [--changelog | --no-changelog]`.

### `homelab_sanoid_get`

Read the node's sanoid configuration (the `sanoid.config` file of the node
policy, typically `/etc/sanoid/sanoid.conf`) and what applies to one dataset.
Read-only: `sanoid.get` on the node's helper (§11.12 of
`docs/node-privileged-helper.md`).

- **Args:** `dataset`, `node?`. The dataset need not exist on the node: a
  section outlives its dataset, and sanoid works the policy out from the
  names alone, so what applies to a destroyed dataset's name is still
  answered (as `hlctrl sanoid get` does, and as `homelab_sanoid_remove` accepts
  a stale section). Like that tool, it checks the name and the caller's
  scope (the pool names the node) and does not list the dataset first.
- **Returns:** `{ "node", "sha256", "sections": [{ "name", "keys": [{ "key",
  "value" }] }], "templates": [{ "name", "keys" }], "effective": { "dataset",
  "source"?: { "section", "inherited", "recursive"? }, "contributors": [name],
  "template_chain": [name], "autosnap"?, "autoprune"?, "notes": [text] } }`.
  `sha256` is the whole file's: pass it as `expected_sha256` to
  `homelab_sanoid_set` or `homelab_sanoid_remove`. `sections` are the
  non-template sections in file order, `templates` the `[template_NAME]`
  sections (`name` without the prefix). A value is what sanoid reads: the
  padding around the `=` is removed, nothing else.
- **`effective`** is worked out the way sanoid's own configuration pass works,
  over the file's sections in order, for `autosnap` and `autoprune`: the
  defaults file's and the file's `[template_default]`, then the `use_template`
  templates in order, then the section's own keys; a section with `recursive =
  yes` hands its values (autosnap included) to every descendant, one with
  `recursive = zfs` hands them all but `autosnap`, which becomes false because
  one recursive `zfs snapshot` takes the snapshots. A recursive ancestor listed
  after a descendant's section overwrites it, so `source` is the last section
  that wrote the dataset and `contributors` lists every section that touched it.
  `source` is absent when no section reaches the dataset; `autosnap` and
  `autoprune` are absent when nothing sets them (or the value is not one sanoid
  reads as true or false). A dataset whose own section has
  `process_children_only` true is neither snapshotted nor pruned by sanoid
  (only what lies under it is; the key is not passed down), so `autosnap` and
  `autoprune` are both false and a note says why. `notes` says what could not
  be worked out: a `sanoid.defaults.conf` that was not used, naming the reason
  (for instance its mode, when it is group- or other-writable, or that it is
  missing), and an ancestor's `skip_children`, which is not modelled.
- **Errors:** `invalid_input`, `unknown_node`, `not_found` (the node has no
  sanoid file, or no inventory node serves the pool; a dataset it no longer
  lists is not one), `ambiguous`,
  `denied` (`data.rule` `sanoid_not_configured`: the node's policy has no
  `sanoid` section; `sanoid_dir_untrusted`; or the dataset rules), `helper`
  with `kind: unavailable` and `data.reason: nixos` on NixOS, `unreachable`;
  `forbidden_by_grant` for a grant that does not cover the dataset.
- Tier: base. Policy key `sanoid.get` (untracked: the global default).
  Grantable, on a `dataset` or `node` rule.
- **CLI.** `hlctrl sanoid get DATASET [--node N]`: the same core function
  (`ZfsManager::sanoid_get`), `-o json` carries the tool's fields.

### `homelab_sanoid_set`

Create or change one dataset's section of the node's sanoid.conf: the section
ends up with exactly the managed keys given, and `sanoid.set` (§11.12) writes
the file.

- **Args:** `dataset`, `node?`, `expected_sha256`, `use_template?` (list of
  `[template_NAME]` names without the prefix, at most 8, each `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`),
  `autosnap?`, `autoprune?`, `recursive?` (`yes`, `zfs` or `no`),
  `process_children_only?`, `reason?`, `changelog?` (§Conventions: omitted, the
  op's default; `true` records the entry; `false` writes none, operators only).
  At least one managed key is required. A
  managed key left out is removed from the section; any other key the section
  carries is kept as it is (`kept_keys` in the result). A wildcard, a value the
  helper's grammar refuses, a `use_template` list with a name containing a
  comma, an empty list or more than 8 names are `invalid_input` before any
  node is asked. A `reason` is required only where `server.yaml` opts
  `sanoid.set` in, and for a grant (`reason_required`).
- **The dataset must exist.** Both ingress paths resolve it against the node's
  own ZFS listing first (`ZfsManager::sanoid_set`) and send the helper the
  listed name; a dataset the node does not list is `not_found`.
- **Checks on the node,** in this order, all under one helper lock (the
  project key `.sanoid`, EX): the dataset must be allowed for a mutation by the
  node policy; the file's sha256 must equal `expected_sha256` (`stale_read`);
  each `use_template` must name an existing `[template_NAME]` (`invalid_input`,
  field `use_template`); the dataset must not lie under a section with `recursive
  = zfs` (sanoid turns `autosnap` off for such a section, so it would never
  snapshot, though it still prunes by it), and `recursive = zfs` must not be set
  on a dataset that has descendant sections (`helper`, `kind: conflict`,
  `data.reason: zfs_recursion`); a section that appears twice, has a `path` key,
  or uses a continuation line is `conflict` (`sanoid_conf`): edit it by hand.
- **Node requirements.** sanoid 2.1.0 or newer (the check passes `--cache-dir`
  and `--run-dir`, which older releases do not know): the helper runs `sanoid
  --version` first, and an older or unreadable version is `helper` with `kind:
  unavailable`, `data.reason` `sanoid_too_old` or `sanoid_version_unknown`,
  `data.minimum: "2.1.0"` and, for the first, `data.found`; nothing is written.
  The sanoid binary, the config directory and `sanoid.defaults.conf` must be
  owned by root and not group- or other-writable (the helper fails closed:
  `denied`, `data.rule` `sanoid_dir_untrusted` or `sanoid_defaults_untrusted`,
  or the program is not found); see `docs/filesystem-privileges.md`.
- **Write.** The candidate file is checked by sanoid itself in a private
  scratch directory (`sanoid --configdir … --cache-dir … --run-dir …
  --readonly`, with no action flag: sanoid only parses and checks the
  configuration, lists no snapshot, takes none and runs no script, so the
  check is quick however many snapshots the node has; sanoid has no
  check-only flag). A rejection is `helper` with `kind:
  command_failed`, `data.reason: sanoid_check`, sanoid's exit code and its
  stderr in `data.stderr`, and the file is untouched; without sanoid installed
  the op is `unavailable`. Then the candidate is written beside the file,
  given its owner, group and mode, synced and renamed over it. No backup file
  is written. Every byte outside the edited section is the original's, line
  endings included. If syncing the directory fails after the rename, the file
  has changed and the call succeeds with a `warnings` entry saying so.
- **Returns:** `{ "node", "changed", "sha256_before", "sha256_after",
  "before", "after", "kept_keys", "warnings"?, "changelog" }`. `before` and `after` are the
  section's text exactly as in the file (empty when it did not exist, or no
  longer does). A request that changes nothing writes nothing (`changed:
  false`, no changelog entry, `changelog` is `{"logged": false, "reason":
  "unchanged"}`).
- The changelog entry (area `zfs`, op `sanoid.set`, node, `reason` as the
  summary) has the subject `<dataset> sanoid section: <before> -> <after>`,
  each side on one line.
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere): the dataset may
  stop being snapshotted or pruned. Tier: write. Policy key `sanoid.set`.
- **Errors:** `invalid_input`, `reason_required`, `unknown_node`, `not_found`,
  `ambiguous`, `denied`, `locked`, `unreachable`, `stale_read`, `helper`;
  `forbidden_by_grant`.
- Grantable, on a `dataset` or `node` rule. A grant may set `use_template`,
  `autosnap` and `autoprune` only: `recursive` and `process_children_only`
  reach datasets the grant does not name and are `forbidden_by_grant`;
  `skip_children` is not a managed key, so a grant cannot set it at all. A set
  drops every managed key it does not pass, so a grant is also refused
  (`forbidden_by_grant`) on a section that already carries `recursive`,
  `process_children_only` or `skip_children`: it could not leave them as they
  are. The server
  reads the section with `sanoid.get` under the same file sha256 the set is
  compared against, so what was checked is what is changed.
- **CLI.** `hlctrl sanoid set DATASET --expected-sha256 SHA [--use-template T]…
  [--autosnap true|false] [--autoprune true|false] [--recursive yes|zfs|no]
  [--process-children-only true|false] [--reason R] [--changelog |
  --no-changelog] [--node N] [--yes]`: the
  arguments go through the tool's parser (`fs::sanoid::SetRequest`) with the
  same refusals, nothing is asked (`--yes` is accepted and ignored;
  `--expected-sha256` guards the change), and the changelog entry is written
  after the change succeeded when a reason was given.

### `homelab_sanoid_remove`

Remove one dataset's section from the node's sanoid.conf (`sanoid.remove`,
§11.12). The same lock, compare-and-swap, sanoid check and atomic replace as
`homelab_sanoid_set`.

- **Args:** `dataset`, `node?`, `expected_sha256`, `reason?`,
  `changelog?` (§Conventions: omitted, the op's default; `true` records the
  entry; `false` writes none, operators only).
- The name is resolved by the shared function (`ZfsManager::sanoid_remove`):
  against the node's ZFS listing, or, for a dataset the node no longer lists,
  against the sections of the file, so a stale section can be removed. A name
  that is neither a listed dataset nor a section is `not_found`, and so is a
  listed dataset without a section of its own. Removing a section never
  changes a byte outside it; comments and blank lines directly above the next
  section stay where they are.
- **Returns:** as `homelab_sanoid_set`, with `after` empty. The changelog
  subject is `<dataset> sanoid section: <removed text> -> (none)`.
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere). Tier: write.
  Policy key `sanoid.remove`.
- **Errors:** as `homelab_sanoid_set`.
- Grantable, on a `dataset` or `node` rule. A grant may not remove a section
  that carries `recursive`, `process_children_only` or `skip_children`
  (`forbidden_by_grant`).
- **CLI.** `hlctrl sanoid remove DATASET --expected-sha256 SHA [--reason R]
  [--changelog | --no-changelog]
  [--node N] [--yes]`; nothing is asked (`--yes` is accepted and ignored).

### `homelab_dataset_rollback`

Roll a dataset back to one of its snapshots (`zfs rollback`): a `pre-*` one
for a grant, any for the owner.
**IRREVERSIBLE**: everything written to the dataset since the snapshot is lost
and every newer snapshot is destroyed. Containers using the dataset are not
stopped or restarted; that is the caller's decision.

- **Args:** `snapshot` (`pool/ds@…`; for a grant, a snapshot that is not
  `pre-*` is `invalid_input`; the owner may roll back to any snapshot, behind
  this tool's approval), `node?`, `destroy_later` (bool, default `false`),
  `reason?`, `changelog?` (§Conventions: omitted, the op's default; `true`
  records the entry; `false` writes none, operators only).
- The tool lists the dataset's snapshots and takes those newer than the target
  (by `createtxg`). If there are any and `destroy_later` is false the call is
  `helper` with `kind: conflict`, `data.reason: later_snapshots` and
  `data.later` naming them, and nothing is sent; the helper answers the same
  when the set changed between the listing and the call (re-issue). With
  `destroy_later` it sends exactly that set; the helper destroys them only if
  all are unheld and uncloned (and, for a grant, `pre-*`), and no bookmark is
  newer than the target — otherwise `helper` with `kind: conflict` and
  `data.reason` `held`, `cloned`, `later_not_pre` (a grant only) or
  `later_bookmarks`. A target the dataset does not have is `not_found`. A
  dataset mounted where the helper's own files are is `denied` with `rule:
  helper_integrity`, for every caller (as in `homelab_dataset_set`).
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere). Tier: write.
  Policy key `dataset.rollback`.
- **Returns:** `{ "node", "rolled_back_to", "destroyed": ["pool/ds@…", …],
  "changelog" }`, and on a k3s node `kubernetes` and `kubernetes_note` (§The k3s
  tools): the workloads that mount the dataset, which go on with the old data
  in their caches.
- **CLI.** `hlctrl dataset-rollback SNAPSHOT [--node N] [--destroy-later]
  [--reason R] [--changelog | --no-changelog] [--yes]`; the snapshot name is
  retyped unless `--yes`.

### `homelab_snapshot_list`

On a btrfs node it takes a subvolume path instead (§btrfs subvolumes).

List a dataset's snapshots with their age, transaction group and user holds.
**Read-only**: the node-helper ops `zfs.snapshots` and `zfs.holds` (and
`zfs.list`, for `recursive`). Carries no approval flag and needs no `reason`.
Tier: base.

- **Args:**
  - `dataset` (string, required) — the dataset whose snapshots to list. It is
    resolved as the other dataset tools resolve it (the intro of "Dataset,
    snapshot, docker and lock tools"): a wildcard is
    `invalid_input`, a dataset the node does not list is `not_found`.
  - `node` (string, optional) — as for `homelab_dataset_destroy_preflight`.
  - `recursive` (boolean, optional, default `false`) — also list the snapshots
    of the dataset's descendant filesystems. A grant gets only the descendants
    its rules cover for `snapshot.list`; the others are omitted without a trace.

- **Returns:**

  ```json
  {
    "node": "box4",
    "snapshots": [
      { "name": "tank/app@baseline", "creation": 1767225600,
        "age_seconds": 86400, "createtxg": 1234, "userrefs": 1,
        "holds": [ { "tag": "keep", "timestamp": "Thu Jan  1 00:00 2026" } ] }
    ],
    "hidden": 0
  }
  ```

  `snapshots` is in creation order for each dataset (the dataset first, then
  its descendants). `creation` is epoch seconds; `age_seconds` is the time
  from `creation` to the call, computed by the server and never negative.
  `userrefs` is the snapshot's number of user holds. `holds` has one entry per
  hold, with `timestamp` as `zfs holds` prints it, and is empty when the
  snapshot has none (`zfs.holds` is asked only for snapshots with `userrefs`
  above zero, up to 128 per call). `hidden` counts the snapshots the node
  policy hid from the listing.

- **Errors:** `invalid_input`, `unknown_node`, `not_found`, `ambiguous`,
  `denied`, `unreachable`, `config`/`io`, and `helper` or `fs` for a failed
  node-helper op, all as for `homelab_dataset_destroy_preflight`;
  `forbidden_by_grant` for a grant that does not cover the dataset.

- Policy key `snapshot.list`; grantable, on a `dataset` or `node` rule.

- **CLI.** `hlctrl snapshot-list DATASET [--node N] [--recursive]`; the CLI has
  no grant, so `--recursive` lists every descendant.

### `homelab_dataset_diff`

List what changed in one dataset between two of its snapshots (`zfs diff`).
**Read-only**: the node-helper ops `zfs.snapshots` and `zfs.diff`. Carries no
approval flag and needs no `reason`. Tier: base. Its use is proving a dataset
unchanged since a kept snapshot (a held `@golden`, say): diff that snapshot
against a newer one taken now.

- **Args:**
  - `dataset` (string, required) — the dataset both snapshots belong to,
    resolved as the other dataset tools resolve it: a wildcard is
    `invalid_input`, a dataset the node does not list is `not_found`.
  - `from` (string, required) — the older snapshot: the part after `@`
    (`golden`) or the full name (`tank/app@golden`), which must then be of
    `dataset` (otherwise `invalid_input`). A wildcard is `invalid_input`.
  - `to` (string, required) — the newer snapshot, named as `from`. Always a
    snapshot: there is no form of this tool that diffs against the live
    filesystem. To compare with the current state, take a snapshot first
    (`homelab_snapshot_create`) and diff against it. (`zfs diff` against the
    live filesystem may have libzfs take a temporary snapshot of its own;
    that is unverified here, and a read-only tool must not create one.)
  - `node` (string, optional) — as for `homelab_dataset_destroy_preflight`.
  - `limit` (integer, optional, 1 to 10000, default 1000) — the most entries
    returned; outside that range is `invalid_input`.

- **Resolution:** both snapshots are lookup keys against the dataset's own
  snapshot listing (`zfs.snapshots`); a name it does not list is `not_found`,
  `from` and `to` naming the same snapshot is `invalid_input`, and `from` not
  older than `to` (by `createtxg`) is `invalid_input`. The listed names are
  what the helper is sent. The helper checks the same again: both are
  snapshots of `dataset`, listed, and in order.

- **Returns:**

  ```json
  {
    "node": "box4",
    "dataset": "tank/app",
    "from": "tank/app@golden",
    "to": "tank/app@now",
    "entries": [
      { "change": "modified", "kind": "file", "path": "/tank/app/config.yml" },
      { "change": "renamed", "kind": "file", "path": "/tank/app/a",
        "new_path": "/tank/app/b" },
      { "change": "modified", "kind": "file", "path": "/tank/app/data",
        "link_delta": 1 }
    ],
    "truncated": false,
    "hidden": 0
  }
  ```

  `entries` is in `zfs diff`'s order. `change` is `modified`, `added`,
  `removed` or `renamed`; `kind` is the file type `zfs diff -F` prints
  (`file`, `dir`, `symlink`, `block`, `char`, `fifo`, `socket`, `door`,
  `port`, `unknown`). `path` is absolute, where the dataset is mounted on the
  node; `new_path` is present for `renamed` only; `link_delta` is present on
  a `modified` row that records a link-count change. `hidden` counts the
  changed paths the node's path policy does not show for reading: denied
  by `fs.allow_paths` / `fs.block_paths`, under a write-only floor
  (`secrets/` of a project, secret file names), outside every policy root,
  or not representable (not UTF-8, a control character). A path is hidden
  whole: a rename with either side hidden is hidden. `truncated` is `true`
  when more entries existed past `limit` (or past the helper's 8 MiB bound
  on the paths returned), or when 100 000 rows were hidden; the helper then
  stopped `zfs diff`, and `hidden` counts only the rows read before the
  stop (so at most 100 000). Empty `entries` with
  `hidden: 0` and `truncated: false` means nothing changed between the two
  snapshots.

- **Errors:** `invalid_input`, `unknown_node`, `not_found`, `ambiguous`,
  `denied`, `unreachable`, `config`/`io`, and `helper` or `fs` for a failed
  node-helper op (`command_failed` when `zfs diff` itself fails, e.g. for an
  unmounted dataset; `internal` with `reason: unexpected_output` for a row
  in a shape the helper does not know), all as for
  `homelab_dataset_destroy_preflight`; `forbidden_by_grant` for a grant that
  does not cover the dataset.

- Policy key `dataset.diff`; grantable, on a `dataset` or `node` rule.

- **CLI.** `hlctrl dataset-diff DATASET --from S --to S [--node N]
  [--limit N]`: the same core function (`ZfsManager::dataset_diff`, request
  parsed by `DiffRequest::parse`) with the same refusals. `-o json` prints
  the tool's fields; the table prints one row per entry (`M`/`+`/`-`/`R`,
  kind, path, `-> new_path`), then the hidden count and the truncation.

### `homelab_snapshot_create`

On a btrfs node it takes a subvolume path instead (§btrfs subvolumes).

Take a snapshot of one dataset (`zfs snapshot`, never `-r`). The node-helper
op `zfs.snapshot` names it `pre-<slug>-<UTC YYYYmmddTHHMMSS>`: only the `pre-`
form can be made, so every snapshot this tool takes is a target for
`homelab_dataset_rollback`, removable with `homelab_snapshot_destroy`, and
given a retention TTL in the node's TTL property (node policy
`snapshots.ttl_property`, `dredge:ttl` by default), after which the node's
snapshot reaper destroys it: the
caller's `ttl` when given, stamped on the snapshot whatever the dataset has;
otherwise the dataset's own when the dataset sets or inherits one (the
snapshot inherits it), else one stamped on the snapshot (the node policy's
`snapshots.pre_ttl`, default `14d`; also when the helper cannot read the
dataset's). A stamp takes effect only if the reaper reads the per-snapshot
property (its contract; not verified here). A hold is the only per-snapshot
exemption that is certain: a held snapshot is not reaped. Not destructive.

It also places user holds (`zfs hold`, never `-r`). A held snapshot cannot be
destroyed — not by `homelab_snapshot_destroy`, a rollback past it, a dataset
destroy, nor the snapshot reaper — until every hold on it is released
(`homelab_snapshot_destroy` with `release_hold`). A hold has no expiry.

- **Args:** `dataset?`, `slug?`, `hold?`, `ttl?`, `snapshot?`, `node?`,
  `reason?`, `changelog?` (§Conventions: omitted, the op's default; `true`
  records the entry; `false` writes none, operators only).
  The call is one of two, picked from the arguments before policy and grant
  are checked:
  - **Take a snapshot** (op `snapshot.create`): `dataset` and `slug`
    required, `snapshot` absent. `slug` is 1 to 64 bytes of `[A-Za-z0-9_.-]`,
    not starting with `-`, and not `.` or `..`; anything else is
    `invalid_input` and is never altered. `dataset` is resolved and
    authorized as for the other dataset tools (the intro of "Dataset,
    snapshot, docker and lock tools"). A pool root (a dataset with no parent,
    e.g. `tank`) is then `invalid_input` and no snapshot is requested; a
    dataset beneath one is allowed. A second snapshot of the same dataset with
    the same slug within the same second is `helper`, `kind: conflict`,
    `data.reason: exists`. With `hold`, the node-helper places a hold with
    that tag on the new snapshot in the same call (`zfs.snapshot` with
    `hold`); absent, no hold is placed. A hold that fails after the snapshot
    was taken is `helper` with the hold's own `kind`, a message saying the
    snapshot was created but is not held, `data.snapshot` naming it and
    `data.unheld: true`; the snapshot stays, so it is recorded in the
    changelog (op `snapshot.create`, subject the bare snapshot name) and the
    error carries that result as `data.changelog`. With `ttl`, the
    node-helper stamps it in the new snapshot's TTL property
    (`zfs snapshot -o <ttl_property>=<ttl>`), even when the dataset sets or
    inherits its own; absent, the snapshot gets the dataset's, else the node
    policy's `snapshots.pre_ttl`. `ttl` is 1 to 6 digits with no leading `0`
    followed by exactly one unit of `s`, `m`, `h`, `d`, `w` or `y` (e.g.
    `90m`, `14d`, `1y`), the grammar of `snapshots.pre_ttl`
    (`SnapshotTtl`); `never`, a bare number and anything else are
    `invalid_input` and nothing is asked.
  - **Hold an existing snapshot** (op `snapshot.hold`): `snapshot` and `hold`
    required, `dataset`, `slug` and `ttl` absent. `snapshot` is `pool/ds@name`, any
    snapshot (not only `pre-*`); its dataset is resolved and authorized as
    for the other dataset tools, and the snapshot is looked up in that
    dataset's own listing (`zfs.snapshots`): one it does not list is
    `not_found`. A tag the snapshot already carries is `helper`,
    `kind: conflict`, `data.reason: already_held`.

  `hold` is a tag of 1 to 255 bytes, no control character, no leading `-` and
  no wildcard (`*`, `?`, `[`); anything else is `invalid_input`. Any other
  combination (`snapshot` without `hold`, `snapshot` with `dataset`, `slug`
  or `ttl`, a take without `dataset` or `slug`) is `invalid_input`, and
  nothing is asked.

- Carries no approval flag. Tier: write. Policy keys `snapshot.create` and
  `snapshot.hold`; `ttl` needs no key of its own.

- **Returns:** take: `{ "node", "snapshot": "pool/ds@pre-<slug>-<timestamp>",
  "hold"?, "ttl"?, "changelog" }` (`hold`, the tag, only when one was placed;
  `ttl`, the caller's, only when one was given: without it the response does
  not say which TTL the snapshot got); hold:
  `{ "node", "snapshot", "hold", "changelog" }`. The changelog subject is the
  snapshot, or `<snapshot> hold=<tag>` when a hold was placed.

- **Errors:** `invalid_input`, `unknown_node`, `not_found`, `ambiguous`,
  `denied`, `locked`, `unreachable`, and `helper` for a failed node-helper op;
  `forbidden_by_grant` for a grant that does not cover the dataset for the
  call's op.

- Grantable, on a `dataset` or `node` rule. A grant listing only
  `snapshot.create` cannot place a hold on an existing snapshot, and one
  listing only `snapshot.hold` cannot take a snapshot.

- **CLI.** `hlctrl snapshot-create DATASET --slug SLUG [--hold[=TAG]]
  [--ttl TTL] [--node N] [--reason R] [--changelog | --no-changelog]`, or
  `hlctrl snapshot-create --snapshot NAME --hold[=TAG] [--node N]
  [--reason R] [--changelog | --no-changelog]`. `--hold` alone uses
  the tag `hlctrl` (`zfs_mutate::DEFAULT_HOLD_TAG`); a tag is given as
  `--hold=TAG`. The arguments go through the same parser as the tool's
  (`zfs_mutate::SnapshotCreateRequest`), with the same refusals. A failed
  hold on a new snapshot is recorded and reported as for the tool
  (`zfs_mutate::unheld_snapshot`, `zfs_mutate::with_changelog`).

### `homelab_snapshot_destroy`

On a btrfs node it takes a snapshot path instead (§btrfs subvolumes).

Destroy one snapshot (`zfs destroy pool/ds@snap`, never `-r`, `-R` or `-d`): a
`pre-*` one for a grant, any for the owner, behind this tool's approval.
**IRREVERSIBLE**.

With `release_hold` it destroys nothing: it releases one user hold from the
snapshot (`zfs release`, never `-r`), so a snapshot with no other hold can then
be destroyed, and destroyed by the snapshot reaper once its TTL has passed.

- **Args:** `snapshot`, `release_hold?`, `node?`, `reason?`,
  `changelog?` (§Conventions: omitted, the op's default; `true` records the
  entry; `false` writes none, operators only). The op is picked
  from `release_hold` before policy and grant are checked: absent,
  `snapshot.destroy`; present, `snapshot.release`.
  - Destroy: for a grant, a snapshot that is not `pre-*` is `invalid_input`;
    one with a user hold is `helper`, `kind: conflict`, `data.reason: held`; one with
    clones `data.reason: cloned`.
  - Release: `release_hold` is the tag to release, with the rules of
    `homelab_snapshot_create`'s `hold` (`invalid_input` otherwise).
    `snapshot` may be any snapshot, not only `pre-*`; its dataset is resolved
    and authorized as for the other dataset tools, and the snapshot is looked
    up in that dataset's listing (`not_found` when absent). A tag the
    snapshot does not carry is `not_found`.
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere), for a release
  too. Tier: write. Policy keys `snapshot.destroy` and `snapshot.release`.
- **Returns:** destroy: `{ "node", "snapshot", "destroyed": true, "exists",
  "changelog" }`; release: `{ "node", "snapshot", "hold", "released": true,
  "changelog" }`, with changelog subject `<snapshot> hold=<tag>`. A release
  destroys nothing, so it carries no `exists`.
  `exists` is the post-state read-back (§Conventions, *Post-state*): the
  dataset's (on btrfs, the subvolume's) snapshot listing is taken again after
  the destroy. `false` confirms it is gone; `null` means the listing itself
  failed, which leaves the call `ok` and the state unread. A snapshot still in
  the listing is `verify_failed` (`data.snapshot`, `data.exists: true`), not a
  result.
- **Errors:** `invalid_input`, `unknown_node`, `not_found`, `ambiguous`,
  `denied`, `locked`, `unreachable`, `verify_failed`, and `helper` for a failed
  node-helper op; `forbidden_by_grant` for a grant that does not cover the
  dataset for the call's op.
- Grantable, on a `dataset` or `node` rule; `snapshot.destroy` and
  `snapshot.release` are granted separately.
- **CLI.** `hlctrl snapshot-destroy SNAPSHOT [--release-hold TAG] [--reason R]
  [--changelog | --no-changelog]`, with the
  snapshot name retyped to confirm (or `--yes`) for a release as for a
  destroy. It prints the post-state under the result (`gone`, or a warning
  that the node still has it, or that its state could not be read back);
  `-o json` carries the same `exists` field.

### `homelab_docker_usage`

What docker holds on a node: its images (`view: images`, `docker image ls`, op
`docker.image_ls`) or its disk usage (`view: df`, `docker system df`, op
`docker.df`). Use it before `homelab_docker_image_prune` to see what a prune
would reclaim. Read-only, tier: base. The op is picked from `view` before
policy and grant are checked, so a grant listing only one of the two ops
serves only that view.

- **Args:** `node` (required; an enabled inventory node, else `unknown_node`),
  `view` (enum, required) — `images | df`.
- **Returns**, `images`: `{ "node", "images": [{ "id", "repository", "tag", "digest",
  "created_at", "size" }] }`, each field as docker prints it.
- **Returns**, `df`: `{ "node", "images", "containers", "volumes", "build_cache" }`,
  each `{ "total", "active", "size", "reclaimable" }` as docker prints them.
- **Errors:** `unknown_node`, `not_found` (`data.reason: no_helper`: the node
  is marked `helper: false`; it is not contacted), `unreachable`, `denied`,
  `helper` (`helper_unavailable` when no helper answers).
- **CLI:** `hlctrl docker-image-ls <node>` and `hlctrl docker-df <node>`, one
  command per op.

### `homelab_node_stats`

What a node's CPU, memory and GPUs are doing, sampled over a short window (op
`system.stats`), and which processes hold the memory. Read-only, tier: base;
nothing is asked of the operator. The admin gets the whole answer. A tenant
needs a grant rule on the node for `node.stats` and gets the totals without the
process list.

- **Args:** `node` (required; an enabled inventory node, else `unknown_node`),
  `window_seconds?` (how long to sample, 1 to 30, default 1), `top?` (how many
  processes each list holds, 0 to 50, default 10; 0 looks at no process). A
  value out of range is refused.
- **Returns:** `{ "node", "window_ms", "samples", "cpu", "memory", "gpus",
  "processes", "processes_withheld", "unavailable" }`. A value that could not
  be read is `null`, never 0. Memory figures are bytes. A figure sampled over
  the window is `{ "last", "avg", "peak" }`.
  - `window_ms` is how long was sampled; `samples` how many times CPU, memory
    and AMD GPUs were read.
  - `cpu`: `{ "threads", "busy_percent", "iowait_percent",
    "per_thread_percent", "load", "temperature_c" }`. `busy_percent` and
    `iowait_percent` are sampled percentages; busy is time neither idle nor
    waiting for I/O. `per_thread_percent` is the busy average of each online
    logical CPU, in number order (an offline one has no entry); `load` the 1, 5 and 15 minute load averages.
  - `memory`: `{ "total", "used", "available", "free", "cached", "shmem",
    "mlocked", "swap_total", "swap_used", "zfs_arc" }`. `used` (`total` minus
    `available`) and `swap_used` are sampled; the rest is the newest reading.
    `available` does not count the reclaimable part of the ZFS ARC, which
    `zfs_arc` reports as `{ "size", "min", "max" }` (`null` without ZFS).
  - `gpus`: the AMD, NVIDIA and Intel GPUs, by PCI address:
    `{ "id", "vendor" (amd | nvidia | intel), "name", "device_id",
    "vram_total", "vram_used", "gtt_total", "gtt_used", "busy_percent",
    "memory_busy_percent", "power_watts", "temperature_c",
    "memory_temperature_c", "core_clock_mhz", "memory_clock_mhz" }`.
    `vram_used`, `gtt_used`, `busy_percent` and `memory_busy_percent` are
    sampled. `gtt_*` (system memory the GPU maps) is AMD only.
    `memory_busy_percent` is the memory controller's load, not how full the
    memory is. NVIDIA figures come from `nvidia-smi`; an Intel GPU is
    identified but carries no figures.
  - `processes`: `{ "by_memory", "by_gpu_memory" }`, largest first, read at the
    end of the window; `by_gpu_memory` holds only processes with GPU memory.
    Processes sharing a GPU context each show all of it, so rows do not add up.
    A row is `{ "pid", "name", "container", "rss", "rss_anon", "rss_file",
    "rss_shmem", "locked", "swap", "gpus": [{ "gpu", "vram", "gtt" }] }`.
    `name` is the kernel's short name; the command line is never read.
    `container` is `null` for a host process or one docker does not list;
    `gtt` is AMD only. NVIDIA process memory covers compute processes. `null`
    for a tenant, and when `top` is 0.
  - `processes_withheld`: true for a tenant, whose answer never holds process
    rows.
  - `unavailable`: `[{ "what", "reason" }]`, what could not be read
    (`sysfs`, `gpus`, `nvidia`, `processes`, `process_gpu_memory`,
    `containers`). Each costs only its own figures.
  - `kubernetes` (operator, on a node that runs k3s): `[{ "namespace", "pod",
    "container", "cpu_millicores", "memory_bytes" }]`, largest memory first,
    from the cluster's metrics API. `kubernetes_error` instead when it cannot be
    read; the rest of the answer stands.
- **Errors:** `invalid_input`, `unknown_node`, `not_found` (`no_helper`),
  `unreachable`, `forbidden_by_grant`, `denied`, `helper`.
- **`untrusted`:** the GPU, process and container names, and each
  `unavailable` reason.
- Grantable, on a `node` rule; op key `node.stats`, a member of `@read`.
- **CLI.** `hlctrl node-stats NODE [--window-seconds N] [--top N]` (`--window` is
  the same flag), the admin's: a table, or the same fields with `-o json`.

### `homelab_docker_image_prune`

Remove unused images on a node (`docker image prune -f`). **IRREVERSIBLE**: a
removed image must be pulled or rebuilt. Images only — never containers,
volumes or networks.

- **Args:** `node` (required), `unused_older_than_hours?` (1 to 8760; absent
  removes dangling images only, present removes every unused image older than
  that; anything else is `invalid_input`), `reason?`, `changelog?`
  (§Conventions: omitted, the op's default; `true` records the entry; `false`
  writes none, operators only).
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere). Tier: write.
  Policy key `docker.image_prune`.
- **Returns:** `{ "node", "deleted": [ids], "untagged": [references],
  "space_reclaimed": "<docker's text>", "changelog" }`.
- **Errors:** `reason_required`, `invalid_input`, `unknown_node`, `not_found`
  (`no_helper`), `unreachable`, `denied`, `helper`.
- **CLI.** `hlctrl docker-image-prune NODE [--unused-older-than-hours N]
  [--reason R] [--changelog | --no-changelog] [--yes]`; nothing is asked (the
  images can be pulled again);
  `--yes` is accepted and ignored.

### `homelab_docker_volumes`

Every docker volume on a node (op `docker.volume_ls`), for finding what a
removed project or service left behind. Read-only, tier: base. **Operator
only** (admin): the op is ungrantable, so a grant is `forbidden_by_grant`; a
tenant role is `denied` (`tenant_scope`) by the helper, which reads every
project's volumes. The containers come from the containers' own mounts
(`docker ps -a`), so a stopped container counts as a reference.

- **Args:** `node` (required), `orphans_only?` (default false: only volumes
  no container references), `project?` (only volumes whose
  `com.docker.compose.project` label is exactly this; a wildcard or a
  non-project name is `invalid_input`), `include_size?` (default false: also
  docker's size per volume, which walks every volume and can be slow).
- **Returns:** `{ "node", "volumes": [{ "name", "driver", "size"?, "project"?,
  "compose_volume"?, "containers": [{ "container", "running" }],
  "containers_truncated", "orphan" }], "truncated" }`. `size` is docker's
  text and is absent when not asked for or not reported; the mountpoint is
  never shown. `project` and `compose_volume` are the `com.docker.compose.*`
  labels. `orphan` is true when no container, running or stopped, mounts the
  volume. The filters apply to the listing; `truncated` says the node has more
  volumes than the helper's cap.
- **Errors:** `invalid_input`, `unknown_node`, `not_found` (`no_helper`),
  `unreachable`, `forbidden_by_grant`, `helper`.
- **CLI.** `hlctrl docker-volumes NODE [--orphans-only] [--project P]
  [--include-size]`; the table marks stopped containers and orphans.

### `homelab_docker_volume_remove`

Remove one docker volume on a node (`docker volume rm`, op
`docker.volume_remove`). **IRREVERSIBLE**: the volume's data is gone and no
snapshot covers it. **Operator only** (admin): the op is ungrantable. `name`
is a lookup key into the node's own `docker volume ls`, never a pattern: an
unlisted name is `not_found`, and the helper removes by the name docker
listed.

- **Args:** `node` (required), `name` (required; a wildcard or a name docker
  would not accept is `invalid_input`), `expect_project?` (the volume's
  compose project label must be this, else `conflict`, reason
  `project_mismatch`), `reason?` (required where the policy table says so),
  `changelog?` (§Conventions: omitted, the op's default; `true` records the
  entry; `false` writes none), `preflight?` (default `false`,
  §*Preflight* below).
- **In use.** A volume that any container mounts, running or stopped, is
  refused: `conflict`, reason `in_use`, `data.containers` naming them and
  `data.running` the ones running. There is no force: docker itself keeps a
  volume while any container references it, and this op never removes a
  container. Remove the containers first (`homelab_compose_remove` `rm`),
  then the volume.
- An `always` tool (§Conventions, *Approval*), handler-gated: the tool settles
  its `always` ask itself, once, after it has resolved the node and checked
  the name, so a `preflight` call — which returns before that point — asks
  nothing. Tier: write. Policy key `docker.volume_remove`; grant op key
  `docker.volume_remove` (target kind node), which is not grantable.
- **Returns:** `{ "node", "name", "project"?, "exists", "residual": [volume
  rows as in `homelab_docker_volumes`], "changelog" }`. The post-state is read
  back after the removal: `exists` is false once the node no longer lists the
  volume (null when the listing could not be read), `residual` the volumes
  still labelled with the same project, so a leftover is seen at once.
- **Errors:** `reason_required`, `invalid_input`, `unknown_node`, `not_found`
  (the volume, or `no_helper`), `conflict` (`in_use`, `project_mismatch`,
  `changed`), `unreachable`, `forbidden_by_grant`, `locked`, `helper`.
- **Helper (all callers).** Under the labelled project's exclusive lock the
  volume is inspected again before the removal. The helper's own tenant
  containment (a tenant may remove only a volume labelled with one of its own
  projects, `denied` `tenant_scope`; an unlabelled volume is the admin's) is
  not reachable through this tool, which is not grantable.
- **CLI.** `hlctrl docker-volume-remove NODE NAME [--expect-project P]
  [--reason R] [--changelog | --no-changelog] [--preflight] [--yes]`;
  nothing is asked (the CLI has no
  approval gate); `--yes` is accepted and ignored.

**Preflight** (`preflight: true`, op `docker.volume_remove_preflight`): what
the removal would do, without removing anything. The name and project are
validated exactly as the removal validates them, then the node's own
`docker.volume_ls` is read — the same listing the helper resolves the name
from, and the same read that finds the containers that mount it. No
`docker.volume_remove` is sent, nothing is locked, no approval is asked and no
changelog entry is written.

- `would` is `remove` when the node would take the volume and `refuse` when it
  would not. A refusal the real call would answer with is in `would_refuse`, in
  that refusal's own envelope, and the call is `ok`: a preflight reports, it
  does not fail for the thing it is checking. The two it reports are the
  helper's own `conflict` / `in_use` (naming `data.containers` and
  `data.running`) and `conflict` / `project_mismatch`, judged in the helper's
  order: the label first, then the containers. What the helper can only learn
  under its lock — that the label changed between its two inspects — is not a
  preflight's to guess at, so it is never reported.
- **Returns:** `{ "node", "name", "driver", "size"?, "project"?,
  "compose_volume"?, "containers": [{"container", "running"}],
  "containers_truncated", "orphan", "would": "remove" | "refuse",
  "would_refuse"? }` — the volume's row as `homelab_docker_volumes` lists it.
  It has no mountpoint and no arbitrary labels: docker's own listing is what
  the removal resolves from, and a preflight adds no read of its own. `size`
  is present only when the node reported one without being asked: a preflight
  does not run docker's size scan, which is slow and is not part of the
  removal.
- What the real call refuses of the *call* stays an error, answered exactly as
  the removal answers it and before the node is asked: `invalid_input` for a
  wildcard or a name docker would not accept, and `not_found` for a name the
  node does not list. `unknown_node`, `unreachable` and `forbidden_by_grant`
  are errors too.
- The preflight is the operator's, like the removal: `docker.volume_remove_preflight`
  is not grantable, and a grant's call is `forbidden_by_grant`.
- **CLI.** `hlctrl docker-volume-remove NODE NAME --preflight` is the same
  function and the same result. It prints the row (`volume <name> (project <p>) on <node>, driver <driver>, …`,
  then who mounts it), then `would remove it` or `would refuse: <kind> <reason>: <message>`. There is no post-state
  line, since nothing was removed.

### `homelab_helper_update`

Update a node's `hlctrl-priv` helper to a release (`helper.update`, `docs/node-privileged-helper.md`
§11.2). The tool first fetches the helper's `meta.hello` and compares its version with the
requested one: only a helper behind it is sent `helper.update`. On a Debian node the helper
downloads the release from the registry in its own policy, verifies the Ed25519 signature
against the key pinned there, checks that the new binary runs and accepts the node's policy,
keeps the old binary as `<binary>.prev` and renames the new one over it; the tool then fetches
`meta.hello` again and the result is `updated` with action `installed` when the new helper
reports the version. On a NixOS node the helper starts `nixos-upgrade.service` and this tool
polls (every 5 s, for up to ten minutes) until the helper reports the version and the unit is
no longer running: `updated` with action `started`. The registry, package, key and binary path
are the node's; the request names only a version. The node opts in with an `update` section
in its policy, else the call is `helper` / `unavailable`. The helper restarts as part of an
update: its version afterwards is the one to expect. The call is **not undoable** through this
tool: a helper newer than the version is left alone, and rolling back is done on the node
(`<binary>.prev`, or `packaging/ansible/update-binary.sh` with an older `--version`).

- **Args:** `node` (required; an enabled inventory node, else `unknown_node`; one marked
  `helper: false` is `not_found` with `data.reason: no_helper`, and is not contacted),
  `version?` (`X.Y.Z`, strict numeric; absent means this server's own version; anything else
  is `invalid_input`), `reason?`, `changelog?` (§Conventions: omitted, the op's
  default; `true` records the entry; `false` writes none, operators only).
- An `always` tool (§Conventions, *Approval*: flagged `_meta["anthropic/requiresUserInteraction"]: true` where the client asks on the flag, gated by the server elsewhere). Tier: write.
  Policy key `helper.update`; grant op key `helper.update` (target kind node).
- **Returns**, `status` one of:
  - `updated`: `{ "node", "status", "platform": "debian"|"nixos", "action": "installed"|"started",
    "from", "to", "changelog" }`. One changelog entry is written (category `helper`, action
    `update`, subject `hlctrl-priv <from> -> <to>`).
  - `unchanged` (the helper already is the version), `ahead` (the helper is newer; a downgrade
    is installed by hand) or `unparseable_version` (the helper's version is not `X.Y.Z`, a
    development build, so it cannot be ordered): `{ "node", "status", "version" }`, `version`
    being the helper's. Nothing is sent to the helper for `ahead` and `unparseable_version`,
    nor for `unchanged` found by the comparison. No changelog entry.
  - `unverified` (the node changed but the update did not end clean): `{ "node", "status",
    "platform", "action", "from", "to", "error", "rollback", "changelog" }`. With action
    `installed`, the binary was swapped and the new helper did not answer `meta.hello`
    (`error` is the transport's or helper's envelope) or reported another version (`helper` /
    `command_failed`, `reason: post_install_version`, `data.helper_version`). With action
    `started`, the helper reported the version and the upgrade unit then ended `failed`
    (`command_failed`, `reason: unit_state`, with the unit `detail`) or could not be read.
    `rollback` names how to undo it (`<binary>.prev` on Debian, the previous NixOS generation
    on NixOS). One changelog entry is written (subject `hlctrl-priv <from> -> <to>
    (unverified)`).
  - `timeout` (a started update had not finished): `{ "node", "status", "state":
    "idle"|"running"|"failed"|null, "helper_version": string|null, "detail": string|null,
    "changelog" }` (each `null` when no poll answered; `helper_version` is the version when the
    helper switched and the unit was still running). The upgrade may still be running; read
    `homelab_helper_status`. One changelog entry is written (category `helper`, action
    `update`, subject `hlctrl-priv -> <to> started (timeout)`), since the upgrade was started.
    A `failed` call (the error envelope) writes none.
- **Errors:** `reason_required`, `invalid_input`, `unknown_node`, `not_found` (`no_helper`),
  `unreachable`, `denied`, `helper` with the helper's own `kind`: `unavailable` (no `update`
  section, feature `update`, `reason: not_configured`; on Debian a host that is not `x86_64`,
  feature `update`, `arch`; no upgrade unit, feature `nixos_upgrade_unit`),
  `validation_failed` (`reason`: `downgrade`, `signature`, `public_key`, `version`, `policy`,
  `registry_token`), `locked` (`helper_update`), `conflict` (`binary_replaced`), `denied`
  (rules `update_dir`, `update_staged`, `registry_token`, `update_redirect`: a redirect the
  helper does not follow, anything but GitHub's one redirect from `github.com` to its asset
  storage host), `command_failed` (`download`: an answer other than HTTP 200 once that one
  redirect is followed; `unit_state`, `not_upgraded`, or a failed `curl`). A failed call changes nothing on the
  node.
- **CLI:** `hlctrl privileges --update [--version X.Y.Z] [--reason R]
  [--changelog | --no-changelog] [--node X | --all-nodes]`, on the same `node_ops::helper_update`. It asks for no confirmation
  (`--yes` is accepted and ignored). It updates every enabled helper node
  by default (a node marked `helper: false` is listed `skipped` in that scan, and refused as
  here when named with `--node`); `--reason` writes the same changelog entry for each node
  changed. Its `-o json` body carries this tool's fields per node (`node`, `host`, `status`,
  ..., `changelog`) and a failed node's own error envelope under `error`; it exits 1 when any
  node is `failed`, `timeout`, `unverified` or `unparseable_version`. On a NixOS
  node the CLI waits up to 20 minutes (the tool waits 10) before reporting
  `timeout`.
- At startup the server also runs this operation by itself on each node whose helper is older
  than the server (DESIGN.md, *Helper updates*; audited as `helper/update`). A node whose
  policy has no `update` section has not opted in, and a helper without `helper.update`
  (`unsupported_operation`) cannot update itself; both are skipped there, with no error, so
  `/healthz` stays `ok`. An explicit request still returns the error. There is no update
  retry: a node not updated then is updated at the next server start or by hand with
  `hlctrl privileges --update`.

### `homelab_helper_status`

A node's helper version and update state. Read-only, tier: base. Use it after
`homelab_helper_update` times out.

- **Args:** `node` (required).
- **Policy key / grant op key:** `helper.status` (target kind node).
- **Returns:** `{ "node", "helper_version" (fetched now, not from the cache),
  "client_version" (this server's), "plan": "behind"|"current"|"ahead"|"unparseable",
  "platform", "state": "idle"|"running"|"failed"|null, "detail", "filesystem",
  "filesystem_warning" }`. `filesystem` is the node's declared filesystem
  (`zfs`, `btrfs` or `directory`); `filesystem_warning` is `null` when it agrees
  with the features the helper reports in `meta.hello`, otherwise the reason (a
  warning only). `state` is `null` (and
  `detail` `null`) from a helper that does not list `helper.update_status`, one without
  self-update; its version and `plan` still come back. `plan` compares the helper
  with the server (`unparseable` for a version that is not `X.Y.Z`, a development build);
  `detail` is `null` on Debian and, on NixOS, the upgrade unit's `ActiveState`, `SubState` and
  `Result`. Works on a node whose policy has no `update` section.
- **Errors:** `unknown_node`, `not_found` (`no_helper`: the node is marked `helper: false`;
  it is not contacted), `unreachable`, `denied`, `helper` (`helper_unavailable` when no helper
  answers).
- **CLI:** `hlctrl privileges --status [--node X | --all-nodes]`, which asks every enabled
  helper node by default (a node marked `helper: false` is listed `skipped` in that scan, and
  refused as here when named with `--node`); its `-o json` body carries this tool's fields per
  node (`node`, `host`, `helper_version`, ...) and a failed node's own error envelope.
  `hlctrl privileges --check` also shows the helper's version beside the controller's.

### `homelab_docker_exec`

Run a command inside one container (`docker exec`), through the helper's
`docker.exec`. The command is an argv array: it is never a shell string, and the
tool never runs anything on the node's host. No TTY, stdin, `--privileged`,
detach or environment flag can be expressed: the tool has no argument for any of
them, and the helper sends `stdin: false`. **Not undoable**: whatever the
command does inside the container stays done, and the server does not know what
that is. `hlctrl docker-exec` is the CLI counterpart (see *CLI* below).

- **Args:** `service` (required), `node?`, `argv` (required; array of 1 to 64
  strings, each 1 to 4096 bytes and free of NUL; the first is the program; for
  a pipeline or redirection pass `["sh", "-c", "..."]`), `user?` (`docker exec
  -u`: `[A-Za-z0-9_.-]{1,32}(:[A-Za-z0-9_.-]{1,32})?`, no leading `-`),
  `workdir?` (`docker exec -w`: an absolute path, at most 4096 bytes, no NUL),
  `timeout_secs?` (1 to 3600; default 60), `max_output_bytes?` (1 to 16777216,
  16 MiB; default 1048576, 1 MiB), `reason?` (required only where
  `server.yaml` sets `require_reason` for `docker.exec`, and for a grant; a
  blank or missing one is then `reason_required`), `changelog?` (an exec is
  routine: omitted, no entry is written, `{"logged": false, "reason":
  "routine"}`, unless the owner's `server.yaml` sets `changelog: record` for
  `docker.exec`; `true` records it under `reason`, so pass it for a command
  that changes something; an owner's `never` still wins; `false` writes none,
  operators only, a grant's `false` is `invalid_input`). A value outside these
  rules is `invalid_input`, refused whole (nothing is stripped), before any
  node is asked. An argv element may start with `-`: it runs after the
  container, as the command's own argument, never as a `docker exec` option.
  An argument the tool does not take (`env`, `stdin`, `tty`, `privileged`, any
  other) is refused when the call is decoded, never ignored: the answer is a
  JSON-RPC error `invalid_params` ("failed to deserialize parameters: unknown
  field ..."), not a tool error envelope, and nothing is resolved. The grant
  and audit administration tools and `homelab_report_status` refuse an
  unknown argument the same way; every other tool ignores one.
- **Target resolution is per running container, by exact name, for every
  caller.** `service` is a lookup key resolved through discovery (`docker.ps`)
  against the containers the nodes run, matched exactly as a compose project
  label, a compose service label or a container name: never a substring of a
  name or an image, an operator's call included (unlike `homelab_logs`, where
  an operator's name falls back to a substring). The name is resolved to one
  compose service first, stopped containers included, and then to that
  service's running container (`discovery::resolve_exec_container`), so a
  stopped service is never exchanged for a running sibling: the candidates are
  the matches whose service label or container name equals `service` (when
  none does, as for a bare project name, every match: a query equal to a
  service or container name names that service, even when it is also the
  project's name); candidates of more than
  one service (by node, project and service, running or not) are `ambiguous`;
  of the one service's candidates, only a container whose state is `running`
  counts, so a stopped container of the same service (a stale replica) is
  never chosen and never makes the name ambiguous, while two running ones are
  `ambiguous` until one is named by its container name. `ambiguous` carries
  `candidates`, `{node, service, container, state}` objects. Nothing running
  to resolve to (the name matches nothing, the service it names is stopped, or
  it is a project the helper locates but that never ran) is `not_found` with
  the message `'<service>' matches no running container`, whatever the case.
  The helper is sent the name of the container discovery resolved, never the
  caller's string; it resolves that name again against `docker ps -a` and runs
  `docker exec` on its full id. For a grant, the name is resolved over every
  match on the nodes the grant lists `docker.exec` on, and only the container
  it resolves to must be in scope (out of scope: `forbidden_by_grant`), so a
  container the resolution passes over (a stopped replica, a project service
  the name did not name) never refuses the call; an `ambiguous` reaches a
  grant only when every candidate is in scope, and is otherwise
  `forbidden_by_grant`, as is `not_found`.
- **Returns:** `{ "node", "service", "container", "exit_code", "stdout",
  "stderr", "timed_out", "truncated", "duration_ms", "redactions", "scrub_incomplete"?,
  "changelog" }`, plus
  `"note"` when `timed_out` or `truncated` is true. A command that exits
  non-zero is a successful call with that `exit_code` (128 + signal for a
  signalled one), not an error. `stdout` and `stderr` are the bytes the
  container wrote, decoded to text only here: invalid UTF-8 is replaced with
  U+FFFD (as is a character the output cap cut in half), and nothing is
  trimmed. `duration_ms` is the wall time of the helper call as the server
  measured it. `redactions` is the number of occurrences of a known secret
  value the helper replaced with `<redacted>` in `stdout` and `stderr` (0 when
  none; always present in this body).
- **Timeout and output cap.** `timed_out` is true when the run reached
  `timeout_secs` (default 60); `truncated` is true when stdout and stderr
  **together** passed `max_output_bytes` (default 1 MiB): exactly that many
  bytes are returned, split between the two as the command wrote them. Either
  way the helper killed the process group of the `docker exec` client it
  started; `exit_code` is how that client ended. **The command inside the
  container may still be running**: killing the client does not stop the
  process dockerd started in the container, and `note` says so. A killed client
  whose status could not be reaped is an error (`helper`, kind
  `limit_exceeded`) rather than a result.
- Mode `dynamic` by default (§Conventions, *Approval*): it carries no
  `_meta["anthropic/requiresUserInteraction"]` flag, and a grant's `approval`
  map can set it for that grant (`"homelab_docker_exec": "required"`). Tier:
  write. Policy key `docker.exec` (`require_reason` false by default for an
  operator; a grant always needs a `reason`); the
  project the policy is resolved for is the resolved container's compose
  project, and the check runs after resolution, so a missing reason on a
  service that does not resolve is that resolution's error.
- **Grants.** Grantable on a container, project or root target only (§Routes
  and principals). A node rule listing `docker.exec` is refused when a spec is
  created or replaced (`homelab_grant_create` and `homelab_grant_update`
  answer `invalid_input`: the op may be granted only on a rule naming a
  container or a compose project). A stored grant whose node rule lists it
  still loads, so `homelab_grant_show`, `homelab_grant_update`,
  `homelab_grant_extend` and `homelab_grant_revoke` work on it, but that rule
  authorizes no `docker.exec` call and does not make `homelab_docker_exec`
  visible to the grant; its other ops on the node take effect. A container
  rule reaches its own container only, never its project by the project's
  name; a project rule reaches every container of the project, a root rule
  every container of the projects in its root. A grant may
  name the `hlctrl-mcp` container or its project in a rule, but the call is
  still refused (below).
- **Self-target.** A resolved container of the server's own compose project
  (`HLCTRL_MCP_SELF_PROJECT` on `HLCTRL_MCP_SELF_NODE`, see *Self identity*):
  a command there would run beside the server's credentials and secrets. A
  grant's call is refused with `self_target` before any `docker.exec` is
  sent; an admin's asks for approval (trigger `self_target`), in the same
  request as `exec_privileged` when both fire. The guard exists only when
  both variables are set: without them the server's own containers are
  exec-able, and startup logs a warning saying so. See
  `docs/operation-safety-architecture.md` §6, *Reach of
  `homelab_docker_exec`*.
- **Approval.** An operator's call into a container the node's helper judges
  privileged (`docker.container_inspect`'s `privileged`: `--privileged`, a
  root-equivalent capability, a host namespace, a device or a mount reaching
  the daemon socket) asks for approval through the client's gate (trigger
  `exec_privileged`), after the target resolves and the reason is checked and
  before anything runs; the summary names the node, project, service,
  container and argv. The inspection is made only when the trigger can fire
  (an operator, mode not `never`, `exec_privileged: ask`). A grant is never asked: whether it may exec into a
  privileged container is its rule's `exec_privileged` and the node's
  helper. A grant's `approval` map is advertised metadata only (§Routes and
  principals, *Approval overrides*).
- **Output scrub, no argv allowlist.** The helper replaces known secret values
  in `stdout` and `stderr` with `<redacted>` before the output leaves the node
  (`redactions` counts the replacements). The scrubbed values are: the content
  of every regular file anywhere under a `secrets` directory (name matched
  case-insensitively) of the container's compose project directory, as the
  whole trimmed content, each line, and, for a `*.env` file only, the unquoted
  text after the first `=` of each line, leaving out comment lines (`#`) and
  PEM armor lines (`-----`), and, for any file that parses as dotenv, each
  assignment's value as compose reads it (a compose `secrets:` file kept outside
  `secrets/` is not read; a container in no compose project, or in one outside
  every projects root, gets every project's, the node-wide set, which a grant
  is refused); what the container gets from another directory's `secrets/`
  that an admin wired in (everything its mounts reach, a `secrets:` or
  `configs:` `file:` among them, and the container's values of the names an
  `env_file` there assigns); the container's own values of every environment variable a
  dotenv file under `secrets/` assigns, whatever its name; and the values of the
  container's environment variables whose names the server sends (names only,
  never values). The server picks
  those names from the container's environment, read with
  `docker.container_detail`, by the judgement `homelab_inspect` applies to env
  values (`inspect::secret_env_names` over `files::redact::mask_env`'s name
  and value-shape heuristic, plus the node policy `fs.redact` rule for the
  project's `.env`); it costs one extra helper
  round trip per call, and a container whose environment cannot be read is not
  run in (the error is returned). The tool has no argument for any of this.
  Matching is literal and on bytes; the longest value wins; a value split
  across pipe reads is still caught; values shorter than 6 bytes are never
  scrubbed. The scrub looks only at the output, not at the command, so
  `sh -c`, `&&` chains and pipelines are covered alike. A `secrets` directory
  that cannot be listed, or an entry directly in it that cannot be read (a
  symlink, a special file, a file over 1 MiB, an unreadable file), refuses the
  call before the command starts (`helper`). In a subdirectory such an entry,
  and anything past the depth (16) or file (4096) caps, is skipped with a
  warning in the helper's log and not scrubbed. Secrets whose scrub values total more than 16 MiB refuse the
  call before the command starts (`limit_exceeded`) rather than run partly unscrubbed. The node-wide set and the values
  delivered from another directory are lenient: what cannot be read is skipped with a warning, and the result
  carries `scrub_incomplete: true`. Each value is also matched in its JSON-escaped forms. It does **not** catch output the
  command transformed (base64, hex, reversed, a hash, a character at a time),
  a secret held only in a file outside the project's `secrets/` directory, or an
  environment variable the server did not name (a secret under an innocuous
  name with an ordinary-looking value). A named value longer than 4096 bytes
  is scrubbed only as the first 4096 bytes. It is best-effort, not a boundary. The
  argv is not filtered. Helper design `docs/node-privileged-helper.md`
  §10.5.
- **Privileged containers, by role.** An operator session (admin) execs into
  a privileged container once the user approves it (*Approval* above), and a
  privileged container is root on the host. A grant token (tenant) is refused an exec into a
  privileged container (`denied`, `rule: exec_into_privileged`) unless its
  allowance carries `exec_privileged`, and one with a mount whose reach to the
  docker socket cannot be judged the same way, with `reason:
  unjudgeable_mount` and the `mounts`. The node policy's `exec_into_privileged`
  key is not read for this decision. A tenant is also confined to its
  projects: a container whose `com.docker.compose.project` label names none of
  them (or that has no label) is `denied`, `rule: tenant_scope`, before
  anything runs; the same holds for `homelab_logs` and `homelab_inspect`. A container is privileged when
  any of these holds: `HostConfig.Privileged`; `pid: host`; `network_mode:
  host`; an added capability among `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`,
  `SYS_RAWIO`, `SYS_BOOT`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF` and `ALL`
  (with or without the `CAP_` prefix); any mapped device; a mount, writable or
  not, of a docker socket or a directory holding one; a writable bind mount
  (any mount but a docker volume; a mount of unreported type counts as a
  bind) whose source, as written, is at, beneath or above one of `/etc`, `/root`,
  `/var/run`, `/run`, `/proc`, `/sys`, `/dev`, `/boot`, `/usr` and
  `/var/lib/docker`, has a `.ssh` component, or is `/home` or a home directory
  directly beneath it (helper design §10.6;
  `docker::parse::container_inspect_with`). This judgement is the node helper's: a node keeps the rule of the `hlctrl-priv` it runs until that helper is updated (`homelab_helper_update`), and `hlctrl privileges --check` does not report a helper whose rule differs, since the rule changes no request schema.
  The judgement is a denylist (listed capabilities, host namespaces, devices,
  the socket, writable binds at, beneath or above the listed host
  directories judged by the source path as written, symlinks not followed),
  so against whoever creates the container it is a speed bump, not a
  boundary: the control on exec is not granting `docker.exec` broadly.
- **Audit and changelog record different things.** The audit row (local to
  the server, in its state directory) has the container as its target
  (`{type: container, node, project, container, root?}`) and `argv` as supplied: the
  array, or, when its JSON passes 1024 bytes, that JSON text cut there (`…`
  marks the cut) with `argv_truncated: true`. Once the run returns it also
  carries `exit_code`, `duration_ms`, `stdout_bytes`, `stderr_bytes`,
  `timed_out` and `truncated`; a run that fails at the helper still records the
  container and argv. An argv that carries a secret therefore puts it in the
  audit row. The changelog entry, written only on request (`changelog`
  above; git-tracked, pushed to the state
  repository), has `reason` as its summary, tags `docker` and `exec`, the node,
  and a body naming only the container and the program, `<container>:
  <argv[0]>`: never an argument, the exit code or the output. An `argv[0]`
  holding a backtick, whitespace or a control character is recorded as
  `<withheld>` (`node_ops::exec_changelog_program`). A call that failed after
  the command may have started is recorded with `(outcome unknown: the call
  failed)` appended.
- **Errors:** `invalid_input`, `not_found`, `ambiguous` (+`candidates`),
  `unknown_node`, `reason_required`, `forbidden_by_grant`, `self_target`,
  `unreachable`, `denied` (+`rule: exec_into_privileged` or `tenant_scope`,
  `target`), `helper` (e.g. kind `helper_unavailable`, `limit_exceeded`), and
  for an operator the approval codes (`approval_required`, `approval_declined`,
  `approval_unavailable`, `approval_stale`).
- **CLI.** `hlctrl docker-exec <service> [--node N] [--user U] [--workdir W]
  [--timeout-secs N] [--max-output-bytes N] [--reason R] [--changelog |
  --no-changelog] [--yes] -- <argv...>`.
  It runs the same core function as the tool (`node_ops::run_recorded_exec`
  over `node_ops::exec_request` and `node_ops::docker_exec`), so the same input
  is refused for the same reason, the service resolves to one running
  container exactly as for the tool (`discovery::exec_container` over
  `discovery::resolve_exec_container`), and the printed fields, the `note`, and the changelog entry
  (including the entry for a failed call that may have run) are the tool's. The
  argv is whatever follows `--`, verbatim, and is never a shell string; the
  command has no TTY, stdin, `--privileged`, detach or environment flag.
  `--reason` is optional. An exec is routine on the CLI too: an entry is
  written only with `--changelog` and `--reason` (the reason is its summary);
  with `--reason` and no `--changelog` the result's `changelog` is `routine`
  (`no reason` without `--reason`), and
  `--no-changelog` makes it `suppressed`. Nothing is asked (`--yes` is
  accepted and ignored). A
  command that exits non-zero is a successful call: the
  JSON carries its `exit_code` (and `redactions`) and the process exits 0. The
  output goes through the same scrub. The self-target refusal
  and the policy engine are the server's; the CLI has neither. The CLI keeps
  no audit log, so a CLI run's full argv is recorded nowhere durable: its
  changelog entry, when it asks for one, names the container and the program
  (argv[0]) only.

### `homelab_docker_copy_in`

Write **one file** into one running container (`docker cp` of bytes the call
carries), through the helper's `docker.copy_in` — a config file, a script, a
public key — without editing anything on the node's filesystem. The bytes are
the call's own input stream: they are never a node path, never a command
argument, and never a shell string, and no code runs. The helper writes a
one-entry tar it builds itself, into the container's parent directory, with no
`-a`/`--archive` and no `-L`/`--follow-link`, so docker neither carries host
ownership across nor follows a link that is inside the container. **Not
undoable**: the file replaces whatever was at the path. `hlctrl docker-copy-in`
is the CLI counterpart (see *CLI* below).

- **Args:** `service` (required), `node?`, `path` (required: absolute inside
  the container, 1 to 4096 bytes, no NUL or control character, no empty, `.`
  or `..` component, no trailing `/`, and its last component at most 99 bytes),
  exactly one of `content` (text) or `content_base64` (bytes) — both or
  neither is `invalid_input`, `sha256?` (64 lowercase hex: checked **here**,
  before anything is sent; a mismatch is `invalid_input` and no node is
  contacted), `mode?` (three or four octal digits, at most `2777`, the same
  spelling `homelab_file_attrs` takes; default: the mode of the file that is
  already there with its setuid and sticky bits dropped, or `0644` for a new file), `owner?` (`uid:gid`, both decimal
  numbers — a name is refused, because there is no `chown` inside a container to
  resolve one; default: the owner of the file that is already there, or `0:0`
  for a new file), `overwrite?` (default `false`),
  `reason?` (required only where `server.yaml` sets `require_reason` for
  `docker.copy_in`, and for a grant), `changelog?` (omitted: recorded when a
  `reason` is given, unless the owner's `server.yaml` `changelog` setting for
  `docker.copy_in` says otherwise; `true` records it; `false` writes no entry,
  and is refused for a grant). A value outside these rules is
  `invalid_input`, refused whole, before any node is asked. An argument the
  tool does not take (`encoding`, `append`, `mkdir`, `source`, any other) is
  refused when the call is decoded, never ignored.
- **A replacement keeps what it replaces.** With no `mode` or `owner`, the file
  that arrives gets the mode and the owner the file it replaces had: the helper
  reads them off the same probe that shows a file is there, so copying an app's
  `0600` config over itself neither makes it world-readable nor hands it to
  root. An inherited mode is capped the way a requested one is: setuid and
  sticky are dropped, so an overwrite never leaves a setuid or sticky file made of
  the bytes this call chose; setgid stays, because a call may ask for it. A call
  that names either decides it. A file that is not there yet gets `0644` and
  `0:0`.
- **Size limit.** At most **16777216 bytes (16 MiB) decoded** — the helper's
  own stream limit for the op. More is `invalid_input` naming both the size it
  was given and the limit. A `content_base64` text longer than what 16 MiB can
  encode is refused on its encoded length, before it is decoded, so an
  enormous string is never allocated; the message names the encoded size and
  the encoded limit.
- **Target resolution is exactly `homelab_docker_exec`'s**: `service` matched
  exactly (never a substring, an operator's call included) to one compose
  service, then to that service's one **running** container
  (`discovery::resolve_exec_container`); a stopped service is `not_found`, an
  ambiguity is `ambiguous` with `candidates`. The helper is sent the name
  discovery resolved, never the caller's string, and resolves it again against
  `docker ps -a`; only the full id it found reaches `docker cp`. For a grant,
  only the container it resolves to must be in scope.
- **Returns:** `{ "node", "container", "path", "size", "sha256", "verified",
  "replaced", "changelog" }`. `size` and `sha256` are the bytes the call sent,
  which the helper confirmed by reading the file back and hashing it (a write a
  read-back did not confirm is `verify_failed`, below, not a result); `verified`
  is true only when the container returned exactly those bytes when the helper
  read the file back, and
  `replaced` that a file already there was overwritten. **The content is in no
  answer, audit row or changelog entry.**
- **Nothing is written on a refusal.** The helper reads and checks its stream
  first (a short stream or a digest that is not the declared one is `conflict`
  with `reason: checksum_mismatch`, and no docker call is made), resolves the
  container, takes the project's lock, resolves it again, and only then probes
  the target by reading it back: a regular file already there is `conflict`
  with `reason: exists` unless `overwrite`, and a directory or a link is
  `conflict` with `reason: not_a_file` and is **never** replaced. A container
  that stopped between the two listings is `conflict` (`not_running`,
  `changed`). A probe docker refuses for another reason is that error, and one
  that answers nothing at all is an internal error — neither is ever read as an
  absent path and written over. What does mean "absent" is docker's own words
  for it (`Could not find the file … in container …`, the older `No such
  container:path: …`), never a guess from a silence and never a stat failure that
  does not name the path: a daemon error about some other path must not let the
  write replace an existing file without `overwrite`.
- **A write that cannot be read back is not a success.** The helper reads the
  file back and hashes it; if it does not get exactly the declared bytes, the
  call is `verify_failed` with `data` `{what: "upload", reason, exists: false,
  verified: false, node, container, path, size, sha256, replaced, read_back_sha256?,
  read_back_size?}` — the bytes may or may not be there, and the answer says
  which is unknown rather than claiming either. `size` and `sha256` are what was
  sent; `read_back_sha256` and `read_back_size` are what the container gave back,
  when anything did. `reason` is `read_back_failed` only when the read-back
  echoed both declared values, which is what the helper answers when nothing
  came back at all, and `mismatch` when the file that came back is another one
  in its digest, its size, or both. The write is recorded: the changelog entry
  names it with `, UNVERIFIED: read-back failed` or `, UNVERIFIED: read-back
  differs (<digest> / <size>)` and its row is in
  `data.changelog`, because a write nobody can confirm is exactly what someone
  reading the log later needs to find.
- Mode `dynamic` by default (§Conventions, *Approval*): it carries no
  `_meta["anthropic/requiresUserInteraction"]` flag, and a grant's `approval`
  map can set it for that grant (`"homelab_docker_copy_in": "required"`). Tier:
  write. Policy key `docker.copy_in` (`require_reason` false by default for an
  operator; a grant always needs a `reason`); the project the policy is
  resolved for is the resolved container's compose project, and the check runs
  after resolution.
- **Grants.** Grantable on a container, project or root target only (§Routes
  and principals) — the same three `docker.exec` takes, because writing a file
  a container may read is the same reach as running a command in it. A node
  rule listing `docker.copy_in` is refused when a spec is created or replaced.
  A container rule reaches its own container only; a project rule every
  container of the project; a root rule every container of its projects. A
  grant is **never asked**: what its rules and the node's helper allow it does,
  and anything else it is refused. Its copy into a privileged container needs
  `exec_privileged: true` on a covering rule, exactly as `docker.exec` does
  (`denied`, `rule: exec_into_privileged`, or `reason: unjudgeable_mount`), and
  a container whose `com.docker.compose.project` label names none of its
  projects is `denied`, `rule: tenant_scope`.
- **Self-target.** A resolved container of the server's own compose project
  (`HLCTRL_MCP_SELF_PROJECT` on `HLCTRL_MCP_SELF_NODE`): a file written there
  is one the server reads with its own credentials and secrets. A grant's call
  is refused with `self_target` before anything is sent; an admin's asks for
  approval (trigger `self_target`), in the same request as `exec_privileged`
  when both fire. The guard exists only when both variables are set.
- **Approval.** An operator's call into a container the node's helper judges
  privileged (the `docker.container_inspect` judgement described under
  `homelab_docker_exec`, *Privileged containers, by role*) asks for approval
  through the client's gate (trigger `exec_privileged`), after the target
  resolves and the reason is checked and before anything is written; the
  summary names the node, project, service, container, path, size and
  `overwrite`. The inspection is made only when the trigger can fire (an
  operator, mode not `never`, `exec_privileged: ask`). A grant is never asked.
- **Audit and changelog record different things.** The audit row (local to the
  server) has the container as its target (`{type: container, node, project,
  container, root?}`) plus `path`, `size`, `sha256` and `overwrite`, noted
  before the write, and `replaced` and `verified` after it. No byte of the
  content is in it. The changelog entry (git-tracked) has `reason` as its
  summary, tags `docker` and `copy_in`, the node, and a body naming the
  container, the path, the size and the digest: `<container>:<path> (<n>
  bytes, sha256 <x>)` (`node_ops::copy_in_changelog_subject`), with
  `, UNVERIFIED: read-back failed` or `, UNVERIFIED: read-back differs
  (<digest> / <size>)` on a write the container would not confirm. Every other
  refusal is made before anything is written, and records nothing.
- **Errors:** `invalid_input`, `not_found`, `ambiguous` (+`candidates`),
  `unknown_node`, `reason_required`, `forbidden_by_grant`, `self_target`,
  `unreachable`, `verify_failed` (+`what`, `reason`, `exists`, `verified`,
  `node`, `container`, `path`, `size`, `sha256`, `replaced`, `read_back_sha256`, `read_back_size`, `changelog`), `denied` (+`rule: exec_into_privileged` or `tenant_scope`,
  `target`), `helper` (kind `conflict` with `data.reason` `exists`,
  `not_a_file`, `not_running`, `changed` or `checksum_mismatch`; or
  `helper_unavailable`), and for an operator the approval codes
  (`approval_required`, `approval_declined`, `approval_unavailable`,
  `approval_stale`).
- **CLI.** `hlctrl docker-copy-in <service> --path P (--from FILE | --stdin)
  [--node N] [--mode M] [--owner U:G] [--overwrite] [--sha256 S] [--reason R]
  [--changelog | --no-changelog]`. It runs the same core function as the tool
  (`node_ops::run_recorded_copy_in` over `node_ops::copy_in_request` and
  `node_ops::docker_copy_in`), so the same input is refused for the same
  reason, the service resolves exactly as for the tool, and the printed fields
  and the changelog entry are the tool's. The bytes come from `--from FILE` or
  `--stdin`, exactly one; both read at most one byte past the limit, so a
  source that reports no size of its own — a fifo, a `/proc` file — cannot fill
  memory. `--from` names the file's size as well when its metadata knows it.
  `--reason` is
  optional; given, it is the changelog summary, and without it no entry is
  written. Nothing is asked: the CLI is the admin, and there is no approval
  gate on it. The self-target refusal and the policy engine are the server's;
  the CLI has neither. The CLI keeps no audit log, so a CLI run's path, size
  and digest are recorded only in its changelog entry.

### `homelab_compose_run`

Run a one-shot command in a **new** container of one compose service (`docker
compose run --rm`), through the helper's `compose.oneshot`: a migration, an
admin CLI, a job that is not left running. The command is an argv array, never
a shell string, and nothing runs on the node's host. The container is the
service exactly as its definition renders it: no volume, port, env, env file,
entrypoint, label, name, build, detach, TTY, stdin or privilege can be
expressed. **Not undoable**: whatever the command does, in the container and
through its mounts, stays done. `hlctrl compose-run` is the CLI counterpart
(see *CLI* below). The node's helper must serve `compose.oneshot`: a call to a
node whose helper does not serve it is `unsupported_operation` until it is updated
(`homelab_helper_update`, `hlctrl privileges --update`).

- **Args:** `service` (required: the compose project, as a project label,
  compose service label or container name), `compose_service` (required: the
  service of that project to run in; the helper's service-name grammar
  `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`, no wildcard), `node?`, `argv`, `user?`,
  `workdir?`, `timeout_secs?`, `max_output_bytes?` as for
  `homelab_docker_exec` (`-u`, `-w` of `docker compose run`), `reason?`
  (required only where `server.yaml` sets `require_reason` for
  `compose.oneshot`, and for a grant), `changelog?` (omitted: recorded when a
  `reason` is given, unless the owner's `server.yaml` `changelog` setting for
  `compose.oneshot` says otherwise; `true` records it, an owner's `never`
  still winning; `false` writes none, operators only, a grant's `false` is
  `invalid_input`). A value outside these rules is `invalid_input`, refused whole, before
  any node is asked. An argv element may start with `-`: it follows the
  service, as the command's own argument. An argument the tool does not take
  (`env`, `volumes`, `ports`, `entrypoint`, `tty`, `privileged`, any other) is
  refused when the call is decoded (JSON-RPC `invalid_params`), never ignored.
- **Target resolution.** `service` is resolved through discovery, matched
  exactly for every caller (never a substring), to one compose project
  location: a project with no container (a profile-only tool project) is found
  through its helper's `compose.locate`. More than one location is `ambiguous`
  (name `node`); none is `not_found`. The helper is sent the project name
  discovery resolved, never the caller's string, and resolves it through its
  own enumeration. `compose_service` is a lookup key the helper resolves
  against the project's services with every profile enabled: a service behind
  a profile is addressable, and the run enables its profiles (and those
  compose's default already enabled, and those the services it enables
  require), as `homelab_compose`'s `services` does; a name the project does not
  have is `not_found`.
- **What runs.** Under the project's EX lock (held for the whole run), the
  helper runs the pre-check of what compose reads, renders the project as this
  run renders it, and judges it with the bind check and the compose capability
  check exactly as for `up`: any violation is `helper` kind `bind_denied` with
  the `violations`, and nothing runs. For a tenant whose allowance lacks
  `exec_privileged` (an admin is never judged; the node policy's
  `exec_into_privileged` is not read), the rendered service is judged as
  `homelab_docker_exec` judges a container (*Privileged containers, by role* there: privileged,
  `pid`/`network_mode: host`, a listed capability, a host device (a `devices`
  host path or a `device_cgroup_rules` entry; a CDI device is not one), a
  mount reaching the docker socket (a bind, a device-binding volume, or a
  `secrets:`/`configs:` file source the service references), a writable bind
  of a listed host directory) and refused as
  `denied`, `rule: exec_into_privileged` (`reason: unjudgeable_mount` for a
  mount it cannot judge). Then it runs `docker compose -p <project>
  --project-directory . -f <files> [--profile <p>…] run --rm --no-deps -T
  --pull never --name <project>-<service>-oneshot-<16 hex> [-u <user>] [-w
  <workdir>] -- <service> <argv…>`. Every flag is static or a typed value; the
  name is the helper's own. `--no-deps`: the services it depends on are not
  started (one it needs running must already run). `--pull never`: the image
  is never pulled; a missing image fails the run (`homelab_compose` `pull`
  first). `--rm`: the container is removed when the command exits.
- **Returns:** `{ "node", "project", "service", "exit_code", "stdout",
  "stderr", "timed_out", "truncated", "redactions", "container_left",
  "duration_ms", "changelog" }`, plus `"note"` when `timed_out` or
  `truncated` is true. `service` is the compose service run in. A non-zero
  exit is a result, not an error; when compose itself cannot start the
  container (a missing image) its message is on `stderr`. Compose runs with
  `--progress quiet`, so apart from such a message and a final newline compose
  writes itself, `stderr` is the command's own.
  Output is decoded as for `homelab_docker_exec`: invalid UTF-8 replaced,
  nothing trimmed.
- **Timeout and output cap.** As `homelab_docker_exec` (default 60 s and
  1 MiB, at most 3600 s and 16 MiB, stdout and stderr together). At either
  bound the helper kills the `docker compose run` client and then removes the
  one-off container by its name (`docker rm -f`), so nothing keeps running;
  `note` says so. `container_left` is true when that removal failed: the
  container may still be running, under the name in `note`'s pattern.
- **Output scrub.** As `homelab_docker_exec`'s, over the project's `secrets/`
  files (the same walk, the same refusal of a `secrets` directory or entry that
  cannot be read, before the command starts), plus what the service's render
  (the one the bind check passed for this run) delivers from another
  directory's `secrets/` (refused, not flagged, when it cannot be read), plus
  the service's rendered values of every variable those files assign. There is no
  container to read before the run, so no secret-looking variable is named by
  the server: a secret the service gets from anywhere but `secrets/` (an
  inline `environment:` value, a `.env` interpolation) is not scrubbed.
  Best-effort, not a boundary; the argv is not filtered.
- Mode `dynamic` by default (§Conventions, *Approval*): no
  `_meta["anthropic/requiresUserInteraction"]` flag; a grant's `approval` map
  can set it (`"homelab_compose_run": "required"`). An operator's call asks
  for approval when the tool's mode is `always`, and otherwise from the
  project's dry run (§Conventions, *Content approval*): the service's (and
  the project's) new items a trigger fires for, and `exec_privileged` when
  the service's rendered items make it privileged (the judgement
  `homelab_docker_exec` meets, §Conventions *Approval*), in one request. After an
  approved run with new items the body carries `baseline` and `history`
  (§`homelab_compose_baseline_set`, *History*). A grant is
  never asked. Tier: write. Policy key
  `compose.oneshot` (`require_reason` false by default for an operator; a
  grant always needs a `reason`), resolved for the resolved project after resolution.
- **Grants.** Grantable on a project or root target only: a container rule
  never covers it (the run creates a container no rule names), and a node rule
  listing `compose.oneshot` is refused when a spec is created or replaced (a
  stored one authorizes nothing), as for `docker.exec`. Every match of
  `service` must be in a project the grant covers; a project rule reaches every
  service of its project, a root rule every service of the projects in its
  root, one defined after the grant included.
- **Self-target.** When any match of `service` is the server's own compose
  project on its node (*Self identity*), a grant's call is `self_target`
  before the helper is asked: its services mount the server's secrets. An
  admin's run there asks for approval (trigger `self_target`).
- **Audit and changelog.** The audit row has the project as its target
  (`{type: project, node, project, root?}`) with `compose_service` and `argv`
  (cut as for `homelab_docker_exec`), and once the run returns `exit_code`,
  `duration_ms`, `stdout_bytes`, `stderr_bytes`, `timed_out`, `truncated` and
  `container_left`. The changelog entry has `reason` as its summary, tags
  `docker` and `compose_run`, the node, and a body naming only `<project>/<service>:
  <argv[0]>` (`<withheld>` as for exec); a call that failed after the command
  may have started is recorded with `(outcome unknown: the call failed)`
  appended, and a refusal before it (`bind_denied`, `validation_failed`,
  `denied`, `not_found`, a busy lock) is not recorded.
- **Errors:** `invalid_input`, `not_found`, `ambiguous` (+`candidates`),
  `unknown_node`, `reason_required`, `forbidden_by_grant`, `self_target`,
  `locked`, `validation_failed` (compose refused to render the project),
  `unreachable`, `unsupported_operation` (a helper that does not serve
  `compose.oneshot`), `denied` (+`rule: exec_into_privileged` or
  `tenant_scope`), `helper` (kind
  `bind_denied` + `violations`, `helper_unavailable`, `limit_exceeded`).
- **CLI.** `hlctrl compose-run <service> <compose_service> [--node N] [--user
  U] [--workdir W] [--timeout-secs N] [--max-output-bytes N] [--reason R]
  [--changelog | --no-changelog] [--yes] -- <argv...>`. It runs the same core
  function as the tool
  (`node_ops::run_recorded_exec` over `node_ops::exec_request`,
  `node_ops::oneshot_service` and `node_ops::compose_oneshot`), resolves the
  project by exact name as the tool does (`discovery::which_with`, `Exact`, then
  `resolve_target`), and prints the tool's fields and writes its changelog
  entry when `--reason` is given (it is optional; the one-shot is not
  routine, so `--changelog` changes nothing but is accepted for parity, and
  `--no-changelog` suppresses the entry). Nothing is asked (`--yes`
  is accepted and ignored). The self-target guard and the policy engine are
  the server's; the CLI has neither, and keeps no audit log.

### The k3s tools

`homelab_k3s_create`, `_diff`, `_apply`, `_scale`, `_remove`, `_exec`, `_copy_in`, `_pull`, `_build`, `_job_start`,
`_job_status` and `_job_remove` change what the k3s of a node runs, or say what
a change would do. They act on a node whose inventory entry says
`kubernetes: true` and whose helper has the deploy credential
(`packaging/README.md`, *k3s nodes*), which is good only for the namespaces a
cluster admin opened to it: elsewhere the API refuses, and the error names
`allow-namespace.sh`. Reading is `homelab_which`, `homelab_status`,
`homelab_logs`, `homelab_inspect` and `homelab_node_stats`.

- **An application** (`app`) is a directory of the node's manifests directory
  (`kubernetes.manifests` of its policy) that holds a kustomization. The helper
  renders a private copy of it, without network, so a remote base, a plugin, a
  helm chart, a symlink or a resource outside the directory is refused. Edit
  the files with the `homelab_file_*` tools (a policy root has to hold the
  directory, and for a tenant an `fs.allow_paths` entry cover it).
- **What is applied**: ServiceAccount, ConfigMap, Secret,
  PersistentVolumeClaim, NetworkPolicy, Deployment, StatefulSet, DaemonSet, Job,
  CronJob, PodDisruptionBudget, Service and Ingress. Anything else (a
  Namespace, a role or binding, a custom resource) is listed in `unmanaged` and
  left to a cluster admin.
- **Names are exact.** A workload is `<namespace>/<name>`, a pod
  `<namespace>/<pod or workload>[/<container>]`, a job `<namespace>/<name>`.
  The call carries the object's uid, so one replaced in between is `conflict`
  (`changed`), not acted on.
- **Common args:** `node?` (needed only when several nodes run k3s), and on
  those that change something `reason?` and `changelog?`, as for the other
  write tools. Entries have area `k3s`.

**`homelab_k3s_create`** (`kube.create`, mode `dynamic`, asks nothing of its own):
`app`, `namespace`, `image`, `pin_reason?`, `port?`, `probe_path?`, `host?`, `env?`,
`storage?` (`[{ "path", "size" }]`), `argv?`. Writes the directory of a new application:
`app.yaml` with a Deployment of one container, for a `port` a Service and a readiness
probe, for a `host` an Ingress, for each `storage` a PersistentVolumeClaim; and the
kustomization that puts them in `namespace`. They keep the manifest standards (below).
Nothing is applied. Returns `{ "node", "app", "namespace", "dir", "files", "next",
"changelog" }`.

- A digest, or a tag other than `latest` without `pin_reason`, is `invalid_input`.
- A directory of that name is `conflict` (`exists`) for an admin; a tenant is `denied`
  (`tenant_scope`) without being told that it is there.
- A tenant needs the op on its `namespace` rule, and no `path` rule; to edit the files
  afterwards it needs one.
- `env` is written as it is: a secret goes through the secret tools.
- `imagePullPolicy` is `Always`, and `IfNotPresent` for an image in `localhost/`, the name of one
  that `homelab_k3s_build` makes. For an image built under another name, edit it.
- When a write fails, what the call made is removed.

**`homelab_k3s_diff`** (`kube.diff`, mode `never`): `app`, `prune?`. Returns
`{ "node", "app", "digest", "changes": [{ "kind", "namespace", "name",
"action": "create" | "update", "fields"?: [{ "path", "before"?,
"after"? }], "more"? }], "unchanged", "items", "unmanaged"?, "orphans"?,
"claims"?, "namespaces", "workloads"?, "standards"? }`, from the API's own dry run of a server-side
apply. Of a Secret that changes, `fields` names the entries and no value.
`orphans` are objects that an earlier apply made and the manifests no longer hold.
`claims` are PersistentVolumeClaims that a StatefulSet deletes with its pods, because its
`persistentVolumeClaimRetentionPolicy` says `Delete`.
`standards` are the findings of the manifest standards, when `server.yaml` turns the
standards on: the fields of `homelab_compose_standards`' report, `service` being the
workload and `file` relative to the application. `homelab_k3s_apply` has it too.
`items` is what a workload would newly reach outside its namespace (a host
path, a capability, `privileged`, host namespaces, a service account with rights, a
port of the node, a claim on a certain volume, a field the helper does not know), each with its `rule` (`kube:...`) and whether it is
`elevated`. What the running workload has already is not listed: what runs is
the baseline. Over objects first applied by `kubectl apply` without
server-side apply, a field *removed* from the manifests can be missing from
`changes`.

**`homelab_k3s_apply`** (`kube.apply`, mode `dynamic`): `app`, `prune?`,
`wait_seconds?` (0 to 300, default 60). Renders and compares again, applies
exactly the plan that was decided on (else `conflict`, `changed`: the manifests or what runs
are others by now) and waits
for the pods. Returns the diff's fields with `pruned`, `settled`, `workloads`
(as in `homelab_which`), `workloads_error?` and `changelog`.

- An **admin** is asked about `items` (reason `new_items`, by the same triggers
  as compose content), about `claims` and, with `prune`, `orphans` (`k3s_delete`), and
  about a compose project of the same name that runs (`runs_in_compose`, below).
- A **tenant** is refused any new item (`denied`, the item's rule), a change to
  a workload that runs with a root-equivalent item, a deleted NetworkPolicy
  (`kube:network_policy`), a claim that would go (`kube:claim_deletion`), a change to a
  ConfigMap or Secret that a pod reaching out of the namespace reads
  (`kube:read_by_privileged`), a change to a workload that can write above a host
  path some pod mounts (`kube:writable_contains_mount`), a standards finding of severity
  `error` (`standards`), and an object outside its namespaces. There is no
  grant allowance for these: the owner applies them once, and then they are
  what runs. A standards finding is fixed in the manifest, or excepted in `server.yaml`.
- **Everyone** is refused a host path of the floor (`floor:host_path`), and one through a
  symlink that others than root can change (`floor:host_path_link`).
- Nothing is rolled back: a failure can leave part applied, and pods that do
  not start leave `settled: false`. Diff again, or apply the earlier manifests.
- `prune` deletes `orphans`, never a PersistentVolumeClaim.

**`homelab_k3s_scale`** (`kube.scale`, mode `dynamic`, no trigger of its own):
`workload`, `action` (`restart`, `stop`, `start`, `scale`), `replicas?` (with
`scale`, 0 to 100), `kind?`, `wait_seconds?`. `stop` remembers the count that
`start` brings back. A DaemonSet can only be restarted. When claims go with the pods an
admin is asked (`k3s_delete`) and a tenant refused (`kube:claim_deletion`). Returns `{ "node",
"workload", "kind", "action", "changed", "replicas"?, "settled", "workloads",
"changelog" }`. A later apply sets the replicas the manifests name.

**`homelab_k3s_remove`** (`kube.remove`, mode `always`; `preflight: true` is
`kube.remove_preflight`, never asked): `app`, `preflight?`. Deletes what the
manifests render to and what earlier applies recorded. Returns `{ "node",
"app", "digest", "namespaces", "objects", "claims"?, "kept"?, "unmanaged"?,
"changelog"? }`: `kept` are PersistentVolumeClaims, `claims` those that go with a
StatefulSet all the same. **Not undoable** but by applying again; the
manifests stay. A tenant is refused when a NetworkPolicy is among the objects.

**`homelab_k3s_exec`** (`kube.exec`, mode `dynamic`): `pod`, `argv`,
`timeout_secs?`, `max_output_bytes?`. The command runs as the container's own
user and in its directory (Kubernetes offers neither as an option), with no
shell, TTY or stdin. Returns `homelab_docker_exec`'s fields, scrubbed as
`homelab_logs` is, with `scrub_incomplete`. When `timed_out` or `truncated`, the
helper stopped reading and the command may still run. An exit code of 1, 126
or 127 can also be kubectl's own; `stderr` says. An admin is asked when the pod
reaches the host or holds a service account token (`exec_privileged`); a tenant
(for whom a pod that can write above a host path some pod mounts counts too) needs `exec_privileged` on a `kube.exec` rule for that namespace.

**`homelab_k3s_copy_in`** (`kube.copy_in`, mode `dynamic`, asks as exec does, with
`exec_privileged` on its own rule): `pod`, and the rest as
`homelab_docker_copy_in`, with its result, errors and changelog entry. The
container's own `tar` writes the file as the container's user, so:

- an image without `tar` is `conflict` (`no_tar`);
- a directory that is not there is `not_found`;
- a new file is that user's, unless `owner` names another, which takes a
  container that runs as root;
- the file is gone with the pod, unless `path` is on a volume.

**`homelab_k3s_pull`** (`kube.pull`, mode `dynamic`, asks nothing of its own):
`workload`, `kind?`. Pulls each image of the live workload with k3s's own
containerd, whatever its `imagePullPolicy`, with the login of k3s's
`registries.yaml`, not with the pods' `imagePullSecrets`. Returns `{ "node", "workload",
"images": [{ "image", "before"?, "id", "changed" }], "next"?, "changelog" }`.
The pods run the old image until the restart in `next`.

**`homelab_k3s_build`** (`kube.build`, mode `dynamic`, asks nothing of its own):
`workload`, `service`, `kind?`, `no_cache?`, `pull?`. Builds the compose project
`service` of the same node with its docker, as `homelab_compose` `rebuild`
does but starting nothing, and copies into k3s the images that the workload
names and that project built. The project need not run: it is where the
`build` is. Returns `homelab_k3s_pull`'s fields, `project`, `left?` (images of the
workload the project did not build) and `build` (`exit_code`, the end of
`stdout` and `stderr`); a build that failed is `ok: false`, `build_failed`.
No registry has such an image, so the workload needs `imagePullPolicy`
`IfNotPresent` or `Never`. A node without docker cannot build
(`unavailable`).

The gates of a `homelab_compose` `rebuild` come first, since the helper records the
render it builds as the project's baseline: the compose standards (`standards`), and for an
**admin** the content approval, whose result is in `baseline` and `history`. An admin may
build any tag.

A **tenant** needs `compose.rebuild` on the project as well, and what it builds becomes the
tag's image for every pod of the node, so it is `denied`:

- a tag outside `localhost/<project>/` (`kube:image_name`). No registry serves that name, so
  neither k3s's own images nor a manifest applied later means another image by it;
- a tag that something outside its namespaces uses (`kube:image_shared`);
- a tag that a pod, workload or CronJob that reaches out of its namespace runs
  (`kube:image_privileged`), unless the `kube.build` rule has `exec_privileged`.

When docker has another image under the tag once it is saved, the load is `conflict`
(`changed`) and k3s keeps what it had.

Pull and build, and `homelab_check` with `<namespace>/<name>` as `service`, act on the
images of the node that is asked, not on those of other machines of its
cluster.

**`homelab_k3s_job_start`** (`kube.job`, mode `dynamic`, asks as exec does):
`workload`, `argv`, `container?`, `kind?`. Starts a Job whose pod is made like the
workload's: image, environment, volumes, limits and init containers, one
container, no probes and no ports; a Service that selects the same labels never
sends it traffic. It also works for a workload scaled to zero. A
namespace holds at most 16 (`limit_exceeded`). Returns `{ "node", "name", "job",
"next", "changelog" }`.

**`homelab_k3s_job_status`** (`kube.job_read`, mode `never`): `job?`. Returns
`{ "node", "jobs": [{ "namespace", "name", "workload", "state": "running" |
"succeeded" | "failed", "started_at"?, "finished_at"? }] }`. Read the output
with `homelab_logs` on the job's name.

**`homelab_k3s_job_remove`** (`kube.job_remove`, mode `always`): `job`. Deletes the
job with its pod and log, running or not. Returns `{ "node", "removed",
"changelog" }`.

- **Errors:** `invalid_input`, `not_found`, `ambiguous` (+`candidates`),
  `unknown_node`, `unreachable`, `reason_required`, `forbidden_by_grant`,
  `denied`, `helper` (kinds `conflict`, `locked`, `unavailable`,
  `limit_exceeded`, `validation_failed`, `command_failed`).
- **Grants.** A `namespace` rule only (*Which rule covers which target*). The
  helper is told the grant's namespaces and refuses the rest by itself.
- **CLI.** `hlctrl k3s create|diff|apply|remove|restart|stop|start|scale|exec|copy-in|check|pull|build|job-start|job-status|job-remove`,
  with `--node`, `--prune`, `--preflight`, `--wait-seconds`, `--replicas`,
  `--kind`, `--container`, `--reason`, `--changelog` and `--no-changelog`: the
  same core functions and results. The CLI is asked nothing; `k3s diff` and
  `k3s remove --preflight` show what would happen. What the tool asks about a running
  compose project or a lost claim, the CLI refuses without `--beside-compose` or
  `--delete-claims`.

**Not on both.** `homelab_compose` `up`, `start`, `restart` and `rebuild`,
`homelab_service_create` with `start` and `homelab_service_update` with `apply` look first
whether k3s on the node runs a workload, or a namespace with running workloads,
of the project's name. An admin is then asked (`runs_on_k3s`), a tenant refused
(`denied`, rule `runs_on_k3s`), and their CLI commands refuse without
`--beside-k3s`. The other way round, `homelab_k3s_apply`, `homelab_k3s_scale` (`start`, or to one
pod or more) and `homelab_k3s_job_start` look whether a compose project of the
workload's or the application's name runs (`runs_in_compose`, `--beside-compose`), and say in
`compose_note` when docker could not be asked. When k3s cannot be asked the call goes on and says so in
`k3s_warning`.

**What a removal would take from k3s.** `homelab_dataset_destroy_preflight`, the
`preflight` of `homelab_file_remove` and their CLI twins name in `kubernetes` the
workloads whose `hostPath` is at, in or above the path, one scaled to zero
included, and say in `kubernetes_note` when they could not. So does the answer of
`homelab_dataset_rollback`, for the dataset's mountpoint. It blocks nothing:
a running pod's mount is a holder already.

### `homelab_lock_status`

Who holds the node helper's locks right now. Read-only, tier: base; takes no
lock.

- **Policy key / grant op key:** `lock.status` (target kind node).
- **Args:** `node` (required), `projects?` (project directory names),
  `datasets?` (canonical dataset names) — both optional; with neither, every
  held lock is reported, otherwise only those on the named keys. A wildcard, a
  name that is not a valid lock name, an invalid dataset name or more than 4096
  distinct keys is `invalid_input`.
- **Returns:** `{ "node", "locks": [{ "key": { "kind": "project" | "dataset",
  "name" }, "mode": "ex" | "sh", "pid", "peer_uid"?, "holder"?: { "tool":
  "mcp" | "cli", "op", "reason"? }, "since"?, "age"? }] }`. `holder`, `since`
  and `age` (e.g. `3m12s`) are absent for a lock whose holder left no record.
- **Errors:** `invalid_input`, `unknown_node`, `not_found` (`no_helper`),
  `unreachable`, `helper`.
- **CLI.** `hlctrl lock-status NODE [--project P]... [--dataset D]...`.

**CLI.** `hlctrl file-edit`, `file-write`, `file-attrs`, `file-remove`, `dir-create`, `dir-remove`, `file-rename`, `secret-list`, `secret-set`, `secret-generate`, `secret-copy`, `secret-delete`, `secret-wire`, `dataset-create`,
`dataset-set`, `dataset-inherit`, `dataset-share`, `sanoid get`, `sanoid set`, `sanoid remove`, `dataset-rollback`,
`snapshot-list`, `dataset-diff`, `snapshot-create`, `snapshot-destroy`, `docker-image-ls`,
`docker-df`, `docker-image-prune`, `docker-volumes`, `docker-volume-remove`, `docker-exec`, `docker-copy-in`, `compose-run`,
`job-start`, `job-status`, `job-remove`, `lock-status`, `infra-issue-file` and `infra-issue-search` run the same operations with the same argument rules (`hlctrl
<command> --help`). The irreversible ones (`dataset-destroy`,
`dataset-rollback`, `snapshot-destroy`) need the target retyped, or `--yes`;
with no terminal and no `--yes` they refuse. Every other command asks
nothing: a human typed it, and the CLI has no approval gate; `--yes` is
accepted and ignored. With `-o json` a failure is printed
on stdout as the tool error envelope (`error`, and for a helper error `kind`,
`code` and `data`), and the command exits non-zero. Every command that
changes something takes `--reason` (`file-edit`, `file-write`, `file-attrs`,
`file-remove`, `dir-create`, `dir-remove`, `file-rename`, `secret-set`,
`secret-generate`, `secret-copy`, `secret-delete`, `secret-wire`, `dataset-create`, `dataset-set`, `dataset-inherit`, `dataset-share`, `sanoid set`, `sanoid remove`,
`dataset-rollback`, `dataset-destroy`, `snapshot-create`, `snapshot-destroy`,
`docker-image-prune`, `docker-exec`, `docker-copy-in`, `compose-run`,
`job-start`, `job-remove` and `hlctrl compose`) and, when it is given, writes the
changelog entry the tool of the same name writes (same area, op, node and
subject), only after the change succeeded; the result carries it as
`changelog`. The CLI never requires a reason: without one no entry is written
(`changelog` is `{"logged": false, "reason": "no reason"}`), `dir-create` of a
directory that already existed writes none (`changelog` is `null`), and a
changelog failure never fails the change. The CLI reads no `server.yaml`, so
the built-in defaults decide (§Conventions, *The automatic changelog entry*):
a routine op (`docker-exec`, and `hlctrl compose` `stop`, `restart`, `start`,
`pull`, `rm` and `rmi`) writes its entry only with `--changelog` (otherwise
`changelog` is `{"logged": false, "reason": "routine"}`), the tools'
`changelog: true`. Every command that records its change takes `--changelog`
and `--no-changelog` (in conflict), as its tool takes `changelog`; for an op
that is not routine `--changelog` changes nothing on the CLI but is accepted
for parity. `--no-changelog` is the tools' `changelog: false`: no entry, `changelog` is `{"logged": false,
"reason": "suppressed"}`. The file commands and `dataset-destroy` also hold their
lock under the reason.
The read-only commands, `infra-issue-file` and `infra-issue-search` (Gitea
only), `hlctrl changelog add`, `hlctrl changelog search`, `state`, `config` and
`compose check` take none. `snapshot-list` takes `--recursive` and prints every descendant (the
CLI has no grant to narrow it); `secret-set` takes `--op-ref`, `--name`,
`--key`, `--transform none|argon2id`, `--owner` and `--group`, resolves the
reference with the same `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN[_FILE]` and
`HOMELAB_MCP_OP_TIMEOUT_SECS` environment the server reads, and without a token
fails `secret_backend_unavailable` before touching a node; neither the
reference nor the value is printed or recorded. `secret-check` takes `--op-ref`, `--key` and `--transform` and the same
environment, and prints the length and line shape only. `hlctrl compose <op> <service> --services a,b` limits the
operation to those services, as `homelab_compose`'s `services`.
`hlctrl compose kill <service> --services a,b [--signal SIG]` is
`homelab_compose`'s `kill`: the same signal names and default, `--services`
required, and `--signal` refused for any other operation.
`hlctrl compose rebuild <service> [--no-cache] [--pull]` is `homelab_compose`'s
`rebuild` with `no_cache` and `pull`; both are refused for any other operation.
`hlctrl compose up|rebuild --force-recreate` is `force_recreate`, refused the same way.
With either, the helper's `compose.build` runs first on the same event stream;
a failed build ends the run with `FAILED in the build step`, and the
`--json` `Completed` event's result carries `stage` (`build` or `up`) and
`dropped_lines` (lines beyond the last 2000 per stream that the result does
not keep).
`hlctrl compose <op> ... --reason R` writes one entry per project the
operation succeeded on (tags `docker` and the operation, node of that project,
summary `R`, as `homelab_compose` does), after the run and in every output
mode; a failed project gets none, and an entry that cannot be written is a
warning on stderr (stdout stays clean NDJSON under `--json`) that does not
change the exit status. `check` ignores `--reason`. The SSH user is
`HL_SSH_USER`, default `hlctrl`.

---

## Job tools — tier: base (reads) / write (changes)

A *job* is a one-shot command started as a new, detached container of one
compose service (`docker compose run -d`). Unlike `homelab_compose_run`, whose
run is bounded by the call and whose container is removed when the command
exits, a job outlives the call that started it: the call ends once the container
has been created and started, and the job's own output is not part of the
answer. That is what makes it the tool for long-running work — a migration, an
import, a batch export — which a bounded one-shot would kill.

A job container is **never removed automatically**: it stays, with its logs and
its exit code, until something removes it. Read its output with `homelab_logs`
naming the `container` the start returns; `homelab_job_status` reports whether
it is still running and what it exited with, and `homelab_job_remove` removes
it. A project may hold at most 16 job containers, running or not; past that a
start is refused (`conflict`, reason `too_many_jobs`) and nothing runs, so a
forgotten job blocks new ones until it is removed. Both callers — an operator
and a grant whose rule covers the project — start, read and remove jobs the
same way; nothing here is operator-only.

### `homelab_job_start`

Start a long-running job as a **new detached** container of one compose service
(`docker compose run -d`), through the helper's `compose.job_start`, and leave
it. The command is an argv array, never a shell string, and nothing runs on the
node's host. The container is the service exactly as its definition renders it:
no volume, port, env, env file, entrypoint, label, name, build, detach, TTY,
stdin or privilege can be expressed. **Not undoable**: whatever the command
does, in the container and through its mounts, stays done, and the container is
left behind. `hlctrl job-start` is the CLI counterpart (see *CLI* below). The
node's helper must serve `compose.job_start`: a call to a node whose helper
does not serve it is `unsupported_operation` until it is updated
(`homelab_helper_update`, `hlctrl privileges --update`).

- **Args:** `service` (required: the compose project, as a project label,
  compose service label or container name), `compose_service` (required: the
  service of that project to run in; the helper's service-name grammar
  `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`, no wildcard), `node?`, `argv`, `user?`,
  `workdir?` as for `homelab_compose_run` (`-u`, `-w` of `docker compose run`),
  `reason?` (required only where `server.yaml` sets `require_reason` for
  `compose.job`, and for a grant), `changelog?` (omitted: recorded when a
  `reason` is given, unless the owner's `server.yaml` `changelog` setting for
  `compose.job` says otherwise; `true` records it; `false` writes
  no entry for this call — operators only, a grant's `false` is refused). There
  is no `timeout_secs` or `max_output_bytes`: the job is not bounded by the
  call. A value outside these rules is `invalid_input`, refused whole, before
  any node is asked. An argv element may start with `-`: it follows the service,
  as the command's own argument. An argument the tool does not take (`env`,
  `volumes`, `ports`, `entrypoint`, `tty`, `privileged`, `detach`, `name`, any
  other) is refused when the call is decoded (JSON-RPC `invalid_params`), never
  ignored.
- **Target resolution.** Exactly `homelab_compose_run`'s: `service` is resolved
  through discovery, matched exactly for every caller (never a substring), to
  one compose project location — a project with no container is found through
  its helper's `compose.locate`; more than one location is `ambiguous` (name
  `node`); none is `not_found`. The helper is sent the project name discovery
  resolved, never the caller's string. `compose_service` is a lookup key the
  helper resolves against the project's services with every profile enabled; a
  name the project does not have is `not_found`.
- **What runs.** Under the project's EX lock (held while the container is
  created), the helper counts the project's job containers — at the cap it
  stops there — then runs the pre-check of what compose reads, renders the
  project as this run renders it, and judges it with the bind check and the
  compose capability check exactly as for `up`: any violation is `helper` kind
  `bind_denied` with the `violations`, and nothing runs. For a tenant whose
  allowance lacks `exec_privileged` (an admin is never judged), the rendered
  service is judged as `homelab_docker_exec` judges a container and refused as
  `denied`, `rule: exec_into_privileged`. Then it runs
  `docker compose -p <project> --project-directory . -f <files> [--profile <p>…]
  run -d --no-deps -T --pull never --name <project>-<service>-job-<16 hex>
  [-u <user>] [-w <workdir>] -- <service> <argv…>`. Every flag is static or a
  typed value; the name is the helper's own, and the reply's `job_id` is its
  16-hex suffix. `--no-deps`: the services it depends on are not started.
  `--pull never`: the image is never pulled; pull first with `homelab_compose`
  `pull`. No `--rm`: the container is left behind. The client returns once the
  container is created and started; compose's own failure to start it is
  `helper` kind `command_failed` carrying compose's message.
- **Returns:** `{ "node", "project", "service", "job_id", "container", "next",
  "changelog" }`. `project` and `service` are what this server resolved and the
  caller named; `job_id` (the 16 hex) and `container` (the helper's full name)
  are what the node chose. `next` names the calls that follow: `homelab_logs`
  with the container, and `homelab_job_status` and `homelab_job_remove` with the
  job id. Nothing of the job's own output is in the answer.
- **The cap.** A project may hold at most 16 job containers, running or not
  (docker's one-offs of that project whose name is a job name). The count is
  taken under the project's EX lock, so two starts cannot both pass it. Past
  the cap the answer is `helper` kind `conflict` with
  `data.reason: too_many_jobs` and `data.jobs`, and nothing runs.
- Mode `dynamic` by default (§Conventions, *Approval*): no
  `_meta["anthropic/requiresUserInteraction"]` flag; a grant's `approval` map
  can set it (`"homelab_job_start": "required"`). An operator's call asks for
  approval when the tool's mode is `always`, and otherwise from the project's
  dry run (§Conventions, *Content approval*), exactly as `homelab_compose_run`
  does: the service's (and the project's) new items a trigger fires for, and
  `exec_privileged` when the service's rendered items make it privileged, in
  one request. After an approved start with new items the body carries
  `baseline` and `history` (§`homelab_compose_baseline_set`, *History*). A grant
  is never asked. Tier: write. Policy key `compose.job` (`require_reason` false
  by default for an operator; a grant always needs a `reason`), resolved for the
  resolved project after resolution.
- **Grants.** Grantable on a project or root target only: a container rule
  never covers it (the job's container is new), and a node rule listing
  `compose.job` is refused when a spec is created or replaced (a stored one
  authorizes nothing), as for `compose.oneshot`. Every match of `service` must
  be in a project the grant covers; a project rule reaches every service of its
  project, a root rule every service of the projects in its root. A rule
  listing `compose.job` may set `exec_privileged`, which lets it reach a
  privileged service.
- **Self-target.** When any match of `service` is the server's own compose
  project on its node (*Self identity*), a grant's call is `self_target` before
  the helper is asked: the job's container runs with this server's credentials
  and secrets and is left behind. An admin's start there asks for approval
  (trigger `self_target`).
- **Audit and changelog.** The audit row has the project as its target
  (`{type: project, node, project, root?}`) with `compose_service` and `argv`
  (cut as for `homelab_docker_exec`), and once the start returns `job_id` and
  `container`. The changelog entry has `reason` as its summary, tags `docker`
  and `job`, the node, and a body naming only `<project>/<service> job <job_id>:
  <argv[0]>` (`<withheld>` as for exec); a call that failed after the container
  may have started is recorded with `(outcome unknown: the call failed)`
  appended, and a refusal before it (`bind_denied`, `validation_failed`,
  `denied`, `not_found`, the job cap, a busy lock) is not recorded.
- **Errors:** `invalid_input`, `not_found`, `ambiguous` (+`candidates`),
  `unknown_node`, `reason_required`, `forbidden_by_grant`, `self_target`,
  `locked`, `validation_failed` (compose refused to render the project),
  `unreachable`, `unsupported_operation` (a helper that does not serve
  `compose.job_start`), `denied` (+`rule: exec_into_privileged` or
  `tenant_scope`), `helper` (kind `bind_denied` + `violations`, `conflict` +
  `reason: too_many_jobs`, `command_failed`, `helper_unavailable`).
- **CLI.** `hlctrl job-start <service> <compose_service> [--node N] [--user U]
  [--workdir W] [--reason R] [--changelog | --no-changelog] [--yes] -- <argv...>`. It runs the
  same core function as the tool (`node_ops::run_recorded_job` over
  `node_ops::job_request`, `node_ops::oneshot_service` and `node_ops::job_start`),
  resolves the project by exact name as the tool does
  (`discovery::which_with`, `Exact`, then `resolve_target`), and prints the
  tool's fields and writes its changelog entry when `--reason` is given (it is
  optional; `--changelog` is accepted for parity, and `--no-changelog`
  suppresses the entry). Nothing is asked (`--yes` is
  accepted and ignored). The self-target guard and the policy engine are the
  server's; the CLI has neither, and keeps no audit log.

### `homelab_job_status`

Report a project's jobs — what each is doing now, and what it exited with —
through the helper's `docker.ps` and `docker.container_detail`. Read-only: it
changes nothing, takes no lock and writes no changelog entry. Op `job.read`,
mode `never`: neither caller is ever asked. `hlctrl job-status` is the CLI
counterpart (see *CLI* below).

A container counts as one of the project's jobs only when the node says so: it
carries the project's compose label, its name is `<project>-<service>-job-<16
hex>` (the helper's own naming), its compose service label is the service its
name names, and docker reports it as a one-off. Anything else is not a job and
is never listed, so a service's ordinary containers cannot be read or removed
through these tools, whatever they are named.

- **Args:** `service` (required: the compose project, resolved exactly as
  `homelab_job_start` resolves it, and for a grant it must be a project the
  grant covers), `job_id?` (one job: the 16 hex the start returned; anything
  else is `invalid_input`, refused before the node is asked), `node?`. There is
  no `reason`: the call reads.
- **Returns:** `{ "node", "project", "jobs": [ … ], "next" }` — `jobs` is the
  one job when `job_id` is given, otherwise every job of the project, in the
  order the node lists them. Each entry is `{ "job_id", "container", "service",
  "state", "exit_code", "started_at", "finished_at", "oom_killed" }`, every
  value the node's own: `state` is docker's word (`created`, `running`,
  `paused`, `restarting`, `exited`, `dead`), `exit_code` is what it exited with
  (0 while it still runs), and the two timestamps are docker's RFC 3339 strings
  — `finished_at` is docker's never value (`0001-01-01T00:00:00Z`) while the job
  runs. `next` names, for every job listed, `homelab_logs` with its container
  and `homelab_job_remove` with its id. A project with no jobs answers
  `jobs: []` — that is not `not_found`. A job whose container went away between
  the listing and the detail is left out; any other failure of that read — the
  node down, the call refused, the lock held — is the call's error, not a
  shorter list, because a shorter list reads as "these are all the jobs".
- **Errors:** `invalid_input`, `not_found` (no such project, or no job with that
  id), `ambiguous` (+`candidates`), `unknown_node`, `forbidden_by_grant`,
  `denied` (rule `tenant_scope`, a grant naming a project it does not hold),
  `unreachable`, `unsupported_operation` (a helper that does not serve
  `docker.container_detail`), `helper`.
- **Grants.** Grantable on a project or root target only, as `homelab_job_start`
  is: a rule with a `container` or `node` target that lists `job.read` is refused
  when a spec is created or replaced (a stored one authorizes nothing), because a
  job is addressed through its project, and a project rule reaches every job of
  its project. A grant's call on the server's own compose project is
  `self_target`, as every call through that resolution is; an admin's is not.
- **CLI.** `hlctrl job-status <service> [--job ID] [--node N]`. It resolves the
  project by exact name as the tool does (`discovery::which_with`, `Exact`, then
  `resolve_target`) and runs the same core function (`node_ops::job_status`).
  The table lists `CONTAINER`, `JOB`, `STATE`, `EXIT`, `STARTED` and `FINISHED`,
  with `-` for a job that has not finished; `--job` narrows it to one row.
  `-o json` is the tool's body.

### `homelab_job_remove`

Remove one job's container through the helper's `docker.container_remove`, and
read back that it is gone. **Not undoable**: the container goes with its logs
and its exit status, and nothing restores them — read the output with
`homelab_logs` first. The job's own volumes are untouched: a named volume it
made is still there, and `homelab_docker_volumes` lists it. Op `job.remove`,
mode `always` — the same policy as the other removals
(`homelab_compose_remove`'s `rm`, `homelab_service_remove`,
`homelab_snapshot_destroy`): every operator call is asked, a grant is never
asked and is bounded by its rule instead. `hlctrl job-remove` is the CLI
counterpart (see *CLI* below).

- **Args:** `service` and `job_id` as for `homelab_job_status` (both required
  here), `stop?` (default `false`: a job that is still running is refused unless
  this is `true`, and then it is stopped, with the node's own grace, and
  removed), `node?`, `reason?` (required only where `server.yaml` sets
  `require_reason` for `job.remove`, and for a grant), `changelog?` (omitted:
  recorded when a `reason` is given, unless the owner's `server.yaml`
  `changelog` setting for `job.remove` says otherwise; `true` records it;
  `false` writes no entry for this call — operators only, a grant's `false`
  is refused).
- **What runs.** The container is the *controller's* answer, never the caller's
  string: the project's jobs are enumerated first (`docker.ps`) and the name
  sent to the helper is the one that enumeration produced, so a name that is
  not one of the project's jobs cannot reach docker at all. Under the project's
  EX lock the helper resolves the container again and makes its own judgement
  again — the job name of its own labels, docker's one-off label, and for a
  tenant the project it holds — and then removes it, never with `-v` and never
  forced. After it, the project's containers are listed again: `exists: false`
  is the clean answer; a container still listed is `verify_failed` and the call
  records nothing, and a list that could not be read is `exists: null`.
- **Returns:** `{ "node", "project", "job_id", "container", "service",
  "removed", "exists", "changelog" }`. `removed` is always `true` — a removal
  that did not happen is an error, not a field. `exists` is the read-back:
  `false` when the node no longer lists the container, `null` when the read-back
  could not be made.
- **Errors:** `invalid_input`, `not_found` (no such project, or no job with that
  id), `ambiguous` (+`candidates`), `unknown_node`, `reason_required`,
  `forbidden_by_grant`, `locked`, `unreachable`, `unsupported_operation`,
  `verify_failed` (the node still lists the container), `denied` (rule
  `tenant_scope`), `helper` (kind `conflict` with `reason: running` for a
  running job without `stop`, `not_a_job` for a container the node does not call
  a job, or `changed`; kind `command_failed`, `validation_failed` or
  `helper_unavailable`).
- **Grants.** Grantable on a project or root target only, as `homelab_job_start`
  is: a rule with a `container` or `node` target that lists `job.remove` is
  refused when a spec is created or replaced (a stored one authorizes nothing),
  because a job is addressed through its project. A grant is never asked: what
  its rules do not cover is refused.
- **Self-target.** When the project is the server's own compose project on its
  node (*Self identity*), a grant's call is `self_target` before the helper is
  asked: that job's container ran with this server's credentials and secrets,
  and its logs are the server's own. An admin's removal there asks for approval
  (trigger `self_target`), beside the tool's own `always` reason, in one request.
- **Audit and changelog.** The audit row has the project as its target
  (`{type: project, node, project, root?}`) with the `job_id` and `stop`, and
  once the removal returns the `container`, `service` and the read-back. The
  changelog entry has `reason` as its summary, tags `docker` and `job_remove`,
  the node, and a body naming only `<project>/<service> job <job_id> removed`; a
  removal that failed or could not be verified records nothing.
- **CLI.** `hlctrl job-remove <service> <job_id> [--stop] [--node N] [--reason R]
  [--changelog | --no-changelog]`. It resolves the project by exact name as the tool does
  (`discovery::which_with`, `Exact`, then `resolve_target`) and runs the same
  core function (`node_ops::run_recorded_job_removal` over
  `node_ops::job_remove`), printing the tool's fields and writing its changelog
  entry when `--reason` is given (it is optional; `--changelog` is accepted
  for parity, and `--no-changelog` suppresses the entry). Nothing is asked: the CLI is the admin's own tool, and the
  approval prompt is the server's. The self-target guard and the policy engine
  are the server's; the CLI has neither, and keeps no audit log.

## Project lifecycle tools — tier: write (changes) / base (reads)

Create, tear down, rename and route compose projects, and add, change or
remove one service of a project, as one call each; `homelab_service_list` and
`homelab_drift` are the tier-base reads. The logic is
`hlctrl_core::lifecycle`, shared with the `hlctrl project-*`,
`hlctrl service-*` and `hlctrl drift` commands.

**Plan, then execute.** A call first plans: every read and dry run, and
every check that could stop it. A refusal at plan time changes nothing. The
plan's steps are then run in order, each recorded in the result's journal:

```json
{ "lifecycle": "route", "node": "node1", "project": "proxy",
  "outcome": "planned|complete|partial", "run_id": "lc-YYYYMMDD-HHMMSS-ab12",
  "steps": [ { "id": "edit", "action": "declare and attach net-rp-media in ...",
               "status": "done|skipped|failed|not_run|compensated",
               "detail": {}, "error": {} } ],
  "dependents": [], "left_for_you": [ {"kind", "where", "what", "why", "error"?} ],
  "warnings": [], "changelog": {} }
```

A step that is already in place is `skipped` with `detail.why`, so
re-running a call that stopped part-way finishes it. A failed step stops the
call: the later steps are `not_run`, and the error is
`lifecycle_incomplete`, with the whole journal in `data` and the failed
step's own error in `cause`.

**Approval.** One prompt per call, listing every step (reason kind
`lifecycle_steps`), together with whatever the plan fires: `rp_change`,
`write_unlisted_dataset`, `dataset_props`, `self_target`, and for a service
create or update `new_items`. A `dynamic`
lifecycle tool whose plan fires none runs unasked; an `always` one
(`homelab_project_teardown`, `homelab_project_rename`,
`homelab_service_remove`) asks every operator call.

**Changelog.** Each call that ran writes one entry, tags `[project,
<op>]`; even without a `reason`. Its body opens with `Run `<run_id>`.` and
holds, readably, the step table, the error of each step that failed or went on
without one (its code and message), the warnings, what was removed and what
was kept, the baseline history outcome when the call has one, and what is left
for the owner (each item with its reason and, when a failure left it, the
error's code and message). Node- and caller-supplied text is one line in an
inline code span, with control characters shown as escapes; the escaped text is
cut at a few hundred characters with a `[truncated]` marker, and a section lists
a bounded number of lines (the rest counted). The
run id finds the entry afterwards (`homelab_changelog_list` with `id`,
`hlctrl changelog show`): the way to read what a run did after the connection
dropped. A call that wrote no entry has none to find: `changelog: false`, the
owner's policy, and a preflight. `changelog: false` suppresses it (operators only). The owner's
`server.yaml` `changelog` setting for the op applies (§Configuration,
*Per-operation policy*): `never` writes none (`policy`), and `on_request`
writes one only with `changelog: true` (`routine` otherwise). No lifecycle op
is routine by default. The sub-steps write none.

**Grants.** The lifecycle ops that reach beyond one project
(`project.route`, `project.teardown*`, `project.rename*`) are not grantable
(admin only); `service.create*`, `service.update*`, `service.remove*` and
`service.list`, and `drift.read`, are, on a rule covering the project, and
`project.create*` on a root rule or a project rule naming the new project. The
writing ones (`project.create*`, `service.create*`, `service.update*`,
`service.remove*`) take no node rule: a rule on a whole node listing one is
refused when a spec is created or replaced.

**Storage, per node filesystem.** Create, teardown and rename work on every
filesystem the inventory supports. The node's inventory `filesystem` decides
how a project's storage is made, removed and renamed, in one place
(`lifecycle::storage::Storage`); everything else a lifecycle does is the same
on every node. Each verb is an existing helper op, but for the rename of a
subvolume or directory (`dir.rename`):

| `filesystem` | storage | create | teardown (irreversible) | rename |
| --- | --- | --- | --- | --- |
| `zfs` | a dataset mounted at the project directory | `zfs.create`, a sanoid section | `zfs destroy -r`, its sanoid sections, its syncoid replica | `zfs.rename` of the dataset and its replica |
| `btrfs` | a subvolume | `btrfs.subvolume_create` (with `.snapshots`), `file.attrs` | the destroy preflight again (`btrfs.destroy_preflight`, nothing removed if it finds a blocker), the compose files (`file.remove`), each `pre-` snapshot (`btrfs.snapshot_delete`, oldest first), the subvolume (`btrfs.subvolume_delete`): its snapshots go with it, nothing can be restored | `dir.rename`, the subvolume UUID checked after |
| `directory` | a plain directory | `dir.create` | every file (`file.remove`), then every directory deepest first (`dir.remove`): no snapshot, nothing can be restored | `dir.rename` |

Sanoid and the replica are ZFS's. On btrfs this tool configures no snapshot
retention (snapper or btrbk, where used, are configured by hand), and a
create says so in `warnings`; on a directory node there is no snapshot at all.
The approval prompt's step lines name the backend and what cannot be
undone.

### `homelab_project_route`

Give a project its own reverse-proxy network on a node's traefik, or take
one away. Op `project.route`, mode `dynamic` (trigger `rp_change`: an edit of
traefik's file, or a removal whose steps name a stopped container or say that
one could not be checked).

**Arguments:** `node`; `slug` (the network is `net-rp-<slug>`,
`[a-z0-9][a-z0-9-]*`, at most 16 characters, else `invalid_input`); `action`
(`add` | `remove`); `project?` (the project the network is for: its own
compose joining it does not make the slug taken); `reason?`; `changelog?`.

The traefik project and service are server.yaml's `standards`
(`nodes.<node>.traefik_project` over `traefik_project`, `traefik_service`,
default `traefik`); a node without one is `not_found`.

**Plan.** Reads traefik's compose file and plans the textual edit: under
the top-level `networks`, `net-rp-<slug>` with `name` and `internal: true`
(the key order and `driver` of an existing `net-rp-*` declaration copied),
and the network added to traefik's service (`- net-rp-<slug>` in list
form, a `net-rp-<slug>:` key in mapping form); `remove` takes both out, a
comment above the declaration kept with a warning. Anchors and aliases (as
the parser reads the file: a `*` or `&` in a comment or inside a scalar, as
in `*/6 * * *`, `groups[*]` or `&&`, is data), flow style at the edit point,
several documents and tabs are `invalid_input` ("edit by hand"), but only
when there is an edit to make: a `remove` of a network the file never
declares (or an `add` of one already declared and attached) leaves the file
as it is, whatever it holds. The result must parse to exactly the original
plus or minus the two, and keep every custom tag (`!reset`, `!override`)
where it was, or nothing is written. Refused (`denied`, rule `lifecycle:slug_taken`):
a docker network of that name traefik does not declare, or another
project's compose joining it. The compose standards run on the file before
and after: an error finding the edit would add is `invalid_input`.

**Steps:** `edit` (the compose write path: traefik's lock, the `pre-`
snapshot, compare-and-swap); `self_network` (the server's self-network
guard on traefik's `up`); `up` (`compose up` of traefik's service, which
creates the network; traefik restarts, about 2 s for every route; on the
server's own node the response may be lost, and the changelog entry's run
id finds the outcome); then for `add` `confirm` (the network exists,
internal, labelled with the traefik project), for `remove`
`network_remove` (`docker.network_remove`, refused while a running container
is attached: `lifecycle_incomplete` with the cause `conflict`, reason `in_use`,
`data.target` and `data.containers`). A container that is not running and
needs the network cannot start without it, and does not stop the removal: the
step's text names it, so the approval does, and `detail.note` says what was
found just before the removal. Both also say which containers could not be
inspected. Docker's member list holds running containers only, so the others
are read with `docker.ps` and `docker.container_detail`; a one-off (a job, a
`docker compose run`) does not count.

**CLI:** `hlctrl project-route add|remove --node N --slug S [--project P]
[--reason R] [--changelog | --no-changelog]`; `-o json` prints the journal.

### `homelab_project_create`

A new compose project in one of the node's projects roots, in the homelab's
layout, on any node filesystem. Ops
`project.create` and (with `preflight: true`) `project.create_preflight`;
mode `dynamic`. Grantable on a root rule, or a project rule naming the new
project; never on a node rule.

**Arguments:** `node`; `project` (`[a-z0-9][a-z0-9_-]*`, the name compose
derives from the directory); `root?` (the name of a root of the node's
policy with `projects: true`; see below); `owner?`, `group?`, `mode?` (of the project
directory, as `homelab_dataset_create`, on every backend); `props?` (ZFS
properties beyond the node's configured ones; `invalid_input` on a btrfs or
directory node); `route?: {slug?}` (slug default the project's
name, at most 16 characters); `scaffold?: {services: [{name, image,
pin_reason?, healthcheck?, no_healthcheck?, probe?, publish?: [{host,
container}], routed?, egress?, port?}]}`; `preflight?`; `reason?`; `changelog?`. Each
scaffold service gives `healthcheck` (a string, run by the container's
shell as `CMD-SHELL`; or an array, exec'd as `CMD` for an image without a
shell, such as `["/app", "healthcheck"]`, the app's own subcommand)
or `no_healthcheck` (the reason it has none); neither is `denied`, rule
`lifecycle:healthcheck_required`, with a hint to **standards**. `probe:
true` mounts the static busybox of `busybox:musl` at `/probe` (an image
mount, Docker Engine 28 or newer), for an argv healthcheck of an image
without a shell or HTTP client (**standards**). The mounted container fails
to start after a dockerd restart or a reboot on a node whose Docker uses the
zfs graph driver, so use `probe` on overlayfs nodes only.

The node needs at least one projects root (else `invalid_input`); on ZFS
the root is the mountpoint of a dataset. **Which root:** `root` names it;
it must be a root with `projects: true` (a root without, or one the policy
does not have, is `invalid_input` listing the node's projects roots). Left
out, a node with one projects root uses it, and a node with several uses the
one its inventory `docker_root` lies in, when exactly one does; otherwise the
call is `invalid_input` naming every projects root and its path, and nothing
is guessed. This applies to the operator and to a grant alike: a grant's root
rule is checked against the root so chosen. A bad or missing `root` is
`invalid_input` for a grant too, but only once the grant is authorized for the
project; a call outside its scope is `forbidden_by_grant` and names no root. A
grant whose rule names a root, on a node with several projects roots, passes
`root` (a call without it cannot match the rule and is `forbidden_by_grant`).
On a node with several projects roots a project of the same name already in
another of them refuses the create (`denied`, rule `lifecycle:project_exists`),
since a name held by two directories is `ambiguous` to every later lookup; the
check sees what the helper's `compose.discover` finds (a directory with a
compose file, or a project with containers), not a bare directory; when the
helper cannot list projects the create goes ahead with a plan warning. On ZFS the node's
`standards.nodes.<node>.datasets` give the properties (`props`) and the
sanoid template (`sanoid_template`) of every create; they never ask.

**Steps:** the storage step, by the node's filesystem: `dataset` on ZFS
(`<the root's dataset>/<project>`, its mountpoint inherited), then
`sanoid` (a section `use_template = <sanoid_template>`; skipped without a
template, a sanoid section in the node policy, or when a recursive
ancestor covers it; on NixOS left for you as a nix-config edit);
`subvolume` on btrfs (`btrfs.subvolume_create`, the node policy's
`btrfs.subvolumes` must cover the projects root; then `file.attrs` for
`owner`/`group`/`mode`); `directory` on a directory node (`dir.create`
with them). The storage step is skipped when the project directory
exists holding only what a create writes (`.env`, `secrets`,
`compose.yaml`, `.snapshots`); `env`
(`.env` holding `PROJECT_BASE_PATH=<project dir>`, through the file write
path; another content is `denied`, rule `lifecycle:file_differs`);
`secrets_dir` (`secret.dir_ensure`); with `route` the
`homelab_project_route` add steps; with `scaffold` `scaffold`
(`compose.yaml`: `name: <project>`, each service on `net-<project>`
(`internal: true`), a routed one also on `net-rp-<slug>` with
`traefik.enable`, `traefik.docker.network` and the loadbalancer port, an
egress one on `net-internet` in mapping form with `gw_priority: -1`;
every service with `security_opt: [no-new-privileges:true]`; a
`healthcheck:` with `test: ["CMD-SHELL", ...]` or `["CMD", ...]` and
`interval: 30s`, or `healthcheck: {disable: true}` with `no_healthcheck`
as the comment on its line; `publish` ports as
`"<lan_ip>:<host>:<container>"` (the node needs an inventory `lan_ip`); an
image tag other than `latest` with `pin_reason` as the comment on its
line (required for such a tag; a digest is refused); no relative path; it
passes `homelab_compose_standards` with no error finding). A scaffold
service's `environment`, `labels`, `command` and healthcheck values are literal to
compose: each `$` is written as `$$`, so nothing in them is interpolated
(`pa$$word` and `${X}` reach the container as given). The scaffold is rendered for the caller once
written; a grant's render is judged with the compose allowance its rules give the new
project, and with trusted mode when the project is listed in `trusted_projects`, and a
render with a refusal fails the step.

**Refused before anything runs:** a bad name, slug or scaffold
(`invalid_input`), a scaffold service with neither `healthcheck` nor
`no_healthcheck` (`denied`, `lifecycle:healthcheck_required`); a node
`props` on a btrfs or directory node (`invalid_input`); a directory that
exists and is not the project's dataset (ZFS) or subvolume (btrfs), or is
not a directory (`denied`, `lifecycle:project_exists`), or one holding
other files (`lifecycle:dataset_not_empty`); a grant's `route`
(`forbidden_by_grant`: routing edits the owner's traefik, ask the owner to
run `homelab_project_route`) or a property it may not set. For both
callers, a subvolume lookup of an existing btrfs directory that fails fails
the call with the helper's error, never read as "not a subvolume".

**Approval:** the owner is asked once, every step listed, when the ZFS
dataset is outside `fs.allow_datasets` (`write_unlisted_dataset`), a property
beyond a grant's is given (`dataset_props`), or a route is added
(`rp_change`); an unrouted create with the configured properties runs
unasked. **Left for you:** router rules and host labels, the services'
contents and the first `up`, DNS and authentication rules.

**CLI:** `hlctrl project-create <project> --node N [--root R] [--owner O] [--group G]
[--mode M] [--prop k=v]... [--route [SLUG]] [--service name=image[,routed]
[,egress][,probe][,port=N][,publish=H:C]...]... [--pin service=reason]...
[--health service=command]... [--health-exec 'service=["argv",...]']...
[--no-health service=reason]... [--preflight] [--reason R]
[--changelog | --no-changelog]`.

### `homelab_service_create`

Add one service to an existing compose project, with its data
directories, in one call. Ops `service.create` and (with `preflight: true`)
`service.create_preflight`; mode `dynamic`. Grantable on a rule whose target
covers the project; never on a node rule. Applies to both
callers: the admin is asked only for new risky compose content; a grant is
never asked and is contained to its projects.

**Arguments:** `project` (see `homelab_which`); `node?` (needed only when
the project exists on more than one node); `service` (the scaffold service
of `homelab_project_create`, plus `command?` (a string, run by the shell, or
an argv array), `environment?: {NAME: value}`, `networks?: [name]` (each
declared in the file or in `networks` below), `restart?` (`no`, `always`, `on-failure`,
`unless-stopped`, default `unless-stopped`), `depends_on?: [service]`,
`mounts?: [{source, target, read_only?}]` (a named volume, or an absolute
bind source; a relative path or one written with `${PROJECT_BASE_PATH}` is
`invalid_input`: a directory of the project is a `data` entry), `labels?: {k: v}` and
`temporary?` (labels the service `hlctrl.temporary: "true"`));
`networks?: [{name, internal?, external?}]` and `volumes?: [{name,
external?}]` (top-level declarations to add); `data?: [{name, storage?,
mount, read_only?, props?, owner?, group?, mode?, files?: [{path,
content}]}]`; `start?` (default false); `fragment?` (default false: write
the service into its own include fragment, see **Plan**); `preflight?`;
`reason?`; `changelog?`. The values of `environment`, `labels`, `command` and the
healthcheck are literal: each `$` is written as `$$`, so compose
interpolates nothing in them (`pa$$word`, `$apr1$...` and `${X}` reach the
container as given); a mount or data bind's `${PROJECT_BASE_PATH}` is
interpolated. A `data` entry's `owner`, `group` (a name or a numeric id)
and `mode` (three or four octal digits) are set on the directory,
dataset or subvolume it makes, as `homelab_project_create` sets them on
the project's (`invalid_input` for a bad one, before anything runs). A
`data` entry is
`<project dir>/<name>`, bound at `mount` as
`${PROJECT_BASE_PATH}/<name>` in long syntax (the standards refuse a
relative path); `storage` `dir` (default) is a plain directory, `dataset` a
child dataset of the project's on ZFS (it inherits the project's
properties; `props` adds ZFS properties) or a subvolume on btrfs. On a
directory node, or a ZFS project the helper says is not a dataset's
mountpoint, a `dataset` entry is a plain directory and `warnings` says so;
a project whose dataset lookup fails is never taken for one (below).
`files` seeds
the directory (relative paths, through the validated file write path).
The limits are `service::DATA_MAX`, `SEED_FILES_MAX` and
`SEED_BYTES_MAX`.

**Plan.** The project is located and its compose file read as the caller
resolves it for a write. The service is rendered by the scaffold's
renderer (image tag policy: `:latest`, or another tag with `pin_reason`; a
digest is refused; a healthcheck or `no_healthcheck` required; published
ports on the node's `lan_ip`) and appended to the file textually: comments,
key order and the other services stay; only block style is edited; the
result must parse to the original plus exactly the service and the
declarations asked for. The candidate file is then rendered by the node's
compose as the caller. `preflight: true` returns the journal with every
step `not_run` and a `plan_digest` (`sha256:...` over the steps and the
writes; the same plan gives the same digest), and changes nothing.

With `fragment: true` the service is written to
`<project dir>/<service>.compose.yaml` (a `services:` mapping, the
`networks` and `volumes` this call declares, and a copy of the declaration of
each project network the service joins) and the project's compose file gains
one block-style `include:` entry for it, written as the fragment's absolute path as the compose standards require; the file holds no definition of the
service. Both files are rendered together as the caller, and the
`plan_digest` covers both writes. A flow-style `include:` is refused
(`lifecycle:edit_by_hand`). `homelab_service_remove` takes the fragment and
its entry away with the service. Applies to both callers.

**Steps:** `data:<name>` per entry (`zfs.create`, `btrfs.subvolume_create`
or `dir.create`), `sanoid:<name>` for a dataset entry (a section from the
node's `sanoid_template`; skipped as `homelab_project_create`'s is),
`seed:<name>` for its files, `fragment` (with `fragment: true`: the
validated write of `<service>.compose.yaml`, skipped when the file already
holds exactly that, `lifecycle:file_differs` when it holds anything else),
`compose` (the gated compose write: project
lock, `pre-` snapshot, compare-and-swap on what the plan read, the
standards), `up` (with `start`: `compose up` of the service), `verify` (the
project renders the service; a started one has a running container). The
result's `post_state` holds the service, its containers with their state,
and its data entries with their paths and storage. Each step checks its
own end state first, so the same call again finishes a run that stopped
part-way: a service the file already defines exactly as asked is skipped,
and a data directory that exists as asked, empty or holding only the files
this call seeds, is skipped.

**Refused before anything runs:** a bad name, path, mount, limit or
declaration (`invalid_input`); a service with neither `healthcheck` nor
`no_healthcheck` (`denied`, `lifecycle:healthcheck_required`); another
definition under the service's name (`lifecycle:service_exists`); a data
directory holding anything else, or of another kind
(`lifecycle:data_exists`); a seeded file that exists with other content
(`lifecycle:file_differs`); a joined network declared nowhere
(`lifecycle:unknown_network`); a compose file the textual editor does not
handle (flow style or anchors or aliases as the parser reads the file, so a `*` or `&` in a comment or scalar is no refusal, tabs, several documents, an edit
that would add, drop or move a custom tag such as `!reset` or `!override`:
`lifecycle:edit_by_hand`). For a **tenant**: what its role may not run
(`bind_denied`, as for `homelab_compose` `up`), an error finding of the
compose standards in the file as it would be written (`denied`, rule
`standards`), and a `dataset` entry kept as a dataset or subvolume that no
`dataset.create` rule of the grant covers (`forbidden_by_grant`). This
server's own project: a grant is refused (`self_target`); the admin is asked
(reason `self_target`). For both callers, a storage lookup the plan needs
that fails (the project's dataset, an existing data entry's dataset or
subvolume) fails the call with the helper's error (`denied`, `helper`,
`unreachable`), as does a dataset reply without its mount point (`helper`,
kind `internal`); it is never read as "no dataset" or "not a subvolume".

**Approval:** the admin is asked once, every step listed, only when the
candidate render holds items no baseline holds that the server's content
triggers ask about (reason `new_items`, as for `homelab_compose`), or a
dataset is outside `fs.allow_datasets` (`write_unlisted_dataset`); once
approved, the items join the project's baseline. Otherwise it runs unasked.
The admin gets the standards findings the service adds as `warnings`. A
grant is never asked.

**CLI:** `hlctrl service-create <project> [--node N] (--service
name=image[,routed][,egress][,probe][,port=N][,publish=H:C]... | --file
<yaml|json>) [--pin REASON] [--health CMD | --health-exec '["argv",...]' |
--no-health REASON] [--env NAME=VALUE]... [--network NAME]...
[--mount SOURCE:TARGET[:ro]]...
[--data NAME=MOUNT[,dataset][,ro][,owner=U][,group=G][,mode=M]]...
[--temporary] [--start] [--fragment] [--preflight] [--reason R]
[--changelog | --no-changelog]`.
`--file` holds the tool's `service`, `networks`, `volumes`, `data`, `start` and
`fragment` (`lifecycle::service::ServiceDef`); the service's flags are refused
beside it. `-o json` prints the journal.

### `homelab_service_update`

Change one service of an existing compose project in place, in one call. Ops
`service.update` and (with `preflight: true`) `service.update_preflight`; mode
`dynamic`. Grantable on a rule whose target covers the project; never on a node
rule. Applies to both callers: the admin is asked only when the change adds
risky compose content; a grant is never asked and is contained to its projects.

**Arguments:** `project` (see `homelab_which`); `node?` (needed only when the
project exists on more than one node); `service` (the service, as the compose
file names it); then the change, each key optional and a key that is absent
changes nothing: `image?` (with `pin_reason?` for a tag that is not `latest`; a
digest is refused), `command?` (a string the container's shell splits, or an
argv array) or `clear_command?` (take the command out, leaving the image's
own), `restart?` (`no`, `always`, `on-failure`, `unless-stopped`),
`healthcheck?` (a string run by the container's shell, or an argv array) or
`no_healthcheck?` (the reason written on its `disable` line), `temporary?`
(`true` labels the service `hlctrl.temporary: "true"`, `false` takes the label
off), `cpus?` (a decimal, `1.5`), `mem_limit?` (with its unit, `512m`),
`environment?: {NAME: value|null}` and `labels?: {key: value|null}` — a value
sets the entry, `null` takes it out, and an empty map asks for nothing;
`apply?` (default `true`: `compose up` of the service after the write; `false`
changes the file and leaves the node's containers alone); `preflight?`;
`plan_digest?`; `reason?`; `changelog?`. The values of `environment`, `labels`,
`command` and the healthcheck are literal: each `$` is written as `$$`, so
compose interpolates nothing in them, as with `homelab_service_create`.

**Plan.** The project is located and read as the caller resolves it for a
write, and the one compose file that defines the service is found among the
project's files (a service two of them define is `lifecycle:edit_by_hand`). The
change is made to that file as text: the key is rewritten on its own line, a key
the service does not have is added at the end of the service's block (several new
keys keep the tool's own order among themselves), and an `environment`
or `labels` entry is written in whichever spelling the file already uses
(`KEY: value` or `- KEY=value`). Comments, key order and indentation stay and
nothing else in the file moves; the edited text is parsed and must come out as
the old text plus exactly these entries, or nothing is written. The candidate
file is rendered by the node's compose as the caller. A change the file already
says leaves the plan with no edits. `preflight: true` returns the journal with
every step `not_run` and a `plan_digest` (`sha256:...` over the step and the
before and after text; the same plan gives the same digest), and changes
nothing.

**Steps:** `compose` (the gated compose write: project lock, `pre-` snapshot,
compare-and-swap on what the plan read, the standards; `skipped` when the file
already says this), `up` (with `apply`: `compose up` of the service; it runs
even when nothing was written, because a container of the service may be
stopped, created, or the one an earlier call left behind, and `compose up` of a
service the file already describes is a no-op; without `apply` there is no `up`
step), `verify` (the file holds
what was written, the project renders the service, and a started one has a
running container). The result's `post_state` holds the service, `rendered`,
its containers with their state, and `changed`: what the change wrote, in words.
Each step checks its own end state first, so the same call again finishes a run
that stopped part-way.

**Refused before anything runs:** no such node, project or service
(`not_found`, the project's services are named); no change asked
(`invalid_input`); a value the tool would not create with — a digest, a pinned
tag with no `pin_reason`, a bad name, limit or healthcheck (`invalid_input`); a
compose file or a service the textual editor does not handle (flow style,
anchors or aliases as the parser reads the file, so a `*` or `&` in a comment
or scalar is no refusal, tabs, several documents, a healthcheck holding more than a `test` and
an `interval`, a section it cannot read back entry by entry, a service two files
define, an edit that would add, drop or move a custom tag such as `!reset` or
`!override`: `denied`, `lifecycle:edit_by_hand`); a plan that is not the one the
caller was shown (`lifecycle:plan_changed`). For a **tenant**: what its role may
not run (`bind_denied`, as for `homelab_compose` `up`) and an error finding of
the compose standards in the project as it would be written (`denied`, rule
`standards`). This server's own project: a grant is refused (`self_target`); the
admin is asked (reason `self_target`).

**Approval:** the admin is asked once, every step listed, only when the
candidate render holds items no baseline holds that the server's content
triggers ask about (reason `new_items`, as for `homelab_compose`), or the
project is this server's own (`self_target`); once approved, the items join the
project's baseline. Otherwise it runs unasked. The admin gets the standards
findings the change adds as `warnings`. A grant is never asked. The ask is the
same for a call that only changes the file (`apply: false`): what is asked about
is what the change adds to the compose file, not how far this call takes it. A call
that does neither — the file already says what was asked, and `apply` is false —
writes nothing and runs nothing, and is asked nothing, on this server's own
project too.

**CLI:** `hlctrl service-update <project> <service> [--node N] [--image I
[--pin R]] [--env NAME=VALUE]... [--unset-env NAME]... [--label key=value]...
[--unset-label key]... [--command S | --command-exec '["argv",...]' |
--clear-command] [--health CMD | --health-exec '["argv",...]' | --no-health
REASON] [--restart no|always|on-failure|unless-stopped] [--temporary |
--no-temporary] [--cpus X] [--mem-limit M] [--no-apply] [--preflight]
[--plan-digest D] [--file <yaml|json>] [--reason R]
[--changelog | --no-changelog]`.
`--file` holds the tool's change (`lifecycle::service_update::ServiceChanges`):
the flags are refused beside it. `-o json` prints the journal.

### `homelab_service_list`

The services of one compose project. Op `service.list`; mode `never`;
read-only. Grantable on a node, project or root rule; a grant reads its own
projects.

**Arguments:** `project`; `node?`.

**Result:** `node`, `project`, `project_dir` and `project_dir_error` (as
in `homelab_which`), `storage` (the project's: `dataset`, `subvolume`,
`directory`; `null` when its storage lookup failed, never `directory`),
`storage_error` (why, as in `homelab_which`; absent otherwise),
`render_error` (when the project does not render), `services: [{name,
state (running, exited, ... or absent without a container), containers,
image, ports, networks, mounts, healthcheck, drift (current, stale,
not_created), temporary, data: [{source, relative_path, target, read_only,
storage, dataset}]}]` (a service's `data` are its binds beneath the project
directory, each with its storage and the dataset mounted there, from the
helper's `storage.identify`, which consults no node policy; a `storage` of
`null` means the kind is unknown: the path is absent, not a directory, or
its lookup failed (a helper without `storage.identify` included), never
shown as `directory`. The project-level `storage_error` is set only when
the project directory's own lookup failed; no reason is given per data
directory) and `next` (suggested calls, those of tools the caller may
call). The same for both callers; an unreachable node fails the call.

**CLI:** `hlctrl service-list <project> [--node N]`; `-o json` prints the
result. The table form shows the project's storage as `unknown` with a
`storage error:` line when its lookup failed, and a `dir error:` line for
`project_dir_error`.

### `homelab_service_remove`

Take one service out of a compose project, with everything only it used,
in one call. Ops `service.remove` and (with `preflight: true`)
`service.remove_preflight`; mode `always`. Grantable on a rule whose target
covers the project; never on a node rule. Applies to both callers: the
admin is asked every call, with every step listed; a grant is never asked,
is contained to its projects, and leaves to the owner what it may not
remove.

**Arguments:** `project` (see `homelab_which`); `node?` (needed only when
the project exists on more than one node); `service` (as the compose file
names it; no wildcard); `remove_data?` (default `true`: a clean removal;
`false` keeps the service's bound data directories and files, datasets,
subvolumes and named volumes); `preflight?`; `plan_digest?` (the preflight's: the call
runs only that plan); `reason?`; `changelog?`.

**Plan.** The project is located and rendered as the caller, and what the
service references is traced (`lifecycle::service::references`: its
networks, named volumes, binds, secrets, configs, `env_file`s and the
variables it interpolates), each with the other services that use it too.
The result lists `removed` (what the call takes; in a preflight, what it
would), `kept` and `left_for_you`, each item `{kind, name, detail?,
irreversible?, why?, shared_with?}`:

- **removed:** its containers; each project network only it joins (not
  external; kept when a container outside the service is attached to it, when
  one that is not running needs it (its `why` names the container; a one-off,
  such as a job, does not count, since nothing starts it again), or when
  docker labels it with another project; in `left_for_you` when a container
  could not be inspected, which it names. For the **admin** that is every
  container of the node, for a **tenant** its own project's: `warnings` says
  that other projects' stopped containers were not checked); each named volume only it
  mounts (not external); each bind beneath the project directory only it
  uses (`bind_dir`, `bind_file`), and each `env_file` and config file
  beneath it only it reads; a bind directory that is a child dataset of the
  project's (ZFS) or a subvolume (btrfs) is that `dataset` or `subvolume`;
  the top-level declarations only it used (networks and volumes it alone
  used, secrets, configs; a section left empty goes too); an included
  fragment its removal leaves empty (`fragment`, with its `include`
  entry); and the `.env` keys only it interpolates (`env_key`).
- **kept:** what another service uses (`shared_with`; a top-level use is
  `(project)`), `PROJECT_BASE_PATH`, every `.env` key when another service
  reads `.env` whole (`env_file: .env`), a `COMPOSE_*` or `DOCKER_*` key
  (compose reads it), an `.env` key another `.env` entry interpolates, a
  path that is or holds a compose file, `.env` or another service's file,
  and with `remove_data: false` the data (bound directories and files,
  datasets, subvolumes, named volumes).
- **left for you** (never touched): a bind, file or dataset outside the
  project directory or not a child of the project's dataset, external
  networks and volumes, files under `secrets/` (remove them with
  `homelab_secret_delete`), `.env` keys in an `.env` that holds a secret
  value the file tools do not rewrite, each anonymous volume of the service
  (`anonymous_volume`, named by its container path: it stays until its
  container is removed, then shows as an orphan in
  `homelab_docker_volumes`), and for a **tenant** the volumes, the
  non-empty directories and the datasets and subvolumes.

`preflight: true` returns the journal with every step `not_run`, those
lists and a `plan_digest` (`sha256:...` over the steps and the writes),
and changes nothing. An apply that passes `plan_digest` is refused when
the plan made now differs (`denied`, rule `lifecycle:plan_changed`, with
`data.plan_digest` and `data.expected`), nothing changed.

**Steps,** in an order that lets the same call again finish a run that
stopped (the compose files still name the service until the end, so a
re-run traces it again): `stop` and `rm` (`compose stop`, `compose rm` of
the service; skipped when it has no container, or none running, and when
compose answers `no_matching_containers`: the call knows the service from
its compose file); `path:<rel>` per path (a directory with everything in
it through `dir.remove_tree` for the admin, an empty directory or a file
for a tenant; each removal takes the project lock and a `pre-` snapshot,
none on a directory node: no undo); `volume:<name>` (`docker.volume_remove`,
IRREVERSIBLE: no snapshot holds a volume); `network:<name>`
(`docker.network_remove`, the project's own; a stopped container that came to
need it since the plan is named as in `homelab_project_route`'s
`network_remove`); `dataset:<name>` (`zfs
destroy` of the child dataset with its snapshots, IRREVERSIBLE: the
project's `pre-` snapshot does not hold a child dataset) and
`sanoid:<name>` (its sections); `subvolume:<path>` (deleted with its `pre-`
snapshots, IRREVERSIBLE); `compose` (each compose file written through the
gated compose write: project lock, `pre-` snapshot, compare-and-swap on
what the plan read, comments kept; the files that define the service
first, then those that only declare what it used, then an emptied fragment
deleted after the file that includes it stops including it); `env` (the
`.env` keys, after the compose files stop interpolating them); `verify`.
Each step checks its own end state first: what is gone is `skipped`.

**Result:** the journal with `removed`, `kept`, `left_for_you` and
`post_state: {service, service_exists: false, containers: [], residual,
ok}`, read back from the node: the render has no such service, no
container of it is left (else `verify` fails), and `residual` lists what
the plan named that the node still has (each also in `left_for_you`;
`ok` is `false`). For both callers, a dataset or subvolume lookup that
fails (or a dataset reply without its mount point) fails the plan with the
helper's error, never read as "a plain directory"; in `verify` it fails the
step, so the removal is unverified, never `ok`.

**An orphan service.** A name the project's render does not define, whose
containers are still on the node carrying the project and service labels
(what `homelab_drift` reports under `orphan_containers`), is removed by the
same call, whatever the compose file's syntax: no file is edited, so
`lifecycle:edit_by_hand` does not apply. The plan is one step per
container, `orphan_rm:<container>` (`docker.container_remove`, kind
`orphan`: docker stops a running container first — which is what removing
the service asked for — then removes it with `docker rm` **without `-v`**,
so its anonymous volumes stay); then, for the admin, `volume:<name>`
(IRREVERSIBLE) and `network:<name>` for what only the orphan used; then
`verify` (no container of the project carries that service label any more,
and `residual` lists a planned volume or network still there). `removed`
lists each container as `orphan_container` with its state, and a running
one says it is stopped first.

A volume or network is removed only when all of these hold: it carries the
project's compose label; no container outside the ones being removed uses
it, stopped ones included (`docker.volume_ls` names a volume's users;
`docker.networks` lists only running members, so every other container that
is not running is read with `docker.container_detail`); no compose or
included file of the project declares it (read from the files as written, merge keys
applied, and the render); and no other project the helper lists declares
that docker name, `external` or not, whether or not that project has a
container (`compose.discover`, then `compose.config` of each, read only when
something is left to remove). The volumes follow `remove_data`; the networks go
either way. One that is shared, declared (by another project: its `why` names it), not
labelled with the project or kept by `remove_data: false` is in `kept` or `left_for_you`; so is one that
cannot be shown to be the orphan's alone (a compose file not read or
parsed, a truncated list, a container that cannot be inspected, another project
that does not render or whose files were not all read, which the item names). The volume
and network lists are the admin's, so for a **tenant** nothing but the
containers is removed: the volumes and networks they used are in
`left_for_you` (`kept` when a compose file declares them).

No definition is left to trace anything else from: `left_for_you` always
names the anonymous volumes of the removed containers and the binds,
datasets, env keys and files that are not traced, and the compose files are
not touched. The last-service rule and the dependents check do not apply: an orphan is not one of the project's services. Compose one-offs of
that label (`<project>-<service>-job-<hex>`) are left out of the plan and
listed in `warnings` for the job tools. `plan_digest` covers the container
set and the volumes and networks the plan removes, so a container that appeared, went away or changed state since the
preflight is `lifecycle:plan_changed`; a run whose containers are already
gone skips every step and is complete. A name the render lacks that no
container of the project carries is `not_found`. Both callers: the admin is
asked as for any removal; a grant does it inside its own projects, never
asked, and outside them is refused as ever.

**Refused before anything runs:** a service the project does not render and
no container carries (`not_found`); the project's only service (`denied`,
rule `lifecycle:last_service`: use `homelab_project_teardown`); a service other
services `depends_on`, take the network of (`network_mode: service:...`)
or the volumes of (`volumes_from`) (`lifecycle:service_has_dependents`,
`data.dependents`); a compose file the textual editor does not handle
(flow style at an edited key, anchors or aliases as the parser reads the file
(a `*` or `&` in a comment or scalar, as in `*/6 * * *` or `groups[*]`, is
data), tabs, several documents, an
`include` not one plain path per line, a file to edit outside the project
directory, an edit that would add, drop or move a custom tag such as `!reset`
or `!override`: `lifecycle:edit_by_hand`); a child dataset with a blocker (a
hold, a clone, a mount or holder outside the service, a nested dataset) or
a subvolume with one (`lifecycle:destroy_blocked`, `data.blockers`); a
directory tree `dir.remove_tree` would refuse (the helper's refusal). For a
**tenant** also what its role's render refuses (`bind_denied`) and, at the
write, an error finding of the compose standards (`standards`). This
server's own project: a grant is refused (`self_target`); the admin is
asked (reason `self_target`).

**Approval:** every operator call asks once, every step listed with the
irreversible ones flagged (IRREVERSIBLE, "no undo"), the service named in
the prompt's target. With elicitation the prompt is shown; through the
approve_tool gate the apply answers `approval_required` and
`homelab_approve` runs it. A grant is never asked.

**CLI:** `hlctrl service-remove <project> <service> [--node N]
[--keep-data] [--preflight] [--plan-digest DIGEST] [--reason R]
[--changelog | --no-changelog]`. The same core function; asks nothing (the owner at a
terminal). `-o json` prints the journal.

### `homelab_project_teardown`

Take a compose project off a node whole. Ops `project.teardown` and (with
`preflight: true`) `project.teardown_preflight`; mode `always`; not
grantable.

**Arguments:** `project`; `node`; `release_holds?: [{snapshot, tag}]` (as
`homelab_dataset_destroy`); `accept_uninspected?` (default false, below);
`keep_replica?` (default false); `preflight?`;
`reason?`; `changelog?`.

**Preflight** (also the plan) reports `dependents`, each with an `id`:
`host_reference` (systemd units, the files their `Exec*=` and
`EnvironmentFile=` name, systemd-networkd, cron, `/usr/local/{bin,sbin}`
and `authorized_keys.d` lines naming the project directory:
`host.ref_scan`), `sanoid_section` (sections at or under the dataset:
`sanoid.get`, ZFS), `foreign_attachment` (other projects' containers on its
networks, those that are not running and need one included, and one that could
not be inspected), `external_network_consumer` (other projects joining one of its
networks as `external`, with file and line), `bind_into_project` (other
projects binding a path under its directory), `compose_reference` and
`env_reference` (lines of other projects' compose and `.env` files naming
the directory at a path boundary, with file and line; an `.env` line is
shown by its key only, never its value), `named_volume`, and
`policy_entry` (node policy entries naming the directory or dataset, in
the state repo). Grants, `server.yaml` exceptions, kopia policies and
application allowlists are not checked (said in `warnings`).

**Refused before anything runs, for every caller:** a destroy blocker the
call does not resolve (`denied`, rule `lifecycle:destroy_blocked`,
`data.blockers`). On ZFS and btrfs a process the kernel refused the node to
inspect (`uninspected_process`), unless `accept_uninspected`: on ZFS that
covers the whole call, the replica's destroy included; on btrfs only the
plan, and such a process still there after `compose_down` stops the
`destroy` step (`denied`, rule `uninspected_process`) with nothing of the
storage removed, because the helper would refuse the
delete once the compose files were gone; the steps before it stand. The approval's steps say what is
accepted and name the processes seen. On ZFS: a hold not in
`release_holds`, a clone, a mount
or a holder that is not one of the project's own containers (those the
`compose_down` step resolves). On btrfs: `btrfs.destroy_preflight`'s
blockers less those the teardown resolves itself (its `pre-` snapshots,
its compose files, its own containers): a nested subvolume, a mount of it
or beneath it, a holder outside the project, the default subvolume. On a
directory node: a mount at or beneath it (`proc.mounts`), a symlink, a
hard-linked file, a device, FIFO or socket, an entry the policy hides, more
than 100000 entries (the file tools remove none of those: remove them by
hand), and another project's container binding a path in it; the traefik
project
(`lifecycle:traefik_project`); this server's own project (`self_target`:
use the CLI).

**Steps:** `compose_down` (`docker compose down --rmi all`: the containers, the
networks and the images its compose files name or built, those of services
behind `profiles:` included, as `homelab_compose_remove` `rmi`. The removal is
not forced: docker refuses to remove an image that any container, running or
stopped, still uses, and compose does not count that, or an image already
gone, as a failure. An image with several tags loses only the tag the project
names. An image another project names while it has no container is removed and
pulled again on that project's next `up`. The step runs whenever compose can
render the project, containers or not, so a repeated call removes images a
first one left; with nothing running and no render it is `skipped`, and the
images stay. When not every profile could be enabled, `detail.note` says so. A
stopped container of another project that needs one of the project's networks,
which the `down` removes, does not stop it: the step's text names it, so the
approval does, and so does `detail.note`, as for `homelab_project_route`'s
`network_remove` (a `warnings` entry when the step fails). A running one keeps
its network: `own_networks` then fails. The project's own containers are not
named);
`own_networks` (each network labelled with the
project still present, `docker.network_remove`, with the same `detail.note`); the
`homelab_project_route` remove steps for every `net-rp-*` network of the
project no other project joins, all taken out of traefik's compose file in
one `edit` and one `up` (a traefik compose that never declared the network
is not edited, and holding anchors or aliases does not matter then), then
each removed (`network_remove`, and
`network_remove:<network>` for each one after the first); one another
project joins is left for you (`rp_network`). Its networks are the ones its
compose files join as `external` (when compose cannot render the project,
read from the files as written, without includes or interpolation, plus any
`net-rp-*` one of its containers is attached to now, and `warnings` names
the render error; when the files cannot be read either, only the attached
ones, and `left_for_you` has an `rp_network` item for one it could not
see);
`destroy`, by the node's filesystem: on ZFS `zfs destroy -r` of the
dataset, with its own preflight, lock session and NFS release, then
`sanoid` (every section at or under the dataset, removed after the
destroy: a failed destroy leaves the data snapshotted) and
`destroy_replica` (`<replica prefix>/<dataset>` on the node's
`standards.nodes.<node>.replica` node, unless `keep_replica`); on btrfs
the subvolume's delete preflight run again first (a holder, a mount or a
snapshot that is not a `pre-` one that appeared since the plan fails the step
with nothing of the storage removed: `lifecycle:destroy_blocked`, or
`uninspected_process` when a process that could not be inspected is among
them), then its compose files removed (the helper refuses to
delete a subvolume that still holds one), each `pre-` snapshot deleted
(oldest first; only `pre-` snapshots are the teardown's), then the
subvolume deleted, the helper re-checking every blocker under its lock. A
failure after the preflight (a race, an I/O error) leaves the subvolume with
what was removed so far named in the journal's `warnings` (the compose files
and the snapshots, not restorable); the call cannot then be repeated (it plans
from the compose files), so the warning points at `homelab_dataset_destroy`
on the subvolume path for the rest;
on a directory node, in one lock session over the project, every file
removed (`file.remove`), then every directory deepest first and the
project directory (`dir.remove`), the tree walked again first and the
step failed, nothing removed, if it now holds what the plan would have
refused. A directory that is gone is `skipped`. Last, for the operator,
`baseline`: the project's **compose baseline record** on the node is
deleted (`compose.baseline_forget`, admin only, under the EX lock of the
directory's name, since the project can no longer be looked up), whatever the
storage; the step is planned whenever the project's storage is
removed. A node that does not know the op (a helper older than this tool) or any
other failure does not fail a teardown whose project is gone (a re-run
finds no project): the step is `skipped` with the cause (`detail.why`, and the
failure's error body as `detail.error`) and the record is
`left_for_you` (`baseline`, with the same body as `error`), to remove with the item-less
`homelab_compose_baseline_remove`. A teardown that stops at a failed step after
`destroy` (the `sanoid` or `destroy_replica` step) cannot be repeated, since the
project is gone, so its journal names the record in `left_for_you` the same way,
with the failed step's error body as `error`. A teardown the core runs for a
tenant caller (no tool or grant reaches it) plans no `baseline` step and leaves
the record in `left_for_you`: an admin-set baseline is the owner's to drop.
**Returns** the journal, and, when the `baseline` step was done, `history`:
the baseline history's copy (`baseline/<node>/<project>.json` of the state
repo, see `homelab_compose_baseline_set`) removed from git, best effort
(`{"status": "removed", "path"}`, `unchanged` when git held none, or
`pending`, which never fails the call). **Left for you:** every dependent, the named volumes
(compose `down` keeps them), `systemctl disable` of referencing units,
policy entries, kopia policies.

**CLI:** `hlctrl project-teardown <project> --node N [--release-holds]
[--accept-uninspected] [--keep-replica] [--preflight] [--yes] [--reason R]
[--changelog | --no-changelog]`:
prints the preflight, then asks for `<node>/<project>` typed unless
`--yes`. The journal's `history` is printed after it (`-o json`: a `history`
member, the baseline history copy removed through the CLI's own state clone,
`hlctrl_core::baseline_history::remove`).

### `homelab_project_rename`

Move a project to a new directory name, on any node filesystem: on ZFS its
dataset and replica are renamed with it. Ops `project.rename` and (with `preflight: true`)
`project.rename_preflight`; mode `always`; not grantable.

**Arguments:** `project`; `node`; `to` (the new directory and dataset
leaf, `[a-z0-9][a-z0-9_-]*`); `fix_references?` (`["all"]`, the default;
`["none"]`; or dependent ids from the preflight, `["ref-3", "ref-5"]`; an
id that is not a fixable dependent is `invalid_input`); `preflight?`;
`reason?`; `changelog?`.

**Plan:** the new directory must not exist (`denied`, rule
`lifecycle:exists`). On ZFS the project's directory must be the
mountpoint of its own dataset (else `invalid_input`: rename it by hand); a
dataset lookup that fails, or names the dataset without its mount point,
fails the call with the helper's error instead, never taken as "not its
own dataset" (the same holds for `homelab_project_teardown`); the helper's
`zfs.rename_keys` must accept the rename (same pool, target absent, its
mountpoint absent or empty, the dataset policy; the admin needs no
`allow_datasets` entry). With a `standards.nodes.<node>.replica`, the
replica `<prefix>/<dataset>` and the source must share a snapshot (the
newest replica snapshot whose `guid` the source also has), else `denied`,
rule `lifecycle:no_common_snapshot` (syncoid would send everything again);
a replica that does not exist is not renamed. On btrfs or a directory
node the project directory must be a first-level entry of its projects
root, and a btrfs subvolume's UUID is recorded. The traefik project and
the server's own (`self_target`) are refused. It records the running
services and (ZFS) `sharenfs`, and reports the dependents of the old path
as teardown does, plus the project's own compose and `.env` lines that
name its directory by its absolute path (`compose_reference`,
`env_reference`; the `PROJECT_BASE_PATH` line is the `env` step's).

**Steps:** `stop` (compose `stop`, then `rm`; networks kept);
`rename_source`: on ZFS one `lock.session` over the rename keys,
`zfs.unshare` and `nfsd.unlock_filesystem` when the dataset is shared, then
`zfs.rename`; on btrfs or a directory node one `dir.rename`, which refuses
while anything holds the directory (`conflict`, reason `held`,
`data.holders`: a mount at or beneath it, a mount of it in a container's
namespace, a process working in it), across filesystems
(`cross_device`) and onto a name that exists. When it fails, the share
(ZFS) and the services are put back, `stop` reads `compensated`, and
`left_for_you` names the NFS unmount to do on each client (ZFS) or what
to stop (`held`); `verify_uuid` (btrfs: the subvolume at the new path has
the recorded UUID, the counterpart of the ZFS guid check); `rename_replica` (on the replica node; a failure leaves
the exact `zfs rename` and warns that the next syncoid run sends
everything); `verify_common` (the guid check again under the new names);
`env` (`PROJECT_BASE_PATH` rewritten in the new `.env`, compare-and-swapped
on the content read: the assignment is found in any form the env-file
parser reads, `export PROJECT_BASE_PATH=`, leading whitespace and
whitespace before the `=` included, and its value replaced with the new
directory, bare as create writes it (single-quoted when the path needs
it); a `.env` that does not assign it gets `PROJECT_BASE_PATH=<new dir>`
appended (`detail.appended`); one already reading the new directory is
`skipped`; a file the parser cannot place it in (the key assigned twice,
a value spanning lines, a line that is no assignment) fails the step,
`invalid_input`, before `start`; no `.env` at all is `skipped`); `sanoid` (each section at or under the old name
set under the new one, its keys kept, then the old one removed: a set
that fails fails the step with the old section intact and a
`sanoid_section` item saying the new name has no snapshots configured; a
remove that fails after it leaves the step done, its `not_removed` listing
the old section, and a `sanoid_section` item naming it; ZFS only);
`fix_references` (when a selected reference exists: every file a selected
`compose_reference` or `env_reference` names has each whole-path
occurrence of the old directory replaced with the new one, through the
file tools' validated write, compare-and-swapped on the content read, so a
compose file faces the content gate and the standards as any write; a
file that cannot be rewritten is left for you with why, and the step still
completes; another project whose file changed is left a `compose_up`
item, its containers still running with the old path); `start` (`up` of
the services that ran); `rescan` (`host.ref_scan` of the old path: each
line still naming it is left for you).

**What `fix_references` rewrites, and what it never does.** It rewrites
only lines of compose and `.env` files beneath a policy root: this
project's and other projects' on the node. A host file outside every root
(systemd units, the scripts they run, cron, `/usr/local/bin`,
`authorized_keys.d`) is never rewritten: it stays in `left_for_you`
(`host_reference`) with the replacement to make, then a `systemctl
daemon-reload`. Node policy entries (`fs.allow_paths`, `fs.block_paths`,
`allow_datasets`) are the state repo's and stay `policy_entry` items;
sanoid sections are moved by the `sanoid` step (ZFS); a NixOS-managed unit
is not fixable. Other files inside project directories (an application's
own configuration naming the path) are not scanned.

The compose `name:` and the project's own network names are not
rewritten: with `name:` set nothing changes; without it the project name
follows the directory, and `left_for_you` says so. Whether `name:` is set
is read from the render's compose files, else (compose cannot render the
project) from the `-f` files as written, with a warning naming the render
error; when neither can be read, the plan takes the directory's name, warns,
and the `compose_name` item says it is not known. **Left for you** also:
every dependent the rename does not change itself (all but the sanoid
sections it moves and the host references the rescan reports), and policy
entries, grants and kopia policies naming the old path.

**CLI:** `hlctrl project-rename <project> --node N --to NEW
[--fix-references all|none|ref-1,ref-2] [--preflight] [--reason R]
[--changelog | --no-changelog]`.

### `homelab_drift`

What on a node no longer matches what it should be. Op `drift.read`, mode
`never`, read-only; grantable on a node, project or root rule (a grant sees
its own projects).

**Arguments:** `node?` (default every enabled node); `checks?` (default
all): `policy_paths`, `orphan_networks`, `orphan_containers`,
`rp_networks`, `routed_labels`, `container_config`, `standards`, `file_rules`.

**Result:** `{nodes: [{node, checks: {<check>: [...]}, skipped: [{check,
why}]}]}`. `policy_paths`: each policy root and literal `fs.allow_paths`
/ `fs.block_paths` entry `path.stat` does not find (`{entry, path,
exists: false}`); `orphan_networks`: networks labelled with a compose
project that no discovered project and no container has;
`orphan_containers`: containers (running and stopped, from `docker.ps`)
carrying `com.docker.compose.project` and `com.docker.compose.service`
labels whose service is not one of the project's rendered services
(`compose.config`), the check's value being `{orphans: [{node, project,
service, container, state, image}], unverifiable: [{project, error}]}`. A
project whose render fails, or that has no compose files left, is listed
in `unverifiable` and none of its containers is called an orphan; a
container without both labels is never looked at. Compose cannot name an
orphan (a `homelab_compose_remove` `rm` takes rendered services):
`homelab_service_remove` removes an orphan service's containers, and
`hlctrl service-remove` / the tool are the way to do it for both callers.
This check is node-wide (admin only); `rp_networks`:
each `net-rp-*` only the traefik project's containers are on;
`routed_labels`: a `traefik.enable=true` container without
`traefik.docker.network`, or naming a network it is not on;
`container_config`: per project, the containers `compose.drift` finds
`stale` or `orphan_service`, and the services `not_created`; `standards`:
per project, the compose standards findings of every drift source
(`lifecycle::drift::STANDARDS_SOURCES`: the report of its render, and
`standards::drift::container_drift`, which reads each running container
once for its endpoint `gw_priority` and its health, findings of kind
`drift`, as `homelab_compose_standards` adds them; a project whose
containers could not be read has `drift_error`);
`file_rules`: the files that break a `server.yaml` `file_rules` rule
(§Configuration, *`file_rules`*; admin only, node-wide), the check's value
being `{violations: [{project, path, rule, enforce, expected: {owner, group,
mode}, actual: {owner, group, mode}, differs: ["owner" | "group" | "mode",
…]}], truncated: [project], unreadable: [{project, error}]}`. Each compose
project's directory on the node is walked with `dir.list` (eight levels deep),
and a file a rule covers whose owner, group or mode differs from what the rule
sets is a violation, whether the rule enforces or only reports
(`enforce: false`); `expected` holds only the attributes the rule sets
(`null` for the others). A file outside every project directory is not seen;
a project with more files than one listing holds is named in `truncated`, and
one whose directory could not be listed is in `unreadable`. No `file_rules`
section, or none naming the node, lists nothing. An
unreachable node, or a check that could not be read, is in `skipped`.

**Grants and restricted clients:** a grant, and an OAuth operator restricted
by a grant-shaped `allow` in `server.yaml` `principals`, get `container_config`
and `standards` for the projects its rules cover, each read with the compose
allowance the grant gives that project alone (and its trusted mode); the
node-wide checks are skipped (`why: tenant_scope`). The scope is by node and
project: a rule for `app` on one node does not read a project named `app` on
another. A `node` its rules do not list, or a client no longer listed, is
`forbidden_by_grant`. An unrestricted operator and the CLI (the admin) read
every project and every check.

**CLI:** `hlctrl drift [--node N] [--check C]...` (`--check` takes the
check names with dashes, e.g. `orphan-containers`, `file-rules`; the CLI reads
`file_rules` from its state clone); `-o json` prints the result.

## Configuration

### Per-operation policy

Operations are keyed `<category>.<action>`; every tool's keys are in the
operation-key table of §Routes and principals. Defaults:

Every op defaults to `require_reason: false`, for every caller: an admin's
change needs no reason unless `server.yaml` opts its op (or its project) in.
A grant's change needs a reason whatever this file says (§Conventions, *A
grant's change always carries a `reason`*). No op has a `changelog` setting by
default: the built-in routine set decides (§Conventions, *The automatic
changelog entry*).

- **`require_reason`** — when true the op must carry `reason` (which the
  changelog entry is written under), else `reason_required`. Approval (whether the owner is asked before an
  operator's call runs) is not part of this resolution: it is the file's
  separate `approval` section, below (§Conventions, *Approval*).

- **`changelog`** — the owner's setting for whether a call's change is
  written to the changelog. Unset at every level, the built-in default holds
  (routine ops on request, every other op by default). It is taken at every
  level `require_reason` is (`default`, `ops.<op>`,
  `projects.<project>.default`, `projects.<project>.ops.<op>`) and resolves
  through the same four levels below, independently of it: a level that sets
  only one of the two passes the other on. Any other value is a parse error.
  It binds **both callers**, operator (admin) and grant (tenant), alike: the
  owner writes it, so a `never` is not a grant hiding its own change, and the
  audit log still records the call. A call's own `changelog: false` stays
  operator-only (§Conventions). Its keys are the policy's op keys
  (`docker.exec`, `compose.restart`, `compose.oneshot`, `file.edit`; §Routes
  and principals), not the changelog entry's tags (`docker` and `restart`),
  and a project level applies to an op whose call resolves a project (the
  file, secret, compose, exec, copy-in, one-shot, job, baseline and lifecycle
  tools); the dataset, snapshot, sanoid, btrfs, docker image and volume and
  helper tools resolve no project, so only `default` and `ops.<op>` reach
  them. Only the MCP server reads it: the `hlctrl` CLI reads no `server.yaml`
  and applies the built-in defaults. The values:
  - `record`: record by default, a routine op included;
  - `on_request`: record only when the call passes `changelog: true`
    (otherwise `routine`), a lifecycle tool's entry included;
  - `never`: record nothing, even with `changelog: true` (`{"logged": false,
    "reason": "policy"}`), a lifecycle tool's entry included.

- **`require_reason` is enforced on** every file, dir, secret, compose,
  dataset (except `dataset.list`, `dataset.diff` and
  `dataset.destroy_preflight`), sanoid (except `sanoid.get`), snapshot (except
  `snapshot.list`), docker, helper, lock, `changelog.add` and infra-issue
  operation, and on the reads `file.read`, `file.list`, `secret.list`,
  `docker.image_ls`, `docker.df`, `docker.volume_ls`, `node.stats`, `helper.status`, `lock.status` and `job.read`: `server.yaml` in the state clone can
  set `require_reason` on any of those ops, including `file.read`. The
  remaining read tools (`service.which`, `service.status`, `node.list`,
  `compose.check`, `logs.read`, `logs.host_read`, `container.inspect`,
  `dataset.list`, `dataset.destroy_preflight`, `dataset.diff`, `sanoid.get`,
  `snapshot.list`, `changelog.list`, `changelog.show`, `changelog.search`,
  `usage.read`) and the
  administration tools never consult the policy: a `server.yaml` entry for
  their keys is accepted and has no effect.

- **`server.yaml`** (at the root of `homelab-state`) is YAML (no
  anchors, aliases, `<<` merge keys or repeated map keys, a key and its quoted
  spelling counting as one; a null for a string value is refused, and a section
  key with no value is that section's default) with the mappings `default`, `ops` (keyed by op) and `projects`
  (keyed by project, each with `default` and `ops`), as resolved below, and
  the optional sections `loki` (§Loki), `shared`, `principals`, `approval`,
  `file_rules`, `trusted_projects` and `proposals` (each below) and `standards` (the compose standards, whose keys are in
  [`setup.md`](setup.md)),
  validated with the rest of the file and following its reloads. No other
  top-level key is accepted. It is
  the only server config file: no other name is read. It is read at startup and again after every
  applied push (one that changes a path outside `changes/`, `baseline/` and `proposals/`) whose file digest
  (sha256) differs from the last successful load: the new file is parsed and
  validated first and only then swapped in, so an invalid file keeps the
  previous policy in force and fails again at every later push until it is
  fixed (the failure is audited and logged, and shown in `/healthz`). A file
  that is unreadable or does not parse at startup stops the server. Absence
  means the same on a running server and after a restart: once a file has
  been loaded, its policy stays in force until a file that parses replaces
  it. Every successful load copies the file to `server.yaml.last-good` in
  `HOMELAB_MCP_STATE_DIR`; a start that finds the file absent loads that copy
  (logged at `error`; `/healthz` `checks.server_config` is `last_good` and
  `status` is `degraded`), and a reload that finds it absent keeps the policy
  in force and fails with `absent`. Only when no file was ever loaded (no
  copy) are the built-in defaults in force (`server_config: defaults`,
  logged); a push then reports no failure for the absence, and the first
  push that adds the file loads it. To return to the defaults on purpose,
  commit an empty file. Without `HOMELAB_MCP_STATE_DIR` there is no copy, so
  a restart with the file absent starts on the defaults. A copy that cannot
  be read or parsed stops the server. `HOMELAB_MCP_POLICY_FILE` and
  `HOMELAB_MCP_POLICY_FILE_FILE` are not read: if either is set to a non-blank
  value, the server refuses to start, naming the variable. Settings
  that need a restart are not in this file: authentication, the bind address,
  OAuth and secrets (the Loki token included) stay environment-only.

  ```yaml
  default:
    require_reason: false

  ops:
    file.read:
      require_reason: true

  projects:
    hlctrl-mcp:
      default:
        require_reason: true
    scratch-test:
      default:
        changelog: never
    jellyfin:
      ops:
        compose.restart:
          require_reason: true

  loki:
    url: http://loki:3100

  shared:
    nodes:
      nas: {networks: [net-traefik, net-internet]}

  principals:
    clients:
      mcp-hl-ctrl: owner

  approval:
    gate:
      clients: {example-agent: none}

  file_rules:
    - match: "/**/.kbackup.toml"
      owner: root
      group: root
      mode: "0644"
      enforce: true
  ```

- **`principals`: which OAuth clients may use `/mcp`, and what each may
  do.** Optional. Applies to an operator signed in with an OAuth access
  token (keyed by the token's `client_id`, else `azp`); it never applies to
  a grant, to the static token, to the unauthenticated mode or to the CLI.
  Absent or with no `clients`, every OAuth client the token check admits is
  the owner, and the server logs a notice at startup. Once one client is
  listed, a client that is not listed, or a token naming no client, is
  refused: its `tools/list` and prompts are empty and a `tools/call` answers
  "tool not found" (audited, reason `this OAuth client is not listed in the
  server's principals`). At least one entry must be `owner`, or the whole
  file is refused (an edit that left the owner out would lock their session
  out). An entry is `owner` (everything an operator may do, the
  administration tools included) or a map:

  ```yaml
  principals:
    clients:
      mcp-hl-ctrl: owner
      example-agent:
        admin_tools: true     # may list and call the administration tools; default false
        allow:                # a grant's `allow` rules: same shape, same matching
          - ops: [compose.up, compose.restart]
            target: {type: project, node: node-a, project: app}
          - ops: ['@read']  # an op class: every grantable op that changes nothing
            target: {type: node, node: node-a}
        deny:                 # a grant's `deny` rules: same shape, same matching; always wins
          - target: {type: path, node: node-a, path: /pool/docker/data/app-secrets}
  ```

  A restricted client is listed the tools whose ops its `allow` names (and
  `homelab_usage`), and a call is limited to the targets its rules cover,
  refused with `forbidden_by_grant` outside them. Because `allow` is a
  grant's rule list, it can never name an op only the owner may perform
  (`secret.set` and the like), and a rule may not name a `root` (a `root`
  target, or a project target with a `root`); either refuses the whole
  file. `deny` is a grant's `deny` list (§`homelab_grant_create`, *Op
  classes and deny rules*) and `@read` a class in `allow` or `deny`: the
  client's calls are judged by the same evaluation, a deny always wins and a
  refused call is the same `forbidden_by_grant`. A deny rule may not name a
  `root` either (a `root` target, or a project target with a `root`: it would
  never match, since roots are resolved for grants only), and refuses the
  whole file; a `global` target or an unknown op in a deny refuses it too.
  **A restricted client is an operator with a narrower scope, not a
  tenant**: the helper judges its changes as the owner's (compose binds,
  capabilities and the like are not contained by its rules), approvals
  follow its gate, and a grant's other guards (a required `reason`, the
  changelog opt-out, self-target refusals, concealed existence, fuzzy name
  matching) do not apply. `admin_tools: true` lists the administration
  tools, which `allow` does not bound: the client can mint grants and read
  the audit log of every principal. The administration tools are not ops, so
  nothing in `allow` lists them. A restricted client's calls are limited
  where each handler authorizes the targets it resolves; a tool that lists or
  discovers (`homelab_which`, `homelab_status`) still names every match to
  it, as it does to any operator. The limit is held for the call in a
  task-local (`principal::client_limit`), so work a handler spawns outside
  the call's task is not limited by it. Interactive and headless sessions of one
  client share its entry. The section is read from the live policy, so a
  reload adds, narrows or removes a client with no restart, and every
  open operator `subscriptions/listen` request gets `notifications/tools/list_changed`; a call in flight
  keeps the limit it was admitted under, and an invalid edit keeps the
  previous policy. A listed client that `HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS`
  (when set) does not admit is logged at startup: its tokens never reach this
  section.

- **`shared`: what every grant may use outside its projects.** Optional:
  `shared.all` for every node and `shared.nodes.<node>` for one, each an
  object of the allowance fields of a grant rule's `compose`
  (`homelab_grant_create`, *Allowances*; no `services`). A grant's call on a
  project of a node carries `all` ∪ `nodes[<node>]` in its allowance besides
  its own rules', without the spec naming them: the items most tenants need,
  such as the reverse proxy's network. Networks are what it is for; the
  other non-elevated kinds (volumes, binds, log drivers, a `cap_add` that is
  not root-equivalent such as `NET_ADMIN`) are accepted
  the same way. Because it widens every grant at once, an elevated key
  refuses the whole file, judged by the helper's one definition (the items
  each key admits, `elevated`): `privileged`, `host_network`, any
  `host_namespaces`, `security_opt`, `devices` or `device_cgroup_rules`,
  a root-equivalent capability in `cap_add` (`ALL`,
  `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_PTRACE`, `SYS_BOOT`, `SYS_TIME`,
  `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `BPF`, `PERFMON`, `MAC_ADMIN`,
  `MAC_OVERRIDE`, `SYSLOG`, `MKNOD`, `LINUX_IMMUTABLE`, `SYS_RESOURCE`), a
  bind or bind class of the docker socket, of a host directory (`/`, `/etc`,
  `/proc`, `/sys`, ...: `bind_classes` `gpu`, `host-metrics` and
  `docker-state` among them) or a writable one of a benign host path
  (`/etc/localtime`, ...), and `secret_mounts`. The server does
  not know a node's roots, so a bind grant is judged only by what is elevated
  wherever they lie. An unknown key or a wildcard refuses it too. A node name the
  inventory does not have is logged at `warn` at each load and reload, not
  refused. It is reloaded with the rest of the file. An operator (admin)
  call carries no allowance and is not limited by it.

- **`trusted_projects`: dev/test projects in trusted mode (tenant only).**
  Optional: a list of `{node, project, reason, until?}` (`reason` required
  and non-empty; `until` an RFC 3339 timestamp; no other key; a node and
  project listed twice refuses the file). An entry whose `until` has passed
  is ignored from that moment, judged per call. An entry matches on node and
  project name, whichever root the project lies under. A node name the inventory
  does not have is logged at `warn` at each load and reload, not refused.
  A grant's call on a listed
  project (every project of the call listed) carries `trusted: true` in its
  allowance; no grant field and no tool sets it. The helper's compose check
  then admits a host path of the project's own directory tree that only its
  place there kept out (rule `trusted`): a mount of the project directory
  itself when it holds no `secrets/` (every other path strictly inside the
  directory that is not a `secrets/` is already the project's own). Every floor and secret
  check, every rule 8 finding, every path outside the project the
  allowance does not list and every item that names no path is judged as
  without it ([`operation-safety-architecture.md`](operation-safety-architecture.md)
  §8.5, *Trusted mode*). The compose standards are unaffected. It shows in
  `homelab_grant_show` (`trusted_projects`) and in a tenant's content
  refusal (`data.allowance.trusted`, `trusted mode: on`). An operator
  (admin) call is not affected.

- **`approval`: how an operator's call is approved** (§Conventions,
  *Approval*). Optional; every key has a default, and every level refuses an
  unknown key:

  ```yaml
  approval:
    gate:
      default: auto              # auto | elicitation | approve_tool | link; `none` refused
      honours_flag: [claude-code]
      clients: {}                # OAuth client_id -> elicitation | approve_tool | link | none
      static_token:              # unset, or elicitation | approve_tool | link | none
      pending_ttl: 5m            # <n>s | <n>m | <n>h, 30s to 1h
      link_ttl: 10m              # may not be shorter than pending_ttl
      unavailable:               # a call no gate can ask for; a map, a scalar is refused
        dynamic: allow           # allow | refuse: a call a trigger made ask
        always: refuse           # allow | refuse: a call of an `always` tool
      elicitation_max_lines: 3   # lines the elicitation dialog shows; 0: never elicit there
    tools: {}                    # tool -> always | dynamic | never
    triggers:
      new_network: unshared      # unshared | any | never
      new_bind: outside_project  # outside_project | any | never
      elevated: ask              # ask | never; the same two values for every key below
      write_unlisted_path: ask
      write_unlisted_dataset: ask
      exec_privileged: ask
      self_target: ask
      root_itself: ask
      secret_delete: ask
      dataset_props: ask
      rp_change: ask
      other: ask
  ```

  `tools` sets a tool's mode over the compiled-in table: the tools
  marked `*` in the tool index are `always`, the tools a trigger can fire for
  are `dynamic`, every other tool `never`. A key that names no tool, a
  former tool name (§Tool index; the message names the current one) and
  `homelab_approve` refuse the whole file. A mode applies to operators;
  for a grant it is the base of its advertised approval flag (flagged when
  `always`), under its `approval` maps. `triggers` decide what a `dynamic`
  tool asks about; `exec_privileged`, `self_target` (*Self identity*),
  `root_itself` (`homelab_file_attrs` on a policy root itself),
  `write_unlisted_path` (a file tool's change of a path no `fs.allow_paths`
  entry covers: outside every root, or in a root the entries leave out),
  `write_unlisted_dataset` (an admin's `homelab_dataset_create` of a dataset
  no `fs.allow_datasets` entry covers), `secret_delete` (every `homelab_secret_delete`), `dataset_props` (an admin's `homelab_dataset_create` with a property beyond a tenant's), `rp_change` (a project lifecycle call that adds or removes a `net-rp-*` network on a node's traefik, which recreates traefik) and the compose-content triggers `new_network`, `new_bind`,
  `elevated` and `other` (*Content approval*) are the ones in force
  (§Conventions, *Approval*); `self_target` asks on any tool not set to
  `never`, an `always` one included. A reload that changes the section sends
  every open operator `subscriptions/listen` request `notifications/tools/list_changed`; a held call
  keeps the `pending_ttl` it was held with. `gate.unavailable` decides a
  call that needs approval from a client with no usable gate (*No usable
  gate*), `dynamic` for a trigger's call and `always` for a call of an
  `always` tool: `allow` runs it, audited `no_gate_available` and warned in
  the result; `refuse` answers `approval_unavailable`. `unavailable` is
  always the map: a scalar `unavailable: allow` or `unavailable: refuse`
  refuses the whole file, its message naming the map form.
  `gate.default: none` refuses the whole file too: `none` is set per
  identity, under `clients` or `static_token` (*`none`*, §Conventions,
  *Approval*). `gate.elicitation_max_lines` is the most lines the client's
  elicitation dialog shows (the default, 3, is what a current Claude Code's
  dialog showed when last verified; re-check on upgrades): where `auto` chose elicitation
  for a client in `honours_flag`, a summary longer than that, or with a
  line wider than 76 columns, asks through `approve_tool` (*Per-call
  choice*); `0` sends every such ask there. Change it only when the
  client's dialog changes.

- **`file_rules`: files that must have a given owner, group or mode.**
  Optional; a list, each rule one of these keys, and every level refuses an
  unknown key:

  ```yaml
  file_rules:
    - match: "/**/.kbackup.toml"   # absolute path pattern
      nodes: [node-a]                # optional; default every node
      owner: root                  # name or numeric id; each of the three optional
      group: root
      mode: "0644"                 # a quoted string; no setuid or sticky bit
      enforce: true                # false: reported by homelab_drift only
  ```

  `match` and `enforce` are required, and so is at least one of `owner`,
  `group` and `mode` (in the forms given in the File tools section). `match`
  is a path pattern in the block grammar: whole path components, `**` for any
  number of components, and `*` or `?` inside a component (`/**/*.env`);
  matching is case-sensitive. The first rule that names the node (or names
  none) and matches the path decides. With `enforce: true` the file tools apply
  the rule on a write (§File tools, *File rules*: a new file takes the rule's
  owner, group and mode in place of its parent directory's, an existing file is
  corrected to them, an admin's differing explicit value wins with a notice, a
  tenant's is refused `denied` with rule `file_rule`). With `enforce: false`
  a write is unchanged, and only the `file_rules` check of `homelab_drift`
  reports a file that differs. The section is validated whole with the rest of
  the file (an invalid rule, such as a relative pattern, a rule setting none of
  the three attributes, a setuid mode or a missing `enforce`, keeps the
  previous policy in force) and is reloaded with it. The CLI reads the same
  section from its state clone and refuses an invalid one. The rules bind the
  tools and the CLI, not a client that calls the node's helper directly.

- **Per-project overrides.** Resolution walks
  `projects[<project>].ops[<op>]` → `projects[<project>].default` →
  `ops[<op>]` → global `default`, each field independently. `<project>` is the
  compose project the call's `service` RESOLVED to (the
  `com.docker.compose.project` label discovery found, or the project the
  node's helper located for a file or secret tool), never the string the
  caller passed: a substring or another service name of the project is held
  to the same override. The check therefore runs after resolution, before
  the operation. A whole project can be raised at once — which is how
  hlctrl-mcp's own project is set to require a reason on every edit, since a
  compose write plus `compose up` can mount any host path.

- `dataset.destroy` gates `homelab_dataset_destroy`, evaluated before any SSH
  call. It has no project, so only the global `ops` overrides apply. A
  successful destroy with a non-blank `reason` writes a changelog entry,
  whether or not the key requires one, unless the key's `changelog` setting
  is `never` or `on_request`. The preflight tool is ungated.

- `file.attrs` is gated like the other writes: changing a file's owner or mode
  is a mutation, and one that can make a service's config unreadable to the
  container that needs it.

- **Unknown field names are parse errors** — every mapping in the file
  (`default`, each `ops` entry, each `projects` entry, the top level) denies
  unknown fields, so a typo such as `require_resaon` fails the load and the
  previous policy stays in force. Op keys under `ops` and project names are
  map keys, not checked against any list: a misspelled op key loads and never
  matches.

### Description overrides

The server sends `instructions` in its `server/discover` answer (`SERVER_INSTRUCTIONS` in
`crates/hlctrl-mcp/src/main.rs`) and each tool carries a description and
per-parameter descriptions. A deployment can change that text without a
release with a YAML file named by **`HOMELAB_MCP_DESCRIPTIONS_FILE`**
(`crates/hlctrl-mcp/src/descriptions.rs`). Unset, the shipped text is served.
An empty or blank value is the same as unset. A non-blank variable must name
a readable file. Text that is blank after trimming counts as empty.

```yaml
instructions: |              # replaces the shipped instructions
  Full replacement text.
tools:
  homelab_which: "Replacement description."   # a string replaces
  homelab_logs:
    append: "Site note."                      # appended to the shipped text
params:
  homelab_logs:
    node: "Replacement parameter description."
```

- **Entries.** A string replaces the shipped text. A map takes `replace`,
  `append` or both (replace first, then append). Appended text follows the
  shipped text after a blank line in `instructions` and after a space in a
  description. Empty text and a map with neither key are errors.
- **Scope.** The overrides apply to every principal's `tools/list` (operator
  on `/mcp`, grant on `/mcp/grant`) and to `server/discover`. They change text
  only: which tools a principal sees, and the approval flag advertised to it,
  are decided independently. The instructions are the same for every caller.
- **Validation at startup.** Unknown top-level keys and unknown entry keys are
  errors. Every name under `tools` and `params` must be a registered tool, and
  every parameter a top-level property of that tool's input schema; otherwise
  the server refuses to start (`failed to load HOMELAB_MCP_DESCRIPTIONS_FILE`).
  An override therefore cannot go stale silently after a rename. Parameters
  reached through a nested schema type are not addressable.
- **Former tool names.** A key under `tools` or `params` naming a former tool
  (§Tool index, *Former tool names*) is refused at startup with an error naming
  the tool that replaced it; key the override by the current tool and its
  parameter names.
- **Applied once.** The file is read at startup; a change takes effect on
  restart. The effective text is what `server/discover` and `tools/list` return.

### Self identity

Environment variables read once at startup (`crates/hlctrl-mcp/src/main.rs`,
`main()`) that tell the server which compose project hosts it. What a call on
that project gets depends on the caller:

- **Tenant (grant):** every call acting on it is refused with `self_target`
  before the helper is asked, whatever its rules cover.
- **Admin (operator):** the call asks for approval through the client's gate
  (trigger `self_target`, §Conventions, *Approval*), except the lifecycle
  carve-out below, which is refused.
- **Both:** a read inside its `secrets/` is refused (`self_target`), and so is
  a mutating file op whose project cannot be ruled out as the server's own
  (below).

What is guarded:

- `homelab_compose` / `homelab_compose_remove`. `pull` asks an admin. Every
  other operation is a lifecycle verb (`up`, `start`, `stop`, `restart`,
  `rebuild`, `kill`, `rm`, and `down` and `rmi`, which act on the whole
  project). A lifecycle verb that touches the server's own service
  (`HLCTRL_MCP_SELF_SERVICE`) is refused for every caller, as is every
  lifecycle verb on the project while that variable is unset: stopping or
  recreating the server's own container kills the process carrying out the
  call, and the node helper then kills compose half-way when the server's
  channel drops, which can leave the container removed. The message points at
  `hlctrl compose` from a workstation (or a published release). A verb
  touches the services it names and, for `up`, `start` and `rebuild`, every
  service they depend on; with no `services` it touches the whole project. A
  lifecycle verb on other services of the project asks an admin. An admin who
  approves a write to the server's own compose file redeploys it with the CLI
  or by release, since `up` of the server's own service is refused.
- `homelab_docker_exec` into one of its containers, `homelab_docker_copy_in`
  into one of them, and `homelab_compose_run` in one of its services: the
  command runs with the server's credentials and secrets, and a file written
  into the container is one the server reads with them. For an admin this is
  one approval with the `exec_privileged` reason when that fires too.
- `homelab_secret_generate`, `homelab_secret_set`, `homelab_secret_delete`,
  `homelab_secret_wire` and `homelab_secret_copy` (either side) on it.
- The file tools, on the path they resolved, whether addressed by `service`
  or by `root` + `node`: every mutating op (`homelab_file_edit`,
  `homelab_file_write` of a file or a directory, `homelab_file_attrs`,
  `homelab_file_remove` of either kind, `homelab_file_rename` on either side)
  anywhere in the project; `homelab_file_read` (a read or a listing) only
  inside its `secrets/`, refused for both roles. A mutating op on a
  `root` + `node` path on the server's own node, for which the node could not
  say which project encloses the path (`compose.discover` answered
  `unavailable`), is refused for both roles, because the path cannot be ruled
  out as the server's own and an approval could not say what it approves: the
  error is the helper's `unavailable` (`error: "helper"`, `kind:
  "unavailable"`), its message names the path and the cause, and the call can
  be retried once the node can discover its projects. A mutating op on such a
  path in a directory that several projects claim equally, one of them the
  server's own, is refused with `self_target` for both roles, since which
  project encloses the path is not known. A read is not refused for either.
  `homelab_secret_list` (names only) is not guarded.

**The server's own networks (`self_network`, both roles).** On the
server's own node (`HLCTRL_MCP_SELF_NODE`), `homelab_compose` `up` and
`rebuild` and `homelab_compose_remove` `down` and `rmi` are refused for
every caller, unasked, when they would remove or recreate a docker network the
server's own container is attached to: the server reaches its node through it,
and would lose the connection mid-run. The server's networks are those of the
containers of `HLCTRL_MCP_SELF_PROJECT` (of `HLCTRL_MCP_SELF_SERVICE` when
set), read with `docker.container_detail`; the target project's are its
rendered top-level networks beside the live ones (helper op
`compose.networks`, asked as the admin). `down` and `rmi` are refused when
the project declares one of them non-external (`rm` removes stopped containers
and no network, and is not checked); `up` and `rebuild` when
the project created it (its `com.docker.compose.project` label) and its
rendered definition differs from the live network in what the render sets:
`driver` (default `bridge`), `internal`, `attachable`, `enable_ipv6`,
`driver_opts` (each rendered option), `ipam.driver`, `ipam.config` (the
pools, their subnet, gateway and range) or `labels`. This approximates
compose's own `config-hash` comparison: an option or label the render drops,
or a field it leaves to the daemon's default, is not seen. A project that
does not render is not refused (compose cannot run it either). Error
`self_network`, with `data` `{node, project, op, reason, networks}`;
`reason` is `removes`, `recreates`, or `unknown` when the server's networks
or the project's could not be read (a helper without
`compose.networks`, no running container of the server's own project), which
is refused too. The message says to do it over ssh or with `hlctrl compose`
from a workstation, and to update the `hlctrl` key's `from=` pins before the
server's address on the network moves. Without the self variables the guard
does not apply. The CLI has no such guard: it does not run inside the server.

An admin's approval follows the tool's mode: a tool set to `never` in
`approval.tools` runs unasked, and `approval.triggers.self_target: never`
lets every guarded admin call run unasked (the carve-out and the two-role
refusals stay). Made outside an MCP tool call (nobody to ask) the call is `approval_unavailable`
(`no_call`), never run; for a client with no usable gate,
`approval.gate.unavailable.dynamic` decides (`.always` for an `always` tool) (§Conventions, *Approval*). The `hlctrl` CLI is not guarded: it is not
the server.

The variables:

- **`HLCTRL_MCP_SELF_PROJECT`** — the compose project name (the
  `com.docker.compose.project` label) this server runs in, e.g. `mcp-hl-ctrl`.
- **`HLCTRL_MCP_SELF_NODE`** — the inventory name of the node it runs on.
- **`HLCTRL_MCP_SELF_SERVICE`** (optional) — the compose service of that
  project the server runs as, e.g. `mcp`. Set, an admin may (with approval)
  run lifecycle verbs on the project's other services; unset, every lifecycle
  verb on the project is refused, and `pull` still asks.

Set project and node both or neither; setting one alone, or the service
without them, aborts startup. Surrounding whitespace is trimmed and a blank
value counts as unset. With neither set the guard is off for every guarded
tool (the tools above reach the server's own project like any other) and
startup logs a warning naming both; startup is not refused. The match is on
both project and node: the same project name on another node is not this
server.

### Secret backend

Environment variables read once at startup
(`crates/hlctrl-mcp/src/main.rs`, `main()`) that configure how
`homelab_secret_set` and `homelab_secret_check` resolve `op://` references, and the startup fetch below:

- **`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`** (or `_FILE`) — the 1Password
  service-account token the server passes to the `op` CLI subprocess. Unset
  means `homelab_secret_set` and `homelab_secret_check` report
  `secret_backend_unavailable` on every call; every other tool works normally.
- **`HOMELAB_MCP_OP_TIMEOUT_SECS`** (default `15`) — wall-clock bound on one
  `op read` subprocess; a slower response is `secret_backend_timeout`. A
  value that is not a positive whole number of seconds (including `0`) is
  ignored and the default applies; it does not stop startup.

The `op` subprocess runs with a cleared environment: `PATH`, `HOME` (writable;
`op` creates `$HOME/.config/op`), the token, and — when the server has them —
the network settings `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (each also in
lower case), `SSL_CERT_FILE` and `SSL_CERT_DIR`. Nothing else the server holds
reaches it.

### Startup secrets from 1Password

A secret the server needs at startup can be fetched from 1Password once,
before anything reads it, instead of being mounted as a file. Give
`<VAR>_OP_REF=op://vault/item/field` in place of `<VAR>` or `<VAR>_FILE`; the
service-account token above is then the only credential the deployment mounts.
The server-side surface is startup configuration only: there is no MCP tool or
`hlctrl` command for it (the CLI reads its own environment).

| variable | replaces |
| --- | --- |
| `HL_STATE_TOKEN_OP_REF` | `HL_STATE_TOKEN` / `_FILE` |
| `HL_STATE_WEBHOOK_SECRET_OP_REF` | `HL_STATE_WEBHOOK_SECRET` / `_FILE` |
| `HL_PROPOSALS_MATRIX_WEBHOOK_URL_OP_REF` | `HL_PROPOSALS_MATRIX_WEBHOOK_URL` / `_FILE` (the hookshot webhook URL, which is itself the secret) |
| `HL_PROPOSALS_CALLBACK_SECRET_OP_REF` | `HL_PROPOSALS_CALLBACK_SECRET` / `_FILE` (the HMAC key of proposal callbacks) |
| `HL_PROPOSALS_PROXY_SECRET_OP_REF` | `HL_PROPOSALS_PROXY_SECRET` / `_FILE` (the value the reverse proxy injects in front of the proposals dashboard) |
| `SSH_IDENTITY_OP_REF` | `SSH_IDENTITY_FILE` |

- **One source per secret.** A reference together with the plain variable, its
  `_FILE` form or (for the key) `SSH_IDENTITY_FILE` is a startup error. A blank
  variable counts as unset. The fetched value is trimmed, as the `_FILE` form is.
- **Startup errors.** A reference that is not `op://vault/item/field` (the
  error names the variable, not the text); a reference with no service-account
  token; a value that resolves empty; a fetch that fails. A fetch is tried up
  to three times (waits of 1 s and 2 s) when it times out or `op` fails for a
  reason the CLI does not classify; a missing or rejected token is not
  retried. There is no cache and no fallback to another source, so a restart
  while 1Password is unreachable does not come up.
- **`SSH_IDENTITY_OP_REF`** writes the key to
  `$HOMELAB_MCP_SECRET_DIR/hlctrl-mcp-secrets/ssh-identity` (directory 0700,
  file 0600) and uses that path as `SSH_IDENTITY_FILE`. A key left there by
  an earlier run of the same uid is replaced. The `hlctrl-mcp-secrets`
  directory must belong to the server's uid with mode 0700 (and not be a
  symlink); one owned by another uid (an earlier run as root, a changed `PUID`,
  another user of a shared `/dev/shm`) stops startup, and the fix is to remove
  that directory. `HOMELAB_MCP_SECRET_DIR` defaults to `/dev/shm`; the
  directory must be tmpfs or ramfs, otherwise startup stops. A trailing newline
  is added when the stored field has none, since OpenSSH rejects a key without one.
- No fetched value is placed in the server's environment, and no error carries
  a value, a reference or `op`'s stderr.

### Infrastructure issues

Environment variables that enable the infra-issue tools, read once at server
startup (`crates/hlctrl-mcp/src/main.rs`, `main()`) and by each `hlctrl
infra-issue-file` / `infra-issue-search` run, both through
`InfraIssues::from_env` (`crates/hlctrl-core/src/infra_issue.rs`), so the
same variables, the same `_FILE` rule and the same validation apply to both:

- **`HOMELAB_MCP_GITEA_URL`** — the Gitea instance's base URL
  (`https://gitea.example.org`): `http` or `https`, a host, no credentials,
  query or fragment; a trailing `/` is dropped. Back-links must be pages of
  this URL.
- **`HOMELAB_MCP_GITEA_TOKEN`** (or `_FILE`) — the API token, sent as
  `Authorization: token <token>`. Its account needs to read the
  repositories back-links name and to write issues and labels in the
  infra-issue repository. Every request goes to the issues and labels API, so
  the token's account needs write access to issues and labels there (a Gitea
  token with the `write:issue` scope; unverified against a live instance, the
  tests use an in-process fake).
- **`HOMELAB_MCP_INFRA_ISSUE_REPO`** — `owner/name` of the repository issues
  are filed in.

All three set: the tools are listed. None set: they are listed to no one,
and startup says so at `info`. Some but not all: the same, and startup logs
a warning naming what is missing. The CLI commands answer
`infra_issues_unavailable` in both cases, naming the unset variables in the
message (`... ; not set: A, B`) and in a `missing` array, and fail with the validation error
(not that code) when a value is invalid. A value that is set but invalid (a URL
outside the form above, a repository part outside 1-100 of `[A-Za-z0-9_.-]`
or starting with `.` or `-`, a token that is not a valid HTTP header value)
aborts startup. Surrounding whitespace is trimmed and a blank value counts
as unset. The client follows no redirect, so the token is sent to the
configured host only; a request times out after 20 s (5 s to connect).

- **`HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS`** (optional) — further
  repositories, `owner/name` separated by commas or whitespace, that an
  issue's `backlink` may name besides the infra-issue repository. Unset or
  blank: none. An entry that is not a repository aborts startup.

### Proposals

The `proposals` section of `server.yaml` (`crates/hlctrl-mcp/src/policy.rs`,
`ProposalsSection`) turns on the proposal tools (§Proposals), which also need
`HOMELAB_MCP_STATE_DIR`. Absent, proposals are off and their tools are not
listed; `proposals: {}` turns them on with every default. Every key is
optional, no other key is accepted, and every value is checked when the file
is read (a bad one refuses the whole file: at startup the server stops, at a
reload the previous policy stays in force). The section is the owner's
(admin's) to write, by hand in the state repo; no tool writes it and no grant
can change it.

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | `false` keeps the section and turns proposals off. |
| `dashboard_bind` | none | `ip:port` of the owner's dashboard (§The proposals dashboard). Read once at start. With it set, the server does not start without `HL_PROPOSALS_PROXY_SECRET`. |
| `public_base_url` | none | The `http` or `https` origin the owner reaches the dashboard at: links, the `Host` check and the forms' `Origin` check. No credentials, query or fragment. A dashboard behind TLS must set it: without it the forms expect `Origin: http://<Host>`. |
| `dashboard_users` | empty | `Remote-User` names admitted, matched exactly (1-128 characters, no control character or surrounding whitespace). Empty admits every user the proxy vouches for. |
| `pending_ttl` | `7d` | How long a proposal waits for the owner before it expires. |
| `deny_cooloff` | `24h` | How long after a denial the same op for the same source and `dedupe_key` is refused (§`homelab_propose`). |
| `flap_window` | `15m` | How long after a resolution a repeat of the same steps reopens the proposal (§`homelab_propose`). |
| `rate_cap` | `20` | Most proposals one grant may create per hour, 1 to 1000. |
| `callback_allowlist` | empty | `http` or `https` URL prefixes (no credentials, query or fragment) an outcome callback may be posted to (§Notifying and calling back). |
| `callbacks` | empty | Proposal `source` to the callback URL for that source; each must lie under an allowlist prefix. A grant carries none. |

The three durations are `<n>s`, `<n>m`, `<n>h` or `<n>d`, from 30 seconds to
90 days. The secrets are environment variables (`_FILE` and `_OP_REF` forms
accepted, §Startup secrets from 1Password): `HL_PROPOSALS_PROXY_SECRET` (the
dashboard; at least 32 bytes), `HL_PROPOSALS_CALLBACK_SECRET` (callback
signing key; at least 32 bytes) and `HL_PROPOSALS_MATRIX_WEBHOOK_URL`
(Matrix notices); each channel is off until its secret is set. The runbook,
with the reverse-proxy setup, is `docs/setup.md` Stage 5.4.

The proposal index (§The proposal index) needs no key: it is on whenever the
server starts with a state clone, and `homelab_proposal_search` asks the wiki
of §Changelog search wiki when it is configured.

### Changelog search wiki

`homelab_changelog_search` and `hlctrl changelog search` ask a private
mcp-md-wiki instance that indexes the state repo's `changes/` directory;
`homelab_proposal_search` asks the same instance about `proposals/` (§The
proposal index), so the instance indexes both. The
wiki is optional: without it the server starts normally and every other tool
works. Two environment variables, read once at server startup
(`crates/hlctrl-mcp/src/main.rs`, `main()`) and by each `hlctrl changelog
search` run, both through `WikiSearch::from_env`
(`crates/hlctrl-core/src/changelog/search.rs`), so the same variables, the
same `_FILE` rule and the same validation apply to both:

- **`HOMELAB_MCP_WIKI_URL`** — the wiki's base URL (`https://wiki.example.org`):
  `http` or `https`, a host, no credentials, query or fragment; a trailing `/`
  is dropped. The server posts to `<url>/mcp`.
- **`HOMELAB_MCP_WIKI_TOKEN`** (or `_FILE`) — the bearer token, sent as
  `Authorization: Bearer <token>`. Setting both forms, or a file that cannot be
  read, is an error.

Both set: the wiki is on. Either unset or blank: it is off, and a call is
answered by the keyword fallback (`degraded.reason` `not_configured`, its
message naming both variables); the tool is still listed; with exactly one
of them set, startup logs a warning naming what is missing. A value that is set but invalid (a URL outside the form above,
a token that is not a valid HTTP header value) aborts startup, and is an error
of the CLI command; the message names the rule, never the value. Surrounding
whitespace is trimmed. The client follows no redirect, so the token is sent
to the configured host only; a request times out after 20 s (5 s to
connect); a response is read up to a fixed size and a larger one is refused.
Neither the URL nor the token appears in an error. Both callers use the same
configuration: it is the controller's, not a grant's, and a grant that lists
`changelog.search` searches through it.

What the wiki instance must provide (it is deployed and configured outside
this project; this is the contract the client relies on):

- **Stateless MCP over HTTP at `/mcp`**, answering a `tools/call` of its
  `search` tool without a session, as plain JSON or a single server-sent
  event. The client sends `Content-Type: application/json` and `Accept:
  application/json, text/event-stream`, and asks for passage-level
  results (`granularity: chunk`) under the path prefix `changes/`.
- **Bearer authentication** with the token above.
- **The state repo's `changes/` directory indexed**, as the wiki sees it: a
  hit's `file_path` names a file of that directory.
- **A root `.schema.yaml` in the indexed repository** declaring `date` (type
  date), `nodes` and `tags` (lists) with `indexed: true`. This is required only
  for the `node`, `tag` and `since` filters, which the wiki can answer only
  for indexed fields; without it such a search is `wiki` with kind
  `bad_query`. A search with no filter works without the schema.
- **Date-string range bounds on `date`.** `since` is sent as a range on the
  indexed `date` field whose bound is the date string itself,
  `{"date": {"gte": "YYYY-MM-DD"}}`. The wiki must accept a date string as a
  range bound, which needs mcp-md-wiki 0.3.0 or newer (it gives an indexed
  `date` field a datetime index); an older wiki takes only numeric bounds,
  answers a `since` search `wiki` kind `bad_query`, and the search does not
  fall back for it.
- **Freshness.** The wiki holds its own copy of the repo; an entry is
  searchable after the wiki's webhook (a push to the state repo) has made it
  pull and re-index. A hit for a file the controller's clone does not hold is
  dropped (§`homelab_changelog_search`), so a search never returns an entry the
  controller cannot show.

When the wiki cannot embed a query (its embedding service is down), fails, or
does not answer, the controller answers the search itself from its clone of
`changes/`, marked `degraded` (§`homelab_changelog_search`, *Keyword
fallback*). That path reads only the clone, so it works while the wiki or the
host running its embedder is down, and it is the whole answer when no wiki
is configured.

### Loki

**Loki is optional.** `docker.logs` through the node helper is the log path
that always exists. Without Loki the server starts normally (one `info` line,
"Loki not configured"), `homelab_logs` and `hlctrl logs` read `docker.logs`
for every request that needs nothing of Loki (a container read with no
Loki-only value, on `source=auto` or `source=docker`), and only a request
that needs Loki (host logs or `unit`, `until`, `grep`, `level`, `stream`, a
day-unit `since`, or `source=loki`) is `loki_unavailable`, its message
naming `loki.url` in `server.yaml`. No other tool reads Loki, and Loki being
down or unreachable never stops the server or affects a docker read; a call
that needs Loki then gets `unreachable` (`node` is `loki`).

Loki's URL is a setting of `server.yaml` in the state repo, beside the
policy (§Per-operation policy); it holds nothing secret:

```yaml
loki:
  url: http://loki:3100
```

- **`loki.url`** (required in the section) — Loki's base URL: `http` or
  `https`, a host, no credentials (the token is the environment's), no query
  or fragment; a trailing `/` is dropped. Any other key under `loki` is
  refused. An invalid section is an invalid `server.yaml`: refused at startup
  (the server stops) and at a reload (the policy and the Loki client in force
  stay), exactly as any other invalid content of the file. No `loki`
  section: Loki is not configured. A refusal never repeats the URL's text.
  The CLI reads only the `loki` key of `server.yaml` (`LokiSection::load`)
  and the server validates the whole file; both apply the same `loki` rules.
- **Reload.** The server rebuilds its Loki client from the `loki` section of
  every `server.yaml` it puts in force (startup, the last-good copy, and each
  applied push that changes the file), with no restart: adding the
  section enables Loki, changing `url` moves it, removing the section
  disables it (each logged at `info`, naming the `host:port` only). A call
  uses the client in force when it started for its whole run. The new
  client is built before anything is swapped; a file whose client cannot be
  built is refused as an invalid one (`server_config` fails with code
  `loki`, the digest is not recorded, so the next push tries it again). A
  reload that fails keeps both the policy and the client in force. A client
  that cannot be built for the file loaded at startup does not stop the
  server: it is logged at `error`, Loki stays disabled (a call that needs it
  is `loki_unavailable`; docker log reads and every other tool work) and the
  policy stays as loaded, until a reload of a changed file builds one or the
  server restarts. Reloads run one at a time under one lock, each storing the
  policy and then the client, one store after the other: a `homelab_logs`
  call racing a reload sees the old pair or the new section, with at most one
  call straddling the two stores. A call reading either never waits on a
  reload.
- **Reached directly.** The controller queries Loki's `query_range` API over
  HTTP itself, read-only and not through a node helper or a proxy: the URL is
  typically an internal-network one such as `http://loki:3100`, so Loki must
  be reachable from wherever `hlctrl-mcp` (or `hlctrl`) runs. A proxy in
  front of Loki works too when its base URL is the one given (a path is
  kept). Container and host-journal lines are expected under the labels
  Alloy ships (`job`, `node`, `container`, `unit`, ...;
  `crates/hlctrl-core/src/loki.rs`, module doc).
- **CLI.** `hlctrl logs` reads the `loki` key of `server.yaml` in its own
  state clone (`LokiSection::load`, `crates/hlctrl-core/src/loki.rs`) and
  ignores every other key: the server is the validator of the rest of the
  file, and a CLI from another revision still reads the key it needs. It
  needs no running server. No state clone, no `server.yaml`, or no `loki`
  section leaves Loki disabled. On `--source auto` any problem loading the
  setting (a file that cannot be read or is not YAML, an anchor, alias, `<<`
  merge key or repeated key anywhere in it, an invalid `loki` section, an unusable token)
  prints a warning on stderr naming the cause and disables Loki: a request
  `docker.logs` serves still runs, and one that needs Loki is
  `loki_unavailable`. On `--source loki` the same problem is an error naming
  the cause. `--source docker` reads no Loki configuration.

The rest of the Loki configuration is environment variables, read once at
server startup (`crates/hlctrl-mcp/src/main.rs`, `main()`) and by each
`hlctrl logs` run:

| variable | default | meaning |
| --- | --- | --- |
| `LOKI_TOKEN` (or `LOKI_TOKEN_FILE`) | none | Optional bearer token, sent as `Authorization: Bearer <token>`. Setting both forms, or a file that cannot be read, stops startup. A token without `loki.url` enables nothing. The server reads it once at startup and keeps it in memory: a change to the token or its file takes a restart. |
| `LOKI_TIMEOUT_SECS` | `20` | Whole-request timeout of one query, in seconds (at least 1); 5 s to connect at most. A timeout is `unreachable`. |
| `LOKI_MAX_RANGE_HOURS` | `168` | Widest `since`..`until` window a query may span, in hours (at least 1); a wider one is `invalid_input`. |

`LOKI_URL` is not a setting: when it is set, the server logs a warning at
startup and `hlctrl logs` prints one, both naming `loki.url` in
`server.yaml`, and the variable is ignored.

`LOG_TAIL_MAX` (default 500) caps the Loki limit as it caps `tail` on
`docker.logs`; the Loki limit is also held to 4999, so the request (one line
more, to detect truncation) stays within Loki's default
`max_entries_limit_per_query` of 5000. The client follows no redirect, and
neither the URL nor the token appears in an error. A value that is set but
invalid (non-numeric or zero for the two numbers) stops startup.

### The state repo

The server holds one clone (DESIGN.md §11), of the **state repo**
`homelab-state`. Its root holds the configuration the human admin writes by
hand and the server never changes — `inventory/nodes.yaml`, `server.yaml` and
`nodes/<host>/policy.yaml` — and the three directories the tools write:
`changes/` (the changelog), `baseline/` (the history of every compose
project's baseline record, `baseline/<node>/<project>.json`, §`homelab_compose_baseline_set`
*History*) and `proposals/` (the proposal index, `proposals/<id>.md`, §The
proposal index). The clone is read-write: the server pushes the changelog, the
baseline history and the proposal index to it, and every commit it makes goes
through the write guard (`GitRepo::land_tool_commit`), which refuses, as
`write_refused`, a change to any path outside `changes/`, `baseline/` and
`proposals/`. Environment variables read once at
startup (`crates/hlctrl-mcp/src/main.rs`, `main()`):

| variable | default | meaning |
| --- | --- | --- |
| `HL_STATE_REPO` | `$XDG_DATA_HOME/hlctrl/homelab-state`, else `~/.local/share/hlctrl/homelab-state` | Path of the clone. |
| `HL_STATE_URL` | none | Remote of the state repo, cloned at startup when the clone is missing (the path does not exist or is an empty directory). Unset or blank: no clone, the server starts without the inventory, the node policies and the changelog, serves the last-good `server.yaml` (or the defaults), applies nothing, and `/healthz` reports the missing clone. A failed clone stops the server. |
| `HL_STATE_TOKEN` (or `_FILE`) | none | Gitea access token for the state repo, **with write access to it**: the HTTP credential of every git command the server runs on the clone (the bootstrap clone, the pulls, the pushes of `changes/`, `baseline/` and `proposals/` commits), passed through git's environment, never in argv, `.git/config` or the remote URL. Unset: git uses what the remote URL and the container provide. |
| `HL_CHANGELOG_BRANCH` | `master` | The repo's one branch: the clone checks it out, the webhook acts on pushes to it, and the tools' commits land on it. An empty value means the default `master`. |
| `HL_STATE_WEBHOOK_SECRET` (or `_FILE`) | none | HMAC secret of the repo's Gitea push webhook (`POST /webhook/gitea`). Unset: the route answers 503. |
| `HL_STATE_WEBHOOK_REPO` | derived from `HL_STATE_URL` | `owner/name` of the repo as Gitea reports it in the payload's `repository.full_name`; when unset, the last two path segments of `HL_STATE_URL` without `.git`. A secret set with no name to match is a startup error. |

These variables are retired: setting one (even to an empty value) stops the
server and `hlctrl`, the error naming its replacement:
`HL_CONFIG_REPO`, `HL_CONFIG_URL`, `HL_CONFIG_SYNC`, `HL_CONFIG_BRANCH`,
`HL_CONFIG_TOKEN`, `HL_CONFIG_WEBHOOK_SECRET`, `HL_CONFIG_WEBHOOK_REPO`
(each also with the `_FILE` and `_OP_REF` suffixes it had) and
`HL_STATE_WEBHOOK_BRANCH`. The replacements are `HL_STATE_REPO`,
`HL_STATE_URL`, `HL_STATE_SYNC`, `HL_CHANGELOG_BRANCH`, `HL_STATE_TOKEN`,
`HL_STATE_WEBHOOK_SECRET` and `HL_STATE_WEBHOOK_REPO`. (`HL_STATE_SYNC` is read
by the `hlctrl` CLI only; the server ignores it.)

**Webhook.** One route, `POST /webhook/gitea`, serves the one repository. The
payload's `repository.full_name` names the repository (compared
ASCII-case-insensitively); the `X-Gitea-Signature` must verify under the
secret. Answers: `401` for a missing, non-hex or bad signature, or a correctly
signed delivery with no (or an empty) `X-Gitea-Delivery` header; `413` for a
body over 64 KiB; `403` for a payload naming a
repository that is not configured, or none; `503` when no secret is set; `200`
(ignored) for a non-push event, another branch, an unparseable payload or a
repeated delivery id (deliveries are deduplicated for 5 minutes); `200`
(accepted) for a push to the repository's branch, which is then
handled in the background: the server pulls the clone and diffs it. A push
whose changed paths are all tool-owned (under `changes/`, `baseline/` or `proposals/`: the
server's and the CLI's own commits) is only pulled — no reload, no node
contacted (§Health, `last_state_pull`), so a tool commit never triggers an
apply. Any other push is applied (§Health, `last_apply`).
The delivery id is not covered by the signature (the HMAC is over the body),
so the de-duplication collapses Gitea's redeliveries and is not replay
protection: a signed body sent again under a new id is accepted again. Either
way the server pulls the configured branch from the clone's own `origin`,
whatever commit the payload names, so a resend only repeats a pull and apply
of the current head.

### State directory

- **`HOMELAB_MCP_STATE_DIR`** — a writable, persistent directory for the
  server's own state, read once at startup (`crates/hlctrl-mcp/src/main.rs`,
  `main()`). The server keeps one SQLite database there, `hlctrl-mcp.sqlite3`
  (`crates/hlctrl-mcp/src/store.rs`), with tables for grants, the status
  reports grants make (`grant_reports`), the proposals and their steps, log
  and search index (§Proposals) and the audit log, and beside it the
  last-good copy of `server.yaml`, `server.yaml.last-good` (§Per-operation
  policy). The directory is created mode 0700
  when absent; the schema is created and migrated to the running build's
  version on open (tracked in `PRAGMA user_version`), and a database whose
  schema is newer than the running build, or a directory that cannot be
  opened, aborts startup. Unset or empty means grants, grant
  reports, proposals and the audit log are disabled and startup logs a warning; every
  other tool works normally. The image declares `/var/lib/hlctrl-mcp` as a
  volume for it; the deployment sets the variable and mounts persistent
  storage there.

The grant route (§Routes and principals) reads grants from it, the admin
tools (§Administration tools) manage them, `homelab_report_status` stores
grants' reports in it, and every tool call and sidecar forge request is
recorded in its audit log. Without it the admin tools,
`homelab_report_status` and the proposal tools are not listed, no prompt is listed (§Prompts),
`/mcp/grant` and the sidecar endpoints beneath it are not mounted, and no
call is audited.

The audit log's bounds (§Routes and principals, *Audit log*), each a
positive integer, unset or blank for the default, anything else aborting
startup:

- **`HOMELAB_MCP_AUDIT_RETENTION_DAYS`** — days a row is kept (default 90).
- **`HOMELAB_MCP_AUDIT_MAX_ROWS`** — rows kept at most per principal (each
  grant, and each operator credential), that principal's oldest deleted first
  (default 1000000).
- **`HOMELAB_MCP_AUDIT_MAX_DENIALS_PER_MINUTE`** — refused tool calls of one
  grant stored one by one per minute (default 60); the rest are counted
  into one `audit/suppressed` row.
- **`HOMELAB_MCP_FORGE_LOG_MAX_LINES_PER_MINUTE`** — forge-log lines one
  grant's sidecar may send per minute (default 600); past that,
  `POST /mcp/grant/sandbox-agent/log` answers 429.

### Routes and principals

Two MCP endpoints serve the same tools, each with its own principals, and
neither holds an MCP session
(`crates/hlctrl-mcp/src/main.rs`, `main()`, and
`crates/hlctrl-mcp/src/principal.rs`):

- **`/mcp`** (and every path not otherwise routed) — the operator's. The auth
  layer of §OAuth admits the static token or an OAuth access token. A request
  presenting a grant token (a value starting `hlg_`, as `Authorization:
  Bearer` or `X-Homelab-Token`) is refused with 401 before that layer runs,
  even alongside a valid operator credential and even when no auth is
  configured.
- **`/mcp/grant`** — grant tokens only. Mounted only when
  `HOMELAB_MCP_STATE_DIR` is set, together with the two sidecar endpoints
  beneath it (below); without it each path is served as an operator path like
  any other, so a grant token is refused there. Each of the three is an exact
  path: the MCP route never takes the endpoints beneath it. A
  request must present at least one grant token, as `Authorization: Bearer` or
  `X-Homelab-Token`, and every grant token it presents must be the same one.
  Other credentials on the request (the static token, an OAuth access token, a
  proxy's own header) are ignored there: they neither admit nor refuse. The
  token is looked up by its SHA-256 on every request and must belong to a grant
  that is neither expired nor revoked at that moment; anything else is 401 with
  `WWW-Authenticate: Bearer error="invalid_token"`, and the reason is logged,
  never returned. A state-database failure during the lookup is 500.

Both MCP endpoints share these transport settings (`http_config`,
`limit_body` and `main()` in `crates/hlctrl-mcp/src/main.rs`):

- **`Host` and `Origin`.** With no auth configured, an MCP request's `Host`
  must be a loopback name (`localhost`, `127.0.0.1`, `::1`, any port), or, when
  `HOMELAB_MCP_ALLOWED_HOSTS` is set, one of the hosts it lists instead (it
  replaces the loopback names), and a browser `Origin`, when
  the request carries one, must be `http(s)://` `localhost`, `127.0.0.1` or
  `[::1]` on any port; anything else is 403 before the MCP service runs. With
  auth configured any `Host` is accepted unless `HOMELAB_MCP_ALLOWED_HOSTS`
  lists hosts, and then only those (403 otherwise); `Origin` is not checked.
  `HOMELAB_MCP_ALLOWED_HOSTS` is a comma- or whitespace-separated list of
  `host` or `host:port` entries; blank is unset, and an entry that is not a
  valid host stops startup.
- **Bind address.** `MCP_BIND` (`host:port`) sets it. Unset, the server binds
  `0.0.0.0:8080` when any authentication is configured (the static token or
  OAuth) and `127.0.0.1:8080` when none is. A non-loopback `MCP_BIND` with no
  authentication configured stops startup.
- **Request body.** A body larger than 16 MiB (`MCP_MAX_BODY`: room for a
  1 MiB file write after JSON escaping) is answered 413, whether
  `Content-Length` declares it or it is streamed; the bound applies after
  authentication, so a request without a credential is answered 401 first.

The two sidecar endpoints are where an agent-devbox sidecar looks for them:
`sandbox-agent/liveness` and `sandbox-agent/log` joined onto its controller
URL, which is this server's `/mcp/grant`.

- **`GET /mcp/grant/sandbox-agent/liveness`** — whether the presented grant
  is live; the sidecar polls it and stops injecting forge credentials once
  the answer is `live: false`. The token rule is `/mcp/grant`'s (at least one
  grant token, every one the same, other credentials ignored), but the grant
  is looked up whatever its status, so a revoked or expired grant gets an
  answer rather than a 401 (`crates/hlctrl-mcp/src/liveness.rs`):

  | the token's grant | answer |
  | --- | --- |
  | active | 200 `{"live": true, "expires_at": "<RFC 3339>" \| null}` |
  | revoked | 200 `{"live": false, "expires_at": …, "reason": "revoked"}` |
  | expired | 200 `{"live": false, "expires_at": …, "reason": "expired"}` |
  | no grant token, two different ones, a malformed or unknown one | 401, `WWW-Authenticate: Bearer error="invalid_token"` |
  | state-database failure | 503 (the sidecar keeps its last answer) |

  `expires_at` is `null` for a grant without an expiry. Every answer carries
  `Cache-Control: no-store`. Only `GET` is served (405 otherwise). A poll is
  not audited; it is logged at `debug`.

- **`POST /mcp/grant/sandbox-agent/log`** — a sandbox sidecar's
  forge-request log, admitted exactly as `/mcp/grant` is (same grant-token
  check, same mounting). Body (JSON, at most 64 KiB, else 413):

  ```json
  {"lines": [{"method": "GET", "host": "git.example.org",
              "path": "/api/v1/repos/o/r", "decision": "allow"},
             {"method": "POST", "host": "git.example.org",
              "path": "/api/v1/repos/o/other/issues", "decision": "deny",
              "reason": "repo not in spec"}]}
  ```

  At most 200 lines. `method` is 1-16 uppercase ASCII letters; `host` a host
  name (letters, digits, `.`, `-`) with an optional `:port`; `path` absolute,
  at most 2048 bytes, with no whitespace or control character; `decision`
  `allow` or `deny`; `reason` optional, at most 512 characters, no control
  character, kept only on a `deny`. Unknown fields are refused. The whole
  batch is validated before anything is stored and stored in one
  transaction: 200 `{"accepted": <n>}`; 400 `{"error": "invalid_input",
  "message"}` stores nothing; 429 `{"error": "rate_limited", "message",
  "retry_after"}` with `Retry-After` when the batch would take the grant past
  its lines for the minute (*Audit log* below) stores nothing; 500 (state
  database) stores nothing, so the sidecar may resend. Each line becomes one
  audit row under the presenting grant (*Audit log* below).

Each admitted request carries its **principal**:

| principal | route | `sub` | scopes |
| --- | --- | --- | --- |
| operator, OAuth | `/mcp` | the token's `sub`, if it has one | the token's scopes (`SCOPE_CLAIMS`) |
| operator, static token | `/mcp` | none | none |
| operator, unauthenticated (no auth configured, loopback only: bound to loopback, and a loopback `Host` and browser `Origin` only) | `/mcp` | none | none |
| grant | `/mcp/grant` (and the forge log beneath it) | — | — (the grant's id, label, spec and expiry, if any, instead) |

No tool needs a scope of its own. The administration tools need an operator
signed in with OAuth (§Administration tools); a static-token or
unauthenticated operator names no one and never sees them.

**Grant enforcement.** An operator principal sees and calls every tool except
the administration tools, which need an OAuth sign-in, and the tools only a
grant can call (`homelab_report_status`, `homelab_propose`,
`homelab_proposal_sync`, `homelab_proposal_resolve`). The exception is an
OAuth operator whose client the `server.yaml` `principals` section limits
(§Configuration): an unlisted client sees and calls nothing, and a restricted
client sees the tools its `allow` rules name (and `homelab_usage`, and the
administration tools when its entry sets `admin_tools: true`) and is
limited to the targets they cover, by the same tool-list and `authorize`
checks a grant passes; it is not a tenant in any other respect. A grant's spec is a
whitelist: what no rule names is neither allowed nor discoverable. It is
enforced at the tool list (`tools/list`, `tools/call` in `ServerHandler` for
`HomelabServer`, `crates/hlctrl-mcp/src/main.rs`) and in every tool's own
authorization (`crates/hlctrl-mcp/src/authz.rs`):

- **The tool list.** `tools/list` returns only the tools that are grantable
  and have at least one operation key some allow rule of the grant lists
  (table below; a class lists its members, whether or not the rule's
  target can act on them; deny rules do not change the list), plus `homelab_usage`, which every grant sees and may call
  without a rule listing `usage.read` (§Service usage). `tools/call` of any
  other tool is refused as an unknown tool (JSON-RPC `invalid_params`, "tool
  not found") before anything resolves. The same answer is given to an
  operator calling an administration tool with the static token or
  unauthenticated.

- **By name first.** Before any node is asked, the call is checked against
  the names it gives: a node, a dataset or pool, a service is looked up only
  on the nodes some rule listing the operation names, a mountpoint must lie
  under a path rule (below). A call no rule could cover is refused there,
  and no helper is asked anything.

- **Then the resolved target.** The tool resolves its arguments (discovery,
  the file target resolution with its containment and path-guard checks, the
  dataset's pool and then the dataset itself among those its node lists, the
  node), checks the operation it is about to perform against the target that
  resolution produced, and only then acts. Resolution itself is read-only
  (`docker.ps`, `compose.locate`, `path.resolve`, `zfs.pools`, `zfs.list`).
  `homelab_compose` checks the key of the operation requested
  (`compose.restart` covers no `up`); `homelab_file_rename` checks both
  sides. A write tool's automatic changelog entry is part of that tool's
  authorization and needs no separate `changelog.add` rule.

- **A name acts on everything it denotes.** An action tool (every tool but
  the list tools below) resolves a grant's `service` exactly as an
  operator's, with the same exact-match rules (§Conventions, *Target
  resolution*), and
  then requires **every** match to be in scope for the operation; one match
  outside it refuses the call. The matches are never narrowed to the ones
  the grant covers: a project's name matches all of the project's
  containers, so with a `container` rule on `authelia-whoami`,
  `homelab_logs` of `authelia` (the project) is `forbidden_by_grant`, never
  the logs of `authelia-whoami`; `authelia-whoami` itself is allowed. With
  every match in scope the name resolves as for an operator: to one
  target, or `ambiguous` with the operator's `candidates`, all of them in
  scope. In scope means, per match: `homelab_logs` with a `service` and
  `homelab_inspect` — its container is covered (a read of that container from
  Loki needs the same `logs.read`); `homelab_secret_list`, `homelab_secret_generate`, `homelab_secret_delete` and `homelab_secret_wire` — its project is covered (for the delete and the wire, by a `project` or `root` rule only); `homelab_secret_copy` — the project of each of its two services is covered, each resolved and authorized on its own, and a `node` rule never covers it; `homelab_compose_run` — its project is covered by a `project` or `root` rule (never a `container` or `node` rule); the file tools —
  a rule listing the operation could cover a path in its project (a `node`
  rule, its `project` rule, a `root` rule on its node, or a `path` rule on its
  node not tied to another project; the resolved path then decides), and for
  a root-addressed call (`root` + `node`) a rule listing the operation could
  cover a path in that root (a `node` rule, a `root` rule for that root, or a
  `path` rule on the node not tied to a project; never a `project` rule); `homelab_compose` — below. `homelab_docker_exec` and
  `homelab_docker_copy_in` are the exception: only the container the name
  resolves to, and the candidates of an ambiguity, must be in scope (§`homelab_docker_exec`).

- **Host logs: a node.** `homelab_logs` without a `service` reads a node's
  host journal and is the op `logs.host_read`, which only a `node` rule may
  list; it covers every unit of that node (a rule cannot name one).
  `logs.read` on a container, project, root or node rule never covers a host
  journal, and `logs.host_read` never covers a container's logs. The node is
  authorized by its name before the request is checked against the inventory
  or Loki, so a grant learns nothing of a node outside its rules: any other
  node is `forbidden_by_grant`.

- **Compose: a project or its services.** `homelab_compose`
  (`up`/`start`/`stop`/`restart`/`pull`/`rebuild`/`kill`) may be granted on a `project` or `root` rule or on
  `container` rules. A `project` or `root` rule (or a `node` rule) covering the
  resolved project allows the whole project and any of its `services`.
  Otherwise the call must name `services`, and the containers it would act
  on must each be covered by a `container` rule listing the operation: the
  containers of every named service (by their `com.docker.compose.service`
  label, stopped ones included) and, for `up`, `start` and `rebuild`, which
  bring a service's dependencies up with it, of every service the named ones
  depend on, transitively. Dependencies are read from the project's
  compose file (`depends_on` in list or mapping form, `links`,
  `volumes_from` other than `container:`, and `service:<name>` in
  `network_mode`, `ipc` or `pid`, after YAML merge keys). A call whose
  dependencies cannot be read that way — more than one compose file, a
  top-level `include`, a service using `extends`, a file that does not
  parse — or that names a service with no container, is
  `forbidden_by_grant`. An empty `services` (the whole project) is never
  allowed by `container` rules, whatever they cover. `pull`, `stop` and
  `restart` act on the named services only: with a plain `depends_on`, Compose
  leaves the dependents of the named service running and unrestarted, and
  `restart` with services runs `restart --no-deps`, which restarts no other
  service. Here the name locates the project: in
  scope per match is its project covered, its container covered, or (when
  the name is the project's own) a container of the project covered.
  `homelab_compose_remove` acts on the whole project and needs a `project`, `root` or `node` rule; no `container` rule grants
  them.

- **One refusal.** Every refusal of a grant, by name or after resolution, and
  every failure before authorization that would tell whether something
  exists (not found, unknown node, refused by the node's path guard, and an
  ambiguity among matches not all in scope, which is refused before it is
  resolved), is the same `forbidden_by_grant` (+`op`) with no target
  (§Conventions, *Error model*). An out-of-scope target and a nonexistent one cannot be told
  apart. A call a deny rule refuses is the same refusal: nothing in it
  tells the grant that a deny exists. Once a call is authorized, the action's own errors reach the grant
  as they are. Every action of a grantable tool takes the authorization's
  witness (`authz::Authorized`), which only the authorization makes; a test
  calls every grantable tool but `homelab_usage` as a grant that may not act
  and checks it gets the one refusal and the node's helper is asked nothing.

- **Op classes.** A rule's op may be a class (`@read`, §`homelab_grant_create`,
  *Op classes and deny rules*). The class is expanded at each call: the call's
  op is covered when it is a member of the class now and the rule's target can
  act on it. A member added to the class later is covered by every grant that
  lists the class, and a class never covers an op a grant may not carry.

- **Deny rules.** A call is allowed when some allow rule covers it and no
  deny rule of the grant does; a deny always wins and never makes a call
  allowed. A deny rule applies to the ops it lists (a class by membership),
  or to every op when it lists none. Operators are never held to a grant's
  deny rules; a restricted `principals` client is held to its own. What a
  deny covers, by its target:
  - `node`: every target on that node; the only deny that refuses the
    node-scoped ops listed under the limits below.
  - `project`: the project, its containers and compose services, and paths
    inside its directory.
  - `container`: that container (`homelab_logs` of it, `homelab_inspect`, and
    its row in `homelab_which` and `homelab_status`).
  - `path`: a resolved file path at or beneath it (`homelab_file_read` and
    the file tools), and a path named in `homelab_dataset_for_path` or in a
    `homelab_which` path query, normalized as the call reads it (`//`, `/./`
    and a trailing `/` collapse). A `homelab_file_read` listing of a directory
    above the denied subtree omits the denied entries and counts them in
    `hidden_count`, so it neither names nor sizes what is beneath; the entries
    of a `homelab_dataset_diff` under it are dropped and counted in `hidden`
    the same way. A dataset
    mounted at or beneath it is dropped from `homelab_dataset_list`; every
    other dataset op reaches a dataset by its name, so pair a `path` deny with
    a `dataset` deny to protect the dataset itself.
  - `dataset`: the dataset `prefix` names and its descendants: a refused row
    is dropped from `homelab_dataset_list` and `homelab_snapshot_list`, and
    `homelab_dataset_diff` and the other dataset ops refuse the dataset itself.
    `homelab_dataset_for_path` refuses a path that lies on such a dataset. A
    `homelab_dataset_destroy` or its preflight of a dataset is refused while a
    `dataset` deny names one beneath it, since the destroy reaches every
    descendant. A `homelab_dataset_diff` is also refused while a deny tied to
    a project (a `project` or `root` deny, or a `path` deny with a `project`)
    names the node, since a changed path cannot be tied to a project.
  - `root`: what a `root` allow rule covers for that root.
  A `homelab_dataset_list` of the whole node that a deny narrows is filtered
  by mountpoint under a `path` deny as well as by name under a `dataset`
  deny; on a btrfs node, whose listing cannot be filtered per row, it is
  refused while a `dataset` deny or a `path` deny with no project names the
  node; and a `parent` the deny covers is refused. A call addressed by `root`
  whose project cannot be resolved (in either the root-relative or the
  absolute form) is refused while the grant has a deny tied to a project (as
  above) on that node (it fails closed: the deny cannot be judged). The
  entries a `homelab_file_remove` preflight of a directory names are filtered
  as a listing's are.
  Stated limits of a deny:
  - The ops whose only target is the node (`logs.host_read`, `docker.df`,
    `docker.image_ls`, `node.stats`, `lock.status`, `helper.status`) are refused only by a
    `node` deny, not by a project, container or path deny. The global ops
    (the changelog ops, `issue.infra_search`) are refused by no deny: a deny
    cannot name the global scope, so withhold them by not granting them (list
    the ops of a `@read` rule instead of the class, or put the class on
    narrower rules).
  - The project-level reads (`describe.read`, `service.list`, drift, and the
    project detail of `homelab_which`) are refused only by a `project` deny,
    not by a container or path deny inside the project.
  - A `container` deny does not stop a project-wide compose operation.
  - An operation on a whole subtree is judged on the one target it names: a
    `path` deny does not stop the destroy of a dataset mounted above it, or a
    `homelab_service_remove` of a project that holds the path. Pair the `path`
    deny with a `dataset` deny, or do not grant the destructive op.
  - A `path` deny names a path as a string. Another route to the same bytes (a
    hard link, a second bind mount of the same directory) is not covered.
  - A dataset listing's `child_count` still counts the descendants a deny
    hides.

- **Which rule covers which target.** A rule covers a target when it lists
  the operation and its target covers the resolved one, every name compared
  exactly:

  | rule target | covers |
  | --- | --- |
  | `node` | every target on that node, every dataset on it included, but nothing of its k3s (a `node` **deny** refuses that too); a `node` rule may not list `docker.exec`, `docker.copy_in`, `compose.oneshot`, `compose.job`, `job.read`, `job.remove`, `secret.copy`, `secret.delete`, `secret.wire`, `project.create`, `service.create`, `service.update` or `service.remove` (or a preflight of one; refused when a spec is created or replaced; one a stored grant carries authorizes nothing) |
  | `project` | that project, every one of its containers and compose services, and paths inside its directory (never a path in no project) |
  | `root` | what a `project` rule covers, for every project on that node whose policy root is the named one, as the node's helper reports it (`compose.discover`; for a project with no container, `compose.locate`; for a path, the root the helper resolved the project's directory in), projects created after the grant included, and every path the helper resolves in that root, inside a project or not (a root-addressed file tool call). A project the helper reports in more than one root is in none. Never a dataset or a mountpoint |
  | `container` | that container only: never its project, another container of the project, or a path |
  | `namespace` | that namespace of the node's k3s: its workloads, pods and jobs. An application (a directory of the node's manifests) is covered when **every** namespace it has objects in is, by rules listing the op. Never a compose project of the same name, and never the manifests themselves: give a `path` rule for those (`secrets/` is the secret tools', on this rule) |

  Which rule types each tool's operations may be listed on, and what they
  allow (a `root` rule allows, for each project of its root, what a `project`
  rule allows for that project):

  | tool | `project` rule | `container` rule |
  | --- | --- | --- |
  | `homelab_logs` (`logs.read`), `homelab_inspect`, `homelab_which`, `homelab_status`, `homelab_docker_exec`, `homelab_docker_copy_in` | every container of the project | that container |
  | `homelab_logs` (`logs.host_read`) | never (refused when the grant is created) | never (refused when the grant is created); a `node` rule only |
  | `homelab_compose` | the whole project, or any of its `services` | only calls naming, in `services`, services whose containers (and for `up`/`start`/`rebuild` their dependencies' containers) such rules cover |
  | `homelab_compose_remove` | the whole project | never (refused when the grant is created) |
  | `homelab_check`, `homelab_secret_list` | the project | never |
  | `homelab_describe` (`describe.read`) | the project, its services, and the networks and volumes it declares or uses (named with `project`) | never |
  | `homelab_secret_generate` | the project | never |
  | `homelab_secret_delete` | the project | never |
  | `homelab_secret_wire` | the project's compose file | never |
  | `homelab_secret_copy` | the project, on each side: a call needs the source's and the destination's project covered | never |
  | `homelab_compose_run` | any service of the project | never (refused when the grant is created) |
  | `homelab_job_start`, `homelab_job_status`, `homelab_job_remove` | any service of the project, and every job of it | never (refused when the grant is created) |
  | file tools | paths inside the project's directory | never |
  | `path` | paths at or beneath it on that node (and in its `project`, when set: never a path in no project), compared whole component by whole component: `/srv/jellyfin` covers `/srv/jellyfin/config.xml`, never `/srv/jellyfin2` |  |
  | `dataset` | the dataset `prefix` names on that node and its descendants, compared whole component by whole component: `tank/test/app` covers `tank/test/app` and `tank/test/app/data`, never `tank/test/app2` or `tank/test` |  |
  | `global` | the global target (the changelog, infrastructure issues) only |  |

  The dataset tools (`homelab_dataset_*`, `homelab_snapshot_list`,
  `homelab_snapshot_create`,
  `homelab_snapshot_destroy`)
  resolve to a dataset, so a `dataset` rule scopes every one of them,
  destructive ones included; a `node` rule grants them on every dataset of
  the node, and is the only way to. A create is checked against the name it
  would create, a snapshot op against the snapshot's dataset.

- **A rule must be able to grant something.** A spec is refused when a rule
  lists an operation no tool performs, or one whose tool acts on what the
  rule's target kind never covers (`compose.down`, `compose.rm` or
  `compose.rmi` on a `container`,
  `logs.read` on `global`, `logs.host_read` on anything but a `node`,
  `dataset.destroy` on a `path`): `invalid_input`
  from `homelab_grant_create` / `homelab_grant_update`.

- **A grant's dataset create.** Besides the dataset it would create,
  `homelab_dataset_create` by a grant is checked, by name and before any
  node is asked, on:
  - `mountpoint`: absent, or at or beneath the path of a `path` rule with no
    `project` listing `dataset.create` on that node (or covered by a `node`
    rule), compared whole component by whole component;
  - `props`: only `compression`, `recordsize`, `atime`, `relatime`, `quota`,
    `refquota`, `xattr` and `acltype`. A reservation, a user property, or
    anything else is refused, whatever the rest of the call.

  The same property list limits `homelab_dataset_set` for a grant. An
  operator is limited by neither.

- **Exact names.** A grant's `service` (and `homelab_status`'s `match`) is
  matched exactly: a project label, a service label or a container name, never
  the substring fallback an operator gets (§Conventions, *Target resolution*). A name that
  matches nothing exactly is `forbidden_by_grant`, as for anything outside
  the grant's rules. An exact name also reaches a project defined on disk
  with no container (§Conventions, *Target resolution*), on the nodes the grant has a rule
  for, so a grant can learn that such a project exists by its name; a
  `project` rule covers it, and a `root` rule when the helper locates it in
  that root; a `container` rule never does.

- **List tools filter per item.** Unlike an action tool, a list tool shows
  a grant the part of what it names that the grant may see; it acts on
  nothing. `homelab_which` and `homelab_status` drop
  the containers the grant may not see, `homelab_nodes` the nodes, and
  `homelab_check` the projects; each asks only the nodes the grant has a rule
  for the operation on, and a `node` argument naming any other node is
  `forbidden_by_grant`. `homelab_check` with nothing left is
  `forbidden_by_grant`. `homelab_dataset_list` lists everything to a rule
  covering the node. To a grant whose `dataset.list` rules on the node are
  `dataset` rules it lists only the datasets they cover, with `depth`
  counted from each covered prefix rather than from the pool: the prefix
  is level 0, so the default `1` shows the prefix and its direct children
  (a dataset covered by several prefixes counts from the one nearest the
  pool). They are grouped by
  pool under the pool's name alone:
  `{"node", "backend", "status": "zfs", "pools": [{"name", "datasets",
  "truncated"}]}`, without pool sizes, health, capacity or the guard's
  `masked_by_policy` / `hidden_pools` counts. `recursive` lists every covered
  dataset; a `parent` must be covered by one of the grant's prefixes (any
  other is `forbidden_by_grant`, not named) and `depth` then counts from it.
  The row cap applies after the grant's filter, and `child_count` counts
  datasets under the row, all of which the same prefix covers. A
  btrfs node, or a node or pool no rule could cover, is
  `forbidden_by_grant`.

- **Infrastructure issues.** A grant may label an issue (`node`) only with a
  node one of its rules names (a stored node rule that authorizes nothing,
  such as one listing only `docker.exec`, names none); any other, in the
  inventory or not, is `forbidden_by_grant`.

The `require_reason` policy (§Per-operation policy) applies to every
principal, keyed on the resolved project.

**Approval overrides.** The tool list is built per request from the caller's
principal. For a grant, each tool's `_meta["anthropic/requiresUserInteraction"]`
starts from its mode (`server.yaml` `approval.tools` over the compiled-in
table: flagged when `always`, §Conventions, *Approval*) unless its spec sets
an approval for the tool, in its `approval` map or in the `approval` map of an
allow rule: `required` sets the flag, `not_required` removes it, and `propose`
advertises none (the grant may only propose the op, never call it, so there is
no call to prompt for). A grant can
be given `homelab_compose_remove` with no prompt, or `homelab_logs` with one.
An operator's flags follow its client's gate instead (§Conventions,
*Approval*), never a grant's overrides.
Overrides are validated when the grant is created (§Administration tools,
`homelab_grant_create`).

The flag is one per tool, so it cannot differ by target, project or node
within one tool, and the operations of a tool (`homelab_compose` covers `up`,
`start`, `stop`, `restart`, `pull`, `rebuild` and `kill` alike) share it. A
rule's `approval` map, keyed by an op
key the rule lists (`compose.restart`) or by the name of a tool one of its ops
belongs to (`homelab_compose`), sets the value for the rule's ops. For each op
of the tool that some rule lists (and that takes effect there), the value is,
in order: the rule's entry for the op key, the rule's entry for the tool
name, the grant-level `approval` entry for the tool, the tool's compiled-in
default. The tool is advertised with the flag when any of those values is
`required` (`propose` counts as not flagged): across ops and across rules, the
stricter setting wins. A tool no
rule lists (one served to every grant) takes the grant-level entry, else the
default; with no rule-level entry anywhere, so does every tool. A rule-level
`not_required` therefore removes the flag only when no other rule or op of the
tool resolves to `required`.

The flag is honoured by the client; whether a grant's call is let through
never depends on it. For a grant it is advertised metadata only: the server
never asks a tenant's approval, and confines its calls instead.
A grant's `tools/call` is checked, in order: the tool is one it is served
(else `tool not found`), it does not carry `changelog: false`, it gives the
`reason` the tool declares (`reason_required`), then the tool authorizes the
call against the grant's rules (`forbidden_by_grant`) and refuses this server's
own project (`self_target`); a rule's or the grant's `approval` takes part in
none of these steps.

**Tool-list change notifications.** The server advertises
`capabilities.tools.listChanged: true` (and `prompts`, §Prompts). It holds no
MCP session, so a client learns of a change on one channel: it holds one
`subscriptions/listen` request open and is notified on its stream. The server
accepts only the `toolsListChanged` filter
(`HomelabServer::accepted_subscription_filter`; anything else in the
request's filter is left out of the accepted one). While the request is
open, its sink is recorded (`crates/hlctrl-mcp/src/sessions.rs`) under the
grant for a grant principal on `/mcp/grant`, or among the operator entries for
an operator on `/mcp`, and removed when the request ends, however it ends. A
`tools/list` answer carries `ttlMs: 0` and `cacheScope: private`, so a client
does not cache the list.

An operator's entries are kept apart from the grants' (at most 64, the oldest
dropped), for one kind of change: a reload of `server.yaml` whose
`approval` or `principals` section changed sends every open operator
subscription the notification, since its flags and `homelab_approve`'s
listing follow those sections. Once `homelab_grant_update`
or `homelab_grant_revoke` has written its change, every open
subscription of that grant, and no other, is sent
`notifications/tools/list_changed`. A revocation then forgets the grant's
entries (a `subscriptions/listen` stream of the revoked grant stays open but
is sent nothing more); the token's next request is 401 as for any revoked
grant. An entry that does not take the notification within 2 seconds is
counted `failed` but stays recorded until its request ends, so a client that
is slow once stays subscribed. At most 16 subscriptions are recorded per
grant: recording another drops the oldest. Extending a grant's expiry changes
nothing the grant sees and sends nothing. Every recorded subscription of every
grant is also sent the notification when an applied push changes which
storage capabilities (datasets, snapshots, sanoid, ...) the inventory's
nodes offer, since that changes which dataset, snapshot and sanoid tools
the callers see. For a grant (tenant) the transport is the only thing
the revision decides: it is never asked an approval by a server gate.
The `subscriptions/listen` path is exercised by tests against the MCP
library's own client and over HTTP, and has not been run against a real MCP
client.

**Audit log.** With `HOMELAB_MCP_STATE_DIR` set, every `tools/call`, for
every principal, leaves one row, written by `call_tool` after the tool ran
(or was refused before running), and every line of `POST
/mcp/grant/sandbox-agent/log` leaves one (`crates/hlctrl-mcp/src/audit.rs`).
A liveness poll leaves none. Approval outcomes add rows of their own (op
`approval`, §Conventions, *Approval*); a call the server's up-front gate did
not let through is a `deny` row with reason `not approved: the call did not
run`. A row:

```json
{ "id": 42, "at": "<RFC 3339 UTC, whole seconds>",
  "principal_kind": "operator" | "grant" | "system",
  "principal": "oauth:<sub>" | "oauth" (token without a subject) | "static-token" | "unauthenticated" | "<grant label>" | "system",
  "client_id": "<oauth client id>" | null,
  "approver": "<who approved the call>" | null,
  "grant_id": "grt_…" | null,
  "tool": "homelab_compose" | "sandbox-agent/log" | "config/apply" | "config/reconcile" | "state/pull" | "helper/update",
  "op": "compose.restart" | null,
  "target": { "type": "project", "node": "node1", "project": "jellyfin" } | null,
  "decision": "allow" | "deny",
  "reason": "forbidden_by_grant: out of scope" | "allow (3 filtered)" | "allow, then refused: bind_denied: not_allowed" | "allow, captured for a proposal: not run" | null }
```

- `client_id` is the OAuth client the caller's access token was issued to
  (its `client_id` claim, else `azp`): set on an operator row authenticated
  by an OAuth access token whose claims carry one, `null` otherwise (static
  token, unauthenticated mode, grants, system rows, forge-request rows, and
  any row stored without one). `homelab_audit_list` returns it
  in every row; the `principal` filter does not match it.
- `approver` is who approved a call that ran because someone other than its
  principal said so (a replayed, owner-approved proposal: the `principal`
  is the grant that proposed it, the `approver` the owner who approved it).
  It is `null` on every other row, and on every row written before the column
  existed. `homelab_audit_list` returns it in every row.
- Each tool-call row is also logged at `info` as `audited tool call` with
  `principal`, `client_id` (`-` when none), `tool` and `outcome` (the row's
  `decision`: `allow` or `deny`). System rows, forge-request rows and
  rate-cap summaries are not logged this way.
- `at` is whole seconds. `op` and `target` come from the authorization
  decisions the tool took: the first refused one makes the row a `deny`
  whose `reason` is `forbidden_by_grant:` followed by the real reason (out
  of scope; `denied by deny rule` for a call a deny rule of the grant (or of
  a restricted client's `principals` entry) refused, which the caller never
  sees; no rule lists the op on that node; `not_found: …`,
  `unknown_node: …` and the like for a failure concealed from the grant),
  and whose `target` is what the call resolved to, or what it named when
  nothing resolved; a resolved project, container or path target carries
  `root`, the project's policy root, when it is known: a path's always; a
  project's with no container always (from `compose.locate`); any other
  project's or container's when a grant's `root` rule listing the op on
  that node had it asked of the node (`compose.discover`); otherwise the
  row is an `allow` of the operations decided (comma-separated) on the
  last target decided. A call that acts on two subjects
  (`homelab_file_rename`, `homelab_secret_copy`) decides both and then
  records them together, so its target is `{"type": "pair", "from": …,
  "to": …}`, each side as its own decision recorded it. When asking a node for its project roots fails on
  an action call, a node that cannot be reached keeps its `unreachable`
  or `busy` error, and any other failure refuses the call with the reason
  `forbidden_by_grant:` followed by the error's code and message, and a
  `node` target; a listing (`homelab_which`, `homelab_check`,
  `homelab_status`) instead treats that node's projects as having no
  known root, which no `root` rule covers. A refusal because
  some of a name's matches are out of scope has the reason `out of scope
  (some matches are in scope)` and lists the out-of-scope targets. A
  `homelab_compose` call naming `services` has the project target with
  `services` added and, when `container` rules decided it, `dependencies`
  (the services `up`/`start` brings up with them) and `containers` (every
  container authorized): `{"type": "project", "node", "project",
  "services", "dependencies", "containers"}`. A list call's row
  has the target `{"type": "list", "shown", "filtered", "filtered_kinds"}`
  (the kinds of the items dropped) and, when anything was dropped, the
  reason `allow (<n> filtered)`. A call that decided nothing (one that failed
  before its target resolved) carries the tool's operation keys and no
  target.
  `homelab_grant_create`, `_revoke`, `_extend` and `_update` record the
  grant they changed as `target` (`{"type": "grant", "id", …}`; create's
  includes the label, the spec with its `approval` map, and the expiry;
  update's `before` and `after`, each `{"spec", "spec_hash"}`).
- A call refused before its tool ran (a tool the caller does not see) is a
  `deny` whose `reason` says why, with the tool's operation keys.
- A forge-request row has `tool` `sandbox-agent/log`, no `op`, `target`
  `{"type": "forge_request", "method", "host", "path"}`, and the sidecar's
  `decision` and (for a `deny`) `reason`.
- `decision` records authorization, not the outcome: an allowed call that
  then failed is an `allow`. One failure is named in it: an allowed call whose
  tool then refused the content it would deploy (its answer is `bind_denied`,
  or `denied` rule `standards`; `hlctrl_core::consulted::refusal_reason`) keeps
  its `allow`, op and target, with the reason `allow, then refused: bind_denied:
  <rule>, …` or `allow, then refused: denied: standards:<rule>, …` (each rule
  once, in order; `allow (<n> filtered), then refused: …` for a list that also
  dropped items). This holds for every caller: a tenant is refused for want of
  an allowance as well as by the floor, and an operator (admin) only by the
  floor (`bind_denied`, for example rule `invalid_path`, `io`,
  `secrets_interpolation`, or `capability:host_network` for a `network_mode:
  service:` chain that names no service or loops), whose row then reads the
  same.
- A grant's proposal step captured by `homelab_propose` (§Proposals) has a
  row of its own, under the step's tool, with what it authorized and the
  reason `allow, captured for a proposal: not run` (appended after any other
  reason): it authorized its target and stopped before acting.
- What the server does on its own is recorded under `principal_kind`
  `system` (`principal` `system`, no `grant_id`): `tool` `config/apply` for
  each step of a webhook apply (the pull, the server-config and
  inventory checks that fail or reload, then each node action),
  `config/reconcile` for each step of the startup reconcile (its pull, the
  same checks, then each node it synced or failed on; a node found in sync
  leaves no row, and `delivery` is `startup`), `state/pull` for the pull
  of the clone for a push that changed only tool-owned paths (nothing is
  applied), and `helper/update`
  for each node the startup helper update changed, failed on or could not
  reach (`op` `helper_update`, `target.type` `helper`; a node with nothing to
  update leaves no row, and `delivery` is `startup`). `op` is the step
  (`pull`, `diff`, `inventory`, `server_config`, `policy_sync`,
  `helper_update`); `target` is
  `{"type": "config" | "state" | "helper", "action", "outcome", "node"?, "digest"?, "error"?, "delivery"?,
  "old_head"?, "new_head"?}`. Here `decision` is the outcome: `allow` when
  the step took effect or had nothing to do, `deny` when it did not, with
  the error message as `reason`.

A row that cannot be written does not fail the call it records. It is
logged at `error` (`audit log write failed`, with `failures_total`, the count
of rows lost since startup); alert on that message. Read the log with
`homelab_audit_list`.

The log is bounded (`AuditLimits` in `crates/hlctrl-mcp/src/audit.rs`; each
variable a positive integer, unset or blank for the default, anything else
aborts startup):

- **Retention.** Rows older than `HOMELAB_MCP_AUDIT_RETENTION_DAYS` (default
  90) days, then, for each principal, its rows beyond its newest
  `HOMELAB_MCP_AUDIT_MAX_ROWS` (default 1000000), are deleted every hour and
  by any write whose row ids cross a multiple of 1000. A principal is a grant
  (by its id; its forge-log and `audit/suppressed` rows included), or an
  operator credential (`oauth:<sub>`, `static-token`, `unauthenticated`), or
  the server itself (`system`): the calls of one grant, however many, can only
  push out that grant's own older rows, never another principal's. A failed prune is
  logged at `error` (`audit log prune failed`) and retried by the next.
- **Refusals.** At most `HOMELAB_MCP_AUDIT_MAX_DENIALS_PER_MINUTE` (default
  60) refused tool calls of one grant are stored one by one per minute; the
  rest are counted into one row once the minute is over: `tool`
  `audit/suppressed`, `decision` `deny`, `target` `{"type": "suppressed",
  "minute", "count"}`.
- **Forge log.** A grant's sidecar may send at most
  `HOMELAB_MCP_FORGE_LOG_MAX_LINES_PER_MINUTE` (default 600) lines per
  minute to `POST /mcp/grant/sandbox-agent/log`. A batch that does not fit
  is refused whole with `429`, a `Retry-After` header and `{"error": "rate_limited",
  "message", "retry_after"}` (both the seconds to the next minute), and
  stores nothing.
- **Row size.** A row's `principal`, `tool`, `reason`, `client_id` and `approver` keep at most 1024
  characters (cut with a trailing `…`; the list tool's `principal` and `tool`
  filters are cut the same way before matching), and a `target` over 8 KiB is stored as
  `{"truncated": true, "prefix"}` holding its first 1024 characters, so what
  a refused call named before validation cannot make a row arbitrarily large.

**Operation keys.** Every tool performs one or more `category.action`
operations, the keys of the per-operation policy and of grant specs, and
resolves to one kind of target. A grant spec may name only grantable keys.
The table is `TOOL_OPS` in `crates/hlctrl-mcp/src/ops.rs`; a test fails when a
registered tool has no entry or an entry names no tool.

| tool | operation keys | target | grantable |
| --- | --- | --- | --- |
| `homelab_which` | `service.which` | container | yes |
| `homelab_describe` | `describe.read` (project, service, network, volume), `describe.dataset` (dataset) | project (also node, for a network or volume named without its project, and for a dataset) | yes (`describe.dataset`: **no**, operators) |
| `homelab_status` | `service.status` | container | yes |
| `homelab_nodes` | `node.list` | node | yes |
| `homelab_check` | `compose.check` | project, namespace (k3s) | yes |
| `homelab_logs` | `logs.read` (container logs), `logs.host_read` (host journal) | container (`logs.read`), node (`logs.host_read`) | yes |
| `homelab_inspect` | `container.inspect` | container | yes |
| `homelab_compose` | `compose.up`, `compose.start`, `compose.stop`, `compose.restart`, `compose.pull`, `compose.rebuild`, `compose.kill` | project (also container, when `services` are named) | yes |
| `homelab_compose_remove` | `compose.down`, `compose.rm`, `compose.rmi`, `compose.remove_preflight` | project | yes |
| `homelab_compose_baseline` | `compose.baseline` | project | yes |
| `homelab_compose_baseline_set` | `compose.baseline_set` | project | **no** (operators) |
| `homelab_compose_baseline_add` | `compose.baseline_add` | project | **no** (operators) |
| `homelab_compose_baseline_remove` | `compose.baseline_remove` | project | **no** (operators) |
| `homelab_project_route` | `project.route` | node | **no** (operators) |
| `homelab_project_rename` | `project.rename`, `project.rename_preflight` | project | **no** (operators) |
| `homelab_project_teardown` | `project.teardown`, `project.teardown_preflight` | project | **no** (operators) |
| `homelab_project_create` | `project.create`, `project.create_preflight` | project | yes (never on a `node` rule) |
| `homelab_service_create` | `service.create`, `service.create_preflight` | project | yes (never on a `node` rule) |
| `homelab_service_update` | `service.update`, `service.update_preflight` | project | yes (never on a `node` rule) |
| `homelab_service_remove` | `service.remove`, `service.remove_preflight` | project | yes (never on a `node` rule) |
| `homelab_service_list` | `service.list` | project | yes |
| `homelab_drift` | `drift.read` | project | yes |
| `homelab_compose_standards` | `compose.standards` | project | yes |
| `homelab_file_read` | `file.read`, `file.list` | path | yes |
| `homelab_file_write` | `file.write`, `dir.create` | path | yes |
| `homelab_file_remove` | `file.remove`, `dir.remove`, `dir.remove_tree`, and their preflights (`file.remove_preflight`, `dir.remove_preflight`, `dir.remove_tree_preflight`) | path | yes (`dir.remove_tree` and its preflight: **no**, operators) |
| `homelab_file_edit`, `_attrs`, `_rename` | `file.edit`, `file.attrs`, `file.rename` | path | yes |
| `homelab_secret_list` | `secret.list` | project | yes |
| `homelab_secret_set` | `secret.set` | project | **no** |
| `homelab_secret_check` | `secret.check` | global | **no** (operators) |
| `homelab_secret_generate` | `secret.generate` | project | yes |
| `homelab_secret_copy` | `secret.copy` | project (both the source's and the destination's) | yes (never on a `node` rule) |
| `homelab_secret_delete` | `secret.delete` and its preflight (`secret.delete_preflight`) | project | yes (never on a `node` rule) |
| `homelab_secret_wire` | `secret.wire` | project | yes (never on a `node` rule) |
| `homelab_dataset_list` | `dataset.list` | dataset | yes |
| `homelab_dataset_destroy_preflight` | `dataset.destroy_preflight` | dataset | yes |
| `homelab_dataset_set` | `dataset.set`, `dataset.inherit` | dataset | yes |
| `homelab_dataset_destroy`, `_share`, `_rollback` | `dataset.destroy`, `dataset.share`, `dataset.rollback` | dataset | yes |
| `homelab_sanoid_get` | `sanoid.get` | dataset | yes |
| `homelab_sanoid_set`, `_remove` | `sanoid.set`, `sanoid.remove` | dataset | yes |
| `homelab_dataset_create` | `dataset.create` | dataset, and the mountpoint (`mountpoint` kind, matched by `path` rules) | yes |
| `homelab_snapshot_list` | `snapshot.list` | dataset | yes |
| `homelab_dataset_diff` | `dataset.diff` | dataset | yes |
| `homelab_snapshot_create` | `snapshot.create`, `snapshot.hold` | dataset | yes |
| `homelab_snapshot_destroy` | `snapshot.destroy`, `snapshot.release` | dataset | yes |
| `homelab_dataset_for_path` | `node.dataset_for_path` | node | yes (a `node` rule only) |
| `homelab_docker_usage` | `docker.image_ls`, `docker.df` | node | yes |
| `homelab_docker_image_prune` | `docker.image_prune` | node | yes |
| `homelab_docker_volumes` | `docker.volume_ls` | node | no (operator only) |
| `homelab_docker_volume_remove` | `docker.volume_remove` and its preflight (`docker.volume_remove_preflight`) | node | no (operator only) |
| `homelab_node_stats` | `node.stats` | node | yes |
| `homelab_helper_status` | `helper.status` | node | yes |
| `homelab_helper_update` | `helper.update` | node | yes |
| `homelab_docker_exec` | `docker.exec` | container (also project) | yes |
| `homelab_docker_copy_in` | `docker.copy_in` | container (also project) | yes |
| `homelab_compose_run` | `compose.oneshot` | project | yes |
| `homelab_job_start` | `compose.job` | project | yes |
| `homelab_job_status` | `job.read` | project | yes |
| `homelab_job_remove` | `job.remove` | project | yes |
| `homelab_k3s_diff` | `kube.diff` | namespace | yes |
| `homelab_k3s_apply` | `kube.apply` | namespace | yes |
| `homelab_k3s_scale` | `kube.scale` | namespace | yes |
| `homelab_k3s_remove` | `kube.remove` and its preflight (`kube.remove_preflight`) | namespace | yes |
| `homelab_k3s_exec` | `kube.exec` | namespace | yes |
| `homelab_k3s_copy_in` | `kube.copy_in` | namespace | yes |
| `homelab_k3s_create` | `kube.create` | namespace | yes |
| `homelab_k3s_pull` | `kube.pull` | namespace | yes |
| `homelab_k3s_build` | `kube.build`, and `compose.rebuild` on the project | namespace | yes |
| `homelab_k3s_job_start` | `kube.job` | namespace | yes |
| `homelab_k3s_job_status` | `kube.job_read` | namespace | yes |
| `homelab_k3s_job_remove` | `kube.job_remove` | namespace | yes |
| `homelab_lock_status` | `lock.status` | node | yes |
| `homelab_changelog_list` | `changelog.list`, `changelog.show` | global | yes |
| `homelab_changelog_search` | `changelog.search` | global | yes |
| `homelab_changelog_add` | `changelog.add` | global | yes |
| `homelab_usage` | `usage.read` | global | yes (every grant, listed or not) |
| `homelab_approve` | `approval.approve` | global | **no** (operators) |
| `homelab_infra_issue_file`, `_search` | `issue.infra_file`, `issue.infra_search` | global | yes |
| `homelab_report_status` | `report.status` | global | yes (grant only) |
| `homelab_propose` | `proposal.create` | global | yes (grant only) |
| `homelab_proposal_list` | `proposal.list` | global | yes |
| `homelab_proposal_get` | `proposal.read` | global | yes |
| `homelab_proposal_sync` | `proposal.sync` | global | yes (grant only) |
| `homelab_proposal_resolve` | `proposal.resolve` | global | yes (grant only) |
| `homelab_proposal_search` | `proposal.search` | global | yes |
| `homelab_grant_create`, `_list`, `_show`, `_revoke`, `_extend`, `_update`, `_schema`, `_validate` | `grant.create`, `grant.list`, `grant.show`, `grant.revoke`, `grant.extend`, `grant.update`, `grant.schema`, `grant.validate` | global | **no** (admin) |
| `homelab_audit_list` | `audit.list` | global | **no** (admin) |

The list tools (`homelab_which`, `homelab_status`, `homelab_nodes`,
`homelab_dataset_list`) have the target kind of the items they list. Besides `secret.set` and `secret.check`, every key in the
`grant`, `sandbox`, `audit` and `approval` categories is ungrantable.

### OAuth

OAuth 2.1 resource-server support is the primary bearer mechanism; the static
bearer token (`HOMELAB_MCP_TOKEN`, see the auth model in DESIGN.md) is a second
mechanism, accepted alongside OAuth unless
`HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false`. A request is admitted if **either** a valid OAuth access token
**or** the static token validates. Token validation, JWKS handling, the RFC 9728
metadata and the `WWW-Authenticate` challenges are provided by the
[`oauth-resource-server`](https://crates.io/crates/oauth-resource-server) crate;
this server supplies the configuration below and the static-token path.

`HOMELAB_MCP_OAUTH_*` environment variables, read once at startup. **Every one
also accepts a `_FILE` form** (`HOMELAB_MCP_OAUTH_ISSUER_FILE`, and so on)
naming a file to read the value from; setting both forms of one variable is a
startup error. Values are trimmed. The file must be a regular file of at most
64 KiB (a directory, FIFO, device or larger file is a startup error); the same
rule applies to the `_FILE` form of `HOMELAB_MCP_TOKEN`,
`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`, `HOMELAB_MCP_GITEA_TOKEN` (the
infra-issue Gitea token), `HOMELAB_MCP_WIKI_TOKEN` (the changelog search wiki's
token), `HL_STATE_WEBHOOK_SECRET` and `HL_STATE_TOKEN` (the
repo's Gitea access token; DESIGN.md §11).

| variable | required | meaning |
| --- | --- | --- |
| `HOMELAB_MCP_OAUTH_ISSUER` | yes | Authorization server's issuer identifier. Compared byte-exactly against each token's `iss` claim — copy it from the AS's discovery document including any trailing slash (Authelia's issuer has none). |
| `HOMELAB_MCP_OAUTH_JWKS_URI` | no | Where to fetch the signing keys (JWKS). When unset, discovered from the issuer. |
| `HOMELAB_MCP_OAUTH_AUDIENCE` | yes (or `AUDIENCES`) | The value each token's `aud` claim must contain: whatever the identity provider actually stamps into `aud`. For an Authelia client (e.g. `mcp-hl-ctrl`) that is the resource URL (e.g. `https://hl-ctrl.example.org/mcp`, the same value as `RESOURCE`), set through the client's `audience` list with `requested_audience_mode: implicit`. Providers that put the OAuth client ID in `aud` and ignore RFC 8707 resource indicators (e.g. Authentik, Keycloak) need `AUDIENCE` set to the client ID and a dedicated client per server, so one server's tokens are not valid at another. `aud` may be a string or an array; a match on any element is accepted. |
| `HOMELAB_MCP_OAUTH_RESOURCE` | yes | This resource server's canonical identifier, published verbatim as `resource` in the RFC 9728 metadata and used to derive the metadata URL advertised in `WWW-Authenticate`. |
| `HOMELAB_MCP_OAUTH_REQUIRED_SCOPE` | no | The scope every token must carry; gates every route behind the operator auth layer (all routes except `/healthz`, `/webhook/gitea`, `/mcp/grant`, `/mcp/grant/sandbox-agent/liveness`, `/mcp/grant/sandbox-agent/log` and the RFC 9728 metadata). A valid token missing it is rejected (403, `insufficient_scope`). A required scope is always in force: when neither this nor `REQUIRED_SCOPES` is set the server uses `mcp:read`. Gates the whole endpoint; there is no per-tool scope check. |
| `HOMELAB_MCP_OAUTH_SCOPES_SUPPORTED` | no | Whitespace-separated. Declarative only: advertised in the metadata document's `scopes_supported` and the 401 challenge. Defaults to the required scope. If set without the required scope the server still starts but logs a warning, and clients requesting exactly the advertised scopes get 403 `insufficient_scope`. |
| `HOMELAB_MCP_OAUTH_ENABLED` | no | `true` forces OAuth on, `false` forces it off; unset infers it (below). |
| `HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER` | no | Default `true`. `false` makes `HOMELAB_MCP_TOKEN` ignored: only OAuth access tokens are accepted. |
| `HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS` | no | Whitespace-separated OAuth client IDs whose tokens are admitted (the token's `client_id`, else `azp`); any other client, or none, is refused with 401. Unset: no token-level client check (the `server.yaml` `principals` section is the per-client policy). See below. |

Further settings of the `oauth-resource-server` crate are read under the same
prefix with the crate's defaults: `AUDIENCES` (whitespace-separated
alternative to `AUDIENCE`), `REQUIRED_SCOPES`, `ALGORITHMS`, `LEEWAY_SECS`
(default 60, capped at 300), `SCOPE_CLAIMS`, `PRINCIPAL_CLAIMS`,
`REQUIRE_AT_JWT`, `ALLOW_UNSCOPED_TOKENS`, `ALLOW_INSECURE_HTTP`,
`MAX_TOKEN_AGE_SECS` and `REQUIRED_CLAIMS` (a JSON object of claim names to
required values).

With Authelia, set `HOMELAB_MCP_OAUTH_REQUIRE_AT_JWT=true` (accept only
`at+jwt` access tokens). The Authelia client must set
`access_token_signed_response_alg: RS256` (otherwise its access tokens are
opaque and refused), grant the required scope (`mcp:read` by default) and
`offline_access` (refresh tokens). Authelia delivers scopes in the `scp` claim,
which the crate's default `SCOPE_CLAIMS` reads. Provider detail:
[`mcp-oauth-design.md`](mcp-oauth-design.md).

**Administration tools.** The administration tools (§Administration tools)
are served to every operator signed in with OAuth, whatever its token's
scopes: the owner's own interactive session mints and adjusts grants. The
mutating ones are `always` tools, so each call asks the owner
(§Conventions, *Approval*). The static token and the unauthenticated mode
never reach them.

**`HOMELAB_MCP_OAUTH_ALLOWED_CLIENT_IDS`.** Whitespace-separated OAuth client
IDs whose tokens are admitted. A token's client is its `client_id` claim, else
its `azp`; a token naming no client, or one not listed, is refused with 401
before any tool runs. Unset (the default) means no token-level client check:
every client the identity provider issues a token with the right audience to
is admitted to the server. It is read once at startup. The `principals`
section of `server.yaml` (§Configuration) is the per-client policy: with a
client listed there, an unlisted client is refused per call and each client's
reach is its own entry, reloadable without a restart. The two are
independent; use the variable as the outer, restart-bound filter where the
audience is shared by several clients.

`ISSUER`, `RESOURCE` and `JWKS_URI` must be `https` unless the host is loopback
or `HOMELAB_MCP_OAUTH_ALLOW_INSECURE_HTTP=true`.

- **Enablement is inferred.** OAuth is on when any of `ISSUER`, `JWKS_URI`,
  `AUDIENCE`, `AUDIENCES` or `RESOURCE` is set. `ISSUER`, `RESOURCE` and
  `AUDIENCE` or `AUDIENCES` are required. When on, anything missing or invalid stops
  the server at startup, with every problem reported at once; it never
  silently runs with OAuth off. With none set, OAuth is off and only the static
  token applies. `HOMELAB_MCP_OAUTH_ENABLED=false` forces it off; `=true`
  forces it on.
- **Restart required.** OAuth settings are read once at startup.
- **JWKS loads in the background.** The server starts even if the authorization
  server is unreachable; until the signing keys have loaded, OAuth tokens are
  refused (401). Keys are re-read hourly, and an unknown `kid` triggers at most
  one refetch per minute. Validation is offline against the cached keys.
- **Algorithms.** The default is the asymmetric set (RS256/384/512,
  PS256/384/512, ES256/384, EdDSA), narrowable via `ALGORITHMS`; HMAC and
  `none` are always refused.
- **Static token alongside OAuth.** `HOMELAB_MCP_TOKEN` (or `_FILE`) is still
  accepted, as `Authorization: Bearer <token>` or `X-Homelab-Token: <token>`,
  unless `HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false`.
- **RFC 9728 metadata** is served, outside the auth layer (no credential
  required), at `/.well-known/oauth-protected-resource` and at a second path
  derived from the path of `HOMELAB_MCP_OAUTH_RESOURCE`
  (`/.well-known/oauth-protected-resource/mcp` for a resource ending in
  `/mcp`). It is served only when OAuth is configured; otherwise both paths
  answer 404. `resource` and `authorization_servers` echo
  `HOMELAB_MCP_OAUTH_RESOURCE` and `HOMELAB_MCP_OAUTH_ISSUER`.
- **`WWW-Authenticate`.** With OAuth on, every 401 and 403 from the auth layer
  carries a challenge with `resource_metadata` and `scope` parameters. With
  OAuth off, a 401 carries none. A grant token refused on `/mcp`, and any
  refusal on `/mcp/grant`, carries `Bearer error="invalid_token"` with no
  `resource_metadata`, since no OAuth flow yields a grant token (§Routes and
  principals). Refusal bodies are empty.

### Health

`GET /healthz` is served unauthenticated (see the auth model in DESIGN.md) and always
returns HTTP 200 while the process is serving — it is a liveness probe, not a
readiness gate, so degraded configuration is reported in the body rather than
the status code. Any other method gets axum's 405. Body:

```json
{"status": "ok"|"degraded",
 "version": "X.Y.Z",           // env!("CARGO_PKG_VERSION")
 "sha": "abc1234"|null,        // HLCTRL_MCP_GIT_SHA
 "checks": {"state_repo": "ok"|"missing"|"not_a_git_repo"|"unreadable",
            "secret_backend": "configured"|"absent",
            "server_config": "file"|"last_good"|"defaults"},
 "last_apply": {...}|null,      // last apply of a configuration push, or the startup reconcile
 "last_state_pull": {...}|null} // last pull of a push that changed only tool-owned paths
```

- **`last_state_pull`** has the shape of `last_apply` below, with one `pull`
  action: the most recent pull of a push whose changed paths were all
  tool-owned (`changes/`, `baseline/`, `proposals/`: the server's and the CLI's
  own commits), or `null` before the first. It reloads nothing, contacts no node
  and never changes `status`.

- **`last_apply`** is the outcome of the most recent apply of a push that
  changed any other path (the configuration), or of the
  startup reconcile, whichever ended last, or `null` before the first
  (`crates/hlctrl-mcp/src/propagate.rs`, `ApplyReport`):

  ```json
  {"delivery": "<X-Gitea-Delivery>"|"startup", "at": "<RFC 3339 UTC>",
   "old_head": "<sha>"|null, "new_head": "<sha>"|null,
   "outcome": "ok"|"failed",
   "actions":   [{"action": "pull"|"diff"|"inventory"|"server_config"|"policy_sync"|"helper_update",
                  "target": "<node>"|null,
                  "outcome": "ok"|"skipped"|"unreachable"|"failed",
                  "digest": "sha256:…"?, "error": "<code>"?}]}
  ```

  `actions` is the pull, then a `server_config` step when
  `server.yaml` was reloaded or failed to reload and an `inventory`
  step when the inventory fails to load (both checked after every pull; an
  unchanged config or a loading inventory leaves no step), then the node
  actions. A webhook contacts the nodes whose own
  `nodes/<host>/` changed and the retry set: the nodes whose sync
  failed or could not reach them in the previous apply that reached its node
  phase, or in the startup reconcile (a failed pull keeps the earlier set). A
  node failure with `unknown_node`, `no_policy_file` or `invalid_input` is not
  retried: only a push changes it. A push touching no node's directory
  contacts only the retry set, except that a push which changed the inventory
  then compares every helper node it did not already sync and syncs the ones
  whose digest differs; there a node the state repo has no policy file for is
  `skipped` with `no_policy_file`, not `failed`, because having no policy file
  is its normal state. A state clone that is absent, or a pull that
  fails, applies nothing: the apply ends at its failed `pull` step. When the pull succeeded but its diff failed (a
  failed `diff` step), every helper node is compared and synced where it
  differs. The startup reconcile (delivery `startup`) is the pull and the two
  checks, with no `diff`, then every helper node compared and synced where it
  differs; a failed pull still compares, against the clone as it is. After the
  reconcile the server updates each opted-in helper node that is behind this
  server's version; each node adds one `helper_update` step (`target` is the
  node) to the startup report, and only while it is still the last apply. A
  node whose policy has no `update` section, or whose helper does not have
  `helper.update`, is `skipped` with no `error`. Each node whose update is
  `ok` is then compared and synced again, and its new `policy_sync` step
  replaces the reconcile's in the startup report (a helper too old for this
  server's `policy.sync` is refused it with `helper_schema_mismatch` before
  its update, and synced after).
  `outcome` is `ok` when every step was `ok` or `skipped`. A node step is
  `unreachable` when the node could not be reached, or when the connection
  was lost after the request was sent (whether the node applied it is then
  unknown); either way it is retried. `error` is a code only:
  - `pull`: `unreachable` (the remote could not be reached), `diverged` (the
    clone and the remote have diverged; the clone needs a manual reset),
    `locked` (a git `*.lock` file is in the clone: a git that was killed, or
    one still running; it is not removed automatically), `git` (any other
    git failure), `timeout` (a pull stalled past 30s), or the error envelope's
    code (for example `io`) when the clone's HEAD cannot be read;
  - `diff`: `git`;
  - `server_config`: `parse`, `io`, `absent` (the file is gone while a policy
    loaded from it is in force; that policy is kept), `loki` (the Loki client
    for the file's `loki` section cannot be built; the policy and the client
    in force are kept);
  - `inventory`: the error envelope's code (`config` for a file that does not
    parse, `io` for one that cannot be read);
  - `policy_sync`: the error envelope's code (`unreachable`,
    `validation_failed`, …), `unknown_node` (a pushed `nodes/<host>`
    names no inventory node; failed), `node_removed` (a host no longer in the
    inventory whose directory is gone or that only the retry set named;
    skipped), `no_helper` / `disabled` (skipped), `no_policy_file` (a helper
    node with no policy file in the state repo), `invalid_input` (an
    inventory node name that cannot be a directory under `nodes`),
    `io` (its policy file cannot be read), `digest_mismatch` (the node still
    differs after its sync), `internal` (the node's sync task failed);
  - `helper_update`: `unparseable_version` (skipped: the helper's version is
    not `X.Y.Z`), `unverified` (installed, not confirmed), `timeout` (the
    update did not finish in time), otherwise the helper's own error kind
    (`unavailable`, `validation_failed`, `command_failed`, …) or the error
    envelope's code (`unreachable`, …).

  The message behind a code is never served here (the route is
  unauthenticated); it is in the audit log (system principal) and the server
  log. A failed apply does not change `status`.

- **`checks.server_config`** is where the policy in force came from: `file`
  (`server.yaml`, as last loaded), `last_good` (the file was absent at
  startup and its last-good copy is in force), or `defaults` (no file was
  ever loaded). See §Per-operation policy.

- **`sha`** is `HLCTRL_MCP_GIT_SHA`, read from the environment at startup. The
  image's runtime stage sets it from a build-arg: the first 7 characters of the
  git **tree** hash the image was built from (the image jobs in `.github/workflows/`;
  CI builds a PR merged onto master before that merge commit exists, so a tree,
  not a commit, names the build). Unset, empty, and the Dockerfile's `unknown`
  default all serialize as `null`.

- **`checks.state_repo`** is evaluated per
  request against `HL_STATE_REPO` — a
  filesystem stat only, no subprocess — as `missing` (not a directory),
  `not_a_git_repo` (no `.git`), `unreadable` (a stat failed for any reason
  other than absence, e.g. permission denied or a stale mount), or `ok`. The
  path itself and any error detail are never returned.

- **`checks.secret_backend`** is `configured` iff
  `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` (or `_FILE`) is set. `absent` is
  informational only — running without a secret backend is a legitimate
  configuration and does not affect `status`.

- **`status`** is `degraded` iff `state_repo != ok` or
  `server_config` is `last_good`.

- The image's Docker `HEALTHCHECK` probes this route at
  `http://127.0.0.1:8080/healthz`; a deployment that changes `MCP_BIND`'s port
  or address must override the healthcheck in its compose file.

---

## Deferred / candidate tools

None of the following exist in the implementation. They're kept separate from
the sections above so the shipped tool contract stays unambiguous.

- Rolling back a single file, or a btrfs subvolume, from a pre-operation
  snapshot. The write tools return the snapshot's id; a ZFS dataset can be
  rolled back to it with `homelab_dataset_rollback`, but there is no
  `homelab_file_rollback`, and a btrfs snapshot is restored by hand on the
  node.
- Image provenance on `homelab_compose` (an `image_before`/`image_after` pair
  for `up`) — not implemented; the response carries `containers` and
  `image_status` only (see its Returns section).
