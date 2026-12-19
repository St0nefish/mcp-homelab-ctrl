# Plan: project lifecycle tools (create, teardown, rename, route, drift)

> Image pinning described below was removed per the owner's image policy (AGENTS.md, Image Tags).
>
> **Point-in-time record.** The plan the project lifecycle tools were built from
> (November 2026, branch `feat/tcm-lifecycle`), kept as written apart from the notes
> below. The living specs (`docs/TOOLS.md` *Project lifecycle tools*,
> `docs/operation-safety-architecture.md`, `crates/hlctrl-core/docs/service-usage.md`
> **lifecycle**) describe what was built.
>
> **As built, where it differs from the plan:**
>
> - Teardown finds sanoid sections with `sanoid.get` (`lifecycle::scan::sanoid_sections`),
>   not a dataset needle in `host.ref_scan`.
> - `homelab_project_create` serves ZFS nodes only. Its scaffold also meets the second
>   round of compose standards: `no-new-privileges`, a healthcheck (the caller's, or a
>   disable carrying the caller's `no_healthcheck` reason; one is required), an
>   optional `busybox:musl` probe mount, ports published on the node's `lan_ip`, and a
>   caller-given `pin_reason` for any tag other than `latest`.
> - `homelab_project_rename` does not rewrite dependents (`fix_references` is not
>   built); every one is listed in `left_for_you`. `server_reference` dependents and
>   pinned addresses are not checked; the result says so in its warnings.
> - A teardown removes at most one `net-rp-*` network.
> - The replica dataset is `<replica.prefix>/<full source dataset>`.
> - `homelab_drift` reads standards drift through a list of sources
>   (`lifecycle::drift::STANDARDS_SOURCES`: the standards report and
>   `standards::drift::container_drift`, which reads each container once for
>   `gw_priority` and health drift).
> - The VM suite (`helper_lifecycle.rs`) covers the new helper ops, not a whole
>   create, route or teardown: the guest has no traefik fixture.
>
> **Limits removed (2026-11-10, branch `feat/lifecycle-all-fs`).** Three of the as-built
> limits above no longer hold:
>
> - Create, teardown and rename serve every inventory filesystem (`zfs`, `btrfs`,
>   `directory`), through one dispatch on the node's `filesystem`
>   (`lifecycle::storage::Storage`) onto existing helper ops: btrfs `subvolume_create`,
>   `snapshot_delete`, `subvolume_delete`; directory `dir.create`, `file.remove`,
>   `dir.remove`. One op was added, `dir.rename` (a same-filesystem rename of a project
>   directory or subvolume, refused while anything holds it), as no rename of a directory
>   existed. `btrfs.subvolume_delete`'s `project_directory` blocker now applies to a
>   subvolume that holds a compose file, the rule `dir.remove` keeps, so a teardown that
>   removed the compose files can delete it. The protocol stayed 6 (additive).
> - Rename rewrites the references it can through the file tools (`fix_references`:
>   compose and `.env` lines beneath a root, this project's and others'); host files and
>   policy entries stay in `left_for_you`.
> - Teardown removes every `net-rp-*` network the project owns and no other project
>   joins, in one traefik edit and one `up`.

## Summary

1. **Five new MCP tools, each with a CLI twin.**
   - `homelab_project_create`
   - `homelab_project_teardown` (`preflight: true` gives a read-only report)
   - `homelab_project_rename` (`preflight: true` too)
   - `homelab_project_route` (adds or removes `net-rp-<slug>` in traefik). Not in the original request: split out because create and teardown both need it, and it is the knowledge base's "move a project onto its own net-rp network" procedure.
   - `homelab_drift` (read-only)
2. **Where the logic lives.** Planning and execution are in a new `hlctrl-core` module, `lifecycle/`, one function pair per lifecycle (`plan_*`, then `execute`).
   - Core can't depend on `hlctrl-compose`, so compose verbs come in through a small trait, `lifecycle::ComposeStep`. `hlctrl-compose` implements it for both the MCP server and the CLI.
   - Approval comes in through a `LifecycleJudge` trait, following the `ContentJudge` pattern.
3. **Every call is plan-then-execute.**
   - The plan does every read and dry run, including every check that could stop the run. A refusal at plan time changes nothing.
   - The run keeps a step journal. Each step ends `done`, `skipped` (already in place, with the reason), `failed` or `not_run`.
   - It stops at the first failure. Any reversible pre-steps that were undone are reported as `compensated` (for example, re-sharing and restarting before a rename).
   - The result always carries `left_for_you`. Every step checks its own end state first, so re-running the same call finishes a partial run.
   - A partial run is a typed `HlError::Lifecycle`, which carries the journal like `HlError::Destroy` does. It is never just a sentence.
4. **New helper ops.** All are typed and closed-set; every list value is resolved against a list the helper made itself. PROTOCOL stays 5, because new methods only add to it.
   - `zfs.rename` and `zfs.rename_keys`
   - an optional `guid` on snapshot rows
   - `docker.networks`, `docker.network_remove` and `docker.volumes`
   - `docker.container_labels` (a closed label enum)
   - `compose.drift` (reuses the `config_hashes` and `stale_containers` code)
   - `host.ref_scan` (a closed scope enum, typed search strings, caps; returns only matches)
   - `secret.dir_ensure` (exposes the existing `ensure_secrets_dir`)
   - `nfsd.unlock_filesystem` needs no change: a rename lock session holds every key a destroy session would.
5. **Traefik edits.** The textual block-YAML editor in `files/wire.rs` (commit `7d4e794`) moves out to a shared `files::yaml_edit` module.
   - A new `lifecycle::rp` module adds or removes the `net-rp-<slug>` declaration and traefik's attachment to it.
   - It keeps the rule that the parsed result must equal the original plus or minus exactly the intended keys.
   - The standards checker must find nothing new on the edited file, the self-network guard runs before `up -d traefik`, and the network is removed explicitly with `docker.network_remove`.
6. **Approval.** For the admin, each call asks once, through `gathered` and `settle_approval`.
   - A new `Reason::LifecycleSteps` lists every step, numbered. It sits alongside the existing reasons: `NewItems`, `DatasetProps`, the gaps work's `WriteUnlistedDataset`, `SelfTarget`, and a new `RpChange`.
   - Modes: create is `dynamic`, route is `dynamic` (new trigger `rp_change: ask`), teardown and rename are `always`, drift is `never`.
7. **Tenants.**
   - **Create:** granted on a root rule, or on a project rule naming the new project. Without routing; with tenant-settable properties only; sanoid `use_template` only.
   - **Drift:** granted as a read on project or root rules, limited to the grant's own projects.
   - **Admin-only:** teardown, rename and route.
8. **Changelog.** One summary entry per lifecycle call, with the steps and `left_for_you` in the body. It is written even without a `reason`, and the sub-steps write none of their own.
9. **Order change in teardown.** I recommend destroying the dataset before removing its sanoid section. A failed destroy then never leaves live data without snapshots.
10. **Dependencies.**
    - **Standards checker:** `StandardsConfig`, `traefik_project`, `RP_SLUG_MAX`, `check()`, and three keys this plan needs to add to `standards.nodes.<node>`.
    - **Gaps:** an admin's dataset ops outside `fs.allow_datasets` must ask rather than refuse (the replica is outside them), sanoid configcheck, and the self-network guard.
    - Both must land first. The YAML-editor refactor and the helper ops can start now.
11. **Delivery.** One PR, about 13 commits (section 9). It is tested with `FakeHelper` and covered by a new VM suite, `helper_lifecycle.rs`.

---

## 0. Ground truth this plan builds on (checked in the code)

- **Logic is split between the server and core.** The MCP handlers in `crates/hlctrl-mcp/src/main.rs` call `authz.rs` helpers (`dataset_create_of`, `sanoid_set_of`, …), which call core managers (`ZfsManager::create_dataset`, `sanoid_set`, `sanoid_remove`, `destroy_dataset`, `dataset_destroy_preflight`). Lifecycle code calls the core managers directly, with the `Authorized` witness checked at the MCP edge.
- **Compose runs are in `hlctrl-compose`, which core can't depend on.** The MCP path wraps `up` and `rebuild` in an approval of the rendered content first (`approve_compose_render`, which records the baseline). This is why core needs the `ComposeStep` trait.
- **Approval engine** (`crates/hlctrl-mcp/src/approval/mod.rs`):
  - one request per call, built up in `CallCtx`;
  - `deferring` / `gathered` / `settle_approval`;
  - the `HANDLER_GATED` list, `DEFAULT_MODES`, and the `Reason` enum;
  - the summary caps in `summary.rs`;
  - a replay is checked against the request's digest (the canonical JSON of tool, op, target and reasons).
- **NFS.**
  - `fs/nfsd.rs` and the destroy flow in `fs/destroy.rs` (steps 4–6) do unshare, then `nfsd.clients`, then `nfsd.unlock_filesystem`, then read the clients again.
  - In the helper, `ops/proc.rs` `unlock_filesystem` requires a session holding `destroy_keys(d)` (`Locker::session_only_destroy`).
- **Helper ops that already exist:** `zfs.resolve_path`, `zfs.get` (it can read `guid`), `zfs.snapshots`, `compose.discover`, `compose.config` (it now carries `standards` sources: the raw files plus the render, `e3d46ef`), `compose.ps`, `meta.policy_get`, `path.stat`, `sanoid.get/set/remove`.
- **Docker internals.** `docker/mod.rs` already has `network_names` and `network_inspect` (name, driver, options, labels) and `volume_inspect`. None of them is exposed as an op.
- **Config drift.** `compose/mod.rs` already has `config_hashes` and `stale_containers`. It compares against both the pinned render and the unpinned one; drift must do the same.
- **Secrets directory.** `ops/secret.rs` `ensure_secrets_dir` creates it at 0700 with the project directory's owner and group. Today that only happens on the first secret write, and the file tools refuse `secrets/`.
- **Standards (work in progress, untracked).** In `crates/hlctrl-core/src/standards/`:
  - `config.rs`: `traefik_project`, which is global, plus `nodes.<n>.pinned_range` and `egress`;
  - `mod.rs`: `RP_PREFIX`, `RP_SLUG_MAX = 16`, `Rule::{RpLabel, RpJoin, RpUnrouted, RpSlug, ReservedNetwork, …}`, `check()` and `judge()`;
  - `yaml.rs`: a raw YAML tree with line numbers.
- **Gaps (work in progress, `.claude/worktrees/tcm-gaps`).**
  - `DatasetId::token_for(.., CallerKind)`: an admin's mutation needs no `allow_datasets` entry, and blocks still apply. Its own test uses `bulk/backup/syncoid/app`, which is exactly the replica case.
  - `ZfsManager::lists_dataset`, `Reason::WriteUnlistedDataset`, `approve_write_unlisted_dataset`.
  - `unlock_filesystem` now judges the caller (`dataset_check_for`).
- **KB facts the tools follow:**
  - **Datasets:** `<pool>/docker/data/<project>`, with `compression=lz4`, `atime=off`, `xattr=sa` and `dnodesize=auto`; recordsize depends on the workload.
  - **Replicas:** `bulk/backup/syncoid/<source>`, with a replica node pulling for every pool.
  - **Rename:** check that source and replica share a snapshot (same GUID) before and after.
  - **Shares:** record `sharenfs` and restore it exactly.
  - **Restart cost:** adding a net-rp network restarts traefik for about 2 s.
  - **Host jobs** tie to project paths: `bazarr-drip.service`, `triage-forced-subs.service`, sanoid sections, triage's binds into media-tools.

---

## 1. Tool surface

The tools share these conventions:

- **Addressing.** `project` is a lookup key, resolved by `discovery::which`; create resolves it against the projects root instead. `node` is optional when the project is unambiguous. `reason?` and `changelog?` work as on the other write tools.
- **`preflight: true`** returns the plan and the dependency report, and acts on nothing. It has its own op key: `project.create_preflight`, `project.teardown_preflight`, `project.rename_preflight`.
- **The common result** (`lifecycle::Journal::to_value`):

```json
{ "lifecycle": "teardown", "node": "node-a", "project": "foo",
  "outcome": "planned|complete|partial|refused",
  "run_id": "lc-20261109-153012-ab12",
  "steps": [ { "id": "compose_down", "action": "compose down foo",
               "status": "done|skipped|failed|not_run|compensated",
               "detail": {...}, "error": {code, message, data}? } ],
  "dependents": [ { "kind": "...", "where": "...", "line": 12, "text": "...",
                    "id": "ref-3", "fixable": true } ],          // preflight findings
  "left_for_you": [ { "kind": "...", "where": "...", "what": "...", "why": "..." } ],
  "warnings": [...], "changelog": {...} }
```

- **When something fails partway:**
  - The run stops at the failing step, and every later step is `not_run`.
  - Earlier reversible steps that were undone show as `compensated`. Only the explicit compensations below are made; nothing else is rolled back silently.
  - The MCP result is the error `lifecycle_incomplete`, with the whole journal in `data`. The CLI exits non-zero and prints the journal table.
  - The changelog entry is still written, with outcome `partial`.
  - `run_id` appears in the entry, so an agent that lost its connection can find the outcome with `homelab_changelog_list`. The traefik restart on alpha cuts the client's HTTP stream, because the server is reached through traefik.
- **Progress.** Each step emits an MCP progress notification (`progress.rs`); the CLI shows a line per step.

### 1.1 `homelab_project_create` (CLI: `hlctrl project-create`)

**Arguments:**

| Argument | Notes |
| --- | --- |
| `node` | required |
| `project` | `[a-z0-9][a-z0-9_-]*`; must be the name compose would derive (the usage text's layout rules) |
| `owner?`, `group?`, `mode?` | as for `homelab_dataset_create` |
| `props?` | extra ZFS properties, e.g. `recordsize=16K` |
| `route?: {slug?}` | slug defaults to the project name; refused if over 16 characters (`invalid_input`, rule `standards:rp_slug`) |
| `scaffold?: {services: [{name, image, routed?: bool, egress?: bool, port?: u16}]}` | at least one service |
| `preflight?` | |

**Steps** (dataset-backed node; a `directory` node uses `dir.create`, a btrfs node `btrfs.subvolume_create`, and both skip sanoid):

1. **`dataset`**: `zfs.create <docker-data dataset>/<project>`.
   - The parent is the dataset under the node's projects root (`zfs.resolve_path`). The mountpoint is inherited.
   - Properties are the configured defaults (§4.4) minus any whose inherited value already matches (one `zfs.get` on the parent), plus `props`.
   - Skipped if the dataset exists and is empty with the right mountpoint. Refused at plan time if it exists with content.

2. **`sanoid`**: `sanoid.set` of `[<dataset>]` with `use_template: <configured template>`.
   - Skipped when the policy has no `sanoid` section, when `sanoid.get` is `unavailable` (NixOS: added to `left_for_you` as a nix-config edit), or when `effective` shows an ancestor's `recursive` already covers it.
   - Uses `sha256` from a `sanoid.get` made at plan time. A `stale_read` fails the step.

3. **`env`**: `file.write .env` containing `PROJECT_BASE_PATH=<project dir>`.
   - It uses the project's owner, group and mode, and goes through the write path, which validates `.env` and takes the `pre-` snapshot.
   - If `.env` exists with the right value: skipped. With a different value: failed at plan time.

4. **`secrets_dir`**: `secret.dir_ensure` (0700, the project directory's owner and group).

5. **`route`** (when `route` is given): the `homelab_project_route add` steps (§1.4).

6. **`scaffold`** (when given): `file.write compose.yaml` with:
   - `name: <project>`;
   - `networks: net-<project>: {name: net-<project>, internal: true}`, plus `net-rp-<slug>: {external: true}` when routed, plus `net-internet: {external: true}` when any service has `egress`;
   - each service on `net-<project>`; routed services also on `net-rp-<slug>` with labels `traefik.enable=true`, `traefik.docker.network=net-rp-<slug>`, and the loadbalancer port when `port` is given;
   - egress services on `net-internet` in mapping form with `gw_priority: -1`;
   - no relative paths.

   It is written through the compose write path, so the content gate applies. Plan time asserts that `standards::check` on the candidate finds nothing at error severity, and the unit test holds the template to that.

7. **`changelog`**.

**`left_for_you`:** router rule and host labels (no domain is known); an `up` once the services are filled in; `recordsize` when the workload is a database or media; the NixOS sanoid edit; DNS and Authelia rules.

**Errors** (all at plan time, nothing done): `invalid_input` (name, slug); `conflict` with reason `slug_taken`, `project_exists` or `dataset_not_empty`; `unsupported` (no projects root on the node); `denied`; and the approval errors.

### 1.2 `homelab_project_teardown` (CLI: `hlctrl project-teardown [--preflight] [--yes]`)

**Arguments:** `project`, `node?`, `release_holds?: [{snapshot, tag}]` (as for `dataset_destroy`), `keep_replica?: bool` (default false), `preflight?`, `reason?`.

**Preflight** (read-only; also the plan). It reports `dependents`:

| Kind | How it is found |
| --- | --- |
| `external_network_consumer` | Other projects on the node whose raw compose declares one of its networks `external` (its own `net-*` and its `net-rp-*`). From `compose.config` standards sources, run for every discovered project, at most 4 at once; file and line are given. |
| `foreign_attachment` | Containers of other projects attached to its networks right now (`docker.networks` members). |
| `bind_into_project` | Binds from other projects' renders under its directory, plus running containers outside any project with mounts there (`docker.container_detail`, only for containers `docker.ps` shows without a project). |
| `host_reference` | `host.ref_scan` for the project directory and dataset name: systemd units and their drop-ins, the scripts their `Exec*=` lines name, cron, `/usr/local/{bin,sbin}`, sanoid.conf. |
| `policy_entry` | `meta.policy_get` entries in `fs.allow_paths` / `deny` / `allow_datasets` / `block_datasets` / `roots` naming paths at or under the project directory or dataset. The policy is read-only to tools, so these are always left for you, with the config-repo file named. |
| `pinned_address` | `ipv4_address` and `ipam` pins in its render, then `host.ref_scan` for those addresses in `systemd-networkd` files and `/etc/ssh/authorized_keys.d`. App allowlists can't be checked and are said to be so. |
| `server_reference` (MCP only) | Grants whose rules name the project or a path in it; `server.yaml` `standards.exceptions` and `shared.nodes.<n>.networks` naming its networks. The CLI says "not checked: server state". This is the one-sided part, documented as such. |
| `named_volume` | `docker.volumes` labelled with the project; compose down keeps them. |
| `destroy_blockers` | `dataset_destroy_preflight` on the source and the replica, classified: its own containers' holders are `resolved_by: compose_down`; holds, clones, overlays and foreign containers are blockers unless `release_holds` covers them. |
| `replica` | Whether the replica exists, and on which node. |

**Refusals at plan time** (nothing done):

- an unresolved destroy blocker;
- the project is the server's own (`self_target`; use the CLI);
- the project is the traefik project.

Consumers do not refuse the run: the network removal later fails cleanly on endpoints and is reported.

**Steps:**

1. `compose_down`: `ComposeStep::run(Down)`. It removes containers and its own networks; volumes are kept.
2. `own_networks`: `docker.networks` filtered to label `com.docker.compose.project=<project>`. Each one still present is removed with `docker.network_remove`. One with endpoints fails and is listed in `left_for_you` with the attached containers.
3. `route_remove`: for each `net-rp-*` the project used that no other project joins, run the `homelab_project_route remove` steps.
4. `destroy`: `ZfsManager::destroy_dataset` on the source. It re-runs its preflight inside its own lock session and handles NFS itself.
5. `sanoid`: `sanoid.remove` of every section at or under the dataset. Removal works on a dataset that is gone. This order differs from yours on purpose: if the destroy fails, the data is still being snapshotted.
6. `destroy_replica` (unless `keep_replica`): destroy `bulk/backup/syncoid/<source>` on the replica node. This depends on the gaps work: the admin needs no `allow_datasets` entry.
7. `changelog`.

**`left_for_you`:**

- every dependent not changed above;
- named volumes;
- `systemctl disable` for referencing units;
- policy entries;
- kopia policies on the path (can't be checked);
- consumers whose external declaration now dangles.

### 1.3 `homelab_project_rename` (CLI: `hlctrl project-rename`)

**Arguments:** `project`, `node?`, `to` (new project directory and dataset leaf), `fix_references?: "none"|"all"|[ids]` (default `none`), `preflight?`, `reason?`.

**Scope.** Dataset-backed projects whose directory is the dataset's mountpoint. A plain-directory project is `unsupported` (rename by hand).

**What v1 does not edit.** It does not rewrite the compose `name:` or the project's own network names. It reports them precisely:

- If `name:` is set, the compose project name doesn't change, and nothing is needed.
- If the name comes from the directory, it reports the container-label change, the `net-<old>` and `net-rp-<old>` renames, and the external consumers' lines.

A `compose_name` option (with an rp slug swap through `route`) is phase 2. See risks.

**Plan and preflight:**

- The new dataset, directory and replica must not exist.
- The source and replica must share a snapshot: the newest replica snapshot whose `guid` also exists on the source. If there is none, the rename is refused (`conflict`, reason `no_common_snapshot`), because syncoid would do a full send anyway.
- Records `sharenfs` (value and source) for the hierarchy.
- Records which services are running (`compose.ps`).
- Reads `nfsd.clients`, for information.
- Runs the dependents scan for the old path, as for teardown. Each `host_reference` / `bind_into_project` / `env_child` gets an `id` and `fixable`. A NixOS-managed unit (its symlink resolves into `/nix/store`) is not fixable.

**Steps:**

1. `stop`: `ComposeStep::run(Stop)` then `Rm`. Its networks are kept.
2. `nfs_release`: `zfs.unshare` the hierarchy, then `nfsd.clients`, then `nfsd.unlock_filesystem` (in the rename session), then read the clients again. If state is still held, the step fails with `left_for_you`: "on bravo: `findmnt -rn -t nfs4 -o TARGET | grep <path> | sort -r` and unmount deepest first; then re-run". Compensation: re-share and `up` the recorded services, so the step reads `compensated`.
3. `rename_source`: `zfs.rename` inside a `lock.session` over `zfs.rename_keys`.
4. `rename_replica`: `zfs.rename` on the replica node.
   - If it fails: `left_for_you` gives the exact names and warns that the next syncoid run will do a full send.
   - There is no compensation. Renaming the source back is possible, but the agent decides; it is offered as the exact `homelab_project_rename` call.
5. `verify_common`: repeat the GUID check under the new names. If it fails, warn.
6. `shares`: confirm each recorded `sharenfs` is in effect (`zfs.get`). If one is not, `zfs.set` it (`local`) or leave it (`inherited`).
7. `env`: rewrite `PROJECT_BASE_PATH` in `<new>/.env` and in each included child's `.env` that sets it (the parent's value wins at run time, but the child stays correct on its own). This is a line edit through `file.edit`, compare-and-swapped on the content read.
8. `sanoid`: for each section at or under the old name, `sanoid.get`, `sanoid.remove` the old one, then `sanoid.set` the new one with the same managed keys. This uses chained `sha256` values; gaps' configcheck validates each.
9. `fix_references` (opt-in ids): each is a literal replacement of the old path with the new one, on the matched lines only.
   - Other projects' compose and `.env` files go through `file.edit`, which applies the content gate for any new bind items.
   - Units and scripts outside the roots go through the admin's write-outside-roots path. Their reason is gathered into the one prompt.
10. `start`: `ComposeStep::run(Up, services = recorded running)`.
11. `rescan`: `host.ref_scan` and the compose scan for the old path again. Anything left goes to `left_for_you`, together with: `systemctl daemon-reload`, restarting the referencing units, policy entries, grants, kopia, and the compose `name:` items above.
12. `changelog`.

Renaming ctrl's own project is refused (`self_target`).

### 1.4 `homelab_project_route` (CLI: `hlctrl project-route add|remove`)

**Arguments:** `node`, `slug`, `action: add|remove`, `project?`, `edit_project?: bool` (phase 2: switch the project's compose from `net-traefik` to `net-rp-<slug>`, add the labels, and `up` the services that were running).

**Plan:**

- Find the traefik project: `standards.nodes.<n>.traefik_project`, or else the global `traefik_project`, resolved with `discovery`. Find its service (`traefik_service`, default `traefik`).
- **Is the slug taken?** For `add`, each of these makes it taken:
  1. traefik's raw compose declares `net-rp-<slug>`;
  2. `docker.networks` has a network of that name;
  3. another project's raw compose joins it (unless it is the `project` argument).
- Plan the edit with `rp::plan_add` or `rp::plan_remove`. The standards checker runs on before and after; if the after-file has a finding the before-file did not, the run stops.

**Steps for `add`:**

1. Edit traefik's compose: declaration plus attachment. This goes through the compose write path, so traefik's lock, the `pre-` snapshot and compare-and-swap all apply.
2. Self-network guard (gaps).
3. `ComposeStep::run(Up, services = [traefik])`, which creates the network.
4. Confirm with `docker.networks` that it exists, internal, labelled project traefik.

**Steps for `remove`:**

1. Edit the file.
2. Self-network guard.
3. `up -d traefik`.
4. `docker.network_remove net-rp-<slug>`, which fails cleanly if endpoints remain.

### 1.5 `homelab_drift` (CLI: `hlctrl drift [--node N | --all-nodes] [--check ...]`)

**Arguments:** `node?` (default every enabled node), `checks?` (a closed enum, default all): `policy_paths | orphan_networks | rp_networks | container_config | standards`.

**What each check reports:**

- `policy_paths`: each `meta.policy_get` entry (`fs.allow_paths`, `fs.deny`, `roots[].path`, `allow_datasets`, `block_datasets`) that `path.stat` or `zfs.list` doesn't find, as `{entry, path, exists: false}`.
- `orphan_networks`: networks labelled with a compose project that `compose.discover` doesn't list and no container carries.
- `rp_networks`: each `net-rp-*` whose only members are the traefik project's containers.
- Routed containers: `docker.container_labels` gives `traefik.enable=true` with no `traefik.docker.network`, or one naming a network the container isn't on.
- `container_config`: `compose.drift` per discovered project, giving per-container status `stale` (the running hash differs from both renders), `orphan_service` or `not_created` (information only; it may be a profile). This catches the 8 of 9 GitHub runners and the 3 alpha containers.
- `standards`: runs the standards checker per project (shared function), if the standards work exposes it fleet-wide.

**Result:** `{nodes: [{node, checks: {...}, skipped: [{check, why}]}]}`. An unreachable node goes in `skipped` (`unreachable`) and doesn't fail the call.

---

## 2. Orchestration placement

New module **`crates/hlctrl-core/src/lifecycle/`**:

- `mod.rs`: `Journal`, `Step`, `StepStatus`, `LeftItem`, `Dependent`, `Outcome`, `LifecycleError` (holds the journal and a `#[source] HlError` cause), and `to_value`.

- `ctx.rs`: `LifecycleCtx { runner, inv, cfg, caller: CallerRole, standards: Option<&StandardsConfig>, holder, compose: &dyn ComposeStep, judge: &dyn LifecycleJudge }`.

- `compose_step.rs`, the compose trait:

  ```rust
  trait ComposeStep {
      async fn run(&self, node, project, verb: ComposeVerb, services: &[ServiceName])
          -> Result<StepDetail>;
  }
  ```

  The `hlctrl-compose` impl, `crates/hlctrl-compose/src/lifecycle.rs`, wraps `dispatch::run_compose_streaming` with the scheduler's per-node semaphore. Core tests use a fake that records calls.

- `judge.rs`, the approval trait:

  ```rust
  trait LifecycleJudge {
      async fn approve(&self, plan: &Plan) -> Result<Approved>;
  }
  ```

  `Approved` holds the `ContentGate::Approved(set)` for each compose write in the plan. The CLI impl returns `ContentGate::Admin` everywhere.

- `scan.rs`: the shared dependents scan used by teardown and rename (compose sources across projects, `docker.networks`, `host.ref_scan`, policy, pins).

- `create.rs`, `teardown.rs`, `rename.rs`, `route.rs`: each has `plan_*(ctx, Req) -> Result<Plan>` and `execute(ctx, Plan) -> Result<Journal, LifecycleError>`.

- `rp.rs`: the traefik compose edit (§4).

- `drift.rs`: `drift(ctx, DriftReq) -> DriftReport`.

- `scaffold.rs`: the compose template.

**Each step calls an existing core function wherever there is one:**

- `ZfsManager::create_dataset` / `destroy_dataset` / `dataset_destroy_preflight` / `sanoid_get/set/remove`;
- `files::change::write_validated` and the file write/edit functions (used by `secret_wire_matched`);
- `files::wire`'s render-diff approach for the compose writes.

The **step-level `Authorized` checks** stay at the MCP edge: the handler authorizes the lifecycle op once, on the project (or the root, for create), and core is handed already-resolved targets. That is the same contract as `dataset_create_target`.

**MCP edge** (`main.rs` handlers, plus a new `crates/hlctrl-mcp/src/lifecycle.rs` for the `LifecycleJudge` impl):

1. Run `plan_*` inside `self.gathered(&principal, …)`. Inside it the judge calls the existing gate points:
   - `approve_dataset_props` (caller-added properties only);
   - `approve_write_unlisted_dataset`;
   - `approve_compose_render` with the scaffold and traefik candidates;
   - self-target;
   - plus a `Reason::LifecycleSteps` and, for routing, a `Reason::RpChange`.
2. `settle_approval` asks once.
3. `execute`.
4. Write the one changelog entry.
5. Record the approved items in the baseline (`compose.baseline_add`, as today).

**CLI edge** (new `crates/hlctrl-cli/src/lifecycle_cmds.rs`, wired into `main.rs` / `node_cmds.rs`):

- parse with the same core parsers;
- `plan_*`;
- render the plan;
- teardown only: a typed confirmation of `<node>/<project>`, or `--yes`, matching `dataset-destroy`, since teardown destroys datasets;
- `execute`, then render the journal.

The CLI asks nothing else.

---

## 3. New helper ops

All of them go in `crates/hlctrl-priv`: `proto/method.rs`, the `proto/*_ops.rs` types, the `ops/*.rs` handlers, `proto/schema.rs`, and a regenerated `proto-schema.json`. They are new methods only, so PROTOCOL stays 5 and each gets a per-op digest. Every op carries `role`.

| Op | Kind | Validation and guards |
| --- | --- | --- |
| **`zfs.rename_keys {from, to}`** | read | Returns `destroy_keys(from)` plus EX on `to` and every name under `to` the rename would create, SH on `to`'s ancestors, EX on the project key of any projects root `to` lands under. A shared `lock::rename_keys`. |
| **`zfs.rename {from, to}`** | mutating, reversible (rename back), session-only | `from` resolved against `zfs.list` (a lookup key); `to` must be the same pool, not exist, have an existing parent, no `@`/`#`, no wildcards; neither may be a pool root, under `docker/system`, or blocked (`block_datasets`). Tenant refused (`admin_only`); admin needs no `allow_datasets` entry (gaps' `apply_for`). The new mountpoint (inherited or local) must be inside a policy root or `none`/`legacy`, an absent or empty directory, not where the helper's own files are (as `zfs.create`). Requires a session holding `rename_keys(from,to)`. argv is `zfs rename -- from to` via `exec::Cmd`, with no `-r`, `-p`, `-f` or `-u` representable (static `lit`s only). It refuses if anything of the hierarchy is held by a non-host mount namespace (a `proc.mount_holders` check, as destroy step 6). Returns `{from, to, mountpoint_before, mountpoint_after}`. |
| `nfsd.unlock_filesystem` | unchanged | It already requires the destroy keys, and `rename_keys` contains them. Only the docs change. |
| **`zfs.snapshots` + `guid`** | read, additive result field | `SnapshotRow.guid: Option<u64>` (`#[serde(default)]`). Needed for the common-snapshot check. |
| **`docker.networks {}`** | read | Admin; a tenant is `tenant_scope`. Extends the existing `network_inspect` format with `id`, `internal`, `ipam.subnets`, `labels`, and members `{container name, ipv4}`. Names come from `network ls` (the helper's own list). Capped at 1000 networks and 1000 members each, with `truncated`. |
| **`docker.network_remove {name, expect_project?}`** | destructive (recreatable) | The name is a lookup key against `network ls`. Refused: `bridge`, `host`, `none`, `ingress`, `docker_gwbridge`; any network with endpoints (`conflict`, reason `in_use`, listing the containers); a label project ≠ `expect_project` when given. Tenant: only networks labelled with one of its projects. Takes the labelled project's lock (the traefik project's lock for `net-rp-*`). argv is `docker network rm -- <resolved id>`. The self-network guard is the server's (it knows its own container). |
| **`docker.volumes {project}`** | read | `volume ls --filter label=com.docker.compose.project=<project>` resolved, then `volume_inspect`. Names only; nothing is deleted. |
| **`docker.container_labels {keys: [WellKnownLabel]}`** | read | `WellKnownLabel` is a closed enum: `traefik.enable`, `traefik.docker.network`, `com.docker.compose.project`, `com.docker.compose.service`, `com.docker.compose.config-hash`. Returns `[{container, values}]`. It is a separate op, not a change to `docker.ps`, because changing `docker.ps`'s request would make old helpers refuse `homelab_status`. |
| **`compose.drift {project}`** | read | Resolves the project as `compose.config` does. Runs `config_hashes` (pinned and unpinned) and lists the containers with their hash. Returns per container `{service, container, status: current\|stale\|orphan_service}` and per service `not_created`. A tenant only for its projects. |
| **`host.ref_scan {needles, scopes}`** | read, admin only | See below. |
| **`secret.dir_ensure {project}`** | mutating, non-destructive, idempotent | Exposes `ensure_secrets_dir`. Tenant: own project (`require_project`). |

**`host.ref_scan` details:**

- **Needles:** a typed list. `Needle::Path(AbsPath)` (normalized, no `..`, at least 2 components) or `Needle::Ipv4(Ipv4Addr | Cidr)`, at most 16. Matching is literal substring, never a regex. A path needle matches only at a boundary: the next byte is `/`, `"`, `'`, whitespace, `:` or end of line.
- **Scopes:** a closed enum, with directories compiled in:
  - `systemd_units`: `/etc/systemd/system/**`, `/usr/local/lib/systemd/system/**`, depth 3;
  - `unit_exec_targets`: files named by `Exec*=` and `EnvironmentFile=` in those units; absolute paths only, regular files only, no recursion;
  - `systemd_network`: `/etc/systemd/network`;
  - `cron`: `/etc/crontab`, `/etc/cron.d`, `/var/spool/cron/crontabs`;
  - `local_bin`: `/usr/local/bin`, `/usr/local/sbin`, depth 1;
  - `sanoid`: the policy's sanoid conf path;
  - `ssh_authorized_keys`: `/etc/ssh/authorized_keys.d`.
- **Limits:**
  - regular files of at most 256 KiB;
  - at most 2000 files and 16 MiB in total per call;
  - files containing NUL are skipped;
  - symlinks are followed only when the target resolves into the same scope or `/nix/store`, and then the match is marked `managed: nix`;
  - floor paths and the helper's credentials are never read (`floor::refuses` and `ops::integrity`);
  - at most 500 matches, with `truncated`.
- **Returns:** only `[{scope, path, line, text, managed?}]`. `text` is cut at 256 bytes and scrubbed with the node-wide set (`ops::scrub`), with `skipped: [{path, why}]`.
- **Tenant:** refused.

**Ops not needed:**

- dataset create, destroy and sanoid already exist;
- the `.env` write is `file.write` / `file.edit`;
- the compose verbs are `compose.run`;
- policy reads are `meta.policy_get`;
- the rename's NFS release reuses `zfs.unshare`, `nfsd.clients` and `nfsd.unlock_filesystem`.

No systemctl op: units are left for you ("daemon-reload / restart X"). A typed `syncoid` timer hold is a possible follow-up (risks).

---

## 4. Traefik edits

### 4.1 Shared textual editor

Refactor `crates/hlctrl-core/src/files/wire.rs`. `Doc`, `KeyLine`, `key_line`, `Form`, `Change`, `render`, `check_layout`, and the "parse the result and compare to the expected value" check move to **`crates/hlctrl-core/src/files/yaml_edit.rs`**, with no behaviour change; wire's tests must still pass. Add:

- `Doc::remove_block(start)`: delete a key's lines, from the key line to `block_end`. A comment directly above it is kept, with a warning.
- `Doc::append_to_block`, generalized from wire's insert-at-end-of-block.

### 4.2 `lifecycle/rp.rs`

**`plan_add(before, traefik_service, slug)`:**

- **Refused** ("edit by hand", as wire refuses): anchors or aliases, flow style at the edit point, several documents, tabs.
- **Declaration.** Under top-level `networks:`, insert `net-rp-<slug>:` followed by `name: net-rp-<slug>` and `internal: true`. The style copies an existing `net-rp-*` declaration (its key order, plus `driver: bridge` if the siblings have it); with none to copy, the default `name` then `internal`.
- **Attachment.** Add `net-rp-<slug>` to the traefik service's `networks`: a `- net-rp-<slug>` item in list form, or a `net-rp-<slug>:` key with null value in mapping form.
- **Check.** The parsed result must equal the parsed original plus exactly those two additions, or nothing is written.

**`plan_remove`:** the inverse. Parsed after = parsed before minus exactly the declaration and the attachment. A slug that isn't present gives `None` (`skipped`).

**Guards around the write:**

- **Standards:** `standards::check` before and after the edit (traefik project target). Any finding added with error severity stops the run, admin included. This is the tool's own consistency check, not a refusal of the admin's hand edit.
- **Self-network guard (gaps):** called before every `up -d traefik` and `docker.network_remove`. It refuses if the network to remove is one ctrl's own container is on, or if traefik is ctrl's own service.
- **Recreating traefik on ctrl's own node** is not refused. The summary warns that the response may be lost, and the run writes its changelog after the `up` so `run_id` is findable.

### 4.3 Identifying traefik per node

The current draft's `traefik_project` is global. I propose an optional per-node override, `standards.nodes.<n>.traefik_project`, plus `traefik_service` (default `traefik`). It is resolved with `discovery`, and `compose.discover` must find it on the node; otherwise a routed create, route or teardown is `not_found` at plan time, naming the key.

### 4.4 Config additions (coordinate with the standards work)

Add to `standards.nodes.<node>`:

```yaml
datasets:
  props: {compression: lz4, atime: "off", xattr: sa, dnodesize: auto}
  sanoid_template: docker
replica: {node: node-b, prefix: bulk/backup/syncoid}
traefik_project: traefik
traefik_service: traefik
```

- They are validated at load (the `deny_unknown_fields` style).
- Configured `props` do not fire `dataset_props`: you wrote them. Only `props` the caller adds do.
- With no `replica` set, the replica steps are skipped and reported.

---

## 5. Approval and roles

**Admin (operator session):**

- **Registration.** Add all four mutating tools to `HANDLER_GATED`, so none carries the approval flag and the handler asks once. In `DEFAULT_MODES`: `homelab_project_create` = Dynamic, `homelab_project_route` = Dynamic, `homelab_project_teardown` = Always, `homelab_project_rename` = Always, `homelab_drift` = Never.
- **New reasons** in `approval/mod.rs`:
  - `Reason::LifecycleSteps { op, steps: Vec<String> }` (kind `lifecycle_steps`). It is added whenever another reason fires, or the tool is `always`, so the one prompt always lists every step.
  - `Reason::RpChange { node, slug, add }` (kind `rp_change`; trigger `triggers.rp_change: ask|never` in `approval/config.rs`). "Recreates traefik on <node> (≈2 s for every route)".
- **Create.** An unrouted create with configured properties inside `allow_datasets` runs without asking. Routed, unlisted dataset, extra properties or new compose items: ask.
- **Digest stability.** Step lines contain only stable names: datasets, descendant count, network names, file paths, services. They contain no snapshot counts or sizes; those appear only in the result. Sanoid's 15-minute snapshots would otherwise make every `approve_tool` replay `approval_stale`.
- **Summary.** `summary.rs` renders the lifecycle steps first as `1. …`, each under `ITEM_MAX`, then the other reasons. If the steps don't fit `SUMMARY_MAX` the call is refused `too_many_items`, as for elevated items: no step is ever approved unseen. Golden files go under `approval/summary_golden/`.
- **Approved content.** The approved `NewItems` (scaffold or traefik render items) give `ContentGate::Approved` for those writes, and join the baseline.

**Tenant (grant).** My recommendation:

| Op | Grantable | Confinement | Why |
| --- | --- | --- | --- |
| `project.create`, `project.create_preflight` | yes; root rule, or a project rule naming it; `node_rule: false` | `route` refused (`forbidden_by_grant`, hint: ask the owner to run `homelab_project_route`); properties limited to `grant_may_set`; sanoid only `use_template` (existing `grant_set_violation`); scaffold judged by the tenant `ContentGate` (net-internet only via `shared` or an allowance) | Creating its own project inside its root is "inside its scope". Routing edits the admin's traefik project and recreates a shared proxy. |
| `project.teardown*`, `project.rename*`, `project.route` | no (operator only) | — | Irreversible (dataset and replica destroy); reaches beyond the project (replica, traefik, other projects' references, node policy). Your rule "nothing new outside scope; may remove its own" would allow `compose_remove` and `file_remove`, which a tenant already has. |
| `drift.read` | yes; project or root rule | Only `container_config` (and `standards`) for the grant's projects; node-wide checks (policy, networks) are admin-only (`tenant_scope`) | Read-only, and useful to a devbox agent; node policy and other projects' networks are outside its scope. |

**The CLI** is admin and asks nothing, except teardown's typed confirmation.

---

## 6. Changelog

- New in `crates/hlctrl-core/src/changelog/mod.rs`: `log_lifecycle(cfg, git, guard, LifecycleRecord{node, op, project, run_id, outcome, steps, left}, reason, mode)`.
  - It uses `changelog_add` with tags `[project, <op>]` and summary `<op> <project> on <node>: <outcome>`.
  - The body has a Markdown table of the steps and a "Left for you" list.
- It is written even without a `reason`: you asked for every teardown to be recorded. `changelog: false` suppresses it.
- It never fails the call, same guarantee as `log_change`.
- Sub-steps call their functions with `EntryMode::Suppress`, so there is one entry per lifecycle.
- `run_id` goes in the body.
- Drift writes nothing.

---

## 7. Tests

**Unit tests:**

- **`hlctrl-priv`:**
  - `ops/zfs` rename: validation (other pool, existing target, pool root, `docker/system`, blocked, wildcard, mountpoint outside roots, a tenant's `admin_only`, missing session, a non-host namespace holder);
  - `rename_keys` contains `destroy_keys`;
  - `nfsd.unlock_filesystem` inside a rename session;
  - `docker.network_remove`: built-ins, endpoints, label mismatch, a tenant on a foreign network;
  - `host.ref_scan`: caps, symlink rules, the `/nix/store` mark, credential paths never read, scrubbing, boundary matching (`/a/media` must not match `/a/media-tools`);
  - `compose.drift` over `stale_containers` fixtures;
  - `secret.dir_ensure`;
  - the schema snapshot (`UPDATE_PROTO_SCHEMA=1`).
- **`hlctrl-core` lifecycle,** with `FakeHelper` plus a fake `ComposeStep`. Add `FakeHelper::with_networks`, `with_ref_scan`, `with_zfs_rename`, `with_compose_drift`, `with_container_labels`. Cases:
  - **Planning:** step order per lifecycle; a re-run after each possible failure point completes (idempotence); every plan-time refusal does nothing (asserted by the absence of mutating calls on the fake).
  - **Slugs:** over 16 characters; taken by each of the three sources.
  - **`rp.rs` goldens:** list form, mapping form, comments kept, CRLF, existing style copied, flow style refused, remove leaving the comment above with a warning, remove of a missing slug skipped.
  - **Scaffold:** the scaffold passes `standards::check` with zero findings at error severity.
  - **Teardown:** destroy before sanoid; a failing destroy leaves the sanoid section in place; a consumer endpoint leaves the network removal failed and the run reported partial.
  - **Rename:** no common GUID refuses the run; NFS still held fails `nfs_release`, compensates (re-share, `up`) and gives the bravo instruction; a failed replica rename gives the full-send warning; `.env` in included children; sanoid section moved with its keys.
  - **Drift:** each check, plus an unreachable node going to `skipped`.
  - **Changelog:** the body of `log_lifecycle`.
- **`hlctrl-mcp`:**
  - one prompt per call (exactly one ask on the fake asker), listing the steps (summary golden);
  - the digest is unchanged when the snapshot count changes between ask and replay;
  - `TOOL_OPS` entries and grantability (the tests that keep `TOOL_OPS` in line with the registered tools);
  - a tenant's routed create is `forbidden_by_grant`; a tenant's teardown is unknown or refused;
  - self-target refusals;
  - the `DEFAULT_MODES` and `defaults_are_the_documented_ones` tests updated.
- **`hlctrl-cli`:** each command against the same function's canned helper; teardown's typed confirmation; `-o json` carries the journal fields.

**VM suite:** new `crates/hlctrl-core/tests/integration/helper_lifecycle.rs`, run with `./integration/vm-local-test.sh helper_lifecycle`. It needs a `<pool>/backup/syncoid` prefix in the guest's pool and a tiny "traefik" stub project (busybox; the edit is generic). Add the fixture to `integration/helper/policy.yaml` and `provision-helper.sh`. Cases:

1. A full create → route add → teardown cycle: real datasets, networks created and removed, sanoid sections.
2. `zfs.rename` of an NFS-exported dataset with a loopback NFSv4 mount in the guest holding state, released by unlock, then the rename.
3. Rename source and replica together; the GUID check passes.
4. `docker.network_remove` refuses a network with endpoints.
5. `compose.drift` detects a container recreated from an edited file without `up`.
6. `host.ref_scan` over a planted unit and script.

---

## 8. Docs, in the same commits as the code

- **`docs/TOOLS.md`:**
  - five new sections (args, result shape, errors, CLI paragraph);
  - the tool index count (59 → 64) and tiers;
  - the `HANDLER_GATED` / `always` list;
  - the new error code `lifecycle_incomplete`;
  - Configuration: the `standards.nodes` keys and the trigger `rp_change`.

- **`crates/hlctrl-core/docs/service-usage.md`:** a new `lifecycle` section, per role:
  - admin: one prompt, `left_for_you`, re-run to finish;
  - tenant: create without routing, and drift only.

  Also: `layout` points creation at `homelab_project_create`, and `refusals` gets the new rule ids (`slug_taken`, `no_common_snapshot`, `in_use`) with their entries in `hints.rs`.

- **`docs/operation-safety-architecture.md`:** the operation catalogue (rename is reversible, network remove can be recreated, ref scan is read-only), lifecycle approval, and the *Implementation status* rows.

- **`docs/decisions/node-privileged-helper.md`:** the §11 entries for the new ops (validation, locks, argv).

- **`docs/filesystem-privileges.md`:** `zfs rename`, `docker network rm`, and reads of `/etc/systemd`, cron and `authorized_keys.d`.

- **`docs/DESIGN.md`:** the lifecycle module and the `ComposeStep` / `LifecycleJudge` traits.

- **`docs/setup.md`:** the `server.yaml` `standards.nodes` additions.

- **`docs/decisions/two-caller-roles-disposition.md`:** the new grantability rows.

- **`AGENTS.md` Structure:** mention `lifecycle` in core.

- **The KB** (`docker-network-isolation.md`, `zfs-dataset-conventions.md`, `docker-service-rename-checklist.md`) should point at the new tools. Those are your docs, so I list them only as a follow-up.

---

## 9. Commit sequence (one PR) and risks

**Must land first:**

- **Standards:** `StandardsConfig` and `check()`, plus the `nodes.<n>` keys from §4.4, agreed with that agent.
- **Gaps:**
  - an admin's dataset ops outside `allow_datasets` ask (replica destroy and rename);
  - sanoid configcheck (the sanoid moves in rename);
  - the self-network guard function (route and teardown).

**Can start now:** commits 1–5.

1. `refactor(core): share the textual YAML editor of secret_wire (files::yaml_edit)`
2. `feat(priv): docker.networks, docker.volumes, docker.container_labels reads`
3. `feat(priv): docker.network_remove of a resolved network without endpoints`
4. `feat(priv): zfs.rename and zfs.rename_keys; snapshot guid` (plus the docs for those ops)
5. `feat(priv): host.ref_scan, compose.drift, secret.dir_ensure`
6. `feat(core): lifecycle journal, ComposeStep and LifecycleJudge, dependents scan; log_lifecycle`
7. `feat: homelab_project_route and hlctrl project-route` (with `rp.rs`, the `rp_change` trigger, TOOLS.md and the usage text)
8. `feat: homelab_project_create and hlctrl project-create` (scaffold)
9. `feat: homelab_project_teardown (with preflight) and hlctrl project-teardown`
10. `feat: homelab_project_rename (with preflight) and hlctrl project-rename`
11. `feat: homelab_drift and hlctrl drift`
12. `test(vm): helper_lifecycle suite`
13. `docs: operation safety, design, setup, disposition`

**Risks:**

- **Syncoid race during rename.** Without a timer hold op, a syncoid run between the source and replica renames does a full send.
  - Mitigation: the two renames run back to back; the common-GUID check runs before and after; a mismatch is reported.
  - Follow-up: a typed `replication.hold` op naming the node policy's syncoid unit.

- **Traefik restart on the server's own node** cuts the client's response.
  - Mitigation: the changelog entry and `run_id`. Documented.

- **Directory-derived compose names.** A rename changes container labels and network names, and v1 only reports this. With your standards, `name:` is set, so this is uncommon. `compose_name` is phase 2.

- **Teardown order differs from yours:** destroy before removing the sanoid section, as explained above.

- **Self-recognising compose edits.** The textual editor refuses unusual layouts. The fallback is an "edit by hand" refusal at plan time, never a bad write.

- **Plan cost.** Scanning every project's `compose.config` takes about 15 s for 35 projects (bounded parallelism of 4). It runs only in teardown and rename preflights.

- **The MCP and CLI differ in one place:** the CLI has no grants store, so `server_reference` dependents are MCP-only. The PR says so, as `AGENTS.md` requires.

- **The design rests on things still being built:**
  - the in-progress standards config's `deny_unknown_fields` (keys must be agreed);
  - gaps' `token_for(.., CallerKind)` signature change.

  Rebase commit 6 onward after those merge.

### Critical Files for Implementation

- crates/hlctrl-core/src/files/wire.rs (the textual YAML editor to extract)
- crates/hlctrl-core/src/fs/destroy.rs (destroy, preflight and the NFS release the rename reuses)
- crates/hlctrl-mcp/src/approval/mod.rs (`Reason`, `CallCtx` gather, `HANDLER_GATED`, `DEFAULT_MODES`)
- crates/hlctrl-core/src/standards/config.rs and mod.rs (traefik project, rp constants, `check()`)
- crates/hlctrl-priv/src/proto/method.rs, proto/zfs_ops.rs and proto/docker_ops.rs, plus ops/proc.rs, lock/mod.rs and docker/mod.rs (the new ops, the rename keys, the network internals)
- New: crates/hlctrl-core/src/lifecycle/ and crates/hlctrl-compose/src/lifecycle.rs
