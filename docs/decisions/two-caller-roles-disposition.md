# Disposition table: two-role model (admin / tenant)

> Point-in-time record. Not a specification: see [DESIGN.md](../DESIGN.md) and [TOOLS.md](../TOOLS.md) for the current contract.
>
> Image pinning described below was removed per the owner's image policy (AGENTS.md, Image Tags).

Source rows: the audit working files (H-rows for the helper, S-rows for the server; not kept in the repository), the master of the previous release
(`.claude/worktrees/lockdown-audit`). Citations are file plus symbol. This is the table the
two-caller model was built from; it classifies each rule of that code (the "Today"
wording in the rows describes the previous release, not the result). The owner's answers to the open
questions are at the end (section 4), and the contract as built is in
[`two-caller-roles.md`](two-caller-roles.md) and the living specs; where a row and the code
differ, the code is the truth. Callers: **admin** (OAuth operator sessions and the `hlctrl`
CLI), **tenant** (grant tokens, `hlg_`) and **trusted automation** (an operator client
whose approval gate is `none`; it carries the admin role). A row's "admin" column applies
to the first and the last, its "tenant" column to grant tokens only.

## Model recap and prerequisites

- Every helper request carries a `role` field asserted by the controller: `admin` (OAuth
  operator session, `hlctrl` CLI) or `tenant { projects, allowance }` (grant token). In
  the previous release no role crossed the wire (`hlctrl-priv/src/proto/wire.rs` `Request { id, method,
  params }`, every params type `deny_unknown_fields`); the field is now on the compose,
  exec, logs, fs, secret, zfs and btrfs params (`proto/role.rs`), a protocol change
  (`PROTOCOL` bump, schema digests).
- For `tenant`, the controller sends the resolved allowance (grant fields merged with
  `server.yaml` `shared`) and the project set. The helper judges the render against
  allowance plus baseline. For `admin`, the helper applies only the FLOOR rows.
- The helper trusts the asserted role. Whoever holds the `hlctrl` SSH key is admin. Today
  the same key already reaches everything node policy admits for every caller, so this
  moves the ceiling for a compromised controller from "node policy" to "the floor". Stated
  once; not re-argued below.
- "Elevated" (used by ADMIN-APPROVE rows on compose content) is the compiled-in set of
  root-equivalent or host-reaching compose items, one definition
  (`hlctrl_priv::baseline::item::elevated`; `elevated_allowance` for the server's `shared`).
  The set built is wider than this draft's first list (`privileged`, four capabilities,
  `pid: host`, unconfined `security_opt`, a rw docker-socket or `docker/system` bind,
  shared propagation or writable recursive binds, block or overlay volumes): it also holds
  more root-equivalent capabilities, every host namespace and host network, `devices`, any
  docker socket bind, binds of host system directories or outside the policy roots,
  `use_api_socket` and `build.privileged`; the full list is in `two-caller-roles.md`.
  Content-decided approval is built (`hlctrl-mcp/src/approval/`); see section 3.

Disposition keys as in the brief. "Tenant" column states the tenant behaviour whenever the
disposition is an ADMIN-* one.

---

## H1. Compose bind check (`hlctrl-priv/src/compose/bind.rs` `check` / `judge`; ids in `proto/docker_ops.rs` `FixedBindRule`, `BindRule`)

Ratchet item identity for binds is the **resolved** host source (after symlink resolution in
`compose/hostfs.rs`) plus the rw flag, per service. A ro baseline item does not admit rw; a rw
baseline item admits the same source ro.

| # | rule | disposition | admin | tenant | note |
|---|---|---|---|---|---|
| H1.1 | `container_ref` (`volumes_from: container:<x>`) | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service, item `container:<name>` | |
| H1.2 | `symlink` (bind source through a user-made link) | ADMIN-ALLOW + TENANT-STRICT | allowed: admin binds are not judged, so there is nothing to swap under | kept: the check must judge the real target | |
| H1.3 | `floor:snapshot_dir` (bind of `.zfs`/`.snapshots`) | DELETE (as its own rule) | allowed | judged as an ordinary bind source (in-project: allowed; else ratchet/grant `binds`) | snapshots are read-only by nature |
| H1.4 | `floor:docker_system` (bind under `**/docker/system/**`) | ADMIN-APPROVE (rw) + ADMIN-ALLOW (ro) + TENANT-RATCHET + TENANT-GRANT(`bind_classes: [docker-state]`) | ro allowed (log shippers); rw is elevated, approval on the compose tool (gap 1) | ratchet per service, item source+rw; grant class replaces `bind.profiles.X.docker_state` | |
| H1.5 | `floor:run_secrets` (bind of `/run/secrets/**`) | ADMIN-ALLOW + TENANT-RATCHET | allowed (host secret store into a container is a sysadmin act) | ratchet per service, item source+rw; no grant field | see Q5 |
| H1.6 | `floor:project_dir` (`.:/x`, ancestor of the project) | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service, item source+rw. A ro mount of `.` could be DELETE for tenant; rw stays ratchet-only | the TOCTOU the rule closes exists only when the render is judged |
| H1.7 | `floor:project_file` (bind of the compose file or `.env`) | ADMIN-ALLOW + TENANT-RATCHET (rw) + DELETE (ro, tenant) | allowed | ro: allowed; rw: ratchet per service, item source+rw | ro cannot change the next render |
| H1.8 | `floor:secret_dir` (bind of / containing `secrets/`; `build.context: .` with `secrets/`) | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`secret_mounts: [service]`) | allowed | ratchet per service, item source+rw (or build context path); grant field replaces the `contains_secrets` profile | tenant can read a mounted secret through exec + encoding, past the exec scrub |
| H1.9 | `floor:other_project` (another project's dir, compose file or `.env`) | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service, item source+rw; never grantable for a dir the grant does not cover | cross-project containment core |
| H1.10 | `floor:foreign_secret` (env_file/secret file from another project's `secrets/`) | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service, item file path | |
| H1.11 | `floor:scan_limit` (bind too big to prove free of `secrets/`) | ADMIN-ALLOW + KEEP (tenant) | allowed: no secret scan for admin | kept (fail closed); such a bind is out of scope anyway, so it is admitted only as a ratchet or grant `binds` item, and then the scan is skipped | |
| H1.12 | `secrets_interpolation` (interpolating from `secrets/.env`) | ADMIN-ALLOW + TENANT-STRICT | allowed | as built (Q11): interpolating from the project's own `secrets/` is allowed for both roles (rule `secrets_source`; the scrub covers the values); another directory's `secrets/`, or a subdirectory of the project's own, stays refused for every caller | scrubbed instead of refused |
| H1.13 | `outside_project` (`include`/`extends` outside the project) | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per project, item the resolved include path; the content is still judged | |
| H1.14 | `remote_include` (URL/OCI/git include) | ADMIN-ALLOW + TENANT-STRICT | allowed (compose fetches it) | refused: unjudgeable and changes under the caller | |
| H1.15 | `interpolated` (`$` left in an include path) | ADMIN-ALLOW + TENANT-STRICT | allowed | refused: unjudgeable | |
| H1.16 | `not_regular_file` (symlinked/FIFO compose file or `.env`) | ADMIN-ALLOW + TENANT-STRICT | allowed | refused (TOCTOU) | |
| H1.17 | `writable_contains_compose_file` | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service, item source+rw | |
| H1.18 | `writable_contains_mount` (rw mount containing another mount source) | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service, item source+rw. The ratchet must key on the resolved source: the container (root inside) can plant a root-owned link in the rw tree, and the next judge resolves it | |
| H1.19 | `not_allowed` (any host path not admitted) | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`binds`, `bind_classes`) | allowed: any path, device, socket | in-project paths allowed; others need baseline (per service, source+rw) or grant `binds: [{source, mode}]`, `devices: [path]`, `bind_classes: [gpu, host-metrics, host-logs]`; server-wide `shared` (`binds`) (e.g. `/etc/localtime:ro`) | the main hurt today; replaces `bind.allow`, `bind.classes`, `bind.profiles`, `bind.global_profiles`, `bind.grants` |
| H1.20 | `read_only_required:<name>` | DELETE (folded into H1.19) | n/a | the grant entry's `mode` carries it | |
| H1.21 | `socket_proxy_write_not_allowed` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`socket_proxy: read\|write`) | allowed | ratchet per service, item image repository + tier | replaces `bind.write_proxies` |
| H1.22 | `socket_proxy_unverified` | ADMIN-ALLOW + KEEP (tenant) | not checked: admin binds the socket anyway | kept: otherwise a project-built image named like a proxy gets the socket | |
| H1.23 | `invalid_path` | KEEP | | | input error |
| H1.24 | `io` | KEEP | | | |
| H1.25 | `volume_driver` (non-local driver, NFS/CIFS opts, block device, overlay, plugins) | ADMIN-ALLOW (NFS/CIFS/plugins) + ADMIN-APPROVE (block device, overlay) + TENANT-RATCHET + TENANT-GRANT(`volume_drivers`) | NFS/CIFS allowed; block/overlay elevated | ratchet per project, item volume name + driver + `type`; grant `volume_drivers: [nfs, cifs]` | today nothing waives it |
| H1.26 | `unowned_volume` (external or unlabelled volume) | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`volumes`) | allowed | ratchet per service, item volume name + rw; grant `volumes: [{name, mode}]`; server-wide `shared` (`volumes`) | replaces node `compose.grants.*.volumes` |
| H1.27 | `other_project_volume` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`volumes`) | allowed | as H1.26 | |
| H1.28 | `unowned_network` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`networks`) | allowed | ratchet per service, item network name; grant `networks: [name]`; server-wide `shared` (`networks`) per node | replaces `compose.networks` and `compose.grants.*.networks` |
| H1.29 | `other_project_network` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`networks`) | allowed | as H1.28 | |
| H1.30 | `network_driver` (existing macvlan/ipvlan or unusual opts) | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`networks`) | allowed | as H1.28; listing the name in the grant admits its driver | |
| H1.31 | `stale_container` (`start`/`restart` of a container whose config hash differs) | DELETE (admin) + KEEP (tenant) | allowed (admin `restart` runs what exists) | kept: a stale container can still hold an item the ratchet removed, and restarting it would bring it back | `ops/compose.rs` `refuse_stale` |

## H2. Compose content check (`compose/content.rs` `check`, `compose/extract.rs`, `compose/keys.rs`)

Ratchet item identity: per service, the capability name or key path plus its canonical value.

| # | rule | disposition | admin | tenant | note |
|---|---|---|---|---|---|
| H2.1 | `capability:privileged` | ADMIN-APPROVE + TENANT-RATCHET + TENANT-GRANT(`privileged`) | elevated | ratchet per service, item `privileged`; Q8 asks whether the item also pins the image repository | |
| H2.2 | `capability:cap_add` | ADMIN-ALLOW (+ ADMIN-APPROVE for `ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`) + TENANT-RATCHET + TENANT-GRANT(`cap_add`) | allowed; the four caps elevated | ratchet per service, item cap name; grant `cap_add: [NAME]`; server-wide `shared` (`cap_add`) (e.g. `CHOWN`, `NET_BIND_SERVICE`, `SETUID`, `SETGID`) | |
| H2.3 | `capability:host_network` (`host`, `container:`, chain to host; broken/looping chain) | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`host_network`); KEEP for broken or looping chains | allowed | ratchet per service, item network mode | |
| H2.4 | `capability:host_namespace` (`pid`/`ipc`/`uts`/`cgroup`/`userns` host, `container:`, `service:`) | ADMIN-ALLOW (`pid: host` ADMIN-APPROVE) + TENANT-RATCHET + TENANT-GRANT(`host_namespaces`) + DELETE (`service:` inside the same project) | allowed; `pid: host` elevated | ratchet per service, item namespace kind + target; `service:` refs within the project are in scope and need nothing | |
| H2.5 | `capability:unconfined` (`security_opt` outside the confining list) | ADMIN-APPROVE + TENANT-RATCHET + TENANT-GRANT(`security_opt`) | elevated | ratchet per service, item option string | |
| H2.6 | `capability:device_cgroup_rules` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`device_cgroup_rules`) | allowed | ratchet per service, item rule string | |
| H2.7 | `capability:gpu` (`gpus:`, reservations, non-runc runtime) | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`gpu`) | allowed | ratchet per service, item `gpu` (+ runtime name) | |
| H2.8 | `capability:devices` (CDI / `device_ids`) | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`devices`) | allowed | ratchet per service, item device id | |
| H2.9 | `capability:group_add` | TENANT-RATCHET (as built; was DELETE) | allowed | ratchet per service, item `group_add{group}`, grant `group_add`: a gid can reach the docker or disk groups | |
| H2.10 | `capability:annotations` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`annotations`) | allowed | ratchet per service, item annotation key; some runtimes act on annotations | |
| H2.11 | `capability:logging` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`log_drivers`) | allowed | ratchet per service, item driver + options; server-wide `shared` (`log_drivers`) (e.g. `loki` to `loki.url`) | |
| H2.12 | `capability:oom` | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`oom`) | allowed | ratchet per service, item key + value | |
| H2.13 | `capability:image_mismatch` (node grant image pin) | DELETE (admin) + TENANT-GRANT(`image`) | not checked | kept only when a grant allowance carries an `image` pin | moves with `CapGrant.image` into the grant. Grant validation refuses two allow rules that can apply to one service of one project and name different `image`s (`allowance_image_conflict`, any two container rules on one node included; a stored pair fails closed at run time; a patch adding a second image to a rule's allowance is `patch_allowance_image_conflict`) |
| H2.14 | `capability:image_unverified` | DELETE (admin) + KEEP (tenant, when pinned) | not checked | kept where H2.13 applies | |
| H2.15 | `unjudged_key`: unknown service/top-level keys (`cgroup_parent`, `use_api_socket`, `models`, ...) | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service (top-level: per project), item key path + canonical value; a new unknown key stays refused | `use_api_socket` gives the socket: elevated candidate |
| H2.16 | `unjudged_key`: project-defined network with non-bridge driver or `driver_opts` (`bridge.name`), `ipam.driver` non-default | ADMIN-ALLOW + TENANT-RATCHET + TENANT-GRANT(`network_drivers`) | allowed | ratchet per project, item network key + driver; grant `network_drivers: [macvlan, ipvlan]` | |
| H2.17 | `unjudged_key`: `build.network: host`, `build.privileged`, `entitlements`, `isolation` | ADMIN-ALLOW (`build.privileged` ADMIN-APPROVE) + TENANT-RATCHET | allowed | ratchet per service, item key + value | |
| H2.18 | `unjudged_key`: `build.cache_from`/`cache_to` of type local, gha, s3 | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per service; a `type=local` path inside the project could be DELETE for tenant | |
| H2.19 | `unjudged_key`: bind `propagation: shared\|rshared`, `recursive: writable` | ADMIN-APPROVE + TENANT-RATCHET | elevated | ratchet per service, item mount source + option | |
| H2.20 | `unjudged_key`: top-level secret/config `external`, `driver`, `template_driver` | ADMIN-ALLOW + TENANT-RATCHET | allowed | ratchet per project, item secret/config name + key | |

## H3. Exec / oneshot (`ops/docker.rs` `exec`, `ops/compose.rs` `refuse_privileged_service`)

| # | rule | disposition | admin | tenant | note |
|---|---|---|---|---|---|
| H3.1 | `exec_into_privileged` (exec) | ADMIN-APPROVE + TENANT-GRANT(`exec_privileged`) | elevated: approval on `homelab_docker_exec` for that target (gap 2) | refused unless the grant sets `exec_privileged: true` | removes node key `exec_into_privileged` (default `true` today: a behaviour change for tenant, Q7) |
| H3.2 | `exec_into_privileged` (oneshot) | ADMIN-APPROVE + TENANT-GRANT(`exec_privileged`) | elevated on `homelab_compose_run` | as H3.1 | |
| H3.3 | structural: no TTY, `-e`, `-v`, `-p`, `--privileged`, `--entrypoint`; oneshot `--pull never --no-deps` | KEEP | | | the op contract (AGENTS.md Node Operations rule 1) |
| H3.4 | no helper-side containment of the container (`docker::resolve_container`) | KEEP (admin) + TENANT-STRICT (new) | any container | proposed: the helper refuses a container outside the request's project for `tenant` (defense in depth; Q9) | not a refusal today |
| H3.5 | output scrub of project secrets (`ops/docker.rs` `exec_secrets`) | KEEP | scrubbed | scrubbed | pending Q5 |
| H3.6 | exec limits (`proto/frame.rs` `limits`) | KEEP | | | |

## H4. Path guard and file / secret ops (`ops/mod.rs` `check` / `check_abs`, `guard.rs`, `floor.rs`, `fsops/`)

| # | rule | disposition | admin | tenant | note |
|---|---|---|---|---|---|
| H4.1 | `allow_paths` closed fallthrough (reads included) | ADMIN-ALLOW (reads) + KEEP (writes) | reads anywhere except the H4.2 read floor; writes stay under `fs.allow_paths` | unchanged; the grant's targets narrow further on the server | `guard.rs` `RuleSet::evaluate_closed` gains a role-aware read path |
| H4.2 | forbidden roots `/etc /usr /boot /root /run /proc /sys /dev` (`policy/mod.rs` `FORBIDDEN_ROOTS`) | FLOOR (writes; reads of `/proc /sys /dev`) + ADMIN-ALLOW (reads of the rest) | may read `/etc/*` (owner's example) | refused | Q6: admin writes to `/etc` |
| H4.3 | `block_paths` | KEEP | | | node fact |
| H4.4 | `root_itself` (mutating a root dir) | ADMIN-APPROVE + TENANT-STRICT | approval on `homelab_file_attrs` (gap 7) | refused | |
| H4.5 | `snapshot_dir` (`.zfs`/`.snapshots`) | FLOOR (writes) + ADMIN-ALLOW (reads) + DELETE (tenant reads inside its project) | reads allowed (restore a file) | reads inside its project allowed; secret floors still apply | write floor: `mkdir`/`rmdir` under `.zfs/snapshot` creates/destroys snapshots, bypassing `zfs.destroy`'s preconditions and lock |
| H4.6 | `docker_system` (paths) | FLOOR (mutations) + ADMIN-ALLOW (reads) | reads allowed | refused | |
| H4.7 | `run_secrets` (paths) | KEEP | refused | refused | pending Q5; `/run` is a forbidden root anyway |
| H4.8 | `secret_dir` read floor (`floor.rs`, `ops/file.rs`) | KEEP | write-only | write-only | pending Q5 |
| H4.9 | `secret_name` (`.pem`, `.key`, `acme.json`, `id_rsa*` by name, anywhere) | KEEP (narrowed) | | | narrow to content: refuse a file holding a `PRIVATE KEY` block or `acme.json`; DELETE the `.pub`/cert-by-name refusals. Pending Q5 |
| H4.10 | `symlink` (any link component, `RESOLVE_NO_SYMLINKS`) | FLOOR (writes) + ADMIN-ALLOW (reads) | reads may follow | refused | write floor: a followed link is how a write escapes the roots |
| H4.11 | `setuid` / `dir_only_bit` (`fsops/attrs.rs` `validate_mode`) | FLOOR | | | weakest floor entry; could be ADMIN-APPROVE |
| H4.12 | `setid_target` (`fsops/edit.rs`) | FLOOR | | | |
| H4.13 | `hardlinked` (nlink > 1) | FLOOR | | | |
| H4.14 | conflicts `mountpoint`, `project_dir`, `not_empty`, `busy`, `cross_device`, `file_locked` | KEEP; `project_dir` ADMIN-APPROVE + TENANT-STRICT | removing a project dir via `homelab_file_remove` (already flagged) | refused | the rest are physical |
| H4.15 | 1 MiB content / 64 KiB env value (`proto/frame.rs`) | KEEP | | | transport frame |
| H4.16 | secret ops: no project scoping at the helper (`ops/secret.rs`) | KEEP (admin) + TENANT-STRICT (new) | | proposed: refuse `secret.*` outside the request's project(s) for `tenant` (Q9) | |

## H5. ZFS / btrfs / NFS / sanoid

| # | rule | disposition | admin | tenant | note |
|---|---|---|---|---|---|
| H5.1 | `allow_datasets` (mutations) | KEEP | | | node fact (owner keeps datasets in node policy) |
| H5.2 | `block_datasets` | KEEP | | | |
| H5.3 | `docker_system` (datasets) | FLOOR | | | with H4.6 |
| H5.4 | `pool_root` create/destroy (`ops/zfs.rs` `create`, `destroy`, `destroy_keys`) | FLOOR | | | |
| H5.5 | `reserved_property`: the TTL property's namespace, `dredge:*` by default (`ops/zfs.rs` `refuse_unsettable`) | ADMIN-ALLOW + TENANT-STRICT | may set a retention TTL | refused | |
| H5.6 | non-settable native props (`proto/zfs_ops.rs` `SetNative`) | ADMIN-APPROVE + KEEP (`encryption`) + FLOOR (mountpoint outside roots) + TENANT-STRICT | `mountpoint` (inside roots), `readonly`, `canmount`, `snapdir`, `copies`, `sync`, `primarycache`, `volsize` behind `homelab_dataset_set` (already flagged) | `authz.rs` `GRANT_SETTABLE_PROPS` unchanged | `encryption` cannot change after create in ZFS |
| H5.7 | `sharenfs` grammar (`check_sharenfs`) | ADMIN-APPROVE (`on`, wildcard, `/0`) + DELETE (IPv6) + TENANT-STRICT | behind `homelab_dataset_set` / `homelab_dataset_share` (share is unflagged today: gap 4) | not grantable | |
| H5.8 | `pre-*` only rollback / snapshot destroy | ADMIN-APPROVE + TENANT-STRICT | any snapshot, behind `homelab_dataset_rollback` / `homelab_snapshot_destroy` (already flagged) | `pre-*` only | |
| H5.9 | `later_not_pre`, `later_snapshots`, `later_bookmarks` | ADMIN-APPROVE + TENANT-STRICT | `destroy_later` covers any later snapshot | `pre-*` only | |
| H5.10 | destroy preconditions `held`, `mounted`, `cloned`, `clone_outside`, `tree_changed`, tripwire | KEEP | | | correctness of the destroy contract |
| H5.11 | `mountpoint_not_empty`; mountpoint outside roots | KEEP (not empty) + FLOOR (outside roots) | | | |
| H5.12 | lock `not_held` (`lock/mod.rs` `session_only_destroy`) | KEEP | | | |
| H5.13 | `btrfs_subvolumes` | KEEP | | | node fact |
| H5.14 | btrfs blockers | KEEP | | | |
| H5.15 | `sanoid_not_configured` | KEEP | | | node fact (where the config lives) |
| H5.16 | `sanoid_dir_untrusted`, `sanoid_defaults_untrusted` | FLOOR | | | |
| H5.17 | `nfsd_unlock` unavailable | KEEP | | | feature probe |

## H6. Helper lifecycle and transport

| # | rule | disposition | note |
|---|---|---|---|
| H6.1 | `unauthorized` peer uid (`server.rs`) | FLOOR | |
| H6.2 | `helper.update` `not_configured` | KEEP | node fact |
| H6.3 | update: token perms, staging, signature, arch, version (`ops/update.rs`) | FLOOR | |
| H6.4 | `policy.sync` trust: `config_clone`, `config_credentials`, `config_bootstrap`, `not_fast_forward`, `clone_locked` (`ops/policy.rs`) | FLOOR | |
| H6.5 | policy load (`deny_unknown_fields`, version, `peer_uid` != 0, root validity) | KEEP; the per-service-only grant rules DELETE with their sections | |
| H6.6 | pull budget (`compose/mod.rs` `pull_pins`) | KEEP | `compose.pull_budget_secs` stays as a node fact |

---

## S1. hlctrl-mcp transport, principals, visibility

| # | rule | disposition | note |
|---|---|---|---|
| S1.1 | grant token on `/mcp` (`principal.rs` `reject_grant_tokens`) | KEEP | |
| S1.2 | non-grant credential on `/mcp/grant` (`grant_principal`) | KEEP | |
| S1.3 | `TokenMalformed`/`Unknown`/`Revoked`/`Expired` | KEEP | |
| S1.4 | `/mcp/grant` not mounted without `HOMELAB_MCP_STATE_DIR` | KEEP | |
| S1.5 | Host / Origin policy (`main.rs` `HostPolicy`) | KEEP | |
| S1.6 | OAuth required scope | KEEP | |
| S1.7 | `hlctrl:grants` scope for admin tools (`ops.rs` `admin()`, `principal.rs` `GRANT_SCOPE`) | ADMIN-APPROVE | OAuth operator sessions get the grant tools without the extra scope; `homelab_grant_create`/`revoke`/`extend`/`update` are already flagged; `homelab_grant_list` / `homelab_audit_list` unflagged. Static token and unauthenticated mode stay refused |
| S1.8 | `homelab_report_status` grant-only | KEEP | |
| S1.9 | tool not listed for grant (`tool_visibility`, `grant_sees`) | KEEP | tenant containment |
| S1.10 | infra-issue tools hidden unless configured | KEEP | |
| S1.11 | storage tools hidden / `unsupported` | KEEP | |
| S1.12 | prompts operator-only | KEEP | |
| S1.13 | `ReasonRequired` for grants (`grant_reason_missing`) | KEEP | tenant only |
| S1.14 | `changelog: false` reserved for grants | KEEP | tenant only |
| S1.15 | unbound principal | KEEP | |
| S1.16-21 | startup refusals: non-loopback unauthenticated bind, malformed `ALLOWED_HOSTS`, `check_clone_paths`, `check_tokens_distinct`, same webhook repo, half-set self identity | KEEP | |
| S1.22 | startup: retired policy vars without `server.yaml` | KEEP | |
| S1.23 | invalid `server.yaml` (`PolicyConfig::from_yaml`) | KEEP | gains the new sections below |
| S1.24 | `_FILE` secret limits | KEEP | |

## S2. `server.yaml` `require_reason` built-in defaults (`policy.rs` `BUILTIN_OPS`)

| # | op key | disposition | note |
|---|---|---|---|
| S2.1 | `compose.up`, `compose.down` | DELETE (built-in default; admin) | tenant still needs a reason (`grant_reason_missing`); `server.yaml` can still opt in |
| S2.2 | `secret.generate`, `secret.copy` | DELETE (default) | as above |
| S2.3 | `sanoid.set`, `sanoid.remove` | DELETE (default) | as above |
| S2.4 | `docker.exec`, `compose.oneshot` | DELETE (default) | as above |

## S3. Approval flags (`main.rs` `requires_user_interaction`, `advertise_approval`)

| # | tool(s) | disposition | note |
|---|---|---|---|
| S3.1 | the 15 flagged tools (`homelab_compose_remove`, `homelab_file_remove`, `homelab_secret_set`, `homelab_dataset_destroy`, `homelab_dataset_set`, `homelab_dataset_rollback`, `homelab_snapshot_destroy`, `homelab_sanoid_set`, `homelab_sanoid_remove`, `homelab_docker_image_prune`, `homelab_helper_update`, `homelab_grant_create`/`revoke`/`extend`/`update`) | KEEP (ADMIN-APPROVE) | for tenant the flag is advertised only (no interactive client; DESIGN 6.2, operation-safety 6) |
| S3.2 | `homelab_docker_exec`, `homelab_compose_run` | ADMIN-ALLOW + ADMIN-APPROVE (privileged target) | unflagged for normal targets; elevated targets need the per-call mechanism (gap 2) |
| S3.3 | `homelab_compose` (`up`, `kill`, `stop`, `restart`, `rebuild`, `pull`) | ADMIN-ALLOW + ADMIN-APPROVE (elevated content, self target) | gap 1, gap 3 |
| S3.4 | `homelab_file_write`, `homelab_file_edit` | ADMIN-ALLOW | pre-snapshot plus lock make them reversible |
| S3.5 | `homelab_file_attrs`, `homelab_file_rename` | ADMIN-ALLOW (+ ADMIN-APPROVE for a root itself, H4.4) | |
| S3.6 | `homelab_secret_generate`, `homelab_secret_copy` | ADMIN-ALLOW | overwrite needs `replace` |
| S3.7 | `homelab_dataset_create`, `homelab_snapshot_create` | ADMIN-ALLOW | |
| S3.8 | `homelab_dataset_share` | ADMIN-APPROVE (new flag) | outward-facing export (gap 4) |
| S3.9 | `homelab_changelog_add`, `homelab_infra_issue_file` | ADMIN-ALLOW | |
| S3.10 | operator cannot tune flags; `server.yaml` has no approval setting | the `server.yaml` `approval` section as built (`approval.tools`, `triggers`, `gate`), not the proposed `operator_approval` map | gap 10; compiled-in modes are `approval::DEFAULT_MODES` |

## S4. Grant spec validation (`grants.rs` `GrantSpec::new`, `check_rule_op`, `check_rule_approval`; `admin.rs` `verify_grant_targets`)

| # | code | disposition | note |
|---|---|---|---|
| S4.1 | `wildcard` | KEEP | also applies to the new allowance fields |
| S4.2 | `malformed` | KEEP | extended to the new fields |
| S4.3 | `ungrantable` | KEEP | |
| S4.4 | `no_rules`, `no_ops` | KEEP | |
| S4.5 | `unknown_op` | KEEP | |
| S4.6 | `op_target_mismatch` | KEEP | |
| S4.7 | `node_rule_refused` | KEEP | |
| S4.8 | approval-map key checks | KEEP | |
| S4.9 | `patch_*` | KEEP | |
| S4.10 | target existence (`verify_grant_targets`, `project_exists`) | KEEP + TENANT-GRANT (new target form) | allow `project{node, root, project}` for a not-yet-existing project under a `projects: true` root (grammar plus root existence). Today only a `root` rule covers future projects |
| S4.11 | TTL 1..10080 min / `no_expiry`; extend cap | KEEP | |
| S4.12 | spec CAS (`GrantStore::update`) | KEEP | |

## S5. Grant authorization at call time (`authz.rs`)

All TENANT-STRICT; operators pass every check (`authz::permits`). Unchanged.

| # | check | disposition |
|---|---|---|
| S5.1 | `Authorized<T>` witness | TENANT-STRICT (KEEP) |
| S5.2 | exact names (`Principal::name_match`) | TENANT-STRICT (KEEP) |
| S5.3 | pre-resolution name checks | TENANT-STRICT (KEEP) |
| S5.4 | `require_in_scope` | TENANT-STRICT (KEEP) |
| S5.5 | concealment (`conceal`) | TENANT-STRICT (KEEP) |
| S5.6 | `ListGate` | TENANT-STRICT (KEEP) |
| S5.7 | compose per-service + `depends_on` closure (`compose_target`) | TENANT-STRICT (KEEP) |
| S5.8 | file paths in covered project/root/path | TENANT-STRICT (KEEP) |
| S5.9 | `secret.copy` both ends authorized | TENANT-STRICT (KEEP) |
| S5.10 | `GRANT_SETTABLE_PROPS` | TENANT-STRICT (KEEP) |
| S5.11 | create mountpoint coverage (`grant_create_check`) | TENANT-STRICT (KEEP) |
| S5.12 | dataset list depth | TENANT-STRICT (KEEP) |
| S5.13 | btrfs listing needs a node rule | TENANT-STRICT (KEEP) |
| S5.14 | sanoid `recursive` / `process_children_only` guard | TENANT-STRICT (KEEP) |
| S5.15 | pool ambiguity | KEEP |

## S6. Gates that bind the operator too

| # | rule | disposition | admin | tenant |
|---|---|---|---|---|
| S6.1 | `self_target` compose (`authz.rs` `refuse_self_target`) | ADMIN-APPROVE + TENANT-STRICT | behind approval on `homelab_compose` / `homelab_compose_remove` for the self project (gap 3), except a lifecycle verb that would stop or recreate the server's own service (`HLCTRL_MCP_SELF_SERVICE`), which stays refused for the admin too (the helper kills compose when the server's channel drops) | refused |
| S6.2 | `self_target` exec / oneshot (`docker_exec_on`) | ADMIN-APPROVE + TENANT-STRICT | approval on `homelab_docker_exec` / `homelab_compose_run` (gap 3): the server's env holds its tokens | refused |
| S6.3 | `self_target` files (`refuse_self_file`) | ADMIN-APPROVE (mutations) + TENANT-STRICT | approval on `homelab_file_write`/`edit`/`remove`/`attrs`/`rename` for the self project; reads of its `secrets/` follow Q5 | refused |
| S6.4 | `self_target` secret writes | ADMIN-APPROVE + TENANT-STRICT | approval on `homelab_secret_generate`/`copy` (and `set`, already flagged) | refused |
| S6.5 | `ambiguous` (`resolve_target`) | KEEP | | |
| S6.6 | `secret.set` operator-only | KEEP | | |
| S6.7 | btrfs/ZFS argument mismatch | KEEP | | |
| S6.8 | `services` with `down`/`rmi` | KEEP | | |
| S6.9 | destroy re-preflight | KEEP | | |
| S6.10 | stale read hash | KEEP | | |
| S6.11 | exec argv limits (`EXEC_PROGRAM_MAX_BYTES`, `exec_container`) | KEEP | | |
| S6.12 | `HelperSchemaMismatch` | KEEP | | |

## S9. hlctrl-compose pre-dispatch checks

| # | rule | disposition |
|---|---|---|
| S9.1 | `FilterError::InvalidPattern` | KEEP |
| S9.2 | build opts only for rebuild | KEEP |
| S9.3 | signal only for kill; kill names services | KEEP |
| S9.4 | service count / wildcard / grammar | KEEP |
| S9.5 | services with down/rmi | KEEP |
| S9.6 | project grammar | KEEP |
| S9.7 | duplicate target key | KEEP |
| S9.8 | dependency cycle | KEEP |
| S9.9 | skip on failed dependency | KEEP |
| S9.10 | concurrency caps | KEEP |
| S9.11 | `lock_busy` / `lock_failed` | KEEP |
| S9.12 | `RegistryError::NodeLocal` | KEEP |
| S9.13 | registry over HTTPS | KEEP |
| S9.14 | registry size caps | KEEP |

## S10. hlctrl-cli (admin by definition; a human at a terminal, so no approval prompt applies)

| # | rule | disposition | note |
|---|---|---|---|
| S10.1 | typed confirm: `dataset-destroy` (ZFS and btrfs) | KEEP | irreversible |
| S10.2 | typed confirm: `file-remove`, `dir-remove` | DELETE | pre-snapshot makes it recoverable; `--yes` stays accepted |
| S10.3 | typed confirm: `dataset-set`, `dataset-inherit` | DELETE | reversible |
| S10.4 | typed confirm: `dataset-rollback` | KEEP | destroys later state |
| S10.5 | typed confirm: `snapshot-destroy` | KEEP | irreversible |
| S10.6 | typed confirm: `docker-image-prune` | DELETE | re-pullable |
| S10.7 | typed confirm: `secret-set`, `secret-generate`, `secret-copy` | DELETE | `--replace` already gates overwrite |
| S10.8 | typed confirm + `--reason`: `sanoid set/remove` | DELETE (both) | reversible; `--expected-sha256` stays |
| S10.9 | typed confirm + `--reason`: `docker-exec`, `compose-run` | DELETE (both) | |
| S10.10 | elevated compose content in the CLI | ADMIN-ALLOW | the human typed the command; CLI has no prompt to give |
| S10.11 | target selection required (`TargetSelection::validate`) | KEEP | |
| S10.12 | `--root` requires `--node` | KEEP | |
| S10.13 | CLI/MCP `require_reason` mismatch; `--no-changelog` help text | DELETE (the mismatch) | follows S2; fix the help text |
| S10.14 | `secret-set` reachable by operator and CLI only | KEEP | |

## S11. hlctrl-core

| # | rule | disposition | note |
|---|---|---|---|
| S11.1 | inventory `fs_rules` key / typo | KEEP | |
| S11.2 | legacy `zfs` key | KEEP | |
| S11.3 | `filesystem` value | KEEP | |
| S11.4 | `ssh_host`/`ssh_user` hygiene (`check_ssh_field`) | KEEP | |
| S11.5 | `enabled: false` | KEEP | |
| S11.6 | `helper: false` | KEEP | |
| S11.7 | `unsupported` capability | KEEP | |
| S11.8 | wildcard in pool/dataset/snapshot/hold names (`reject_wildcard`) | KEEP | |
| S11.9 | pool/subvolume ambiguity | KEEP | |
| S11.10 | btrfs pre-write snapshot needs a subvolume | KEEP | |
| S11.11 | controller `ALWAYS_BLOCKED` (`fs/guard.rs` `PathGuard`) | FLOOR (mutations) + ADMIN-ALLOW (reads of `docker/system`) | mirrors H4.6/H4.7/H5.3 |
| S11.12 | `block_paths` / `block_datasets` | KEEP | |
| S11.13 | `allow_paths` / `allow_datasets` | KEEP | |
| S11.14 | pattern grammar | KEEP | |
| S11.15 | enumerate skip / `shows_dataset_name` | KEEP | |
| S11.16 | `DatasetId` only via guard | KEEP | |
| S11.17 | `NormPath` / `DatasetName` | KEEP | |
| S11.18 | `node_policy` revalidation: an invalid `compose`/`bind` section fails every call | DELETE | the sections leave node policy |
| S11.19 | path under no root (`NodePolicy::path_ref`) | ADMIN-ALLOW (reads) + FLOOR (writes) | admin absolute-path reads outside roots (H4.1, H4.2) |
| S11.20 | `helper_schema_mismatch` | KEEP | |
| S11.21 | `channels_exhausted` | KEEP | |
| S11.22 | file containment (`files/target.rs` `check_path`) | ADMIN-ALLOW (reads outside roots) + KEEP (writes) | |
| S11.23 | `check_contained` denial carries no `data.rule` | KEEP (fix: add the rule) | not a policy row |
| S11.24 | controller `secret_dir` (`files/secrets.rs` `read_denied`) | KEEP | pending Q5; align case-sensitivity with `floor.rs` `floor_for` |
| S11.25 | controller `secret_name` | KEEP (narrowed) | as H4.9; constants copied from the helper drift |
| S11.26 | controller `snapshot_dir` (`snapshot_path_denied`) | FLOOR (writes) + ADMIN-ALLOW (reads) | as H4.5 |
| S11.27 | controller `symlink` (`resolve_matched`) | FLOOR (writes) + ADMIN-ALLOW (reads) | as H4.10 |
| S11.28 | `root_itself` (`resolve_root_file`) | ADMIN-APPROVE + TENANT-STRICT | as H4.4 |
| S11.29 | `unvalidated_compose` (compose-named file outside a project) | ADMIN-ALLOW + TENANT-STRICT | |
| S11.30 | `validated_name` (rename onto a compose/env name; `remove.rs` `refuse_validated_destination`) | DELETE | validate the destination instead of refusing |
| S11.31 | cross-dir rename (`remove.rs` `rename_file`) | ADMIN-ALLOW (within one root / fs) + TENANT-STRICT (across projects) | in-project moves allowed for tenant |
| S11.32 | `stale_read` / `read_sha256` | KEEP | |
| S11.33 | 1 MiB, UTF-8, no NUL | KEEP | |
| S11.34 | edit engine unique match | KEEP | |
| S11.35 | `validation_failed` (syntax + helper `compose.config` pre-check) | KEEP (syntax) + role-aware (pre-check) | the pre-check sends the role, so admin gets only floor results |
| S11.36 | mode <= `2777` (`files/attrs.rs`) | FLOOR | with H4.11 |
| S11.37 | listing depth 1..8 | KEEP | |
| S11.38 | secret name / env value / copy shape validators | KEEP | |
| S11.39 | `redacted` family (`fs.redact`) | KEEP | pending Q5 |
| S11.40 | project lock 5 s | KEEP | |
| S11.41 | identifier grammar (`validate_identifier`) | KEEP | |
| S11.42 | `which_scoped` | KEEP (TENANT-STRICT) | |
| S11.43 | `ambiguous` | KEEP | |
| S11.44 | exec target one running container; argv validation | KEEP | |
| S11.45 | `OpRef::parse` | KEEP | |
| S11.46 | `op` child cleared env, 1 MiB cap | KEEP | |
| S11.47 | `PoolRoot` destroy | FLOOR | with H5.4 |
| S11.48 | destroy `Blocked` | KEEP | |
| S11.49 | `pre-*` only | ADMIN-APPROVE + TENANT-STRICT | with H5.8 |
| S11.50 | `later_snapshots` / `destroy_later` | ADMIN-APPROVE + TENANT-STRICT | with H5.9 |
| S11.51 | pool-root snapshot | ADMIN-ALLOW + TENANT-STRICT | a pool snapshot is harmless |
| S11.52 | props never set (`mountpoint`, `canmount`, `readonly`, `encryption`) | ADMIN-APPROVE + KEEP (`encryption`) + FLOOR (mountpoint outside roots) | with H5.6 |
| S11.53 | `hints.rs`: capability/network hints say "only a node-policy grant admits it" | KEEP (rewrite) | hints become role-aware: admin never sees them (allowed); tenant is told which grant field or baseline item would admit it |

---

## Counts

Each row counted once per disposition tag it carries (combined rows count under every tag),
from the disposition column only. Helper rows: 96 table rows (H1 31, H2 20, H3 6, H4 16,
H5 17, H6 6; the audit's ~89 rules, with some unjudged_key and split rows broken out).
Server rows: 153 table rows (S1 22, S2 4, S3 10, S4 12, S5 15, S6 12, S9 14, S10 14, S11 53;
the six startup refusals share one row).

| tag | helper | server | total |
|---|---|---|---|
| FLOOR | 15 | 7 | 22 |
| ADMIN-ALLOW | 46 | 16 | 62 |
| ADMIN-APPROVE | 16 | 14 | 30 |
| TENANT-STRICT | 14 | 25 | 39 |
| TENANT-RATCHET | 36 | 0 | 36 |
| TENANT-GRANT | 25 | 1 | 26 |
| DELETE | 11 | 13 | 24 |
| KEEP | 32 | 113 | 145 |

(S5 rows count as both TENANT-STRICT and KEEP. FLOOR tags cover 7 distinct floors, listed next.
The counts are of the classification as drafted; they were not recomputed for the few rows
whose class changed as built, such as H2.9.)

## FLOOR set (refused for every role)

Grouped; the reason is why even ssh-as-root does not argue for lifting it through this tool.
As built (`two-caller-roles.md`, *The floor*; `hlctrl_priv::floor::refuses` is the table of
which rule binds which role and direction):

1. **Writes through a symlink or hard link that escapes, and a dataset mountpoint outside the
   policy roots** (H4.10, H4.13, H5.6/H5.11/S11.52, S11.27): a followed link or a second hard
   link is how a write lands outside the roots. An admin write at an absolute path outside
   the roots (H4.1 writes, H4.2 writes, S11.19) is not floor: it asks (trigger
   `write_outside_roots`, owner decision D7); the draft's earlier floor reading is replaced.
2. **Reads and writes of `/proc`, `/sys`, `/dev`** (H4.2, rule `pseudo_fs`): a read has side
   effects or blocks the helper, a write reconfigures the kernel.
3. **Writes under `.zfs`/`.snapshots`** (H4.5, S11.26): `mkdir`/`rmdir` there creates or destroys
   snapshots, bypassing `zfs.destroy`'s preconditions, the lock and the pre-only rule. An admin
   read there is allowed; a tenant's is not.
4. **Mutations of `**/docker/system/**`** (paths and datasets: H4.6, H5.3, S11.11): dockerd's live
   layer store; a change breaks every container on the node and nothing in the tool's domain
   needs it (prune goes through `docker.image_prune`). An admin read is allowed.
5. **Pool root create/destroy** (H5.4, S11.47): one call loses every dataset on the pool.
6. **Set-id bits** (H4.11, H4.12, S11.36): a setuid bit is never set, setgid and sticky only on
   a directory, and a setuid or setgid file is not written in place. A set-id file in a data
   root is a privilege-escalation primitive for every local user and container that can reach
   it. Weakest entry; could be ADMIN-APPROVE instead (open).
7. **Helper integrity** (H5.16 sanoid trust, H6.1 peer uid, H6.3 update signature/staging,
   H6.4 config-clone trust, and the helper's own files, rule `helper_integrity`): these protect
   the root helper from third parties (a local user, a tampered release, a rewritten config
   repo), not from the owner; the owner's channels are the config repo and `helper.update`.

## 1. Node-policy keys

**Go away** (`policy/schema.rs`):

| key | goes to |
|---|---|
| `exec_into_privileged` | grant `exec_privileged` (admin: approval) |
| `bind.allow` | grant `binds`, `server.yaml` `shared` (`all.binds`) |
| `bind.classes` | grant `bind_classes` |
| `bind.profiles`, `bind.global_profiles`, `bind.grants` | grant `binds` / `devices` / `bind_classes` / `secret_mounts`; `docker_state` becomes class `docker_state` |
| `bind.write_proxies` | grant `socket_proxy` |
| `compose.grants."proj/svc".*` (all `CapGrant` fields incl. `image`, `volumes`, `networks`) | grant `compose` allowance fields |
| `compose.networks` | `server.yaml` `shared.nodes.<node>.networks` and grant `networks` |

**Stay**: `version`, `peer_uid`, `roots.<n>.path`, `roots.<n>.projects`, `fs.allow_paths`,
`fs.block_paths`, `fs.allow_datasets`, `fs.block_datasets`, `fs.redact`,
`compose.pull_budget_secs`, `update.*`, `snapshots.pre_ttl`, `sanoid.config`, `btrfs.subvolumes`.

## 2. Grant-spec and `server.yaml` fields, as first proposed

The shape built follows this (the allowance is `hlctrl_priv::proto::role::AllowanceFields`;
a rule's `compose` and `exec_privileged` are rule-level; `homelab_grant_schema` and
`TOOLS.md` are the authority). Grant spec: an optional `compose` allowance on each rule whose target covers a project
(`project`, `root`, `container`), with an optional `services: [name]` to narrow it. All lists
reject wildcards (`wildcard`) and are validated like other names (`malformed`).

```yaml
allow:
  - ops: [compose.up, compose.restart, file.write, ...]
    target: {project: {node: nas, project: app}}
    compose:
      services: [web]            # optional; absent = every service of the target
      networks: [traefik]
      volumes:  [{name: certs, mode: ro}]
      binds:    [{source: /mnt/data/media, mode: ro}]
      bind_classes: [gpu]        # gpu | host_metrics | host_logs | docker_state
      devices:  [/dev/dri/renderD128, nvidia.com/gpu=0]
      gpu: false
      cap_add:  [NET_ADMIN]
      privileged: false
      host_network: false
      host_namespaces: []        # pid | ipc | uts | cgroup | userns
      security_opt: []
      device_cgroup_rules: []
      log_drivers: []
      socket_proxy: none         # none | read | write
      volume_drivers: []         # nfs | cifs
      network_drivers: []        # macvlan | ipvlan
      annotations: false
      oom: false
      secret_mounts: false
      image: null                # optional pin applied to this allowance
    exec_privileged: false       # docker.exec / compose.oneshot into a privileged container
```

New target form: `project{node, root, project}` for a not-yet-existing project (S4.10).

`server.yaml` as built:

```yaml
shared:                      # merged into every grant's allowance; an elevated key refuses the file
  all: {}                    # every node
  nodes:
    nas:
      networks: [traefik, internet]
approval: {...}              # gates, per-tool modes, triggers (two-caller-roles.md, Approval)
require_reason: {...}        # built-in true defaults removed (S2); opt in per op
```

## 3. Approvals the admin needs

Built: the server decides per call from the content and asks once, listing every reason
(`hlctrl-mcp/src/approval/`; mechanism and gates in `two-caller-roles.md`). The items:

1. **Elevated compose content** on `homelab_compose` (`up`/`rebuild`/`start`/`restart`) and
   `homelab_compose_run` (H1.4 rw, H1.25 block/overlay, H2.1, H2.2 four caps, H2.4 `pid: host`,
   H2.5, H2.15 `use_api_socket`, H2.17 `build.privileged`, H2.19). The client flag is per tool
   (`GrantSpec::advertises_approval`, `requires_user_interaction`), so content-dependent approval
   is decided by the server (Q4): trigger `elevated`, and `new_network`, `new_bind`, `other` for the rest.
2. **`homelab_docker_exec` / `homelab_compose_run` into a privileged container** (H3.1, H3.2):
   replaces node `exec_into_privileged`: trigger `exec_privileged`.
3. **Self-target for admin** (S6.1-S6.4) on `homelab_compose`, `homelab_compose_remove`,
   `homelab_docker_exec`, `homelab_compose_run`, the file mutation tools and
   `homelab_secret_generate`/`copy`: trigger `self_target`; a lifecycle verb on the server's own service stays refused.
4. **`homelab_dataset_share`** (S3.8, H5.7): mode `always`.
5. **`homelab_file_attrs` on a root itself** (H4.4, S11.28): trigger `root_itself`.
6. **`homelab_dataset_set` with the new props** (H5.6): the tool is already flagged; only the
   value set widens. No new flag.
7. **Non-`pre-*` rollback/destroy** (H5.8, H5.9): tools already flagged; no new flag.
8. **Grant tools in an OAuth operator session without `hlctrl:grants`** (S1.7): mutating tools
   already flagged; no new flag.
9. **Operator approval override** (S3.10): the `server.yaml` `approval` section (`tools`, `triggers`, `gate`).

Items 1, 2, 3 and 5 are per-call (a trigger); item 4 is a tool mode. Items 6 and 7 are the tools' `always` modes (`homelab_dataset_create` with a property a tenant could not set asks by trigger `dataset_props`). A trusted-automation (`none`) session is asked none of them.

## 4. Questions, with the answers as built

Each question below keeps its original wording and recommendation. The answers:

- **Q1:** per service for what a service carries, per project for project-level objects, as
  recommended. Renaming a service drops its baseline.
- **Q2:** recorded by the helper, as recommended, with these refinements: the seed admits no
  elevated item (D12); an admin run replaces only the entries of the services it deploys; a
  `start`, `restart` or one-shot records nothing; `compose.baseline_add` adds what the owner
  approved.
- **Q3:** compiled-in (D6); the only admin tuning is the `server.yaml` `approval` section.
- **Q4:** option B. The unflagged tool answers `approval_required`, and `homelab_approve
  {approval_id, summary}` replays the held call once the summary matches. Elicitation is a
  second gate, and `none` (D19) a third for trusted automation. The elevated set was widened
  (see the model recap).
- **Q5:** secret values stay hidden for both roles; public keys and certificates read; the
  `secret_name` floor was narrowed to private-key content plus the names that cannot be
  sniffed.
- **Q6:** not floor. Admin writes outside the roots ask (D7, trigger `write_outside_roots`);
  the floor keeps links that escape, `/proc` `/sys` `/dev`, `.zfs`/`.snapshots` writes,
  `docker/system` mutations and the helper's own files.
- **Q7:** `exec_privileged` defaults to false and is settable per grant rule.
- **Q8:** stronger than the repository pin: a baseline elevated item is pinned by the
  service's whole definition minus the image tag and digest, and the image must come from a
  registry.
- **Q9:** yes. The tenant role carries the call's project set (empty for a call that concerns
  no project), and the helper refuses exec, logs and `secret.*` outside it (`tenant_scope`).
- **Q10:** per rule, with optional `services`.
- **Q11:** scrub. The project's own `secrets/` may be interpolated for both roles.

**Q1. Ratchet granularity** (H1.1, H1.4-H1.10, H1.13, H1.17-H1.21, H1.25-H1.30, H2.1-H2.20).
Recommendation: **per service** for everything a service carries (binds as resolved source + rw,
volume mounts as name + rw, network attachments as network name, capability names, namespace
modes, security options, devices, gpu, log driver, unknown keys as key path + value); **per
project** for project-level objects (project-defined network driver/IPAM, volume definitions and
drivers, top-level secrets/configs, include/extends paths). Reason: per project would let a
tenant agent add a new service and attach it to the admin's `traefik` network or give it the
admin's `NET_ADMIN`, which is exactly a new out-of-scope item; the common cross-service case
(shared proxy networks) is covered by `shared` networks. Cost: renaming a service drops
its baseline (fails closed until an admin run or a grant field).

**Q2. Where the baseline comes from** (all TENANT-RATCHET rows, H1.31).
Recommendation: **recorded by the helper** on every admin run that judges a render, as the set of
out-of-scope items per project/service, in root-owned helper state on the node; seeded once by
observation of the running containers when no record exists; every tenant judge intersects the
record with the current render and writes the narrower set back (so a removed item never
returns). Reasons: the CLI is admin and never passes through the server's state dir, so a
server-side record would miss CLI changes; pure observation loses every item after `down`/`rm`
(nothing running to observe) and cannot remember a removal across a container recreate. Add a
read op for the baseline (visibility) and let an admin run replace it.

**Q3. Admin relaxations: compiled-in role defaults or per-role node-policy sections** (every
ADMIN-* row). Recommendation: **compiled-in**: admin = everything except the FLOOR set, no
node-policy knob. Reason: per-role sections re-create the caller-blind allowlist the model
removes, and AGENTS.md ("Who This Tool Serves") limits node policy to node facts and the shared
floor. The only admin tuning is the approval set (`server.yaml` `operator_approval`).

**Q4. How admin approval works for content and targets** (gap items 1, 2, 3, 5).
Options: (A) a flagged twin per tool (`homelab_compose_elevated`, ...); (B) the unflagged tool
answers `approval_required` with an `approval_id` and a server-built summary, and one flagged
tool `homelab_approve {approval_id, summary}` runs the held call (the server checks the summary
matches, so the prompt shows what is approved); (C) no prompt: ADMIN-ALLOW for all of it. B
needs one new tool and a short-lived server-side pending-call store; A multiplies tools; C is
simplest and matches "ssh as root" but drops the prompt the owner asked for. Recommendation: B,
moderate confidence; the elevated set itself (model recap) is a proposal for the owner to cut or
extend.

**Q5. Secret values in admin transcripts** (H1.5, H3.5, H4.7-H4.9, S6.3, S11.24, S11.25, S11.39).
Root can read them, but an agent transcript leaves the host. Recommendation: keep values out of
every transcript for both roles (KEEP), narrow `secret_name` to private-key content so public
certs and `.pub` files read; owner decides.

**Q6. Admin writes outside roots, e.g. `/etc/nginx`** (H4.1, H4.2, S11.19, S11.22). The owner's
example only says read; AGENTS.md names "escaping the policy roots" as a floor. Recommendation:
keep as FLOOR now; if wanted, add explicit write roots in node policy (a node fact), not a role
switch.

**Q7. `exec_privileged` default for tenant** (H3.1, H3.2). Today `exec_into_privileged` defaults
to `true` for everyone. Recommendation: grant default `false`; exec into a privileged container
is root on the host, which is outside any project. Existing grants that rely on it break until
the field is set.

**Q8. Does a root-equivalent ratchet item pin the image repository?** (H2.1, H2.2 four caps,
H2.5, H1.4 rw, H2.13). Without a pin, a tenant agent can keep the admin's `privileged` and swap
the image. Recommendation: pin the repository (not the tag) for the elevated set only, so
updates still work.

**Q9. Helper-side project confinement for tenant** (H3.4, H4.16). The role is sent anyway;
sending the grant's project set too lets the helper refuse exec, logs and `secret.*` outside it.
Recommendation: yes; cheap defense in depth against a controller authz bug (docs audit C3).

**Q10. Allowance placement in the grant** (section 2). Per rule (with optional `services`) or
grant-wide. Recommendation: per rule, so one grant over two projects cannot leak an allowance
from one to the other.

**Q11. `secrets_interpolation` for tenant** (H1.12). STRICT leaves an admin-built project that
interpolates from `secrets/.env` unoperable by its grant. Alternative: scrub those values from
returned render output, then DELETE. Recommendation: scrub, low-moderate confidence (the render
reaches the caller through more than one path; unverified how many).
